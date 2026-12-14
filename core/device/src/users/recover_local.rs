// SPDX-License-Identifier: AGPL-3.0-or-later
//! A recovery's local section ([`install`]): the second of its three calls
//! (`crate::users::recover`), the one its door makes under the person's lock. It is handed
//! no connection and makes none: it reads, writes and installs on this device alone, and
//! trusts nothing the fetch read of the person's key log.

use crate::users::commands::{key_being_retired, phrase_holds_authority, rotate_identity_to_key, NewKeyGoes};
use crate::users::recover::{set_registry_did, taken_back, Fetched, Installed};
use crate::users::residency::Residency;
use crate::DeviceRuntime;
use anyhow::{anyhow, Context, Result};
use kotton_common::crypto::kdf_labels;
use kotton_crypto::OperationalRoots;
use kotton_identity::kel_store;
use kotton_identity::provisioning::{
    read_recovery_bundle, store_operational_roots, write_recovery_bundle, write_recovery_bundle_raw,
};
use kotton_wire::kel::KelEvent;
use sqlx::SqlitePool;
use std::sync::Arc;

/// The second of a recovery's three calls: steps 3 and 4 of the recovery's module doc, on
/// this device alone, from what [`crate::users::recover::fetch`] carried.
///
/// It reads the person's key log again. Where the fetch found none and the device holds one
/// now, or found one and the device holds none now, the recovery is refused there, with
/// nothing the person's lock orders written by it. Where the device holds one, the words are
/// checked against it again. Then, in this order: the key log and recovery copy fetched are
/// saved, where there were any; the identity is rotated onto the device key the fetch made;
/// the roots and the device key are stored; the copy sealed under the old passphrase is
/// removed and the roots sealed under the new one; the policy is recorded; the registry's
/// DID is set; and the store is reloaded and installed in `users`, which installs under the
/// lock its door holds. It ends at the install: it arms nothing and stands nobody.
///
/// On a refusal it takes back the node the fetch added for the line.
pub async fn install(
    runtime: &DeviceRuntime,
    users: &dyn Residency,
    db: &Arc<SqlitePool>,
    mut fetched: Fetched,
) -> Result<Installed> {
    match section(runtime, users, &mut fetched).await {
        Ok(Section { did, rotation, sealed_copy_removed }) => Ok(Installed {
            new_key_hex: hex::encode(fetched.device_key.public_bytes()),
            user_id: std::mem::take(&mut fetched.user_id),
            did,
            rotation,
            nodes: std::mem::take(&mut fetched.nodes),
            sealed_copy_removed,
            vault: fetched.vault.take(),
        }),
        Err(refused) => Err(taken_back(runtime, db, &fetched.user_id, fetched.vault.as_ref(), refused).await),
    }
}

/// What the local section made, for [`Installed`].
struct Section {
    did: String,
    rotation: KelEvent,
    sealed_copy_removed: bool,
}

async fn section(runtime: &DeviceRuntime, users: &dyn Residency, fetched: &mut Fetched) -> Result<Section> {
    let base = runtime.base_dir();
    let user_id = fetched.user_id.as_str();
    let seed32: &[u8; 32] = &fetched.seed32;

    // 1–2, read again here: the key log the device holds now, whatever the fetch read.
    let held = kel_store::load_chain(base, user_id)?;
    let mut chain = match (fetched.material.take(), held.is_empty()) {
        (Some((fetched_log, bundle)), true) => {
            kel_store::write_whole(base, user_id, &fetched_log)?;
            if let Some(bundle) = bundle.as_deref() {
                write_recovery_bundle_raw(base, user_id, bundle)?;
            }
            fetched_log
        }
        (None, false) => {
            if !phrase_holds_authority(&held, seed32) {
                return Err(anyhow!("this recovery phrase is not an authority for '{user_id}'; nothing was changed"));
            }
            held
        }
        (Some(_), false) | (None, true) => {
            return Err(anyhow!(
                "the key history of '{user_id}' on this device changed while the recovery fetched; \
                 nothing was changed"
            ));
        }
    };
    let did = chain[0].aid.to_string();

    // 3. The data roots, out of the copy the phrase opens. Only those: the copy
    // holds no signing key, and step 4 makes one by rotation.
    let data = read_recovery_bundle(base, user_id, seed32)?.ok_or_else(|| {
        anyhow!(
            "'{user_id}' has no recovery copy on this device and none of its paired nodes \
             kept one, so the phrase can prove the identity but not open the data. A copy is \
             delivered to a blind node when it is enrolled after the phrase is set up."
        )
    })?;

    // 4. Rotate onto the person's device key on this device. From here the identity signs
    // with the same key this device presents for them to every peer. The key it retires
    // is read here, once, and handed to the rotation, which keeps it sealed to the new
    // key: a read that cannot answer refuses, and where the store answers none for the
    // person there is no key to keep. The new key is written through the store, and again with the other roots
    // below, which the seal then takes.
    let device_key = Arc::clone(&fetched.device_key);
    let retiring = runtime.secrets().get_secret(&kdf_labels::identity_signing_key(user_id));
    let retiring = retiring.map_err(|e| anyhow!("read the identity key being retired: {e}"))?.map(zeroize::Zeroizing::new);
    let retiring = retiring.as_deref().map(|text| key_being_retired(text)).transpose()?;
    let rotation = rotate_identity_to_key(
        base,
        runtime.secrets(),
        user_id,
        &fetched.recovery_key,
        device_key.signing_key(),
        retiring.as_ref(),
        NewKeyGoes::Store,
    )
    .await?;
    let roots = OperationalRoots {
        master_secret: data.master_secret,
        identity_key: device_key.signing_key().to_bytes(),
        cek: data.cek,
    };
    store_operational_roots(runtime.secrets(), user_id, &roots);
    // The device key, kept now the rotation onto it is written, through custody's own write
    // of it; the seal below takes it into the sealed copy and out of the platform's store.
    kotton_identity::provisioning::store_device_key(runtime, user_id, &device_key)?;
    // Re-seal the copy this device keeps: the same two data roots, and — if the
    // fetched copy was an old one that carried a signing key — without it.
    write_recovery_bundle(base, user_id, seed32, &roots.master_secret, &roots.cek)?;
    chain.push(rotation.clone());
    if let Some(admission) = runtime.admission_for(user_id) {
        admission.learn_chain(&chain);
    }
    // The copy this device sealed under the old passphrase holds the key just
    // replaced, and that passphrase would restore it, so it goes, and its record
    // with it; then the roots are sealed under the passphrase chosen for this
    // device, and the policy records it. All before the answer: a device whose
    // roots are held only in memory loses them to a restart or an auto-lock.
    // A step that fails here answers failure, never success, and says the key is
    // already rotated, because recovering again climbs a rung of the ladder.
    let rotated = |what: &str, e: anyhow::Error| {
        anyhow!(
            "'{user_id}' is rotated onto this device's key, and {what}: {e:#}. Recovering \
             again would rotate again, a rung further up the phrase's ladder; set a \
             passphrase with `kotton id set-passphrase {user_id}` instead."
        )
    };
    let sealed_copy_removed = kotton_identity::provisioning::remove_sealed_copy(runtime, user_id)
        .and_then(|removed| {
            kotton_session::lock_policy::forget_credential(base, user_id)?;
            Ok(removed)
        })
        .map_err(|e| rotated("the copy sealed under the old passphrase could not be removed", e))?;
    let auto_lock_minutes = kotton_session::lock_policy::load(base, user_id)
        .map(|p| p.auto_lock_minutes)
        .map_err(|e| rotated("its lock policy could not be read", e.into()))?;
    // Judged and hashed before the seal, recorded after it: the order every door
    // that sets a passphrase keeps, so the record never names one this device
    // holds nothing under.
    let policy = kotton_session::lock_policy::prepare_policy(
        kotton_wire::ipc::LockMode::Passphrase,
        auto_lock_minutes,
        Some(fetched.credential.as_str()),
        fetched.limiting,
    )
    .map_err(|e| rotated("the new passphrase could not be hashed", e.into()))?;
    kotton_identity::provisioning::set_user_pin(runtime, user_id, &fetched.credential)
        .await
        .map_err(|e| rotated("no sealed copy is held on this device", e))?;
    policy.record(base, user_id).map_err(|e| {
        rotated(
            "its keys are sealed under the new passphrase, which could not be recorded",
            e.into(),
        )
    })?;

    set_registry_did(base, user_id, &did)?;
    // Reloaded with its keys and installed as one act of the host's, under the person's
    // lock, which a recovery's door holds across this section and lends to it.
    users
        .reload_and_install(runtime, user_id, Box::new(|| Ok(())))
        .await
        .context("reopen the user's store with its keys")?;

    Ok(Section { did, rotation, sealed_copy_removed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::recover::dial_holds::Dial;
    use crate::users::recover::tests::{
        a_device_that_kept_its_sealed_copy, agent_db, key, line_of, rows, NobodyResident, ADDR, NEW_PASSPHRASE,
    };
    use crate::users::recover::{admit, fetch};
    use kotton_identity::provisioning::{open_vault_under, VAULT_FILE};

    /// **A recovery's local section reaches no node.** With every kind of a recovery's dial
    /// held for alice, `install` returns for a device that holds her key log, and no dial came
    /// to the hold; the admissions that follow it come to the hold.
    #[tokio::test]
    async fn a_recoverys_local_section_dials_nobody() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        let held = [rt.recovery_dials.hold(Dial::Fetch, "alice"), rt.recovery_dials.hold(Dial::Admission, "alice")];

        let installed = install(&rt, &NobodyResident, &pool, fetched).await.expect("the local section returns");
        assert!(rt.recovery_dials.came("alice").is_empty(), "a dial came to the hold: {:?}", rt.recovery_dials.came("alice"));

        let admitting = admit(&rt, &pool, installed);
        tokio::pin!(admitting);
        tokio::select! {
            () = held[1].reached() => {}
            done = &mut admitting => panic!("the admissions returned without coming to the hold: {done:?}"),
        }
        held[1].release();
        let _ = admitting.await;
    }

    /// **A key log that appeared while a recovery fetched refuses it.** A `Fetched` that carries
    /// a fetched key log, for a device that has since been written one, is refused by
    /// `install`, saying the key history changed while the recovery fetched and that nothing
    /// was changed: the device's key log is the one it was written, her recovery copy and
    /// sealed copy are as they were, nothing reads for her otherwise, and the node the line
    /// added is gone.
    #[tokio::test]
    async fn a_key_log_that_appeared_while_a_recovery_fetched_refuses_it() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let dir = rt.base_dir().join("users").join("alice");
        let files = [
            dir.join("identity").join("kel.json"),
            kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice"),
            dir.join(VAULT_FILE),
            rt.base_dir().join("system").join("users.json"),
        ];
        let read = || files.iter().map(|f| std::fs::read(f).unwrap()).collect::<Vec<_>>();
        let written = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        assert_eq!(rows(&pool).await.len(), 1, "the premise: the line added a node");
        // As a fetch for a device that held no key log carries it: the log a node served.
        fetched.material = Some((written.clone(), None));
        let (bytes, read_before) = (read(), rt.device_public_key("alice").map(|k| *k.as_bytes()));

        let refused = install(&rt, &NobodyResident, &pool, fetched).await;
        let e = refused.err().expect("a key log that appeared while the recovery fetched was installed over");
        let said = format!("{e:#}");
        assert!(said.contains("changed while the recovery fetched") && said.contains("nothing was changed"), "{said}");
        assert!(read() == bytes, "a file the lock orders changed");
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap(), written, "the key log is not the one written");
        assert_eq!(rt.device_public_key("alice").map(|k| *k.as_bytes()), read_before, "another device key reads for her");
        assert!(open_vault_under(&rt, "alice", crate::users::recover::tests::OLD_PASSPHRASE).is_ok(), "the sealed copy no longer opens");
        assert!(rows(&pool).await.is_empty(), "the node the line added was left");
    }

    /// **A key log the device no longer holds, or holds for another identity, refuses the
    /// local section.** Alice's recovery fetches on a device that holds her key log. Where
    /// the log is gone by the install, the install is refused saying the key history changed
    /// while the recovery fetched; where another identity's log stands in its place, it is
    /// refused because the words are no authority in it. Either way nothing is rotated onto
    /// the key the fetch made, and the node the line added is gone.
    #[tokio::test]
    async fn a_key_log_gone_or_another_while_a_recovery_fetched_refuses_it() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        crate::users::commands::create_user(&rt, "bob", crate::users::recover::tests::OLD_PASSPHRASE).await.unwrap();
        crate::users::commands::add_recovery_phrase(rt.base_dir(), rt.secrets(), "bob").await.unwrap();
        let (hers, his) = (kel_store::load_chain(rt.base_dir(), "alice").unwrap(), kel_store::load_chain(rt.base_dir(), "bob").unwrap());
        let log = rt.base_dir().join("users").join("alice").join("identity").join("kel.json");
        for (case, said) in [("gone", "changed while the recovery fetched"), ("another's", "not an authority")] {
            let pool = agent_db().await;
            kel_store::save_chain(rt.base_dir(), "alice", &hers).unwrap();
            let read_before = rt.device_public_key("alice").map(|k| *k.as_bytes());
            let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
            match case {
                "gone" => std::fs::remove_file(&log).unwrap(),
                _ => kel_store::save_chain(rt.base_dir(), "alice", &his).unwrap(),
            }

            let e = install(&rt, &NobodyResident, &pool, fetched).await.err().expect("the local section installed");
            assert!(format!("{e:#}").contains(said), "{case}: {e:#}");
            assert_eq!(rt.device_public_key("alice").map(|k| *k.as_bytes()), read_before, "{case}: another device key reads for her");
            assert!(rows(&pool).await.is_empty(), "{case}: the node the line added was left");
        }
    }
}
