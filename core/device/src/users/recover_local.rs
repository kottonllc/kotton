// SPDX-License-Identifier: AGPL-3.0-or-later
//! A recovery's local section ([`install`]): the second of its three calls
//! (`crate::users::recover`), the one its door makes under the person's lock. It is handed
//! no connection and makes none: it reads, writes and installs on this device alone, and
//! trusts nothing the fetch read of the person's key log.

use crate::users::commands::{key_being_retired, phrase_holds_authority, rotate_identity_to_key, NewKeyGoes};
use crate::users::recover::{
    holds_nothing_of, record_the_drive, record_the_person, taken_back, unchanged, wiped, Fetched, Installed,
};
use crate::users::residency::{Residency, Sessions};
use crate::DeviceRuntime;
use anyhow::{anyhow, Context, Result};
use kotton_common::crypto::kdf_labels;
use kotton_crypto::OperationalRoots;
use kotton_identity::kel_store;
use kotton_identity::provisioning::{
    read_recovery_bundle, write_recovery_bundle, write_recovery_bundle_raw,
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
/// checked against it again. It reads what attempts are limited to here again, and holds the
/// passphrase to the bar that sets, refusing with nothing written where it falls short. Then,
/// in this order: the key log and recovery copy fetched are saved, where there were any; the
/// identity is rotated onto the device key the fetch made; where the recovery establishes the
/// person on the name (the device held no record of it, or a claim's record with no identity
/// behind it), every session `sessions` holds for the name ends; the roots and the device key
/// are held in memory custody; the copy sealed under the old passphrase is removed and the roots sealed under the
/// new one; the policy is recorded; the person is recorded with their DID; the store is reloaded and
/// installed in `users`, which installs under the lock its door holds; and the line's vault is
/// recorded as the person's drive. It arms nothing and stands nobody.
///
/// On a refusal it wipes what the fetch carried and takes back the node the fetch added for
/// the line, keeping it where it has been used since. Where the device held nothing of the
/// person and the refusal comes before the rotation, what the section wrote for them is
/// removed, and the refusal says the device holds nothing of them.
pub async fn install(
    runtime: &DeviceRuntime,
    users: &dyn Residency,
    sessions: &dyn Sessions,
    db: &Arc<SqlitePool>,
    mut fetched: Fetched,
) -> Result<Installed> {
    // A person this device holds nothing of: what the section writes for them before the
    // rotation is removed where it refuses there, so the device holds nothing of them again.
    let held_nothing = holds_nothing_of(runtime, &fetched.user_id);
    let mut rotated = false;
    match section(runtime, users, sessions, &mut fetched, &mut rotated).await {
        Ok(Section { did, rotation, sealed_copy_removed }) => {
            let new_key_hex = hex::encode(fetched.device_key.public_bytes());
            let nodes = std::mem::take(&mut fetched.nodes);
            let (user_id, vault) = wiped(fetched);
            // The phrase proved: the vault the person's line names is one of theirs.
            let drive_not_recorded = record_the_drive(db, &user_id, vault.as_ref()).await;
            Ok(Installed { user_id, did, new_key_hex, rotation, nodes, sealed_copy_removed, drive_not_recorded })
        }
        Err(refused) => {
            let (user_id, vault) = wiped(fetched);
            if held_nothing && !rotated {
                let theirs = runtime.base_dir().join("users").join(&user_id);
                if let Err(e) = std::fs::remove_dir_all(&theirs) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(user_id = %user_id, "a refused recovery could not remove what it wrote for a person this device held nothing of: {e}");
                    }
                }
            }
            Err(taken_back(runtime, db, &user_id, vault.as_ref(), refused).await)
        }
    }
}

/// What the local section made, for [`Installed`].
struct Section {
    did: String,
    rotation: KelEvent,
    sealed_copy_removed: bool,
}

async fn section(
    runtime: &DeviceRuntime,
    users: &dyn Residency,
    sessions: &dyn Sessions,
    fetched: &mut Fetched,
    rotated: &mut bool,
) -> Result<Section> {
    let base = runtime.base_dir();
    let user_id = fetched.user_id.as_str();
    let seed32: &[u8; 32] = &fetched.seed32;
    let unchanged = || unchanged(user_id, fetched.vault.as_ref());
    // The device's record of the name, read before anything is written: whether it holds
    // one at all, and whether one with an identity behind it. A recovery onto no record,
    // or onto a claim's record with none, establishes the person on the name.
    let record = crate::registry::load_users(&base.join("system"))?
        .users
        .into_iter()
        .find(|u| u.user_id == user_id)
        .map(|u| u.did);
    let held_a_record = record.is_some();
    let establishes = record.as_deref().is_none_or(str::is_empty);

    // What attempts are limited to here, read again, and the passphrase held to its bar
    // before anything is written: a hardware binding is changed under the person's lock.
    let limiting = kotton_identity::provisioning::attempt_limiting_for_user(runtime, user_id);
    kotton_crypto::daily_credential::assess(
        &fetched.credential,
        kotton_crypto::daily_credential::required_entropy_bits_for(limiting),
    )
    .map_err(|weak| anyhow!("{weak}; {}", unchanged()))?;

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
                return Err(anyhow!("this recovery phrase is not an authority for '{user_id}'; {}", unchanged()));
            }
            held
        }
        (Some(_), false) | (None, true) => {
            return Err(anyhow!(
                "the key history of '{user_id}' on this device changed while the recovery fetched; {}",
                unchanged()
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
    // person there is no key to keep. The rotation places the new key nowhere: it is held
    // with the other roots below, in memory custody alone, and the seal then takes them.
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
        NewKeyGoes::WithTheRoots,
    )
    .await?;
    *rotated = true;
    // Where this recovery establishes the person on the name, every session opened for the
    // name before it ends here, under the person's lock and before their keys are held, so
    // no request on one is answered for the person from here on.
    if establishes {
        sessions.end_every_session_of(user_id);
    }
    // What runs once the identity is rotated and a later step fails: where the device held
    // a record of the person, their roots are held here and a login by recovery key opens
    // the session `kotton id set-passphrase` seals them on; where it held none, nothing
    // gives a session, and recovering again is what runs.
    let rotated = |what: &str, e: anyhow::Error, roots_held: bool| {
        if held_a_record && roots_held {
            anyhow!(
                "'{user_id}' is rotated onto this device's key, and {what}: {e:#}. Their keys are held \
                 here: `kotton id set-passphrase {user_id}`, on the session a login by recovery key \
                 opens, seals them; recovering again would rotate again, a rung further up the \
                 phrase's ladder."
            )
        } else {
            anyhow!(
                "'{user_id}' is rotated onto this device's key, and {what}: {e:#}. `kotton id recover \
                 {user_id}` restores their keys under a passphrase; it rotates again, a rung further \
                 up the phrase's ladder."
            )
        }
    };
    let roots = OperationalRoots {
        master_secret: data.master_secret,
        identity_key: device_key.signing_key().to_bytes(),
        cek: data.cek,
    };
    // The roots and the device key, held now the rotation onto it is written, in memory
    // custody alone: nothing of them is written to the platform's store, whether or not
    // memory held the person before, and the seal below reads them from memory.
    kotton_identity::provisioning::hold_recovered(runtime, user_id, &roots, &device_key)
        .map_err(|e| rotated("its keys could not be held", e, false))?;
    // Re-seal the copy this device keeps: the same two data roots, and — if the
    // fetched copy was an old one that carried a signing key — without it.
    write_recovery_bundle(base, user_id, seed32, &roots.master_secret, &roots.cek)
        .map_err(|e| rotated("the copy sealed under the phrase could not be written", e, true))?;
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
    // already rotated, and what runs from there.
    let sealed_copy_removed = kotton_identity::provisioning::remove_sealed_copy(runtime, user_id)
        .and_then(|removed| {
            kotton_session::lock_policy::forget_credential(base, user_id)?;
            Ok(removed)
        })
        .map_err(|e| rotated("the copy sealed under the old passphrase could not be removed", e, true))?;
    let auto_lock_minutes = kotton_session::lock_policy::load(base, user_id)
        .map(|p| p.auto_lock_minutes)
        .map_err(|e| rotated("its lock policy could not be read", e.into(), true))?;
    // Judged and hashed before the seal, recorded after it: the order every door
    // that sets a passphrase keeps, so the record never names one this device
    // holds nothing under.
    let policy = kotton_session::lock_policy::prepare_policy(
        kotton_wire::ipc::LockMode::Passphrase,
        auto_lock_minutes,
        Some(fetched.credential.as_str()),
        limiting,
    )
    .map_err(|e| rotated("the new passphrase could not be hashed", e.into(), true))?;
    kotton_identity::provisioning::set_user_pin(runtime, user_id, &fetched.credential)
        .await
        .map_err(|e| rotated("no sealed copy is held on this device", e, true))?;
    policy.record(base, user_id).map_err(|e| {
        rotated(
            "its keys are sealed under the new passphrase, which could not be recorded",
            e.into(),
            true,
        )
    })?;

    record_the_person(runtime, user_id, &did)
        .map_err(|e| rotated("this device's record of them could not be written", e, false))?;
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
    use crate::users::residency::NoSessions;
    use kotton_identity::provisioning::{open_vault_under, VAULT_FILE};

    /// **A recovery's local section reaches no node.** With every kind of a recovery's dial
    /// held for alice, `install` returns for a device that holds her key log, and no dial came
    /// to the hold; the admissions that follow it come to the hold. A dial made other than
    /// through those points is held off by
    /// `the_local_sections_source_names_no_connection`, in `recover`'s cases.
    #[tokio::test]
    async fn a_recoverys_local_section_dials_nobody() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        let held = [rt.recovery_dials.hold(Dial::Fetch, "alice"), rt.recovery_dials.hold(Dial::Admission, "alice")];

        let installed = install(&rt, &NobodyResident, &NoSessions, &pool, fetched).await.expect("the local section returns");
        assert!(rt.recovery_dials.came("alice").is_empty(), "a dial came to the hold: {:?}", rt.recovery_dials.came("alice"));

        let admitting = admit(&rt, installed);
        tokio::pin!(admitting);
        tokio::select! {
            () = held[1].reached() => {}
            done = &mut admitting => panic!("the admissions returned without coming to the hold: {done:?}"),
        }
        held[1].release();
        let _ = admitting.await;
    }

    /// **A refused recovery on a device that held nothing of the person leaves nothing of
    /// them.** A `Fetched` for alice, carrying the key log a node served and no recovery copy,
    /// is installed on a device that holds no record and no directory of hers: the section
    /// writes the key log and is refused before the rotation, for want of a copy. Her
    /// directory is gone, the device's registry holds no record of her, and the refusal says
    /// nothing of her is left on this device.
    #[tokio::test]
    async fn a_refused_recovery_on_a_device_that_held_nothing_of_the_person_leaves_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let written = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((written, None));

        let cold_dir = tempfile::tempdir().unwrap();
        let cold = DeviceRuntime::new_with_secrets(
            cold_dir.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        assert!(holds_nothing_of(&cold, "alice"), "the premise: the device holds nothing of her");

        let refused = install(&cold, &NobodyResident, &NoSessions, &pool, fetched).await;
        let said = format!("{:#}", refused.err().expect("a recovery with no copy to open was installed"));
        assert!(said.contains("no recovery copy"), "{said}");
        assert!(!cold.base_dir().join("users").join("alice").exists(), "her directory is left: {said}");
        assert!(holds_nothing_of(&cold, "alice"), "the device holds something of her");
        assert!(said.ends_with("nothing of 'alice' is left on this device"), "{said}");
    }

    /// The copy sealed under the old passphrase made a directory with a file in it, so its
    /// removal, the first step after the rotation's, fails.
    fn the_old_copy_cannot_be_removed(rt: &DeviceRuntime) -> std::path::PathBuf {
        let copy = rt.base_dir().join("users").join("alice").join(VAULT_FILE);
        let _ = std::fs::remove_file(&copy);
        std::fs::create_dir_all(copy.join("held")).unwrap();
        copy
    }

    /// **A recovery that fails after its rotation, where the device held a record of the
    /// person, names `id set-passphrase`, and it runs.** Alice is recorded here; her old copy
    /// cannot be removed, so the section fails after the rotation. The refusal says she is
    /// rotated and names `kotton id set-passphrase`, not a second recovery. Her roots are
    /// held, so a login by recovery key is open for her, and the seal `set-passphrase` makes
    /// then succeeds.
    #[tokio::test]
    async fn a_recovery_failing_after_its_rotation_where_a_record_was_held_names_set_passphrase() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        let copy = the_old_copy_cannot_be_removed(&rt);

        let e = install(&rt, &NobodyResident, &NoSessions, &pool, fetched).await.err().expect("installed with a copy it could not remove");
        let said = format!("{e:#}");
        assert!(said.contains("is rotated onto this device's key"), "{said}");
        assert!(said.contains("`kotton id set-passphrase alice`"), "{said}");
        assert!(!said.contains("`kotton id recover alice`"), "{said}");

        std::fs::remove_dir_all(&copy).unwrap();
        assert!(
            kotton_identity::provisioning::resolve_master_secret(rt.secrets(), "alice").unwrap().is_some(),
            "her roots are not held, so no login by recovery key opens a session for her"
        );
        kotton_identity::provisioning::set_user_pin(&rt, "alice", NEW_PASSPHRASE).await.expect("set-passphrase's seal");
        assert!(open_vault_under(&rt, "alice", NEW_PASSPHRASE).is_ok(), "the copy set-passphrase sealed does not open");
    }

    /// **A recovery that fails after its rotation, on a device that held no record of the
    /// person, names `id recover`, and it runs.** A device that holds nothing of alice is
    /// handed her key log and recovery copy; her old copy's place cannot be cleared, so the
    /// section fails after the rotation. The refusal says she is rotated and names `kotton id
    /// recover`, not `set-passphrase`, which no session runs on here. Cleared, a second
    /// recovery installs.
    #[tokio::test]
    async fn a_recovery_failing_after_its_rotation_where_no_record_was_held_names_recover() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let chain = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let bundle = std::fs::read_to_string(kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice")).unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((chain, Some(zeroize::Zeroizing::new(bundle))));

        let cold_dir = tempfile::tempdir().unwrap();
        let cold = DeviceRuntime::new_with_secrets(
            cold_dir.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let copy = the_old_copy_cannot_be_removed(&cold);

        let e = install(&cold, &NobodyResident, &NoSessions, &pool, fetched).await.err().expect("installed with a copy it could not remove");
        let said = format!("{e:#}");
        assert!(said.contains("is rotated onto this device's key"), "{said}");
        assert!(said.contains("`kotton id recover alice`"), "{said}");
        assert!(!said.contains("set-passphrase"), "{said}");

        std::fs::remove_dir_all(&copy).unwrap();
        let again = fetch(&cold, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.expect("the second fetch");
        install(&cold, &NobodyResident, &NoSessions, &pool, again).await.expect("the second recovery installs");
        assert!(open_vault_under(&cold, "alice", NEW_PASSPHRASE).is_ok(), "the second recovery's copy does not open");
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

        let refused = install(&rt, &NobodyResident, &NoSessions, &pool, fetched).await;
        let e = refused.err().expect("a key log that appeared while the recovery fetched was installed over");
        let said = format!("{e:#}");
        let unchanged = "nothing of 'alice''s keys or key history was changed";
        assert!(said.contains("changed while the recovery fetched") && said.contains(unchanged), "{said}");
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

            let e = install(&rt, &NobodyResident, &NoSessions, &pool, fetched).await.err().expect("the local section installed");
            let unchanged = "nothing of 'alice''s keys or key history was changed";
            assert!(format!("{e:#}").contains(said) && format!("{e:#}").contains(unchanged), "{case}: {e:#}");
            assert_eq!(rt.device_public_key("alice").map(|k| *k.as_bytes()), read_before, "{case}: another device key reads for her");
            assert!(rows(&pool).await.is_empty(), "{case}: the node the line added was left");
        }
    }

    /// **A node one recovery added and another has since recorded a drive through is kept.**
    /// Two recoveries of alice fetch on one device: the first adds the line's vault, the second
    /// finds it at the line's address. The second is installed, recording the drive through
    /// that row, and admitted. The first is then refused at its install, and says the node is
    /// kept: the row and the drive stand.
    #[tokio::test]
    async fn a_node_another_recovery_recorded_a_drive_through_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let line = line_of(key(9), ADDR);
        let mut first = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line).await.unwrap();
        let second = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line).await.unwrap();
        // The first fetched a key log, as on a device that held none of hers when it began.
        first.material = Some((kel_store::load_chain(rt.base_dir(), "alice").unwrap(), None));

        let installed = install(&rt, &NobodyResident, &NoSessions, &pool, second).await.expect("the second installs");
        let done = admit(&rt, installed).await;
        assert_eq!(done.drive_not_recorded, None, "the premise: the second recorded the drive");

        let e = install(&rt, &NobodyResident, &NoSessions, &pool, first).await.err().expect("the first installed over the second");
        assert!(format!("{e:#}").contains("is kept"), "the refusal does not say the node is kept: {e:#}");
        let left = rows(&pool).await;
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].public_key, key(9));
        let drives = kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap();
        assert_eq!(drives.len(), 1, "{drives:?}");
        assert_eq!(drives[0].node.device_did, left[0].device_did, "the drive is no longer reached through the row");
    }

    /// **A refusal says what the request left changed.** A row alice paired under the line's
    /// key at another address is re-addressed by her recovery's fetch; the recovery is then
    /// refused at its install and by `withdraw`, and each says that nothing of her keys or key
    /// history was changed and that the vault is now at the line's address.
    #[tokio::test]
    async fn a_refusal_after_a_re_address_says_the_vault_is_at_the_lines_address() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        kotton_peer::daemon::nodes::peer_add(
            &pool,
            &rt.node_set(),
            "alice".into(),
            "home".into(),
            kotton_crypto::DidKeyMethod::from_public_key_bytes(&key(9)).unwrap().to_string(),
            hex::encode(key(9)),
            "127.0.0.1:7000".parse().unwrap(),
        )
        .await
        .unwrap();
        let said = "nothing of 'alice''s keys or key history was changed, and the vault 'home' is now at the line's address";

        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((kel_store::load_chain(rt.base_dir(), "alice").unwrap(), None));
        let e = install(&rt, &NobodyResident, &NoSessions, &pool, fetched).await.err().expect("installed over a key log");
        assert!(format!("{e:#}").contains(said), "{e:#}");

        // Back where she paired it, for the second request to re-address it again.
        let home = "127.0.0.1:7000".parse().unwrap();
        kotton_peer::daemon::nodes::peer_readdress(&pool, &rt.node_set(), "alice", &key(9), home).await.unwrap();
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        assert_eq!(crate::users::recover::withdraw(&rt, &pool, fetched).await, said);
        let left = rows(&pool).await;
        assert_eq!((left.len(), left[0].addresses[0]), (1, ADDR.parse().unwrap()), "{left:?}");
    }
}
