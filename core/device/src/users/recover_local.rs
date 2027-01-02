// SPDX-License-Identifier: AGPL-3.0-or-later
//! A recovery's local section ([`install`]): the second of its three calls
//! (`crate::users::recover`), the one its door makes under the person's lock. It is handed
//! no connection and makes none: it reads, writes and installs on this device alone, and
//! trusts nothing the fetch read of the person's key log.

use crate::users::commands::{
    key_being_retired, phrase_holds_authority, rotate_identity_to_key, would_recover, NewKeyGoes, Rotation,
};
use crate::users::recover::{
    holds_nothing_of, longer_of, record_the_drive, record_the_person, taken_back, unchanged, wiped, Fetched, Installed,
};
use crate::users::residency::{Claims, Residency, Sessions};
use crate::DeviceRuntime;
use anyhow::{anyhow, Context, Result};
use kotton_common::crypto::kdf_labels;
use kotton_crypto::OperationalRoots;
use kotton_identity::kel_store;
use kotton_identity::provisioning::{
    keep_delivered_recovery_copies, open_recovery_bundle, own_copies_to_hand, read_recovery_bundle,
    write_recovery_bundle_after_a_rotation, write_recovery_bundle_raw, MadeAt,
};
use kotton_wire::handshake::AskReply;
use kotton_wire::kel::{Authorization, KelEvent};
use sqlx::SqlitePool;
use std::sync::Arc;

/// The second of a recovery's three calls: steps 3 and 4 of the recovery's module doc, on
/// this device alone, from what [`crate::users::recover::fetch`] carried.
///
/// It reads the person's key log again. Where the fetch found none and the device holds one
/// now, or found one and the device holds none now, the recovery is refused there, with
/// nothing the person's lock orders written by it. Where the device holds one, the words are
/// checked against it again. Where the fetch carries a log and a copy for a device that holds
/// a log, the longer of the two logs is taken where one is the other's beginning and the
/// recovery is refused where they part; the words are proved in it, the copy opened and the
/// rotation tried before anything is written. The copy opened is the one the device keeps, or the
/// one served where the words open none here; there the recovery is refused where the vault lacks
/// more events than one connection carries to it with the rotation. The log is then kept, and,
/// once the rotation is written, the copies fetched where the words open one, beside what the
/// device has. It reads what attempts are limited to here again, and holds the
/// passphrase to the bar that sets, refusing with nothing written where it falls short. Then,
/// in this order: where the device holds no key log of the name, a claim of it is removed,
/// or, where it holds no record of the name, every row it keeps under the name but the line's
/// is swept and that row's posture and relay cleared; the key log and recovery copy fetched
/// are saved, where there were any; the
/// identity is rotated onto the device key the fetch made; every session `sessions` holds for
/// the name ends; the roots and the device key
/// are held in memory custody; the recovery copy is written anew under the words used, beside
/// the copies under words the key log still answers and no others; the copy sealed under the
/// old passphrase is removed and the roots sealed under the
/// new one; the policy is recorded; the person is recorded with their DID; the key this
/// device had for them is recorded as removed; the store is reloaded and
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
    claims: &dyn Claims,
    db: &Arc<SqlitePool>,
    mut fetched: Fetched,
) -> Result<Installed> {
    // A person this device holds nothing of: what the section writes for them before the
    // rotation is removed where it refuses there, so the device holds nothing of them again.
    // Read again by the section once it has removed a claim of the name.
    let mut held_nothing = holds_nothing_of(runtime, &fetched.user_id);
    let mut rotated = false;
    let alone = fetched.material.is_none();
    match section(runtime, users, sessions, claims, db, &mut fetched, &mut held_nothing, &mut rotated).await {
        Ok(Section { did, rotation, sealed_copy_removed, words_retired, first_drive }) => {
            let new_key_hex = hex::encode(fetched.device_key.public_bytes());
            let nodes = std::mem::take(&mut fetched.nodes);
            let (user_id, vault) = wiped(fetched);
            // The phrase proved: the vault the person's line names is one of theirs.
            let drive_not_recorded = record_the_drive(db, &user_id, vault.as_ref()).await;
            if vault.is_some() {
                if let Err(e) = super::added::mark_recovered(runtime, db, &user_id, kotton_schemas::FIRST_DRIVE_ID).await {
                    tracing::warn!(user_id = %user_id, "a recovery could not keep that it is to ask how this device holds the drive: {e}");
                }
            }
            // The copy the section wrote, read under the lock it was written under, for the
            // admissions to hand to each node that keeps one.
            let identity = kotton_identity::identity_signing_key_for(&user_id, runtime.secrets());
            let copy = own_copies_to_hand(runtime.base_dir(), &user_id, identity.as_ref()).unwrap_or_else(|e| {
                tracing::warn!(user_id = %user_id, "the recovery copy could not be read to hand on: {e:#}");
                None
            });
            let vault_key = vault.as_ref().map(|v| *v.key());
            Ok(Installed { user_id, did, new_key_hex, rotation, vault_key, copy, nodes, sealed_copy_removed, words_retired, alone, drive_not_recorded, first_drive })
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
    words_retired: u32,
    first_drive: Option<kotton_wire::ipc::FirstDrive>,
}

#[allow(clippy::too_many_arguments)]
async fn section(
    runtime: &DeviceRuntime,
    users: &dyn Residency,
    sessions: &dyn Sessions,
    claims: &dyn Claims,
    db: &Arc<SqlitePool>,
    fetched: &mut Fetched,
    held_nothing: &mut bool,
    rotated: &mut bool,
) -> Result<Section> {
    let base = runtime.base_dir();
    let user_id = fetched.user_id.as_str();
    let seed32: &[u8; 32] = &fetched.seed32;
    let line_key = fetched.vault.as_ref().map(|v| *v.key());
    let unchanged = || unchanged(user_id, fetched.vault.as_ref());
    // The device's record of the name, read before anything is written: whether it holds one,
    // and whether it is a claim's, a record with no identity behind it.
    let record = crate::registry::load_users(&base.join("system"))?
        .users
        .into_iter()
        .find(|u| u.user_id == user_id)
        .map(|u| u.did);
    // A folder this version does not open is said to be so in the store's own words, and
    // nothing in it is written: no key history, no copy and no key.
    if record.is_some() {
        kotton_store::runtime::load_config_to_open(&base.join("users").join(user_id))?;
    }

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
    // The data roots, where the copy was opened before it was written.
    // The copies served beside a held log wait there for the rotation.
    let (mut opened, mut served_copies) = (None, None);
    let mut chain = match (fetched.material.take(), held.is_empty()) {
        // Beside the log held: what the words, the log and the copy served can be refused for is
        // asked before the first write, which extends the log. The copies served are kept after
        // the rotation, so a stop before it leaves none here and the vault is asked again.
        (Some((served, bundle)), false) if fetched.beside_a_held_log => {
            let longer = longer_of(&held, &served).ok_or_else(|| {
                anyhow!(
                    "the key history the vault serves for '{user_id}' and the one this device holds part, so \
                     neither was taken; {}",
                    unchanged()
                )
            })?;
            if !phrase_holds_authority(longer, seed32) {
                return Err(anyhow!("this recovery phrase is not an authority for '{user_id}'; {}", unchanged()));
            }
            // The copy opened is the one kept here, and the one served where that does not open.
            let here = read_recovery_bundle(base, user_id, seed32).unwrap_or(None);
            let opens_here = here.is_some();
            let served_opens = match &bundle {
                Some(bundle) => open_recovery_bundle(bundle, seed32).map_err(|e| anyhow!("the recovery copy served does not open: {e:#}")),
                None => Err(anyhow!("no recovery copy of '{user_id}' was served")),
            };
            opened = match (here, served_opens) {
                (here, Ok(Some(roots))) => {
                    served_copies = bundle;
                    here.or(Some(roots))
                }
                (Some(roots), _) => Some(roots),
                (None, Ok(None)) => {
                    return Err(anyhow!("no recovery copy of '{user_id}' served opens under these words; {}", unchanged()))
                }
                (None, Err(e)) => return Err(anyhow!("{e:#}; {}", unchanged())),
            };
            let trial = would_recover(longer, seed32)
                .map_err(|e| anyhow!("these words would not recover '{user_id}' ({e:#}); {}", unchanged()))?;
            let not_seen = &longer[served.len()..];
            // A copy kept here recovers this device whether or not the vault can take it now.
            if !opens_here && !not_seen.is_empty() && !one_connection_carries(not_seen, trial) {
                return Err(anyhow!(
                    "this device holds {} events of '{user_id}''s key history that the vault the line names has \
                     not seen, more than one connection carries to it, so the vault could not take this \
                     recovery; {}",
                    not_seen.len(),
                    unchanged()
                ));
            }
            kel_store::write_whole(base, user_id, longer)?
        }
        (Some((fetched_log, bundle)), true) if !fetched.beside_a_held_log => {
            // The words, proved here against the key log carried, by the section itself and
            // before anything is written or removed: words that prove nothing change nothing.
            if !phrase_holds_authority(&fetched_log, seed32) {
                return Err(anyhow!("this recovery phrase is not an authority for '{user_id}'; {}", unchanged()));
            }
            // A claim of the name: a record with no identity behind it, where the device holds
            // no key log of the name (read above) and keeps nothing of it. It is removed now,
            // under this lock, by the host's removal of a person, before anything is written,
            // so the recovery begins from a device that holds nothing of the name.
            let claimed = record.as_deref().is_some_and(str::is_empty)
                && kotton_identity::provisioning::nothing_kept(runtime, user_id);
            if claimed {
                claims
                    .remove_claim(user_id, line_key.as_ref())
                    .await
                    .map_err(|e| anyhow!("the claim of '{user_id}' on this device could not be removed ({e}); {}", unchanged()))?;
                *held_nothing = holds_nothing_of(runtime, user_id);
            } else if record.is_none() {
                // A name the device holds no record of, claimed or not: every row it keeps
                // under the name is swept, as a claim's removal sweeps them, but the row
                // under the line's key, whose posture and relay are cleared. The fetch read
                // that row clear of both; the machine's database now says the same. Where a
                // claim's removal took its record and then failed to sweep, this is the sweep
                // run again: a recovery onto the name always runs it.
                super::added::forget(runtime, user_id);
                kotton_peer::daemon::db::remove_every_row_of(db, user_id, line_key.as_ref())
                    .await
                    .map_err(|e| anyhow!("the rows this device keeps under '{user_id}' could not be removed ({e}); {}", unchanged()))?;
            }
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
        (Some(_), _) | (None, true) => {
            return Err(anyhow!(
                "the key history of '{user_id}' on this device changed while the recovery fetched; {}",
                unchanged()
            ));
        }
    };
    let did = chain[0].aid.to_string();
    // Whether the device holds a record of the name now, a claim's removed.
    let held_a_record =
        crate::registry::load_users(&base.join("system"))?.users.iter().any(|u| u.user_id == user_id);

    // 3. The data roots, out of the copy the phrase opens. Only those: the copy
    // holds no signing key, and step 4 makes one by rotation.
    let read = match opened {
        Some(data) => Some(data),
        None => read_recovery_bundle(base, user_id, seed32)?,
    };
    let data = read.ok_or_else(|| {
        anyhow!(
            "'{user_id}' has no recovery copy on this device that these words open, so the phrase \
             can prove the identity but not open the data"
        )
    })?;

    // 4. Rotate onto the person's device key on this device. From here the identity signs
    // with the same key this device presents for them to every peer. The key it retires
    // is read here, once, and handed to the rotation, which keeps it sealed to the new
    // key: a read that cannot answer refuses, and where the store answers none for the
    // person there is no key to keep. The rotation places the new key nowhere: it is held
    // with the other roots below, in memory custody alone, and the seal then takes them.
    let device_key = Arc::clone(&fetched.device_key);
    let former = runtime.device_public_key(user_id);
    let retiring = runtime.secrets().get_secret(&kdf_labels::identity_signing_key(user_id));
    let retiring = retiring.map_err(|e| anyhow!("read the identity key being retired: {e}"))?.map(zeroize::Zeroizing::new);
    let retiring = retiring.as_deref().map(|text| key_being_retired(text)).transpose()?;
    let Rotation { event: rotation, words_retired } = rotate_identity_to_key(
        base,
        user_id,
        &fetched.recovery_key,
        device_key.signing_key(),
        retiring.as_ref(),
        NewKeyGoes::WithTheRoots,
    )
    .await?;
    *rotated = true;
    // Every session opened for the name before this recovery ends here, under the person's
    // lock and before their keys are held: a session a claim opened, and one opened under the
    // passphrase this recovery replaces. A request on one that waited for the lock is refused
    // when it is given (the host reads its session again), so none is answered for the person.
    sessions.end_every_session_of(user_id).await;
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
    // custody alone, whether or not memory held the person before, and the seal below reads them from memory.
    kotton_identity::provisioning::hold_until_sealed(runtime, user_id, &roots, &device_key)
        .map_err(|e| rotated("its keys could not be held", e, false))?;
    // The copies this device keeps from here: the same two data roots, sealed under the words
    // used, beside those under words the log answers with the rotation in it. A stop before
    // this leaves the file as it stood, whose copy under the same words opens.
    if let Some(bundle) = served_copies {
        keep_delivered_recovery_copies(base, user_id, &bundle)
            .map_err(|e| rotated("the recovery copies served could not be kept", e, true))?;
    }
    chain.push(rotation.clone());
    let in_force = kotton_crypto::kel_verify::claimable_authorities(&chain);
    let made = MadeAt { identity: device_key.signing_key(), event: &rotation };
    write_recovery_bundle_after_a_rotation(base, user_id, seed32, &roots.master_secret, &roots.cek, &made, &in_force)
        .map_err(|e| rotated("the copy sealed under the phrase could not be written", e, true))?;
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
    // The key it replaces is recorded as removed before the store under the new one is installed.
    // Where that is not written, the entry's removal below stands alone, and the next projection
    // of the set after it finds no entry under that key.
    if let Some(former) = &former {
        if let Err(e) = kotton_peer::daemon::db::record_removed(db, user_id, former.as_bytes()).await {
            tracing::warn!(user_id, "this device's former key was not recorded as removed: {e}");
        }
    }
    // Reloaded with its keys and installed as one act of the host's, under the person's
    // lock, which a recovery's door holds across this section and lends to it.
    let crate::users::residency::Arrived { store, first_drive } = users
        .reload_and_install(runtime, user_id, Box::new(|| Ok(())))
        .await
        .context("reopen the user's store with its keys")?;
    // This device is named by the key made here from now on, and by its former one no more.
    if let Some(former) = former {
        let former = kotton_crypto::DidKeyMethod::from_public_key(&former).to_string();
        crate::users::own_entry::remove_former(&store, &former).await;
    }

    Ok(Section { did, rotation, sealed_copy_removed, words_retired, first_drive })
}

/// Whether one connection carries `not_seen` and a recovery's rotation after them to a node, as
/// the transport measures it: [`AskReply::latest_of`] takes them all. `trial` is a rotation of
/// the same log by the same words onto another key; the real one differs in that key and in its
/// signature, whose bytes are as long in an event's JSON as they are large, so each is measured
/// at its longest.
fn one_connection_carries(not_seen: &[KelEvent], mut trial: KelEvent) -> bool {
    trial.key_state.group_key = [u8::MAX; 32];
    if let Authorization::Mnemonic { sig, .. } = &mut trial.authorization {
        sig.fill(u8::MAX);
    }
    let offered: Result<Vec<_>, _> = not_seen.iter().chain([&trial]).map(serde_json::to_vec).collect();
    offered.is_ok_and(|all| matches!(AskReply::latest_of(&all), AskReply::Events(taken) if taken.len() == all.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::recover::dial_holds::Dial;
    use crate::users::recover::tests::{
        a_device_that_kept_its_sealed_copy, agent_db, key, line_of, rows, NobodyResident, ADDR, NEW_PASSPHRASE,
    };
    use crate::users::recover::{admit, fetch};
    use crate::users::residency::{NoClaims, NoSessions};
    use kotton_identity::provisioning::{open_vault_under, read_recovery_bundle_raw, VAULT_FILE};
    use kotton_store::runtime::user::UserStore;

    /// **A recovery's local section reaches no node.** With every kind of a recovery's dial
    /// held for alice once her fetch is done, `install` returns for a device that holds her key
    /// log, and no dial came to the hold; the admissions that follow it come to the hold. A dial
    /// made other than through those points is held off by
    /// `the_local_sections_source_names_no_connection`, in `recover`'s cases.
    #[tokio::test]
    async fn a_recoverys_local_section_dials_nobody() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        let asked = rt.recovery_dials.came("alice").len();
        let held = [rt.recovery_dials.hold(Dial::Fetch, "alice"), rt.recovery_dials.hold(Dial::Admission, "alice")];

        let installed = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.expect("the local section returns");
        assert_eq!(rt.recovery_dials.came("alice").len(), asked, "a dial came to the hold: {:?}", rt.recovery_dials.came("alice"));

        let admitting = admit(&rt, installed);
        tokio::pin!(admitting);
        tokio::select! {
            () = held[1].reached() => {}
            done = &mut admitting => panic!("the admissions returned without coming to the hold: {done:?}"),
        }
        held[1].release();
        let _ = admitting.await;
    }

    /// A host that projects the set into the person's rows as it installs the store.
    struct ProjectsAsItInstalls<'a>(&'a Arc<SqlitePool>);

    #[async_trait::async_trait]
    impl Residency for ProjectsAsItInstalls<'_> {
        async fn install(&self, _: &str, _: Arc<UserStore>) -> std::io::Result<()> {
            Ok(())
        }
        async fn reload_and_install(
            &self,
            runtime: &DeviceRuntime,
            user_id: &str,
            first: crate::users::residency::First<'_>,
        ) -> std::io::Result<crate::users::residency::Arrived> {
            let arrived = NobodyResident.reload_and_install(runtime, user_id, first).await?;
            let store = arrived.store.as_ref();
            kotton_peer::daemon::nodes::project_membership_into_allowlist(store, self.0, &Default::default(), user_id).await;
            Ok(arrived)
        }
        fn get(&self, _: &str) -> Option<Arc<UserStore>> {
            None
        }
    }

    /// **A recovery records the key it replaces as removed before its store is installed.**
    /// Alice's set names this device under that key, and is projected into her rows as her store
    /// is installed: the key is among those removed by then, the one row under her name is the
    /// line's vault, and her set names the key no more.
    #[tokio::test]
    async fn a_recovery_records_the_key_it_replaces_as_removed_before_its_store_is_installed() {
        use crate::users::DeviceUsers as _;
        use kotton_peer::membership::Membership as _;
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let former = rt.device_did_of("alice").expect("the premise: her device key is held");
        let store = rt.reload_user_runtime("alice").await.unwrap();
        crate::users::own_entry::write_where_missing(&rt, &store, &pool, "alice").await;
        let named = |found: Vec<kotton_peer::membership::Found>| found.iter().any(|f| f.member.did == former);
        assert!(named(store.list_found().await.unwrap()), "the premise: her set names this device");
        drop(store);

        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        install(&rt, &ProjectsAsItInstalls(&pool), &NoSessions, &NoClaims, &pool, fetched).await.map(drop).expect("the recovery installs");
        assert_ne!(rt.device_did_of("alice").as_ref(), Some(&former), "the premise: her device key is another");
        let paired: Vec<_> = rows(&pool).await.into_iter().map(|n| n.public_key).collect();
        assert_eq!(paired, [key(9)], "the rows under her name");
        assert!(!named(rt.reload_user_runtime("alice").await.unwrap().list_found().await.unwrap()), "her set names the former key");
    }

    /// **A recovery asks no store for a key of the person's**: alice's identity is recovered
    /// onto a device that held nothing of her, its custody as `kuserd` has it, over a store
    /// that keeps every read and write asked of it. None is of a label but the device's own,
    /// her keys are held, and after a restart her new passphrase opens them.
    #[tokio::test]
    async fn a_recovery_asks_no_store_for_a_persons_key() {
        use crate::users::asked_store::{a_persons_device, AskedStore};
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let log = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let copy = read_recovery_bundle_raw(rt.base_dir(), "alice").unwrap().unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((log, Some(zeroize::Zeroizing::new(copy))));

        let cold_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AskedStore::default());
        let cold = a_persons_device(cold_dir.path(), &store).await;
        install(&cold, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.map(drop).expect("the recovery installs");
        assert_eq!(store.asked_of_a_persons(), []);
        assert!(kotton_identity::provisioning::read_device_key(&cold, "alice").unwrap().is_some(), "her device key is held");
        drop(cold);

        let cold = a_persons_device(cold_dir.path(), &store).await;
        kotton_identity::provisioning::unlock_with_pin(&cold, "alice", NEW_PASSPHRASE).await.unwrap();
        assert!(cold.secrets().get_secret(&kdf_labels::identity_signing_key("alice")).unwrap().is_some());
        assert_eq!(store.asked_of_a_persons(), []);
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

        let refused = install(&cold, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await;
        let said = format!("{:#}", refused.err().expect("a recovery with no copy to open was installed"));
        assert!(said.contains("no recovery copy"), "{said}");
        assert!(!cold.base_dir().join("users").join("alice").exists(), "her directory is left: {said}");
        assert!(holds_nothing_of(&cold, "alice"), "the device holds something of her");
        assert!(said.ends_with("nothing of 'alice' is left on this device"), "{said}");
    }

    /// **A recovery onto a folder an earlier version made changes nothing** and answers the
    /// store's words alone: alice's folder and the device's registry are byte for byte as
    /// they were, with words that would have recovered her, whether the device holds her key
    /// log or is handed one.
    #[tokio::test]
    async fn a_recovery_onto_an_earlier_versions_folder_changes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let (theirs, registry) = (temp.path().join("users/alice"), temp.path().join("system/users.json"));
        let marked = std::fs::read_to_string(theirs.join("config.toml")).unwrap();
        assert!(marked.contains("layout = 3\n"), "the premise: {marked}");
        std::fs::write(theirs.join("config.toml"), marked.replacen("layout = 3\n", "", 1)).unwrap();
        let log = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let copy = read_recovery_bundle_raw(rt.base_dir(), "alice").unwrap().unwrap();

        for handed in [false, true] {
            let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
            if handed {
                fetched.material = Some((log.clone(), Some(zeroize::Zeroizing::new(copy.clone()))));
                fetched.beside_a_held_log = true;
            }
            let before = (every_file(&theirs), std::fs::read(&registry).unwrap());
            let refused = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await;
            let refused = refused.err().expect("a recovery onto a folder without the mark was installed");
            assert_eq!(format!("{refused:#}"), kotton_store::runtime::EarlierLayout.to_string());
            assert!((every_file(&theirs), std::fs::read(&registry).unwrap()) == before, "the recovery changed her folder");
        }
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

        let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.err().expect("installed with a copy it could not remove");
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

        let e = install(&cold, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.err().expect("installed with a copy it could not remove");
        let said = format!("{e:#}");
        assert!(said.contains("is rotated onto this device's key"), "{said}");
        assert!(said.contains("`kotton id recover alice`"), "{said}");
        assert!(!said.contains("set-passphrase"), "{said}");

        std::fs::remove_dir_all(&copy).unwrap();
        let again = fetch(&cold, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.expect("the second fetch");
        install(&cold, &NobodyResident, &NoSessions, &NoClaims, &pool, again).await.expect("the second recovery installs");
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

        let refused = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await;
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

            let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.err().expect("the local section installed");
            let unchanged = "nothing of 'alice''s keys or key history was changed";
            assert!(format!("{e:#}").contains(said) && format!("{e:#}").contains(unchanged), "{case}: {e:#}");
            assert_eq!(rt.device_public_key("alice").map(|k| *k.as_bytes()), read_before, "{case}: another device key reads for her");
            assert!(rows(&pool).await.is_empty(), "{case}: the node the line added was left");
        }
    }

    /// **What was fetched beside a held key log is held to that log again, under the lock.** On a
    /// device that holds alice's log and no recovery copy: a log that parts from hers, a longer
    /// log with a copy the words do not open, a log with no copy, and words the longer log does
    /// not commit are each refused, saying nothing was changed, with her log, her sealed copy and
    /// the registry byte for byte as they were and no copy written. An older log is served
    /// next, with a copy that opens: her longer log stands under the one rotation, and the
    /// events the older was without are carried to the admissions with it. A longer log is
    /// served last and is the one rotated.
    #[tokio::test]
    async fn a_log_fetched_beside_a_held_one_is_taken_only_where_one_begins_the_other() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, first) = a_device_that_kept_its_sealed_copy(&temp).await;
        let base = rt.base_dir();
        let load = || kel_store::load_chain(base, "alice").unwrap();
        let bundle = || Some(zeroize::Zeroizing::new(read_recovery_bundle_raw(base, "alice").unwrap().expect("a copy")));
        let made = |phrase: &str| kotton_crypto::try_mnemonic_to_seed32(phrase).unwrap();
        let (one, first_alone) = (load(), bundle());
        let parted_words = crate::users::commands::add_recovery_phrase(base, rt.secrets(), "alice").await.unwrap();
        let (parted, parted_copies) = (load(), bundle());
        kel_store::save_chain(base, "alice", &one).unwrap();
        let second = crate::users::commands::add_recovery_phrase(base, rt.secrets(), "alice").await.unwrap();
        let (two, both) = (load(), bundle());
        assert!(phrase_holds_authority(&two, &made(&second)) && !phrase_holds_authority(&two, &made(&parted_words)));

        let recovery = kotton_identity::provisioning::recovery_bundle_path(base, "alice");
        let dir = base.join("users").join("alice");
        let files = [dir.join("identity").join("kel.json"), dir.join(VAULT_FILE), base.join("system").join("users.json")];
        let read = || files.iter().map(|f| std::fs::read(f).unwrap()).collect::<Vec<_>>();
        let pool = agent_db().await;
        let line = line_of(key(9), ADDR);
        // The fetch runs on the device as it holds a copy, and what a node served is put in its
        // place, as a fetch on a device with none carries it.
        let stand = |held: &[KelEvent]| {
            kel_store::save_chain(base, "alice", held).unwrap();
            std::fs::write(&recovery, both.as_ref().unwrap().as_bytes()).unwrap();
        };
        for (case, held, words, served, copy, says) in [
            ("the logs part", &two, &first, &parted, &parted_copies, "part, so neither was taken"),
            ("the copy is another's", &two, &second, &two, &first_alone, "opens under these words"),
            ("no copy", &one, &first, &two, &None, "no recovery copy"),
        ] {
            stand(held);
            let mut fetched = fetch(&rt, &pool, "alice", words, NEW_PASSPHRASE, &line).await.unwrap();
            std::fs::remove_file(&recovery).unwrap();
            (fetched.material, fetched.beside_a_held_log) = (Some((served.clone(), copy.clone())), true);
            let before = read();
            let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.err().expect(case);
            let said = format!("{e:#}");
            assert!(said.contains(says) && said.contains("nothing of 'alice''s keys or key history was changed"), "{case}: {said}");
            assert!(read() == before && !recovery.exists(), "{case}: a file changed");
        }

        // The longer log retired the words: they are no authority in it, whatever is served.
        let seed = made(&first);
        let onto = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let rotation = kotton_crypto::kel_verify::rotation_by_phrase(&two, &seed, &onto, 0).unwrap();
        stand(&two);
        let mut fetched = fetch(&rt, &pool, "alice", &second, NEW_PASSPHRASE, &line).await.unwrap();
        std::fs::remove_file(&recovery).unwrap();
        (fetched.material, fetched.beside_a_held_log) = (Some((two.clone(), both.clone())), true);
        kel_store::save_chain(base, "alice", &[&two[..], &[rotation]].concat()).unwrap();
        let before = read();
        let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.err().expect("retired words");
        assert!(format!("{e:#}").contains("not an authority"), "{e:#}");
        assert!(read() == before && !recovery.exists(), "retired words: a file changed");

        for (case, held, served, copy) in [("an older log", &two, &one, &first_alone), ("a longer log", &one, &two, &both)] {
            stand(held);
            let mut fetched = fetch(&rt, &pool, "alice", &first, NEW_PASSPHRASE, &line).await.unwrap();
            std::fs::remove_file(&recovery).unwrap();
            (fetched.material, fetched.beside_a_held_log) = (Some((served.clone(), copy.clone())), true);
            let installed = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.expect(case);
            assert_eq!(load(), [&two[..], std::slice::from_ref(&installed.rotation)].concat(), "{case}");
            assert!(read_recovery_bundle(base, "alice", &seed).unwrap().is_some(), "{case}: no copy opens after");
        }
    }

    /// `event`, signed by `sk`.
    fn signed_by(sk: &ed25519_dalek::SigningKey, mut event: KelEvent) -> KelEvent {
        use ed25519_dalek::Signer as _;
        let sig = sk.sign(event.canonical().as_bytes()).to_bytes().to_vec();
        event.authorization = Authorization::Quorum { sig };
        event
    }

    /// **A recovery the vault could not take is refused before the first write.** A device holds
    /// events the vault has not seen: 63 small ones, which with the rotation are as many as one
    /// connection carries, and 64; and as many large ones as its bytes hold, and one more. Where
    /// one connection carries them the recovery installs, and what is offered is all carried.
    /// Where it does not, the refusal counts them and says nothing was changed, and the log, the
    /// sealed copy and the registry are byte for byte as they were with no copy written. The
    /// same words and the same material then install on a machine that holds nothing, and on this
    /// one where it keeps a copy they open.
    #[tokio::test]
    async fn a_recovery_whose_events_one_connection_does_not_carry_is_refused() {
        use kotton_crypto::kel_verify::{build_add_recovery, digest, kel_recovery_pubkey, tip_set};
        use kotton_wire::kel::EventKind;
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let base = rt.base_dir();
        let (served, copies) = (kel_store::load_chain(base, "alice").unwrap(), read_recovery_bundle_raw(base, "alice").unwrap().unwrap());
        let sk = rt.secrets().get_secret(&kdf_labels::identity_signing_key("alice")).unwrap().unwrap();
        let sk = key_being_retired(&sk).unwrap();
        // One event more, of each size: an interaction, which carries no set, and a set of words
        // added, which carries every member there is.
        let small = |log: &[KelEvent]| {
            let prev = log.last().unwrap();
            let after = KelEvent {
                seq: prev.seq + 1,
                prev_event_digest: Some(digest(prev)),
                kind: EventKind::Interaction,
                recovery_set: vec![],
                contest_window: None,
                ..prev.clone()
            };
            signed_by(&sk, after)
        };
        let large = |log: &[KelEvent]| {
            let mut set = tip_set(log).unwrap().to_vec();
            set.extend((0..4u8).map(|n| kel_recovery_pubkey(&[log.len() as u8 * 4 + n; 32])));
            build_add_recovery(log.last().unwrap(), &set, &sk)
        };
        let grown = |n: usize, next: &dyn Fn(&[KelEvent]) -> KelEvent| {
            let mut log = served.clone();
            for _ in 0..n {
                log.push(next(&log));
            }
            log
        };
        let seed = kotton_crypto::try_mnemonic_to_seed32(&phrase).unwrap();
        // Measured here by the sum the handshake's frame holds, with a rotation as it is made.
        let bytes = |log: &[KelEvent]| {
            let rotation = would_recover(log, &seed).unwrap();
            let events = log[served.len()..].iter().chain([&rotation]);
            1 + events.map(|e| 2 + serde_json::to_vec(e).unwrap().len()).sum::<usize>()
        };
        let frame = kotton_wire::handshake::MAX_FRAME_PLAINTEXT;
        let fits = (1..64).take_while(|n| bytes(&grown(*n, &large)) <= frame).last().unwrap();
        assert!(fits < 62, "the premise: the bytes run out before the count, at {fits}");
        assert!(bytes(&grown(64, &small)) <= frame, "the premise: the count runs out before the bytes");

        let recovery = kotton_identity::provisioning::recovery_bundle_path(base, "alice");
        let dir = base.join("users").join("alice");
        let files = [dir.join("identity").join("kel.json"), dir.join(VAULT_FILE), base.join("system").join("users.json")];
        let read = || files.iter().map(|f| std::fs::read(f).unwrap()).collect::<Vec<_>>();
        let pool = agent_db().await;
        let line = line_of(key(9), ADDR);
        for (case, held, carried) in [
            ("one event past the count", grown(64, &small), false),
            ("one event past the bytes", grown(fits + 1, &large), false),
            ("as many as the count", grown(63, &small), true),
            ("as many as the bytes", grown(fits, &large), true),
        ] {
            let unseen = held.len() - served.len();
            kel_store::save_chain(base, "alice", &held).unwrap();
            std::fs::write(&recovery, &copies).unwrap();
            let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line).await.unwrap();
            std::fs::remove_file(&recovery).unwrap();
            let material = || Some((served.clone(), Some(zeroize::Zeroizing::new(copies.clone()))));
            (fetched.material, fetched.beside_a_held_log) = (material(), true);
            let before = read();
            let installed = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await;
            if carried {
                let installed = installed.unwrap_or_else(|e| panic!("{case}: {e:#}"));
                // What a dial offers is the latest of the log kept: every event the vault lacks.
                let log = kel_store::load_chain(base, "alice").unwrap();
                assert_eq!(log, [&held[..], &[installed.rotation]].concat(), "{case}");
                let log: Vec<_> = log.iter().map(|e| serde_json::to_vec(e).unwrap()).collect();
                let AskReply::Events(taken) = AskReply::latest_of(&log) else { panic!("{case}: no events") };
                assert!(taken.ends_with(&log[served.len()..]) && taken.len() > unseen, "{case}: what is offered is cut");
                continue;
            }
            let said = format!("{:#}", installed.err().expect(case));
            for says in [&format!("holds {unseen} events")[..], "more than one connection carries", "history was changed"] {
                assert!(said.contains(says), "{case}: {said}");
            }
            assert!(read() == before && !recovery.exists(), "{case}: a file changed");

            // A machine that holds nothing recovers by the same words and material.
            let cold_dir = tempfile::tempdir().unwrap();
            let cold = a_claim_of_alice(&cold_dir, &pool).await;
            std::fs::write(&recovery, &copies).unwrap();
            let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line).await.unwrap();
            std::fs::remove_file(&recovery).unwrap();
            fetched.material = material();
            let claims = RemovesClaims::new(&cold, &pool);
            let clean = install(&cold, &NobodyResident, &NoSessions, &claims, &pool, fetched).await;
            let clean = clean.unwrap_or_else(|e| panic!("{case}: a machine that holds nothing did not recover: {e:#}"));
            assert_eq!(kel_store::load_chain(cold.base_dir(), "alice").unwrap(), [&served[..], &[clean.rotation]].concat(), "{case}");

            // This device, where it keeps its copy.
            std::fs::write(&recovery, &copies).unwrap();
            let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line).await.unwrap();
            (fetched.material, fetched.beside_a_held_log) = (material(), true);
            let here = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await;
            let here = here.unwrap_or_else(|e| panic!("{case}: a device that keeps a copy did not recover: {e:#}"));
            assert_eq!(kel_store::load_chain(base, "alice").unwrap(), [&held[..], &[here.rotation]].concat(), "{case}");
        }
    }

    /// **A stop at the rotation leaves no recovery copy, and the retry asks the vault again.** On
    /// a device that holds alice's log and no copy, the key being retired cannot be kept, so the
    /// rotation is refused after the copy served was opened. No copy is written; a recovery then
    /// dials for one, and with what is served again it installs, and both copies served open.
    #[tokio::test]
    async fn a_refusal_at_the_rotation_leaves_no_copy_and_the_retry_succeeds() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, first) = a_device_that_kept_its_sealed_copy(&temp).await;
        let base = rt.base_dir();
        let second = crate::users::commands::add_recovery_phrase(base, rt.secrets(), "alice").await.unwrap();
        let (log, copies) = (kel_store::load_chain(base, "alice").unwrap(), read_recovery_bundle_raw(base, "alice").unwrap().unwrap());
        let recovery = kotton_identity::provisioning::recovery_bundle_path(base, "alice");
        let retired = base.join("users").join("alice").join("identity").join("retired-keys.json");
        let pool = agent_db().await;
        let line = line_of(key(9), "127.0.0.1:1");
        // What a fetch on this device carries, the copy served taken off it again.
        let served = || async {
            std::fs::write(&recovery, &copies).unwrap();
            let mut fetched = fetch(&rt, &pool, "alice", &second, NEW_PASSPHRASE, &line).await.unwrap();
            std::fs::remove_file(&recovery).unwrap();
            (fetched.material, fetched.beside_a_held_log) = (Some((log.clone(), Some(zeroize::Zeroizing::new(copies.clone())))), true);
            fetched
        };

        std::fs::create_dir_all(&retired).unwrap();
        let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, served().await).await.err().expect("the premise: the rotation is refused");
        assert!(format!("{e:#}").contains("retiring identity key"), "{e:#}");
        assert_eq!(kel_store::load_chain(base, "alice").unwrap(), log, "the premise: nothing was rotated");
        assert!(!recovery.exists(), "a refusal at the rotation left a recovery copy");

        std::fs::remove_dir(&retired).unwrap();
        assert!(fetch(&rt, &pool, "alice", &second, NEW_PASSPHRASE, &line).await.is_err(), "the premise: nobody answers there");
        assert!(rt.recovery_dials.came("alice").iter().all(|(dial, _)| *dial == Dial::Fetch), "{:?}", rt.recovery_dials.came("alice"));
        assert!(!rt.recovery_dials.came("alice").is_empty(), "the retry did not ask the vault");
        install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, served().await).await.expect("the retry installs");
        for words in [&first, &second] {
            let seed = kotton_crypto::try_mnemonic_to_seed32(words).unwrap();
            assert!(read_recovery_bundle(base, "alice", &seed).unwrap().is_some(), "a copy served was not kept");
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

        let installed = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, second).await.expect("the second installs");
        let done = admit(&rt, installed).await;
        assert_eq!(done.drive_not_recorded, None, "the premise: the second recorded the drive");

        let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, first).await.err().expect("the first installed over the second");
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
        let e = install(&rt, &NobodyResident, &NoSessions, &NoClaims, &pool, fetched).await.err().expect("installed over a key log");
        assert!(format!("{e:#}").contains(said), "{e:#}");

        // Back where she paired it, for the second request to re-address it again.
        let home = "127.0.0.1:7000".parse().unwrap();
        kotton_peer::daemon::nodes::peer_readdress(&pool, &rt.node_set(), "alice", &key(9), home).await.unwrap();
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        assert_eq!(crate::users::recover::withdraw(&rt, &pool, fetched).await, said);
        let left = rows(&pool).await;
        assert_eq!((left.len(), left[0].addresses[0]), (1, ADDR.parse().unwrap()), "{left:?}");
    }

    /// A host that removes a claim as the daemon's removal of a person does on this device's
    /// side of it (the record, the routes, the directory and the keys, by the removal
    /// `DeviceRuntime::logout_user` makes, and every row under the name but the one under
    /// `keep`), and remembers what it was asked.
    struct RemovesClaims<'a> {
        rt: &'a DeviceRuntime,
        db: &'a Arc<SqlitePool>,
        asked: std::sync::Mutex<Vec<(String, Option<[u8; 32]>)>>,
    }

    impl<'a> RemovesClaims<'a> {
        fn new(rt: &'a DeviceRuntime, db: &'a Arc<SqlitePool>) -> Self {
            Self { rt, db, asked: std::sync::Mutex::new(Vec::new()) }
        }

        fn asked(&self) -> Vec<(String, Option<[u8; 32]>)> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl Claims for RemovesClaims<'_> {
        async fn remove_claim(&self, user_id: &str, keep: Option<&[u8; 32]>) -> std::io::Result<()> {
            self.asked.lock().unwrap().push((user_id.to_owned(), keep.copied()));
            crate::users::commands::logout_user(self.rt, user_id).await.map_err(std::io::Error::other)?;
            kotton_peer::daemon::db::remove_every_row_of(self.db, user_id, keep).await?;
            Ok(())
        }
    }

    /// A host's sessions, remembering whose it was asked to end.
    #[derive(Default)]
    struct RecordsEndings(std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl Sessions for RecordsEndings {
        async fn end_every_session_of(&self, user_id: &str) {
            self.0.lock().unwrap().push(user_id.to_owned());
        }
    }

    /// A device that holds nothing of alice but a claim of her name, made by a login by
    /// recovery key with a phrase that is not hers; a file the claim's session wrote under
    /// her directory; and a node the claim's session paired under her name, at a key that is
    /// not the line's.
    async fn a_claim_of_alice(dir: &tempfile::TempDir, pool: &Arc<SqlitePool>) -> DeviceRuntime {
        use kotton_sys::crypto::MnemonicProvider as _;
        let cold = DeviceRuntime::new_with_secrets(
            dir.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let other = kotton_crypto::Bip39MnemonicProvider.generate().unwrap();
        crate::users::commands::login_with_recovery_key(&cold, &other, Some("alice"), None, None).await.expect("the name is claimed");
        std::fs::write(cold.base_dir().join("users").join("alice").join("claimed.txt"), b"the claim's").unwrap();
        let phone = key(5);
        kotton_peer::daemon::nodes::peer_add(
            pool,
            &Default::default(),
            "alice".into(),
            "phone".into(),
            kotton_crypto::DidKeyMethod::from_public_key_bytes(&phone).unwrap().to_string(),
            hex::encode(phone),
            ADDR.parse().unwrap(),
        )
        .await
        .unwrap();
        cold
    }

    /// Every file under `dir`, by its path below it, with its bytes.
    fn every_file(dir: &std::path::Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        let mut files = std::collections::BTreeMap::new();
        let mut walk = vec![dir.to_path_buf()];
        while let Some(at) = walk.pop() {
            for entry in std::fs::read_dir(&at).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk.push(path);
                } else {
                    files.insert(path.strip_prefix(dir).unwrap().to_path_buf(), std::fs::read(&path).unwrap());
                }
            }
        }
        files
    }

    /// The device's record of alice: her DID as recorded, `None` where it holds none.
    fn record_of_alice(rt: &DeviceRuntime) -> Option<String> {
        crate::registry::load_users(&rt.base_dir().join("system")).unwrap().users.into_iter().find(|u| u.user_id == "alice").map(|u| u.did)
    }

    /// **A recovery onto a claimed name reads, dials and carries the line's vault alone.**
    /// Alice's name is claimed on a device that holds no key log of hers, and the claim paired
    /// a node, `phone`, under her name. A fetch with her words reads only the row under the
    /// line's key: the rows it would ask and offer the rotation to are the vault alone, and
    /// every dial it makes, held at the first, is to the vault. Nothing serves her key log at
    /// the line's address, so the fetch is refused, and the claim's node is as it was.
    #[tokio::test]
    async fn a_recovery_onto_a_claimed_name_dials_the_lines_vault_alone() {
        let temp = tempfile::tempdir().unwrap();
        let (_rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let cold_dir = tempfile::tempdir().unwrap();
        let cold = a_claim_of_alice(&cold_dir, &pool).await;

        let held = cold.recovery_dials.hold(Dial::Fetch, "alice");
        let line = line_of(key(9), ADDR);
        let fetching = fetch(&cold, &pool, "alice", &phrase, NEW_PASSPHRASE, &line);
        tokio::pin!(fetching);
        tokio::select! {
            () = held.reached() => {}
            ended = &mut fetching => panic!("the fetch ended before it dialled: {:?}", ended.err()),
        }
        assert_eq!(cold.recovery_dials.nodes_dialled("alice", Dial::Fetch), vec!["vault".to_string()], "the first dial was not the vault's");
        let carried = crate::users::recover::rows_read(&pool, "alice", Some(&key(9))).await.unwrap();
        assert_eq!(carried.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), vec!["vault"], "the rows asked and offered the rotation");
        held.release();
        assert!(fetching.await.is_err(), "nothing serves her key log at the line's address");
        let dialled = cold.recovery_dials.nodes_dialled("alice", Dial::Fetch);
        assert!(!dialled.is_empty() && dialled.iter().all(|n| n == "vault"), "a dial went to a node the claim paired: {dialled:?}");
        assert!(rows(&pool).await.iter().any(|n| n.id == "phone"), "the claim's node is not as it was");
    }

    /// **Words that prove nothing leave a claim as it was.** Alice's name is claimed, with a
    /// file and a paired node. A recovery's section is handed her key log with words that
    /// prove nothing for it: it is refused as not an authority, before anything is removed or
    /// written. The claim's record, its directory byte for byte and its node are as they were,
    /// no removal was asked for and no session of the name was ended.
    #[tokio::test]
    async fn words_that_prove_nothing_leave_a_claim_as_it_was() {
        use kotton_sys::crypto::MnemonicProvider as _;
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let chain = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((chain, None));
        let not_hers = kotton_crypto::Bip39MnemonicProvider.generate().unwrap();
        fetched.seed32 = zeroize::Zeroizing::new(kotton_crypto::try_mnemonic_to_seed32(&not_hers).unwrap());
        let cold_dir = tempfile::tempdir().unwrap();
        let cold = a_claim_of_alice(&cold_dir, &pool).await;
        let dir = cold.base_dir().join("users").join("alice");
        let (record, files) = (record_of_alice(&cold), every_file(&dir));
        let claims = RemovesClaims::new(&cold, &pool);
        let sessions = RecordsEndings::default();

        let e = install(&cold, &NobodyResident, &sessions, &claims, &pool, fetched).await.err().expect("words that prove nothing installed");
        assert!(format!("{e:#}").contains("not an authority"), "{e:#}");
        assert_eq!(claims.asked(), Vec::new(), "a removal was asked for on words that prove nothing");
        assert_eq!(record_of_alice(&cold), record, "the claim's record is not as it was");
        assert_eq!(record, Some(String::new()), "the premise: a claim's record names no identity");
        assert!(every_file(&dir) == files, "the claim's directory is not as it was");
        assert!(rows(&pool).await.iter().any(|n| n.id == "phone"), "the claim's node is not as it was");
        assert_eq!(*sessions.0.lock().unwrap(), Vec::<String>::new(), "a session of the claim's was ended");
    }

    /// **A recovery onto a claimed name begins from a device that holds nothing of it.** The
    /// section proves her words against the key log it carries, asks its host to remove the
    /// claim, keeping the row under the line's key, and installs: alice is recorded with her
    /// identity, the file the claim wrote is gone, the node the claim paired is gone, and the
    /// one row under her name is the line's vault, which the recovery carries alone to its
    /// admissions.
    #[tokio::test]
    async fn a_recovery_onto_a_claimed_name_removes_the_claim_and_keeps_the_lines_vault() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let chain = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let bundle = std::fs::read_to_string(kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice")).unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((chain.clone(), Some(zeroize::Zeroizing::new(bundle))));
        let cold_dir = tempfile::tempdir().unwrap();
        let cold = a_claim_of_alice(&cold_dir, &pool).await;
        let claims = RemovesClaims::new(&cold, &pool);

        let installed = install(&cold, &NobodyResident, &NoSessions, &claims, &pool, fetched).await.expect("the recovery installs");
        assert_eq!(claims.asked(), vec![("alice".to_string(), Some(key(9)))], "the claim was not removed, keeping the line's vault");
        assert_eq!(record_of_alice(&cold), Some(chain[0].aid.to_string()), "alice is not recorded with her identity");
        assert!(!cold.base_dir().join("users").join("alice").join("claimed.txt").exists(), "the file the claim wrote is kept");
        let left = rows(&pool).await;
        assert_eq!(left.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), vec!["vault"], "the rows under her name");
        assert_eq!(installed.nodes.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), vec!["vault"], "the nodes offered the rotation");
        assert!(open_vault_under(&cold, "alice", NEW_PASSPHRASE).is_ok(), "her copy does not open under the new passphrase");
    }

    /// **Of a row under the line's key on a claimed name, only that it stands, its key and its
    /// label are kept.** The row under the line's key carries a posture that is not a vault's
    /// and a relay, as a claim may have written them. A fetch on the claimed name is not
    /// refused for that posture, and reads the row with neither, at the line's address, so it
    /// dials that address and not the relay. Once the section has removed the claim, the row
    /// stands under its label with no relay, and with the posture recording her drive writes,
    /// as on a row the line added.
    #[tokio::test]
    async fn a_claims_row_under_the_lines_key_keeps_no_posture_and_no_relay() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let chain = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let bundle = std::fs::read_to_string(kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice")).unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((chain, Some(zeroize::Zeroizing::new(bundle))));
        let cold_dir = tempfile::tempdir().unwrap();
        let cold = a_claim_of_alice(&cold_dir, &pool).await;
        sqlx::query("UPDATE paired_nodes SET posture = 'full', relay_url = 'https://relay.invalid', addresses = '[\"127.0.0.1:7000\"]' WHERE user_id = 'alice' AND public_key = ?")
            .bind(key(9).as_slice())
            .execute(pool.as_ref())
            .await
            .unwrap();

        let held = cold.recovery_dials.hold(Dial::Fetch, "alice");
        let line = line_of(key(9), ADDR);
        let fetching = fetch(&cold, &pool, "alice", &phrase, NEW_PASSPHRASE, &line);
        tokio::pin!(fetching);
        tokio::select! {
            () = held.reached() => {}
            ended = &mut fetching => panic!("the fetch ended before it dialled, on the claim's posture: {:?}", ended.err()),
        }
        let read = crate::users::recover::rows_read(&pool, "alice", Some(&key(9))).await.unwrap();
        assert_eq!(read.len(), 1, "{read:?}");
        assert_eq!((read[0].posture.as_deref(), read[0].relay_url.as_deref()), (None, None), "the fetch read the claim's posture or relay");
        assert_eq!(read[0].addresses, vec![ADDR.parse().unwrap()], "the fetch does not dial the line's address");
        held.release();
        let _ = fetching.await;

        let claims = RemovesClaims::new(&cold, &pool);
        install(&cold, &NobodyResident, &NoSessions, &claims, &pool, fetched).await.expect("the recovery installs");
        let left = rows(&pool).await;
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].id, "vault", "the row's label was not kept");
        assert_eq!(left[0].public_key, key(9), "the row kept is not the line's");
        // The posture is the one recording her drive writes, as on a row the line added.
        assert_eq!(
            (left[0].posture.as_deref(), left[0].relay_url.as_deref()),
            (Some(kotton_schemas::membership::Posture::BlindStorage.as_str()), None),
            "the claim's posture or relay stands"
        );
    }

    /// **A recovery onto a name the device holds no record of sweeps every row under it, but
    /// the line's, which keeps no posture and no relay.** The device holds no record of alice
    /// and no claim of her name, and its database keeps rows under the name: a node at a key
    /// that is not the line's, and the row under the line's key with a posture that is not a
    /// vault's and a relay. The recovery asks for no claim's removal, and once it installs the
    /// one row under her name is the line's, under its label, with no relay and the posture
    /// recording her drive.
    #[tokio::test]
    async fn a_recovery_onto_a_name_with_no_record_sweeps_its_rows() {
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
        let phone = key(5);
        kotton_peer::daemon::nodes::peer_add(
            &pool,
            &Default::default(),
            "alice".into(),
            "phone".into(),
            kotton_crypto::DidKeyMethod::from_public_key_bytes(&phone).unwrap().to_string(),
            hex::encode(phone),
            ADDR.parse().unwrap(),
        )
        .await
        .unwrap();
        sqlx::query("UPDATE paired_nodes SET posture = 'full', relay_url = 'https://relay.invalid' WHERE user_id = 'alice' AND public_key = ?")
            .bind(key(9).as_slice())
            .execute(pool.as_ref())
            .await
            .unwrap();
        assert_eq!(record_of_alice(&cold), None, "the premise: the device holds no record of alice");
        assert_eq!(rows(&pool).await.len(), 2, "the premise: two rows under her name");

        let claims = RemovesClaims::new(&cold, &pool);
        install(&cold, &NobodyResident, &NoSessions, &claims, &pool, fetched).await.expect("the recovery installs");
        assert!(claims.asked().is_empty(), "a claim's removal was asked for a name no claim holds");
        let left = rows(&pool).await;
        assert_eq!(left.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), vec!["vault"], "the rows under her name");
        assert_eq!(
            (left[0].posture.as_deref(), left[0].relay_url.as_deref()),
            (Some(kotton_schemas::membership::Posture::BlindStorage.as_str()), None),
            "the row's posture or relay stands"
        );
    }

    /// **A refusal before the rotation, after a claim was removed, leaves nothing of the name
    /// and says so.** The section proves her words and removes the claim; her key log is
    /// carried with no recovery copy, so it is refused before the rotation. The device then
    /// holds no record and no directory of alice and no row under her name, and the refusal
    /// says nothing of her is left.
    #[tokio::test]
    async fn a_refusal_before_the_rotation_after_a_claim_was_removed_leaves_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let chain = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let mut fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
        fetched.material = Some((chain, None));
        let cold_dir = tempfile::tempdir().unwrap();
        let cold = a_claim_of_alice(&cold_dir, &pool).await;
        let claims = RemovesClaims::new(&cold, &pool);

        let e = install(&cold, &NobodyResident, &NoSessions, &claims, &pool, fetched).await.err().expect("installed with no recovery copy");
        let said = format!("{e:#}");
        assert_eq!(claims.asked().len(), 1, "the premise: the claim was removed");
        assert!(said.contains("no recovery copy"), "{said}");
        assert!(said.contains("nothing of 'alice' is left on this device"), "{said}");
        assert_eq!(record_of_alice(&cold), None, "a record of alice is left");
        assert!(!cold.base_dir().join("users").join("alice").exists(), "her directory is left");
        assert!(rows(&pool).await.is_empty(), "a row under her name is left");
    }
}
