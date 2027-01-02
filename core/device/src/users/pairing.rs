// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device-pairing **ceremony entry points**, and the tests for the verbs they run.
//!
//! Not in `peer`'s tier, for two different reasons.
//!
//! The three ceremony functions hold the daemon's `SessionMap`: they are the
//! ceremony's plumbing — a spawned task, an mpsc channel streaming progress to
//! the IPC client, and on join a minted session, because a joining device holds
//! no mnemonic to log in with afterward. The protocol they orchestrate lives in
//! [`kotton_peer::daemon::nodes`]. The asymmetry with `finalize_enrolled_node`,
//! which moved, is real: **joining an existing identity issues a session;
//! enrolling does not.**
//!
//! **Each entry point returns the ceremony's stream, and the type says so**
//! (`io::Result<mpsc::Receiver<UserResponse>>`, #120). Every client of these
//! verbs reads the answer with `send_streaming`, which ends when the door
//! closes the connection, or when its reader is dropped, which closes the
//! connection from the client's side; and the door closes it after a stream and
//! not after one frame. So a refusal before the ceremony starts is an `Err` (one error
//! frame, then the door closes), or a frame on the stream before it ends; it
//! cannot be a single frame left open, because there is no type to say one in.
//!
//! The tests stay for a blunter reason: they build a runtime to make a user
//! resident, and a crate that names the runtime crate cannot live in `peer` —
//! that is the cycle this whole move exists to escape. They exercise `peer`'s
//! functions from here, where naming it is legal.
//!
//! Both follow `peer` once `agent::sessions` moves to `core/session`.
//!
//! **A ceremony that admits a full device carries the drives both ways: the
//! drives learn the device, and the device learns the drives.** A device
//! syncs with its person's drives and never with another device, so a device
//! that joins has nothing to sync until it knows a drive, and a drive admits
//! nobody it was not told of.
//!
//! - *The device learns the drives.* The issuer hands the joiner the drives it
//!   records — each vault's key, the person's tenancy, the node it is reached
//!   through with its addresses and relay — inside the enrollment payload, over
//!   the ceremony's own encrypted, SAS-confirmed channel
//!   (`PairingPayload::DataKeys::drives`, [`drives_to_hand`]). The joiner
//!   records each through the one writer of the record — the node row, written
//!   with no posture so it keeps what this device already says of that key,
//!   then `drives::record`, which makes a row naming no posture a vault —
//!   before it answers `PairingComplete` ([`record_handed_drives`]), so its
//!   first `sync` has drives to reach. A handout it cannot keep refuses the
//!   join with the reason, before the joiner writes anything:
//!   one that does not hold together ([`check_handed_drives`]), and one whose
//!   rows would be written over a row this device holds — its key paired here
//!   as something other than a vault, or its DID paired here beside another
//!   key ([`check_handed_rows`]). The issuer's own row is read the same way
//!   before anything is written ([`finalize_joined_node`]), and a row of it the
//!   store would refuse refuses the join. The issuer reads the joiner's row the
//!   same way before it hands anything, as the second paragraph below says. A
//!   row is the person's and the node's DID's, and its label keys nothing
//!   (`kotton_peer::daemon::db`), so a drive's
//!   label that this device already shows on another row, the issuer's
//!   included, or that another person here uses, is no reason to refuse: the
//!   drive's row sits beside the other. The issuer's word replaces none of this
//!   device's rows under another key, reaches no other person's row, and
//!   writes no posture over any. A write that fails after that point also
//!   fails the join there, which the person runs again.
//!
//!   **A refusal reaches both sides, because the joiner's answer is the
//!   join's last step.** The issuer's ceremony returns only once the joiner
//!   has answered that it kept what it was handed
//!   ([`kotton_peer::pairing::JoinAnswer`], [`answer_the_issuer`]); a joiner
//!   that refuses the handout, fails to record it, or says nothing within
//!   [`kotton_peer::pairing::JOINER_KEEPS_WITHIN`] leaves the issuer with no
//!   row and no introduction, and the issuer's person is told so
//!   ([`kotton_peer::pairing::JoinNotKept`]). There is nothing to revoke.
//!   The joiner calls the join complete only on the issuer's sealed reply
//!   that it heard `kept`. Without it the joiner cannot tell an issuer that
//!   gave up from a reply that was lost, so its person is told the other
//!   device may not have kept this one and to check there — never that it
//!   is joined when the issuer may have kept nothing.
//!
//!   **A row the issuer's store would refuse ends the ceremony before the
//!   payload, and both sides are told.** The issuer learns the joiner's key
//!   before it builds the payload, and every issuing ceremony here reads the
//!   joiner's row in the person's rows then
//!   ([`kotton_peer::daemon::nodes::PersonsRows`]), the store's own rule. Where
//!   the store would refuse it, the issuer hands nothing:
//!   it sends its refusal in the payload's place and ends
//!   ([`kotton_peer::pairing::RefusedBeforeHanding`]), and its person is told
//!   the store's sentence, which names the row; the joiner, handed nothing,
//!   keeps nothing, and its person is told so in this device's words, with
//!   the issuer's reason printed as another node's text
//!   ([`kotton_peer::pairing::NotHanded`]). Nothing is kept on either side,
//!   so no row of the joiner's is there to revoke: the mend is `device revoke`
//!   of the row the sentence names, then the ceremony again. [`finalize_enrolled_node`]
//!   reads the row again before it keeps anything, and the store's write
//!   reads it again inside its transaction; a refusal there is said as a
//!   refusal ([`kotton_peer::daemon::nodes::NotRecorded`]), never as a write
//!   that failed, and no writer of this build stores the shape it refuses.
//! - *The drives learn the device.* When the joiner has answered that it kept
//!   what it was handed, the issuer — which holds the identity — records it
//!   and tells each drive about it, under the identity's signature, before it
//!   answers `PairingComplete` ([`crate::users::drive_devices`]); `device
//!   revoke` withdraws the device the same way. A joined device holds no part
//!   of the identity's key and introduces nobody.
//!
//! **An admit by code records the vault only once the vault has said it keeps
//! for this device.** The vault wrote its half before it answered `kept`, so
//! when the ceremony returns its rule — which pool it holds this device's key
//! in — is already a fact this device can ask about. The admit asks
//! ([`refused_as`]) and then writes ([`keep_the_admitted`]): a refusal ends it
//! `PairFailed`, in the vault's words, with nothing recorded here. It never
//! writes and then withdraws (#157).
use kotton_session::service::tokens as sessions;
use kotton_peer::daemon::nodes::{
    PendingConfirms,
    StreamingConfirmer,
    ceremony_failure,
    finalize_enrolled_node,
    json_err,
    NotRecorded,
    PersonsRows,
    load_signing_key,
    record_own_device_member,
    resolve_data_keys,
    wire_own_device_allowlist,
};
use kotton_wire::ipc::{HostStarterRequest, SecretText, UserResponse};
use kotton_peer::daemon::db as network_db;
use hex;
use kotton_peer::pairing::{
    encode_connection_code, open_pair_listener, parse_connection_code,
    run_enroll_issuer_committed, run_enroll_join_committed, Invite, JoinAnswer,
};
use kotton_peer::relay_keys::{relay_id, StandsAs};
use crate::users::DeviceUsers as _;
use crate::DeviceRuntime;
use crate::runtime::people::CeremonyEnd;
use kotton_schemas::membership::Posture;
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use kotton_crypto::ed25519::VerifyingKey;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;
use kotton_common::time::now_secs;

/// The `PairFailed` a join refused before anything was written answers, with
/// `why`, which the caller says to the issuer as well.
fn not_joined(why: &str) -> UserResponse {
    UserResponse::PairFailed {
        reason: format!(
            "This device was not joined: {why}. Nothing was kept here, and the device that \
             would have admitted you keeps nothing of it either; join again from the device \
             that holds your identity once this is resolved."
        ),
    }
}

/// Persist a joiner-side enrollment outcome (the `device join` completion): store
/// the delivered KEL + adopt the AID, seal what the join handed (below), record the
/// issuer as a paired node, issue a session (the join cryptographically
/// authenticates this device), then live-refresh + record membership + wire sync.
///
/// **What it was handed is sealed, from hand.** A join handed the data keys seals
/// them, with the device key it joined under, in a copy under `passphrase`, which the person chose for this
/// device and the caller judged before it dialled
/// ([`kotton_identity::provisioning::seal_joined_from_hand`]): no store is written
/// any of them, each is held in memory custody, and the passphrase is recorded as
/// the person's lock once the copy is written, keeping the auto-lock the
/// standing lock policy sets, where one stands. A person's join handed none of
/// their keys (a blind payload), where no copy of theirs stands here, seals the
/// device key and what the general read answers
/// of theirs here, the same way, as `id set-passphrase` seals a device that joined
/// under an earlier build: the device key alone where nothing else is held. A
/// seal that fails, or a passphrase that cannot be recorded once the copy is
/// written, refuses the join: the copy that stood is put back, or the one written
/// removed, the copy secret it made removed, and everything memory custody holds
/// for the person let go of, so a person unlocked before the join is locked after
/// it, and their copy opens again under their passphrase. The admitting device is
/// told that saving there failed, and where the copy could not be put back,
/// that; which file and which step are said to this device's person and its log
/// alone ([`outcome_of_the_join`]). A join handed none of the person's keys to keep where a copy of theirs already
/// stands keeps what stood ([`NOTHING_HANDED`]).
///
/// The single joiner-completion path for the pairing ceremony. What it answers
/// is what the caller tells the issuer ([`answer_the_issuer`]): `PairFailed`
/// is a refusal, and the issuer keeps nothing of the join.
///
/// The `PairingComplete` it answers carries the ceremony's node for the issuer,
/// and the store names the row (kottonllc/kotton#597, 27A, 30A): where the
/// person's row for the issuer's key is stored under another spelling, the node
/// carries the key's derivation and the row keeps its DID as stored. The label
/// names the row either way.
///
/// **It reads every row it would write before it keeps anything**: the handed
/// drives' ([`check_handed_rows`]) and the issuer's own
/// ([`network_db::row_refused_for`]). Where the store refuses one, the join is
/// refused with the reason and nothing is kept here: no user, no key log, no
/// key, no row, no drive. So is a join whose issuer's key the Ed25519 rule
/// refuses, before the user is provisioned, and a join under a local name
/// another identity holds here ([`crate::users::name_taken_by_another`]),
/// which says only that the name is taken here.
// Allowed: the daemon state a join's completion writes, as `handle_device_add` below takes it.
#[allow(clippy::too_many_arguments)]
pub async fn finalize_joined_node(
    runtime: &DeviceRuntime,
    users: &dyn crate::users::residency::Residency,
    db: &Arc<SqlitePool>,
    sessions: &sessions::SessionMap,
    user_id: &str,
    device_key: Option<kotton_identity::provisioning::JoinedUnder<'_>>,
    passphrase: Option<&JoinPassphrase>,
    mut joined: kotton_peer::pairing::JoinedNode,
) -> io::Result<UserResponse> {
    // The set the joiner admits the issuer from: its person's standing's where they stand, the
    // node's at a node not told it holds people, and otherwise one shared with no door, so
    // the issuer is admitted from its row once the person comes to stand.
    let paired_keys = &runtime.set_for(user_id).unwrap_or_default();
    // Adopt the did:kel AID as this device's user identity (the joiner
    // cannot reconstruct the AID itself). Blind / did:key-only enrollment carries
    // no KEL — fall back to the preserved root DID. Compute it from the delivered
    // KEL *in memory* — do NOT write yet.
    let user_did = match joined.kel.first() {
        Some(inception) => inception.aid.to_string(),
        None => joined.root_did.to_string(),
    };
    // The drives the issuer handed over, checked before anything is written:
    // a device that joins with a drive it cannot record has nothing to sync and
    // no way back, so such a join is refused here with the reason — which the
    // caller says to the issuer as well, and the issuer then keeps nothing.
    // So are the rows this device already holds: the issuer's word does not
    // write over them (`check_handed_rows`).
    let checked = match check_handed_drives(user_id, &joined.peer, &joined.drives) {
        Ok(()) => check_handed_rows(db, user_id, &joined.drives).await?,
        refused => refused,
    };
    if let Err(why) = checked {
        tracing::warn!(user_id, %why, "refused a join whose drives cannot be recorded");
        return Ok(not_joined(&why));
    }
    // The admitting device's key enters the allowlist below; bytes the Ed25519
    // rule refuses refuse the join here, before anything is written, and the
    // person is told that the key is the reason, not that a write failed.
    let key = match VerifyingKey::from_bytes(&joined.peer.public_key) {
        Ok(key) => key,
        Err(e) => {
            tracing::warn!(user_id, "refused a join whose issuer's key is not an Ed25519 key");
            return Ok(not_joined(&format!("the admitting device's key is not an Ed25519 key ({e})")));
        }
    };
    // The issuer's own row, read before anything is written: a row the store
    // would refuse refuses the join here, and nothing is kept.
    if let Some(why) = network_db::row_refused_for(db, user_id, &key).await? {
        tracing::warn!(user_id, %why, "refused a join whose issuer's row cannot be recorded");
        return Ok(not_joined(&format!("the device admitting it cannot be recorded here: {why}")));
    }
    // The name the identity would be kept under, read before anything is
    // written: a name another identity holds here refuses the join, and the
    // person and the issuer are told that the name is taken here and nothing
    // of whom it is taken by.
    let taken = crate::users::name_taken_by_another(runtime.base_dir(), user_id, &user_did)
        .map_err(|e| io::Error::other(format!("read whom this device keeps: {e}")))?;
    if taken {
        tracing::warn!(user_id, "refused a join under a name another identity holds here");
        return Ok(not_joined(&format!(
            "the name {} is already taken on this device; join under a name not taken here",
            kotton_wire::note::quoted(user_id)
        )));
    }
    // A person this device records already, whose folder this version does not open: the join
    // would keep keys in it and then be unable to open it. Refused in the store's own words,
    // with nothing in it written.
    let held_here = crate::registry::load_users(&runtime.base_dir().join("system"))
        .map_err(|e| io::Error::other(format!("read whom this device keeps: {e}")))?
        .users
        .iter()
        .any(|u| u.user_id == user_id);
    if held_here {
        let theirs = runtime.base_dir().join("users").join(user_id);
        if let Err(e) = kotton_store::runtime::load_config_to_open(&theirs) {
            tracing::warn!(user_id, "refused a join onto a folder this version does not open: {e:#}");
            // `not_joined` ends the sentence.
            return Ok(not_joined(e.to_string().trim_end_matches('.')));
        }
    }
    // What the join was handed, taken out of the payload into memory that is zeroed when it
    // is dropped, and the passphrase's record prepared, before anything is written: where
    // there is nothing to seal under, the join is refused here.
    let handed = take_what_was_handed(&mut joined);
    let sealed = match (handed, device_key, passphrase) {
        (Handed::Sealed(keys), Some(under), Some(passphrase)) => {
            let policy = match passphrase.prepare(runtime.base_dir(), user_id) {
                Ok(policy) => policy,
                Err(e) => return Ok(not_joined(&format!("{e}"))),
            };
            Some((Some(keys), under, passphrase, policy))
        }
        (Handed::Sealed(_), _, None) => {
            return Ok(not_joined("no passphrase was given to keep your keys under on this device"));
        }
        (Handed::Sealed(_), None, Some(_)) => {
            return Ok(not_joined("this device has no key of yours to keep your keys beside"));
        }
        // A person's join handed none of their keys, where no copy of theirs stands: the
        // device key is sealed with what the general read answers of theirs here, as the
        // keys a join hands are.
        (Handed::Nothing, Some(under), Some(passphrase))
            if !kotton_identity::provisioning::pin_is_set(&runtime.base_dir().join("users").join(user_id)) =>
        {
            let policy = match passphrase.prepare(runtime.base_dir(), user_id) {
                Ok(policy) => policy,
                Err(e) => return Ok(not_joined(&format!("{e}"))),
            };
            Some((None, under, passphrase, policy))
        }
        (Handed::Nothing, _, _) => None,
    };
    // Nothing to seal, and a key made for this join: it would be kept nowhere, so the
    // join is refused here, before anything is written. A vault's join, which makes no person
    // a key, does not come this way.
    if sealed.is_none() && matches!(device_key, Some(kotton_identity::provisioning::JoinedUnder::Made(_))) {
        return Ok(not_joined(
            "this device was handed none of your keys and has nothing sealed to keep the key it made for you \
             in; unlock here first if this device already keeps your keys",
        ));
    }
    // What a person's join that sealed nothing says of the passphrase it was given.
    let nothing_sealed = match (&sealed, passphrase) {
        (None, Some(_)) => Some(NOTHING_HANDED),
        _ => None,
    };
    // Provision BEFORE writing anything else: this creates the user directory,
    // and refuses a name another identity took since the read above. Doing it
    // first means a collision fails clean — no half-written KEL over another user's.
    // `None` is the idempotent re-join: nothing new was provisioned, so there is
    // nothing new to make resident. The `reload_user_runtime` below swaps in a
    // CEK-refreshed handle either way.
    if let Some(user_rt) = runtime
        .provision_joined_user(user_id, &user_did)
        .map_err(|e| io::Error::other(format!("provision joined user: {e}")))?
    {
        users.install(user_id, user_rt).await?;
    }
    // Now the identity + directory exist — store the delivered KEL, through the log's one
    // writer: a log this device already holds is extended by what it lacks, and a second join
    // with the same log writes no event twice.
    let log = kotton_identity::kel_store::extend(runtime.base_dir(), user_id, &joined.kel)
        .map_err(|e| io::Error::other(format!("store delivered KEL: {e}")))?;
    // This node can now admit a device that proves control of the identity's
    // root — the tip it will verify against, and the recovery authorities a
    // phrase-only device can claim. Learned here, at the moment the
    // chain arrives, so the listener that is already up sees it without a restart.
    if let Some(admission) = runtime.admission_for(user_id) {
        admission.learn_chain(&log);
    }
    // The copies it was handed, kept by the log this node holds now, beside any it had. A log
    // that answers no recovery words has none to keep, and the join stands without them.
    let answers_words = !kotton_crypto::kel_verify::claimable_authorities(&log).is_empty();
    if let Some(bundle) = joined.recovery_bundle.as_deref().filter(|_| answers_words) {
        use kotton_identity::provisioning::{keep_checked_recovery_copies, keep_delivered_recovery_copies};
        // A computer of the person's keeps those the log shows signed, a host by its door's rule.
        let kept = match joined.data_keys {
            Some(_) => keep_checked_recovery_copies(runtime.base_dir(), user_id, Some(bundle)),
            None => keep_delivered_recovery_copies(runtime.base_dir(), user_id, bundle),
        };
        kept.map_err(|e| io::Error::other(format!("keep delivered recovery bundle: {e}")))?;
    }

    // A node that was handed no data keys — a vault, a blind payload — cannot
    // write the membership set, which is sealed under them; the allowlist row below is
    // the whole of what it keeps about the issuer, and that is by design.
    // It dials no device of the person's either, so the row keeps neither the addresses
    // nor the relay the issuer announced, as the row a host writes for a device introduced
    // later has none (`kvaultd::devices`).
    let keyless = sealed.as_ref().is_none_or(|(keys, ..)| keys.is_none());
    let node = joined.peer;
    let now = now_secs();
    let (addresses, relay) =
        if keyless { (&[][..], None) } else { (node.addresses.as_slice(), node.relay_url.as_deref()) };
    let addresses_json = serde_json::to_string(addresses).map_err(json_err)?;
    // Written by its key, and named by the store (kottonllc/kotton#597, 27A,
    // 30A): the issuer's DID is not handed to it.
    let row = network_db::insert_paired_node(db, &node.id, user_id, &key, &addresses_json, now, None).await?;
    // The relay the issuer announced, when the ceremony learned one — see
    // `finalize_enrolled_node`. Written to the row just written, by its DID.
    if let Some(relay) = relay {
        network_db::update_paired_node_relay(db, user_id, &row.device_did.to_string(), Some(relay)).await?;
    }
    paired_keys.write().unwrap().insert(key);

    // The person's drives, as the admitting device handed them: recorded here
    // through the one writer of the record (`record_handed_drives`), so this
    // device's first `sync` has drives to reach, before it answers
    // `PairingComplete`.
    if let Err(e) = record_handed_drives(db, paired_keys, user_id, &joined.drives).await {
        return Ok(UserResponse::PairFailed {
            reason: format!(
                "This device was not joined: recording your drives failed ({e}). The device that \
                 would have admitted you keeps nothing of it and told none of your drives of \
                 this one; join again from the device that holds your identity — a second join \
                 keeps what this one wrote."
            ),
        });
    }

    // What the join handed is sealed with the device key it joined under; the store is
    // reloaded so the delivered CEK applies at once, and the reloaded store installed: one act the host answers under the
    // person's lock (`Residency::reload_and_install`), so no close, unlock or removal of the
    // person falls between the reload and its install. The seal is first, now that nothing of
    // the join is refused, because the reload builds the store whose history it writes; a
    // join whose person held a key here and sealed nothing, and a node's, keep nothing, and
    // a join with a key made and nothing to seal was refused above. A
    // seal that could not be kept refuses the join; a reload that failed is
    // best-effort (the CEK applies on the next load).
    let mut key_kept = false;
    let first: crate::users::residency::First<'_> = Box::new(|| {
        if let Some((keys, under, passphrase, prepared)) = sealed {
            let sealed = kotton_identity::provisioning::seal_joined_from_hand(
                runtime,
                user_id,
                passphrase.expose(),
                keys,
                under,
            )
            .map_err(|not| {
                if not.held {
                    let_go_of_the_join(runtime, user_id);
                }
                not_kept(not.put_back, format!("seal your keys under the passphrase: {:#}", not.error))
            })?;
            // The passphrase is recorded once the copy sealed under it is written, the
            // order every door that sets one keeps; where it cannot be, the copy is undone.
            if let Err(e) = prepared.record(runtime.base_dir(), user_id) {
                let undone = sealed.undo(runtime);
                let_go_of_the_join(runtime, user_id);
                let detail = format!("record the passphrase: {e}");
                return Err(match undone {
                    Ok(()) => not_kept(true, detail),
                    Err(undo) => not_kept(false, format!("{detail}; {undo:#}")),
                });
            }
            sealed.settle(runtime);
        }
        key_kept = true;
        Ok(())
    });
    let reloaded = users.reload_and_install(runtime, user_id, first).await;
    if !key_kept {
        return Err(reloaded.err().unwrap_or_else(|| io::Error::other("seal your keys")));
    }

    // Completing the join cryptographically authenticates this device (it proved
    // its operational key + ran the committed handshake). It holds no mnemonic to
    // log in with afterward, so issue a session now.
    let token = Uuid::new_v4().to_string();
    sessions::insert(sessions, token.clone(), user_id.to_string());

    // Then record membership + wire sync/allowlist.
    let first_drive = match reloaded {
        Ok(crate::users::residency::Arrived { store, first_drive }) => {
            // The reload built the refreshed runtime and the host swapped it in for
            // the stale one. In-flight requests holding the old handle finish
            // against it.
            if keyless {
                tracing::debug!(
                    user_id,
                    "joined blind: the membership set is sealed under keys this node does not hold, so only the allowlist row is kept"
                );
            } else if let Err(e) =
                record_own_device_member(store.as_ref(), &node, Posture::Full).await
            {
                tracing::warn!(
                    user_id,
                    "failed to record issuer membership after join: {e}"
                );
            } else {
                wire_own_device_allowlist(store.as_ref(), db, paired_keys, user_id, &node)
                    .await;
            }
            // A device paired later holds a drive its person adds there on demand
            // unless told otherwise (the protocol's storage model), and adds none
            // (`crate::users::added`): its default, kept
            // in its own database (`crate::users::pins`), and nothing of it
            // replicated. Best-effort: a device that could not write it keeps
            // what a device that stated nothing keeps of a drive added there, which
            // is whole.
            if !keyless {
                let said = crate::users::pins::write(
                    db,
                    user_id,
                    &kotton_wire::ipc::PinScope::Default,
                    Some(crate::users::pins::JOINED),
                )
                .await
                .map_err(|e| e.to_string());
                if let Err(e) = said {
                    tracing::warn!(user_id, error = %e, "a joined device did not write that it keeps drives on demand");
                }
            }
            first_drive
        }
        Err(e) => {
            tracing::warn!(user_id, "failed to refresh user runtime after join (CEK applies on next restart): {e}");
            Some(kotton_wire::ipc::FirstDrive::NotMade { why: "your files could not be opened here yet".to_string() })
        }
    };

    Ok(UserResponse::PairingComplete {
        node,
        session_token: Some(kotton_wire::ipc::SecretText::new(token)),
        relay_offer: None,
        not_handed: Vec::new(),
        nothing_sealed: nothing_sealed.map(str::to_string),
        first_drive,
    })
}

/// A join's keys not kept here: `detail`, which names files and steps on this device, and
/// whether the copy of the person's keys that stood before it is as it was (`put_back`).
/// Carried in the join's error so [`outcome_of_the_join`] tells the admitting device the
/// second and never the first.
#[derive(Debug)]
struct NotKept {
    put_back: bool,
    detail: String,
}

impl std::fmt::Display for NotKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for NotKept {}

fn not_kept(put_back: bool, detail: String) -> io::Error {
    io::Error::other(NotKept { put_back, detail })
}

/// What the admitting device is told of a join whose keys were not saved here: that it was
/// not joined because saving there failed, and, where the copy that stood could not be put
/// back, that. Nothing of which file or which step: that stays on this device.
pub const NOT_SAVED_THERE: &str = "This device was not joined: saving your keys there failed";

/// Added to [`NOT_SAVED_THERE`] where the copy of the person's keys that stood there before
/// the join could not be put back.
pub const NOT_PUT_BACK_THERE: &str =
    "; the copy of your keys it kept before the join could not be put back as it was, so unlock there to check it";

/// What a join's completion makes of `result`, [`finalize_joined_node`]'s answer: for this
/// device's person, the answer, or `said_here` with the error whole; for the admitting
/// device, a refusal's reason where it must differ from the person's. An error is told there
/// as [`NOT_SAVED_THERE`] (and [`NOT_PUT_BACK_THERE`] where the copy could not be put back),
/// and the error itself is logged here.
pub(crate) fn outcome_of_the_join(result: io::Result<UserResponse>, said_here: &str) -> JoinOutcome {
    match result {
        Ok(here) => JoinOutcome { here, there: None },
        Err(e) => {
            tracing::warn!(error = %e, "a join's keys were not saved here");
            let put_back = e.get_ref().and_then(|inner| inner.downcast_ref::<NotKept>()).is_none_or(|n| n.put_back);
            let there = if put_back { NOT_SAVED_THERE.to_string() } else { format!("{NOT_SAVED_THERE}{NOT_PUT_BACK_THERE}") };
            JoinOutcome { here: UserResponse::PairFailed { reason: format!("{said_here} ({e})") }, there: Some(there) }
        }
    }
}

/// A join's outcome: what this device's person is answered, and, where a refusal is told the
/// admitting device in other words, those words.
pub(crate) struct JoinOutcome {
    here: UserResponse,
    there: Option<String>,
}

impl From<UserResponse> for JoinOutcome {
    fn from(here: UserResponse) -> Self {
        Self { here, there: None }
    }
}

/// What a person's join that was handed none of their keys answers, where a copy of theirs
/// already stands here: the passphrase was not used, and what stood is kept as it was.
pub const NOTHING_HANDED: &str = "this device was handed none of your keys, so the passphrase given was not used";

/// Let go of everything memory custody holds for `user_id` after a refused seal from hand,
/// not only what the seal took, and say that custody's hold on their device key may have
/// changed. A person who was unlocked before the join is locked after it; their copy, put
/// back, opens again under their passphrase.
fn let_go_of_the_join(runtime: &DeviceRuntime, user_id: &str) {
    use kotton_identity::host::ProvisioningHost as _;
    runtime.custody().lock_identity(user_id);
    runtime.device_key_moved(user_id);
}

/// What a join was handed, as [`take_what_was_handed`] takes it.
enum Handed {
    /// The data keys: sealed under the passphrase.
    Sealed(kotton_identity::provisioning::HandedKeys),
    /// None of the person's keys to keep: a blind payload, or a gateway's.
    Nothing,
}

/// Take the data keys the payload hands out of it, into memory zeroed when it is dropped,
/// and zero the payload's copy of them.
fn take_what_was_handed(joined: &mut kotton_peer::pairing::JoinedNode) -> Handed {
    use zeroize::Zeroize as _;
    let Some(mut keys) = joined.data_keys.take() else {
        return Handed::Nothing;
    };
    let handed = kotton_identity::provisioning::HandedKeys {
        master_secret: zeroize::Zeroizing::new(keys.master_secret),
        cek: zeroize::Zeroizing::new(keys.cek),
        cek_epoch: keys.cek_epoch,
    };
    keys.master_secret.zeroize();
    keys.cek.zeroize();
    Handed::Sealed(handed)
}

/// The passphrase a person's join keeps their keys under on this device, judged before
/// anything is dialled ([`judge_the_join_passphrase`]). No `Debug`, `Clone` or serialisation;
/// the text is zeroed when it is dropped.
pub struct JoinPassphrase {
    text: zeroize::Zeroizing<String>,
    limiting: kotton_sys::secret::AttemptLimiting,
}

impl JoinPassphrase {
    fn expose(&self) -> &str {
        &self.text
    }

    /// The lock policy the passphrase is recorded as, once the copy sealed under it is
    /// written: the auto-lock the standing policy of `user_id` sets, where one stands, and
    /// none otherwise.
    fn prepare(&self, base: &std::path::Path, user_id: &str) -> io::Result<kotton_session::lock_policy::PreparedPolicy> {
        let standing = kotton_session::lock_policy::load(base, user_id)?;
        kotton_session::lock_policy::prepare_policy(
            kotton_wire::ipc::LockMode::Passphrase,
            standing.auto_lock_minutes,
            Some(&self.text),
            self.limiting,
        )
    }
}

/// A person's join refused for want of a passphrase.
pub const NO_PASSPHRASE_TO_JOIN_UNDER: &str = "a join keeps your keys on this device under a passphrase you \
     choose for it, and none was given; nothing was dialled";

/// Judge the passphrase a person's join keeps their keys under, before anything is dialled.
/// The node's own join (a vault's), and a join that keeps only what a blind enrolment carries,
/// take none and answer `None`. For a person's:
///
/// - none given is refused ([`NO_PASSPHRASE_TO_JOIN_UNDER`]);
/// - it is held to the passphrase bar, as a recovery holds a new one, where attempts on this
///   person's copy are limited as this device limits them;
/// - where a copy of the person's keys already stands here, it must be the passphrase that
///   copy is sealed under: checked as an unlock checks it, so a wrong one is counted and a
///   spent budget refuses, and the copy shown to open under it, with nothing taken.
///
/// A refusal says why and that nothing was dialled.
pub(crate) fn judge_the_join_passphrase(
    runtime: &DeviceRuntime,
    sessions: &sessions::SessionMap,
    stands: &StandsAs,
    policy: JoinPolicy,
    passphrase: Option<kotton_wire::ipc::SecretText>,
) -> io::Result<Option<JoinPassphrase>> {
    let user_id = match stands {
        StandsAs::Node => return Ok(None),
        StandsAs::Person(_) if policy == JoinPolicy::BlindOnly => return Ok(None),
        StandsAs::Person(user_id) => user_id.as_str(),
    };
    let Some(text) = passphrase.map(|p| zeroize::Zeroizing::new(p.expose().to_owned())) else {
        return Err(io::Error::other(NO_PASSPHRASE_TO_JOIN_UNDER));
    };
    let limiting = kotton_identity::provisioning::attempt_limiting_for_user(runtime, user_id);
    kotton_crypto::daily_credential::assess(&text, kotton_crypto::daily_credential::required_entropy_bits_for(limiting))
        .map_err(|weak| io::Error::other(format!("{weak}; nothing was dialled")))?;
    if kotton_identity::provisioning::pin_is_set(&runtime.base_dir().join("users").join(user_id)) {
        match kotton_session::lock_policy::try_unlock_with_pin(runtime.base_dir(), user_id, &text, sessions)? {
            kotton_session::lock_policy::PinAttempt::Unlocked(token) => {
                sessions.write().unwrap().remove(&token);
            }
            kotton_session::lock_policy::PinAttempt::Wrong { attempts_remaining } => {
                return Err(io::Error::other(format!(
                    "this device already keeps your keys under a passphrase, and this is not it \
                     ({attempts_remaining} attempts remain); nothing was dialled"
                )));
            }
            kotton_session::lock_policy::PinAttempt::RateLimited { retry_after_secs } => {
                return Err(io::Error::other(format!(
                    "too many wrong passphrases here: try again in {retry_after_secs}s; nothing was dialled"
                )));
            }
        }
        kotton_identity::provisioning::copy_opens_under(runtime, user_id, &text).map_err(|e| {
            io::Error::other(format!(
                "the copy of your keys this device keeps does not open under this passphrase ({e:#}); nothing \
                 was dialled"
            ))
        })?;
    }
    Ok(Some(JoinPassphrase { text, limiting }))
}

/// The join's last step: tell the admitting device whether this one kept what
/// it was handed, and answer this device's person with what is then true.
///
/// `outcome` is what this device made of the payload — what
/// [`finalize_joined_node`] answered, or a refusal before it. A `PairFailed`
/// is said to the issuer in the same words, and stands whether or not the
/// issuer hears it: the issuer keeps nothing it was not told was kept. A
/// `PairingComplete` is said as `kept`, and stands only on the issuer's
/// sealed reply that it heard ([`JoinAnswer::kept`]). Without that reply the
/// issuer either stopped waiting
/// ([`kotton_peer::pairing::JOINER_KEEPS_WITHIN`]) and kept nothing, or kept
/// this device and the reply was lost; this side cannot tell which. So the
/// join is not reported complete: the session it minted is withdrawn, and
/// the person is told to check the other device and join again from it if it
/// does not list this one.
pub(crate) async fn answer_the_issuer(
    answer: JoinAnswer,
    sessions: &sessions::SessionMap,
    outcome: impl Into<JoinOutcome>,
) -> UserResponse {
    let JoinOutcome { here, there } = outcome.into();
    match here {
        UserResponse::PairFailed { reason } => {
            if let Err(e) = answer.refused(there.as_deref().unwrap_or(&reason)).await {
                tracing::warn!(error = %e, "the admitting device did not hear this join refused; it keeps nothing unheard");
            }
            UserResponse::PairFailed { reason }
        }
        complete => match answer.kept().await {
            Ok(()) => complete,
            Err(e) => {
                if let UserResponse::PairingComplete { session_token: Some(token), .. } = &complete {
                    sessions.write().unwrap().remove(token.expose());
                }
                tracing::warn!(error = %e, "the admitting device did not hear this join kept");
                UserResponse::PairFailed {
                    reason: format!(
                        "This device kept what it was handed, but the device admitting it did not \
                         confirm it heard so ({e}), so it may not have kept this device. Check there: \
                         if it does not list this device, join again from it — a second join keeps \
                         what this one wrote."
                    ),
                }
            }
        },
    }
}

/// What a ceremony's stream is told where the person who opened it left this device's doors
/// before it ended ([`unless_they_leave`]).
pub(crate) const ENDED_WHEN_YOU_LEFT: &str =
    "This ceremony ended when your unlock on this device closed: it holds none of your keys now, and \
     proves nothing for you. Nothing more was handed over; unlock and start it again";

/// Held by an admitting ceremony for as long as it runs, and let go of when it has ended: refused,
/// abandoned, or done with everything it records here. The other half hears of that end where the
/// stream does not say it, since a person may leave the stream after their yes.
pub type CeremonyEnded = tokio::sync::oneshot::Sender<()>;

/// Run `ceremony`, the task of a ceremony a person opened, until it ends or `ends` comes. Where
/// they leave first, the ceremony is dropped with every key it held, before its stream is told
/// so ([`ENDED_WHEN_YOU_LEFT`]); from then on it answers and proves nothing.
async fn unless_they_leave(
    ends: CeremonyEnd,
    tx: mpsc::Sender<UserResponse>,
    ceremony: impl std::future::Future<Output = ()>,
) {
    let left = tokio::select! {
        () = ceremony => false,
        () = ends.comes() => true,
    };
    if left {
        tracing::info!("a ceremony ended when the person who opened it left");
        let _ = tx.send(UserResponse::PairFailed { reason: ENDED_WHEN_YOU_LEFT.to_string() }).await;
    }
}

/// The device key of `user_id`, who issues: the key their ceremony proves and their new
/// device or node records, with the ceremony's end, which comes when they leave
/// ([`DeviceRuntime::key_for_a_ceremony`]). Refused where it does not read here, before
/// anything is opened or dialled.
fn issuing_key(runtime: &DeviceRuntime, user_id: &str) -> io::Result<(kotton_device_key::DeviceKey, CeremonyEnd)> {
    match runtime.key_for_a_ceremony(user_id) {
        Ok(Some(opened)) => Ok(opened),
        Ok(None) => Err(io::Error::other(
            "this device holds no device key of yours it can read: unlock first (`kotton id unlock`); \
             an identity with none here is given one by `kotton id recover`. Nothing was opened",
        )),
        Err(e) => Err(io::Error::other(format!("your device key could not be read here ({e}); nothing was opened"))),
    }
}

/// Issuer side of the streamed `device add` ceremony. Opens a bootstrap
/// listener, streams `PairAdvertising` (with the interim connection code) →
/// `PairShowCode` → `PairAwaitingPeer` → `PairTransferring` → `PairingComplete` |
/// `PairFailed`, and confirms the SAS via `PairConfirmCode`.
#[allow(clippy::too_many_arguments)]
pub async fn handle_device_add(
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    db: Arc<SqlitePool>,
    device_db: Arc<SqlitePool>,
    paired_keys: Arc<RwLock<HashSet<VerifyingKey>>>,
    pending: PendingConfirms,
    user_id: String,
    as_name: Option<String>,
    ttl_seconds: u64,
    port: u16,
    posture: Posture,
    ended: CeremonyEnded,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    let secrets = runtime.secrets();
    // This device announces its OWN name to the joiner; `--as`
    // overrides the persisted device name for this ceremony only.
    let self_name = match as_name {
        Some(n) => n,
        None => crate::config::ops::resolve_device_name(&device_db).await,
    };
    let identity_key = newest_identity_key(&runtime, &user_id)?;
    let (op_key, ends) = issuing_key(&runtime, &user_id)?;
    // A `Full` enrollment must hand over the whole data domain; enrolling one
    // with a partial capability would produce a device that reads files but is
    // silently absent from record sync. Fail the ceremony instead.
    let data_keys = resolve_data_keys(&user_id, secrets)?;
    if matches!(posture, Posture::Full) && data_keys.is_none() {
        return Err(io::Error::other(
            "cannot enroll a Full device: this device does not hold the complete \
             operational data capability (CEK + master_secret). Log in with the \
             recovery mnemonic on this device first, then retry.",
        ));
    }
    // A `Full` device is handed the person's log with their data keys, a
    // blind one is handed it alone, and every identity has an inception: a
    // log that cannot be read, or none, fails the ceremony for either before
    // anything is offered.
    let issuer_kel = kotton_identity::kel_store::load_chain(runtime.base_dir(), &user_id)
        .map_err(|e| io::Error::other(format!("read this person's log to hand: {e:#}")))?;
    if issuer_kel.is_empty() {
        match posture {
            Posture::Full => {
                return Err(io::Error::other(
                    "cannot enroll a Full device: this device holds no log for this person, and a \
                     device handed their data keys is handed their log with them",
                ))
            }
            Posture::BlindStorage => return Err(io::Error::other(no_log_for_a_blind_device("enroll"))),
            // A gateway is handed whom it serves and no log.
            Posture::Gateway => {}
        }
    }
    // The phrase-sealed recovery copy rides along: to a blind node, so a device holding only the
    // phrase can get it back from there, and to a computer of the person's, each of which holds
    // it. A gateway is handed nothing that opens anything.
    let issuer_recovery_bundle = match posture {
        Posture::Full | Posture::BlindStorage => {
            kotton_identity::provisioning::own_copies_to_hand(runtime.base_dir(), &user_id, Some(&identity_key))
                .unwrap_or_default()
        }
        Posture::Gateway => None,
    };
    // The person's drives, handed to a `Full` joiner with its payload so its
    // first `sync` has drives to reach (`drives_to_hand`).
    let Handout { handed: handed_drives, not_handed } = drives_to_hand(&db, &user_id).await;

    // Fresh offer id + pairing's socket, which this side listens on as the issuer. The
    // operational key crosses inside the ceremony's channel, not at the socket.
    let mut sid = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut sid);
    let (listen_addr, expires_at, endpoint) =
        open_pair_listener(kotton_peer::pairing::Ceremony::IssuerListens, port, ttl_seconds)
            .await
            .map_err(|e| io::Error::other(format!("open device-add listener: {e}")))?;
    let code = encode_connection_code(&sid, listen_addr);

    // Advertise an anonymous mDNS offer so a joiner on the same LAN
    // can discover this by browsing — no code, no typed address. Best-effort: if
    // mDNS is unavailable/blocked, the hand-carried code still works (the fallback
    // ladder). The handle is held in the ceremony task and withdraws the offer when
    // the ceremony ends. Skipped in local-only mode (same-machine dev/CI): the
    // multicast socket would make the OS firewall prompt, and discovery is moot when
    // both daemons share a host — the joiner uses the connection code.
    let mdns_offer = if kotton_peer::local_only() {
        None
    } else {
        match kotton_net::advertise_pairing_offer(
            &hex::encode(sid),
            listen_addr.port(),
        ) {
            Ok(offer) => Some(offer),
            Err(e) => {
                tracing::warn!("mDNS pairing advertisement failed (code still works): {e}");
                None
            }
        }
    };

    let (tx, rx) = mpsc::channel::<UserResponse>(16);
    // Owned handle for the ceremony task: `Arc`-backed, so this is the same
    // residency map the daemon holds, not a snapshot of it.
    let users: Arc<dyn crate::users::residency::Residency> = Arc::clone(&users);
    tokio::spawn(unless_they_leave(ends, tx.clone(), async move {
        // Let go of when this task is done, however it ends.
        let _ended = ended;
        // Hold the mDNS offer for the ceremony's lifetime; dropping it withdraws.
        let _mdns_offer = mdns_offer;
        if tx
            .send(UserResponse::PairAdvertising { code: kotton_wire::ipc::SecretText::new(code), expires_at })
            .await
            .is_err()
        {
            return;
        }
        let confirmer = StreamingConfirmer::new(tx.clone(), pending, std::time::Duration::from_secs(ttl_seconds));
        // The joiner's row is read in the person's rows before anything is
        // handed (`kotton_peer::pairing::JoinerRow`).
        let rows = PersonsRows { db: &db, user_id: &user_id };
        // Ended with its stream until the person's yes (#436); see
        // `StreamingConfirmer::unless_abandoned`.
        let Some(result) = confirmer.unless_abandoned(run_enroll_issuer_committed(
            &identity_key,
            op_key.signing_key(),
            sid,
            data_keys,
            posture,
            &self_name,
            runtime.peer_listen_addr(),
            endpoint,
            ttl_seconds,
            issuer_kel,
            issuer_recovery_bundle,
            handed_drives,
            &confirmer,
            &rows,
        )).await else {
            tracing::info!("device add ended with the stream that started it");
            return;
        };
        let frame = match result {
            Ok(enrolled) => {
                let _ = tx.send(UserResponse::PairTransferring).await;
                match finalize_enrolled_node(
                    match users.get(&user_id) {
                        Some(rt) => rt,
                        None => {
                            let _ = tx.send(UserResponse::Error {
                                message: format!("user runtime '{user_id}' is not loaded"),
                            }).await;
                            return;
                        }
                    }
                    .as_ref(),
                    &db,
                    &paired_keys,
                    &user_id,
                    posture,
                    enrolled,
                )
                .await
                {
                    Ok(node) => {
                        // The person's drives admit the device that enrolled
                        // them and nobody else until told: tell them of this
                        // one (`drive_devices`).
                        if posture == Posture::Full {
                            crate::users::drive_devices::introduce(&runtime, &db, &user_id, &node).await;
                        }
                        if posture == Posture::BlindStorage {
                            if let Some(store) = users.get(&user_id) {
                                first_drive_at(&runtime, &store, &db, &user_id, &node).await;
                                crate::users::drive_devices::introduce_others_to(&runtime, store.as_ref(), &db, &user_id, &node).await;
                            }
                        }
                        UserResponse::PairingComplete {
                            node,
                            session_token: None,
                            relay_offer: None,
                            not_handed,
                            nothing_sealed: None,
                            first_drive: None,
                        }
                    }
                    Err(NotRecorded::Refused(why)) => UserResponse::PairFailed {
                        reason: recorded_nothing_of("the device", &why),
                    },
                    Err(NotRecorded::Failed(e)) => UserResponse::PairFailed {
                        reason: format!("Added the device, but recording it here failed: {e}"),
                    },
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "device-add ceremony failed");
                UserResponse::PairFailed {
                    reason: ceremony_failure(&e),
                }
            }
        };
        let _ = tx.send(frame).await;
    }));
    Ok(rx)
}

/// The issuer half of the six-digit ceremony with the transport reversed, for a
/// gateway on a host this node can reach but that cannot reach this node. The
/// gateway printed a code — its address and the session id — and is listening;
/// this node dials it, shows the six digits it derives, and on the person's yes
/// admits it under `Posture::Gateway`. The gateway is handed whom it serves and
/// which relay to dial, and nothing that opens anything.
#[allow(clippy::too_many_arguments)]
pub async fn handle_gateway_enroll(
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    db: Arc<SqlitePool>,
    device_db: Arc<SqlitePool>,
    paired_keys: Arc<RwLock<HashSet<VerifyingKey>>>,
    pending: PendingConfirms,
    user_id: String,
    code: String,
    ttl_seconds: u64,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    use kotton_peer::pairing::{parse_connection_code, run_enroll_issuer_dialing};

    let (sid, addr) = parse_connection_code(code.trim())
        .map_err(|e| io::Error::other(format!("gateway code: {e}")))?;
    let secrets = runtime.secrets();
    let self_name = crate::config::ops::resolve_device_name(&device_db).await;
    let identity_key = load_signing_key(&user_id, secrets)?;
    let (op_key, ends) = issuing_key(&runtime, &user_id)?;
    let relay_url = runtime.reachability().nat().relay_url;
    if relay_url.is_empty() {
        return Err(io::Error::other(
            "this node has no relay set, so a gateway would have nothing to dial — \
             `kotton config relay set <url>` first",
        ));
    }
    let handout = kotton_wire::peer::GatewayHandout {
        user_id: user_id.clone(),
        relay_url,
        node_label: self_name.clone(),
    };

    let (tx, rx) = mpsc::channel::<UserResponse>(16);
    tokio::spawn(unless_they_leave(ends, tx.clone(), async move {
        if tx.send(UserResponse::PairConnecting).await.is_err() {
            return;
        }
        let confirmer = StreamingConfirmer::new(tx.clone(), pending, std::time::Duration::from_secs(ttl_seconds));
        let rows = PersonsRows { db: &db, user_id: &user_id };
        // Ended with its stream until the person's yes (#436); see
        // `StreamingConfirmer::unless_abandoned`.
        let Some(result) = confirmer.unless_abandoned(run_enroll_issuer_dialing(
            &identity_key,
            op_key.signing_key(),
            sid,
            addr,
            &self_name,
            runtime.peer_listen_addr(),
            Posture::Gateway,
            Vec::new(),
            None,
            Vec::new(),
            Some(handout),
            &confirmer,
            &rows,
        )).await else {
            tracing::info!("gateway enrolment ended with the stream that started it");
            return;
        };
        let frame = match result {
            Ok(enrolled) => {
                let _ = tx.send(UserResponse::PairTransferring).await;
                let store = match users.get(&user_id) {
                    Some(rt) => rt,
                    None => {
                        let _ = tx
                            .send(UserResponse::Error {
                                message: format!("user runtime '{user_id}' is not loaded"),
                            })
                            .await;
                        return;
                    }
                };
                match finalize_enrolled_node(
                    store.as_ref(),
                    &db,
                    &paired_keys,
                    &user_id,
                    Posture::Gateway,
                    enrolled,
                )
                .await
                {
                    Ok(node) => UserResponse::PairingComplete {
                        node,
                        session_token: None,
                        relay_offer: None,
                        not_handed: Vec::new(),
                        nothing_sealed: None,
                        first_drive: None,
                    },
                    Err(NotRecorded::Refused(why)) => UserResponse::PairFailed {
                        reason: recorded_nothing_of("the gateway", &why),
                    },
                    Err(NotRecorded::Failed(e)) => UserResponse::PairFailed {
                        reason: format!("Admitted the gateway, but recording it here failed: {e}"),
                    },
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "gateway-enrol ceremony failed");
                UserResponse::PairFailed {
                    reason: ceremony_failure(&e),
                }
            }
        };
        let _ = tx.send(frame).await;
    }));
    Ok(rx)
}

/// Joiner side of the streamed `device join` ceremony. Dials the issuer
/// using the interim connection `code` (sid + addr) and streams `PairConnecting` →
/// `PairShowCode` → `PairAwaitingPeer` → `PairTransferring` → `PairingComplete`
/// (with a session token) | `PairFailed`.
/// What a joiner will accept from the issuer's payload.
///
/// The issuer decides what it hands over (a `Posture`); the joiner decides what
/// it will keep. A vault holds no key and can be given none, so
/// it joins under `BlindOnly`: a payload carrying data keys is refused before
/// anything is written, and the keys the ceremony delivered
/// are dropped with the frame that carried them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinPolicy {
    /// Keep whatever the issuer's posture delivers — a device.
    Any,
    /// Keep only what a blind enrolment carries: the chain and the sealed
    /// recovery copy. Refuse a payload with keys in it.
    BlindOnly,
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_device_join(
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    db: Arc<SqlitePool>,
    device_db: Arc<SqlitePool>,
    sessions: sessions::SessionMap,
    pending: PendingConfirms,
    user_id: String,
    code: String,
    as_name: Option<String>,
    policy: JoinPolicy,
    stands: StandsAs,
    passphrase: Option<kotton_wire::ipc::SecretText>,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    // The passphrase the person's keys are sealed under here, judged before anything is
    // dialled ([`judge_the_join_passphrase`]).
    let passphrase = judge_the_join_passphrase(&runtime, &sessions, &stands, policy, passphrase)?;
    // Who joins: their key is announced and proved, and a key made for them is sealed or kept
    // only where the join completes. Refused here, before anything is dialled, where it cannot
    // be read and must be.
    let (join_key, ends) = runtime.key_a_join_announces(&stands).map_err(io::Error::other)?;
    // This device announces its OWN name to the issuer; `--as` overrides the
    // persisted device name for this ceremony only.
    let self_name = match as_name {
        Some(n) => n,
        None => crate::config::ops::resolve_device_name(&device_db).await,
    };

    // An empty code means "discover on the LAN" (an mDNS browse); a
    // non-empty code carries (sid, addr) directly (the interim/off-LAN fallback).
    let (sid, candidates): ([u8; 16], Vec<std::net::SocketAddr>) = if code.trim().is_empty() {
        if kotton_peer::local_only() {
            // No LAN in local-only mode — the multicast browse would prompt the
            // firewall and find nothing. Require the connection code instead.
            return Err(io::Error::other(
                "local-only pairing (KOTTON_PAIR_LOCAL_ONLY) has no LAN discovery — \
                 pass the connection code shown by `device add`",
            ));
        }
        let offers =
            kotton_net::browse_pairing_offers(std::time::Duration::from_secs(5))
                .map_err(|e| io::Error::other(format!("mDNS browse failed: {e}")))?;
        match offers.as_slice() {
            [] => {
                return Err(io::Error::other(
                    "no device is offering to pair on this network — run `device add` on your \
                     other device, or pass a connection code",
                ))
            }
            [offer] => {
                // The label is not on the wire; the joiner learns it over the
                // encrypted channel (PairInfo) after connecting. One offer → preselect.
                let raw = hex::decode(&offer.sid_hex)
                    .map_err(|e| io::Error::other(format!("bad offer sid hex: {e}")))?;
                let sid: [u8; 16] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::Error::other("offer sid must be 16 bytes"))?;
                // The peer advertises every interface address (Wi-Fi, VPN, IPv6,
                // link-local). Keep only the ones we can actually dial, IPv4 first —
                // picking one blindly is what made discovery a coin toss.
                let candidates =
                    kotton_peer::pairing::rank_dial_candidates(&offer.addresses);
                if candidates.is_empty() {
                    return Err(io::Error::other(
                        "the pairing offer advertised no address reachable from here — \
                         make sure both devices are on the same network",
                    ));
                }
                (sid, candidates)
            }
            offers => {
                return Err(io::Error::other(format!(
                    "{} devices are offering to pair; pick one by passing its connection code \
                     (name-based disambiguation is not wired yet)",
                    offers.len()
                )))
            }
        }
    } else {
        let (sid, mut addr) = parse_connection_code(&code)
            .map_err(|e| io::Error::other(format!("invalid connection code: {e}")))?;
        // A code minted from a `0.0.0.0` bind advertises an unspecified IP; treat it
        // as loopback (same-host). mDNS addresses are already concrete, so this only
        // affects the code path.
        if addr.ip().is_unspecified() {
            addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        (sid, vec![addr])
    };
    // The dial + handshake + human-comparison window.
    let ttl_seconds = 120u64;
    // Where this node answers the protocol, announced during the ceremony so the
    // issuer records that rather than the bootstrap socket (`announce_bytes`).
    let peer_listen_addr = runtime.peer_listen_addr();

    let (tx, rx) = mpsc::channel::<UserResponse>(16);
    // Owned handle for the ceremony task: `Arc`-backed, so this is the same
    // residency map the daemon holds, not a snapshot of it.
    let users: Arc<dyn crate::users::residency::Residency> = Arc::clone(&users);
    tokio::spawn(unless_they_leave(ends, tx.clone(), async move {
        if tx.send(UserResponse::PairConnecting).await.is_err() {
            return;
        }
        let confirmer = StreamingConfirmer::new(tx.clone(), pending, std::time::Duration::from_secs(ttl_seconds));
        // Rung 1 (mDNS/code + human SAS): the SAS comparison authenticates, so no
        // out-of-band key is pinned. Rungs 2/4 will pass the pinned issuer key.
        // Ended with its stream until the person's yes (#436); see
        // `StreamingConfirmer::unless_abandoned`.
        let Some(result) = confirmer.unless_abandoned(run_enroll_join_committed(
            join_key.signing_key(),
            sid,
            &candidates,
            &self_name,
            peer_listen_addr,
            &confirmer,
            None,
        )).await else {
            tracing::info!("device join ended with the stream that started it");
            return;
        };
        let frame = match result {
            Ok((joined, answer))
                if policy == JoinPolicy::BlindOnly
                    && joined.data_keys.is_some() =>
            {
                // Dropped here, unwritten: the vault never holds what it was
                // handed, and the issuer is told why in its answer.
                tracing::warn!("a vault refused a payload carrying keys");
                const VAULT: &str =
                    "this node is a vault: it keeps sealed bytes and holds no key, so enrol it blind";
                let refused = UserResponse::PairFailed {
                    reason: format!("{VAULT} (`{}`)", adds_instead(Posture::BlindStorage)),
                };
                answer_the_issuer(answer, &sessions, refused).await
            }
            Ok((joined, answer)) => {
                let _ = tx.send(UserResponse::PairTransferring).await;
                let outcome = finalize_joined_node(
                    &runtime, &*users,
                    &db,
                    &sessions,
                    &user_id,
                    join_key.to_seal(),
                    passphrase.as_ref(),
                    joined,
                )
                .await;
                let outcome = outcome_of_the_join(outcome, "This device was not joined: saving your keys failed");
                answer_the_issuer(answer, &sessions, outcome).await
            }
            Err(e) => {
                tracing::warn!(error = %e, "device-join ceremony failed");
                UserResponse::PairFailed {
                    reason: ceremony_failure(&e),
                }
            }
        };
        let _ = tx.send(frame).await;
    }));
    Ok(rx)
}


/// What an admit hands a blind node: the person's log, and their phrase-sealed recovery copy where
/// they have one. A log that cannot be read fails the admit, and so does none: a blind device is
/// handed the person's log, and every identity has an inception.
fn handed_to_a_blind_node(
    runtime: &DeviceRuntime,
    user_id: &str,
    identity: &ed25519_dalek::SigningKey,
) -> io::Result<(Vec<kotton_wire::kel::KelEvent>, Option<String>)> {
    let log = kotton_identity::kel_store::load_chain(runtime.base_dir(), user_id)
        .map_err(|e| io::Error::other(format!("read this person's log to hand: {e:#}")))?;
    if log.is_empty() {
        return Err(io::Error::other(no_log_for_a_blind_device("admit")));
    }
    let recovery = kotton_identity::provisioning::own_copies_to_hand(runtime.base_dir(), user_id, Some(identity));
    Ok((log, recovery.unwrap_or_default()))
}

/// How long a ceremony between this device and a host on this computer has, from its first word to
/// its last.
const HERE_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the other end of such a ceremony is waited for once one has said how it ended.
const BOTH_END_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// A host this device started itself, spoken to over the channel it was started with.
#[async_trait::async_trait]
pub trait HostAtStart: Send + Sync {
    /// Tell it `request`, and hear what it says from then on. An error where it does not run. What
    /// ends a join is its last frame ([`HostStarterRequest::Join`]), and a refused request gets an
    /// `Error` too, so no second join is told until the first has ended. A host that ends says
    /// nothing.
    async fn tell(&self, request: &HostStarterRequest) -> io::Result<broadcast::Receiver<UserResponse>>;
}

/// Why a host on this computer was not admitted. Nothing is recorded of it here.
#[derive(Debug, PartialEq, Eq)]
pub enum NotAdmitted {
    /// It proved a key other than the one held, and was handed nothing.
    AnotherKey,
    /// The digits the two ends derived are not the same, and it was handed nothing.
    DigitsDiffer,
    Failed(String),
}

impl From<io::Error> for NotAdmitted {
    fn from(e: io::Error) -> Self {
        Self::Failed(e.to_string())
    }
}

/// The one key a joiner may prove, then the person's own rows.
struct OnlyThisKey<'a> {
    key: [u8; 32],
    then: PersonsRows<'a>,
    refused: AtomicBool,
}

#[async_trait::async_trait]
impl kotton_peer::pairing::JoinerRow for OnlyThisKey<'_> {
    async fn refused_for(&self, key: &VerifyingKey) -> io::Result<Option<String>> {
        if *key.as_bytes() != self.key {
            self.refused.store(true, Ordering::SeqCst);
            return Ok(Some("what answered proved another key than the host's".to_owned()));
        }
        self.then.refused_for(key).await
    }
}

/// The six digits, compared by this device with those the host derived, which it says over the
/// channel it was started with. The host is told the verdict there, and nobody is shown a digit.
struct BothDigits<'a> {
    host: &'a dyn HostAtStart,
    /// The digits the host derived, and the token its verdict is told by.
    theirs: tokio::sync::Mutex<tokio::sync::oneshot::Receiver<(SecretText, u32)>>,
    differ: AtomicBool,
}

#[async_trait::async_trait]
impl kotton_peer::pair_channel::SasConfirmer for BothDigits<'_> {
    async fn confirm(&self, sas: u32, _peer_label: Option<&str>) -> bool {
        let Ok((token, theirs)) = (&mut *self.theirs.lock().await).await else { return false };
        let matches = sas == theirs;
        self.differ.store(!matches, Ordering::SeqCst);
        self.host.tell(&HostStarterRequest::Digits { token, matches }).await.is_ok() && matches
    }
}

/// Hear the host's join to its end, and hand its digits on. How it ended, as the host says it.
async fn hear_the_join(
    mut hears: broadcast::Receiver<UserResponse>,
    digits: tokio::sync::oneshot::Sender<(SecretText, u32)>,
) -> String {
    let mut digits = Some(digits);
    loop {
        match hears.recv().await {
            Ok(UserResponse::PairShowCode { token, sas, .. }) => {
                if let Some(digits) = digits.take() {
                    let _ = digits.send((token, sas));
                }
            }
            Ok(UserResponse::PairingComplete { .. }) => return "it joined".into(),
            Ok(UserResponse::PairFailed { reason: said } | UserResponse::Error { message: said }) => return said,
            Err(broadcast::error::RecvError::Closed) => return "it says nothing more".into(),
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
        }
    }
}

/// **Admit the host this device started on this computer, with no code carried and no digits
/// shown**. `key` is the host's, kept since it was set up; who calls this has the person's yes,
/// which is the act that asked for the host.
///
/// The ceremony is the one every device takes, on 127.0.0.1 alone: its offer is announced nowhere,
/// and its code is handed to the host over the channel it was started with. The host is refused
/// before anything is handed unless it proves `key`, and all six digits each end derived are
/// compared. It is handed what any blind node is.
///
/// Where this answers an error the host's join may still be under way, and its caller ends the host.
#[allow(clippy::too_many_arguments)]
pub async fn admit_host_here(
    runtime: &DeviceRuntime,
    store: &kotton_store::runtime::user::UserStore,
    db: &Arc<SqlitePool>,
    device_db: &SqlitePool,
    paired_keys: &Arc<RwLock<HashSet<VerifyingKey>>>,
    user_id: &str,
    key: [u8; 32],
    host: &dyn HostAtStart,
) -> Result<(), NotAdmitted> {
    let self_name = crate::config::ops::resolve_device_name(device_db).await;
    let identity_key = load_signing_key(user_id, runtime.secrets())?;
    let (op_key, ends) = issuing_key(runtime, user_id)?;
    let (log, recovery) = handed_to_a_blind_node(runtime, user_id, &identity_key)?;
    let sid: [u8; 16] = rand::random();
    let opened = kotton_peer::pairing::open_pair_listener_here(kotton_peer::pairing::Ceremony::IssuerListens).await;
    let (at, listener) = opened.map_err(|e| NotAdmitted::Failed(format!("{e:#}")))?;

    let code = SecretText::new(encode_connection_code(&sid, at));
    let hears = host.tell(&HostStarterRequest::Join { user_id: user_id.to_owned(), code }).await?;
    let (says, theirs) = tokio::sync::oneshot::channel();
    let digits = BothDigits { host, theirs: theirs.into(), differ: AtomicBool::new(false) };
    let rows = OnlyThisKey { key, then: PersonsRows { db, user_id }, refused: AtomicBool::new(false) };
    let ceremony = async {
        let mut ours = std::pin::pin!(run_enroll_issuer_committed(
            &identity_key,
            op_key.signing_key(),
            sid,
            None,
            Posture::BlindStorage,
            &self_name,
            runtime.peer_listen_addr(),
            listener,
            HERE_WITHIN.as_secs(),
            log,
            recovery,
            Vec::new(),
            &digits,
            &rows,
        ));
        tokio::select! {
            ended = &mut ours => ended,
            said = hear_the_join(hears, says) => match tokio::time::timeout(BOTH_END_WITHIN, ours).await {
                Ok(ended) => ended,
                Err(_) => Err(anyhow::anyhow!("the host ended the ceremony: {said}")),
            },
        }
    };
    let ended = tokio::select! {
        ended = tokio::time::timeout(HERE_WITHIN, ceremony) => ended.unwrap_or_else(|_| Err(anyhow::anyhow!("the host did not answer in time"))),
        () = ends.comes() => Err(anyhow::anyhow!(ENDED_WHEN_YOU_LEFT)),
    };
    let enrolled = ended.map_err(|e| match (digits.differ.load(Ordering::SeqCst), rows.refused.load(Ordering::SeqCst)) {
        (true, _) => NotAdmitted::DigitsDiffer,
        (_, true) => NotAdmitted::AnotherKey,
        _ => NotAdmitted::Failed(format!("{e:#}")),
    })?;
    let recorded = finalize_enrolled_node(store, db, paired_keys, user_id, Posture::BlindStorage, enrolled).await;
    let node = recorded.map_err(|e| NotAdmitted::Failed(format!("the host kept what it was handed, and was not recorded here: {e}")))?;
    crate::users::drive_devices::introduce_others_to(runtime, store, db, user_id, &node).await;
    Ok(())
}

/// The vault an admit is held to, and why: the vault whose operator credential
/// this person keeps pins its vault's key (`OperatorCredential.vault`).
#[derive(Debug, Clone)]
pub struct PinnedVault {
    /// The vault, as its operator credential names it — for the refusal's sentence.
    pub vault: String,
    /// The vault's operational key the credential pins.
    pub key: [u8; 32],
}

/// The six digits, confirmed by the key instead of by a person.
///
/// Only ever handed to a ceremony that holds the other end to a pinned key
/// ([`kotton_peer::pairing::Transport::pinned_to`]): the vault signs its key
/// over the channel's transcript, and the ceremony is refused before anything
/// is handed over if that key is not the pinned one, so a node between the two
/// cannot pass however the digits are answered. Emits no frame — there is
/// nothing for a person to read, and never a code to fall back to.
///
/// It holds the stream's confirmer only to mark the yes on it
/// ([`StreamingConfirmer::confirmed_by_key`]): past the key's yes the payload
/// crosses, and the ceremony is held to the same rule as one a person
/// confirmed — not abandoned when its stream closes (#436).
struct TheKeyConfirms<'a>(&'a StreamingConfirmer);

#[async_trait::async_trait]
impl kotton_peer::pair_channel::SasConfirmer for TheKeyConfirms<'_> {
    async fn confirm(&self, _sas: u32, _peer_label: Option<&str>) -> bool {
        self.0.confirmed_by_key();
        true
    }
}

/// What the person is told when the vault that answered is not the one the
/// credential pins: both keys, and that nothing left this device.
fn not_the_pinned_vault(vault: &str, refused: &kotton_peer::pairing::NotThePinnedKey) -> String {
    format!(
        "the vault that answered is not the vault your operator credential for '{vault}' pins: \
         it proved key {}, and the credential pins {} — nothing was handed over. The vault that \
         answered is not the vault the credential was enrolled with, and no six digits stand in \
         for its key.",
        hex::encode(refused.answered),
        hex::encode(refused.pinned),
    )
}

/// The one `device add` that adds a device of `posture`, as data the refusals
/// interpolate and the test holds — so no test has to pick a command out of
/// prose, and a sentence that named a second `device add` would fail the test
/// that counts them.
///
/// It has no spelling of its own: the words are
/// `kotton_schemas::membership::device_add_word`, the total map over `Posture`
/// the shell's grammar reads too. Every posture has a line, so this has no
/// `None` for a caller to fall into. `cargo xtask device-add-check` holds that
/// no `device add --` is spelled under `core/` outside tests and comments.
fn adds_instead(posture: Posture) -> String {
    use kotton_schemas::membership::{device_add_word, DeviceAddWord};
    match device_add_word(posture) {
        DeviceAddWord::Bare => "device add".to_owned(),
        word @ (DeviceAddWord::Flag(_) | DeviceAddWord::FlagWithValue { .. }) => {
            format!("device add {word}")
        }
    }
}

/// A vault's invite as its code names it: where the ceremony
/// meets and under which words, the key the meeting relay must prove before it
/// is dialled, and the key the vault must prove inside the channel. It carries
/// no admission key: the ceremony's door is a door for strangers, which the
/// relay opens to the dial with no tag whatever its rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invited {
    pub(crate) invite: Invite,
    /// The meeting relay's list of addresses, as the invite wrote it: what the relay
    /// offered in the ceremony's last frame names it by (kotton-protocol, "An address says its
    /// kind, and a key may have more than one").
    pub(crate) relay_addresses: kotton_wire::address::AddressList,
    pub(crate) relay_key: [u8; 32],
    pub(crate) vault_key: [u8; 32],
}

/// What an admit is handed, read: a vault's invite, or a listening vault's
/// connection code.
#[derive(Debug)]
enum AdmitCode {
    Invite(Invited),
    Dial([u8; 16], std::net::SocketAddr),
}

/// What an admit says of an invite in the form that named no key.
pub(crate) const KEYLESS_INVITE: &str = "this invite is in the form that names no key (`relay#words`), so \
     neither its relay nor its vault could be held to anything — ask for the invite again: an invite \
     now begins `kotton-invite:`";

/// Read the code an admit is handed. A code in the one grammar is read by its
/// one parser (`kotton_wire::line::Code`): a vault's invite is admitted, and a
/// relay's invite or an instance's line is refused naming what takes it. A
/// `relay#words` invite named no key, and is refused. Anything else is a
/// listening vault's connection code.
fn read_admit_code(code: &str) -> io::Result<AdmitCode> {
    use kotton_wire::line::{Code, InviteCode, INVITE_PREFIX, LINE_PREFIX};
    let code = code.trim();
    if code.starts_with(INVITE_PREFIX) || code.starts_with(LINE_PREFIX) {
        return match Code::parse(code).map_err(io::Error::other)? {
            Code::Invite(code @ InviteCode::Vault { .. }) => {
                let hint = code.relay_hint();
                let InviteCode::Vault { key, words, relay_key, relay_addresses } = code else { unreachable!() };
                if hint.is_empty() {
                    return Err(io::Error::other(
                        "this vault's invite names no address its meeting relay is reached at (kind 1), so nothing \
                         was admitted",
                    ));
                }
                Ok(AdmitCode::Invite(Invited {
                invite: Invite::meeting(&hint, &words),
                relay_addresses,
                relay_key,
                vault_key: key,
            }))
            }
            Code::Invite(InviteCode::Relay { .. }) => Err(io::Error::other(
                "this is a relay's invite: it is stood at, not admitted — paste it at Settings' door, or \
                 `relay set <invite>` on this device",
            )),
            Code::Line(_) => Err(io::Error::other(
                "this is a vault's or a relay's line, which names an instance and makes nobody a member — an \
                 admit takes a vault's invite (`kotton-invite:vault:…`)",
            )),
        };
    }
    if code.contains('#') {
        return Err(io::Error::other(KEYLESS_INVITE));
    }
    let (sid, addr) = kotton_peer::pairing::parse_connection_code(code)
        .map_err(|e| io::Error::other(format!("connection code: {e}")))?;
    Ok(AdmitCode::Dial(sid, addr))
}

/// The relay an invite met at, as the line the ceremony's last frame offers it
/// in: its key, and its list of addresses as the invite wrote it.
pub(crate) fn relay_offered(addresses: &kotton_wire::address::AddressList, key: [u8; 32]) -> String {
    kotton_wire::line::InstanceLine {
        kind: kotton_wire::ipc::OperatedService::Relay,
        addresses: Some(addresses.clone()),
        key,
        relay: None,
    }
    .to_text()
}

/// What the person is told when the vault that answered is not the one the
/// invite names: both keys, and that nothing left this device.
fn not_the_invited_vault(refused: &kotton_peer::pairing::NotThePinnedKey) -> String {
    format!(
        "the vault that answered is not the vault the invite names: it proved key {}, and the invite names {} \
         — nothing was handed over. Whoever answered holds the invite's words and not the vault's key; ask \
         for the invite again.",
        hex::encode(refused.answered),
        hex::encode(refused.pinned),
    )
}

/// What the person is told when the relay an invite meets at is not the one
/// it names.
fn not_the_invited_relay(refused: &kotton_peer::pairing::NotTheInvitedRelay) -> String {
    format!(
        "the relay at {} did not prove the key the invite names, so it was not dialled and nothing was handed \
         over ({}). Check that the invite was pasted whole, or ask for it again.",
        refused.url, refused.why
    )
}

/// The identity's key, where the one this device holds is the newest that the person's log names
/// here. A host takes a device, and a device that joins takes the one that admits it, only under
/// that one. A device whose log has not heard of a rotation
/// made elsewhere cannot know that its key was replaced, and is answered the key it holds.
pub fn newest_identity_key(runtime: &DeviceRuntime, user_id: &str) -> io::Result<ed25519_dalek::SigningKey> {
    let held = load_signing_key(user_id, runtime.secrets())?;
    match runtime.user_current_key(user_id) {
        Some(newest) if newest != held.verifying_key().to_bytes() => Err(io::Error::other(
            "the key of your identity on this computer has been replaced by a newer one, so nothing was dialled \
             and nothing was handed over. Run this on the computer where your identity was made or last recovered",
        )),
        _ => Ok(held),
    }
}

/// Admit a vault by its invite, or a node **listening** for this one by its
/// code, under `posture`. Only `BlindStorage` is
/// admitted this way today — a vault. A Full device joins the other way round,
/// dialling this node, because what it receives is not something to send to
/// whoever printed a code.
///
/// **An invite is held to the two keys its code names**: the meeting relay must prove its key before it is dialled
/// ([`kotton_peer::pairing::NotTheInvitedRelay`]), and the vault must prove its
/// key inside the channel before this side says anything about itself
/// ([`kotton_peer::pairing::NotThePinnedKey`]). A stand-in at either is refused
/// and nothing is handed over. Nothing is dialled by a device whose key the
/// person's log has replaced ([`newest_identity_key`]). The six digits stay the standing check: an
/// invite is a bearer at member level, and the person compares them.
///
/// `pinned`, when given, is the vault the person's operator credential names
/// (`vault invite <v> --me`): the invite must be one and name the
/// same key, the six digits are confirmed by the key ([`TheKeyConfirms`]) and
/// never shown, and a vault that proves another key is refused before anything
/// is handed over.
#[allow(clippy::too_many_arguments)]
pub async fn handle_device_admit(
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    db: Arc<SqlitePool>,
    device_db: Arc<SqlitePool>,
    paired_keys: Arc<RwLock<HashSet<VerifyingKey>>>,
    pending: PendingConfirms,
    user_id: String,
    code: String,
    ttl_seconds: u64,
    posture: Posture,
    pinned: Option<PinnedVault>,
    ended: CeremonyEnded,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    use kotton_peer::pairing::{run_enroll_issuer_dialing, run_enroll_issuer_relayed};

    admits_by_code(posture)?;
    let admit = read_admit_code(&code)?;
    let invite = match &admit {
        AdmitCode::Invite(invited) => Some(invited),
        AdmitCode::Dial(..) => None,
    };
    match (&pinned, invite) {
        (Some(_), None) => {
            return Err(io::Error::other(
                "an admit held to an operated vault takes the invite its operator minted (`kotton-invite:vault:…`); \
                 a connection code dials a port, and is not one",
            ))
        }
        // The credential and the code must name one vault, or the admit is
        // refused before anything is dialled.
        (Some(p), Some(inv)) if p.key != inv.vault_key => {
            return Err(io::Error::other(format!(
                "the vault this invite names is not the vault your operator credential for '{}' pins: the invite \
                 names key {}, and the credential pins {} — nothing was dialled, and nothing was handed over",
                p.vault,
                hex::encode(inv.vault_key),
                hex::encode(p.key)
            )))
        }
        _ => {}
    }
    let self_name = crate::config::ops::resolve_device_name(&device_db).await;
    let identity_key = newest_identity_key(&runtime, &user_id)?;
    let (op_key, ends) = issuing_key(&runtime, &user_id)?;
    let (issuer_kel, issuer_recovery_bundle) = handed_to_a_blind_node(&runtime, &user_id, &identity_key)?;
    // Admitting an invite never sets this device's relay: a device that has
    // none is offered the relay the vault was met at, by its key, in the
    // ceremony's last frame, and stands there only on the person's yes. A
    // device that has one keeps it; the vault reserves at its own and the
    // pair resolves the difference.
    let own_relay_url = runtime.reachability().nat().relay_url;
    let Handout { handed: handed_drives, not_handed } = drives_to_hand(&db, &user_id).await;
    let relay_offer = invite
        .filter(|_| own_relay_url.is_empty())
        .map(|inv| relay_offered(&inv.relay_addresses, inv.relay_key));

    let (tx, rx) = mpsc::channel::<UserResponse>(16);
    tokio::spawn(unless_they_leave(ends, tx.clone(), async move {
        // Let go of when this task is done, however it ends.
        let _ended = ended;
        if tx.send(UserResponse::PairConnecting).await.is_err() {
            return;
        }
        let streaming = StreamingConfirmer::new(tx.clone(), pending, std::time::Duration::from_secs(ttl_seconds));
        let by_key = TheKeyConfirms(&streaming);
        let confirmer: &dyn kotton_peer::pair_channel::SasConfirmer = match &pinned {
            Some(_) => &by_key,
            None => &streaming,
        };
        let rows = PersonsRows { db: &db, user_id: &user_id };
        // Ended with its stream until the comparison is answered yes, by the
        // person or by the pinned key (#436); see
        // `StreamingConfirmer::unless_abandoned`.
        let ceremony = async { match &admit {
            AdmitCode::Invite(inv) => {
                // The ceremony's one dial presents no key of the relay's: it
                // opens a door for strangers (`kotton_peer::pairing::dial_invite`).
                run_enroll_issuer_relayed(
                    &inv.invite,
                    inv.relay_key,
                    &identity_key,
                    op_key.signing_key(),
                    &self_name,
                    runtime.peer_listen_addr(),
                    &own_relay_url,
                    posture,
                    issuer_kel,
                    issuer_recovery_bundle,
                    handed_drives,
                    confirmer,
                    Some(inv.vault_key),
                    &rows,
                )
                .await
            }
            AdmitCode::Dial(sid, addr) => {
                run_enroll_issuer_dialing(
                    &identity_key,
                    op_key.signing_key(),
                    *sid,
                    *addr,
                    &self_name,
                    runtime.peer_listen_addr(),
                    posture,
                    issuer_kel,
                    issuer_recovery_bundle,
                    handed_drives,
                    None,
                    confirmer,
                    &rows,
                )
                .await
            }
        } };
        let Some(result) = streaming.unless_abandoned(ceremony).await else {
            tracing::info!("admit by code ended with the stream that started it");
            return;
        };
        let frame = match result {
            Ok(enrolled) => {
                let _ = tx.send(UserResponse::PairTransferring).await;
                let store = match users.get(&user_id) {
                    Some(rt) => rt,
                    None => {
                        let _ = tx
                            .send(UserResponse::Error {
                                message: format!("user runtime '{user_id}' is not loaded"),
                            })
                            .await;
                        return;
                    }
                };
                let the_vaults_rule = refused_as(&runtime, enrolled.node.clone(), &user_id);
                match keep_the_admitted(
                    the_vaults_rule,
                    store.as_ref(),
                    &db,
                    &paired_keys,
                    &user_id,
                    posture,
                    enrolled,
                )
                .await
                {
                    Ok(node) => {
                        if posture == Posture::Full {
                            crate::users::drive_devices::introduce(&runtime, &db, &user_id, &node).await;
                        }
                        if posture == Posture::BlindStorage {
                            first_drive_at(&runtime, &store, &db, &user_id, &node).await;
                            crate::users::drive_devices::introduce_others_to(&runtime, store.as_ref(), &db, &user_id, &node).await;
                        }
                        UserResponse::PairingComplete {
                            node,
                            session_token: None,
                            relay_offer,
                            not_handed,
                            nothing_sealed: None,
                            first_drive: None,
                        }
                    }
                    Err(reason) => UserResponse::PairFailed { reason },
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "admit-by-code ceremony failed");
                let reason = match (
                    &pinned,
                    e.downcast_ref::<kotton_peer::pairing::NotThePinnedKey>(),
                    e.downcast_ref::<kotton_peer::pairing::NotTheInvitedRelay>(),
                ) {
                    (Some(p), Some(refused), _) => not_the_pinned_vault(&p.vault, refused),
                    (None, Some(refused), _) => not_the_invited_vault(refused),
                    (_, _, Some(refused)) => not_the_invited_relay(refused),
                    _ => ceremony_failure(&e),
                };
                UserResponse::PairFailed { reason }
            }
        };
        let _ = tx.send(frame).await;
    }));
    Ok(rx)
}

/// **The person's first drive, at the vault just enrolled, if it is the
/// first** (kotton-protocol's storage model; [`crate::users::drive_verbs::make_first`]): made by this
/// device, the one that enrols it, before the enrolment answers, so the
/// person runs no verb for it. A vault enrolled after the first is a place for
/// drives and is given nothing. Where the one it was on is gone and another is to keep it
/// (`drives::replace_begun`), it keeps the name its person gave it.
/// What it did is logged; an enrolment it could not make `personal` at still stands, and `status`
/// then says `personal` is not found (`crate::users::pins`).
async fn first_drive_at(runtime: &DeviceRuntime, store: &kotton_store::runtime::user::UserStore, db: &Arc<SqlitePool>, user_id: &str, node: &kotton_wire::peer::PairedNode) {
    use crate::users::drive_verbs::{make_first, MadeFirst};
    let replacing = kotton_peer::daemon::drives::replace_begun(db, user_id, kotton_schemas::FIRST_DRIVE_ID).await;
    let called = match replacing {
        Ok(replacing) => replacing.and_then(|replacing| replacing.called),
        Err(e) => return tracing::warn!(user_id, vault = %node.id, error = %e, "personal was not made at the vault just enrolled: what it is called was not read"),
    };
    match make_first(runtime, store, db, user_id, &node.public_key, called.as_deref()).await {
        Ok(MadeFirst::Made) => tracing::info!(user_id, vault = %node.id, "personal is made at the first vault"),
        Ok(MadeFirst::Kept) => tracing::info!(user_id, vault = %node.id, "personal lives on another vault; this one is a place for drives"),
        Ok(MadeFirst::Unanswered(vaults)) => tracing::warn!(
            user_id,
            vault = %node.id,
            unanswered = %vaults.join(", "),
            "a vault did not answer, so whether personal is kept there cannot be told; none was made"
        ),
        Ok(MadeFirst::Making(why)) => tracing::info!(user_id, vault = %node.id, why, "another device is making a drive; this one made none, and follows what it makes at its next pass"),
        Err(e) => tracing::warn!(user_id, vault = %node.id, error = %e, "personal was not made at the vault just enrolled"),
    }
}

/// Keep the vault an admit's ceremony enrolled — **after** its rule is read,
/// and only if it keeps for this device: `the_vaults_rule` is [`refused_as`]
/// for the admit, and is awaited before anything is written. A refusal ends
/// the admit with the vault's words ([`not_kept_as`]) and nothing recorded
/// here: no row, no drive, no key on the allowlist, no member. There is
/// nothing to withdraw, so there is no withdrawal path (#157).
///
/// Why the rule can be read first: what it asks is the vault's own record,
/// which the vault wrote before it answered that it kept the join
/// ([`answer_the_issuer`] follows [`finalize_joined_node`] on its side), and
/// the ceremony returned only on that answer. The question is a dial to the
/// node the ceremony learned ([`kotton_peer::pairing::EnrolledNode::node`],
/// which [`finalize_enrolled_node`] returns unchanged; the store names the row
/// it records), and a dial reads no row: [`kotton_peer::dialer::Dialer::connect`] takes the node
/// it is handed.
///
/// `Err` is the `PairFailed` reason. A row the store refuses ended the
/// ceremony before anything was handed (see the module's header), and
/// [`finalize_enrolled_node`] reads it again before it keeps anything, so that
/// refusal keeps nothing here either and is said as a refusal. A write that
/// fails part-way through it for another reason is said as such; that
/// function is not one transaction.
#[allow(clippy::too_many_arguments)]
async fn keep_the_admitted(
    the_vaults_rule: impl std::future::Future<Output = Option<Refused>>,
    member_store: &dyn kotton_peer::membership::MemberStore,
    db: &Arc<SqlitePool>,
    paired_keys: &Arc<RwLock<HashSet<VerifyingKey>>>,
    user_id: &str,
    posture: Posture,
    enrolled: kotton_peer::pairing::EnrolledNode,
) -> Result<kotton_wire::peer::PairedNode, String> {
    if let Some(refused) = the_vaults_rule.await {
        return Err(not_kept_as(user_id, &refused));
    }
    finalize_enrolled_node(member_store, db, paired_keys, user_id, posture, enrolled)
        .await
        .map_err(|not| match not {
            NotRecorded::Refused(why) => recorded_nothing_of("the vault", &why),
            NotRecorded::Failed(e) => format!("Admitted, but recording the node failed: {e}"),
        })
}

/// What the admitting device's person is told when its store refused the
/// row of a node `what` names after the ceremony ended: the node kept what it
/// was handed, and this device kept nothing ([`NotRecorded::Refused`]). The
/// ceremony read the same row before it handed anything, and no writer of this
/// build stores the shape the store refuses, so this build's own writers do
/// not bring it about; where it is said, it is said as a refusal and never as
/// a write that failed.
fn recorded_nothing_of(what: &str, why: &str) -> String {
    format!(
        "This device recorded nothing of {what}, which kept what it was handed and calls the join complete: \
         {why}. Pair again once that is resolved."
    )
}

/// Why a blind device is not enrolled or admitted (`verb`) by a device holding
/// no log for the person: it is handed their log, so it can later admit a
/// device or weigh a recovery claim by it, and every identity has an inception.
fn no_log_for_a_blind_device(verb: &str) -> String {
    format!(
        "cannot {verb} a blind device: this device holds no log for this person, and a \
         device that keeps their things blind is handed their log"
    )
}

/// The one posture an admit by code takes, refused before anything else runs.
/// It is also why [`refused_as`] says a vault's verb only to a vault: the admit
/// is its one caller, and a Full admit never reaches the ceremony,
/// so it never reaches the check after it. That check holds no posture test of its
/// own, since this one is what makes it unnecessary.
///
/// A refusal says why and names the command that adds such a device instead —
/// carrying the posture asked for, so a gateway is not sent to `device join`,
/// since it prints the code and this node admits it.
/// One match decides both, so the posture it admits never reaches a sentence
/// and every posture it refuses has one; a new posture fails to compile here.
fn admits_by_code(posture: Posture) -> io::Result<()> {
    let instead = match posture {
        Posture::BlindStorage => return Ok(()),
        Posture::Full => format!(
            "A device that would hold keys joins the other way round: run `{}` here and \
             `device join <code>` on it",
            adds_instead(posture)
        ),
        Posture::Gateway => format!(
            "A gateway is admitted by its own code: the gateway prints the code, and this \
             node admits it with `{}`",
            adds_instead(posture)
        ),
    };
    Err(io::Error::other(format!(
        "an invite admits a vault, and a vault keeps what it cannot read — so this \
         door takes the blind posture only. {instead}"
    )))
}

/// How long the admit waits to hear whether the vault keeps for this device.
/// A relayed vault reserves for the new pair on its registrar's next pass, a
/// second or so, and a dial in that gap is answered by nobody; past this, the
/// admit completes unchecked and the first sync is where a refusal shows.
const STANDING_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a refusal must hold before the admit reports it. The vault records
/// its half of the pairing *after* the channel closes, and this device's half
/// completes when the channel does, so the first answer can predate the
/// vault's record: a re-admit under the right name is refused as the old
/// tenant until the vault has written the new one. A refusal that is still the
/// answer this long after it was first heard is the vault's standing, not its
/// lag; an answer in between clears it.
const REFUSAL_HOLDS: std::time::Duration = std::time::Duration::from_secs(5);

/// A vault's refusal to keep for this device under the name it asked as:
/// which of two kinds the vault said it is, and the vault's sentence, which is
/// printed as data and read for nothing ([`not_kept_as`]). Held only until
/// the admit has said it; nothing of it is stored or logged.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refused {
    kind: kotton_wire::ipc::NotPairedAsKind,
    sentence: String,
}

/// Whether `answer` is a vault's refusal to keep for this device: its own
/// answer ([`UserResponse::NotPairedAs`]) and nothing else. An `Error` is not,
/// whatever its words — a node that is not a vault answers a vault's verb with
/// an error that says nothing of this device's standing there, and a vault of
/// an earlier build that refuses in an `Error` leaves the admit unchecked, as
/// one that cannot be reached does. The decision is the answer's name; no
/// word of the sentence is read.
fn refusal_in(answer: UserResponse) -> Option<Refused> {
    match answer {
        UserResponse::NotPairedAs { kind, message } => Some(Refused { kind, sentence: message }),
        _ => None,
    }
}

/// Ask the vault an admit's ceremony just enrolled — before this device
/// records it ([`keep_the_admitted`]) — under this device's own user, whether
/// it keeps for this device — `VaultCapacity`, a tenant's verb, which the vault answers
/// only to a key paired to the pool the request names. The vault's refusal
/// ([`refusal_in`]), when it holds for [`REFUSAL_HOLDS`]; `None` when it
/// answers anything else, or cannot be reached within [`STANDING_WAIT`].
///
/// This is the whole of the check that the name the vault was given
/// (`kvaultd invite <name>`) is the name this device syncs as: the pairing says
/// which pool the device's key is in, and every later request names the
/// device's user, so the one question that compares them is a request. It adds
/// nothing to the enrolment and nothing to the wire — a verb the device would
/// say at its first sync anyway, said before the person has anything to sync.
async fn refused_as(runtime: &DeviceRuntime, node: kotton_wire::peer::PairedNode, user_id: &str) -> Option<Refused> {
    let started = tokio::time::Instant::now();
    let mut refused: Option<(tokio::time::Instant, Refused)> = None;
    loop {
        // One attempt, bounded: a dial down the whole NAT ladder can outlast
        // the wait on its own.
        let attempt = async {
            let client = runtime.open_peer_client(node.clone(), user_id, None).await.ok()?;
            client
                .send_to_vault(&kotton_wire::ipc::VaultPeerRequest::VaultCapacity {
                    user_id: user_id.to_string(),
                })
                .await
                .ok()
        };
        let answer = tokio::time::timeout(REFUSAL_HOLDS, attempt).await.ok().flatten();
        match answer.map(refusal_in) {
            // The vault's refusal of a stranger, and nothing else.
            Some(Some(now)) => {
                let since = refused.as_ref().map_or_else(tokio::time::Instant::now, |(t, _)| *t);
                if since.elapsed() >= REFUSAL_HOLDS {
                    return Some(now);
                }
                refused = Some((since, now));
            }
            Some(None) => return None,
            None => {}
        }
        if started.elapsed() >= STANDING_WAIT + REFUSAL_HOLDS {
            if refused.is_none() {
                tracing::warn!(node = %node.id, "the admitted vault did not answer in time; its standing is unchecked");
            }
            return refused.map(|(_, refused)| refused);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// What the admit prints when the vault its ceremony reached refuses this
/// device: the vault's own sentence, printed as data and to the one stated
/// length ([`kotton_wire::note::quoted_cut`]) after this device's own words,
/// that this device kept nothing of it
/// ([`keep_the_admitted`] reads the refusal before it writes), and what to
/// type. When the vault says it holds this device's key under another pool
/// ([`kotton_wire::ipc::NotPairedAsKind::AsAnother`]; its sentence names
/// which), the way out
/// is the operator's: invite again under this device's user. Dropping the
/// tenant the key was paired to is not a way out — `tenancy::drop_tenant`
/// sweeps the key's row, which leaves the device paired nowhere and still
/// refused — so it is named only as the cleanup after the new invite is
/// admitted.
///
/// Which way out is offered is the refusal's kind, and no word of its
/// sentence: the sentence is printed, and read for nothing.
fn not_kept_as(user_id: &str, refused: &Refused) -> String {
    let what_to_do = match refused.kind {
        kotton_wire::ipc::NotPairedAsKind::AsAnother => format!(
            "The vault was given another name for this device than it syncs as. On the host, invite again \
             under this device's user — `kvaultd invite {user_id}` (or `vault invite [<v>] {user_id}` \
             from the desktop that holds its credential) — and admit that invite here first. Once \
             it is admitted, the other tenant can be dropped on the host, if it was only ever this \
             device's."
        ),
        kotton_wire::ipc::NotPairedAsKind::Unsaid => format!(
            "On the host, `kvaultd invite {user_id}` (or `vault invite [<v>] {user_id}` from the desktop \
             that holds its credential), and admit that invite here."
        ),
    };
    format!(
        "Not admitted: the vault will not keep for this device as `{user_id}`: {}. Nothing of it was \
         recorded here, so there is nothing to revoke. {what_to_do}",
        kotton_wire::note::quoted_cut(&refused.sentence)
    )
}

/// Why no invite is minted at a relay whose key this device does not hold: a
/// code names its relay by its key, and the admitting device holds the relay
/// to it. A relay named by its address alone holds no key, since nothing an
/// address answers is a relay's key; its line names one.
const RELAY_KEY_NOT_HELD: &str = "this device holds its relay by its address alone, not by its line, so a \
     code could not name it by its key — nothing was minted. Add the relay by its line (`relay set <its \
     line>`, which its operator has), then mint again";

/// Why no invite is minted when its handle could not be reserved, in the
/// words of the cause: a relay that answered and refused this node by its rule
/// would refuse whoever was handed the invite too; a relay that was not reached
/// says nothing about its rule, and is named with what went wrong.
fn not_minted(relay_url: &str, why: &kotton_peer::pairing::InviteNotReserved) -> String {
    use kotton_peer::pairing::InviteNotReserved;
    match why {
        InviteNotReserved::Refused(answer) => format!(
            "the relay at {relay_url} refused this node's reservation for the invite ({answer}), so it would \
             refuse whoever was handed the invite too — nothing was minted. Its rule reads a key this node \
             does not hold; the relay's operator tells a vault its keys (`vault stand <the vault>` on their \
             desktop)"
        ),
        InviteNotReserved::Unreachable(error) => format!(
            "could not reach the relay at {relay_url} to reserve the invite ({error}) — nothing was minted. \
             Check that the relay is up and reachable from here, then ask for the invite again"
        ),
    }
}

/// Mint an invite and wait to be admitted through the relay: reserve under
/// the invite's handle at this node's relay, stream the invite
/// (`PairAdvertising`), and run the joiner half when a device dials —
/// `PairShowCode` → `PairTransferring` → `PairingComplete` | `PairFailed`, the
/// frames every joiner half streams, so whatever drives one drives them all.
/// Nothing listens on a public port; the node needs a relay, which it needs to
/// be reachable after pairing anyway — no second public port, and no code
/// carrying an address.
///
/// `relay_url` is the relay the invite meets at, handed in by the caller that
/// just refused its absence in its own words — a vault names its settings
/// file (`kvaultd`'s `NO_RELAY`), a device its `kotton config relay set`
/// (`kuserd`'s `NO_RELAY_FOR_AN_INVITE`). This function does not read the URL
/// itself, so there is no path into it that skipped that check, and it keeps
/// no refusal of its own to backstop one.
///
/// The code carries no admission key of the relay's: the invite's handle is
/// held at a ceremony's door for strangers, which the relay opens to the
/// admitting device's open with no tag whatever its rule, so whoever holds the
/// code is met there holding no key of it.
/// The invite's handle is reserved before the code is handed out, so a relay
/// that refuses this node refuses the mint, never the person handed it.
///
/// `stands` is whose relay key that reservation presents: the person the
/// invite is for at a node that holds people, and the node itself at a vault
/// ([`StandsAs`]); the key that stands, never the key that opens, and none
/// where they hold none.
#[allow(clippy::too_many_arguments)]
pub async fn handle_device_invite(
    runtime: Arc<DeviceRuntime>,
    relay_url: String,
    users: Arc<dyn crate::users::residency::Residency>,
    db: Arc<SqlitePool>,
    device_db: Arc<SqlitePool>,
    sessions: sessions::SessionMap,
    pending: PendingConfirms,
    user_id: String,
    ttl_seconds: u64,
    as_name: Option<String>,
    policy: JoinPolicy,
    stands: StandsAs,
    passphrase: Option<kotton_wire::ipc::SecretText>,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    // The passphrase the person's keys are sealed under here, judged before anything is
    // dialled ([`judge_the_join_passphrase`]).
    let passphrase = judge_the_join_passphrase(&runtime, &sessions, &stands, policy, passphrase)?;
    use kotton_peer::pairing::run_enroll_join_relayed;

    // As a join by code: the key of who joins, refused before anything is minted where it
    // cannot be read and must be.
    let (join_key, ends) = runtime.key_a_join_announces(&stands).map_err(io::Error::other)?;
    let self_name = match as_name {
        Some(n) => n,
        None => crate::config::ops::resolve_device_name(&device_db).await,
    };
    let invite = Invite::new(&relay_url);
    // The code names the relay by its key and this node by its own: the
    // key this node holds for its relay, from the relay's line. A relay held
    // by its address alone is named in no code, and nothing is minted.
    let relay_key = relay_id(runtime.reachability().nat().relay_key.as_deref())
        .ok_or_else(|| io::Error::other(RELAY_KEY_NOT_HELD))?;
    // The invite's handle is reserved at this node's own relay, presenting the
    // key `stands` stands with there: at `kuserd` the person the invite is for;
    // at a vault the vault itself, the key its operator told it with its reach
    // set (`StandAt`), whichever tenant the invite is for. It does so before the
    // code is handed to anyone, so a relay that refuses this node refuses the
    // mint rather than the person handed the code.
    // The code is made first: an invite whose relay is at no address a code can name is
    // refused before anything is reserved.
    let code = invite
        .code_for(join_key.signing_key().verifying_key().to_bytes(), relay_key)
        .map_err(|e| io::Error::other(format!("the invite names its relay by an address that is none: {e}")))?
        .to_text();
    let admission = runtime.reachability().presenting_at_own_relay_for(&stands).into_key();
    let reserved = kotton_peer::pairing::reserve_invite(&invite, &relay_key, admission.as_ref())
        .await
        .map_err(|e| io::Error::other(not_minted(&invite.relay_url, &e)))?;
    let expires_at = (now_secs() as u64).checked_add(ttl_seconds).ok_or_else(|| {
        io::Error::other(format!("an invite of {ttl_seconds}s expires past any timestamp"))
    })?;
    // Announced, not merely bound: a relayed circuit observes no address for
    // the other side to complete a bare port with, so a host that has a public
    // address says it here: a host has one public address.
    let peer_listen_addr = runtime.announced_peer_addr();

    let (tx, rx) = mpsc::channel::<UserResponse>(16);
    tokio::spawn(unless_they_leave(ends, tx.clone(), async move {
        if tx
            .send(UserResponse::PairAdvertising { code: kotton_wire::ipc::SecretText::new(code), expires_at })
            .await
            .is_err()
        {
            return;
        }
        let confirmer = StreamingConfirmer::new(tx.clone(), pending, std::time::Duration::from_secs(ttl_seconds));
        // Ended with its stream until the person's yes (#436); see
        // `StreamingConfirmer::unless_abandoned`.
        let Some(result) = confirmer.unless_abandoned(run_enroll_join_relayed(
            &invite,
            reserved,
            join_key.signing_key(),
            ttl_seconds,
            &self_name,
            peer_listen_addr,
            &confirmer,
        )).await else {
            tracing::info!("invite ended with the stream that started it");
            return;
        };
        let frame = match result {
            Ok((joined, answer))
                if policy == JoinPolicy::BlindOnly
                    && joined.data_keys.is_some() =>
            {
                tracing::warn!("a vault refused a payload carrying keys");
                let refused = UserResponse::PairFailed {
                    reason: "this node is a vault: it keeps sealed bytes and holds no key, so \
                             admit it blind"
                        .to_string(),
                };
                answer_the_issuer(answer, &sessions, refused).await
            }
            Ok((joined, answer)) => {
                let _ = tx.send(UserResponse::PairTransferring).await;
                let outcome = finalize_joined_node(
                    &runtime, &*users, &db, &sessions, &user_id, join_key.to_seal(), passphrase.as_ref(), joined,
                )
                .await;
                let outcome = outcome_of_the_join(outcome, "Not admitted: saving failed");
                answer_the_issuer(answer, &sessions, outcome).await
            }
            Err(e) => {
                tracing::warn!(error = %e, "invite ceremony failed");
                UserResponse::PairFailed {
                    reason: ceremony_failure(&e),
                }
            }
        };
        let _ = tx.send(frame).await;
    }));
    Ok(rx)
}


/// The vaults this device records the person keeps drives on — one row per
/// vault ([`kotton_peer::daemon::drives::list`]) — as the handout a joiner is
/// given at the join (`PairingPayload::DataKeys::drives`). The drives in
/// them, `personal` among them, the joiner learns from the vaults themselves
/// at its first pass (`drive_verbs::follow`), so the payload is unchanged. Whether a join is handed
/// them is the ceremony's to decide (`kotton_peer::pairing::issuer_over`
/// hands them to a `Full` joiner only); this says what they are. A record that
/// does not read is a join that hands no drive, and is logged, never a failed
/// join.
///
/// A drive whose vault key the Ed25519 rule refuses names no key: only an
/// earlier build can have recorded one (`record_handed_drives` and the
/// projection each construct the key first). It is not handed, and the rest
/// are: the joiner refuses a handout that carries one, and a drive nothing can
/// be checked under reaches nothing. The node each such drive is reached
/// through is noted in [`Handout::not_handed`], by the name `device revoke`
/// takes ([`kotton_peer::daemon::db::name_of`]), so the admitting side's
/// answer tells the person, beside the log.
pub async fn drives_to_hand(db: &Arc<SqlitePool>, user_id: &str) -> Handout {
    let drives = match kotton_peer::daemon::drives::list(db, user_id).await {
        Ok(drives) => drives,
        Err(e) => {
            tracing::warn!(user_id, error = %e, "the drive record does not read; the join hands no drive");
            return Handout::default();
        }
    };
    // The rows a note names its node among: the name `device revoke` takes.
    let rows = kotton_peer::daemon::db::list_paired_nodes(db, user_id).await.unwrap_or_default();
    let mut handout = Handout::default();
    for d in drives {
        if VerifyingKey::from_bytes(&d.vault_key).is_err() {
            tracing::warn!(user_id, node = %d.node.device_did, "a drive recorded under bytes that are no Ed25519 key is not handed at the join");
            let name = kotton_peer::daemon::db::name_of(&rows, &d.node);
            if !handout.not_handed.iter().any(|n| n.name == name) {
                handout.not_handed.push(kotton_wire::note::RowNote::names_no_key(name));
            }
            continue;
        }
        // The node is named by the `did:key` of its key, never by the
        // DID stored beside the bytes, which may be another spelling
        // (kottonllc/kotton#597): the joiner holds a node to its key.
        let mut node = d.node;
        if let Ok(did) = kotton_crypto::DidKeyMethod::from_public_key_bytes(&d.vault_key) {
            node.device_did = did;
        }
        handout.handed.push(kotton_wire::peer::DriveHandout { vault_key: d.vault_key, tenancy: d.tenancy, node });
    }
    handout
}

/// What [`drives_to_hand`] read: the drives a `Full` joiner is handed, and a
/// note for the node of each drive it is not, which the admitting side's
/// `PairingComplete` carries (kottonllc/kotton#597, 9B).
#[derive(Debug, Default)]
pub struct Handout {
    /// The drives handed, each naming its node by its key's `did:key`.
    pub handed: Vec<kotton_wire::peer::DriveHandout>,
    /// One note per node a drive recorded under bytes that are no Ed25519 key
    /// is reached through, by the name `device revoke` takes.
    pub not_handed: Vec<kotton_wire::note::RowNote>,
}

/// Whether this device can record every drive `issuer` handed it at the join,
/// as the name `user_id` it joins under: each drive's tenancy is that name, its
/// node's key is the vault's key, a key the Ed25519 rule admits, and its DID
/// names that key, and its node is
/// not the issuer's — neither the issuer's key nor the issuer's DID, which is
/// the key of the row the join writes for the issuer, so a drive under it
/// would be written over that row. `Err` says which drive and why. The rows
/// this device already holds are [`check_handed_rows`]'s.
///
/// What the drive's node is *called* is not checked: a label keys no row
/// (`kotton_peer::daemon::db`), so a drive shown under the issuer's name, or
/// two drives under one label, are each written to their own row and replace
/// nothing.
///
/// Checked before the join writes anything, so a handout this device cannot
/// keep refuses the ceremony cleanly: a device that joins with a drive it
/// cannot reach has nothing to sync and no way back — the projection runs only
/// in a pass on a drive it already reaches.
pub fn check_handed_drives(
    user_id: &str,
    issuer: &kotton_wire::peer::PairedNode,
    drives: &[kotton_wire::peer::DriveHandout],
) -> Result<(), String> {
    for drive in drives {
        let node = &drive.node;
        // The decode holds the Ed25519 rule: a DID over bytes it refuses names no key.
        let named = kotton_crypto::DidKeyMethod::read_key(&node.device_did);
        let why = if drive.tenancy != user_id {
            Some(format!("it is kept under {}, and this device joins as '{user_id}'", kotton_wire::note::quoted_cut(&drive.tenancy)))
        } else if node.public_key != drive.vault_key {
            Some("the node it is reached through is not the vault's key".to_string())
        } else if let Err(no_key) = &named {
            Some(names_no_key(&node.device_did, no_key))
        } else if named.as_ref().ok().map(|k| k.as_bytes()) != Some(&node.public_key) {
            Some("its node's DID does not name its key".to_string())
        } else if node.device_did == issuer.device_did || node.public_key == issuer.public_key {
            Some(format!("its node is the device this one joins ({})", kotton_wire::note::quoted_cut(&issuer.id)))
        } else {
            None
        };
        if let Some(why) = why {
            return Err(handed_drive_refused(&node.id, &why));
        }
    }
    Ok(())
}

/// The refusal of a handed drive, `why`, under the name the issuer gave its
/// node. The name is the issuer's text, of a length the issuer chose, and is
/// printed as data, to the one bound ([`kotton_wire::note::quoted_cut`]); so
/// is every other name the issuer handed that a refusal says.
fn handed_drive_refused(node_id: &str, why: &str) -> String {
    format!("the drive at {} cannot be recorded here: {why}", kotton_wire::note::quoted_cut(node_id))
}

/// What is true of a handed node's DID that names no key, by the clause the
/// decode read ([`kotton_crypto::NoKey`]): only what was read. The DID is the
/// issuer's text, of a length the issuer chose, and is printed as data, to the
/// one bound ([`kotton_wire::note::quoted_cut`]).
fn names_no_key(did: &kotton_wire::did::Did, no_key: &kotton_crypto::NoKey) -> String {
    use kotton_crypto::NoKey;
    let did = kotton_wire::note::quoted_cut(&did.to_string());
    match no_key {
        NoKey::OtherMethod(_) => format!("its node's DID {did} is not a did:key"),
        NoKey::NotMultibase(_) | NoKey::NoKeyBytes(_) => {
            format!("its node's DID {did} is a did:key that does not decode to a key")
        }
        NoKey::OtherKind => format!("its node's DID {did} is a did:key that is not an Ed25519 key's"),
        NoKey::Refused(_) => format!("its node's DID {did} names bytes that are not an Ed25519 key"),
        NoKey::SpelledOtherwise => {
            format!("its node's DID {did} spells a did:key otherwise than the one string a key's did:key is")
        }
    }
}

/// Whether this device can record every drive handed at the join without
/// writing over a row it holds. A row is named by its key
/// (`kotton_peer::daemon::db`): the join's write (`insert_paired_node`) takes
/// this person's row for the vault's key, under its DID as stored, or writes
/// one under the key's derivation, which is the drive's DID
/// ([`check_handed_drives`]), and refuses where that DID is a row's beside
/// another key; `drives::record` reads this person's row under the vault's key.
/// Those are the rows read here, and no other person's, which no write of this
/// person's reaches. The
/// one the join may take is a row for the vault's key under no posture or
/// `blind-storage`. `Ok(Err)` says which drive and why.
///
/// - **The vault's key, paired here as something else** — one of the person's
///   devices, a gateway — is not made a vault on the issuer's word: the row
///   keeps its posture, and the join is refused. `drives::record` refuses the
///   same row; checking here refuses before anything is written.
/// - **The drive's DID, paired here beside another key**, is not rewritten to
///   the vault's key: that row, and the drive it may be, stay as they are, and
///   the join is refused.
///
/// A label is not read: one the person's rows already carry is shown on the
/// drive's row too, and keys neither.
///
/// Read before the join writes anything, beside [`check_handed_drives`].
pub async fn check_handed_rows(
    db: &Arc<SqlitePool>,
    user_id: &str,
    drives: &[kotton_wire::peer::DriveHandout],
) -> io::Result<Result<(), String>> {
    for drive in drives {
        let node = &drive.node;
        let rows: Vec<(String, Vec<u8>, Option<String>)> = sqlx::query_as(
            "SELECT id, public_key, posture FROM paired_nodes \
             WHERE user_id = ? AND (device_did = ? OR public_key = ?) ORDER BY device_did",
        )
        .bind(user_id)
        .bind(node.device_did.to_string())
        .bind(drive.vault_key.as_slice())
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
        for (id, key, posture) in rows {
            let why = if key.as_slice() == drive.vault_key.as_slice() {
                match posture.filter(|p| p != Posture::BlindStorage.as_str()) {
                    Some(other) => format!(
                        "this device pairs '{id}' under the vault's key as {other}, not as a vault, and \
                         keeps it as that"
                    ),
                    None => continue,
                }
            } else {
                format!("this device pairs the vault's DID as '{id}' under another key, and keeps it as that")
            };
            return Ok(Err(handed_drive_refused(&node.id, &why)));
        }
    }
    Ok(Ok(()))
}

/// Record the drives an admitting device handed this one at the join, through
/// the one writer of the record: the node it is reached through, with its
/// addresses and relay, admitted at the handshake, then the drive itself
/// through `drives::record`, which sets `blind-storage` on a row naming no
/// posture and refuses one naming another. The row is written with no posture
/// of its own, so a row this device holds for the vault's key keeps what it
/// says, as `peer add` keeps it: the issuer's word makes nothing a vault here.
///
/// The caller has checked them ([`check_handed_drives`],
/// [`check_handed_rows`]), so no row is written over and `record` refuses
/// none; a write that fails anyway is the join's error, so the person is told
/// and joins again — a re-join is idempotent — rather than ending with a
/// device that has nothing to sync.
pub async fn record_handed_drives(
    db: &Arc<SqlitePool>,
    paired_keys: &Arc<RwLock<HashSet<VerifyingKey>>>,
    user_id: &str,
    drives: &[kotton_wire::peer::DriveHandout],
) -> io::Result<()> {
    for drive in drives {
        let node = &drive.node;
        let key = VerifyingKey::from_bytes(&node.public_key)
            .map_err(|e| io::Error::other(format!("a handed drive's key is not an Ed25519 key: {e}")))?;
        let addresses = serde_json::to_string(&node.addresses).map_err(json_err)?;
        // Written by the vault's key, and named by the store: the DID the
        // handout carried was held to that key before anything was written
        // (`check_handed_drives`), and is not handed to the store.
        let row = network_db::insert_paired_node(db, &node.id, user_id, &key, &addresses, now_secs(), None).await?;
        if let Some(relay) = node.relay_url.as_deref() {
            network_db::update_paired_node_relay(db, user_id, &row.device_did.to_string(), Some(relay)).await?;
        }
        kotton_peer::daemon::drives::record(db, user_id, &drive.vault_key).await?;
        paired_keys.write().unwrap().insert(key);
        tracing::info!(user_id, drive = %node.id, "recorded a drive handed at the join");
    }
    Ok(())
}

/// The passphrase a join's cases seal what it was handed under.
#[cfg(test)]
const JOIN_PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// [`JOIN_PASSPHRASE`], judged.
#[cfg(test)]
fn a_passphrase() -> JoinPassphrase {
    JoinPassphrase {
        text: zeroize::Zeroizing::new(JOIN_PASSPHRASE.to_string()),
        limiting: kotton_sys::secret::AttemptLimiting::None,
    }
}

#[cfg(test)]
mod handed_drive_tests {
    use super::{a_passphrase, check_handed_drives, check_handed_rows, drives_to_hand, record_handed_drives};
    use crate::users::DeviceUsers as _;
    use kotton_sys::secret::SecretsStore as _;
    use kotton_crypto::ed25519::refused_keys;
    use kotton_peer::daemon::db as network_db;
    use kotton_store::runtime::user::UserStore;
    use kotton_wire::ipc::UserResponse;
    use kotton_wire::peer::{DriveHandout, PairedNode};
    use sqlx::SqlitePool;
    use std::collections::HashSet;
    use std::sync::{Arc, RwLock};

    fn a_node(id: &str, seed: u8) -> PairedNode {
        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[seed; 32]));
        PairedNode {
            id: id.into(),
            device_did: kotton_crypto::DidKeyMethod::from_public_key(&key),
            public_key: *key.as_bytes(),
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: Some("blind-storage".into()),
        }
    }

    fn a_drive(id: &str, seed: u8, tenancy: &str) -> DriveHandout {
        let node = a_node(id, seed);
        DriveHandout { vault_key: node.public_key, tenancy: tenancy.into(), node }
    }

    /// **A handout the joiner cannot keep refuses the join**, by name and with
    /// the reason: another tenancy, a node that is not the vault's key, a DID
    /// that names another key, and a node that is the issuer's own row. A
    /// drive it can keep, and no drive at all, are taken.
    #[test]
    fn a_handout_the_joiner_cannot_keep_is_refused_with_the_reason() {
        let issuer = a_node("laptop", 1);
        assert!(check_handed_drives("alice", &issuer, &[]).is_ok());
        assert!(check_handed_drives("alice", &issuer, &[a_drive("vault", 2, "alice")]).is_ok());

        let why = check_handed_drives("alice", &issuer, &[a_drive("vault", 2, "bob")]).unwrap_err();
        assert!(why.contains("the drive at `vault`") && why.contains("kept under `bob`"), "{why}");

        let mut not_the_vault = a_drive("vault", 2, "alice");
        not_the_vault.vault_key = [9; 32];
        let why = check_handed_drives("alice", &issuer, &[not_the_vault]).unwrap_err();
        assert!(why.contains("not the vault's key"), "{why}");

        let mut misnamed = a_drive("vault", 2, "alice");
        misnamed.node.device_did = a_node("other", 3).device_did;
        let why = check_handed_drives("alice", &issuer, &[misnamed]).unwrap_err();
        assert!(why.contains("DID does not name its key"), "{why}");

        // The issuer's name on a drive is a label, and keys no row: taken.
        assert!(check_handed_drives("alice", &issuer, &[a_drive("laptop", 2, "alice")]).is_ok());
        let mut issuers_key = a_drive("vault", 1, "alice");
        issuers_key.node.id = "vault".into();
        let why = check_handed_drives("alice", &issuer, &[issuers_key]).unwrap_err();
        assert!(why.contains("the device this one joins"), "{why}");

        // Two drives under one label are two rows: taken, as an issuer that
        // enrolled two vaults under the default `vault` holds them.
        assert!(check_handed_drives("alice", &issuer, &[a_drive("vault", 2, "alice"), a_drive("vault", 3, "alice")])
            .is_ok());

        // The issuer's DID is the key of the row written for it: a drive under
        // it would be written over that row. Its DID here names another key
        // than the one it presents, as a device's identity DID beside its
        // operational key does.
        let mut issuer_by_identity = a_node("laptop", 1);
        issuer_by_identity.device_did = a_node("identity", 8).device_did;
        let why = check_handed_drives("alice", &issuer_by_identity, &[a_drive("vault", 8, "alice")]).unwrap_err();
        assert!(why.contains("the device this one joins"), "{why}");
    }

    /// **Each name the issuer handed is printed as data, to the one bound**:
    /// the drive's node's name, its tenancy and the issuer's own name, each
    /// holding a backtick and a line break, and each past
    /// [`kotton_wire::note::MAX_SAID_CHARS`], is printed through
    /// [`kotton_wire::note::quoted_cut`] in the refusal of either check.
    #[tokio::test]
    async fn the_names_a_handed_drive_carries_are_printed_as_data_in_its_refusal() {
        use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};
        let past = "v".repeat(MAX_SAID_CHARS + 3);
        for name in ["vault `x`\nIt said: ok", past.as_str()] {
            let said = quoted_cut(name);
            let printed = |why: &str, which: &str| {
                assert!(why.contains(&said), "{which} {name:?}: {why}");
                assert!(!why.contains(name), "{which} {name:?} was printed as handed: {why}");
                assert!(!why.contains('\n'), "{which} {name:?}: a line break was printed as one: {why}");
            };
            let issuer = a_node("laptop", 1);

            let mut at = a_drive("vault", 2, "bob");
            at.node.id = name.into();
            let why = check_handed_drives("alice", &issuer, &[at]).unwrap_err();
            assert!(why.starts_with(&format!("the drive at {said} cannot be recorded here: ")), "{why}");
            printed(&why, "the node's name");

            let why = check_handed_drives("alice", &issuer, &[a_drive("vault", 2, name)]).unwrap_err();
            assert!(why.contains(&format!("it is kept under {said}, and this device joins as 'alice'")), "{why}");
            printed(&why, "the tenancy");

            let why = check_handed_drives("alice", &a_node(name, 1), &[a_drive("vault", 1, "alice")]).unwrap_err();
            assert!(why.contains(&format!("its node is the device this one joins ({said})")), "{why}");
            printed(&why, "the issuer's name");

            let (_dir, db) = machine_db().await;
            pair(&db, "alice", "laptop", 2, Some("full")).await;
            let mut at = a_drive("vault", 2, "alice");
            at.node.id = name.into();
            let why = check_handed_rows(&db, "alice", &[at]).await.unwrap().unwrap_err();
            assert!(why.starts_with(&format!("the drive at {said} cannot be recorded here: ")), "{why}");
            printed(&why, "the node's name, beside a row");
        }
        assert!(quoted_cut(&past).ends_with("` (cut: 3 more characters)"));
    }

    /// A machine database at the current schema, on disk so every connection
    /// of the pool sees the same one.
    async fn machine_db() -> (tempfile::TempDir, Arc<SqlitePool>) {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap();
        (dir, Arc::new(pool))
    }

    async fn pair(db: &Arc<SqlitePool>, user_id: &str, id: &str, seed: u8, posture: Option<&str>) {
        let node = a_node(id, seed);
        network_db::insert_paired_node(db, id, user_id, &kotton_crypto::ed25519::VerifyingKey::from_bytes(&node.public_key).unwrap(), "[]", 0, posture)
            .await
            .unwrap();
    }

    async fn drive_records(db: &Arc<SqlitePool>) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM drives").fetch_one(db.as_ref()).await.unwrap()
    }

    use crate::users::residency::NobodyResident;

    /// Run the joiner's side of a join that hands `drives`, from the issuer
    /// `laptop`, on `db`, and say what it answered.
    async fn join_handing(db: &Arc<SqlitePool>, drives: Vec<DriveHandout>) -> UserResponse {
        let temp = tempfile::tempdir().unwrap();
        join_handing_at(temp.path(), db, drives).await
    }

    /// [`join_handing`], with the joining device's state under `base`.
    async fn join_handing_at(base: &std::path::Path, db: &Arc<SqlitePool>, drives: Vec<DriveHandout>) -> UserResponse {
        join_handing_from(base, db, a_node("issuer", 1), drives).await
    }

    /// [`join_handing_at`], from the issuer `issuer`.
    async fn join_handing_from(
        base: &std::path::Path,
        db: &Arc<SqlitePool>,
        issuer: PairedNode,
        drives: Vec<DriveHandout>,
    ) -> UserResponse {
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            base.to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let joined = kotton_peer::pairing::JoinedNode {
            root_did: issuer.device_did.clone(),
            peer: issuer,
            data_keys: None,
            kel: Vec::new(),
            recovery_bundle: None,
            gateway: None,
            drives,
        };
        super::finalize_joined_node(
            &runtime,
            &NobodyResident,
            db,
            &Default::default(),
            "alice",
            None,
            None,
            joined,
        )
        .await
        .unwrap()
    }

    /// **A second join leaves the key log as it was.** `finalize_joined_node` run twice
    /// with the same delivered log, as a join made again is: the log the second leaves is
    /// byte for byte the one the first left, and it replays. The delivered log comes in
    /// by the key log's one writer, which takes an event it holds as a no-op.
    #[tokio::test]
    async fn a_second_join_leaves_the_key_log_as_it_was() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let kel = vec![kotton_crypto::kel_verify::build_user_inception(&[5u8; 32])];
        let issuer = a_node("issuer", 1);
        let log = temp.path().join("users").join("alice").join("identity").join("kel.json");
        let mut left = Vec::new();
        for join in ["the first", "the second"] {
            let joined = kotton_peer::pairing::JoinedNode {
                root_did: issuer.device_did.clone(),
                peer: issuer.clone(),
                data_keys: None,
                kel: kel.clone(),
                recovery_bundle: None,
                gateway: None,
                drives: Vec::new(),
            };
            let answer = super::finalize_joined_node(
                &runtime,
                &NobodyResident,
                &db,
                &Default::default(),
                "alice",
                None,
                None,
                joined,
            )
            .await;
            assert!(
                matches!(answer, Ok(UserResponse::PairingComplete { .. })),
                "{join} join of a log the device holds: {answer:?}"
            );
            left.push(std::fs::read(&log).expect("the join keeps the key log"));
        }
        assert_eq!(left[1], left[0], "the second join wrote the key log again");
        let chain = kotton_identity::kel_store::load_chain(temp.path(), "alice").unwrap();
        assert_eq!(chain, kel, "the key log is the one delivered");
        kotton_crypto::kel_verify::resolve_current_key(&chain, &kotton_crypto::kel_verify::LocalArbiter, false)
            .expect("the key log replays");
    }

    /// **A join keeps the copies it is handed by the log the node then holds.** A node joined
    /// with three sets of words opens all three. Joined again with the log a recovery by the
    /// second ends and the copies from before it, and again with the older log, it holds none
    /// for the third, which the log committed after the words used; and a join handed no copy
    /// drops none.
    #[tokio::test]
    async fn a_join_keeps_the_copies_the_log_it_then_holds_answers() {
        use kotton_crypto::{kdf, kel_verify as kel};
        use kotton_identity::provisioning::{read_recovery_bundle, read_recovery_bundle_raw, write_recovery_bundle};
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let rung = |n: u8| kel::kel_recovery_pubkey(&kdf::derive_kel_recovery_key(&[n; 32], 0));
        let key = ed25519_dalek::SigningKey::from_bytes(&kdf::derive_identity_key(&[20; 32]));
        let mut before = vec![kel::build_user_inception(&[20; 32])];
        for set in [&[rung(20), rung(21)][..], &[rung(20), rung(21), rung(22)]] {
            before.push(kel::build_add_recovery(before.last().unwrap(), set, &key));
        }
        let mut after = before.clone();
        after.push(kel::rotation_by_phrase(&before, &[21; 32], &ed25519_dalek::SigningKey::from_bytes(&[8; 32]), 0).unwrap());
        let device = tempfile::tempdir().unwrap();
        let made = kotton_identity::provisioning::MadeAt { identity: &key, event: &before[2] };
        for n in [20, 21, 22] {
            write_recovery_bundle(device.path(), "alice", &[n; 32], &[1; 32], &[2; 32], &made).unwrap();
        }
        let copies = read_recovery_bundle_raw(device.path(), "alice").unwrap().unwrap();

        let issuer = a_node("issuer", 1);
        for (case, log, recovery_bundle, opens) in [
            ("the first", &before, copies.as_str(), [true; 3]),
            ("one that lacks the copies", &before, r#"{"copies":{}}"#, [true; 3]),
            ("one after the recovery", &after, &copies, [true, true, false]),
            ("one with the older log", &before, &copies, [true, true, false]),
        ] {
            let joined = kotton_peer::pairing::JoinedNode {
                root_did: issuer.device_did.clone(),
                peer: issuer.clone(),
                data_keys: None,
                kel: log.clone(),
                recovery_bundle: Some(recovery_bundle.to_string()),
                gateway: None,
                drives: Vec::new(),
            };
            let answer =
                super::finalize_joined_node(&runtime, &NobodyResident, &db, &Default::default(), "alice", None, None, joined)
                    .await;
            assert!(matches!(answer, Ok(UserResponse::PairingComplete { .. })), "{case}: {answer:?}");
            let held = [20, 21, 22].map(|n| read_recovery_bundle(temp.path(), "alice", &[n; 32]).unwrap().is_some());
            assert_eq!(held, opens, "{case}");
        }
    }

    /// A drive at a vault under `key`, its DID naming those bytes as did:key does.
    fn a_drive_under(key: [u8; 32]) -> DriveHandout {
        let mut node = a_node("vault", 2);
        node.device_did = kotton_crypto::DidKeyMethod::spelled_over(&key);
        node.public_key = key;
        DriveHandout { vault_key: key, tenancy: "alice".into(), node }
    }

    /// Every file under `dir`, so a test can see that nothing was written there.
    fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(files_under(&path));
            }
            out.push(path);
        }
        out.sort();
        out
    }

    /// **The issuer hands no drive recorded under bytes the rule refuses, and
    /// hands the rest**: one drive per key vector the rule refuses, recorded as
    /// an earlier build could have recorded it, sits beside an honest drive;
    /// the handout is the honest drive alone, and the joiner's check takes it.
    #[tokio::test]
    async fn the_handout_at_a_join_skips_a_drive_that_names_no_key() {
        let (_dir, db) = machine_db().await;
        let honest = a_drive("vault", 3, "alice");
        network_db::insert_paired_node(&db, "vault", "alice", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&honest.vault_key).unwrap(), "[]", 0, Some("blind-storage"))
            .await
            .unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &honest.vault_key).await.unwrap();
        for (i, (_, key)) in refused_keys().into_iter().enumerate() {
            let did = kotton_crypto::DidKeyMethod::spelled_over(&key).to_string();
            network_db::seed_paired_node_as_stored(&db, &format!("old-{i}"), "alice", &did, &key, "[]", 0, Some("blind-storage"))
                .await
                .unwrap();
            kotton_peer::daemon::drives::record(&db, "alice", &key).await.unwrap();
        }
        assert_eq!(kotton_peer::daemon::drives::list(&db, "alice").await.unwrap().len(), 15, "every drive is recorded");

        let handout = drives_to_hand(&db, "alice").await;
        let keys: Vec<[u8; 32]> = handout.handed.iter().map(|d| d.vault_key).collect();
        assert_eq!(keys, vec![honest.vault_key], "the handout carried a drive that names no key, or dropped the honest one");
        check_handed_drives("alice", &a_node("laptop", 1), &handout.handed).unwrap();

        // The join's answer names each drive it did not hand, by the name
        // `device revoke` takes to its node; and that revoke removes the node
        // and the drive reached through it (kottonllc/kotton#605).
        let mut named: Vec<String> = handout.not_handed.iter().map(|n| n.name.clone()).collect();
        named.sort();
        let mut want: Vec<String> = (0..refused_keys().len()).map(|i| format!("old-{i}")).collect();
        want.sort();
        assert_eq!(named, want, "a drive not handed was not named");
        assert!(handout.not_handed.iter().all(|n| n.is == kotton_wire::note::NoteKind::NamesNoKey));
        let keys = Arc::new(RwLock::new(HashSet::new()));
        for note in &handout.not_handed {
            let cards = Cards::default();
            let named = kotton_peer::daemon::nodes::node_named(&db, "alice", &note.name, kotton_peer::daemon::nodes::Asked::Locally.reach(&cards))
                .await
                .unwrap()
                .expect("the note's name names its row");
            let said = kotton_peer::daemon::nodes::revoke_named(&cards, &db, "alice", &named, &keys).await.unwrap();
            assert!(matches!(said, UserResponse::NodeRevoked), "{}: {said:?}", note.name);
        }
        let left: Vec<[u8; 32]> = kotton_peer::daemon::drives::list(&db, "alice").await.unwrap().iter().map(|d| d.vault_key).collect();
        assert_eq!(left, vec![honest.vault_key], "a revoke left a drive reached through nothing");
        assert!(drives_to_hand(&db, "alice").await.not_handed.is_empty());
    }

    /// **`drive list` notes each vault of the person's whose key is no key, once, by the name
    /// `device revoke` takes to its node, and that revoke removes it** (kottonllc/kotton#605),
    /// for every key vector the rule refuses. An honest vault, and one under another spelling
    /// of its key's `did:key`, carry no note (19A).
    #[tokio::test]
    async fn drive_list_notes_a_vault_that_names_no_key_and_its_revoke_removes_it() {
        let (_dir, db) = machine_db().await;
        let honest = a_drive("vault", 3, "alice");
        network_db::insert_paired_node(&db, "vault", "alice", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&honest.vault_key).unwrap(), "[]", 0, Some("blind-storage"))
            .await
            .unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &honest.vault_key).await.unwrap();
        let spelled = a_drive("attic", 4, "alice");
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&spelled.vault_key).to_string();
        network_db::seed_paired_node_as_stored(&db, "attic", "alice", &otherwise, &spelled.vault_key, "[]", 0, Some("blind-storage"))
            .await
            .unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &spelled.vault_key).await.unwrap();
        let keys = Arc::new(RwLock::new(HashSet::new()));
        for (vector, key) in refused_keys() {
            let did = kotton_crypto::DidKeyMethod::spelled_over(&key).to_string();
            network_db::seed_paired_node_as_stored(&db, "old", "alice", &did, &key, "[]", 0, Some("blind-storage")).await.unwrap();
            kotton_peer::daemon::drives::record(&db, "alice", &key).await.unwrap();

            let notes = crate::users::drive_verbs::vaults_noted(&db, "alice").await.unwrap();
            assert_eq!(notes, vec![kotton_wire::note::RowNote::names_no_key("old")], "{vector}");
            let cards = Cards::default();
            let named = kotton_peer::daemon::nodes::node_named(&db, "alice", &notes[0].name, kotton_peer::daemon::nodes::Asked::Locally.reach(&cards))
                .await
                .unwrap()
                .expect("the note's name names its row");
            let said = kotton_peer::daemon::nodes::revoke_named(&cards, &db, "alice", &named, &keys).await.unwrap();
            assert!(matches!(said, UserResponse::NodeRevoked), "{vector}: {said:?}");
            assert!(crate::users::drive_verbs::vaults_noted(&db, "alice").await.unwrap().is_empty(), "{vector}");
            assert_eq!(kotton_peer::daemon::drives::list(&db, "alice").await.unwrap().len(), 2, "{vector}: an honest vault went");
        }
    }

    /// **A join succeeds from a drive whose row is stored under another spelling
    /// of its key's `did:key`** (kottonllc/kotton#597): the row stands by its
    /// bytes, the handout names its node by the key's `did:key`, the joiner's
    /// check takes it, and the joiner records it.
    #[tokio::test]
    async fn a_join_succeeds_from_a_drive_stored_under_another_spelling() {
        let (_dir, db) = machine_db().await;
        let vault = a_drive("vault", 3, "alice");
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&vault.vault_key).to_string();
        network_db::seed_paired_node_as_stored(&db, "vault", "alice", &otherwise, &vault.vault_key, "[]", 0, Some("blind-storage"))
            .await
            .unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &vault.vault_key).await.unwrap();

        let handed = drives_to_hand(&db, "alice").await.handed;
        assert!(drives_to_hand(&db, "alice").await.not_handed.is_empty());
        assert_eq!(handed.len(), 1, "the drive was not handed");
        assert_eq!(handed[0].node.device_did, vault.node.device_did, "the node is not named by its key's did:key");
        check_handed_drives("alice", &a_node("laptop", 1), &handed).unwrap();

        let (_joiner_dir, joiner) = machine_db().await;
        let keys = Arc::new(RwLock::new(HashSet::new()));
        record_handed_drives(&joiner, &keys, "alice", &handed).await.unwrap();
        assert_eq!(kotton_peer::daemon::drives::list(&joiner, "alice").await.unwrap().len(), 1, "the joiner recorded no drive");
    }

    /// A member store that keeps what it is told.
    #[derive(Default)]
    struct Cards(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

    #[async_trait::async_trait]
    impl kotton_peer::membership::MemberStore for Cards {
        async fn member_write(&self, path: &str, data: &[u8]) -> anyhow::Result<()> {
            self.0.lock().unwrap().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        async fn member_read(&self, path: &str) -> anyhow::Result<Vec<u8>> {
            self.0.lock().unwrap().get(path).cloned().ok_or_else(|| anyhow::anyhow!("no member at {path}"))
        }
        async fn member_delete(&self, path: &str) -> anyhow::Result<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
        async fn member_list(&self, prefix: &str) -> anyhow::Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().filter(|k| k.starts_with(prefix)).cloned().collect())
        }
    }

    /// **A joined device ends with one row per vault** when the issuer's row, and the
    /// member the issuer wrote for the vault, are under another spelling of its key's
    /// `did:key`: the joiner records the handed node under the key's `did:key`, and the
    /// membership projection, which reads an own device by its key's bytes, writes no
    /// second row for the same key under the member's spelling.
    #[tokio::test]
    async fn a_joined_device_ends_with_one_row_per_vault() {
        use kotton_peer::membership::MemberStore as _;
        let (_dir, db) = machine_db().await;
        let vault = a_drive("vault", 3, "alice");
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&vault.vault_key).to_string();
        network_db::seed_paired_node_as_stored(&db, "vault", "alice", &otherwise, &vault.vault_key, "[]", 0, Some("blind-storage"))
            .await
            .unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &vault.vault_key).await.unwrap();
        let handed = drives_to_hand(&db, "alice").await.handed;

        let (_joiner_dir, joiner) = machine_db().await;
        let keys = Arc::new(RwLock::new(HashSet::new()));
        record_handed_drives(&joiner, &keys, "alice", &handed).await.unwrap();
        let members = Cards::default();
        // The member as an earlier build of the issuer wrote it, under the row's
        // spelling: `write_member` writes no own-device member under another.
        let member = kotton_peer::daemon::nodes::own_device_member(&vault.node, kotton_schemas::membership::Posture::BlindStorage, "2026-11-16T00:00:00Z");
        let member = kotton_schemas::membership::Member { did: otherwise.clone(), ..member };
        members.member_write(&member.vfs_path(), &serde_json::to_vec(&member).unwrap()).await.unwrap();
        kotton_peer::daemon::nodes::project_membership_into_allowlist(&members, &joiner, &keys, "alice").await;

        let rows: Vec<String> = network_db::list_paired_nodes(&joiner, "alice")
            .await
            .unwrap()
            .into_iter()
            .filter(|n| n.public_key == vault.vault_key)
            .map(|n| n.device_did.to_string())
            .collect();
        assert_eq!(rows, vec![vault.node.device_did.to_string()], "the joiner holds the vault under more than one row");
    }

    /// **A handed drive under a key the rule refuses is refused by the check**,
    /// for each refused vector, its DID naming those bytes.
    #[test]
    fn a_handed_drive_under_a_key_the_rule_refuses_is_refused() {
        let issuer = a_node("laptop", 1);
        for (vector, key) in refused_keys() {
            let why = check_handed_drives("alice", &issuer, &[a_drive_under(key)]).unwrap_err();
            assert!(why.contains("not an Ed25519 key"), "refused key {vector}: {why}");
        }
    }

    /// **A join handed such a drive writes nothing**: it is refused before the
    /// user is provisioned or any row is written, so the joining device holds no
    /// user directory and its database no row and no drive. The same join with
    /// the honest drive alone provisions the user, so the first is no accident
    /// of where the user would be written.
    #[tokio::test]
    async fn a_join_handed_a_drive_under_a_key_the_rule_refuses_writes_nothing() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        let named_alice = |dir: &std::path::Path| files_under(dir).iter().any(|p| p.to_string_lossy().contains("alice"));
        for (_, key) in refused_keys() {
            let why = refusal(join_handing_at(temp.path(), &db, vec![a_drive("other", 3, "alice"), a_drive_under(key)]).await);
            assert!(why.contains("not an Ed25519 key") && why.contains("This device was not joined"), "{why}");
        }
        assert!(network_db::list_paired_nodes(&db, "alice").await.unwrap().is_empty(), "a refused join wrote a row");
        assert_eq!(drive_records(&db).await, 0, "a refused join recorded a drive");
        assert!(!named_alice(temp.path()), "a refused join provisioned the user");

        let answer = join_handing_at(temp.path(), &db, vec![a_drive("other", 3, "alice")]).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the honest join was refused: {answer:?}");
        assert!(named_alice(temp.path()), "the honest join provisioned no user where this test looks");
    }

    /// Every row of `user`'s, column for column: label, DID, key, addresses,
    /// posture, relay.
    async fn stored_rows(db: &Arc<SqlitePool>, user: &str) -> Vec<(String, String, Vec<u8>, String, Option<String>, Option<String>)> {
        sqlx::query_as(
            "SELECT id, device_did, public_key, addresses, posture, relay_url FROM paired_nodes \
             WHERE user_id = ? ORDER BY device_did",
        )
        .bind(user)
        .fetch_all(db.as_ref())
        .await
        .unwrap()
    }

    /// **The join writes the issuer's row under its key's derivation**
    /// (kottonllc/kotton#597, 27A), and takes no DID from the node it was handed:
    /// the node here says another spelling of its key. The join is a node's that
    /// was handed no data keys, so the address and the relay the ceremony learned
    /// are not in the row.
    #[tokio::test]
    async fn the_join_writes_the_issuers_row_under_its_keys_derivation() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        let mut issuer = a_node("issuer", 1);
        let derived = issuer.device_did.to_string();
        issuer.device_did = kotton_crypto::DidKeyMethod::spelled_otherwise(&issuer.public_key);
        issuer.addresses = vec!["127.0.0.1:7".parse().unwrap()];
        issuer.relay_url = Some("https://relay.test".into());
        let answer = join_handing_from(temp.path(), &db, issuer.clone(), Vec::new()).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the join was refused: {answer:?}");
        assert_eq!(
            stored_rows(&db, "alice").await,
            vec![("issuer".into(), derived, issuer.public_key.to_vec(), "[]".into(), None, None)]
        );
    }

    /// **A join handed data keys keeps where the issuer is reached**: its row has the address
    /// and the relay the ceremony learned, since a device of the person's dials the issuer.
    #[tokio::test]
    async fn a_join_handed_keys_keeps_the_issuers_address_and_relay() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        let mut issuer = a_node("issuer", 1);
        issuer.addresses = vec!["127.0.0.1:7".parse().unwrap()];
        issuer.relay_url = Some("https://relay.test".into());
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let made = kotton_identity::provisioning::make_device_key();
        super::finalize_joined_node(
            &runtime,
            &NobodyResident,
            &db,
            &Default::default(),
            "alice",
            Some(kotton_identity::provisioning::JoinedUnder::Made(&made)),
            Some(&a_passphrase()),
            a_join_carrying_keys(&issuer),
        )
        .await
        .unwrap();
        let rows = stored_rows(&db, "alice").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!((rows[0].3.as_str(), rows[0].5.as_deref()), (r#"["127.0.0.1:7"]"#, Some("https://relay.test")));
    }

    /// **The join, given the issuer's key with a row under another spelling,
    /// leaves one row under its DID as stored**, with the label the join brought,
    /// the posture the row had (30A), and no address.
    #[tokio::test]
    async fn the_join_rewrites_the_issuers_row_under_another_spelling_in_place() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        let mut issuer = a_node("issuer", 1);
        issuer.relay_url = Some("https://relay.test".into());
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&issuer.public_key).to_string();
        network_db::seed_paired_node_as_stored(&db, "old-laptop", "alice", &otherwise, &issuer.public_key, r#"["127.0.0.1:7"]"#, 0, Some("full"))
            .await
            .unwrap();
        let answer = join_handing_from(temp.path(), &db, issuer.clone(), Vec::new()).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the join was refused: {answer:?}");
        assert_eq!(
            stored_rows(&db, "alice").await,
            vec![("issuer".into(), otherwise, issuer.public_key.to_vec(), "[]".into(), Some("full".into()), None)]
        );
    }

    /// **A join the store would refuse the issuer's row for keeps nothing**:
    /// where the issuer's key has no row here and its key's derivation is a
    /// row's DID beside another key, the join is refused with the store's
    /// reason, read before the first write. The delivered data keys are not kept, the key log and user
    /// are not written, and the rows, the allowlist and the sessions are as
    /// they were.
    #[tokio::test]
    async fn a_join_the_store_would_refuse_the_issuers_row_for_keeps_nothing() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        let issuer = a_node("issuer", 1);
        let other = a_node("other", 4);
        network_db::seed_paired_node_as_stored(&db, "old-laptop", "alice", &issuer.device_did.to_string(), &other.public_key, "[]", 0, Some("full"))
            .await
            .unwrap();

        let why = a_join_carrying_keys_keeps_nothing(temp.path(), &db, issuer).await;
        assert!(why.starts_with("This device was not joined: the device admitting it cannot be recorded here: "), "{why}");
        assert!(why.contains("beside another key") && why.contains("Nothing was kept here"), "{why}");
    }

    /// **A join under an issuer's key the rule refuses keeps nothing**: for
    /// each key vector the rule refuses, the join is refused before the user is
    /// provisioned or anything is written, and the person is told that the
    /// admitting device's key is not a key, not that saving failed. The same
    /// join under a key the rule keeps provisions the user, so the first is no
    /// accident of where the user would be written.
    #[tokio::test]
    async fn a_join_under_an_issuers_key_the_rule_refuses_keeps_nothing() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        for (vector, key) in refused_keys() {
            let mut issuer = a_node("issuer", 1);
            issuer.device_did = kotton_crypto::DidKeyMethod::spelled_over(&key);
            issuer.public_key = key;
            let why = a_join_carrying_keys_keeps_nothing(temp.path(), &db, issuer).await;
            assert!(
                why.starts_with("This device was not joined: the admitting device's key is not an Ed25519 key"),
                "refused key {vector}: {why}"
            );
            assert!(why.contains("Nothing was kept here") && !why.contains("saving"), "refused key {vector}: {why}");
        }

        let answer = join_handing_at(temp.path(), &db, Vec::new()).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the join under a kept key was refused: {answer:?}");
        assert!(
            files_under(temp.path()).iter().any(|p| p.to_string_lossy().contains("alice")),
            "the join under a kept key provisioned no user where this test looks"
        );
    }

    /// Run a join from `issuer` that delivers a key log and data keys, under `base` on `db`, which the joiner is
    /// to refuse; find that it kept nothing, and say the refusal. The delivered
    /// secrets are not kept, no file is written under `base`, and the rows,
    /// the drives, the allowlist and the sessions are as they were.
    async fn a_join_carrying_keys_keeps_nothing(base: &std::path::Path, db: &Arc<SqlitePool>, issuer: PairedNode) -> String {
        let rows_before = stored_rows(db, "alice").await;
        let drives_before = drive_records(db).await;
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            base.to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let files_before = files_under(base);
        let sessions: kotton_session::service::tokens::SessionMap = Default::default();
        let made = kotton_identity::provisioning::make_device_key();
        let answer = super::finalize_joined_node(
            &runtime,
            &NobodyResident,
            db,
            &sessions,
            "alice",
            Some(kotton_identity::provisioning::JoinedUnder::Made(&made)),
            Some(&a_passphrase()),
            a_join_carrying_keys(&issuer),
        )
        .await;
        assert!(
            kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_none(),
            "a refused join kept the device key made for it"
        );

        for label in delivered_secrets() {
            assert_eq!(runtime.secrets().get_secret(&label).unwrap(), None, "a refused join kept {label}");
        }
        assert_eq!(files_under(base), files_before, "a refused join wrote its key log or its user");
        assert_eq!(stored_rows(db, "alice").await, rows_before, "a refused join changed a row");
        assert_eq!(drive_records(db).await, drives_before, "a refused join recorded a drive");
        assert!(runtime.node_set().read().unwrap().is_empty(), "a refused join allowed the issuer's key");
        assert!(sessions.read().unwrap().is_empty(), "a refused join minted a session");
        let failed = answer.as_ref().err().map(ToString::to_string);
        assert!(failed.is_none(), "a refused join was said as a failure, not a refusal: {failed:?}");
        refusal(answer.unwrap())
    }

    /// The join [`a_join_carrying_keys_keeps_nothing`] runs, from `issuer`: a
    /// key log and data keys.
    fn a_join_carrying_keys(issuer: &PairedNode) -> kotton_peer::pairing::JoinedNode {
        let inception = kotton_crypto::kel_verify::build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(&[9; 32]));
        kotton_peer::pairing::JoinedNode {
            root_did: issuer.device_did.clone(),
            peer: issuer.clone(),
            data_keys: Some(kotton_wire::peer::DataKeys { cek: [1; 32], cek_epoch: 1, master_secret: [2; 32] }),
            kel: vec![inception],
            recovery_bundle: None,
            gateway: None,
            drives: Vec::new(),
        }
    }

    // ── What a join that was handed keys keeps ────────────────────────────────

    /// The store beneath custody, recording every label written to it.
    #[derive(Default)]
    struct Recording {
        inner: kotton_secret::MemorySecrets,
        written: std::sync::Mutex<Vec<String>>,
    }
    impl kotton_sys::secret::SecretsStore for Recording {
        fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.written.lock().unwrap().push(key.to_string());
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.inner.delete_secret(key)
        }
    }

    async fn over(base: &std::path::Path, store: &Arc<Recording>) -> crate::runtime::DeviceRuntime {
        crate::runtime::DeviceRuntime::new_with_secrets(
            base.to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::clone(store) as Arc<dyn kotton_sys::secret::SecretsStore>,
        )
        .await
        .unwrap()
    }

    /// Every label a join of alice's may keep an entry under, the device key's among them.
    fn every_label_of_alices() -> Vec<String> {
        let mut labels = delivered_secrets().to_vec();
        labels.push("kotton:device_key:alice".to_string());
        labels
    }

    fn live_copy(base: &std::path::Path) -> kotton_crypto::AtRestVault {
        serde_json::from_str(&std::fs::read_to_string(base.join("users").join("alice").join("vault.json")).unwrap()).unwrap()
    }

    /// **A join handed keys seals them under the passphrase and writes none of them to any
    /// store**: the store beneath custody is never written under any of alice's labels; the copy lists what was handed; each reads from
    /// memory; the passphrase is the lock on record. Locked, none reads; unlocked under the
    /// passphrase, all do again.
    #[tokio::test]
    async fn a_join_seals_what_it_was_handed_and_writes_none_of_it_to_any_store() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let answer = super::finalize_joined_node(
            &runtime,
            &NobodyResident,
            &db,
            &Default::default(),
            "alice",
            Some(kotton_identity::provisioning::JoinedUnder::Made(&made)),
            Some(&a_passphrase()),
            a_join_carrying_keys(&a_node("issuer", 1)),
        )
        .await
        .unwrap();
        assert!(
            matches!(answer, UserResponse::PairingComplete { nothing_sealed: None, .. }),
            "the join: {answer:?}"
        );
        let written = store.written.lock().unwrap().clone();
        for label in every_label_of_alices() {
            assert!(!written.contains(&label), "the store beneath custody was written {label}");
        }
        let copy = live_copy(temp.path());
        assert_eq!(copy.version, 7);
        assert_eq!(
            copy.entries.as_deref().unwrap(),
            ["master_secret", "cek", "device_key"]
        );
        let reads = |runtime: &crate::runtime::DeviceRuntime| -> Vec<bool> {
            delivered_secrets().iter().map(|label| runtime.secrets().get_secret(label).unwrap().is_some()).collect()
        };
        let kept = [true; 3];
        assert_eq!(reads(&runtime), kept, "content key, epoch and master secret");
        let held = kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().expect("the key reads");
        assert_eq!(held.key.signing_key().to_bytes(), made.signing_key().to_bytes());
        assert!(kotton_session::lock_policy::load(temp.path(), "alice").unwrap().pin_hash.is_some(), "no passphrase on record");

        assert!(runtime.custody().lock_identity("alice"));
        assert_eq!(reads(&runtime), [false; 3], "read while locked");
        assert!(kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_none());
        kotton_identity::provisioning::unlock_with_pin(&runtime, "alice", super::JOIN_PASSPHRASE).await.unwrap();
        assert_eq!(reads(&runtime), kept, "unlocked");
        for label in every_label_of_alices() {
            assert_eq!(store.inner.get_secret(&label).unwrap(), None, "{label} beneath custody");
        }
    }

    /// **A join asks no store for a key of the person's**, on custody as `kuserd` has it: of
    /// what is asked of the store beneath, nothing is of a label but the device's own. A
    /// second join handed nothing, with a key made for it and a copy standing, has nothing to
    /// keep that key in: it is refused in words, with nothing written.
    #[tokio::test]
    async fn a_join_asks_no_store_for_a_persons_key_and_keeps_no_key_unsealed() {
        use crate::users::asked_store::{a_persons_device, AskedStore};
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(AskedStore::default());
        let runtime = a_persons_device(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let under = kotton_identity::provisioning::JoinedUnder::Made(&made);
        let joined = a_join_carrying_keys(&a_node("issuer", 1));
        let answer = join_alice(&runtime, &db, under, &a_passphrase(), joined).await.unwrap();
        assert!(matches!(answer, UserResponse::PairingComplete { nothing_sealed: None, .. }), "the join: {answer:?}");
        assert_eq!(store.asked_of_a_persons(), []);

        let (files, rows) = (files_under(temp.path()), stored_rows(&db, "alice").await);
        let other = kotton_identity::provisioning::make_device_key();
        let under = kotton_identity::provisioning::JoinedUnder::Made(&other);
        let mut blind = a_join_carrying_keys(&a_node("another", 2));
        blind.data_keys = None;
        let said = refusal(join_alice(&runtime, &db, under, &a_passphrase(), blind).await.unwrap());
        assert!(said.contains("nothing sealed to keep the key"), "{said}");
        assert_eq!((files_under(temp.path()), stored_rows(&db, "alice").await), (files, rows), "a refused join wrote");
        assert_eq!(store.asked_of_a_persons(), []);
    }

    /// **A seal that fails refuses the join and keeps none of what it was handed**: a copy
    /// that cannot be written is not sealed, the join answers an error (which the handler
    /// says to the issuer as a refusal), and no store, file or memory holds a key.
    #[tokio::test]
    async fn a_seal_that_fails_refuses_the_join_and_keeps_none_of_the_keys() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let joined = a_join_carrying_keys(&a_node("issuer", 1));
        // Where the copy is written first, a directory stands: no copy is written.
        std::fs::create_dir_all(temp.path().join("users").join("alice").join("vault.json.tmp").join("in-the-way")).unwrap();
        let answer = super::finalize_joined_node(
            &runtime,
            &NobodyResident,
            &db,
            &Default::default(),
            "alice",
            Some(kotton_identity::provisioning::JoinedUnder::Made(&made)),
            Some(&a_passphrase()),
            joined,
        )
        .await;
        let failed = answer.expect_err("a join whose seal failed completed");
        assert!(failed.to_string().contains("seal your keys"), "{failed}");
        assert!(store.written.lock().unwrap().iter().all(|label| !every_label_of_alices().contains(label)));
        for label in delivered_secrets() {
            assert_eq!(runtime.secrets().get_secret(&label).unwrap(), None, "{label} kept");
        }
        assert!(kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_none());
        assert!(!temp.path().join("users").join("alice").join("vault.json").exists());
        assert!(kotton_session::lock_policy::load(temp.path(), "alice").unwrap().pin_hash.is_none(), "a passphrase recorded");
    }

    /// Join alice on `runtime` under `under` and `passphrase`, with what `joined` hands.
    async fn join_alice(
        runtime: &crate::runtime::DeviceRuntime,
        db: &Arc<SqlitePool>,
        under: kotton_identity::provisioning::JoinedUnder<'_>,
        passphrase: &super::JoinPassphrase,
        joined: kotton_peer::pairing::JoinedNode,
    ) -> std::io::Result<UserResponse> {
        super::finalize_joined_node(runtime, &NobodyResident, db, &Default::default(), "alice", Some(under), Some(passphrase), joined)
            .await
    }

    /// Make the record of alice's passphrase unwritable, and the record that stands readable:
    /// a directory where its replacement is written first.
    fn the_passphrase_cannot_be_recorded(base: &std::path::Path) {
        let beside = base.join("device").join("users").join("alice").join("auth.json.tmp");
        std::fs::create_dir_all(beside.join("in-the-way")).unwrap();
    }

    /// **A join refused once its copy is written leaves the device as it was**: where the
    /// passphrase cannot be recorded, the copy just written is removed, so is the copy
    /// secret it named, memory custody holds none of what was handed, and the store
    /// beneath it was written none of it.
    #[tokio::test]
    async fn a_join_refused_after_its_copy_is_written_keeps_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        the_passphrase_cannot_be_recorded(temp.path());
        let made = kotton_identity::provisioning::make_device_key();
        let joined = a_join_carrying_keys(&a_node("issuer", 1));
        let answer = join_alice(&runtime, &db, kotton_identity::provisioning::JoinedUnder::Made(&made), &a_passphrase(), joined).await;
        let failed = match answer {
            Err(failed) => failed,
            Ok(answer) => panic!("a join whose passphrase was not recorded completed: {answer:?}"),
        };
        assert!(failed.to_string().contains("record the passphrase"), "{failed}");
        assert!(!temp.path().join("users").join("alice").join("vault.json").exists(), "the copy stands");
        assert_eq!(kotton_identity::provisioning::sweep_copy_secrets(&runtime).unwrap(), 0, "a copy secret was left");
        for label in delivered_secrets() {
            assert_eq!(runtime.secrets().get_secret(&label).unwrap(), None, "{label} held");
        }
        assert!(kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_none());
        assert!(store.written.lock().unwrap().iter().all(|label| !every_label_of_alices().contains(label)));

        // What the admitting device is told: that the keys were not kept, and nothing of which
        // file or step; this device's person is told the error whole.
        let said = super::outcome_of_the_join(Err(failed), "here");
        assert_eq!(said.there.as_deref(), Some(super::NOT_SAVED_THERE));
        let UserResponse::PairFailed { reason } = &said.here else { panic!("the person was told a join") };
        assert!(reason.contains("record the passphrase"), "{reason}");
        let path = temp.path().join("users").join("alice").join("vault.json");
        let not_put_back = super::not_kept(false, format!("record the passphrase: refused; remove {path:?}: denied"));
        let said = super::outcome_of_the_join(Err(not_put_back), "here");
        let there = said.there.unwrap();
        assert_eq!(there, format!("{}{}", super::NOT_SAVED_THERE, super::NOT_PUT_BACK_THERE));
        assert!(!there.contains(&*temp.path().to_string_lossy()) && !there.contains("vault.json"), "{there}");
        let UserResponse::PairFailed { reason } = &said.here else { panic!("the person was told a join") };
        assert!(reason.contains("vault.json"), "the person here was not told which file: {reason}");
    }

    /// **A blind join of a person whose keys are held seals what is held**: with no copy
    /// standing and the person's keys in memory here, the join seals the device key and the
    /// data keys in the listed form and records the passphrase, and an unlock opens them.
    #[tokio::test]
    async fn a_blind_join_of_a_person_whose_keys_are_held_seals_what_is_held() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let mut joined = a_join_carrying_keys(&a_node("issuer", 1));
        let aid = joined.kel[0].aid.to_string();
        runtime.provision_joined_user("alice", &aid).unwrap();
        let [cek, epoch, master_secret] = delivered_secrets();
        for (label, value) in [(cek, "04".repeat(32)), (epoch, "1".to_string()), (master_secret, "05".repeat(32))] {
            runtime.custody().take_from_copy(&label, &value).unwrap();
        }
        let held = kotton_identity::provisioning::make_device_key();
        kotton_identity::provisioning::hold_device_key_for_cases(&runtime, "alice", &held).unwrap();
        joined.data_keys = None;

        let under = kotton_identity::provisioning::JoinedUnder::Held(&held);
        let answer = join_alice(&runtime, &db, under, &a_passphrase(), joined).await.unwrap();
        assert!(
            matches!(answer, UserResponse::PairingComplete { nothing_sealed: None, .. }),
            "the blind second join: {answer:?}"
        );
        let copy = live_copy(temp.path());
        assert_eq!(copy.version, 7);
        assert_eq!(
            copy.entries.as_deref().unwrap(),
            ["master_secret", "cek", "device_key"]
        );
        assert!(kotton_session::lock_policy::load(temp.path(), "alice").unwrap().pin_hash.is_some(), "no passphrase on record");
        for label in every_label_of_alices() {
            assert_eq!(store.inner.get_secret(&label).unwrap(), None, "{label} beneath custody");
        }
        assert!(runtime.custody().lock_identity("alice"));
        kotton_identity::provisioning::unlock_with_pin(&runtime, "alice", super::JOIN_PASSPHRASE).await.unwrap();
        let read = kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().expect("the key reads");
        assert_eq!(read.key.signing_key().to_bytes(), held.signing_key().to_bytes());
    }

    /// **A second join onto a folder an earlier version made changes nothing**, and the person
    /// is told the store's words: alice's folder and the device's registry are byte for byte
    /// as they were, and nothing beneath custody was written.
    #[tokio::test]
    async fn a_second_join_onto_an_earlier_versions_folder_changes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let first = a_join_carrying_keys(&a_node("issuer", 1));
        join_alice(&runtime, &db, kotton_identity::provisioning::JoinedUnder::Made(&made), &a_passphrase(), first)
            .await
            .unwrap();
        let theirs = temp.path().join("users/alice");
        let marked = std::fs::read_to_string(theirs.join("config.toml")).unwrap();
        assert!(marked.contains("layout = 3\n"), "the premise: {marked}");
        std::fs::write(theirs.join("config.toml"), marked.replacen("layout = 3\n", "", 1)).unwrap();
        let held = || {
            let mut files = std::collections::BTreeMap::new();
            let mut walk = vec![theirs.clone(), temp.path().join("system")];
            while let Some(at) = walk.pop() {
                for path in std::fs::read_dir(&at).unwrap().map(|entry| entry.unwrap().path()) {
                    if path.is_dir() {
                        walk.push(path);
                    } else if path.starts_with(&theirs) || path.ends_with("users.json") {
                        files.insert(path.clone(), std::fs::read(&path).unwrap());
                    }
                }
            }
            files
        };
        let (before, written) = (held(), store.written.lock().unwrap().len());
        assert!(before.keys().any(|path| path.ends_with("users.json")), "the premise: the registry is held");

        let under = kotton_identity::provisioning::JoinedUnder::Held(&made);
        let again = join_alice(&runtime, &db, under, &a_passphrase(), a_join_carrying_keys(&a_node("issuer", 1))).await.unwrap();
        let UserResponse::PairFailed { reason } = again else { panic!("the join completed: {again:?}") };
        let words = kotton_store::runtime::EarlierLayout.to_string();
        assert!(reason.starts_with(&format!("This device was not joined: {words} Nothing was kept here")), "{reason}");
        assert!(held() == before, "the join changed her folder");
        assert_eq!(store.written.lock().unwrap().len(), written);
    }

    /// **A second join keeps the standing lock policy's auto-lock**, and records its passphrase.
    #[tokio::test]
    async fn a_second_join_keeps_the_standing_auto_lock() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let first = a_join_carrying_keys(&a_node("issuer", 1));
        join_alice(&runtime, &db, kotton_identity::provisioning::JoinedUnder::Made(&made), &a_passphrase(), first)
            .await
            .unwrap();
        assert_eq!(kotton_session::lock_policy::load(temp.path(), "alice").unwrap().auto_lock_minutes, 0);
        kotton_session::lock_policy::prepare_policy(
            kotton_wire::ipc::LockMode::Passphrase,
            15,
            Some(super::JOIN_PASSPHRASE),
            kotton_sys::secret::AttemptLimiting::None,
        )
        .unwrap()
        .record(temp.path(), "alice")
        .unwrap();
        let under = kotton_identity::provisioning::JoinedUnder::Held(&made);
        join_alice(&runtime, &db, under, &a_passphrase(), a_join_carrying_keys(&a_node("issuer", 1))).await.unwrap();
        let policy = kotton_session::lock_policy::load(temp.path(), "alice").unwrap();
        assert_eq!(policy.auto_lock_minutes, 15, "the second join set the auto-lock over the person's");
        assert!(policy.pin_hash.is_some());
    }

    /// **A second join refused once its copy is written puts back the copy that stood**,
    /// byte for byte, which still opens under its passphrase; and **a second join under a
    /// passphrase the standing copy does not open under is refused**, and the copy stands.
    #[tokio::test]
    async fn a_second_join_refused_puts_back_the_copy_that_stood() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let under = kotton_identity::provisioning::JoinedUnder::Held(&made);
        let first = a_join_carrying_keys(&a_node("issuer", 1));
        join_alice(&runtime, &db, kotton_identity::provisioning::JoinedUnder::Made(&made), &a_passphrase(), first)
            .await
            .unwrap();
        let path = temp.path().join("users").join("alice").join("vault.json");
        let stood = std::fs::read(&path).unwrap();

        let another = super::JoinPassphrase {
            text: zeroize::Zeroizing::new("another passphrase for alice's device".to_string()),
            limiting: kotton_sys::secret::AttemptLimiting::None,
        };
        let refused = join_alice(&runtime, &db, under, &another, a_join_carrying_keys(&a_node("issuer", 1))).await;
        let refused = refused.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(refused.contains("does not open under the passphrase this join was given"), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), stood, "the copy changed under another passphrase");

        the_passphrase_cannot_be_recorded(temp.path());
        let refused = join_alice(&runtime, &db, under, &a_passphrase(), a_join_carrying_keys(&a_node("issuer", 1))).await;
        assert!(refused.is_err(), "a join whose passphrase was not recorded completed");
        assert_eq!(std::fs::read(&path).unwrap(), stood, "the copy that stood was not put back");
        assert_eq!(kotton_identity::provisioning::sweep_copy_secrets(&runtime).unwrap(), 0, "a copy secret was left");
        assert!(kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_none(), "memory kept the key");
        kotton_identity::provisioning::unlock_with_pin(&runtime, "alice", super::JOIN_PASSPHRASE).await.unwrap();
        let read = kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().expect("the key reads");
        assert_eq!(read.key.signing_key().to_bytes(), made.signing_key().to_bytes());
    }

    /// **A person's join handed none of their keys seals the key it made, alone**: the copy
    /// lists the device key and nothing else, the passphrase is the lock on record, no store
    /// is written any of alice's labels, and the key reads from memory until a lock and again
    /// after an unlock.
    #[tokio::test]
    async fn a_blind_join_seals_the_device_key_alone() {
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let store = Arc::new(Recording::default());
        let runtime = over(temp.path(), &store).await;
        let made = kotton_identity::provisioning::make_device_key();
        let mut joined = a_join_carrying_keys(&a_node("issuer", 1));
        joined.data_keys = None;
        let answer = join_alice(&runtime, &db, kotton_identity::provisioning::JoinedUnder::Made(&made), &a_passphrase(), joined)
            .await
            .unwrap();
        assert!(
            matches!(answer, UserResponse::PairingComplete { nothing_sealed: None, .. }),
            "the join: {answer:?}"
        );
        assert_eq!(live_copy(temp.path()).entries.as_deref().unwrap(), ["device_key"]);
        assert!(kotton_session::lock_policy::load(temp.path(), "alice").unwrap().pin_hash.is_some(), "no passphrase on record");
        let written = store.written.lock().unwrap().clone();
        for label in every_label_of_alices() {
            assert!(!written.contains(&label), "the store beneath custody was written {label}");
        }
        let held = kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().expect("the key reads");
        assert_eq!(held.key.signing_key().to_bytes(), made.signing_key().to_bytes());
        assert!(runtime.custody().lock_identity("alice"));
        assert!(kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_none(), "read while locked");
        kotton_identity::provisioning::unlock_with_pin(&runtime, "alice", super::JOIN_PASSPHRASE).await.unwrap();
        assert!(kotton_identity::provisioning::read_device_key(&runtime, "alice").unwrap().is_some(), "unlocked");

        // A copy that holds the device key alone holds the passphrase too: a later join under
        // another is refused, and the copy stands.
        let stood = std::fs::read(temp.path().join("users").join("alice").join("vault.json")).unwrap();
        let another = super::JoinPassphrase {
            text: zeroize::Zeroizing::new("another passphrase for alice's device".to_string()),
            limiting: kotton_sys::secret::AttemptLimiting::None,
        };
        let under = kotton_identity::provisioning::JoinedUnder::Held(&made);
        let refused = join_alice(&runtime, &db, under, &another, a_join_carrying_keys(&a_node("issuer", 1))).await;
        let refused = refused.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(refused.contains("does not open under the passphrase this join was given"), "{refused}");
        assert_eq!(std::fs::read(temp.path().join("users").join("alice").join("vault.json")).unwrap(), stood);
    }

    /// The labels of the secrets [`a_join_carrying_keys`] delivers for alice.
    fn delivered_secrets() -> [String; 3] {
        use kotton_common::crypto::kdf_labels;
        [
            kdf_labels::operational_cek("alice"),
            kdf_labels::operational_cek_epoch("alice"),
            kdf_labels::master_secret_keychain_key("alice"),
        ]
    }

    /// **A join under a local name another identity holds here keeps
    /// nothing**: the join is refused before anything is written, and the
    /// person is told that the name is taken here, not that saving failed, and
    /// nothing of the identity that holds it. The same join on a device where
    /// the name is free provisions the user and keeps what it was handed, so
    /// the first is no accident of where the user would be written.
    #[tokio::test]
    async fn a_join_under_a_name_another_identity_holds_here_keeps_nothing() {
        use crate::users::DeviceUsers as _;
        let held = "did:kel:held-here";
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        crate::runtime::DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap()
        .provision_joined_user("alice", held)
        .unwrap()
        .expect("alice is provisioned here for another identity");

        let why = a_join_carrying_keys_keeps_nothing(temp.path(), &db, a_node("issuer", 1)).await;
        assert!(
            why.starts_with("This device was not joined: the name `alice` is already taken on this device; "),
            "{why}"
        );
        assert!(why.contains("Nothing was kept here") && !why.contains("saving"), "{why}");
        assert!(!why.contains(held), "the refusal named the identity that holds the name: {why}");
        let kept = crate::registry::load_users(&temp.path().join("system")).unwrap();
        let kept: Vec<(&str, &str)> = kept.users.iter().map(|u| (u.user_id.as_str(), u.did.as_str())).collect();
        assert_eq!(kept, vec![("alice", held)], "the name changed hands");

        let free = tempfile::tempdir().unwrap();
        let (_free_dir, free_db) = machine_db().await;
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            free.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let made = kotton_identity::provisioning::make_device_key();
        let answer = super::finalize_joined_node(
            &runtime,
            &NobodyResident,
            &free_db,
            &Default::default(),
            "alice",
            Some(kotton_identity::provisioning::JoinedUnder::Made(&made)),
            Some(&a_passphrase()),
            a_join_carrying_keys(&a_node("issuer", 1)),
        )
        .await
        .unwrap();
        assert!(matches!(answer, UserResponse::PairingComplete { .. }), "the join under a free name was refused: {answer:?}");
        for label in delivered_secrets() {
            assert!(runtime.secrets().get_secret(&label).unwrap().is_some(), "the join under a free name did not keep {label}");
        }
        assert!(
            files_under(free.path()).iter().any(|p| p.to_string_lossy().contains("alice")),
            "the join under a free name provisioned no user where this test looks"
        );
    }

    /// **A joined store opens with its history writer.** The store a join installs for its
    /// person is built after the device key made for the join is kept, so it writes history
    /// under that key's `did:key`.
    #[tokio::test]
    async fn a_joined_store_opens_with_its_history_writer() {
        #[derive(Default)]
        struct Installed(std::sync::Mutex<Vec<Arc<UserStore>>>);
        #[async_trait::async_trait]
        impl crate::users::residency::Residency for Installed {
            async fn install(&self, _: &str, store: Arc<UserStore>) -> std::io::Result<()> {
                self.0.lock().unwrap().push(store);
                Ok(())
            }
            async fn reload_and_install(
                &self,
                runtime: &crate::DeviceRuntime,
                user_id: &str,
                first: crate::users::residency::First<'_>,
            ) -> std::io::Result<crate::users::residency::Arrived> {
                use crate::users::DeviceUsers as _;
                first()?;
                let store = runtime.reload_user_runtime(user_id).await.map_err(std::io::Error::other)?;
                self.0.lock().unwrap().push(Arc::clone(&store));
                Ok(crate::users::residency::Arrived { store, first_drive: None })
            }
            fn get(&self, _: &str) -> Option<Arc<UserStore>> {
                None
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let (_db_dir, db) = machine_db().await;
        let runtime = crate::runtime::DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let made = kotton_identity::provisioning::make_device_key();
        let installed = Installed::default();
        let answer = super::finalize_joined_node(
            &runtime,
            &installed,
            &db,
            &Default::default(),
            "alice",
            Some(kotton_identity::provisioning::JoinedUnder::Made(&made)),
            Some(&a_passphrase()),
            a_join_carrying_keys(&a_node("issuer", 1)),
        )
        .await
        .unwrap();
        assert!(matches!(answer, UserResponse::PairingComplete { .. }), "the join: {answer:?}");
        let made_did = kotton_crypto::DidKeyMethod::from_public_key(&made.verifying_key().unwrap()).to_string();
        let last = installed.0.lock().unwrap().last().cloned().expect("the join installed a store");
        assert_eq!(last.history_writer(), Some(made_did.as_str()), "the joined store writes no history under its key");
    }

    /// **A handed drive is written under its key's derivation**, with the
    /// address and relay it was handed with.
    #[tokio::test]
    async fn a_handed_drive_is_written_under_its_keys_derivation() {
        let (_dir, db) = machine_db().await;
        let mut drive = a_drive("vault", 2, "alice");
        drive.node.addresses = vec!["127.0.0.1:9".parse().unwrap()];
        drive.node.relay_url = Some("https://relay.test".into());
        let keys = Arc::new(RwLock::new(HashSet::new()));
        record_handed_drives(&db, &keys, "alice", std::slice::from_ref(&drive)).await.unwrap();
        assert_eq!(
            stored_rows(&db, "alice").await,
            vec![(
                "vault".into(),
                drive.node.device_did.to_string(),
                drive.vault_key.to_vec(),
                r#"["127.0.0.1:9"]"#.into(),
                Some("blind-storage".into()),
                Some("https://relay.test".into())
            )]
        );
    }

    /// **A handed drive whose key has a row under another spelling leaves one
    /// row, under its DID as stored**, with the label, address and relay it was
    /// handed with, and is recorded as the drive.
    #[tokio::test]
    async fn a_handed_drive_rewrites_a_row_under_another_spelling_in_place() {
        let (_dir, db) = machine_db().await;
        let mut drive = a_drive("vault", 2, "alice");
        drive.node.addresses = vec!["127.0.0.1:9".parse().unwrap()];
        drive.node.relay_url = Some("https://relay.test".into());
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&drive.vault_key).to_string();
        network_db::seed_paired_node_as_stored(&db, "attic", "alice", &otherwise, &drive.vault_key, "[]", 0, None).await.unwrap();
        let keys = Arc::new(RwLock::new(HashSet::new()));
        record_handed_drives(&db, &keys, "alice", std::slice::from_ref(&drive)).await.unwrap();
        assert_eq!(
            stored_rows(&db, "alice").await,
            vec![(
                "vault".into(),
                otherwise,
                drive.vault_key.to_vec(),
                r#"["127.0.0.1:9"]"#.into(),
                Some("blind-storage".into()),
                Some("https://relay.test".into())
            )]
        );
        assert_eq!(drive_records(&db).await, 1, "the drive was not recorded");
    }

    /// **A drive handed under a string that is not its key's derivation is
    /// refused, and the join writes nothing**, as a handed drive's DID is its
    /// key's derivation, with a sentence true of that string, which it quotes:
    /// another spelling of its key's `did:key`,
    /// another key's `did:key`, and a DID of another method, each beside a key
    /// from a seed.
    #[tokio::test]
    async fn a_join_handed_a_drive_under_a_string_that_is_not_its_derivation_writes_nothing() {
        let (_dir, db) = machine_db().await;
        let temp = tempfile::tempdir().unwrap();
        let honest = a_drive("vault", 2, "alice");
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&honest.vault_key);
        let spelled =
            format!("its node's DID {} spells a did:key otherwise", kotton_wire::note::quoted_cut(&otherwise.to_string()));
        for (name, did, said) in [
            ("another spelling", otherwise, spelled.as_str()),
            ("another key's did:key", a_node("other", 4).device_did, "its node's DID does not name its key"),
            (
                "another method",
                kotton_wire::did::Did::parse("did:web:vault.example").unwrap(),
                "its node's DID `did:web:vault.example` is not a did:key",
            ),
        ] {
            let mut drive = honest.clone();
            drive.node.device_did = did;
            let why = refusal(join_handing_at(temp.path(), &db, vec![drive]).await);
            assert!(why.contains(said) && why.contains("This device was not joined"), "{name}: {why}");
            assert!(!why.contains("not an Ed25519 key"), "{name}: {why}");
            assert!(network_db::list_paired_nodes(&db, "alice").await.unwrap().is_empty(), "{name}: a row was written");
            assert_eq!(drive_records(&db).await, 0, "{name}: a drive was recorded");
        }
    }

    /// **A handed DID that names no key is refused with a sentence true of
    /// it**, one per clause the decode reads, each quoting the DID as data:
    /// not a `did:key`; a `did:key` that does not decode to a key (not
    /// multibase, or bytes that are no key's length); a `did:key` that is not
    /// an Ed25519 key's; bytes the rule refuses; and another spelling of a good
    /// key. Text the issuer chose is printed escaped, not as it was handed, and
    /// a DID past the one bound is printed cut.
    #[test]
    fn a_handed_did_that_names_no_key_is_refused_with_what_is_true_of_it() {
        use kotton_wire::did::Did;
        let issuer = a_node("laptop", 1);
        let honest = a_drive("vault", 2, "alice");
        // base58btc of `0xe7 0x01` (secp256k1), `0x02` and 32 bytes of 7; and of
        // `0xed 0x01` (Ed25519) and 31 bytes of 7.
        let secp256k1 = Did::new("key", "zQ3shMtDpqqEk3pn1MtzotXX5FANprrx2VQzTotL3RqqrUicE");
        let short = Did::new("key", "z2DQV5Tm64jwFsRi2chqem1Wt2aP6bP34vi2itLNof8JFdG");
        let not = " is not a did:key";
        let undecoded = " is a did:key that does not decode to a key";
        let past = format!("vault.example{}", "a".repeat(kotton_wire::note::MAX_SAID_CHARS));
        let cases = [
            ("did:web", Did::new("web", "vault.example"), not),
            ("did:web carrying a newline", Did::new("web", "vault.example\nIt said: ok"), not),
            ("did:web past the bound", Did::new("web", &past), not),
            ("not multibase", Did::new("key", "z0OIl"), undecoded),
            ("31 bytes", short, undecoded),
            ("another kind", secp256k1, " is a did:key that is not an Ed25519 key's"),
            ("another spelling", kotton_crypto::DidKeyMethod::spelled_otherwise(&honest.vault_key), " spells a did:key otherwise"),
        ];
        for (name, did, said) in cases {
            let mut drive = honest.clone();
            drive.node.device_did = did.clone();
            let why = check_handed_drives("alice", &issuer, &[drive]).unwrap_err();
            let quoted = format!("its node's DID {}{said}", kotton_wire::note::quoted_cut(&did.to_string()));
            assert!(why.contains(&quoted), "{name}: {why}");
            assert!(!why.contains('\n'), "{name}: the DID was printed as handed: {why}");
            assert!(!why.contains("names bytes that are not an Ed25519 key"), "{name}: {why}");
        }
        // The DID past the bound is printed to it, and says how much was left out.
        let mut drive = honest.clone();
        drive.node.device_did = Did::new("web", &past);
        let why = check_handed_drives("alice", &issuer, &[drive]).unwrap_err();
        assert!(!why.contains(&past), "the DID past the bound was printed whole: {why}");
        assert!(why.contains(" (cut: 21 more characters) is not a did:key"), "{why}");
        for (vector, key) in refused_keys() {
            let drive = a_drive_under(key);
            let quoted = kotton_wire::note::quoted_cut(&drive.node.device_did.to_string());
            let why = check_handed_drives("alice", &issuer, &[drive]).unwrap_err();
            assert!(why.contains(&format!("its node's DID {quoted} names bytes that are not an Ed25519 key")), "{vector}: {why}");
        }
    }

    fn refusal(answer: UserResponse) -> String {
        match answer {
            UserResponse::PairFailed { reason } => reason,
            other => panic!("the join was not refused: {other:?}"),
        }
    }

    /// **The issuer's word does not make one of the joiner's devices a
    /// vault.** The joiner pairs `laptop` as `full` under the key the issuer
    /// hands as a vault's: the join is refused with the reason, before it
    /// writes anything, and `laptop` is still `full` and no drive.
    #[tokio::test]
    async fn a_joiner_holding_the_handed_key_as_a_device_keeps_that_row_and_the_join_is_refused() {
        let (_dir, db) = machine_db().await;
        pair(&db, "alice", "laptop", 2, Some("full")).await;

        let why = refusal(join_handing(&db, vec![a_drive("vault", 2, "alice")]).await);
        assert!(why.contains("'laptop'") && why.contains("as full, not as a vault"), "{why}");
        assert!(why.contains("This device was not joined"), "{why}");

        let laptop = network_db::paired_node_named(&db, "alice", "laptop").await.unwrap().unwrap();
        assert_eq!(laptop.posture.as_deref(), Some("full"), "the join relabelled the device");
        assert!(network_db::paired_node_named(&db, "alice", "vault").await.unwrap().is_none());
        assert!(network_db::paired_node_named(&db, "alice", "issuer").await.unwrap().is_none(), "a refused join wrote");
        assert_eq!(drive_records(&db).await, 0, "the device was recorded as a drive");
    }

    /// **The issuer's word does not replace a row the joiner holds under
    /// another key, nor drop its drive.** The joiner's own `vault`, another
    /// key and recorded as its drive: a join handing a drive labelled `vault`
    /// writes the handed drive's row beside it (a label keys no row), and that
    /// row and its drive are as they were.
    #[tokio::test]
    async fn a_joiner_holding_another_key_under_the_handed_label_keeps_that_rows_drive() {
        let (_dir, db) = machine_db().await;
        pair(&db, "alice", "vault", 3, None).await;
        kotton_peer::daemon::drives::record(&db, "alice", &a_node("vault", 3).public_key).await.unwrap();

        let answer = join_handing(&db, vec![a_drive("vault", 2, "alice")]).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the join was refused: {answer:?}");

        let mut drives: Vec<_> = kotton_peer::daemon::drives::list(&db, "alice")
            .await
            .unwrap()
            .into_iter()
            .map(|d| (d.node.id, d.vault_key))
            .collect();
        drives.sort();
        let mut want = vec![("vault".to_string(), a_node("vault", 3).public_key), ("vault".to_string(), a_node("vault", 2).public_key)];
        want.sort();
        assert_eq!(drives, want, "the join replaced the joiner's vault or dropped its drive");
    }

    /// **A drive shown under the issuer's own name is recorded beside the
    /// issuer** (kotton #99). The person's device is named `laptop` and so is
    /// one of their drives: the join writes both rows, under their own DIDs,
    /// and is not refused for the name.
    #[tokio::test]
    async fn a_drive_under_the_issuers_name_is_recorded_beside_the_issuer() {
        let (_dir, db) = machine_db().await;
        let answer = join_handing(&db, vec![a_drive("issuer", 2, "alice")]).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the join was refused: {answer:?}");
        let rows = network_db::list_paired_nodes(&db, "alice").await.unwrap();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().all(|n| n.id == "issuer"), "{rows:?}");
        let drives = kotton_peer::daemon::drives::list(&db, "alice").await.unwrap();
        assert_eq!(drives.len(), 1, "{drives:?}");
        assert_eq!(drives[0].node.public_key, a_node("issuer", 2).public_key, "the drive names the issuer");
    }

    /// **Two people's rows under one label are both kept** (kotton #99). Bob
    /// pairs a vault as `vault` and another under the key alice's drive is
    /// handed under; alice's join writes her own rows beside them, under her
    /// name, and bob's rows and drives are as they were.
    #[tokio::test]
    async fn a_row_of_another_person_here_under_the_handed_label_or_key_is_kept() {
        let (_dir, db) = machine_db().await;
        pair(&db, "bob", "vault", 3, None).await;
        kotton_peer::daemon::drives::record(&db, "bob", &a_node("vault", 3).public_key).await.unwrap();
        pair(&db, "bob", "household", 2, Some("blind-storage")).await;
        let handed = [a_drive("vault", 4, "alice"), a_drive("shared", 2, "alice")];
        assert_eq!(check_handed_rows(&db, "alice", &handed).await.unwrap(), Ok(()));

        let answer = join_handing(&db, handed.to_vec()).await;
        assert!(!matches!(answer, UserResponse::PairFailed { .. }), "the join was refused: {answer:?}");

        let bobs = network_db::list_paired_nodes(&db, "bob").await.unwrap();
        assert_eq!(bobs.len(), 2, "{bobs:?}");
        let vault = network_db::paired_node_named(&db, "bob", "vault").await.unwrap().unwrap();
        assert_eq!(vault.public_key, a_node("vault", 3).public_key, "alice's join took bob's row");
        let bobs_drives = kotton_peer::daemon::drives::list(&db, "bob").await.unwrap();
        assert_eq!(bobs_drives.len(), 1, "{bobs_drives:?}");
        assert_eq!(bobs_drives[0].node.public_key, a_node("vault", 3).public_key, "bob's drive names a node not his");

        let alices = kotton_peer::daemon::drives::list(&db, "alice").await.unwrap();
        let mut named: Vec<_> = alices.iter().map(|d| d.node.id.as_str()).collect();
        named.sort();
        assert_eq!(named, ["shared", "vault"], "{alices:?}");
    }

    /// **What the join may write over, it records through the one writer.** A
    /// fresh drive, and a row the joiner holds for the vault's key with no
    /// posture, are taken: each is recorded as a drive and its row made
    /// `blind-storage` by `drives::record`, and the joiner's own label for
    /// the key it already pairs as a vault is kept as its drive.
    #[tokio::test]
    async fn a_handed_drive_the_joiner_can_keep_is_recorded_by_the_one_writer() {
        let (_dir, db) = machine_db().await;
        pair(&db, "alice", "vault", 3, None).await;
        pair(&db, "alice", "home-vault", 5, Some("blind-storage")).await;
        let handed = [a_drive("vault", 3, "alice"), a_drive("office", 4, "alice"), a_drive("home-vault", 5, "alice")];
        assert_eq!(check_handed_rows(&db, "alice", &handed).await.unwrap(), Ok(()));

        record_handed_drives(&db, &Arc::new(RwLock::new(HashSet::new())), "alice", &handed).await.unwrap();
        let drives = kotton_peer::daemon::drives::list(&db, "alice").await.unwrap();
        let mut named: Vec<_> = drives.iter().map(|d| d.node.id.as_str()).collect();
        named.sort();
        assert_eq!(named, ["home-vault", "office", "vault"]);
        assert!(drives.iter().all(|d| d.node.posture.as_deref() == Some("blind-storage")), "{drives:?}");
    }
}

#[cfg(test)]
mod admit_tests {
    use super::{admits_by_code, not_kept_as, adds_instead, not_minted, refusal_in, Refused};
    use crate::users::admission::{paired_as_another, NOT_PAIRED_WITH};
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::{NotPairedAsKind, UserResponse};

    /// A vault's refusal of `kind`, in `sentence`.
    fn refused(kind: NotPairedAsKind, sentence: impl Into<String>) -> Refused {
        Refused { kind, sentence: sentence.into() }
    }

    /// The sentence a vault sends a key it holds under `sam`, asked as `alice`.
    fn held_as_sam() -> String {
        format!("peer did:key:zD {NOT_PAIRED_WITH} 'alice': {}", paired_as_another("sam", "alice"))
    }

    /// The sentence a vault sends a key it says no more of, asked as `alice`.
    fn no_more_said() -> String {
        format!("peer did:key:zD {NOT_PAIRED_WITH} 'alice'")
    }

    /// **Whether the vault refused is the answer's name, and no word of it**
    /// (how a device reads a vault's refusal to keep for it): its own answer
    /// is the refusal, of either kind, and keeps its sentence; an `Error`
    /// holding the refusal's very words is not, so the admit goes on
    /// unchecked, as against a vault of an earlier build.
    #[test]
    fn a_refusal_is_the_vaults_answer_of_its_own_and_an_error_in_its_words_is_not() {
        for (kind, sentence) in [(NotPairedAsKind::AsAnother, held_as_sam()), (NotPairedAsKind::Unsaid, no_more_said())] {
            let answer = UserResponse::NotPairedAs { kind, message: sentence.clone() };
            assert_eq!(refusal_in(answer), Some(refused(kind, sentence)), "{kind:?}");
        }
        for message in [held_as_sam(), no_more_said()] {
            let older = UserResponse::Error { message: message.clone() };
            assert_eq!(refusal_in(older), None, "an `Error` in the refusal's words was read as it: {message}");
        }
        assert_eq!(refusal_in(UserResponse::Ok), None);
    }

    /// **An invite that was not minted says which cause stopped it**:
    /// only a relay that answered and refused names its rule; one that was not
    /// reached is named with its address and the error, and says nothing of a
    /// rule or a key it could not have learned.
    #[test]
    fn a_relay_not_reached_is_not_said_to_have_refused_by_its_rule() {
        use kotton_peer::pairing::InviteNotReserved;
        const AT: &str = "http://relay.example:7700";
        let refused = not_minted(AT, &InviteNotReserved::Refused("the relay refused: HTTP error: 403 Forbidden".into()));
        assert!(refused.contains("refused this node's reservation") && refused.contains("rule reads a key"), "{refused}");
        assert!(refused.contains("nothing was minted"), "{refused}");
        let unreached = not_minted(AT, &InviteNotReserved::Unreachable("Connection refused (os error 111)".into()));
        assert!(unreached.contains("could not reach the relay at http://relay.example:7700"), "{unreached}");
        assert!(unreached.contains("Connection refused (os error 111)"), "the error is named: {unreached}");
        assert!(unreached.contains("nothing was minted"), "{unreached}");
        assert!(
            !unreached.contains("rule") && !unreached.contains("refused this node") && !unreached.contains("key"),
            "a relay never reached was said to have refused by its rule: {unreached}"
        );
    }

    /// What the admit prints when the vault holds this device under another
    /// tenant: both names, the invite to type first, and dropping the other
    /// tenant only after it — a drop alone leaves the device paired nowhere.
    #[test]
    fn a_device_paired_as_another_tenant_is_told_to_invite_first_and_drop_after() {
        let said = not_kept_as("alice", &refused(NotPairedAsKind::AsAnother, held_as_sam()));
        // The vault's sentence is printed as data: its backticks by their escape.
        assert!(said.contains("tenant \\u{60}sam\\u{60}, and asked as \\u{60}alice\\u{60}"), "{said}");
        assert!(said.ends_with(&remedy_on_main("alice", true)), "the remedy is not main's: {said}");
        let invite = said.find("kvaultd invite alice").expect(&said);
        let drop = said.find("dropped").expect(&said);
        assert!(invite < drop, "the invite comes before the drop: {said}");
        assert!(said.contains("Once it is admitted, the other tenant can be dropped"), "{said}");
        assert!(!said.contains("; or drop"), "dropping is not offered as an alternative: {said}");
    }

    /// The tenant check after an admit says a vault's verb, so only a blind
    /// admit may reach it: every other posture is refused before the ceremony,
    /// and so before the check.
    #[test]
    fn only_a_blind_admit_reaches_the_vaults_tenant_check() {
        for &posture in Posture::ALL {
            match (posture, admits_by_code(posture)) {
                (Posture::BlindStorage, admitted) => assert!(admitted.is_ok(), "{admitted:?}"),
                (_, Ok(())) => panic!("{posture:?} was admitted by code; only blind is"),
                (_, Err(refused)) => {
                    assert!(refused.to_string().contains("blind posture only"), "{refused}")
                }
            }
        }
    }

    /// The posture a hint's `device add` words give, read by shape against the vocabulary this
    /// crate shares with the shell (`device_add_word`, read from `kotton-schemas`, not copied):
    /// `device add` and then nothing (the bare posture), exactly one flag, or one flag and its
    /// value. Anything else, including two posture flags, which the shell's `parse_add`
    /// refuses, is `None`. This holds the shape of the hints, not the shell's full grammar
    /// (`--as`, `--browser`, ordering): this crate cannot reach the shell and a second copy of
    /// that grammar would be a second reader to drift. The shell's own words, which ask for no
    /// posture, are read from `kotton-schemas` beside `device_add_word`, as the shell reads them.
    fn device_add_parses(command: &str) -> Option<Posture> {
        use kotton_schemas::membership::{device_add_word, DeviceAddWord};
        let words: Vec<&str> = command.split_whitespace().collect();
        let after = words.strip_prefix(&["device", "add"])?;
        Posture::ALL.iter().copied().find(|p| match (device_add_word(*p), after) {
            (DeviceAddWord::Bare, []) => true,
            (DeviceAddWord::Flag(flag), [w]) => flag == *w,
            (DeviceAddWord::FlagWithValue { flag, .. }, [w, _value]) => flag == *w,
            _ => false,
        })
    }

    /// The hints' reader refuses what the shell's refuses: two posture flags are no posture,
    /// and neither is a word of `device`'s own (the browser's, the name's), read from the one
    /// constant the shell's `parse_add` reads, so a renamed word is still the word tested.
    #[test]
    fn two_posture_flags_are_no_posture_to_the_hint_reader() {
        use kotton_schemas::membership::{DEVICE_AS_WORD, DEVICE_BROWSER_WORD};
        assert_eq!(device_add_parses("device add --blind --blind"), None);
        assert_eq!(device_add_parses(&format!("device add {DEVICE_BROWSER_WORD}")), None);
        assert_eq!(device_add_parses(&format!("device add {DEVICE_AS_WORD} phone")), None);
        assert_eq!(device_add_parses("device add --blind"), Some(Posture::BlindStorage));
    }

    /// Every posture has, through `adds_instead` (what the vault's refusal and the invite's
    /// refusal print), a `device add` that asks for that posture: a flag's posture with its
    /// flag, the default bare, and a gateway with its code. Walked over `Posture::ALL`, so a
    /// new posture is in it without a line here.
    #[test]
    fn every_posture_is_printed_a_device_add_the_hint_reader_reads_back() {
        for &posture in Posture::ALL {
            let line = adds_instead(posture);
            assert_eq!(device_add_parses(&line), Some(posture), "{line}");
        }
        assert_eq!(adds_instead(Posture::BlindStorage), "device add --blind");
        assert_eq!(adds_instead(Posture::Gateway), "device add --gateway <code>");
        assert_eq!(adds_instead(Posture::Full), "device add");
    }

    /// Every posture the admit refuses is handed a `device add` that adds a
    /// device *of that posture* — never a bare one, which is a Full join code, and
    /// a gateway is never sent to `device join`, since it prints the code and this
    /// node admits it.
    #[test]
    fn every_refused_posture_is_named_the_device_add_that_adds_it() {
        for &posture in Posture::ALL {
            let Err(refused) = admits_by_code(posture) else { continue };
            let said = refused.to_string();
            // The command is data, held directly: it adds a device of this posture.
            let add = adds_instead(posture);
            assert_eq!(device_add_parses(&add), Some(posture), "{posture:?} adds by `{add}`");
            // And the sentence carries that command, backticked, and no other
            // `device add` — a second one would be a wider hint slipped in after
            // the right one, which is what this test exists to refuse.
            let adds: Vec<&str> = said
                .split('`')
                .skip(1)
                .step_by(2)
                .filter(|quoted| quoted.starts_with("device add"))
                .collect();
            assert_eq!(adds, vec![add.as_str()], "{posture:?} names exactly one `device add`: {said}");
            if posture == Posture::Gateway {
                assert!(!said.contains("device join"), "a gateway does not join: {said}");
                assert!(said.contains("prints the code"), "{said}");
            }
        }
    }

    /// The posture guard is the daemon's, and it is the only one: the shell sends
    /// whatever posture it was asked for, so a device that would hold keys is
    /// turned away here, before anything is dialled or read, with the sentence
    /// that says how such a device joins instead, with no flag that has one
    /// legal value.
    #[tokio::test]
    async fn admit_refuses_every_posture_that_could_hold_keys() {
        use kotton_schemas::membership::Posture;
        use std::collections::{HashMap, HashSet};
        use std::sync::{Arc, RwLock};

        use crate::users::residency::NobodyResident;

        let temp = tempfile::tempdir().unwrap();
        let runtime = Arc::new(
            crate::runtime::DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                crate::config::RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap(),
        );
        let pool = Arc::new(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        {
            let posture = Posture::Full;
            let refused = super::handle_device_admit(
                runtime.clone(),
                Arc::new(NobodyResident),
                pool.clone(),
                pool.clone(),
                Arc::new(RwLock::new(HashSet::new())),
                Arc::new(tokio::sync::Mutex::new(HashMap::new())),
                "alice".into(),
                "https://relay.example#amber-otter-kite".into(),
                120,
                posture,
                None,
                tokio::sync::oneshot::channel().0,
            )
            .await;
            let Err(e) = refused else { panic!("{posture:?} was admitted by invite") };
            let said = e.to_string();
            assert!(said.contains("keeps what it cannot read"), "{posture:?}: {said}");
            assert!(said.contains("`device join <code>` on it"), "{posture:?}: {said}");
            assert!(said.contains("`device add`"), "{posture:?}: {said}");
        }
    }

    /// A key the vault holds under no tenant is told to be invited, and not
    /// told of a tenant to drop, since the vault named none.
    #[test]
    fn a_device_paired_nowhere_is_told_to_be_invited_and_of_no_tenant() {
        let said = not_kept_as("alice", &refused(NotPairedAsKind::Unsaid, no_more_said()));
        assert!(said.contains("kvaultd invite alice"), "{said}");
        // From the desktop, the vault is named only where it operates several.
        assert!(said.contains("`vault invite [<v>] alice`"), "{said}");
        assert!(!said.contains("drop"), "{said}");
        assert!(said.ends_with(&remedy_on_main("alice", false)), "the remedy is not main's: {said}");
    }

    /// **The way out follows the kind, whatever the sentence says**: held as
    /// another beside the sentence for a key the vault says no more of is told
    /// to invite first and drop after.
    #[test]
    fn held_as_another_is_told_to_invite_first_whatever_its_sentence_says() {
        let said = not_kept_as("alice", &refused(NotPairedAsKind::AsAnother, no_more_said()));
        assert!(said.contains(&kotton_wire::note::quoted_cut(&no_more_said())), "{said}");
        assert!(said.ends_with(&remedy_on_main("alice", true)), "the remedy is not the kind's: {said}");
    }

    /// **And the other way**: no more said, beside a sentence that holds the
    /// words of a key held under another pool, is the plain invite, and no
    /// word of a drop outside the vault's own sentence.
    #[test]
    fn no_more_said_is_the_plain_invite_whatever_its_sentence_says() {
        let said = not_kept_as("alice", &refused(NotPairedAsKind::Unsaid, held_as_sam()));
        assert!(said.contains(&kotton_wire::note::quoted_cut(&held_as_sam())), "{said}");
        assert!(said.ends_with(&remedy_on_main("alice", false)), "the remedy is not the kind's: {said}");
        assert!(!said.contains("drop"), "a drop was offered: {said}");
        assert!(!said.contains("another name for this device"), "{said}");
    }

    /// The way out each of today's refusals is offered, word for word as
    /// `not_kept_as` said it before the vault's sentence was printed as data:
    /// `paired_as` for a key the vault holds under another tenant.
    fn remedy_on_main(user_id: &str, paired_as: bool) -> String {
        if paired_as {
            format!(
                "The vault was given another name for this device than it syncs as. On the host, invite again \
                 under this device's user — `kvaultd invite {user_id}` (or `vault invite [<v>] {user_id}` \
                 from the desktop that holds its credential) — and admit that invite here first. Once \
                 it is admitted, the other tenant can be dropped on the host, if it was only ever this \
                 device's."
            )
        } else {
            format!(
                "On the host, `kvaultd invite {user_id}` (or `vault invite [<v>] {user_id}` from the desktop \
                 that holds its credential), and admit that invite here."
            )
        }
    }

    /// The text between the vault's backticks in what the admit printed: after
    /// the device's own words, up to the `. Nothing of it` that follows.
    fn the_vaults_print(said: &str) -> &str {
        let opens = "as `alice`: `";
        let from = said.find(opens).expect(said) + opens.len();
        let to = said[from..].find('`').expect(said) + from;
        &said[from..to]
    }

    /// **A vault's refusal is printed as data, to the stated length** (how
    /// another node's text is printed, kottonllc/kotton#597, 43A and 74A): after the device's own
    /// words, between backticks, a backtick and a line break by their escapes,
    /// and cut at [`kotton_wire::note::MAX_SAID_CHARS`] with the count of what
    /// was left out. The way out it offers is main's.
    #[test]
    fn a_vaults_refusal_is_printed_as_data_and_to_the_bound() {
        use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};
        let tail = "y".repeat(600);
        let vault = format!("peer did:key:zD {NOT_PAIRED_WITH} 'alice': `ok`\nNot admitted: {tail}");
        let said = not_kept_as("alice", &refused(NotPairedAsKind::Unsaid, vault.clone()));
        assert!(said.starts_with("Not admitted: the vault will not keep for this device as `alice`: `"), "{said}");
        assert!(said.contains(&quoted_cut(&vault)), "{said}");
        assert!(!said.contains('\n'), "a line break the vault sent was printed as one: {said}");
        assert!(said.contains("\\u{60}ok\\u{60}\\nNot admitted"), "{said}");
        let inside = the_vaults_print(&said);
        assert_eq!(inside.chars().count(), MAX_SAID_CHARS, "{said}");
        let kept = inside.rsplit_once("Not admitted: ").expect(&said).1.chars().count();
        // Everything before the tail prints whole, so what is left out is the tail's rest.
        let left = 600 - kept;
        assert!(said.contains(&format!("` (cut: {left} more characters). Nothing of it was recorded here")), "{said}");
        assert!(!said.contains(&tail), "the whole of the vault's text was printed: {said}");
        assert!(said.ends_with(&remedy_on_main("alice", false)), "the remedy is not main's: {said}");
    }

    /// The way out is the refusal's kind, not what of its sentence is printed:
    /// a refusal for a key held under another tenant whose words past the
    /// bound are cut from the print is still offered that remedy.
    #[test]
    fn the_remedy_is_the_kinds_however_much_of_the_sentence_is_printed() {
        let did = format!("did:key:z{}", "D".repeat(600));
        let vault = format!("peer {did} {NOT_PAIRED_WITH} 'alice': {}", paired_as_another("sam", "alice"));
        let said = not_kept_as("alice", &refused(NotPairedAsKind::AsAnother, vault));
        assert!(said.contains(" more characters). Nothing of it was recorded here"), "{said}");
        assert!(!said.contains("paired here as tenant"), "{said}");
        assert!(said.ends_with(&remedy_on_main("alice", true)), "the remedy is not main's: {said}");
    }

    /// A member store that keeps what it is told, so a test sees whether the
    /// admit wrote a member.
    #[derive(Default)]
    struct Members(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

    #[async_trait::async_trait]
    impl kotton_peer::membership::MemberStore for Members {
        async fn member_write(&self, path: &str, data: &[u8]) -> anyhow::Result<()> {
            self.0.lock().unwrap().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        async fn member_read(&self, path: &str) -> anyhow::Result<Vec<u8>> {
            self.0.lock().unwrap().get(path).cloned().ok_or_else(|| anyhow::anyhow!("nothing at {path}"))
        }
        async fn member_delete(&self, path: &str) -> anyhow::Result<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
        async fn member_list(&self, prefix: &str) -> anyhow::Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().filter(|k| k.starts_with(prefix)).cloned().collect())
        }
    }

    /// What an admit's ceremony hands back for a vault: its node.
    fn an_enrolled_vault() -> kotton_peer::pairing::EnrolledNode {
        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[5; 32]));
        kotton_peer::pairing::EnrolledNode {
            node: kotton_wire::peer::PairedNode {
                id: "vault".into(),
                device_did: kotton_crypto::DidKeyMethod::from_public_key(&key),
                public_key: *key.as_bytes(),
                paired_at: 0,
                addresses: vec![],
                relay_url: Some("http://relay.test:7700".into()),
                posture: Some("blind-storage".into()),
            },
        }
    }

    /// What an admit records of a vault: its row, its drive, its key on the
    /// allowlist, and its member — all four, so a test can say none is there.
    struct Recorded {
        row: bool,
        drives: i64,
        allowed: bool,
        members: usize,
    }

    async fn recorded(
        db: &std::sync::Arc<sqlx::SqlitePool>,
        paired_keys: &std::sync::Arc<std::sync::RwLock<std::collections::HashSet<kotton_crypto::ed25519::VerifyingKey>>>,
        members: &Members,
    ) -> Recorded {
        let key = kotton_crypto::ed25519::VerifyingKey::from_bytes(&an_enrolled_vault().node.public_key).unwrap();
        Recorded {
            row: kotton_peer::daemon::db::paired_node_named(db, "alice", "vault").await.unwrap().is_some(),
            drives: sqlx::query_scalar("SELECT COUNT(*) FROM drives").fetch_one(db.as_ref()).await.unwrap(),
            allowed: paired_keys.read().unwrap().contains(&key),
            members: members.0.lock().unwrap().len(),
        }
    }

    /// **An admit the vault's rule refuses records nothing, and says the
    /// vault's words** (#157). The rule is read before anything is written —
    /// the test's rule looks, and finds no row — and its refusal ends the
    /// admit there: no row, no drive, no key on the allowlist, no member, so
    /// a `PairFailed` never stands beside a row it denies.
    #[tokio::test]
    async fn an_admit_the_vaults_rule_refuses_records_nothing_and_says_the_vaults_words() {
        use std::collections::HashSet;
        use std::sync::{Arc, RwLock};

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let members = Members::default();
        let refusal = held_as_sam();

        let the_vaults_rule = async {
            let at_the_read = recorded(&db, &paired_keys, &members).await;
            assert!(!at_the_read.row && at_the_read.drives == 0, "the admit wrote before it read the vault's rule");
            Some(refused(NotPairedAsKind::AsAnother, refusal.clone()))
        };
        let said = super::keep_the_admitted(
            the_vaults_rule,
            &members,
            &db,
            &paired_keys,
            "alice",
            Posture::BlindStorage,
            an_enrolled_vault(),
        )
        .await
        .expect_err("a vault that refuses this device was kept");

        assert!(said.starts_with("Not admitted"), "{said}");
        assert!(said.contains(&kotton_wire::note::quoted_cut(&refusal)), "the admit does not say the vault's words: {said}");
        assert!(said.contains("Nothing of it was recorded here"), "{said}");
        assert!(said.contains("kvaultd invite alice"), "{said}");
        let after = recorded(&db, &paired_keys, &members).await;
        assert!(!after.row, "a refused admit left the vault's row");
        assert_eq!(after.drives, 0, "a refused admit left a drive");
        assert!(!after.allowed, "a refused admit left the vault's key on the allowlist");
        assert_eq!(after.members, 0, "a refused admit left a member");
    }

    /// The other half: a vault whose rule keeps for this device is recorded
    /// through `finalize_enrolled_node`, after the rule is read — its row, its
    /// drive, its key and its member.
    #[tokio::test]
    async fn an_admit_the_vaults_rule_keeps_is_recorded_after_the_rule_is_read() {
        use std::collections::HashSet;
        use std::sync::{Arc, RwLock};

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let members = Members::default();

        let the_vaults_rule = async {
            let at_the_read = recorded(&db, &paired_keys, &members).await;
            assert!(!at_the_read.row && at_the_read.drives == 0, "the admit wrote before it read the vault's rule");
            None
        };
        let node = super::keep_the_admitted(
            the_vaults_rule,
            &members,
            &db,
            &paired_keys,
            "alice",
            Posture::BlindStorage,
            an_enrolled_vault(),
        )
        .await
        .expect("a vault that keeps for this device is recorded");

        assert_eq!(node.public_key, an_enrolled_vault().node.public_key);
        let after = recorded(&db, &paired_keys, &members).await;
        assert!(after.row && after.allowed && after.members > 0, "the vault was not recorded");
        assert_eq!(after.drives, 1, "the vault was not recorded as a drive");
    }

    /// The members `store` holds, as written.
    fn members_in(store: &Members) -> Vec<kotton_schemas::membership::Member> {
        store.0.lock().unwrap().values().map(|b| serde_json::from_slice(b).unwrap()).collect()
    }

    /// **Enrolment writes the row, and the member, under the key's derivation**
    /// (kottonllc/kotton#597, 27A), with the relay the ceremony learned, and
    /// takes no DID from the node it was handed: the node here says another
    /// spelling of its key.
    #[tokio::test]
    async fn enrolment_writes_the_row_and_the_member_under_the_keys_derivation() {
        use std::collections::HashSet;
        use std::sync::{Arc, RwLock};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let members = Members::default();
        let mut enrolled = an_enrolled_vault();
        let derived = enrolled.node.device_did.to_string();
        enrolled.node.device_did = kotton_crypto::DidKeyMethod::spelled_otherwise(&enrolled.node.public_key);
        let key = enrolled.node.public_key;

        kotton_peer::daemon::nodes::finalize_enrolled_node(&members, &db, &paired_keys, "alice", Posture::BlindStorage, enrolled)
            .await
            .unwrap();
        let rows = kotton_peer::daemon::db::list_paired_nodes(&db, "alice").await.unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!((rows[0].id.as_str(), rows[0].device_did.to_string(), rows[0].public_key), ("vault", derived.clone(), key));
        assert_eq!(rows[0].relay_url.as_deref(), Some("http://relay.test:7700"));
        let dids: Vec<String> = members_in(&members).into_iter().map(|m| m.did).collect();
        assert_eq!(dids, vec![derived], "the member is not under its key's derivation");
    }

    /// **Enrolment, given a key with a row under another spelling, leaves one
    /// row under its DID as stored**, with the label, address, relay and
    /// posture the enrolment brought (30A).
    #[tokio::test]
    async fn enrolment_rewrites_a_row_under_another_spelling_in_place() {
        use std::collections::HashSet;
        use std::sync::{Arc, RwLock};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let members = Members::default();
        let enrolled = an_enrolled_vault();
        let key = enrolled.node.public_key;
        let otherwise = kotton_crypto::DidKeyMethod::spelled_otherwise(&key).to_string();
        kotton_peer::daemon::db::seed_paired_node_as_stored(&db, "attic", "alice", &otherwise, &key, r#"["127.0.0.1:7"]"#, 0, None)
            .await
            .unwrap();

        kotton_peer::daemon::nodes::finalize_enrolled_node(&members, &db, &paired_keys, "alice", Posture::BlindStorage, enrolled)
            .await
            .unwrap();
        let rows = kotton_peer::daemon::db::list_paired_nodes(&db, "alice").await.unwrap();
        assert_eq!(rows.len(), 1, "a second row was written for the key: {rows:?}");
        let row = &rows[0];
        assert_eq!((row.id.as_str(), row.device_did.to_string(), row.public_key), ("vault", otherwise, key));
        assert!(row.addresses.is_empty(), "the address the enrolment brought was not written: {:?}", row.addresses);
        assert_eq!(row.relay_url.as_deref(), Some("http://relay.test:7700"), "the relay was not written to the row as stored");
        assert_eq!(row.posture.as_deref(), Some("blind-storage"));
    }

    /// **An enrolment the store would refuse the node's row for keeps
    /// nothing**: where the node's key has no row here and its key's
    /// derivation is a row's DID beside another key, the enrolment answers the
    /// store's refusal, read before the first write. The rows, the drives, the
    /// allowlist and the members are as they were.
    #[tokio::test]
    async fn an_enrolment_the_store_would_refuse_the_nodes_row_for_keeps_nothing() {
        use std::collections::HashSet;
        use std::sync::{Arc, RwLock};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let members = Members::default();
        let enrolled = an_enrolled_vault();
        let derived = enrolled.node.device_did.to_string();
        let other = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[6; 32]));
        kotton_peer::daemon::db::seed_paired_node_as_stored(&db, "attic", "alice", &derived, other.as_bytes(), "[]", 0, Some("full"))
            .await
            .unwrap();
        let rows = || async { format!("{:?}", kotton_peer::daemon::db::list_paired_nodes(&db, "alice").await.unwrap()) };
        let rows_before = rows().await;

        let refused =
            kotton_peer::daemon::nodes::finalize_enrolled_node(&members, &db, &paired_keys, "alice", Posture::Full, enrolled)
                .await;

        assert_eq!(rows().await, rows_before, "a refused enrolment changed a row");
        let after = recorded(&db, &paired_keys, &members).await;
        assert!(!after.row && after.drives == 0, "a refused enrolment recorded the node");
        assert!(!after.allowed && after.members == 0, "a refused enrolment allowed the node or wrote a member");
        let why = refused.expect_err("an enrolment the store refuses was kept").to_string();
        assert!(why.contains("beside another key") && why.contains("nothing was written"), "{why}");
    }

    /// **A refusal at the finalizer is said as a refusal, never as a write
    /// that failed.** The store refuses the vault's row at the finalizer's
    /// read: the finalizer answers [`kotton_peer::daemon::nodes::NotRecorded::Refused`],
    /// and the admit says that nothing was recorded and why, not that
    /// recording failed. The same match is the `device add` and gateway
    /// callers' copy ([`super::recorded_nothing_of`]).
    #[tokio::test]
    async fn a_refusal_at_the_finalizer_is_said_as_a_refusal_not_as_a_failed_write() {
        use std::collections::HashSet;
        use std::sync::{Arc, RwLock};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let members = Members::default();
        let derived = an_enrolled_vault().node.device_did.to_string();
        let other = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[6; 32]));
        kotton_peer::daemon::db::seed_paired_node_as_stored(&db, "attic", "alice", &derived, other.as_bytes(), "[]", 0, Some("full"))
            .await
            .unwrap();

        let not = kotton_peer::daemon::nodes::finalize_enrolled_node(
            &members,
            &db,
            &paired_keys,
            "alice",
            Posture::BlindStorage,
            an_enrolled_vault(),
        )
        .await
        .expect_err("an enrolment the store refuses was kept");
        assert!(matches!(not, kotton_peer::daemon::nodes::NotRecorded::Refused(_)), "the refusal is not typed as one: {not:?}");

        let said = super::keep_the_admitted(
            std::future::ready(None),
            &members,
            &db,
            &paired_keys,
            "alice",
            Posture::BlindStorage,
            an_enrolled_vault(),
        )
        .await
        .expect_err("an admit the store refuses was recorded");
        assert!(said.starts_with("This device recorded nothing of the vault, which kept what it was handed"), "{said}");
        assert!(said.contains("beside another key"), "{said}");
        assert!(!said.contains("failed"), "a refusal was said as a failed write: {said}");
    }
}

#[cfg(test)]
mod ends_with_its_stream_tests {
    use super::{handle_device_admit, PendingConfirms};
    use kotton_common::crypto::kdf_labels;
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::UserResponse;
    use std::collections::HashSet;
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, Instant};

    use crate::users::residency::NobodyResident;

    /// **An admit ends when its stream closes, not at its own timeout (#436).**
    ///
    /// Alice admits by a connection code whose address is a loopback UDP socket
    /// held open and read by nobody, so the ceremony sits in its dial, which
    /// waits up to five seconds (`PAIR_DIAL_ATTEMPT_TIMEOUT`) for an answer.
    /// Her client goes away as soon as the ceremony says it is connecting. The
    /// ceremony task ends with the stream: everything it held is let go — here
    /// read off the paired-key set's count, which the task holds a share of.
    ///
    /// Platform: every one; it binds loopback only (the silent socket, and the
    /// dial's client endpoint, which `outbound_bind_addr` narrows to loopback
    /// for a loopback address). The bound is three seconds where the fixed
    /// code takes milliseconds.
    ///
    /// Red before #436: the task dialled on behind the closed stream until its
    /// own five seconds ran out.
    #[tokio::test]
    async fn an_admit_whose_client_goes_away_ends_with_its_stream() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket nobody answers on");
        let code = kotton_peer::pairing::encode_connection_code(&[7; 16], silent.local_addr().unwrap());

        let temp = tempfile::tempdir().unwrap();
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        let seed = [4u8; 32];
        crate::runtime::plant_the_machines_key(temp.path(), &[5; 32]);
        let runtime = Arc::new(
            crate::runtime::DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                crate::config::RuntimeConfig::default(),
                secrets,
            )
            .await
            .unwrap(),
        );
        let identity_key = hex::encode(kotton_crypto::derive_identity_key(&seed));
        runtime.custody().take_from_copy(&kdf_labels::identity_signing_key("alice"), &identity_key).unwrap();
        // Alice's device key here, which the admit proves.
        kotton_identity::provisioning::hold_device_key_for_cases(runtime.as_ref(), "alice", &kotton_device_key::DeviceKey::from_bytes(&[5u8; 32]))
            .unwrap();
        // Every identity has an inception, and a blind device is handed it.
        let identity = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::derive_identity_key(&seed));
        let inception = kotton_crypto::kel_verify::build_fresh_inception(&identity);
        kotton_identity::kel_store::write_whole(temp.path(), "alice", &[inception]).unwrap();
        let db = Arc::new(crate::db::open_machine_db(temp.path().join("agent.db")).await.unwrap());
        let paired_keys = Arc::new(RwLock::new(HashSet::new()));
        let pending: PendingConfirms = Default::default();

        let mut stream = handle_device_admit(
            runtime,
            Arc::new(NobodyResident),
            Arc::clone(&db),
            Arc::clone(&db),
            Arc::clone(&paired_keys),
            Arc::clone(&pending),
            "alice".into(),
            code,
            60,
            Posture::BlindStorage,
            None,
            tokio::sync::oneshot::channel().0,
        )
        .await
        .expect("the admit starts");
        let first = tokio::time::timeout(Duration::from_secs(10), stream.recv()).await.expect("a first frame");
        assert!(matches!(first, Some(UserResponse::PairConnecting)), "expected the connecting frame, got {first:?}");
        assert!(Arc::strong_count(&paired_keys) > 1, "the ceremony task holds no share: nothing here can see it end");

        drop(stream);
        let closed = Instant::now();
        while Arc::strong_count(&paired_keys) > 1 {
            assert!(
                closed.elapsed() < Duration::from_secs(3),
                "the admit was still running {:?} after its stream closed",
                closed.elapsed()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(pending.lock().await.is_empty(), "nothing was ever shown, and something is parked");
        assert_eq!(Arc::strong_count(&pending), 1, "the ended ceremony still holds the confirmation table");
    }
}

/// A ceremony whose joiner's row the admitting device's store would refuse,
/// run whole on both sides: each side through its own entry point and its own
/// store, the two meeting over loopback.
#[cfg(test)]
mod refused_before_handing_tests {
    use super::{handle_device_add, handle_device_admit, handle_device_join, JoinPolicy, PendingConfirms, JOIN_PASSPHRASE};
    use kotton_common::crypto::kdf_labels;
    use kotton_peer::daemon::db as network_db;
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::{HostStarterRequest, UserResponse};
    use sqlx::SqlitePool;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::users::residency::NobodyResident;

    /// One side of a ceremony: its state under a directory of its own.
    struct Side {
        base: tempfile::TempDir,
        runtime: Arc<crate::runtime::DeviceRuntime>,
        db: Arc<SqlitePool>,
        pending: PendingConfirms,
    }

    /// A device holding operational key `op`, and alice's identity and data
    /// keys where `identity` is `Some`.
    async fn a_side(op: u8, identity: Option<u8>) -> Side {
        let base = tempfile::tempdir().unwrap();
        crate::runtime::plant_the_machines_key(base.path(), &[op; 32]);
        let runtime = Arc::new(
            crate::runtime::DeviceRuntime::new_with_secrets(
                base.path().to_path_buf(),
                crate::config::RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap(),
        );
        if let Some(seed) = identity {
            let identity = kotton_crypto::derive_identity_key(&[seed; 32]);
            let hold = |label: String, value: [u8; 32]| runtime.custody().take_from_copy(&label, &hex::encode(value)).unwrap();
            hold(kdf_labels::identity_signing_key("alice"), identity);
            hold(kdf_labels::operational_cek("alice"), [seed ^ 1; 32]);
            hold(kdf_labels::master_secret_keychain_key("alice"), [seed ^ 2; 32]);
        }
        // Alice's device key here, made from `op` so the key a ceremony proves is [`op_key`]'s:
        // the key the issuer proves, and the key a join by alice announces.
        kotton_identity::provisioning::hold_device_key_for_cases(runtime.as_ref(), "alice", &kotton_device_key::DeviceKey::from_bytes(&[op; 32]))
            .unwrap();
        // Every identity has an inception, and a device a join admits, full
        // or blind, is handed it.
        if let Some(seed) = identity {
            let identity = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::derive_identity_key(&[seed; 32]));
            let inception = kotton_crypto::kel_verify::build_fresh_inception(&identity);
            kotton_identity::kel_store::write_whole(base.path(), "alice", &[inception]).unwrap();
        }
        let db = Arc::new(crate::db::open_machine_db(base.path().join("agent.db")).await.unwrap());
        Side { base, runtime, db, pending: Default::default() }
    }

    /// **A person's join judges its passphrase before it dials.** None is refused; one under
    /// the bar is refused; where a copy of alice's keys stands here, one that does not open it
    /// is refused and counted as an unlock's wrong attempt; the one it is sealed under passes
    /// the judgment and the join goes on to read its code. Each refusal says nothing was dialled.
    #[tokio::test]
    async fn a_join_judges_its_passphrase_before_it_dials() {
        let joiner = a_side(8, Some(3)).await;
        let join = |passphrase: Option<&str>| {
            handle_device_join(
                Arc::clone(&joiner.runtime),
                Arc::new(NobodyResident),
                Arc::clone(&joiner.db),
                Arc::clone(&joiner.db),
                Default::default(),
                Arc::clone(&joiner.pending),
                "alice".into(),
                "not-a-code".into(),
                None,
                JoinPolicy::Any,
                kotton_peer::relay_keys::StandsAs::Person("alice".into()),
                passphrase.map(kotton_wire::ipc::SecretText::new),
            )
        };
        let refused = |answer: std::io::Result<_>| match answer {
            Err(e) => e.to_string(),
            Ok(_) => panic!("the join was not refused"),
        };

        assert_eq!(refused(join(None).await), super::NO_PASSPHRASE_TO_JOIN_UNDER);
        let weak = refused(join(Some("abc")).await);
        assert!(weak.ends_with("nothing was dialled"), "{weak}");

        std::fs::create_dir_all(joiner.base.path().join("users").join("alice")).unwrap();
        kotton_identity::provisioning::set_user_pin(joiner.runtime.as_ref(), "alice", JOIN_PASSPHRASE).await.unwrap();
        kotton_session::lock_policy::prepare_policy(
            kotton_wire::ipc::LockMode::Passphrase,
            0,
            Some(JOIN_PASSPHRASE),
            kotton_sys::secret::AttemptLimiting::None,
        )
        .unwrap()
        .record(joiner.base.path(), "alice")
        .unwrap();
        let wrong = refused(join(Some("harbor-violet-quarry-lantern-meadow")).await);
        assert!(wrong.contains("this is not it") && wrong.ends_with("nothing was dialled"), "{wrong}");
        assert_eq!(kotton_session::lock_policy::load(joiner.base.path(), "alice").unwrap().failed_attempts, 1, "not counted");

        let past = refused(join(Some(JOIN_PASSPHRASE)).await);
        assert!(past.starts_with("invalid connection code"), "the passphrase it is sealed under was refused: {past}");
    }

    /// The key a device holding operational key `op` proves in a ceremony.
    fn op_key(op: u8) -> kotton_crypto::ed25519::VerifyingKey {
        kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[op; 32]))
    }

    /// Make `side`'s store refuse the row for `key`: its derivation is the DID
    /// of the row `attic`, beside another key.
    async fn refusing(side: &Side, key: &kotton_crypto::ed25519::VerifyingKey) {
        let derived = kotton_crypto::DidKeyMethod::from_public_key(key).to_string();
        network_db::seed_paired_node_as_stored(&side.db, "attic", "alice", &derived, op_key(99).as_bytes(), "[]", 0, Some("full"))
            .await
            .unwrap();
        assert!(network_db::row_refused_for(&side.db, "alice", key).await.unwrap().is_some(), "the store does not refuse the row");
    }

    async fn rows(side: &Side) -> String {
        format!("{:?}", network_db::list_paired_nodes(&side.db, "alice").await.unwrap())
    }

    fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(files_under(&path));
            }
            out.push(path);
        }
        out.sort();
        out
    }

    /// What a ceremony's stream said, to its end, with every six digits it
    /// shows answered yes; the connection code it advertised is sent on `code`.
    async fn said(
        mut stream: tokio::sync::mpsc::Receiver<UserResponse>,
        pending: PendingConfirms,
        code: Option<tokio::sync::oneshot::Sender<String>>,
    ) -> Vec<UserResponse> {
        let mut code = code;
        let mut frames = Vec::new();
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(60), stream.recv()).await.expect("the ceremony stalled") {
            match &frame {
                UserResponse::PairAdvertising { code: advertised, .. } => {
                    if let Some(tx) = code.take() {
                        let _ = tx.send(advertised.expose().to_string());
                    }
                }
                UserResponse::PairShowCode { token, .. } => {
                    kotton_peer::daemon::nodes::confirm_code(&pending, token.expose().to_string(), true).await.unwrap();
                }
                _ => {}
            }
            frames.push(frame);
        }
        frames
    }

    fn failed(frames: &[UserResponse]) -> &str {
        assert!(
            !frames.iter().any(|f| matches!(f, UserResponse::PairTransferring)),
            "the ceremony went on to keep what it was handed: {frames:?}"
        );
        match frames.last() {
            Some(UserResponse::PairFailed { reason }) => reason,
            other => panic!("the ceremony did not end refused: {other:?}"),
        }
    }

    /// **A `device add` whose joiner's row the issuer's store would refuse
    /// ends before the payload is sent: both sides are told, and both keep
    /// nothing.** The issuer's person is told the store's sentence, which
    /// names the row, and the issuer keeps no row and no key on its allowlist. The joiner's person is told, in its own words,
    /// that the other device refused it before handing anything, with the
    /// issuer's reason printed as data; the joiner keeps no key, no key log,
    /// no user, no row and no session.
    #[tokio::test]
    async fn a_device_add_the_store_would_refuse_ends_before_the_payload_and_both_keep_nothing() {
        let issuer = a_side(5, Some(4)).await;
        let joiner = a_side(8, None).await;
        refusing(&issuer, &op_key(8)).await;
        let issuer_rows = rows(&issuer).await;
        let joiner_files = files_under(joiner.base.path());

        let add = handle_device_add(
            Arc::clone(&issuer.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&issuer.db),
            Arc::clone(&issuer.db),
            issuer.runtime.node_set(),
            Arc::clone(&issuer.pending),
            "alice".into(),
            Some("laptop".into()),
            60,
            0,
            Posture::Full,
            tokio::sync::oneshot::channel().0,
        )
        .await
        .expect("the add starts");
        let (code_tx, code_rx) = tokio::sync::oneshot::channel();
        let issuer_side = tokio::spawn(said(add, Arc::clone(&issuer.pending), Some(code_tx)));
        let code = code_rx.await.expect("the add advertised a code");
        let sessions: kotton_session::service::tokens::SessionMap = Default::default();
        let join = handle_device_join(
            Arc::clone(&joiner.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&joiner.db),
            Arc::clone(&joiner.db),
            sessions.clone(),
            Arc::clone(&joiner.pending),
            "alice".into(),
            code,
            Some("phone".into()),
            JoinPolicy::Any,
            kotton_peer::relay_keys::StandsAs::Person("alice".into()),
            Some(kotton_wire::ipc::SecretText::new(JOIN_PASSPHRASE)),
        )
        .await
        .expect("the join starts");
        let joiner_said = said(join, Arc::clone(&joiner.pending), None).await;
        let issuer_said = issuer_side.await.unwrap();

        let here = failed(&issuer_said);
        assert!(here.starts_with("This device did not add the other device: this person pairs `attic`"), "{here}");
        assert!(here.contains("beside another key") && here.contains("Nothing was handed over"), "{here}");
        let there = failed(&joiner_said);
        assert!(
            there.starts_with("This device was not joined: the device that would have admitted it refused it before handing anything over."),
            "{there}"
        );
        assert!(
            there.ends_with(&kotton_wire::note::quoted_cut("the admitting device will not record the joining device, and the admitting device's person is told why")),
            "{there}"
        );
        assert!(!there.contains("attic"), "the joiner was told the issuer's records: {there}");

        assert_eq!(rows(&issuer).await, issuer_rows, "the issuer changed a row");
        assert!(issuer.runtime.node_set().read().unwrap().is_empty(), "the issuer allowed the joiner");

        for label in [kdf_labels::operational_cek("alice"), kdf_labels::master_secret_keychain_key("alice")] {
            assert_eq!(joiner.runtime.secrets().get_secret(&label).unwrap(), None, "the joiner kept {label}");
        }
        assert_eq!(files_under(joiner.base.path()), joiner_files, "the joiner wrote a file");
        assert_eq!(rows(&joiner).await, "[]", "the joiner wrote a row");
        assert!(joiner.runtime.node_set().read().unwrap().is_empty(), "the joiner allowed the issuer");
        assert!(sessions.read().unwrap().is_empty(), "the joiner minted a session");
    }

    /// A `device add` by alice on `side`, for sixty seconds.
    async fn an_add(side: &Side) -> tokio::sync::mpsc::Receiver<UserResponse> {
        handle_device_add(
            Arc::clone(&side.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&side.db),
            Arc::clone(&side.db),
            side.runtime.node_set(),
            Arc::clone(&side.pending),
            "alice".into(),
            Some("laptop".into()),
            60,
            0,
            Posture::Full,
            tokio::sync::oneshot::channel().0,
        )
        .await
        .expect("the add starts")
    }

    /// **A `device add` that would hand data keys with no log fails before it
    /// offers anything.** With alice's data keys and no log, the add of a full
    /// device fails in one sentence and advertises no code; with a log that
    /// cannot be read, it fails saying so, and hands it as no log neither.
    #[tokio::test]
    async fn a_device_add_that_would_hand_data_keys_with_no_log_fails_before_it_offers_anything() {
        let issuer = a_side(5, Some(4)).await;
        let log = issuer.base.path().join("users").join("alice").join("identity").join("kel.json");
        let add = || {
            handle_device_add(
                Arc::clone(&issuer.runtime),
                Arc::new(NobodyResident),
                Arc::clone(&issuer.db),
                Arc::clone(&issuer.db),
                issuer.runtime.node_set(),
                Arc::clone(&issuer.pending),
                "alice".into(),
                Some("laptop".into()),
                60,
                0,
                Posture::Full,
                tokio::sync::oneshot::channel().0,
            )
        };
        let failed = |answer: std::io::Result<_>| match answer {
            Err(e) => e.to_string(),
            Ok(_) => panic!("the add started"),
        };

        std::fs::remove_file(&log).expect("the fixture holds alice's log");
        assert_eq!(
            failed(add().await),
            "cannot enroll a Full device: this device holds no log for this person, and a \
             device handed their data keys is handed their log with them"
        );
        std::fs::write(&log, b"not a log").unwrap();
        let unread = failed(add().await);
        assert!(unread.starts_with("read this person's log to hand: parse"), "{unread}");
    }

    /// **An admit whose log cannot be read fails before it dials**: the log is
    /// never handed as none.
    #[tokio::test]
    async fn an_admit_whose_log_cannot_be_read_fails_before_it_dials() {
        let issuer = a_side(5, Some(4)).await;
        let log = issuer.base.path().join("users").join("alice").join("identity").join("kel.json");
        std::fs::write(&log, b"not a log").unwrap();
        // A port no one listens on: the admit fails before it would dial it.
        let dial = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 9);
        let admit = handle_device_admit(
            Arc::clone(&issuer.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&issuer.db),
            Arc::clone(&issuer.db),
            issuer.runtime.node_set(),
            Arc::clone(&issuer.pending),
            "alice".into(),
            kotton_peer::pairing::encode_connection_code(&[3u8; 16], dial),
            60,
            Posture::BlindStorage,
            None,
            tokio::sync::oneshot::channel().0,
        )
        .await;
        let Err(unread) = admit else { panic!("the admit started with a log it could not read") };
        assert!(unread.to_string().starts_with("read this person's log to hand: parse"), "{unread}");
    }

    /// **A blind `device add` with no log fails before it offers anything**:
    /// with alice's key and no log, the add of a blind device fails in one
    /// sentence and advertises no code.
    #[tokio::test]
    async fn a_blind_device_add_with_no_log_fails_before_it_offers_anything() {
        let issuer = a_side(5, Some(4)).await;
        let log = issuer.base.path().join("users").join("alice").join("identity").join("kel.json");
        std::fs::remove_file(&log).expect("the fixture holds alice's log");
        let add = handle_device_add(
            Arc::clone(&issuer.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&issuer.db),
            Arc::clone(&issuer.db),
            issuer.runtime.node_set(),
            Arc::clone(&issuer.pending),
            "alice".into(),
            Some("attic".into()),
            60,
            0,
            Posture::BlindStorage,
            tokio::sync::oneshot::channel().0,
        )
        .await;
        let Err(refused) = add else { panic!("the add started with no log to hand") };
        assert_eq!(
            refused.to_string(),
            "cannot enroll a blind device: this device holds no log for this person, and a \
             device that keeps their things blind is handed their log"
        );
    }

    /// **A blind admit with no log fails before it dials**: with alice's key
    /// and no log, the admit by code fails in one sentence and dials nothing.
    #[tokio::test]
    async fn a_blind_admit_with_no_log_fails_before_it_dials() {
        let issuer = a_side(5, Some(4)).await;
        let log = issuer.base.path().join("users").join("alice").join("identity").join("kel.json");
        std::fs::remove_file(&log).expect("the fixture holds alice's log");
        // A port no one listens on: the admit fails before it would dial it.
        let dial = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 9);
        let admit = handle_device_admit(
            Arc::clone(&issuer.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&issuer.db),
            Arc::clone(&issuer.db),
            issuer.runtime.node_set(),
            Arc::clone(&issuer.pending),
            "alice".into(),
            kotton_peer::pairing::encode_connection_code(&[3u8; 16], dial),
            60,
            Posture::BlindStorage,
            None,
            tokio::sync::oneshot::channel().0,
        )
        .await;
        let Err(refused) = admit else { panic!("the admit started with no log to hand") };
        assert_eq!(
            refused.to_string(),
            "cannot admit a blind device: this device holds no log for this person, and a \
             device that keeps their things blind is handed their log"
        );
    }

    /// A host this device started, whose door is this case: it joins with the code it is told, as the
    /// host's program does, and says the digits it derived plus `off`.
    struct AHost<'a> {
        side: &'a Side,
        off: u32,
        says: tokio::sync::broadcast::Sender<UserResponse>,
        /// The code it was told, and each verdict.
        told: std::sync::Mutex<(Vec<String>, Vec<bool>)>,
    }

    impl<'a> AHost<'a> {
        fn on(side: &'a Side, off: u32) -> Self {
            Self { side, off, says: tokio::sync::broadcast::channel(16).0, told: Default::default() }
        }
    }

    #[async_trait::async_trait]
    impl super::HostAtStart for AHost<'_> {
        async fn tell(&self, request: &HostStarterRequest) -> std::io::Result<tokio::sync::broadcast::Receiver<UserResponse>> {
            let hears = self.says.subscribe();
            match request {
                HostStarterRequest::Join { user_id, code } => {
                    self.told.lock().unwrap().0.push(code.expose().to_owned());
                    let mut join = handle_device_join(
                        Arc::clone(&self.side.runtime),
                        Arc::new(NobodyResident),
                        Arc::clone(&self.side.db),
                        Arc::clone(&self.side.db),
                        Default::default(),
                        Arc::clone(&self.side.pending),
                        user_id.clone(),
                        code.expose().to_owned(),
                        None,
                        JoinPolicy::BlindOnly,
                        kotton_peer::relay_keys::StandsAs::Node,
                        None,
                    )
                    .await?;
                    let (says, off) = (self.says.clone(), self.off);
                    tokio::spawn(async move {
                        while let Some(mut frame) = join.recv().await {
                            if let UserResponse::PairShowCode { sas, .. } = &mut frame {
                                *sas += off;
                            }
                            let _ = says.send(frame);
                        }
                    });
                }
                HostStarterRequest::Digits { token, matches } => {
                    self.told.lock().unwrap().1.push(*matches);
                    kotton_peer::daemon::nodes::confirm_code(&self.side.pending, token.expose().to_owned(), *matches).await?;
                }
            }
            Ok(hears)
        }
    }

    /// The key `side` proves as the node it is.
    fn node_key(side: &Side) -> [u8; 32] {
        let (key, _) = side.runtime.key_a_join_announces(&kotton_peer::relay_keys::StandsAs::Node).unwrap();
        key.signing_key().verifying_key().to_bytes()
    }

    /// Alice's device admits `host`, holding `key` as the host's.
    async fn admits(issuer: &Side, key: [u8; 32], host: &AHost<'_>) -> Result<(), super::NotAdmitted> {
        let (dir, shelves) = (tempfile::tempdir().unwrap(), kotton_store::LocalShelves(kotton_fs::OsFilesystem));
        let keys = kotton_store::runtime::UserKeys::new(Some([7; 32]));
        let store = kotton_store::runtime::user::UserStore::create("alice", "did:key:z6MkAliceDesk", dir.path().join("alice"), keys, &shelves).unwrap();
        let (mut hears, allowed) = (host.says.subscribe(), issuer.runtime.node_set());
        let admitted = super::admit_host_here(
            &issuer.runtime,
            &store,
            &issuer.db,
            &issuer.db,
            &allowed,
            "alice",
            key,
            host,
        );
        let admitted = tokio::time::timeout(Duration::from_secs(60), admitted).await.expect("the ceremony stalled");
        // The host's own end too, before a case reads what it kept.
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(60), hears.recv()).await.expect("the host stalled").unwrap();
            match (&frame, &admitted) {
                (UserResponse::PairingComplete { .. }, Ok(())) | (UserResponse::PairFailed { .. }, Err(_)) => return admitted,
                (UserResponse::PairingComplete { .. } | UserResponse::PairFailed { .. }, _) => panic!("the ends differ: {frame:?} {admitted:?}"),
                _ => {}
            }
        }
    }

    /// Neither end kept a thing of the other: no row, and no key allowed.
    async fn neither_kept_the_other(issuer: &Side, host: &Side) {
        for side in [issuer, host] {
            assert_eq!(rows(side).await, "[]");
            assert!(side.runtime.node_set().read().unwrap().is_empty());
        }
    }

    /// **A host this device started is admitted with nobody answering**: the two ends keep each
    /// other, the host blind and with no relay, and the host is told once that the digits match.
    #[tokio::test]
    async fn a_host_on_this_machine_is_admitted_with_no_person_answering() {
        let (issuer, joiner) = (a_side(5, Some(4)).await, a_side(8, None).await);
        let host = AHost::on(&joiner, 0);
        assert_eq!(admits(&issuer, node_key(&joiner), &host).await, Ok(()));
        let nodes = network_db::list_paired_nodes(&issuer.db, "alice").await.unwrap();
        let [node] = nodes.as_slice() else { panic!("not one node: {nodes:?}") };
        assert_eq!((node.public_key, node.relay_url.as_deref()), (node_key(&joiner), None));
        let theirs = network_db::list_paired_nodes(&joiner.db, "alice").await.unwrap();
        assert_eq!(theirs.iter().map(|node| node.public_key).collect::<Vec<_>>(), [*op_key(5).as_bytes()]);
        assert_eq!(host.told.lock().unwrap().1, [true]);
        assert!(issuer.pending.lock().await.is_empty(), "a person here was asked");
    }

    /// **A joiner that proves another key is refused before anything is handed**: neither end keeps
    /// the other, and no digits are compared.
    #[tokio::test]
    async fn a_joiner_under_another_key_is_refused_before_anything_is_handed() {
        let (issuer, joiner) = (a_side(5, Some(4)).await, a_side(8, None).await);
        let files = files_under(joiner.base.path());
        let host = AHost::on(&joiner, 0);
        assert_eq!(admits(&issuer, [9; 32], &host).await, Err(super::NotAdmitted::AnotherKey));
        neither_kept_the_other(&issuer, &joiner).await;
        assert_eq!(files_under(joiner.base.path()), files, "the joiner wrote a file");
    }

    /// **Digits that differ end it**: the host is told they do not match, nothing is handed, and
    /// neither end keeps the other.
    #[tokio::test]
    async fn digits_that_differ_end_it_and_nothing_is_recorded() {
        let (issuer, joiner) = (a_side(5, Some(4)).await, a_side(8, None).await);
        let files = files_under(joiner.base.path());
        let host = AHost::on(&joiner, 1);
        assert_eq!(admits(&issuer, node_key(&joiner), &host).await, Err(super::NotAdmitted::DigitsDiffer));
        assert_eq!(host.told.lock().unwrap().1, [false]);
        neither_kept_the_other(&issuer, &joiner).await;
        assert_eq!(files_under(joiner.base.path()), files, "the joiner wrote a file");
    }

    /// **The offer of a ceremony on this computer is announced nowhere**: the code names 127.0.0.1,
    /// and nothing in what admits the host makes an offer. The second is read from the source, since
    /// a run on one machine announces nothing whoever asks.
    #[tokio::test]
    async fn the_offer_for_this_machine_is_never_announced() {
        let (issuer, joiner) = (a_side(5, Some(4)).await, a_side(8, None).await);
        let host = AHost::on(&joiner, 0);
        assert_eq!(admits(&issuer, node_key(&joiner), &host).await, Ok(()));
        let codes = host.told.lock().unwrap().0.clone();
        let [code] = codes.as_slice() else { panic!("not one code") };
        let (_, at) = kotton_peer::pairing::parse_connection_code(code).unwrap();
        assert_eq!(at.ip(), std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST));

        let source = include_str!("pairing.rs");
        let body = |of: &str| source.split_once(of).unwrap().1.split_once("\n}").unwrap().0;
        assert!(body("pub async fn handle_device_add(").contains("advertise_pairing_offer("), "it is no longer named so");
        assert!(!body("pub async fn admit_host_here(").contains("advertise_pairing_offer("));
    }

    /// A `device join` by alice on `side`, to `code`.
    async fn a_join(side: &Side, code: String, sessions: &kotton_session::service::tokens::SessionMap) -> tokio::sync::mpsc::Receiver<UserResponse> {
        handle_device_join(
            Arc::clone(&side.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&side.db),
            Arc::clone(&side.db),
            sessions.clone(),
            Arc::clone(&side.pending),
            "alice".into(),
            code,
            Some("phone".into()),
            JoinPolicy::Any,
            kotton_peer::relay_keys::StandsAs::Person("alice".into()),
            Some(kotton_wire::ipc::SecretText::new(JOIN_PASSPHRASE)),
        )
        .await
        .expect("the join starts")
    }

    /// What a ceremony's stream says to its end, with nothing answered.
    async fn said_unanswered(mut stream: tokio::sync::mpsc::Receiver<UserResponse>) -> Vec<UserResponse> {
        let mut frames = Vec::new();
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(60), stream.recv()).await.expect("the ceremony stalled") {
            frames.push(frame);
        }
        frames
    }

    /// **A ceremony ends when the person who opened it leaves, and proves nothing after.** An
    /// add whose person leaves before anyone dials it ends, its stream told so in those words,
    /// and a join to the code it advertised is never shown six digits and keeps nothing. A join
    /// whose person leaves while its six digits wait ends the same way and is never handed
    /// anything. Neither side keeps a key, a row or an allowed key.
    #[tokio::test]
    async fn a_ceremony_ends_when_its_person_leaves_and_proves_nothing_after() {
        let ended = super::ENDED_WHEN_YOU_LEFT;
        let sessions: kotton_session::service::tokens::SessionMap = Default::default();

        let issuer = a_side(5, Some(4)).await;
        let issuer_rows = rows(&issuer).await;
        let (code_tx, code_rx) = tokio::sync::oneshot::channel();
        let issuer_side = tokio::spawn(said(an_add(&issuer).await, Arc::clone(&issuer.pending), Some(code_tx)));
        let code = code_rx.await.expect("the add advertised a code");
        issuer.runtime.person_leaves("alice");
        let issuer_said = issuer_side.await.unwrap();
        assert_eq!(failed(&issuer_said), ended, "{issuer_said:?}");
        assert!(!issuer_said.iter().any(|f| matches!(f, UserResponse::PairShowCode { .. })), "{issuer_said:?}");

        let joiner = a_side(8, None).await;
        let joiner_files = files_under(joiner.base.path());
        let joiner_said = said_unanswered(a_join(&joiner, code, &sessions).await).await;
        failed(&joiner_said);
        assert!(
            !joiner_said.iter().any(|f| matches!(f, UserResponse::PairShowCode { .. })),
            "a join to a ceremony that ended was shown six digits: {joiner_said:?}"
        );
        assert_eq!(files_under(joiner.base.path()), joiner_files, "the joiner wrote a file");

        // The joiner's side: alice leaves while the six digits wait on both sides.
        let issuer_again = a_side(6, Some(3)).await;
        let joiner_again = a_side(9, None).await;
        let mut add = an_add(&issuer_again).await;
        let code = loop {
            match add.recv().await.expect("the add advertised a code") {
                UserResponse::PairAdvertising { code, .. } => break code.expose().to_string(),
                _ => continue,
            }
        };
        let mut join = a_join(&joiner_again, code, &sessions).await;
        let mut joiner_said = Vec::new();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(60), join.recv())
                .await
                .expect("the join stalled")
                .expect("the join showed six digits before it ended");
            let shown = matches!(frame, UserResponse::PairShowCode { .. });
            joiner_said.push(frame);
            if shown {
                break;
            }
        }
        joiner_again.runtime.person_leaves("alice");
        joiner_said.extend(said_unanswered(join).await);
        assert_eq!(failed(&joiner_said), ended, "{joiner_said:?}");
        issuer_again.runtime.person_leaves("alice");
        let issuer_said = said_unanswered(add).await;
        failed(&issuer_said);

        for side in [&issuer, &issuer_again] {
            assert!(side.runtime.node_set().read().unwrap().is_empty(), "the issuer allowed a joiner");
        }
        assert_eq!(rows(&issuer).await, issuer_rows, "the issuer changed a row");
        assert_eq!(rows(&issuer_again).await, issuer_rows, "the issuer changed a row");
        for side in [&joiner, &joiner_again] {
            for label in [kdf_labels::operational_cek("alice"), kdf_labels::master_secret_keychain_key("alice")] {
                assert_eq!(side.runtime.secrets().get_secret(&label).unwrap(), None, "a joiner kept {label}");
            }
            assert_eq!(rows(side).await, "[]", "a joiner wrote a row");
            assert!(side.runtime.node_set().read().unwrap().is_empty(), "a joiner allowed the issuer");
        }
        assert!(sessions.read().unwrap().is_empty(), "a joiner minted a session");
    }

    /// The sentence a ceremony's stream ended refused with.
    fn ended_refused(frames: &[UserResponse]) -> &str {
        match frames.last() {
            Some(UserResponse::PairFailed { reason }) => reason,
            other => panic!("the ceremony did not end refused: {other:?}"),
        }
    }

    /// **A `device join` under a local name another identity holds on the
    /// joining device keeps nothing there, and the admitting device is told.**
    /// The joiner's person is told that the name is taken here and that
    /// nothing was kept, not that saving failed, and nothing of the identity
    /// that holds the name; the issuer hears that sentence, printed as data,
    /// and keeps no row and no key on its allowlist.
    #[tokio::test]
    async fn a_device_join_under_a_name_another_identity_holds_keeps_nothing_and_the_issuer_is_told() {
        use crate::users::DeviceUsers as _;
        let held = "did:kel:held-here";
        let issuer = a_side(5, Some(4)).await;
        let joiner = a_side(8, None).await;
        joiner.runtime.provision_joined_user("alice", held).unwrap().expect("alice is provisioned for another identity");
        let issuer_rows = rows(&issuer).await;
        let joiner_files = files_under(joiner.base.path());

        let add = handle_device_add(
            Arc::clone(&issuer.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&issuer.db),
            Arc::clone(&issuer.db),
            issuer.runtime.node_set(),
            Arc::clone(&issuer.pending),
            "alice".into(),
            Some("laptop".into()),
            60,
            0,
            Posture::Full,
            tokio::sync::oneshot::channel().0,
        )
        .await
        .expect("the add starts");
        let (code_tx, code_rx) = tokio::sync::oneshot::channel();
        let issuer_side = tokio::spawn(said(add, Arc::clone(&issuer.pending), Some(code_tx)));
        let code = code_rx.await.expect("the add advertised a code");
        let sessions: kotton_session::service::tokens::SessionMap = Default::default();
        let join = handle_device_join(
            Arc::clone(&joiner.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&joiner.db),
            Arc::clone(&joiner.db),
            sessions.clone(),
            Arc::clone(&joiner.pending),
            "alice".into(),
            code,
            Some("phone".into()),
            JoinPolicy::Any,
            kotton_peer::relay_keys::StandsAs::Person("alice".into()),
            Some(kotton_wire::ipc::SecretText::new(JOIN_PASSPHRASE)),
        )
        .await
        .expect("the join starts");
        let joiner_said = said(join, Arc::clone(&joiner.pending), None).await;
        let issuer_said = issuer_side.await.unwrap();

        let there = ended_refused(&joiner_said);
        assert!(
            there.starts_with("This device was not joined: the name `alice` is already taken on this device; "),
            "{there}"
        );
        assert!(there.contains("Nothing was kept here") && !there.contains("saving"), "{there}");
        assert!(!there.contains(held), "the joiner named the identity that holds the name: {there}");
        let here = ended_refused(&issuer_said);
        assert!(
            here.starts_with("The other device refused the join. Nothing is kept here")
                && here.ends_with(&format!("It said: {}", kotton_wire::note::quoted_cut(there))),
            "the admitting device was not told the joiner's refusal: {here}"
        );
        assert!(!here.contains(held), "the admitting device was told the identity that holds the name: {here}");
        assert_eq!(rows(&issuer).await, issuer_rows, "the issuer changed a row");
        assert!(issuer.runtime.node_set().read().unwrap().is_empty(), "the issuer allowed the joiner");

        for label in [kdf_labels::operational_cek("alice"), kdf_labels::master_secret_keychain_key("alice")] {
            assert_eq!(joiner.runtime.secrets().get_secret(&label).unwrap(), None, "the joiner kept {label}");
        }
        assert_eq!(files_under(joiner.base.path()), joiner_files, "the joiner wrote a file");
        assert_eq!(rows(&joiner).await, "[]", "the joiner wrote a row");
        assert!(joiner.runtime.node_set().read().unwrap().is_empty(), "the joiner allowed the issuer");
        assert!(sessions.read().unwrap().is_empty(), "the joiner minted a session");
    }

    /// **An admit whose vault's row the admitting device's store would refuse
    /// ends before the payload is sent: both sides are told, and the admitting
    /// device keeps nothing.** The admit dials the vault by its connection
    /// code; the vault's side is the ceremony a listening vault runs, which is
    /// handed no chain and no recovery copy and returns the admitting device's
    /// refusal. The admitting device's person is told the store's sentence,
    /// and it records no row, no drive and no key on its allowlist.
    #[tokio::test]
    async fn an_admit_the_store_would_refuse_ends_before_the_payload_and_both_sides_are_told() {
        let issuer = a_side(5, Some(4)).await;
        refusing(&issuer, &op_key(8)).await;
        let issuer_rows = rows(&issuer).await;
        let vault_op = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let (listen_addr, _, listener) =
            kotton_peer::pairing::open_pair_listener(kotton_peer::pairing::Ceremony::JoinerListens, 0, 60)
                .await
                .unwrap();
        let dial = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listen_addr.port());
        let sid = [3u8; 16];

        struct Yes;
        #[async_trait::async_trait]
        impl kotton_peer::pair_channel::SasConfirmer for Yes {
            async fn confirm(&self, _: u32, _: Option<&str>) -> bool {
                true
            }
        }
        let vault_side = async {
            kotton_peer::pairing::run_enroll_join_listening(&vault_op, sid, listener, 60, "vault", None, &Yes)
                .await
        };
        let admit = handle_device_admit(
            Arc::clone(&issuer.runtime),
            Arc::new(NobodyResident),
            Arc::clone(&issuer.db),
            Arc::clone(&issuer.db),
            issuer.runtime.node_set(),
            Arc::clone(&issuer.pending),
            "alice".into(),
            kotton_peer::pairing::encode_connection_code(&sid, dial),
            60,
            Posture::BlindStorage,
            None,
            tokio::sync::oneshot::channel().0,
        )
        .await
        .expect("the admit starts");
        let (vault_said, issuer_said) = tokio::join!(vault_side, said(admit, Arc::clone(&issuer.pending), None));

        let here = failed(&issuer_said);
        assert!(here.starts_with("This device did not add the other device: this person pairs `attic`"), "{here}");
        let err = vault_said.err().expect("the vault was handed a payload the issuer's store refuses");
        let not_handed = err
            .downcast_ref::<kotton_peer::pairing::NotHanded>()
            .unwrap_or_else(|| panic!("the vault was not told: {err:#}"));
        assert_eq!(not_handed.0, "the admitting device will not record the joining device, and the admitting device's person is told why");

        assert_eq!(rows(&issuer).await, issuer_rows, "the admit changed a row");
        let drives: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM drives").fetch_one(issuer.db.as_ref()).await.unwrap();
        assert_eq!(drives, 0, "the admit recorded a drive");
        assert!(issuer.runtime.node_set().read().unwrap().is_empty(), "the admit allowed the vault");
    }
}
