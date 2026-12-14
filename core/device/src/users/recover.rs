// SPDX-License-Identifier: AGPL-3.0-or-later
//! `recover` — take the account back on a device that holds nothing but the phrase.
//!
//! Two verbs, not one: `login` is the ordinary sign-in and stays non-destructive; on a device
//! that has never held the identity it can only claim a locked slot, because there is
//! nothing local to verify the phrase against. This is the verb that makes the claim
//! good, in the order the constitution requires — **prove before install**:
//!
//! 1. Ask the user's paired nodes for the identity's public chain and phrase-sealed
//!    recovery copy. A node serves those only to a device that proved, at the
//!    handshake, that it holds a recovery authority the chain committed: inside the
//!    handshake's channel, on every path the dial takes — so a guessed phrase learns
//!    nothing, not even whether the node hosts the name it asked for. The
//!    authority's key stays here: the dial is handed `AuthorityClaim`, which makes
//!    one claim for the connection it is asked about.
//! 2. Replay the chain and check the phrase against its committed recovery set.
//!    Whatever handed the chain over cannot lie: the check is against the commitment.
//! 3. Open the recovery copy with the phrase; install the data roots.
//! 4. Rotate the identity onto **this device's own key**. The rotation
//!    event is the proof every node admits the device on, so it must name the key
//!    the device's handshake proves — its operational key, not a fresh random one. A copy of the
//!    identity key this device kept sealed under the person's old passphrase seals
//!    the key just replaced, so it is removed ([`Recovered::sealed_copy_removed`])
//!    with that passphrase's record, and the roots are sealed under the passphrase
//!    the person chose for this device before the recovery began, with the lock
//!    policy set to it. A recovered device is never held without a sealed copy.
//! 5. Dial each node offering that one event. The node's door admits by proof
//!    and its handler persists membership, after which the device is an ordinary
//!    paired device there and the next sync pulls everything back.
//!
//! No node vouches for anything, issues anything, or learns a secret: the chain is
//! public by construction, the copy opens under the phrase alone, and the phrase never
//! leaves this device. Article XIII holds — a node reachable directly needs no third
//! party for any of this.
//!
//! **The vault the person's line names, and the drive.** The request carries the line
//! the recovery card printed under the words (`kotton-instance:vault:<key>@<ip>:<port>`),
//! and [`recover`] reads it here, in the daemon, for every door that recovers —
//! `kotton id recover` and the REPL's `id recover` send the same request:
//!
//! - **Before anything is written**, the words are read as a phrase, the passphrase is
//!   held to the bar, and the line is read as a vault's, its key put to the Ed25519
//!   rule before any row is read: a line under bytes the rule refuses changes nothing,
//!   whatever this device pairs under them. A line whose key this device
//!   pairs for the person under a posture other than `blind-storage` (one of their own
//!   devices, a cosigner) is refused here: a drive is a vault, and this recovery
//!   relabels no row.
//! - **The node to dial.** Unless the person pairs a node under the line's key already,
//!   the vault is added under `vault` (or `vault-` and eight hex of its key, when that
//!   label is taken) at the line's address. One paired under the key at another address
//!   is re-addressed by [`kotton_peer::daemon::nodes::peer_readdress`], which finds the
//!   row by its key and keeps its DID as stored, its label, its posture and its relay
//!   route; only its address and the time it was paired change: the line is where the
//!   person says the vault is now. `peer add` is for a new row only. Where two rows
//!   of the person's hold the key, the one read, re-addressed and recorded as the
//!   drive's node is one row, the one [`kotton_peer::daemon::db::reached_through`]
//!   gives.
//! - **Steps 1 to 5**, against every node the person pairs, the vault among them.
//! - **Refused: the node added is taken back.** Everything the steps can fail on comes
//!   before the rotation is presented to any node, so a refused recovery has changed
//!   nothing anywhere but here, and here the node this request added is removed
//!   ([`kotton_peer::daemon::nodes::take_back_added`]). A node re-addressed is left at
//!   the line's address. The claim a door made is the door's to take back.
//! - **Proved: the vault is recorded as the person's drive**, through the one writer
//!   ([`kotton_peer::daemon::drives::record`]), with the row's posture `blind-storage`,
//!   the record enrolling the vault writes. Only after the proof, so words that prove
//!   nothing make no node a drive and there is no drive to take back. A record that
//!   cannot be written then is said beside the success ([`Recovered::drive_not_recorded`]),
//!   never as a refusal: the identity is already rotated, and recovering again would
//!   rotate it again.
//!
//! This is one of the four places a device records a drive, each naming a vault:
//! enrolment, this, the membership projection, and the join
//! (`kotton_device::users::pairing::record_handed_drives`; `kotton_peer::daemon::drives`).
//! Until #80 a door added the vault itself and then said "this is a drive" with
//! `PeerAdd { drive: true }`, a flag any local session could set on any key; the
//! REPL's door never said it (#76). Both are gone: the drive is recorded where the
//! proof is.

use crate::users::commands::{key_being_retired, phrase_holds_authority, rotate_identity_to_key, NewKeyGoes};
use crate::users::residency::Residency;
use crate::DeviceRuntime;
use anyhow::{anyhow, Context, Result};
use kotton_crypto::kel_verify::{resolve_current_key, LocalArbiter};
use kotton_crypto::{try_mnemonic_to_seed32, OperationalRoots};
use kotton_common::crypto::kdf_labels;
use kotton_identity::kel_store;
use kotton_identity::provisioning::{
    read_recovery_bundle, store_operational_roots, write_recovery_bundle,
    write_recovery_bundle_raw,
};
use kotton_net::transport::{AwaitingAnswer, MakesClaim};
use kotton_wire::ipc::{SealedVerb, UserResponse};
use kotton_wire::kel::KelEvent;
use kotton_wire::peer::PairedNode;
use sqlx::SqlitePool;
use std::sync::Arc;

/// How many rungs of the phrase's ladder a fetch tries before giving up on a node.
///
/// A device with only the phrase cannot know which rung the chain is standing on —
/// that is in the chain it is trying to fetch. Rung 0 is committed by the event that
/// added the phrase and stays in the chain, so it is always enough for a node that
/// holds the whole chain; the rest cover a node that has collapsed to its tip after
/// that many recoveries, which is a bound on the ladder a person climbs in a lifetime.
const CLAIM_RUNGS: u64 = 4;

/// What `recover` leaves behind.
#[derive(Debug)]
pub struct Recovered {
    /// The `did:kel` AID, unchanged by recovery.
    pub did: String,
    /// The identity's new operational key — this device's own, hex.
    pub new_key_hex: String,
    /// How many of the user's paired nodes admitted this device on the rotation.
    pub nodes_admitted: usize,
    /// Whether this device kept a copy of the identity key sealed under the
    /// person's old passphrase, now replaced: it sealed the key the rotation
    /// replaced. Either way the roots are sealed under the new passphrase.
    pub sealed_copy_removed: bool,
    /// Why the vault the line names was not recorded as the person's drive, when
    /// the phrase proved and the record could not be written; `None` when it is
    /// recorded.
    pub drive_not_recorded: Option<String>,
}

/// Recover `user_id` onto this device from `recovery_key` and the vault `vault_line`
/// names, and seal it under `passphrase`, the one the person chose for this device:
/// add the vault, prove, rotate, be admitted, and record the vault as the person's
/// drive, or take the node back on a refusal. See the module doc.
///
/// The words, the passphrase and the line are read, and the passphrase held to the
/// bar, before anything is fetched or written, so a refusal of any of them changes
/// nothing.
///
/// **Not idempotent, deliberately.** A second run rotates again and climbs the
/// reserve ladder a rung; the first run's local state is complete on its own, so
/// a node that failed to admit is retried by dialling it, not by recovering again.
pub async fn recover(
    runtime: &DeviceRuntime,
    users: &dyn Residency,
    db: &Arc<SqlitePool>,
    user_id: &str,
    recovery_key: &str,
    passphrase: &str,
    vault_line: &str,
) -> Result<Recovered> {
    let asked = what_was_asked(runtime, user_id, recovery_key, passphrase)?;
    let (vault_key, vault_addr) =
        kotton_wire::line::InstanceLine::vault(vault_line).map_err(|why| anyhow!("{why}; nothing was changed"))?;
    // The line's key is put to the Ed25519 rule before any row is read
    // (kottonllc/kotton#597, 31A): bytes it refuses are no key, so nothing is
    // admitted, indexed or re-addressed by them, whatever this device stores.
    kotton_crypto::ed25519::VerifyingKey::from_bytes(&vault_key)
        .map_err(|e| anyhow!("the line's key is not a vault's key: {e}; nothing was changed"))?;

    let vault = point_at_the_vault(runtime, db, user_id, vault_key, vault_addr).await?;
    let mut done = match prove_and_rotate(runtime, users, db, user_id, recovery_key, passphrase, asked).await {
        Ok(done) => done,
        Err(refused) => {
            let Some(added) = vault.added.then_some(vault.label.as_str()) else {
                return Err(refused);
            };
            return Err(
                match kotton_peer::daemon::nodes::take_back_added(db, &set_of(runtime, user_id), user_id, &vault.did).await {
                    Ok(()) => refused,
                    Err(e) => anyhow!(
                        "{refused:#}; and the node '{added}' this recovery added for the line is still paired \
                         here ({e}) — `kotton peer --user {user_id} revoke {added}` removes it"
                    ),
                },
            );
        }
    };
    // The phrase proved: the vault the person's line names is one of theirs.
    done.drive_not_recorded = kotton_peer::daemon::drives::record(db, user_id, &vault_key)
        .await
        .err()
        .map(|e| format!("the vault at '{}' was not recorded as one of yours ({e})", vault.label));
    Ok(done)
}

/// What [`recover`] reads before anything is written: the words as a phrase's seed,
/// and whether attempts are limited here, with the passphrase held to the bar that
/// sets.
#[derive(Clone, Copy)]
struct Asked {
    seed32: [u8; 32],
    limiting: kotton_sys::secret::AttemptLimiting,
}

fn what_was_asked(runtime: &DeviceRuntime, user_id: &str, recovery_key: &str, passphrase: &str) -> Result<Asked> {
    let seed32 = try_mnemonic_to_seed32(recovery_key).map_err(|e| anyhow!(e))?;
    let limiting = kotton_identity::provisioning::attempt_limiting_for_user(runtime, user_id);
    kotton_crypto::daily_credential::assess(
        passphrase,
        kotton_crypto::daily_credential::required_entropy_bits_for(limiting),
    )
    .map_err(|weak| anyhow!("{weak}; nothing was changed"))?;
    Ok(Asked { seed32, limiting })
}

/// The node a recovery dials for the line's vault: its label, and whether this
/// recovery added it (and so takes it back on a refusal).
struct VaultNode {
    label: String,
    /// The row's key with the person's: its DID, which names it when it is
    /// taken back, whatever other row carries its label.
    did: String,
    added: bool,
}

/// Make the line's vault a node `user_id` pairs here (module doc): kept where it is
/// paired at the line's address, re-addressed where it is paired at another, added
/// where it is not paired. Refused, with nothing written, where its key is paired
/// under a posture other than `blind-storage`.
async fn point_at_the_vault(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    key: [u8; 32],
    addr: std::net::SocketAddr,
) -> Result<VaultNode> {
    let nodes = kotton_peer::daemon::db::list_paired_nodes(db, user_id).await.context("list paired nodes")?;
    // The row the key is reached through, by the one function: the row whose
    // posture is read is the row re-addressed and the row the drive is then
    // recorded through (`drives::record`).
    let paired = kotton_peer::daemon::db::reached_through(&nodes, &key);
    if let Some(n) = paired {
        if let Some(other) = n.posture.as_deref().filter(|p| *p != kotton_schemas::membership::Posture::BlindStorage.as_str()) {
            return Err(anyhow!(
                "the line's key is '{}' here, paired as {other} and not as a vault, so it is not the vault \
                 that keeps your things — check the line against what you wrote down; nothing was changed",
                n.id
            ));
        }
        if n.addresses.first() == Some(&addr) {
            return Ok(VaultNode { label: n.id.clone(), did: n.device_did.to_string(), added: false });
        }
    }
    // A row already pairing the key stands by its bytes, whatever DID is stored
    // beside them (kottonllc/kotton#597, 5B): it is re-addressed, by its key,
    // under its DID as stored, and no row is added.
    if paired.is_some() {
        return match kotton_peer::daemon::nodes::peer_readdress(db, &set_of(runtime, user_id), user_id, &key, addr)
            .await
            .map_err(|e| anyhow!("{e}; nothing was changed"))?
        {
            Some(n) => Ok(VaultNode { label: n.id, did: n.device_did.to_string(), added: false }),
            None => Err(anyhow!("the line's key is no longer paired here; nothing was changed")),
        };
    }
    // A new row is the line key's DID.
    let did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&key)
        .map_err(|e| anyhow!("the line's key is not a vault's key: {e}; nothing was changed"))?
        .to_string();
    let (label, added) = (label_for(&nodes, &key), true);
    match kotton_peer::daemon::nodes::peer_add(
        db,
        &set_of(runtime, user_id),
        user_id.to_string(),
        label.clone(),
        did.clone(),
        hex::encode(key),
        addr,
    )
    .await?
    {
        UserResponse::NodePaired { .. } => Ok(VaultNode { label, did, added }),
        UserResponse::Error { message } => Err(anyhow!("{message}; nothing was changed")),
        // This daemon's own answer, not asked for: by its name and no field (an
        // answer not asked for is said by its name and no field).
        other => Err(unexpected_reply(&other)),
    }
}

/// The set `user_id`'s paired keys are admitted from ([`DeviceRuntime::set_for`]): their
/// standing's where they stand, and otherwise one shared with no door, since the rows a
/// recovery writes seed their set when they next stand.
fn set_of(
    runtime: &DeviceRuntime,
    user_id: &str,
) -> Arc<std::sync::RwLock<std::collections::HashSet<kotton_crypto::ed25519::VerifyingKey>>> {
    runtime.set_for(user_id).unwrap_or_default()
}

/// The one dialer a recovery dials with: `key`, the device key its rotation names, in hand,
/// for `user_id` alone ([`DeviceRuntime::dialer_with_key_in_hand`]), so where a relay carries
/// a dial it presents what a dial for that person presents. Each fetch and each admission
/// dials with a clone of it, and the recovery drops it, with every client it made, before it
/// returns.
fn recovery_dialer(runtime: &DeviceRuntime, key: &Arc<kotton_device_key::DeviceKey>, user_id: &str) -> kotton_peer::dialer::Dialer {
    runtime.dialer_with_key_in_hand(Arc::clone(key), user_id)
}

/// What a re-pairing says of `peer_add`'s answer when it is not the one asked
/// for: said by its name and no field ([`kotton_wire::ipc::unasked`]).
fn unexpected_reply(other: &UserResponse) -> anyhow::Error {
    anyhow!("unexpected reply {}", kotton_wire::ipc::unasked(other))
}

/// The label a vault the line names is added under: `vault`, or, when the person
/// pairs a node under that label already, `vault-` and the first eight hex of its key.
/// Not to keep a row from being replaced — a label keys no row, so the vault
/// added under `vault` would sit beside the other — but so the person can
/// still name each of them by label.
fn label_for(taken: &[PairedNode], key: &[u8; 32]) -> String {
    if taken.iter().any(|n| n.id == "vault") {
        format!("vault-{}", &hex::encode(key)[..8])
    } else {
        "vault".to_string()
    }
}

/// Steps 1 to 5 of the module doc, against every node `user_id` pairs here.
async fn prove_and_rotate(
    runtime: &DeviceRuntime,
    users: &dyn Residency,
    db: &Arc<SqlitePool>,
    user_id: &str,
    recovery_key: &str,
    passphrase: &str,
    asked: Asked,
) -> Result<Recovered> {
    let Asked { seed32, limiting } = asked;
    let base = runtime.base_dir();
    // The person's device key on this device, made before the first dial: every dial of the
    // recovery proves it, the rotation is onto it, and it is kept with the roots only once the
    // rotation is written. A recovery that ends before then keeps none of it.
    let device_key = Arc::new(kotton_identity::provisioning::make_device_key());
    let dialer = recovery_dialer(runtime, &device_key, user_id);

    let nodes = kotton_peer::daemon::db::list_paired_nodes(db, user_id)
        .await
        .context("list paired nodes")?;

    // 1–2. The chain: whatever this device already holds, else fetched and proven.
    let mut chain = kel_store::load_chain(base, user_id)?;
    if chain.is_empty() {
        if nodes.is_empty() {
            return Err(anyhow!(
                "'{user_id}' has no key history on this device and no paired node to fetch it \
                 from. Recover with the line of the vault that keeps your data."
            ));
        }
        let (fetched, bundle, from) = fetch_material(&dialer, &nodes, user_id, &seed32).await?;
        resolve_current_key(&fetched, &LocalArbiter, false)
            .map_err(|e| anyhow!("the chain '{from}' served does not replay: {e}"))?;
        if !phrase_holds_authority(&fetched, &seed32) {
            return Err(anyhow!(
                "this recovery phrase is not an authority for the identity '{from}' serves as \
                 '{user_id}'"
            ));
        }
        kel_store::write_whole(base, user_id, &fetched)?;
        if let Some(bundle) = bundle.as_deref() {
            write_recovery_bundle_raw(base, user_id, bundle)?;
        }
        chain = fetched;
    } else if !phrase_holds_authority(&chain, &seed32) {
        return Err(anyhow!(
            "this recovery phrase is not an authority for '{user_id}'"
        ));
    }
    let did = chain[0].aid.to_string();

    // 3. The data roots, out of the copy the phrase opens. Only those: the copy
    // holds no signing key, and step 4 makes one by rotation.
    let data = read_recovery_bundle(base, user_id, &seed32)?.ok_or_else(|| {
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
    let retiring = runtime.secrets().get_secret(&kdf_labels::identity_signing_key(user_id));
    let retiring = retiring.map_err(|e| anyhow!("read the identity key being retired: {e}"))?.map(zeroize::Zeroizing::new);
    let retiring = retiring.as_deref().map(|text| key_being_retired(text)).transpose()?;
    let rotation = rotate_identity_to_key(
        base,
        runtime.secrets(),
        user_id,
        recovery_key,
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
    write_recovery_bundle(base, user_id, &seed32, &roots.master_secret, &roots.cek)?;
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
        Some(passphrase),
        limiting,
    )
    .map_err(|e| rotated("the new passphrase could not be hashed", e.into()))?;
    kotton_identity::provisioning::set_user_pin(runtime, user_id, passphrase)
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
    // lock, which a recovery's door already holds and lends to it.
    users
        .reload_and_install(runtime, user_id, Box::new(|| Ok(())))
        .await
        .context("reopen the user's store with its keys")?;

    // 5. Be admitted where the data is.
    let mut nodes_admitted = 0;
    for node in nodes {
        let label = node.id.clone();
        match admit_at(&dialer, node, user_id, &rotation).await {
            Ok(()) => nodes_admitted += 1,
            Err(e) => tracing::warn!(user_id, node = %label, error = %e, "recover: node did not admit this device"),
        }
    }
    // The dialer holds the key and is bound by no time: it goes before the answer.
    drop(dialer);
    let new_key_hex = hex::encode(device_key.public_bytes());
    drop(device_key);

    Ok(Recovered {
        did,
        new_key_hex,
        nodes_admitted,
        sealed_copy_removed,
        drive_not_recorded: None,
    })
}

/// A recovery authority, held here, that makes a circuit's claim: one claim for the
/// connection whose handshake it is shown, and no other. The transport is handed this and
/// never the key.
struct AuthorityClaim(ed25519_dalek::SigningKey);

impl MakesClaim for AuthorityClaim {
    fn claim(&self, awaiting: &AwaitingAnswer) -> Option<kotton_net::transport::RecoveryClaim> {
        awaiting.claim(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(&self.0),
            self.0.verifying_key().to_bytes(),
        )
    }
}

/// Step 1: the chain and copy, from the first node that serves them.
///
/// Every refusal a node gives is the same string by design (`admit_by_proof`), so
/// this cannot tell "wrong rung" from "wrong node" — it tries the next and reports
/// the last. That opacity is the node's, not an inconvenience to route around.
async fn fetch_material(
    dialer: &kotton_peer::dialer::Dialer,
    nodes: &[PairedNode],
    user_id: &str,
    seed32: &[u8; 32],
) -> Result<(Vec<KelEvent>, Option<String>, String)> {
    let mut last_err: Option<anyhow::Error> = None;
    for node in nodes {
        for rung in 0..CLAIM_RUNGS {
            let reserve = ed25519_dalek::SigningKey::from_bytes(
                &kotton_crypto::kdf::derive_kel_recovery_key(seed32, rung),
            );
            let dialer = dialer.clone().with_recovery_claim(Arc::new(AuthorityClaim(reserve)));
            let client = match dialer.connect(node.clone(), user_id).await {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(anyhow!("{}: {e}", node.id));
                    continue;
                }
            };
            let req = SealedVerb::RecoveryFetch {
                user_id: user_id.to_string(),
            };
            match client.send_sealed(req).await {
                Ok(answer) => match material_in(&node.id, user_id, answer) {
                    Ok((kel, bundle)) => return Ok((kel, bundle, node.id.clone())),
                    Err(e) => last_err = Some(e),
                },
                Err(e) => last_err = Some(anyhow!("{}: {e}", node.id)),
            }
            // The connection was admitted; a refusal now is the node's answer, not
            // the rung's. Move to the next node.
            break;
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no paired node served the recovery material")))
}

/// What a node's answer to the recovery fetch gives: the key history and the
/// sealed copy, or why not. The node's `Error` is printed as data, to a
/// bounded length ([`kotton_wire::note::quoted_cut`]; how another node's text
/// is printed), and an answer not asked for by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]).
fn material_in(node_id: &str, user_id: &str, answer: UserResponse) -> Result<(Vec<KelEvent>, Option<String>)> {
    match answer {
        UserResponse::RecoveryMaterial { kel, bundle } if !kel.is_empty() => Ok((kel, bundle)),
        UserResponse::RecoveryMaterial { .. } => Err(anyhow!("{node_id}: holds no key history for '{user_id}'")),
        UserResponse::Error { message } => Err(anyhow!("{node_id}: the node answered: {}", kotton_wire::note::quoted_cut(&message))),
        other => Err(anyhow!("{node_id}: the node answered {}", kotton_wire::ipc::unasked(&other))),
    }
}

/// Step 5, at one node: present the rotation, and confirm the node now stands on it.
async fn admit_at(
    dialer: &kotton_peer::dialer::Dialer,
    node: PairedNode,
    user_id: &str,
    rotation: &KelEvent,
) -> Result<()> {
    let dialer = dialer.clone().with_offer(vec![rotation.clone()]);
    let client = dialer.connect(node, user_id).await?;
    let req = SealedVerb::RecoveryFetch {
        user_id: user_id.to_string(),
    };
    rotation_recorded(client.send_sealed(req).await?, rotation)
}

/// Whether a node's answer to the fetch after the rotation stands on it. The
/// node's `Error` is printed as data, to a bounded length
/// ([`kotton_wire::note::quoted_cut`]; how another node's text is printed), and
/// an answer not asked for by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]).
fn rotation_recorded(answer: UserResponse, rotation: &KelEvent) -> Result<()> {
    match answer {
        UserResponse::RecoveryMaterial { kel, .. } => {
            if kel.last() != Some(rotation) {
                return Err(anyhow!(
                    "the node admitted this device but did not record the rotation"
                ));
            }
            Ok(())
        }
        UserResponse::Error { message } => Err(anyhow!("the node answered: {}", kotton_wire::note::quoted_cut(&message))),
        other => Err(anyhow!("the node answered {}", kotton_wire::ipc::unasked(&other))),
    }
}

/// A cold `login` registered the name with no identity behind it; the fetched chain
/// says which identity that is.
fn set_registry_did(base: &std::path::Path, user_id: &str, did: &str) -> Result<()> {
    let system_dir = base.join("system");
    let mut registry = crate::registry::load_users(&system_dir)?;
    let record = registry
        .users
        .iter_mut()
        .find(|u| u.user_id == user_id)
        .ok_or_else(|| anyhow!("'{user_id}' is not registered on this device"))?;
    if !record.did.is_empty() && record.did != did {
        return Err(anyhow!(
            "'{user_id}' on this device is a different identity than the one recovered"
        ));
    }
    record.did = did.to_string();
    crate::registry::save_users(&system_dir, &registry)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::DeviceUsers as _;
    use crate::users::commands::{add_recovery_phrase, create_user};
    use kotton_identity::provisioning::{
        open_vault_under, stage_rotated_vault, STAGED_VAULT_FILE, VAULT_FILE,
    };
    use kotton_session::lock_policy::{self, PinAttempt};
    use kotton_store::runtime::user::UserStore;
    use kotton_wire::ipc::OperatedService;
    use kotton_wire::line::InstanceLine;
    use kotton_common::crypto::kdf_labels;

    /// **An answer not asked for is said by its name and no field**: a
    /// re-pairing answered with something else names the answer, and says
    /// nothing it carries.
    #[test]
    fn a_reply_not_asked_for_is_said_by_its_name_alone() {
        let said = unexpected_reply(&UserResponse::VaultKeepsAlready { user_id: "FIELD-e4a7".into() }).to_string();
        assert!(!said.contains("FIELD-e4a7"), "a field of the answer was said: {said}");
        assert!(said.contains("`VaultKeepsAlready`"), "the answer was not named: {said}");
    }

    /// **A recovery's dials are dials for its person.** The dialer every fetch and admission
    /// of a recovery clones proves the key its rotation names, for that person and for nobody
    /// else, and where a relay carries its dial it presents what a dial for that person
    /// presents: the relay key that person holds there, not another's.
    #[tokio::test]
    async fn a_recoverys_dials_are_dials_for_its_person() {
        use kotton_net::rendezvous::AdmissionKey;
        let temp = tempfile::tempdir().unwrap();
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let (relay_id, relay_url) = ([7u8; 32], "ws://127.0.0.1:9".to_string());
        let nat = kotton_peer::nat::NatNetworkConfig { relay_url: relay_url.clone(), relay_key: Some(hex::encode(relay_id)), ..Default::default() };
        rt.reconfigure_network(nat).await.unwrap();
        let key = |n: u8| AdmissionKey::from_bytes([n; 32]);
        let keys = rt.reachability().relay_keys();
        keys.hold_as_operator("alice", &relay_id, Some(&relay_url), key(1), Some(key(2)));
        keys.hold_as_operator("bob", &relay_id, Some(&relay_url), key(3), Some(key(4)));

        let device_key = Arc::new(kotton_identity::provisioning::make_device_key());
        let dialer = recovery_dialer(&rt, &device_key, "alice");
        assert_eq!(dialer.proves_for("alice"), Some(device_key.public_bytes()), "a recovery's dial proves another key");
        assert_eq!(dialer.proves_for("bob"), None, "a recovery's dialer dials for another person");
        let vault = PairedNode {
            id: "vault".into(),
            device_did: kotton_wire::did::Did::new("key", "vault"),
            public_key: [9; 32],
            paired_at: 0,
            addresses: vec![],
            relay_url: Some(relay_url.clone()),
            posture: None,
        };
        let presented = dialer.presents_on_a_relayed_dial_to(&vault, "alice");
        assert!(presented.is_some(), "a recovery's dial carried by the device's relay presents nothing");
        assert_eq!(presented, rt.dialer().presents_on_a_relayed_dial_to(&vault, "alice"), "not what a dial for alice presents");
        assert_ne!(presented, rt.dialer().presents_on_a_relayed_dial_to(&vault, "bob"), "what a dial for bob presents");
    }

    /// Five BIP-39 words, above the bar `create_user` holds a credential to.
    const OLD_PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";
    /// The passphrase chosen for this device at the recovery.
    const NEW_PASSPHRASE: &str = "abandon-ability-able-about-above";

    struct NobodyResident;
    #[async_trait::async_trait]
    impl Residency for NobodyResident {
        async fn install(&self, _: &str, _: Arc<UserStore>) -> std::io::Result<()> {
            Ok(())
        }
        async fn reload_and_install(
            &self,
            runtime: &DeviceRuntime,
            user_id: &str,
            first: crate::users::residency::First<'_>,
        ) -> std::io::Result<Arc<UserStore>> {
            first()?;
            runtime.reload_user_runtime(user_id).await.map_err(std::io::Error::other)
        }
        fn get(&self, _: &str) -> Option<Arc<UserStore>> {
            None
        }
    }

    async fn a_device_that_kept_its_sealed_copy(temp: &tempfile::TempDir) -> (DeviceRuntime, String) {
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        create_user(&rt, "alice", OLD_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        (rt, phrase)
    }

    /// **A recovery that ends before its rotation keeps no key.** Words that prove nothing are
    /// refused after the recovery made the key its dials prove and before its rotation: the
    /// key that reads for the person is the one they held before.
    #[tokio::test]
    async fn a_recovery_that_ends_before_its_rotation_keeps_no_key() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, _phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let before = rt.device_public_key("alice").expect("the premise: her key from the create");
        let pool = agent_db().await;
        assert!(proved(&rt, &pool, NOT_THEIRS).await.is_err(), "words that prove nothing recovered");
        assert_eq!(rt.device_public_key("alice"), Some(before), "a recovery that ended before its rotation kept its key");
    }

    /// **A recovery where the person stood leaves one standing**, under the key it made, and
    /// **a recovered person's platform store holds no device key**: the key is in their
    /// sealed copy and in memory custody alone.
    #[tokio::test]
    async fn a_recovery_where_the_person_stood_leaves_one_standing_and_no_key_on_the_platform() {
        let temp = tempfile::tempdir().unwrap();
        let platform = Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        create_user(&rt, "alice", OLD_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        rt.reachability.holds_people();
        assert!(rt.person_registers("alice").unwrap(), "the premise: she stands");
        let before = rt.person_standing("alice").unwrap().public;
        let pool = agent_db().await;

        proved(&rt, &pool, &phrase).await.unwrap();
        assert!(rt.person_registers("alice").unwrap(), "she stands after the recovery");

        let after = rt.device_public_key("alice").expect("the recovery's key reads");
        assert_ne!(*after.as_bytes(), before, "the premise: the recovery made another key");
        assert_eq!(rt.reachability.standing_keys(), vec![*after.as_bytes()], "one standing is left, under the key the recovery made");
        assert_eq!(crate::runtime::people::on_the_platform(&rt, &platform, "alice"), None, "the platform's store holds her device key");
    }

    /// **A recovery that brings the copy up to date is followed by the delete.**
    /// Alice's copy seals an identity key her key log does not install, and the
    /// platform's store holds her four root labels: an unlock opens her from the
    /// copy and deletes none of them. The recovery that follows seals a copy the
    /// key log installs, and then the platform's store holds none of the four.
    #[tokio::test]
    async fn a_recovery_that_brings_the_copy_up_to_date_is_followed_by_the_delete() {
        use kotton_sys::secret::SecretsStore as _;
        let temp = tempfile::tempdir().unwrap();
        let platform = Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        create_user(&rt, "alice", OLD_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        let live = open_vault_under(&rt, "alice", OLD_PASSPHRASE).unwrap();
        let stale = kotton_identity::provisioning::ThreeRoots {
            master_secret: live.master_secret,
            identity_key: [9u8; 32],
            cek: live.cek,
        };
        kotton_identity::provisioning::seal_copy_for_cases(&rt, "alice", OLD_PASSPHRASE, &stale).unwrap();
        let four = [
            kdf_labels::master_secret_keychain_key("alice"),
            kdf_labels::identity_signing_key("alice"),
            kdf_labels::operational_cek("alice"),
            kdf_labels::seed32_keychain_key("alice"),
        ];
        for (label, byte) in four.iter().zip(["1a", "1b", "1c", "1d"]) {
            platform.set_secret(label, &byte.repeat(32)).unwrap();
        }
        assert!(rt.custody().lock_identity("alice"));

        rt.unlock_with_pin("alice", OLD_PASSPHRASE).await.expect("the unlock opens her from the copy");
        for label in &four {
            assert!(platform.get_secret(label).unwrap().is_some(), "the unlock deleted {label}");
        }

        let pool = agent_db().await;
        proved(&rt, &pool, &phrase).await.unwrap();
        for label in &four {
            assert_eq!(platform.get_secret(label).unwrap(), None, "after the recovery the platform holds {label}");
        }
    }

    /// **A recovery where the device held the person keeps the key it retires.**
    /// On a device that kept alice's sealed copy with her unlock open, the key
    /// held before the recovery is among the retired keys the recovered key opens.
    #[tokio::test]
    async fn a_recovery_where_the_device_held_the_person_keeps_the_key_it_retires() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let label = kdf_labels::identity_signing_key("alice");
        let (before, _) = rt.custody().held(&label).expect("the premise: her unlock is open");
        let pool = agent_db().await;

        proved(&rt, &pool, &phrase).await.unwrap();

        let (after, _) = rt.custody().held(&label).expect("the recovered key is held");
        assert_ne!(after, before, "the premise: the recovery rotated");
        let kept = kotton_identity::retired_keys::open(rt.base_dir(), "alice", &key_being_retired(&after).unwrap()).unwrap();
        assert!(
            kept.iter().any(|key| hex::encode(key.to_bytes()) == before),
            "the key held before the recovery is kept"
        );
    }

    async fn agent_db() -> Arc<SqlitePool> {
        let pool = Arc::new(SqlitePool::connect("sqlite::memory:").await.unwrap());
        crate::db::MIGRATOR.run(pool.as_ref()).await.unwrap();
        pool
    }

    /// **A device that kept its sealed copy is sealed again, in the same act, under
    /// the passphrase chosen for it.** The copy under the old passphrase, and a staged
    /// one beside it, seal the key the recovery replaced. When `recover` answers, the
    /// copy on disk opens under the new passphrase to this device's key and under the
    /// old one to nothing, no staged copy is left, the old passphrase is refused as
    /// wrong, and `Recovered` says a copy was replaced. A second recovery on the same
    /// device finds none of the old kind and says so.
    #[tokio::test]
    async fn recovering_where_a_sealed_copy_was_kept_reseals_under_the_new_passphrase() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let dir = rt.base_dir().join("users").join("alice");
        let (sealed, staged) = (dir.join(VAULT_FILE), dir.join(STAGED_VAULT_FILE));
        stage_rotated_vault(&rt, "alice", OLD_PASSPHRASE, &[9u8; 32]).unwrap();
        assert!(sealed.exists() && staged.exists(), "the premise: this device kept sealed copies");
        let pool = agent_db().await;

        let done = proved(&rt, &pool, &phrase).await.unwrap();

        assert!(done.sealed_copy_removed, "the replacement is reported");
        assert!(!staged.exists(), "the staged copy is gone");
        let device_key = *rt.device_public_key("alice").expect("the person's device key, kept by the recovery").as_bytes();
        assert_ne!(device_key, rt.machine_key_bytes(), "the recovery made the person a key of their own");
        assert_eq!(done.new_key_hex, hex::encode(device_key), "the identity signs with the person's device key");
        let opened = open_vault_under(&rt, "alice", NEW_PASSPHRASE).expect("the copy opens under the new passphrase");
        assert_eq!(
            ed25519_dalek::SigningKey::from_bytes(&opened.identity_key).verifying_key().to_bytes(),
            device_key,
            "the copy seals the recovered key"
        );
        assert!(open_vault_under(&rt, "alice", OLD_PASSPHRASE).is_err(), "the old passphrase opens a copy");
        let sessions: kotton_session::service::tokens::SessionMap = Default::default();
        assert!(
            matches!(
                lock_policy::try_unlock_with_pin(rt.base_dir(), "alice", OLD_PASSPHRASE, &sessions),
                Ok(PinAttempt::Wrong { .. })
            ),
            "the old passphrase is not refused as wrong"
        );
        assert!(sessions.read().unwrap().is_empty(), "the old passphrase opened a session");

        let again = proved(&rt, &pool, &phrase).await.unwrap();
        assert!(again.sealed_copy_removed, "the copy under the first recovery's passphrase is replaced too");
    }

    /// A passphrase below the bar, and a line that is not a vault's, are refused
    /// before anything happens: no node added, no rotation, and the sealed copy and
    /// the old passphrase are as they were.
    #[tokio::test]
    async fn a_weak_passphrase_or_a_line_that_is_no_vaults_is_refused_before_the_recovery_begins() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let sealed = rt.base_dir().join("users").join("alice").join(VAULT_FILE);
        let (chain_before, copy_before) =
            (kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), std::fs::read(&sealed).unwrap());
        let pool = agent_db().await;

        let relay = InstanceLine::new(OperatedService::Relay, "http://127.0.0.1:7700", key(9)).unwrap().to_text();
        for (passphrase, line) in [("hunter2", line_of(key(9), ADDR)), (NEW_PASSPHRASE, relay)] {
            let refused = recover(&rt, &NobodyResident, &pool, "alice", &phrase, passphrase, &line).await;
            let e = refused.expect_err("a weak passphrase or a relay's line recovered");
            assert!(e.to_string().contains("nothing was changed"), "{e}");
        }
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "a rotation was appended");
        assert_eq!(std::fs::read(&sealed).unwrap(), copy_before, "the sealed copy changed");
        assert!(open_vault_under(&rt, "alice", OLD_PASSPHRASE).is_ok(), "the old passphrase no longer opens its copy");
        assert!(rows(&pool).await.is_empty(), "a refusal before the recovery added a node");
    }

    /// **Words that prove nothing take back the node the line added, and add no
    /// drive.** The device holds alice's log, so the words are checked against it
    /// and refused before any node is dialled. The node `Recover` added for the
    /// line is gone afterwards, its key off the live allowlist; a node the person
    /// already paired under the line's key at another address is left, at the
    /// line's address, and is no drive.
    #[tokio::test]
    async fn words_that_prove_nothing_take_back_the_node_the_line_added() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, _phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();

        let refused = recover(&rt, &NobodyResident, &pool, "alice", NOT_THEIRS, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await;
        assert!(refused.expect_err("words that prove nothing").to_string().contains("not an authority"));
        assert!(rows(&pool).await.is_empty(), "the node the line added was left");
        assert!(!rt.node_set().read().unwrap().contains(&kotton_crypto::ed25519::VerifyingKey::from_bytes(&key(9)).unwrap()), "the line's key was left on the allowlist");

        kotton_peer::daemon::nodes::peer_add(
            &pool,
            &rt.node_set(),
            "alice".into(),
            "home".into(),
            did_of(&key(9)),
            hex::encode(key(9)),
            "127.0.0.1:7000".parse().unwrap(),
        )
        .await
        .unwrap();
        let refused = recover(&rt, &NobodyResident, &pool, "alice", NOT_THEIRS, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await;
        assert!(refused.is_err(), "words that prove nothing recovered");
        let left = rows(&pool).await;
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!((left[0].id.as_str(), left[0].addresses[0]), ("home", ADDR.parse().unwrap()), "{left:?}");
        assert!(kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap().is_empty(), "a refusal recorded a drive");
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "a rotation was appended");
    }

    /// **A line whose key is one of the person's own devices is refused before
    /// anything, and the device is not relabelled.** A drive is a vault; a row
    /// paired as `full` is the person's device, and recovery does not make it a
    /// sync target. The right words do not change that.
    #[tokio::test]
    async fn a_line_naming_a_device_of_the_persons_is_refused_and_the_row_kept() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        kotton_peer::daemon::db::insert_paired_node(&pool, "laptop", "alice", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&key(6)).unwrap(), "[]", 0, Some("full"))
            .await
            .unwrap();
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();

        let refused = recover(&rt, &NobodyResident, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(6), ADDR)).await;
        let e = refused.expect_err("a device's key recovered as a vault");
        assert!(e.to_string().contains("not as a vault") && e.to_string().contains("nothing was changed"), "{e}");
        let row = &rows(&pool).await[0];
        assert_eq!((row.id.as_str(), row.posture.as_deref()), ("laptop", Some("full")));
        assert!(row.addresses.is_empty(), "the device was re-addressed to the line's address");
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "a rotation was appended");
    }

    /// **A row that stands by its bytes is re-addressed, under its DID as stored,
    /// whatever that DID is** (kottonllc/kotton#597, 5B). Three rows hold the keys
    /// of three lines, each paired somewhere other than its line's address: one
    /// under another spelling of its key's `did:key`, one under a DID of another
    /// method, one with no address at all. A recovery with each line reaches the
    /// proof step (the words prove nothing, so it stops there), and afterwards the
    /// key is held by exactly one row, under the DID it was stored under, at the
    /// line's address, with its label and posture kept; no row is added, and the
    /// key is on the live allowlist.
    #[tokio::test]
    async fn a_row_under_any_did_beside_the_lines_key_is_re_addressed_as_it_stands() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, _phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let elsewhere = serde_json::to_string(&["127.0.0.1:7000".parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        let stood = [
            ("spelled", kotton_crypto::DidKeyMethod::spelled_otherwise(&key(21)).to_string(), key(21), elsewhere.as_str(), Some("blind-storage")),
            ("web", "did:web:vault.example".to_string(), key(22), elsewhere.as_str(), None),
            ("addressless", did_of(&key(23)), key(23), "[]", Some("blind-storage")),
        ];
        for (label, did, k, addresses, posture) in &stood {
            kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, label, "alice", did, k, addresses, 0, *posture)
                .await
                .unwrap();
        }

        for (label, did, k, _, posture) in &stood {
            let refused = recover(&rt, &NobodyResident, &pool, "alice", NOT_THEIRS, NEW_PASSPHRASE, &line_of(*k, ADDR)).await;
            let e = refused.expect_err("words that prove nothing recovered");
            assert!(e.to_string().contains("not an authority"), "{label}: stopped before the proof step: {e:#}");

            let all = rows(&pool).await;
            assert_eq!(all.len(), stood.len(), "{label}: a row was added or removed: {all:?}");
            let held: Vec<_> = all.iter().filter(|n| n.public_key == *k).collect();
            assert_eq!(held.len(), 1, "{label}: {held:?}");
            let n = held[0];
            assert_eq!(n.device_did.to_string(), *did, "{label}: the DID stored was changed");
            assert_eq!(n.id, *label, "{label}: the label was changed");
            assert_eq!(n.posture.as_deref(), *posture, "{label}: the posture was changed");
            assert_eq!(n.addresses, vec![ADDR.parse::<std::net::SocketAddr>().unwrap()], "{label}: not at the line's address");
            assert!(
                rt.node_set().read().unwrap().contains(&kotton_crypto::ed25519::VerifyingKey::from_bytes(k).unwrap()),
                "{label}: the key is not on the live allowlist"
            );
        }
        assert!(kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap().is_empty(), "a refusal recorded a drive");
    }

    /// **A line under bytes the Ed25519 rule refuses changes nothing**
    /// (kottonllc/kotton#597, 31A), for every vector in `kotton_ed25519::refused`
    /// and the right words: where no row holds the bytes, where a row holds them
    /// at another address, and where a row holds them at the line's address. The
    /// line's key is put to the rule before any row is read, so each is refused
    /// saying nothing was changed: the rows are as they were, nothing is
    /// admitted, no rotation is appended and the sealed copy is untouched.
    #[tokio::test]
    async fn a_line_under_bytes_the_rule_refuses_changes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let sealed = rt.base_dir().join("users").join("alice").join(VAULT_FILE);
        let (chain_before, copy_before) =
            (kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), std::fs::read(&sealed).unwrap());
        let elsewhere = serde_json::to_string(&["127.0.0.1:7000".parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        let at_the_line = serde_json::to_string(&[ADDR.parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        for (name, bytes) in kotton_crypto::ed25519::refused_keys() {
            for (case, stored) in [("no row", None), ("a row elsewhere", Some(&elsewhere)), ("a row at the line's address", Some(&at_the_line))] {
                let pool = agent_db().await;
                if let Some(addresses) = stored {
                    let did = kotton_crypto::DidKeyMethod::spelled_over(&bytes).to_string();
                    kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, "vault", "alice", &did, &bytes, addresses, 5, Some("blind-storage"))
                        .await
                        .unwrap();
                }
                let before = format!("{:?}", rows(&pool).await);

                let refused = recover(&rt, &NobodyResident, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(bytes, ADDR)).await;
                let e = refused.expect_err("a line under refused bytes recovered");
                assert!(e.to_string().contains("nothing was changed"), "{name}, {case}: {e:#}");
                assert_eq!(format!("{:?}", rows(&pool).await), before, "{name}, {case}: a row changed");
                assert!(kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap().is_empty(), "{name}, {case}: a drive was recorded");
                assert!(rt.node_set().read().unwrap().is_empty(), "{name}, {case}: something was admitted");
                assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "{name}, {case}: a rotation was appended");
                assert_eq!(std::fs::read(&sealed).unwrap(), copy_before, "{name}, {case}: the sealed copy changed");
            }
        }
    }

    /// **Where two rows hold the line's key, the row re-addressed is the row the
    /// drive is reached through** (kottonllc/kotton#597, 31A;
    /// kottonllc/kotton#622). Two rows of the person's hold the vault's key, as
    /// only an earlier build can have stored them: the more recently paired
    /// under the higher DID and at another address, the other at the line's
    /// address, so the row read, the row re-addressed and the drive's node would
    /// differ if any were found otherwise. The right words recover; afterwards
    /// the row the one function gave is at the line's address, its label and
    /// DID as they were, the drive is recorded and reached through it, and the
    /// other row is as it was.
    #[tokio::test]
    async fn of_two_rows_for_the_lines_key_the_row_re_addressed_is_the_drives() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let k = key(24);
        let (a, b) = (did_of(&k), kotton_crypto::DidKeyMethod::spelled_otherwise(&k).to_string());
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        let elsewhere = serde_json::to_string(&["127.0.0.1:7000".parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        let at_the_line = serde_json::to_string(&[ADDR.parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, "home", "alice", &high, &k, &elsewhere, 200, Some("blind-storage")).await.unwrap();
        kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, "home-before", "alice", &low, &k, &at_the_line, 100, Some("blind-storage")).await.unwrap();
        let other_before = kotton_peer::daemon::db::get_paired_node(&pool, "alice", &low).await.unwrap().unwrap();

        let done = recover(&rt, &NobodyResident, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(k, ADDR)).await.unwrap();
        assert_eq!(done.drive_not_recorded, None);

        let readdressed = kotton_peer::daemon::db::get_paired_node(&pool, "alice", &high).await.unwrap().unwrap();
        assert_eq!(readdressed.id, "home");
        assert_eq!(readdressed.addresses, vec![ADDR.parse::<std::net::SocketAddr>().unwrap()], "the row the key is reached through was not re-addressed");
        let drives = kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap();
        assert_eq!(drives.len(), 1, "{drives:?}");
        assert_eq!(drives[0].node.device_did.to_string(), high, "the drive is reached through a row other than the one re-addressed");
        assert_eq!(drives[0].node.id, "home");
        let other = kotton_peer::daemon::db::get_paired_node(&pool, "alice", &low).await.unwrap().unwrap();
        assert_eq!(format!("{other:?}"), format!("{other_before:?}"), "the other row changed");
        assert_eq!(rows(&pool).await.len(), 2, "a row was added or removed");
    }

    /// **A node's `Error` to the recovery fetch, before and after the
    /// rotation, is printed as data and to the bound, and an answer not asked
    /// for by its name and no field** (how another node's text is printed; how
    /// an answer not asked for is said).
    #[test]
    fn a_nodes_refusal_of_the_recovery_fetch_is_printed_as_data_and_to_the_bound() {
        use kotton_wire::kel::{Aid, Authorization, EventKind, KeyState};
        use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};
        let rotation = KelEvent {
            aid: Aid("aid".into()),
            seq: 1,
            prev_event_digest: None,
            kind: EventKind::RotationMnemonic,
            key_state: KeyState { group_key: [1; 32], threshold: 1, participants: 1 },
            recovery_commitment: [2; 32],
            recovery_set: Vec::new(),
            authorization: Authorization::Quorum { sig: Vec::new() },
            contest_window: None,
        };
        let long = "n".repeat(MAX_SAID_CHARS + 3);
        for text in ["no `history`\nhere", long.as_str()] {
            let refused = || UserResponse::Error { message: text.to_string() };
            let fetched = material_in("vault", "alice", refused()).expect_err("an `Error` gave material").to_string();
            assert_eq!(fetched, format!("vault: the node answered: {}", quoted_cut(text)));
            let admitted = rotation_recorded(refused(), &rotation).expect_err("an `Error` admitted").to_string();
            assert_eq!(admitted, format!("the node answered: {}", quoted_cut(text)));
            for said in [&fetched, &admitted] {
                assert!(!said.contains('\n') && !said.contains(text), "{said}");
            }
        }
        let fetched = material_in("vault", "alice", UserResponse::Error { message: "no `history`\nhere".into() }).unwrap_err();
        assert_eq!(fetched.to_string(), "vault: the node answered: `no \\u{60}history\\u{60}\\nhere`");
        let unasked = || UserResponse::VaultFull { held: 17, quota: 9 };
        assert_eq!(material_in("vault", "alice", unasked()).unwrap_err().to_string(), "vault: the node answered `VaultFull`");
        assert_eq!(rotation_recorded(unasked(), &rotation).unwrap_err().to_string(), "the node answered `VaultFull`");
        let stands = UserResponse::RecoveryMaterial { kel: vec![rotation.clone()], bundle: None };
        assert!(rotation_recorded(stands, &rotation).is_ok());
    }

    /// The vault is added as `vault`, or beside a `vault` already there under its key.
    #[test]
    fn the_vault_is_added_as_vault_unless_that_label_is_taken() {
        assert_eq!(label_for(&[], &key(9)), "vault");
        let taken = PairedNode {
            id: "vault".to_string(),
            device_did: kotton_wire::did::Did::new("key", "z6MktGLn5v9bCrdxWgRojExample"),
            public_key: key(4),
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: None,
        };
        assert_eq!(label_for(&[taken], &key(9)), format!("vault-{}", &hex::encode(key(9))[..8]));
    }

    /// Twenty-four words of the list, with the checksum right, that are no
    /// authority in alice's log.
    const NOT_THEIRS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                              abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                              abandon abandon abandon art";
    /// Where the test lines say their vault is: nothing listens there, and nothing
    /// here dials it.
    const ADDR: &str = "127.0.0.1:9";

    fn key(seed: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
    }

    fn did_of(key: &[u8; 32]) -> String {
        kotton_crypto::DidKeyMethod::from_public_key_bytes(key).unwrap().to_string()
    }

    fn line_of(key: [u8; 32], addr: &str) -> String {
        InstanceLine::new(OperatedService::Vault, addr, key).unwrap().to_text()
    }

    async fn rows(pool: &Arc<SqlitePool>) -> Vec<PairedNode> {
        kotton_peer::daemon::db::list_paired_nodes(pool, "alice").await.unwrap()
    }

    /// Steps 1 to 5 alone, for a device that holds the log and pairs no node: what
    /// the sealing tests are about, with no vault to add or record.
    async fn proved(rt: &DeviceRuntime, pool: &Arc<SqlitePool>, phrase: &str) -> Result<Recovered> {
        let asked = what_was_asked(rt, "alice", phrase, NEW_PASSPHRASE)?;
        prove_and_rotate(rt, &NobodyResident, pool, "alice", phrase, NEW_PASSPHRASE, asked).await
    }
}
