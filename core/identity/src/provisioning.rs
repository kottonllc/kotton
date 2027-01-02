// SPDX-License-Identifier: AGPL-3.0-or-later
//! Provisioning a user on a device: their keys, roots, vault and recovery.
//!
//! Arrived from `05_runtime` on 2026-08-22 (RFC-0080). This crate's `lib.rs`
//! had claimed `create_user` and `logout_user` for a while before the code got
//! here — a doc describing an architecture the tree did not have yet.
//!
//! ## What is here, and what is deliberately not
//!
//! Everything here is about a user's **identity**: the BIP-39 credentials they
//! are generated with, the operational roots derived from them, the labels
//! those are held under, the PIN vault that seals them at rest, and the
//! recovery bundle that survives losing the device.
//!
//! What is **not** here is standing up a user's *store*. Creating a user
//! ultimately produces both an identity and somewhere to put their data, and
//! those two were one file until they were measured: **the 21 functions here
//! call the store-creating ones exactly zero times.** A file can look like one
//! concern for a long time when nothing forces the question.
//!
//! The machine appears only as [`crate::ProvisioningHost`] — nine named
//! capabilities rather than a runtime handle, which is what let this move at
//! all.

use crate::ProvisioningHost;
use kotton_sys::secret::{attempt_limiting_for, AttemptLimiting};
use kotton_crypto::provider::recovery::RecoveryCopy;
use kotton_crypto::{EntryWrap, FourthEntry, Opened, OperationalRoots, SealedFourth, SealedRoot};
use kotton_device_key::{DeviceKey, Held};
use kotton_secret::DeviceKeyRoot;

/// The file a user's PIN vault is written to, under `users/<id>/`.
///
/// One constant because this filename is both written and probed, and it
/// drifted once already: `set_user_pin` moved from `wrapped_seed.json` to
/// `vault.json` at the RFC-0039 cutover, while the two callers reporting
/// whether a PIN was set kept probing the old name — so `pin_set` read
/// `false` for every user who had one. Anything asking "does this user have a
/// PIN?" goes through [`pin_is_set`].
/// Result from creating a new user.
///
/// Stays because it is the one type here that is not a file's schema: nothing
/// persists it. It is what `create_user` hands back, and it travels to
/// `identity` with that function.
///
/// **The recovery key is in here in plaintext and is meant to be.** It is a
/// BIP-39 mnemonic that exists in memory exactly once, on the way to being
/// shown to the user, and is never written down by us — which is the whole
/// point of it. Whoever moves this must not add `Serialize`.
#[derive(Debug, Clone)]
pub struct UserCreationResult {
    pub user_id: String,
    pub did: String,
    pub device_fingerprint: String,
}

pub const VAULT_FILE: &str = "vault.json";

/// A vault sealed around a rotated key **before** the rotation is appended, and
/// renamed over [`VAULT_FILE`] once it is.
///
/// The key log is append-only, so the one order in which a rotation and its vault
/// cannot disagree is: seal the new vault first, append, then rename. A failure
/// before the append leaves nothing changed; a crash between the append and the
/// rename leaves this file, and the next unlock finishes the rename
/// ([`unlock_with_pin`]). It is sealed exactly as the vault is — the same
/// credential, the same binding, the same file tree — and it lives only for that
/// window (`TASK-a-rotation-whose-vault-reseal-fails-has-landed-with-the-vault-sealing-the-retired-key`).
pub const STAGED_VAULT_FILE: &str = "vault.next.json";

/// The sealed device-binding secret for a user, if they have opted in.
///
/// Per-user rather than per-device, so two identities on one machine get
/// separate binding secrets (RFC-0056 R4) even though both come from the same
/// chip.
pub const BINDING_FILE: &str = "device_binding.bin";

/// The sealed binding secret the roots index's **routing half** is sealed
/// under, for a user on a device whose hardware can hold one.
///
/// Deliberately **not** [`BINDING_FILE`]. That one is the vault's, it is opt-in
/// because clearing the TPM leaves the person behind their recovery phrase, and
/// it may carry an auth policy that wants the daily credential — which would
/// make it useless for a file that has to be read before anybody has typed
/// anything. This one has no auth policy, is created on first use wherever the
/// platform allows, and protects a cache: losing it costs one rebuild of the
/// routing half at the next unlock
/// (`TASK-the-routing-half-of-the-roots-index-seals-under-the-devices-binding`).
pub const ROUTING_BINDING_FILE: &str = "routing_binding.bin";
use serde::{Deserialize, Serialize};
use anyhow::{anyhow, Context, Result};
use kotton_common::crypto::kdf_labels;
use kotton_crypto::{
    derive_cek, open_vault, seal_vault, unwrap_cek_recovery,
    unwrap_master_secret_recovery, wrap_cek_recovery,
    wrap_master_secret_recovery, AtRestVault, CekRecovery,
};
use kotton_sys::secret::{DeviceBinding, SecretsStore};
use std::path::{Path, PathBuf};

// `generate_user_credentials` and `derive_aid_from_mnemonic` were deleted on
// 2026-08-28. They minted an identity whose AID was the digest of an inception
// built from the mnemonic, and reconstructed that AID from the phrase — which is
// what made the phrase *be* the identity, and therefore unrotatable.
//
// An identity is now a random key with an AID that derives from nothing anybody
// holds. A phrase does not compute it; it *verifies* it, against the recovery
// authorities an establishment event pre-commits. See
// `IDEA-a-public-identifier-should-not-derive-from-a-secret`.

/// The mnemonic-sealed recovery copies of the three random operational roots,
/// stored at `users/{user_id}/recovery.json`.
///
/// All three, which is RFC-0066's "each wrapped under `U` at rest and under
/// `KEK_r` as a recovery copy" — `wrap_identity_recovery` existed, tested, with
/// nothing calling it, because the identity key used to re-derive from the phrase
/// and needed no copy. Making it random is what gave that function its caller.
///
/// A wrapped copy is not a derivation, and the distinction is the whole design: the
/// AID is the digest of an inception event and still comes from nothing anybody
/// holds, while the key it installs has a backup. The phrase does not *make* the
/// identity; it opens a box that happens to contain a key to it.
///
/// The copy is a convenience, not the recovery model. Recovery proper is the
/// pre-rotation ladder — a reserve key signs a rotation to a *fresh* random key —
/// and that is the path that works when this file is gone, which is the case the
/// ladder exists for. See `IDEA-should-recovery-restore-the-key-or-rotate-it`.
#[derive(Serialize, Deserialize)]
struct RecoveryBundle {
    master_secret: RecoveryCopy,
    /// **Never read.** Bundles written before 2026-09-04 carry a sealed copy of
    /// the identity key; `DEC-0051` rules that a phrase rotates the operational
    /// root and never re-installs it, so nothing opens this field and nothing
    /// writes it. It is kept so an old bundle still parses for its data roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_key: Option<RecoveryCopy>,
    cek: CekRecovery,
    /// Where it was made, signed under the person's identity. A copy made before copies were
    /// signed has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    made: Option<Made>,
}

/// The event of the person's key log a copy was made at, by its digest, and the identity's
/// signature over the copy, its words and that event (`kotton_crypto::recovery_copy`). Each in
/// lowercase hex.
#[derive(Serialize, Deserialize)]
struct Made {
    event: String,
    signature: String,
}

impl RecoveryBundle {
    /// The copy as sealed, in the form its signature covers: every member but `made`, each
    /// object's keys sorted, with no whitespace.
    fn sealed(&self) -> Result<String> {
        let mut copy = serde_json::to_value(self)?;
        copy.as_object_mut().context("a recovery copy is an object")?.remove("made");
        Ok(serde_json::to_string(&copy)?)
    }

    /// The copy, filed under `words`, signed as made at `made`.
    fn signed(mut self, words: &str, made: &MadeAt<'_>) -> Result<Self> {
        let event = kotton_crypto::kel_verify::digest(made.event);
        let authority = authority_of(words).context("a recovery copy is filed under no key")?;
        let signature = kotton_crypto::recovery_copy::sign(&self.sealed()?, &authority, &event, made.identity);
        self.made = Some(Made { event: hex::encode(event), signature: hex::encode(signature) });
        Ok(self)
    }

    /// Whether `log` shows that the person's identity signed this copy under `words`: the key it
    /// names at the event the copy was made at did. Nothing is opened.
    fn is_signed(&self, words: &str, log: &[kotton_wire::kel::KelEvent]) -> bool {
        let (Some(made), Some(authority)) = (&self.made, authority_of(words)) else { return false };
        let (mut event, mut signature) = ([0; 32], [0; 64]);
        hex::decode_to_slice(&made.event, &mut event).is_ok()
            && hex::decode_to_slice(&made.signature, &mut signature).is_ok()
            && self
                .sealed()
                .is_ok_and(|sealed| kotton_crypto::recovery_copy::is_signed(&sealed, &authority, &event, &signature, log))
    }
}

/// Copies by the words each is filed under, [`UNKEYED`] for the one that names none.
type Copies = std::collections::BTreeMap<String, RecoveryBundle>;

/// What stands for words in [`Copies`] and in [`RecoveryBundleSet::taken`] where a copy names none.
const UNKEYED: &str = "";

/// The authority's key `words` is the hex of, as a copy's signature names it.
fn authority_of(words: &str) -> Option<[u8; 32]> {
    if words == UNKEYED {
        return Some(kotton_crypto::recovery_copy::NO_AUTHORITY);
    }
    hex::decode(words).ok()?.try_into().ok()
}

/// Every phrase's sealed copy of the data roots, keyed by the reserve pubkey
/// that opens it — the file at `users/{user_id}/recovery.json`.
///
/// This is the fix for `TASK-a-second-recovery-phrase-silently-disinherits-the-first`.
/// The file used to hold a single [`RecoveryBundle`], so a second
/// `add_recovery_phrase` overwrote the first phrase's copy: the KEL committed
/// two recovery authorities while only the latest could still open the data, and
/// nothing said so. The sealed half is now per-authority, keyed by
/// `hex(K_rec[0])` — the same reserve pubkey the KEL commits in `recovery_set` —
/// so the set of phrases that can unseal the roots grows with the set the KEL
/// commits, by construction rather than by remembering to.
#[derive(Default, Serialize, Deserialize)]
struct RecoveryBundleSet {
    /// `hex(reserve pubkey)` → the copy that key opens. The map key is the join
    /// to the KEL: a phrase derives its `K_rec[0]`, and the copy it can open is
    /// the one filed under that pubkey.
    copies: std::collections::BTreeMap<String, RecoveryBundle>,
    /// A pre-fix single bundle whose authority is not recorded — it was written
    /// before this file was a keyed set, so which phrase sealed it is unknown
    /// without that phrase. Kept as a fallback so a phrase written before this
    /// change still opens its data; never written by new code, and retired the
    /// next time that phrase's copy is written under its key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy: Option<RecoveryBundle>,
    /// The words of each copy that came from another holder with no signature, [`UNKEYED`] for
    /// the un-keyed one. It was not made here, so it is not signed here.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    taken: std::collections::BTreeSet<String>,
}

impl RecoveryBundleSet {
    /// A recovery file's text as a keyed set, a single bundle taken into the `legacy` slot.
    fn parse(json: &str) -> Result<Self> {
        // The keyed set first; a legacy bare bundle (no `copies`) falls through to
        // the `legacy` slot so its one phrase keeps working.
        if let Ok(set) = serde_json::from_str::<Self>(json) {
            return Ok(set);
        }
        let legacy = serde_json::from_str(json).context("recovery bundle is neither a keyed set nor a single bundle")?;
        Ok(Self { legacy: Some(legacy), ..Self::default() })
    }

    /// Keep the copies filed under a member of `in_force`, and the un-keyed one, which names
    /// no words it could be held to.
    fn keep_only(&mut self, in_force: &std::collections::BTreeSet<[u8; 32]>) {
        let keys: std::collections::BTreeSet<String> = in_force.iter().map(hex::encode).collect();
        self.copies.retain(|key, _| keys.contains(key));
        self.taken.retain(|key| key == UNKEYED || keys.contains(key));
    }

    /// Every copy by its words, and the words of those taken from another holder.
    fn by_words(self) -> (Copies, std::collections::BTreeSet<String>) {
        let mut copies = self.copies;
        copies.remove(UNKEYED);
        copies.extend(self.legacy.map(|copy| (UNKEYED.to_owned(), copy)));
        (copies, self.taken)
    }

    /// The set [`Self::by_words`] gives these of.
    fn of(mut copies: Copies, taken: std::collections::BTreeSet<String>) -> Self {
        let legacy = copies.remove(UNKEYED);
        Self { copies, legacy, taken }
    }
}

/// The `hex(K_rec[0])` a phrase seed maps to — the reserve pubkey the KEL commits
/// for it, and the key its sealed copy is filed under. Deriving it here from the
/// same primitives `add_recovery_phrase` uses keeps the two halves' keys equal by
/// construction.
fn authority_key_hex(seed32: &[u8; 32]) -> String {
    let krec0 = kotton_crypto::kel_verify::kel_recovery_pubkey(
        &kotton_crypto::kdf::derive_kel_recovery_key(seed32, 0),
    );
    hex::encode(krec0)
}

/// Load the recovery file as a keyed set, migrating a legacy single bundle into
/// the `legacy` slot. `Ok(None)` means no file yet.
fn load_recovery_set(
    base_dir: &std::path::Path,
    user_id: &str,
) -> Result<Option<RecoveryBundleSet>> {
    let path = recovery_bundle_path(base_dir, user_id);
    let json = match std::fs::read_to_string(&path) {
        Ok(j) => j,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("read {path:?}"))),
    };
    RecoveryBundleSet::parse(&json).map(Some)
}

/// The two roots a phrase may put back: the data roots. The identity key is not
/// among them — a phrase drives a *visible, signed rotation* onto a fresh key
/// (`DEC-0051`, `RFC-0075`), never a silent re-install of the old one.
#[derive(Clone)]
pub struct DataRoots {
    pub master_secret: [u8; 32],
    pub cek: [u8; 32],
}

pub fn recovery_bundle_path(base_dir: &std::path::Path, user_id: &str) -> std::path::PathBuf {
    base_dir.join("users").join(user_id).join("recovery.json")
}

/// Where a recovery copy is made, which its signature says: the identity's key, and the event of
/// the person's key log the copy is made at, whose key that is.
pub struct MadeAt<'a> {
    pub identity: &'a ed25519_dalek::SigningKey,
    pub event: &'a kotton_wire::kel::KelEvent,
}

/// Seal recovery copies of the two data roots, `master_secret` and `cek`, under
/// the mnemonic seed, signed as made at `made`, and write them to the user directory. The mnemonic
/// is used only here (and at unseal during recovery) — never in normal operation.
pub fn write_recovery_bundle(
    base_dir: &std::path::Path,
    user_id: &str,
    seed32: &[u8; 32],
    master_secret: &[u8; 32],
    cek: &[u8; 32],
    made: &MadeAt<'_>,
) -> Result<()> {
    let copy = sealed_copy_under(seed32, master_secret, cek)?;
    write_copy_beside(base_dir, user_id, seed32, copy, Some(made), None)
}

/// [`write_recovery_bundle`], after the recovery rotation those words made is in the key log:
/// of the other copies the file holds, those the log answers no claim by any longer are left
/// out. `in_force` is `kel_verify::claimable_authorities` of the log with that rotation in it.
///
/// Until this returns, the file is the one that stood before, whose copy under the same words
/// opens.
pub fn write_recovery_bundle_after_a_rotation(
    base_dir: &std::path::Path,
    user_id: &str,
    seed32: &[u8; 32],
    master_secret: &[u8; 32],
    cek: &[u8; 32],
    made: &MadeAt<'_>,
    in_force: &std::collections::BTreeSet<[u8; 32]>,
) -> Result<()> {
    let copy = sealed_copy_under(seed32, master_secret, cek)?;
    write_copy_beside(base_dir, user_id, seed32, copy, Some(made), Some(in_force))
}

/// `made` is `None` in cases alone, which make a copy as it was made before copies were signed.
fn write_copy_beside(
    base_dir: &std::path::Path,
    user_id: &str,
    seed32: &[u8; 32],
    mut copy: RecoveryBundle,
    made: Option<&MadeAt<'_>>,
    in_force: Option<&std::collections::BTreeSet<[u8; 32]>>,
) -> Result<()> {
    let key = authority_key_hex(seed32);
    if let Some(made) = made {
        copy = copy.signed(&key, made)?;
    }
    let _writing = one_write_at_a_time();
    // This phrase's copy goes under its reserve pubkey, beside every other phrase's.
    let mut set = load_recovery_set(base_dir, user_id)?.unwrap_or_default();
    // Writing this phrase's own copy retires the un-keyed legacy slot when it was
    // that phrase's: the copy now has a home under its key. Where this seed does not
    // open it, it belongs to a different phrase and is kept.
    if !set.copies.contains_key(&key)
        && set.legacy.as_ref().is_some_and(|legacy| unwrap_cek_recovery(&legacy.cek, seed32).is_ok())
    {
        set.legacy = None;
        set.taken.remove(UNKEYED);
    }
    if let Some(in_force) = in_force {
        set.keep_only(in_force);
    }
    set.taken.remove(&key);
    set.copies.insert(key, copy);
    write_recovery_set(base_dir, user_id, &set)
}

/// The two data roots, sealed under a phrase's seed and not signed.
fn sealed_copy_under(seed32: &[u8; 32], master_secret: &[u8; 32], cek: &[u8; 32]) -> Result<RecoveryBundle> {
    Ok(RecoveryBundle {
        master_secret: wrap_master_secret_recovery(seed32, master_secret)?,
        identity_key: None,
        cek: wrap_cek_recovery(seed32, cek, 0)?,
        made: None,
    })
}

fn write_recovery_set(base_dir: &std::path::Path, user_id: &str, set: &RecoveryBundleSet) -> Result<()> {
    let json = serde_json::to_string_pretty(set).context("serialise recovery bundle set")?;
    write_recovery_file(base_dir, user_id, &json)
}

/// Held by each writer of a recovery file from before it reads the file until its write is
/// done, so of two at once the second finds what the first wrote.
fn one_write_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// The one write of the recovery file: whole, through [`write_replacing`], so a stop at any
/// point leaves the file that stood before or the new one. Its caller holds
/// [`one_write_at_a_time`].
fn write_recovery_file(base_dir: &std::path::Path, user_id: &str, json: &str) -> Result<()> {
    let path = recovery_bundle_path(base_dir, user_id);
    if let Some(parent) = path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent).with_context(|| format!("create {parent:?}"))?;
    }
    write_replacing(&path, json.as_bytes())
}

/// A binding whose key carries the credential as its auth value is tied to
/// *that* credential: changing it means a new key, or the chip would refuse the
/// new one and count the refusal. So on a credential change a policied binding
/// is replaced — a fresh binding under the new credential, the old key
/// discarded — before the vault is re-sealed against it. A policy-less binding
/// is left alone. Rolls back the stored bytes if the new binding cannot be
/// written, so a failed change leaves the old one openable.
fn rebind_if_policied(rt: &dyn ProvisioningHost, user_id: &str, credential: &str) -> Result<()> {
    let Some(old) = stored_binding(rt, user_id)? else {
        return Ok(());
    };
    if !old.requires_credential() {
        return Ok(());
    }
    let path = binding_path(rt, user_id);
    let previous = std::fs::read(&path)?;
    let (_new, stored) = rt.create_binding(credential)?;
    if let Err(e) = std::fs::write(&path, &stored) {
        let _ = std::fs::write(&path, &previous);
        return Err(anyhow::Error::new(e).context("replacing the device binding"));
    }
    old.discard();
    Ok(())
}

/// The recovery bundle exactly as written — sealed, unparsed — for a node that
/// keeps it on the user's behalf without being able to open it (`RFC-0081`).
pub fn read_recovery_bundle_raw(
    base_dir: &std::path::Path,
    user_id: &str,
) -> Result<Option<String>> {
    let path = recovery_bundle_path(base_dir, user_id);
    match std::fs::read_to_string(&path) {
        Ok(json) => Ok(Some(json)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context(format!("read {path:?}"))),
    }
}

/// Keep the recovery bundle fetched with the log it goes with, each copy as it came, on a device
/// that recovers and held no log of the person. What a person's device delivers to a node comes in
/// by [`keep_delivered_recovery_copies`].
///
/// Parsed before it is written so that a node never stores something it would
/// later fail to serve as a bundle — but the parse checks *shape*, not contents:
/// the copies inside stay sealed, and this node holds nothing that opens them.
pub fn write_recovery_bundle_raw(
    base_dir: &std::path::Path,
    user_id: &str,
    json: &str,
) -> Result<()> {
    // Accept either the keyed set (current) or a legacy single bundle: both are valid shapes
    // it may be handed.
    let (copies, _) = RecoveryBundleSet::parse(json)?.by_words();
    let taken = copies.iter().filter(|(_, copy)| copy.made.is_none()).map(|(words, _)| words.clone()).collect();
    let _writing = one_write_at_a_time();
    write_recovery_set(base_dir, user_id, &RecoveryBundleSet::of(copies, taken))
}

/// Keep the recovery copies a person's device delivers, by this node's own log: what the node
/// holds after is every copy it had and every copy delivered, less each one filed under words
/// its log answers no claim by (`kel_verify::claimable_authorities`). The log is read here, under
/// the lock the write holds, so of two deliveries at once the second keeps by a log no older than
/// the first's, and what the first kept for words just added is not dropped by the second.
/// So no delivery drops a copy the log answers for, whatever the device that sent it holds,
/// and none brings back one the log does not. The un-keyed copy names no words and is kept.
///
/// **Where both hold a copy under one set of words, the one the log shows the identity signed
/// is kept** ([`RecoveryBundle::is_signed`]), and the one this node had where it shows that of
/// both or of neither. Of two that were signed either does: a recovery installs the same data
/// roots, so every copy of an identity's seals the same two. A change of those roots would have
/// to change this. The un-keyed copy is held to the same rule.
///
/// A log that answers nobody says nothing about which copies to keep, so with one, or with
/// none, the delivery is refused and the file is as it was.
pub fn keep_delivered_recovery_copies(
    base_dir: &std::path::Path,
    user_id: &str,
    json: &str,
) -> Result<()> {
    let delivered = RecoveryBundleSet::parse(json)?;
    let _writing = one_write_at_a_time();
    let log = crate::kel_store::load_chain(base_dir, user_id)
        .context("the key log held here does not read; the copies kept are as they were")?;
    let in_force = kotton_crypto::kel_verify::claimable_authorities(&log);
    anyhow::ensure!(!in_force.is_empty(), "the key log held here answers no recovery words; the copies kept are as they were");
    let (mut copies, mut taken) = load_recovery_set(base_dir, user_id)?.unwrap_or_default().by_words();
    for (words, copy) in delivered.by_words().0 {
        if copies.get(&words).is_some_and(|had| had.is_signed(&words, &log) || !copy.is_signed(&words, &log)) {
            continue;
        }
        if copy.made.is_none() {
            taken.insert(words.clone());
        } else {
            taken.remove(&words);
        }
        copies.insert(words, copy);
    }
    let mut set = RecoveryBundleSet::of(copies, taken);
    set.keep_only(&in_force);
    write_recovery_set(base_dir, user_id, &set)
}

/// Keep, on a person's computer, the recovery copies handed to it at its join or served by one of
/// their hosts: as [`keep_delivered_recovery_copies`], save that a copy this computer's log does
/// not show the identity signed is kept in no case. `offered` is `None` where none was: what is
/// held under words the log answers no longer is dropped all the same.
///
/// A log that answers nobody keeps nothing and drops nothing. The file is written only where what
/// it holds changes, so a pass that brings nothing writes nothing.
pub fn keep_checked_recovery_copies(base_dir: &std::path::Path, user_id: &str, offered: Option<&str>) -> Result<()> {
    let offered = offered.map(RecoveryBundleSet::parse).transpose()?.unwrap_or_default();
    let _writing = one_write_at_a_time();
    let log = crate::kel_store::load_chain(base_dir, user_id)
        .context("the key log held here does not read; the copies kept are as they were")?;
    let in_force = kotton_crypto::kel_verify::claimable_authorities(&log);
    if in_force.is_empty() {
        return Ok(());
    }
    let held = load_recovery_set(base_dir, user_id)?.unwrap_or_default();
    let before = serde_json::to_string(&held)?;
    let (mut copies, mut taken) = held.by_words();
    for (words, copy) in offered.by_words().0 {
        if copy.is_signed(&words, &log) && !copies.get(&words).is_some_and(|had| had.is_signed(&words, &log)) {
            taken.remove(&words);
            copies.insert(words, copy);
        }
    }
    let mut set = RecoveryBundleSet::of(copies, taken);
    set.keep_only(&in_force);
    if serde_json::to_string(&set)? == before {
        return Ok(());
    }
    write_recovery_set(base_dir, user_id, &set)
}

/// This device's recovery file, as it is handed to a node. Where `identity` is the key the
/// person's log names now, every unsigned copy held here that is not noted as taken is signed
/// first, at the log's latest event, and kept so: a copy held since before copies were signed is
/// signed once. A copy noted as taken from another holder is handed as it came
/// ([`RecoveryBundleSet::taken`]). `None` where there is no file.
///
/// Where the signed copies cannot be written here, they are handed as they stood.
pub fn own_copies_to_hand(
    base_dir: &std::path::Path,
    user_id: &str,
    identity: Option<&ed25519_dalek::SigningKey>,
) -> Result<Option<String>> {
    let _writing = one_write_at_a_time();
    let Some(mut set) = load_recovery_set(base_dir, user_id)? else { return Ok(None) };
    if let Some(identity) = identity {
        match signed_where_made(base_dir, user_id, identity) {
            Ok(Some(signed)) => set = signed,
            Ok(None) => {}
            Err(e) => tracing::warn!("the recovery copies made here are handed as they stood, not signed: {e:#}"),
        }
    }
    set.taken.clear();
    serde_json::to_string_pretty(&set).context("serialise recovery bundle set").map(Some)
}

/// The recovery file with each copy made here signed, written; `None` where none was to sign.
/// Its caller holds [`one_write_at_a_time`].
fn signed_where_made(
    base_dir: &std::path::Path,
    user_id: &str,
    identity: &ed25519_dalek::SigningKey,
) -> Result<Option<RecoveryBundleSet>> {
    let (copies, taken) = load_recovery_set(base_dir, user_id)?.unwrap_or_default().by_words();
    let to_sign = |words: &String, copy: &RecoveryBundle| copy.made.is_none() && !taken.contains(words);
    if !copies.iter().any(|(words, copy)| to_sign(words, copy)) {
        return Ok(None);
    }
    let log = crate::kel_store::load_chain(base_dir, user_id)?;
    let now = kotton_crypto::kel_verify::resolve_current_key(&log, &kotton_crypto::kel_verify::LocalArbiter, false);
    let holds_it = now.is_ok_and(|key| key.as_bytes() == &identity.verifying_key().to_bytes());
    let Some(event) = log.last().filter(|_| holds_it) else { return Ok(None) };
    let made = MadeAt { identity, event };
    let copies = copies
        .into_iter()
        .map(|(words, copy)| {
            let copy = if to_sign(&words, &copy) { copy.signed(&words, &made)? } else { copy };
            Ok((words, copy))
        })
        .collect::<Result<_>>()?;
    let set = RecoveryBundleSet::of(copies, taken);
    write_recovery_set(base_dir, user_id, &set)?;
    Ok(Some(set))
}

/// What a move hands a node of the person's recovery copies ([`recovery_copies_to_hand`]).
#[derive(Debug, PartialEq, Eq)]
pub enum ToHand {
    /// There is none, or the log answers nobody, so that a node would keep none
    /// ([`keep_delivered_recovery_copies`]).
    Nothing,
    /// A recovery file.
    Copies(String),
    /// Nothing: for some set of words the only copy is the other holder's, and the log does not
    /// show that the identity signed it.
    OnlyUnchecked,
}

/// The recovery copies a person's device hands a node: of `mine`, its own recovery file, and
/// `theirs`, the one the node it leaves serves, a copy for each set of words `log` answers claims
/// by, and the un-keyed one. Of theirs, only those `log` shows the identity signed
/// ([`RecoveryBundle::is_signed`]), which go before one of this device's it does not show that
/// of; otherwise this device's goes.
///
/// An un-keyed copy of theirs that is unchecked is left where it is, and nothing is refused for
/// it, where this device keeps copies of its own: a device that keeps any kept the un-keyed one
/// until it was sealed again under its words.
pub fn recovery_copies_to_hand(mine: Option<&str>, theirs: Option<&str>, log: &[kotton_wire::kel::KelEvent]) -> Result<ToHand> {
    let Between { mine, theirs, only_unchecked } = between(mine, theirs, log)?;
    if only_unchecked {
        return Ok(ToHand::OnlyUnchecked);
    }
    let mut copies = mine;
    for (words, copy) in theirs {
        if !copies.get(&words).is_some_and(|own| own.is_signed(&words, log)) {
            copies.insert(words, copy);
        }
    }
    if copies.is_empty() {
        return Ok(ToHand::Nothing);
    }
    let set = RecoveryBundleSet::of(copies, Default::default());
    serde_json::to_string_pretty(&set).context("serialise recovery bundle set").map(ToHand::Copies)
}

/// The copies two holders keep that a move may hand on, each under words the log answers.
struct Between {
    mine: Copies,
    theirs: Copies,
    /// The other holder alone has a copy under some words, and it is not checked.
    only_unchecked: bool,
}

fn between(mine: Option<&str>, theirs: Option<&str>, log: &[kotton_wire::kel::KelEvent]) -> Result<Between> {
    let in_force = kotton_crypto::kel_verify::claimable_authorities(log);
    let read = |json: Option<&str>| -> Result<Copies> {
        let mut set = json.map(RecoveryBundleSet::parse).transpose()?.unwrap_or_default();
        set.keep_only(&in_force);
        Ok(if in_force.is_empty() { Copies::new() } else { set.by_words().0 })
    };
    let (mine, theirs) = (read(mine)?, read(theirs)?);
    let (theirs, unchecked): (Copies, Copies) = theirs.into_iter().partition(|(words, copy)| copy.is_signed(words, log));
    let only_unchecked = unchecked.keys().any(|words| if words == UNKEYED { mine.is_empty() } else { !mine.contains_key(words) });
    Ok(Between { mine, theirs, only_unchecked })
}

/// Whether `served`, a node's recovery file, holds a copy for each that [`recovery_copies_to_hand`]
/// gives of the same `mine`, `theirs` and `log`, equal in every byte to one of the two holders'.
/// One of them, and not the one handed: a node that had a signed copy under those words keeps its
/// own ([`keep_delivered_recovery_copies`]), which a holder may have been handed too.
pub fn serves_every_copy(served: &str, mine: Option<&str>, theirs: Option<&str>, log: &[kotton_wire::kel::KelEvent]) -> Result<bool> {
    let Between { mine, theirs, .. } = between(mine, theirs, log)?;
    let served = RecoveryBundleSet::parse(served)?.by_words().0;
    let text = |copies: &Copies, words: &String| copies.get(words).map(serde_json::to_string).transpose();
    for words in mine.keys().chain(theirs.keys()) {
        let got = text(&served, words)?;
        if got.is_none() || (got != text(&mine, words)? && got != text(&theirs, words)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// How many sets of recovery words `log` lets the person back in with, and of how many of those
/// `file`, a recovery file, holds the copy. A copy stays under a set's first key after a recovery
/// with it, so one under any key that set has had counts. The un-keyed copy names no words, and is
/// counted for none.
pub fn words_with_a_copy(file: Option<&str>, log: &[kotton_wire::kel::KelEvent]) -> Result<(usize, usize)> {
    let copies = file.map(RecoveryBundleSet::parse).transpose()?.unwrap_or_default().by_words().0;
    let sets = kotton_crypto::kel_verify::phrases_standing(log);
    let with = sets.iter().filter(|keys| keys.iter().any(|key| copies.contains_key(&hex::encode(key)))).count();
    Ok((sets.len(), with))
}

/// Read and unseal the recovery bundle with the mnemonic seed, if present.
///
/// Returns [`DataRoots`] rather than a pair of `[u8; 32]`s: two same-typed arrays
/// in a tuple is a shape where transposing them is a valid program. The identity
/// key is not returned even from a bundle that carries one (see
/// [`RecoveryBundle::identity_key`]).
pub fn read_recovery_bundle(
    base_dir: &std::path::Path,
    user_id: &str,
    seed32: &[u8; 32],
) -> Result<Option<DataRoots>> {
    let path = recovery_bundle_path(base_dir, user_id);
    let json = match std::fs::read_to_string(&path) {
        Ok(j) => j,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("read {path:?}"))),
    };
    open_recovery_bundle(&json, seed32)
}

/// [`read_recovery_bundle`], over the text of a recovery file in hand: what a node served,
/// before it is written here.
pub fn open_recovery_bundle(json: &str, seed32: &[u8; 32]) -> Result<Option<DataRoots>> {
    // The keyed set first: find the copy filed under this phrase's reserve pubkey.
    if let Ok(set) = serde_json::from_str::<RecoveryBundleSet>(json) {
        let key = authority_key_hex(seed32);
        if let Some(bundle) = set.copies.get(&key) {
            return Ok(Some(open_bundle(bundle, seed32)?));
        }
        // Fall back to the un-keyed legacy copy: it opens only under the one
        // phrase that sealed it, so a successful unseal is proof it is this one.
        if let Some(legacy) = &set.legacy {
            if let Ok(roots) = open_bundle(legacy, seed32) {
                return Ok(Some(roots));
            }
        }
        // A committed phrase with no copy of its own: the KEL proves it an
        // authority, but the sealed half cannot open the data for it. Reported by
        // the caller as exactly that, rather than silently returning someone
        // else's roots.
        return Ok(None);
    }
    // A fully legacy file: a single bundle, no envelope.
    let bundle: RecoveryBundle = serde_json::from_str(json).context("parse recovery bundle")?;
    Ok(Some(open_bundle(&bundle, seed32)?))
}

/// Unseal one sealed copy into its two data roots.
fn open_bundle(bundle: &RecoveryBundle, seed32: &[u8; 32]) -> Result<DataRoots> {
    Ok(DataRoots {
        master_secret: unwrap_master_secret_recovery(&bundle.master_secret, seed32)?,
        cek: unwrap_cek_recovery(&bundle.cek, seed32)?,
    })
}

/// Read the three operational roots as memory custody holds them (e.g. to seal
/// the vault), with the person's device key where it is held: read as
/// [`read_device_key`] reads it. Private to provisioning, which seals what it
/// answers: it answers the device key.
fn load_operational_roots(rt: &dyn ProvisioningHost, user_id: &str) -> Result<(OperationalRoots, Option<DeviceKey>)> {
    let secrets = rt.secrets();
    let get = |label: String| -> Result<[u8; 32]> {
        let hex = secrets
            .get_secret(&label)
            .context("secrets store read failed")?
            .ok_or_else(|| anyhow!("missing key '{label}'; log in first"))?;
        hex::decode(&hex)
            .ok()
            .and_then(|b| b.get(..32).and_then(|s| s.try_into().ok()))
            .ok_or_else(|| anyhow!("the entry held under '{label}' is not 32 bytes"))
    };
    Ok((
        OperationalRoots {
            master_secret: get(kdf_labels::master_secret_keychain_key(user_id))?,
            identity_key: get(kdf_labels::identity_signing_key(user_id))?,
            cek: get(kdf_labels::operational_cek(user_id))?,
        },
        read_device_key(rt, user_id)?.map(|held| held.key),
    ))
}

// ── A person's device key ─────────────────────────────────────────────────────
//
// One person's Ed25519 key on this device, a root under the label
// [`device_key_label`] makes. Custody reads, takes and removes it through three
// calls of its own, which the host forwards
// ([`ProvisioningHost::read_device_key_root`],
// [`ProvisioningHost::take_device_key_from_copy`],
// [`ProvisioningHost::remove_device_key_root`]) when it is handed a token only
// this module makes: the read's own ([`ReadFromProvisioning`]), and the other
// two's ([`FromProvisioning`]), which the read's does not stand in for. Its
// general calls answer nothing for
// the label and refuse a write, a delete or a take of it. Custody answers
// the entry as a `DeviceKeyRoot`, which gives nothing away: it is asked whether
// it holds a value, or opened once, in [`read_device_key_under`] alone. It is
// the fourth entry of the person's sealed copy here (their `VAULT_FILE`), taken
// into memory custody from the copy as the other roots are, and read from there
// alone, with the time custody stops holding it. Where nothing of the person's
// is unlocked it is nowhere but in the copy, and a person with no copy has none.
// It is in no recovery copy.

/// What a host's take and removal of a person's device key are handed:
/// the proof that the call is made from this module. It has no size and no public constructor,
/// and is not `Clone`, `Copy` or `Default`; it is made by a function private to this module,
/// handed by reference to the host's call and to nothing else, and a host does nothing with
/// it. No other module of `core/identity` and no other crate can make one, so none can call
/// [`ProvisioningHost::take_device_key_from_copy`] or
/// [`ProvisioningHost::remove_device_key_root`] through a host. The read takes a token of its
/// own ([`ReadFromProvisioning`]), which these two do not accept.
///
/// # a_host_outside_provisioning_cannot_make_the_token
///
/// ```compile_fail
/// // Its maker is private to provisioning.
/// let _token: kotton_identity::provisioning::FromProvisioning = kotton_identity::provisioning::from_provisioning();
/// ```
///
/// ```compile_fail
/// // And its one field is private.
/// let _token = kotton_identity::provisioning::FromProvisioning { _made_here: () };
/// ```
pub struct FromProvisioning {
    _made_here: (),
}

/// The token of [`FromProvisioning`], made here and nowhere else.
fn from_provisioning() -> FromProvisioning {
    FromProvisioning { _made_here: () }
}

/// What a host's read of a person's device key is handed
/// ([`ProvisioningHost::read_device_key_root`]), and what [`read_device_key_under`] hands the
/// read it is given ([`RootRead`]): made, as [`FromProvisioning`] is, by a function private to
/// this module, with no public constructor and none of `Clone`, `Copy` or `Default`. A read
/// handed one can read the entry and do nothing else with it: the take and the removal take
/// [`FromProvisioning`], which this is not.
///
/// # the_reads_token_opens_the_read_alone
///
/// ```no_run
/// use kotton_identity::{host::ProvisioningHost, provisioning::ReadFromProvisioning};
/// // The read takes it.
/// fn read(rt: &dyn ProvisioningHost, token: &ReadFromProvisioning) {
///     let _ = rt.read_device_key_root("x", token);
/// }
/// ```
///
/// ```compile_fail
/// use kotton_identity::{host::ProvisioningHost, provisioning::ReadFromProvisioning};
/// // The take from a sealed copy does not.
/// fn take(rt: &dyn ProvisioningHost, token: &ReadFromProvisioning) {
///     let _ = rt.take_device_key_from_copy("x", "y", token);
/// }
/// ```
///
/// ```compile_fail
/// use kotton_identity::{host::ProvisioningHost, provisioning::ReadFromProvisioning};
/// // Nor does the removal.
/// fn remove(rt: &dyn ProvisioningHost, token: &ReadFromProvisioning) {
///     let _ = rt.remove_device_key_root("x", token);
/// }
/// ```
///
/// ```compile_fail
/// // Nor can a crate outside make one.
/// let _token = kotton_identity::provisioning::ReadFromProvisioning { _made_here: () };
/// ```
pub struct ReadFromProvisioning {
    _made_here: (),
}

/// The token of [`ReadFromProvisioning`], made here and nowhere else.
fn read_from_provisioning() -> ReadFromProvisioning {
    ReadFromProvisioning { _made_here: () }
}

/// The entry name of `user_id`'s device key on this device (lowercase-hex 32-byte Ed25519
/// seed): the key that person's standing on this device answers and dials under, and no other
/// person's.
///
/// A root, owned by that person in custody ([`kdf_labels::is_operational_root`],
/// [`kdf_labels::root_owner`] by its first segment), and the one label custody's own calls for
/// the key take ([`kdf_labels::device_key_owner`]): it is the fourth entry of their sealed
/// copy on the device, and is read from memory custody alone. It is in no recovery copy, and it
/// is removed with the person's other secrets by its own removal ([`remove_device_key`]), which
/// the general delete refuses. Not the machine's own key
/// ([`kdf_labels::device_operational_key`]), whose first segment differs.
///
/// Made here and in no other crate, and not public: the label stays with the key, so the
/// three crates that may name the key are the only ones that can name its label to custody,
/// whose general calls answer nothing for it, and a person's device key is read through
/// [`read_device_key`] alone.
fn device_key_label(user_id: &str) -> String {
    format!("kotton:device_key:{user_id}")
}

/// Seal `user_id`'s copy under `pin` around the three roots given and write it as their live
/// copy, with the device key custody holds of theirs as its fourth entry where it holds one,
/// through the one seal every copy takes: so it is in the form every copy is, under the copy
/// secret the live copy names, and held to its rule that a copy sealing a device key is never
/// replaced by one that seals none. For cases that need a copy other than the one the
/// person's roots make, such as one behind their key log.
#[cfg(any(test, feature = "test-support"))]
pub fn seal_copy_for_cases(rt: &dyn ProvisioningHost, user_id: &str, pin: &str, roots: &ThreeRoots) -> Result<()> {
    let roots = OperationalRoots { master_secret: roots.master_secret, identity_key: roots.identity_key, cek: roots.cek };
    let device_key = read_device_key(rt, user_id)?.map(|held| held.key);
    let written = write_sealed(rt, user_id, pin, &roots, device_key.as_ref(), VAULT_FILE);
    drop(roots);
    written
}

/// Let go of `user_id`'s device key on this device, and of nothing else custody holds of them:
/// a person whose unlock stays open and whose key no longer reads, as a take that leaves none
/// held leaves them. For cases: [`remove_device_key`].
#[cfg(any(test, feature = "test-support"))]
pub fn forget_device_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    remove_device_key(rt, user_id)
}

/// Remove `user_id`'s device key from memory custody, through custody's own removal of it
/// ([`ProvisioningHost::remove_device_key_root`]): the entry's one removal, which custody's
/// general delete refuses.
pub fn remove_device_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    rt.remove_device_key_root(&device_key_label(user_id), &from_provisioning())
        .map_err(|e| anyhow!("could not remove the device key of '{user_id}': {e}"))
}

/// A new device key for a person, from the system's randomness. Nothing else of
/// the person's is used to make it, so it is none of their other roots.
pub fn make_device_key() -> DeviceKey {
    DeviceKey::generate()
}

/// Hold `key` as `user_id`'s device key in memory custody, under their window or the default
/// where none is open, as a sealed copy that seals it would leave it. For cases that need a
/// person whose key is held and no copy: a shipped build takes the key from a copy
/// ([`hold_device_key_from_copy`]) or holds it until one is written ([`hold_until_sealed`]).
#[cfg(any(test, feature = "test-support"))]
pub fn hold_device_key_for_cases(rt: &dyn ProvisioningHost, user_id: &str, key: &DeviceKey) -> Result<()> {
    let hex_key = zeroize::Zeroizing::new(hex::encode(key.signing_key().to_bytes()));
    rt.take_device_key_from_copy(&device_key_label(user_id), &hex_key, &from_provisioning())
        .map_err(|e| anyhow!("could not hold the device key for '{user_id}': {e}"))
}

/// `user_id`'s device key, and when it stops being readable, through custody's
/// one read of it ([`ProvisioningHost::read_device_key_root`]).
///
/// A key memory custody holds is answered with the time custody gave with it ([`Held::until`]),
/// whether or not the person has a sealed copy on this device; where memory holds none, `None`.
///
/// The one function that answers a person's device key to a caller of a host, as
/// [`Held`]. It makes the read [`read_device_key_under`] makes, which is the one that makes
/// the key's type from what custody keeps; the two are the only functions of the three crates
/// that answer the key read, and both are names `cargo xtask key-reach-check` guards. Bytes
/// that are not a 32-byte key, and a store that cannot answer, are errors, never "no key".
pub fn read_device_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<Option<Held>> {
    read_device_key_under(user_id, &|label, token| rt.read_device_key_root(label, token))
}

/// Custody's read of one root: what it holds under a label, with the time it is held until,
/// as [`ProvisioningHost::read_device_key_root`] answers it, handed the read's token
/// ([`ReadFromProvisioning`]), which reaches that read and neither the take nor the removal.
pub type RootRead<'a> = dyn Fn(&str, &ReadFromProvisioning) -> Result<Option<DeviceKeyRoot>> + 'a;

/// [`read_device_key`], for a holder of custody's one read of the key that is not a whole
/// [`ProvisioningHost`]: `read_root` is [`ProvisioningHost::read_device_key_root`] exactly.
/// The same read, in the same one place. `read_root` is handed the read's token, which the
/// host's read takes and its take and removal do not: what it is lent reads, and does nothing
/// else.
///
/// The one place a `DeviceKeyRoot` is opened (`DeviceKeyRoot::open_device_key_root`): the
/// text it holds becomes the key's type here and nowhere else.
pub fn read_device_key_under(user_id: &str, read_root: &RootRead<'_>) -> Result<Option<Held>> {
    let label = device_key_label(user_id);
    let Some(root) = read_root(&label, &read_from_provisioning())
        .map_err(|e| anyhow!("could not read {label} from custody: {e}"))?
    else {
        return Ok(None);
    };
    let (text, until) = root.open_device_key_root();
    let bytes = zeroize::Zeroizing::new(
        hex::decode(text.trim()).map_err(|_| anyhow!("{label} is not a 32-byte key"))?,
    );
    let key: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("{label} is not a 32-byte key"))?,
    );
    Ok(Some(Held { key: DeviceKey::from_bytes(&key), until }))
}

/// Delete every entry custody keeps under a label of `user_id`'s (best-effort). Kept in one
/// place so a new secret can't be added without also being purged on removal —
/// the "remove leaves no trace" invariant. Does NOT touch device-level or
/// per-app secrets (not user-scoped).
///
/// Not the person's device key, which custody's general delete refuses: it is
/// removed by its own call, [`remove_device_key`], which a person's removal
/// makes beside this list.
pub fn delete_all_user_secrets(secrets: &dyn kotton_sys::secret::SecretsStore, user_id: &str) {
    for label in [
        kdf_labels::seed32_keychain_key(user_id),
        kdf_labels::identity_signing_key(user_id),
        kdf_labels::master_secret_keychain_key(user_id),
        kdf_labels::operational_cek(user_id),
        kdf_labels::operational_cek_epoch(user_id),
        kdf_labels::user_records_db(user_id),
    ] {
        let _ = secrets.delete_secret(&label);
    }
}

/// How many recovery authorities this device holds a sealed copy for.
///
/// `0` is the answer that matters: it means no phrase was ever set up here, so
/// this identity does not survive the base directory going. That sentence is the
/// whole reason `kotton device reset` lists before it asks
/// (`TASK-a-device-has-no-verb-to-start-fresh`).
///
/// Reads the file and nothing else — no key, no daemon, no session — because the
/// count is a property of the *set*, not of what any phrase can open. A person
/// whose install is too broken to start is exactly the person asking, and a
/// listing that needed the daemon would be absent when it is needed.
///
/// A legacy un-keyed bundle counts as one: its authority is unrecorded, not
/// missing. An unreadable or malformed file counts as `0` — it cannot be
/// *relied* on, which is the question being asked.
pub fn recovery_authority_count(base_dir: &std::path::Path, user_id: &str) -> usize {
    let Ok(Some(set)) = load_recovery_set(base_dir, user_id) else {
        return 0;
    };
    set.copies.len() + usize::from(set.legacy.is_some())
}

/// Whether `user_dir` holds a PIN vault — the one place that decides.
/// Whether this user has a PIN vault on disk.
///
/// `pub(crate)` since 2026-08-21: `device/users.rs` now calls `identity` and
/// `crypto` directly and needs this to compute their `pin_set` argument.
/// Shared rather than re-derived because two readers naming `vault.json`
/// independently is a bug this file has already had once.
pub fn pin_is_set(user_dir: &Path) -> bool {
    user_dir.join(VAULT_FILE).exists()
}

pub fn binding_path(rt: &dyn ProvisioningHost, user_id: &str) -> PathBuf {
    rt.base_dir()
        .join("users")
        .join(user_id)
        .join(BINDING_FILE)
}

/// This user's vault-binding secret, if they have bound this device.
///
/// **The presence of the file is the opt-in.** Binding is not inferred from the
/// hardware being available, because it changes the recovery story — clearing
/// the TPM or moving the disk then leaves only the recovery phrase — and that is
/// a choice a person makes, not a consequence of buying a machine with a chip in
/// it (RFC-0053: hardware sealing is "never required").
///
/// Seal and open both route through here, so the two can never disagree about
/// whether a binding applies.
/// The stored binding for `user_id`, if the vault is bound to hardware.
fn stored_binding(rt: &dyn ProvisioningHost, user_id: &str) -> Result<Option<Box<dyn DeviceBinding>>> {
    let path = binding_path(rt, user_id);
    if !path.exists() {
        return Ok(None);
    }
    let stored = std::fs::read(&path)
        .with_context(|| format!("failed to read the device binding at {path:?}"))?;
    Ok(Some(rt.binding_from_stored(stored)))
}

/// What limits guessing on `user_id`'s vault: what their hardware binding
/// answers, or nothing where there is none. Readable without the credential —
/// the stored form says whether the key carries a policy — so the daemon can
/// choose the credential bar before anyone types (DEC-0046,
/// TASK-the-enclave-does-not-count-attempts).
pub fn attempt_limiting_for_user(rt: &dyn ProvisioningHost, user_id: &str) -> AttemptLimiting {
    match stored_binding(rt, user_id) {
        Ok(Some(b)) => attempt_limiting_for(Some(b.as_ref())),
        _ => AttemptLimiting::None,
    }
}

/// This device's binding for `user_dir`'s routing half, minting one on first
/// use where the platform has hardware for it.
///
/// **On by default, and that is the difference from the vault's binding.**
/// Binding the vault is a choice because it changes what recovery means; this
/// binds a cache, so the worst a cleared TPM does is cost a rebuild at the next
/// unlock. So there is no opt-in to read and no flag to set: a device that can
/// hold a key holds one.
///
/// **No auth policy**, through [`kotton_secret::PlatformBinding::create`]
/// rather than `create_with_credential`. The file this protects is read by a
/// daemon that has booted and has not been unlocked; a key the chip will not
/// use without a credential could not be read then, which is the only time it
/// matters.
///
/// `None` on a machine with no hardware backing — every Linux machine today — and
/// on any failure, because a cache whose key could not be made is a cache
/// written in the clear and saying so, not a person locked out of their roots.
/// A stored binding the hardware will no longer honour is **replaced**: that is
/// the cleared-TPM case, and a fresh key here plus a rebuilt routing half is
/// the whole of the repair.
pub fn routing_binding(user_dir: &Path) -> Option<Box<dyn DeviceBinding>> {
    let path = user_dir.join(ROUTING_BINDING_FILE);
    if let Ok(stored) = std::fs::read(&path) {
        let binding = kotton_secret::PlatformBinding::from_sealed(stored);
        match binding.binding_secret(None) {
            Ok(_) => return Some(Box::new(binding)),
            Err(e) => tracing::warn!(
                error = %e,
                path = %path.display(),
                "identity: this device's hardware no longer reproduces the binding the \
                 roots index's routing half was sealed under — minting a new one, which \
                 costs one rebuild of that half"
            ),
        }
    }
    if !kotton_secret::PlatformBinding::is_available() {
        return None;
    }
    match kotton_secret::PlatformBinding::create() {
        Ok((binding, stored)) => match std::fs::write(&path, &stored) {
            Ok(()) => Some(Box::new(binding)),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    path = %path.display(),
                    "identity: a device binding for the roots index's routing half was \
                     made and could not be stored; the half stays in the clear"
                );
                None
            }
        },
        Err(e) => {
            tracing::warn!(
                error = %e,
                "identity: this device reports hardware key storage and would not make a \
                 binding for the roots index's routing half; the half stays in the clear"
            );
            None
        }
    }
}

/// The binding secret for `user_id`, opened with `credential` where the
/// binding's key carries a policy that needs it.
pub fn device_binding_secret(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    credential: Option<&str>,
) -> Result<Option<[u8; 32]>> {
    let Some(binding) = stored_binding(rt, user_id)? else {
        return Ok(None);
    };
    let secret = binding
        .binding_secret(credential)
        .map_err(|e| {
            anyhow!(
                "this identity is bound to this device's hardware, and that hardware could \
                 not supply the binding secret ({e}). If the TPM was cleared or the disk \
                 moved, recover with your recovery phrase."
            )
        })?;
    Ok(Some(secret))
}

/// Bind this user's vault to this device's hardware (RFC-0053 step 8).
///
/// Requires the user's daily credential, because the vault must be re-sealed
/// under a key that now mixes in the binding — there is no way to add a binding
/// to a sealed vault without opening it.
///
/// **Ordering and rollback.** The binding file is written first, then the vault
/// is re-sealed against it. If the re-seal fails, the file is removed again: a
/// binding file beside an unbound vault is a state where every later unlock is
/// refused ("this vault predates device binding"), which would look like data
/// loss to the user. The reverse order is worse — a vault sealed against a
/// binding whose ciphertext was never persisted is genuinely unopenable.
pub async fn bind_device(rt: &dyn ProvisioningHost, user_id: &str, credential: &str) -> Result<()> {
    if !rt.binding_available() {
        anyhow::bail!(
            "this machine has no usable hardware-backed key store, so there is nothing to \
             bind to — your vault is still protected by your passphrase"
        );
    }
    let path = binding_path(rt, user_id);
    if path.exists() {
        anyhow::bail!("'{user_id}' is already bound to this device");
    }
    if !pin_is_set(&rt.base_dir().join("users").join(user_id)) {
        anyhow::bail!(
            "set a passphrase for '{user_id}' first — binding protects the vault, and there \
             is no vault until a credential seals one"
        );
    }

    // With an auth policy where the platform can put one: the credential is
    // then the key's auth value too, so the chip checks and counts it
    // (TASK-the-enclave-does-not-count-attempts).
    let (_binding, stored) = rt.create_binding(credential)?;
    std::fs::write(&path, &stored)
        .with_context(|| format!("failed to write the device binding to {path:?}"))?;

    // Re-seal under the credential: the seal now finds the binding file and
    // produces a v2 vault. Not `set_user_pin`, which would take the binding
    // just created for a stale one and replace it — the counting double
    // caught exactly that, and on a chip it is a key made and deleted per bind.
    if let Err(e) = seal_and_hold(rt, user_id, credential) {
        let _ = std::fs::remove_file(&path);
        return Err(e.context(
            "binding was rolled back because the vault could not be re-sealed against it",
        ));
    }
    Ok(())
}

/// Seal the user's operational roots under a PIN and write [`VAULT_FILE`].
///
/// The roots must be held: by a create or a recovery that is sealing them for the
/// first time ([`hold_until_sealed`]), or by the person's unlock.
///
/// The copy is what `unlock_with_pin` opens on a cold start.
pub async fn set_user_pin(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    rebind_if_policied(rt, user_id, pin)?;
    seal_and_hold(rt, user_id, pin)
}

/// Seal the vault under `pin` against whatever binding is stored, write it, and
/// hold what it seals in memory custody.
///
/// The roots taken into memory are the ones in hand, which are the ones the copy
/// just written seals ([`take_roots_from_copy`]). Where a copy stood before this
/// seal (a change of credential, a bind) and is behind the key log, or the log
/// cannot be read, a line at `warn` says what brings the copy up to date
/// ([`copy_behind_the_key_log`]).
///
/// Last, the device key the copy seals, where it seals one, is taken into
/// memory, as an unlock takes it ([`hold_device_key_from_copy`]): a create, a
/// credential set, a binding and a recovery each seal here, so each holds the
/// key it sealed.
fn seal_and_hold(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    if seals_listed(rt, user_id)? {
        return seal_listed_and_hold(rt, user_id, pin, &load_copy_entries(rt, user_id)?);
    }
    let a_copy_stood = pin_is_set(&rt.base_dir().join("users").join(user_id));
    let (roots, device_key) = seal_and_write(rt, user_id, pin)?;

    // The copy is on disk before memory is told it seals these roots: taking
    // before the write would leave the roots in memory only, and a restart would
    // be data loss rather than a re-lock.
    take_roots_from_copy(rt, user_id, &roots)?;
    if a_copy_stood {
        warn_if_behind_the_key_log(rt, user_id, Some(&roots.identity_key));
    }
    hold_device_key_from_copy(rt, user_id, device_key.as_ref());
    drop(roots);
    Ok(())
}

/// Write the sealed vault, and take nothing into memory: [`seal_and_hold`]'s write alone.
#[cfg(test)]
fn seal_vault_under(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    // Seal the three operational roots under U = Argon2id(PIN) into the at-rest
    // vault. `seed32` is never involved (RFC-0039).
    if seals_listed(rt, user_id)? {
        return write_sealed_listed(rt, user_id, pin, &load_copy_entries(rt, user_id)?, VAULT_FILE).map(drop);
    }
    seal_and_write(rt, user_id, pin).map(|(roots, _)| drop(roots))
}

/// Write a copy of the three roots, answering them and the device key it seals.
fn seal_and_write(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<(OperationalRoots, Option<DeviceKey>)> {
    let (roots, device_key) = load_operational_roots(rt, user_id)?;
    write_sealed(rt, user_id, pin, &roots, device_key.as_ref(), VAULT_FILE)?;
    Ok((roots, device_key))
}

/// Seal `roots` under `pin` against the stored binding, with `device_key` as the
/// copy's fourth entry where it is given, and write them to `file` under the
/// user's directory, through [`write_replacing`]. Every copy of version 1, 2, 5
/// or 6 this device writes is sealed here: a create's, a credential set's, a
/// recovery's, a binding's and a rotation's staged one. A copy in the listed form
/// is sealed by [`write_sealed_listed`], under the same two rules.
///
/// **The fourth entry is sealed under the entry wrap and the person's copy
/// secret.** `core/crypto` hands the copy's entry wrap to the seal of the entry
/// here, which derives the entry's key from it and the copy secret and seals the
/// device key under it; the copy then carries the secret's identifier. The
/// secret is the one the live [`VAULT_FILE`] names only where the live copy's
/// device key opens under it and the credential in hand, and no other person's
/// copy on this device names it ([`copy_secret_to_keep`]); otherwise a new secret
/// is made from the system's randomness under a new identifier and kept before
/// the copy sealed under it is written. So a seal under the credential the live
/// copy opens under (a binding, a rotation's stage, a second seal) keeps the
/// secret, and a change of credential makes a new one; the one no copy names is
/// removed at the next start ([`sweep_copy_secrets`]). A secret made for a copy that is
/// then not written is removed again here. A secret is never replaced.
///
/// **A copy's list only grows.** The rule is held here, at the write, and not
/// at the rename: what the copy would seal is compared with what the live
/// [`VAULT_FILE`] seals, whichever file this writes, and a copy that would drop
/// an entry the live copy holds is not written. A copy that seals a device key is
/// never replaced by one that does not, in its own words; so a staged version 1
/// or 2 is never written beside a live version 5, 6, 7 or 8, and the rename that
/// later puts a staged copy in place ([`commit_staged_vault`],
/// [`settle_staged_vault`]) has only a copy that kept every entry to rename. A
/// removal of the person and a recovery remove the copy first.
fn write_sealed(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    roots: &OperationalRoots,
    device_key: Option<&DeviceKey>,
    file: &str,
) -> Result<()> {
    let binding = device_binding_secret(rt, user_id, Some(pin))?;
    let dir = rt.base_dir().join("users").join(user_id);
    let live = read_copy(&dir.join(VAULT_FILE))?;
    let mut labels: Vec<String> = ["master_secret", "identity_key", "cek"].map(String::from).to_vec();
    if device_key.is_some() {
        labels.push("device_key".into());
    }
    list_only_grows(user_id, live.as_ref(), &labels)?;
    let made = std::cell::RefCell::new(None);
    let vault = match device_key {
        Some(key) => {
            let keep = copy_secret_to_keep(rt, user_id, pin, binding.as_ref(), live.as_ref())?;
            let seal = |wrap: &EntryWrap| {
                let sealed = seal_device_key_entry(rt, key, wrap, keep.as_ref())?;
                if keep.is_none() {
                    *made.borrow_mut() = Some(copy_secret_label(&sealed.copy_secret_id));
                }
                Ok(sealed)
            };
            seal_vault(pin, roots, binding.as_ref(), Some(&seal))
        }
        None => seal_vault(pin, roots, binding.as_ref(), None),
    };
    let written = vault
        .context("vault sealing failed")
        .and_then(|vault| serde_json::to_string_pretty(&vault).context("failed to serialise vault"))
        .and_then(|json| write_replacing(&dir.join(file), json.as_bytes()));
    if let (Err(_), Some(label)) = (&written, made.into_inner()) {
        remove_a_secret_no_copy_names(rt, user_id, &label);
    }
    written
}

/// Remove the copy secret under `label`, made for a copy that was then not written, so no
/// copy names it. One the device's store will not remove is logged, and the next start
/// removes it ([`sweep_copy_secrets`]).
fn remove_a_secret_no_copy_names(rt: &dyn ProvisioningHost, user_id: &str, label: &str) {
    if rt.remove_copy_secret(label, &from_provisioning()).is_err() {
        tracing::warn!(user_id = %user_id, "the device's store would not remove a copy secret no copy names; the next start removes it");
    }
}

/// Refuse a copy whose entries, `labels`, would drop one the live copy holds:
/// the device key in the words a person has been told since a copy first sealed
/// one, and any other entry by name.
fn list_only_grows(user_id: &str, live: Option<&AtRestVault>, labels: &[String]) -> Result<()> {
    let Some(live) = live else {
        return Ok(());
    };
    if live.seals_a_device_key() && !labels.iter().any(|l| l == "device_key") {
        anyhow::bail!(
            "the vault of '{user_id}' seals a device key and this copy would not, so it is \
             not written: the key is not held now. Unlock first; where this device cannot open \
             it, recover with your recovery phrase or join from another of your devices"
        );
    }
    let dropped: Vec<String> = live.entry_labels().into_iter().filter(|l| !labels.contains(l)).collect();
    if !dropped.is_empty() {
        anyhow::bail!(
            "the vault of '{user_id}' seals {} and this copy would not, so it is not written: a copy \
             of the keys only ever gains entries. Unlock first, so they are held, and seal again",
            dropped.join(", ")
        );
    }
    Ok(())
}

/// The copy secret a seal keeps, where it keeps the live copy's: its identifier
/// and its bytes, read from the device's store once. Answered only where the live
/// copy seals a device key, that key opens under `pin` (with the live copy's
/// binding where it is bound) and the secret its identifier names, and no other
/// person's copy on this device names the identifier ([`named_by_another`]).
/// `None` otherwise, and the seal makes a new one: an identifier is never taken
/// from a file on its word.
fn copy_secret_to_keep(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    binding: Option<&[u8; 32]>,
    live: Option<&AtRestVault>,
) -> Result<Option<(String, zeroize::Zeroizing<[u8; 32]>)>> {
    let Some(live) = live.filter(|live| live.seals_a_device_key()) else {
        return Ok(None);
    };
    let Some(id) = live.copy_secret_id.clone().filter(|id| kdf_labels::is_a_copy_secret_id(id)) else {
        return Ok(None);
    };
    let label = copy_secret_label(&id);
    if named_by_another(rt.base_dir(), user_id, &label) {
        return Ok(None);
    }
    let Some(found) = rt
        .read_copy_secret(&label, &read_from_provisioning())
        .context("the device's store could not say whether it keeps this copy's secret")?
    else {
        return Ok(None);
    };
    let secret = copy_secret_bytes(&found.open_copy_secret())?;
    let live_binding = if live.is_bound() { binding } else { None };
    Ok(device_key_opens_under(live, pin, live_binding, &secret).then_some((id, secret)))
}

/// Whether the device key `copy` seals opens under `pin`, with `binding` and the
/// copy secret `secret`: the copy opened under the unlock key, then its device
/// key under the entry key. `false` for a copy that seals none.
fn device_key_opens_under(copy: &AtRestVault, pin: &str, binding: Option<&[u8; 32]>, secret: &[u8; 32]) -> bool {
    if copy.is_listed() {
        kotton_crypto::open_listed_vault(copy, pin, binding).ok().is_some_and(|opened| {
            let (entry, id, wrap) = opened.sealed.into_parts();
            open_one_under_the_entry_key(&wrap, secret, &entry, &wrap.device_key_aad(&id)).is_some()
        })
    } else {
        open_vault(copy, pin, binding).ok().and_then(|opened| {
            let opens = opened.fourth.map(|fourth| {
                let (entry, _, wrap) = fourth.into_parts();
                open_one_under_the_entry_key(&wrap, secret, &entry, &wrap.aad()).is_some()
            });
            drop(opened.roots);
            opens
        }) == Some(true)
    }
}

/// Whether `standing`, the copy of `user_id`'s keys that stands here, opens
/// under `pin`: a copy of the three roots, its roots; one in the listed form, as
/// far as its device key, with the copy secret its identifier names
/// ([`device_key_opens_under`]), since its list may hold nothing under the
/// unlock key. An error, in words, where it does not, or where this device keeps
/// no copy secret under the identifier it names.
fn standing_copy_opens_under(rt: &dyn ProvisioningHost, user_id: &str, pin: &str, standing: &AtRestVault) -> Result<()> {
    let refused = || {
        anyhow!(
            "the copy of the keys of '{user_id}' this device keeps does not open under the passphrase this \
             join was given, so nothing was sealed; join again with the passphrase that copy opens under"
        )
    };
    let binding = device_binding_secret(rt, user_id, Some(pin))?;
    let binding = if standing.is_bound() { binding } else { None };
    if !standing.is_listed() {
        let opened = open_vault(standing, pin, binding.as_ref()).map_err(|_| refused())?;
        drop(opened.fourth);
        drop(opened.roots);
        return Ok(());
    }
    let no_secret = || {
        anyhow!(
            "this device keeps no copy secret under the identifier the copy of the keys of '{user_id}' names, so \
             that copy cannot be shown to open under the passphrase this join was given, and nothing was sealed"
        )
    };
    let id = standing.copy_secret_id.as_deref().filter(|id| kdf_labels::is_a_copy_secret_id(id)).ok_or_else(no_secret)?;
    let found = rt
        .read_copy_secret(&copy_secret_label(id), &read_from_provisioning())
        .context("the device's store could not say whether it keeps this copy's secret")?
        .ok_or_else(no_secret)?;
    let secret = copy_secret_bytes(&found.open_copy_secret())?;
    if device_key_opens_under(standing, pin, binding.as_ref(), &secret) {
        Ok(())
    } else {
        Err(refused())
    }
}

/// Whether a live or staged copy in another person's directory on this device
/// names the copy secret `label`. Where the directories cannot be read, `true`:
/// what they name is not known, so the identifier is not taken as this person's
/// alone.
fn named_by_another(base_dir: &Path, user_id: &str, label: &str) -> bool {
    match copy_secrets_named(base_dir, Some(user_id)) {
        Ok(named) => named.contains(label),
        Err(_) => true,
    }
}

/// The copy secrets every live and staged copy in a person's directory under
/// `users/` names, but `except`'s, read from their files: a person's directory
/// being what `is_a_persons_directory` counts (a directory, or a link to one).
/// An error where an entry cannot be told or a copy cannot be read, since what
/// it names is then not known.
fn copy_secrets_named(base_dir: &Path, except: Option<&str>) -> Result<std::collections::BTreeSet<String>> {
    let users = base_dir.join("users");
    let mut named = std::collections::BTreeSet::new();
    let dirs = match std::fs::read_dir(&users) {
        Ok(dirs) => dirs.collect::<std::io::Result<Vec<_>>>().with_context(|| format!("listing {users:?}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("listing {users:?}"))),
    };
    for dir in dirs {
        if except.is_some() && dir.file_name().to_str() == except {
            continue;
        }
        let is_a_person = kotton_secret::is_a_persons_directory(&dir.path())
            .with_context(|| format!("{:?} could not be told a person's or not", dir.path()))?;
        if !is_a_person {
            continue;
        }
        for file in [VAULT_FILE, STAGED_VAULT_FILE] {
            let path = dir.path().join(file);
            let copy = read_copy(&path).context("a copy could not be read")?;
            if copy.is_none() && path.exists() {
                anyhow::bail!("{path:?} is not a copy this build reads");
            }
            if let Some(id) = copy.and_then(|copy| copy.copy_secret_id) {
                named.insert(copy_secret_label(&id));
            }
        }
    }
    Ok(named)
}

/// The copy at `path`, as the file holds it.
///
/// `None` where there is no copy, and where the file there is not a vault (it
/// does not parse, or is not text): such a file opens for nobody, so it seals
/// nothing a write could lose, and the write replaces it as it replaces any
/// copy. A read that fails for another reason is an error, and nothing is
/// written.
fn read_copy(path: &Path) -> Result<Option<AtRestVault>> {
    let json = match std::fs::read_to_string(path) {
        Ok(json) => json,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Ok(None),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("read {path:?}"))),
    };
    Ok(serde_json::from_str::<AtRestVault>(&json).ok())
}

// ── A sealed copy's fourth entry ──────────────────────────────────────────────
//
// A person's device key is sealed in their copy under a key made from two
// things, and neither opens it alone: the entry wrap, which `core/crypto` derives
// from the copy's unlock key (the credential, and the hardware where the copy is
// bound) and hands over for one seal or one open; and the copy secret, 32 bytes
// from the system's randomness that this device keeps in its own store, under a
// label made from an identifier the copy carries, so the store names nobody. The
// secret is read, kept and removed through custody's own calls for it, with the
// tokens only this module makes, and from the device's store alone: it is the one
// thing read for a person with a sealed copy from outside their copy. It is no
// key, and opens nothing without the credential. The entry's key is
// `HKDF-SHA256(ikm = entry wrap, salt = copy secret, info = DEVICE_KEY_ENTRY_INFO)`,
// with the binding's order of salt and input; it is made here and nowhere else,
// for one seal or one open, and is in no file. So a copy moved to another device,
// or restored without the device's store, opens its three roots under the
// credential and not its device key.
//
// A copy in the listed form (versions 7 and 8) seals its device key under that
// key. The entry's associated data names the copy's version, the entry, the
// copy's list and the copy secret's identifier, so it opens in no copy whose
// list or identifier was changed.

/// The HKDF info the fourth entry's key is derived under.
const DEVICE_KEY_ENTRY_INFO: &[u8] = b"kotton:vault:device-key-entry:v1";

/// The label a copy secret is kept under in the device's store: `id` is the
/// identifier the copy carries, and the label names nobody. Made here alone.
fn copy_secret_label(id: &str) -> String {
    format!("kotton:copy_secret:{id}")
}

/// The fourth entry's key, from the entry wrap and the copy secret.
fn entry_key(wrap: &EntryWrap, copy_secret: &[u8; 32]) -> zeroize::Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(copy_secret), wrap.key());
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hk.expand(DEVICE_KEY_ENTRY_INFO, key.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// A copy secret's 32 bytes from the text the device's store keeps.
fn copy_secret_bytes(text: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text, bytes.as_mut()).map_err(|_| anyhow!("the device's store keeps a copy secret that is not 32 bytes"))?;
    Ok(bytes)
}

/// Seal `key` as a copy's fourth entry, handed the copy's entry wrap, under the
/// copy secret `keep` names ([`copy_secret_to_keep`]), or, where it names none,
/// a new one under a new identifier, kept before the copy is written. Answers
/// the sealed entry and the identifier, which the copy carries.
fn seal_device_key_entry(
    rt: &dyn ProvisioningHost,
    key: &DeviceKey,
    wrap: &EntryWrap,
    keep: Option<&(String, zeroize::Zeroizing<[u8; 32]>)>,
) -> Result<FourthEntry> {
    let (id, secret) = the_copy_secret(rt, keep)?;
    let plain = zeroize::Zeroizing::new(key.signing_key().to_bytes());
    Ok(FourthEntry { entry: seal_under_the_entry_key(&entry_key(wrap, &secret), plain.as_ref(), &wrap.aad())?, copy_secret_id: id })
}

/// The copy secret a seal seals under: the one `keep` names, or a new one from
/// the system's randomness under a new identifier, kept in the device's store
/// before the copy sealed under it is written.
fn the_copy_secret(
    rt: &dyn ProvisioningHost,
    keep: Option<&(String, zeroize::Zeroizing<[u8; 32]>)>,
) -> Result<(String, zeroize::Zeroizing<[u8; 32]>)> {
    if let Some((id, secret)) = keep {
        return Ok((id.clone(), zeroize::Zeroizing::new(**secret)));
    }
    let id = hex::encode(&kotton_crypto::generate_cek()?[..16]);
    let secret = zeroize::Zeroizing::new(kotton_crypto::generate_cek()?);
    rt.keep_copy_secret(&copy_secret_label(&id), &zeroize::Zeroizing::new(hex::encode(*secret)), &from_provisioning())
        .context("the device's store would not keep a new copy secret, so no copy was written")?;
    Ok((id, secret))
}

/// Seal `plain` under `key` with `aad`, under a fresh nonce: one entry of a copy
/// under the entry key.
fn seal_under_the_entry_key(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Result<SealedRoot> {
    use chacha20poly1305::aead::{Aead as _, AeadCore as _, KeyInit as _, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
    let nonce = chacha20poly1305::ChaCha20Poly1305::generate_nonce(&mut chacha20poly1305::aead::OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plain, aad })
        .map_err(|_| anyhow!("an entry of the copy could not be sealed"))?;
    Ok(SealedRoot { nonce: hex::encode(nonce), ciphertext: hex::encode(ciphertext) })
}

/// Open one entry of a copy under the entry wrap and `secret`, with `aad`: its
/// plaintext, zeroed when dropped, or `None` where it does not open.
fn open_one_under_the_entry_key(wrap: &EntryWrap, secret: &[u8; 32], entry: &SealedRoot, aad: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(entry_key(wrap, secret).as_ref().into());
    let nonce = hex::decode(&entry.nonce).ok().filter(|n| n.len() == 12)?;
    let ciphertext = hex::decode(&entry.ciphertext).ok()?;
    cipher
        .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), Payload { msg: &ciphertext, aad })
        .ok()
        .map(zeroize::Zeroizing::new)
}

/// Open a copy's fourth entry, as the whole copy's open hands it over: the copy
/// secret its identifier names, read from the device's store once, and the
/// entry wrap. Where it does not open, the words that say why, said at `warn`
/// naming the person and no key: [`DEVICE_KEY_NOT_OPENED_HERE`] where the store
/// keeps no such secret or keeps one the entry does not open under, and
/// [`DEVICE_KEY_STORE_NOT_READ`] where the store cannot answer. The person's
/// roots open either way, and their device key reads as not held. Nothing is
/// made and nothing is written.
fn open_sealed_device_key(rt: &dyn ProvisioningHost, user_id: &str, fourth: SealedFourth) -> Result<DeviceKey, &'static str> {
    let (entry, id, wrap) = fourth.into_parts();
    let aad = wrap.aad();
    open_under_the_entry_key(rt, user_id, &id, |secret| device_key_from(&open_one_under_the_entry_key(&wrap, secret, &entry, &aad)?))
}

/// A listed copy's device key, opened with the copy secret this device keeps
/// for it, read from its store once; where it does not open, the words
/// [`open_sealed_device_key`] answers.
fn open_listed_under_the_entry_key(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    sealed: kotton_crypto::SealedUnderTheEntryKey,
) -> Result<DeviceKey, &'static str> {
    let (entry, id, wrap) = sealed.into_parts();
    let key_aad = wrap.device_key_aad(&id);
    open_under_the_entry_key(rt, user_id, &id, |secret| device_key_from(&open_one_under_the_entry_key(&wrap, secret, &entry, &key_aad)?))
}

/// Read the copy secret `id` names from the device's store once and hand it to
/// `open`; the words of why where the store cannot be read, holds no such secret,
/// or `open` opens nothing with it.
fn open_under_the_entry_key<T>(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    id: &str,
    open: impl FnOnce(&[u8; 32]) -> Option<T>,
) -> Result<T, &'static str> {
    let found = match rt.read_copy_secret(&copy_secret_label(id), &read_from_provisioning()) {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(user_id = %user_id, "{DEVICE_KEY_STORE_NOT_READ} ({e:#})");
            return Err(DEVICE_KEY_STORE_NOT_READ);
        }
    };
    let opened = found.map(|found| copy_secret_bytes(&found.open_copy_secret())).transpose();
    match opened.map(|secret| secret.and_then(|secret| open(&secret))) {
        Ok(Some(opened)) => Ok(opened),
        Ok(None) => {
            tracing::warn!(user_id = %user_id, "{DEVICE_KEY_NOT_OPENED_HERE}");
            Err(DEVICE_KEY_NOT_OPENED_HERE)
        }
        Err(e) => {
            tracing::warn!(user_id = %user_id, "{DEVICE_KEY_NOT_OPENED_HERE} ({e:#})");
            Err(DEVICE_KEY_NOT_OPENED_HERE)
        }
    }
}

/// A device key from an entry's plaintext, where it is 32 bytes.
fn device_key_from(plain: &[u8]) -> Option<DeviceKey> {
    let bytes: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(plain.try_into().ok()?);
    Some(DeviceKey::from_bytes(&bytes))
}

/// What a person is told at an unlock that opened their roots and not the
/// device key their copy seals, because the secret this device keeps for it is
/// not in the device's store, or is not the one the key was sealed under
/// ([`device_key_not_opened_here`]).
pub const DEVICE_KEY_NOT_OPENED_HERE: &str = "your keys and your data are open, and the device key your copy \
     seals cannot be opened on this device: the secret this device keeps for it in its own store is not there, \
     or is not the one the key was sealed under, as where the copy was restored or moved without that store. \
     Until it can be, this device does not reach your other devices for you. Recovering with your recovery \
     phrase (`kotton id recover`), or joining this device from another of yours, gives it a new device key";

/// What a person is told at an unlock that opened their roots and not the
/// device key their copy seals, because the device's store could not be read
/// for the secret it keeps for that key ([`device_key_not_opened_here`]).
pub const DEVICE_KEY_STORE_NOT_READ: &str = "your keys and your data are open, and the device key your copy \
     seals was not opened: this device's own store could not be read for the secret it keeps for that key. \
     Nothing was changed. Until the key is opened, this device does not reach your other devices for you; \
     unlock again once the store can be read";

/// What a person is told at an unlock that opened their roots and the device key
/// their copy seals, and holds the key for no session: custody would not take it
/// into memory, or memory did not hold it once taken, or another cause this
/// process did not see let it go ([`device_key_not_opened_here`]). No store is
/// asked for the key on its way in, so no store is among the causes.
pub const DEVICE_KEY_NOT_HELD: &str = "your keys and your data are open, and the device key your copy seals \
     is not held for this session: it was opened, and this device's memory does not hold it. Nothing was \
     changed. Until it is held, this device does not reach your other devices for you; unlock again";

/// What `user_id`'s last unlock here found of their device key, for
/// [`device_key_not_opened_here`]: the words of what kept it from being held, or
/// `None` where it is held or their copy seals none. `opened` is the key the
/// copy's entry opened to, `not_opened` the words of why it did not.
fn note_device_key_at_unlock(rt: &dyn ProvisioningHost, user_id: &str, opened: Option<&DeviceKey>, not_opened: Option<&'static str>) {
    let words = match (opened, not_opened) {
        (_, Some(words)) => Some(words),
        (Some(_), None) if !device_key_held(rt, user_id) => Some(DEVICE_KEY_NOT_HELD),
        _ => None,
    };
    rt.note_device_key_at_unlock(user_id, words);
}

/// Whether memory custody holds `user_id`'s device key, asked and never read out.
fn device_key_held(rt: &dyn ProvisioningHost, user_id: &str) -> bool {
    rt.read_device_key_root(&device_key_label(user_id), &read_from_provisioning())
        .ok()
        .flatten()
        .is_some()
}

/// The words an unlock answers where `user_id`'s live copy seals a device key and
/// custody holds none of theirs now, at every unlock until the key is held: what
/// the last unlock here found kept it from being held
/// ([`DEVICE_KEY_NOT_OPENED_HERE`], [`DEVICE_KEY_STORE_NOT_READ`],
/// [`DEVICE_KEY_NOT_HELD`]), and [`DEVICE_KEY_NOT_HELD`] where this process
/// noted nothing. `None` otherwise. Reads the copy's file, custody's memory and
/// the host's note, opens nothing and answers no key.
pub fn device_key_not_opened_here(rt: &dyn ProvisioningHost, user_id: &str) -> Option<&'static str> {
    let path = rt.base_dir().join("users").join(user_id).join(VAULT_FILE);
    let seals = read_copy(&path).ok().flatten().is_some_and(|copy| copy.seals_a_device_key());
    (seals && !device_key_held(rt, user_id)).then(|| rt.device_key_at_unlock(user_id).unwrap_or(DEVICE_KEY_NOT_HELD))
}

/// Replace `path` with `bytes` through a temporary file in the same directory
/// and a rename, the way `kel_store::save_chain` and `retired_keys::save` do.
///
/// The vault is the one durable copy of the person's roots. A plain `write`
/// truncates it first, so a crash or a full disk before the last byte leaves a
/// vault that opens under nothing, and the roots are gone. After this a reader
/// sees the old vault or the new one. The temporary file is removed on any
/// failure, so a refused write leaves no second sealed copy behind.
fn write_replacing(path: &Path, bytes: &[u8]) -> Result<()> {
    // Same directory as the target: `rename` is only atomic within a filesystem.
    let tmp = path.with_extension("json.tmp");
    let written = (|| {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("create {tmp:?}"))?;
        f.write_all(bytes).with_context(|| format!("write {tmp:?}"))?;
        f.sync_all().with_context(|| format!("sync {tmp:?}"))?;
        std::fs::rename(&tmp, path).with_context(|| format!("rename {tmp:?} -> {path:?}"))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Seal the user's roots, with `identity_key` in place of the one custody holds,
/// under `pin` into [`STAGED_VAULT_FILE`] — the first half of a rotation's
/// re-seal, done **before** the rotation is appended so that a failure here
/// changes nothing. The live vault is untouched. A person whose copy is in the
/// listed form is staged in that form, with every entry the general read
/// answers ([`load_copy_entries`]) and `identity_key` in place of theirs. A
/// listed copy that holds no identity key is not refused here: the caller's
/// read of the three roots ([`open_vault_under`]) refuses it first.
pub fn stage_rotated_vault(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    identity_key: &[u8; 32],
) -> Result<()> {
    if seals_listed(rt, user_id)? {
        let mut entries = load_copy_entries(rt, user_id)?;
        entries.identity_key = Some(zeroize::Zeroizing::new(*identity_key));
        return write_sealed_listed(rt, user_id, pin, &entries, STAGED_VAULT_FILE).map(drop);
    }
    let (mut roots, device_key) = load_operational_roots(rt, user_id)?;
    roots.identity_key = *identity_key;
    let written = write_sealed(rt, user_id, pin, &roots, device_key.as_ref(), STAGED_VAULT_FILE);
    drop(roots);
    written
}

/// Whether the key log has committed to `identity_key`: its last event installs
/// that key's verifying half. The one test that decides whether a staged vault
/// is the vault or is nothing — asked by the rotation after its append, and by
/// the unlock after a crash — and whether a copy is current, at a repair and
/// at a seal and an unlock, which say so where it is not.
pub fn key_log_installs(base_dir: &Path, user_id: &str, identity_key: &[u8; 32]) -> Result<bool> {
    let public = ed25519_dalek::SigningKey::from_bytes(identity_key)
        .verifying_key()
        .to_bytes();
    Ok(crate::kel_store::load_chain(base_dir, user_id)?
        .last()
        .is_some_and(|head| head.key_state.group_key == public))
}

/// Whether the key log installs the identity key custody holds for `user_id`,
/// where they have a sealed copy on this device. For such a person custody holds
/// the key the live copy seals, except between a rotation's write of a new key
/// and its staged copy's commit, when it holds the new key, which the key log
/// installs. Read from memory custody ([`ProvisioningHost::secrets`]' general
/// read) and the key log. `None` where they have no sealed copy here, or custody holds no
/// identity key of theirs; the key log's error where it cannot be read.
pub fn held_key_log_installs(rt: &dyn ProvisioningHost, user_id: &str) -> Option<Result<bool>> {
    if !pin_is_set(&rt.base_dir().join("users").join(user_id)) {
        return None;
    }
    let text = zeroize::Zeroizing::new(rt.secrets().get_secret(&kdf_labels::identity_signing_key(user_id)).ok()??);
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.as_bytes(), key.as_mut()).ok()?;
    Some(key_log_installs(rt.base_dir(), user_id, &key))
}

/// The second half: the rotation is appended, so the staged vault becomes the
/// vault. One rename within the user's directory.
pub fn commit_staged_vault(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    let dir = rt.base_dir().join("users").join(user_id);
    let (staged, live) = (dir.join(STAGED_VAULT_FILE), dir.join(VAULT_FILE));
    std::fs::rename(&staged, &live).with_context(|| format!("rename {staged:?} -> {live:?}"))
}

/// The rotation did not land: the staged vault seals a key nothing installed,
/// and is removed. A delete that fails is logged — the next unlock removes it.
pub fn discard_staged_vault(rt: &dyn ProvisioningHost, user_id: &str) {
    let path = rt.base_dir().join("users").join(user_id).join(STAGED_VAULT_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(user_id = %user_id, "could not remove {path:?}: {e}"),
    }
}

/// Remove the copy of the identity key this device keeps sealed under the
/// person's passphrase ([`VAULT_FILE`]), and any staged one, after a recovery
/// rotated the identity onto another key. Returns whether a sealed copy was there.
///
/// Both seal the key the recovery replaced, so the passphrase they are sealed
/// under would restore it, and the person may not remember that passphrase: they
/// are often recovering because of it. The recovery then seals the roots under
/// the passphrase chosen for this device ([`set_user_pin`]). The staged copy's
/// removal is [`discard_staged_vault`]'s, logged on failure; a sealed copy that
/// cannot be removed is an error, since it is the one an unlock reads.
pub fn remove_sealed_copy(rt: &dyn ProvisioningHost, user_id: &str) -> Result<bool> {
    let named = copy_secrets_of(rt.base_dir(), user_id);
    discard_staged_vault(rt, user_id);
    let path = rt.base_dir().join("users").join(user_id).join(VAULT_FILE);
    let removed = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(anyhow::Error::new(e).context(format!("remove {path:?}"))),
    };
    // The copies are gone, so the secrets they named open nothing; a removal the
    // store refuses is logged, and the seal that follows makes a secret of its own.
    if remove_copy_secrets(rt, named).is_err() {
        tracing::warn!(user_id = %user_id, "the device's store would not remove the copy secret of a sealed copy just removed");
    }
    Ok(removed)
}

/// The copy secrets `user_id`'s copies on this device name: the live copy's and a
/// staged one's, as their files say, read before the files go. Answers no
/// secret, only where each is kept.
pub struct CopySecretsOf {
    labels: Vec<String>,
}

impl CopySecretsOf {
    /// The labels, for cases that look in the device's store for them.
    #[cfg(any(test, feature = "test-support"))]
    pub fn labels(&self) -> &[String] {
        &self.labels
    }
}

/// The copy secrets `user_id`'s live and staged copies name ([`CopySecretsOf`]),
/// read from the two files under their directory, but none that another person's
/// copy on this device names too: a secret is removed with the last copy that names
/// it. A file that is not there, or is not a copy, names none; where the other
/// people's copies cannot be read, none is answered, since what they name is not
/// known, and the start-up's sweep removes what no copy names
/// ([`sweep_copy_secrets`]).
pub fn copy_secrets_of(base_dir: &Path, user_id: &str) -> CopySecretsOf {
    let dir = base_dir.join("users").join(user_id);
    let Ok(others) = copy_secrets_named(base_dir, Some(user_id)) else {
        return CopySecretsOf { labels: Vec::new() };
    };
    let mut labels: Vec<String> = [VAULT_FILE, STAGED_VAULT_FILE]
        .iter()
        .filter_map(|file| read_copy(&dir.join(file)).ok().flatten())
        .filter_map(|copy| copy.copy_secret_id)
        .filter(|id| kdf_labels::is_a_copy_secret_id(id))
        .map(|id| copy_secret_label(&id))
        .filter(|label| !others.contains(label))
        .collect();
    labels.dedup();
    CopySecretsOf { labels }
}

/// Remove from the device's store every copy secret no copy on the device names:
/// what a seal kept before a copy it never wrote, or a staged copy dropped
/// without its secret. Called at start-up, before this process can seal, so no
/// secret a seal has kept for a copy not yet written is taken. Every live and
/// staged copy of every person's directory under `users/` is read first, a
/// person's directory being what `is_a_persons_directory` counts (a directory,
/// or a link to one); where an entry cannot be told, or a copy cannot be read,
/// nothing is removed, since what it names is not known. Answers how many were
/// removed.
pub fn sweep_copy_secrets(rt: &dyn ProvisioningHost) -> Result<usize> {
    let named = copy_secrets_named(rt.base_dir(), None).context("so no copy secret was removed")?;
    let mut removed = 0;
    for label in rt.copy_secret_labels(&read_from_provisioning())? {
        if !named.contains(&label) {
            rt.remove_copy_secret(&label, &from_provisioning())?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Remove each copy secret `named` from the device's store, through custody's own
/// removal of it. Every one is asked; the first refusal is answered after.
pub fn remove_copy_secrets(rt: &dyn ProvisioningHost, named: CopySecretsOf) -> Result<()> {
    let mut refused = None;
    for label in named.labels {
        if let Err(e) = rt.remove_copy_secret(&label, &from_provisioning()) {
            refused.get_or_insert(e);
        }
    }
    refused.map_or(Ok(()), Err)
}

/// Finish or drop a staged vault left by a rotation that did not reach its
/// rename, given the roots the live vault just opened to under `pin`, of which
/// the identity key alone is read. Answers `true` where the staged copy was
/// promoted, and `false` where it was removed, kept for a later unlock, or there
/// was none. It answers no root: the roots a promoted copy opens to are taken by
/// an unlock and a repair, through the settling private to provisioning, which
/// answers them.
///
/// **Only what is proved not to be the installed key is removed.** The key log
/// decides, and the staged vault is dropped in exactly two cases:
///
/// - it opens, and the log does not install its key — the rotation never landed;
/// - it does not open, and the log installs the live vault's key — the live vault
///   is current, so nothing the staged file holds can be needed.
///
/// It is promoted — renamed over the vault — when it opens under the credential
/// that just opened the live vault and the log installs its key. Every other
/// case is kept for a later unlock: a staged vault that will not open while the
/// live one is stale, or a key log that cannot be read, may be holding the only
/// sealed copy of the key the log installs, and deleting it on a transient error
/// would be the defect this exists to close.
pub fn settle_staged_vault(rt: &dyn ProvisioningHost, user_id: &str, pin: &str, live: &ThreeRoots) -> bool {
    settle_staged_copy(rt, user_id, pin, &live.identity_key).map(|staged| drop(staged.roots)).is_some()
}

/// [`settle_staged_vault`]'s work, given the identity key the live copy seals:
/// the whole of the staged copy where it was promoted, its fourth entry still
/// sealed, for the unlock and the repair to take. A staged copy in the earlier
/// form is kept and not settled.
fn settle_staged_copy(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    live_identity_key: &[u8; 32],
) -> Option<Opened> {
    settle_staged(
        rt,
        user_id,
        Some(live_identity_key),
        |vault| {
            let binding = device_binding_secret(rt, user_id, Some(pin))?;
            open_vault(vault, pin, binding.as_ref())
        },
        |staged| Some(zeroize::Zeroizing::new(staged.roots.identity_key)),
        |staged| drop(staged.roots),
    )
}

/// [`settle_staged_copy`] for a person whose live copy is in the listed form,
/// given the identity key it seals, where it seals one: what the staged copy
/// holds where it was promoted, opened whole ([`open_listed_whole`]), for the
/// unlock and the repair to take, with the words of why its device key did not
/// open where it did not.
fn settle_staged_listed(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    live_identity_key: Option<&[u8; 32]>,
) -> Option<(CopyEntries, Option<&'static str>)> {
    settle_staged(
        rt,
        user_id,
        live_identity_key,
        |vault| {
            let binding = device_binding_secret(rt, user_id, Some(pin))?;
            let opened = kotton_crypto::open_listed_vault(vault, pin, binding.as_ref())?;
            open_listed_whole(rt, user_id, opened)
        },
        |(entries, _)| entries.identity_key.clone(),
        drop,
    )
}

/// What settles a rotation's staged copy, in whichever form: `open` opens it,
/// `identity_of` answers the identity key it seals, and `discard` lets go of
/// what was opened and is not answered. The key log decides: where it installs
/// the staged copy's identity key the staged copy is renamed over the live one
/// and answered; where it does not, the staged copy is removed; where the staged
/// copy does not open, it is removed only where the key log installs the live
/// copy's identity key. Every other case is kept for a later unlock, with a line
/// at `warn`.
fn settle_staged<T>(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    live_identity_key: Option<&[u8; 32]>,
    open: impl FnOnce(&AtRestVault) -> Result<T>,
    identity_of: impl Fn(&T) -> Option<zeroize::Zeroizing<[u8; 32]>>,
    discard: impl FnOnce(T),
) -> Option<T> {
    let path = rt.base_dir().join("users").join(user_id).join(STAGED_VAULT_FILE);
    if !path.exists() {
        return None;
    }
    let installs = |identity_key: &[u8; 32]| key_log_installs(rt.base_dir(), user_id, identity_key);
    let keep = |why: &str| {
        tracing::warn!(user_id = %user_id, "a rotation's staged vault is kept for a later unlock: {why}");
        None
    };
    let staged = std::fs::read_to_string(&path)
        .map_err(anyhow::Error::from)
        .and_then(|json| serde_json::from_str::<AtRestVault>(&json).map_err(Into::into));
    if staged.as_ref().is_ok_and(AtRestVault::is_in_the_earlier_form) {
        return keep(kotton_crypto::AN_EARLIER_FORM_IS_REFUSED);
    }
    match staged.and_then(|vault| open(&vault)) {
        Ok(staged) => {
            let installed = match identity_of(&staged) {
                Some(identity_key) => installs(&identity_key),
                None => Ok(false),
            };
            match installed {
                Ok(true) => {
                    if let Err(e) = commit_staged_vault(rt, user_id) {
                        tracing::warn!(
                            user_id = %user_id,
                            "the key log installs the rotated key and the vault could not take it \
                             yet; this unlock restores it and the next one retries: {e:#}"
                        );
                    }
                    Some(staged)
                }
                Ok(false) => {
                    discard_staged_vault(rt, user_id);
                    discard(staged);
                    None
                }
                Err(e) => {
                    discard(staged);
                    keep(&format!("the key log could not be read: {e:#}"))
                }
            }
        }
        Err(open_failed) => match live_identity_key.map(installs) {
            Some(Ok(true)) => {
                discard_staged_vault(rt, user_id);
                None
            }
            Some(Ok(false)) | None => keep(&format!(
                "the live vault is not the key the log installs and the staged one did not \
                 open: {open_failed:#}"
            )),
            Some(Err(e)) => keep(&format!("the key log could not be read: {e:#}")),
        },
    }
}

/// The three roots `roots` seals, with their labels: what a sealed copy holds of
/// `user_id`'s besides the device key.
fn copy_roots(user_id: &str, roots: &OperationalRoots) -> [(String, zeroize::Zeroizing<String>); 3] {
    [
        (kdf_labels::master_secret_keychain_key(user_id), zeroize::Zeroizing::new(hex::encode(roots.master_secret))),
        (kdf_labels::identity_signing_key(user_id), zeroize::Zeroizing::new(hex::encode(roots.identity_key))),
        (kdf_labels::operational_cek(user_id), zeroize::Zeroizing::new(hex::encode(roots.cek))),
    ]
}

/// Hold a person's three roots and their device key, not yet sealed in a copy (a create's,
/// just made, or a recovery's, with the key its identity was rotated onto) in
/// `user_id`'s entry in memory custody, under their window or the default where none is
/// open. The seal made next in the same act
/// ([`set_user_pin`]) reads them from memory and writes the copy that seals them; until it
/// does they are in memory alone, so a restart between the two loses them: a person being
/// recovered recovers again, and one being created is not created. A take custody refuses is an error naming no value.
pub fn hold_until_sealed(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots, device_key: &DeviceKey) -> Result<()> {
    take_roots_from_copy(rt, user_id, roots)?;
    let hex_key = zeroize::Zeroizing::new(hex::encode(device_key.signing_key().to_bytes()));
    rt.take_device_key_from_copy(&device_key_label(user_id), &hex_key, &from_provisioning())
        .map_err(|_| anyhow!("could not hold the device key of '{user_id}' in memory custody"))
}

/// Seal a person being created: their three roots and the device key made with them are held
/// in memory custody ([`hold_until_sealed`]) and written in their first sealed copy under
/// `passphrase` ([`set_user_pin`]), as one act. The roots handed in are zeroed whichever way it ends. Where it fails
/// some may be held in memory, and the caller, which leaves no person behind, removes them
/// with everything else of theirs.
pub async fn seal_a_new_person(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    passphrase: &str,
    roots: OperationalRoots,
    device_key: DeviceKey,
) -> Result<()> {
    let held = hold_until_sealed(rt, user_id, &roots, &device_key);
    drop(roots);
    held?;
    set_user_pin(rt, user_id, passphrase).await
}

/// Take the three roots a sealed copy seals, the copy just written or just
/// opened, straight into `user_id`'s entry in memory custody
/// ([`ProvisioningHost::take_from_copy`]): under their window, or the default
/// where none is open. Called only where a sealed copy of exactly these roots
/// exists, or a restart would be data loss rather than a re-lock.
fn take_roots_from_copy(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots) -> Result<()> {
    for (label, value) in copy_roots(user_id, roots) {
        rt.take_from_copy(&label, &value)
            .map_err(|e| anyhow!("could not hold {label} in memory custody: {e}"))?;
    }
    Ok(())
}

/// What a person is told where the copy this device holds for them seals an
/// identity key their key log does not install, or the key log cannot be read,
/// and what brings the copy up to date; `None` where the log installs
/// `identity_key`, the one the copy seals, and for a copy that seals none.
fn copy_behind_the_key_log(rt: &dyn ProvisioningHost, user_id: &str, identity_key: Option<&[u8; 32]>) -> Option<String> {
    let why = match key_log_installs(rt.base_dir(), user_id, identity_key?) {
        Ok(true) => return None,
        Ok(false) => format!(
            "the copy of the keys this device holds for '{user_id}' seals an identity key its key log \
             does not install"
        ),
        Err(e) => format!(
            "the key log for '{user_id}' could not be read ({e:#}), so the copy of the keys this device \
             holds could not be shown current"
        ),
    };
    Some(format!(
        "{why}. Bring the copy up to date with your recovery phrase: `kotton id recover {user_id}`; the \
         recovery seals a new copy"
    ))
}

/// [`copy_behind_the_key_log`], for a seal and an unlock, which have done what
/// they were asked and go on: a line at `warn`.
fn warn_if_behind_the_key_log(rt: &dyn ProvisioningHost, user_id: &str, identity_key: Option<&[u8; 32]>) {
    if let Some(said) = copy_behind_the_key_log(rt, user_id, identity_key) {
        tracing::warn!(user_id = %user_id, "{said}");
    }
}

/// Take the device key the copy just written or opened seals into the person's
/// entry in memory custody.
///
/// Where the copy seals no device key (version 1 or 2), nothing is taken under
/// the label, from anywhere. Where it seals one, the copy's value is held in
/// memory by custody's own take of it
/// ([`ProvisioningHost::take_device_key_from_copy`]), and memory is asked by its
/// own read ([`ProvisioningHost::read_device_key_root`]) whether it holds that
/// value.
///
/// **Its failure is not the caller's.** It runs once the caller's operation is
/// durable (the copy written, or the three roots taken into memory), so it
/// answers nothing. Where custody would
/// not take the key, or memory does not hold the copy's value after the take,
/// nothing is left held under the label (a value that is not the copy's is
/// removed by the key's removal) and one line is
/// logged at `warn`. The person's key then reads as not held
/// ([`read_device_key`] answers `None`), a rewrite without it is refused by the
/// rule [`write_sealed`] holds, and the next unlock takes it again.
///
/// **Its host is told when it is done**, whichever way it ended: held, not
/// held, or nothing to take ([`ProvisioningHost::device_key_moved`]). A host
/// that stands the person reads their key again then, so a standing does not
/// outlive what custody holds, at every call that takes it.
fn hold_device_key_from_copy(rt: &dyn ProvisioningHost, user_id: &str, device_key: Option<&DeviceKey>) {
    hold_device_key(rt, user_id, device_key);
    rt.device_key_moved(user_id);
}

/// [`hold_device_key_from_copy`]'s work, before its host is told.
fn hold_device_key(rt: &dyn ProvisioningHost, user_id: &str, device_key: Option<&DeviceKey>) {
    let Some(key) = device_key else {
        return;
    };
    let label = device_key_label(user_id);
    let bytes = zeroize::Zeroizing::new(key.signing_key().to_bytes());
    let hex_key = zeroize::Zeroizing::new(hex::encode(bytes.as_ref()));
    let why = match rt.take_device_key_from_copy(&label, &hex_key, &from_provisioning()) {
        // The host's error text can name the label, so the line says only
        // which step failed.
        Err(_) => "custody would not take it",
        // Asked whether memory holds the copy's value, never read out of it.
        Ok(()) => match rt.read_device_key_root(&label, &read_from_provisioning()).ok().flatten() {
            Some(root) if root.holds(&hex_key) => return,
            Some(_) => "memory read back a value other than the copy's",
            None => "memory does not hold it",
        },
    };
    let _ = remove_device_key(rt, user_id);
    tracing::warn!(
        user_id = %user_id,
        "the device key the sealed copy seals is not held: {why}; it reads as not held until an unlock takes it"
    );
}

// ── A copy in the listed form ─────────────────────────────────────────────────
//
// A person who holds no identity key on this device (one who joined it) has a
// copy in the listed form (`core/crypto`'s versions 7 and 8): the entries it
// holds named in its list, and only those. Its device key is sealed under the
// entry key as a fourth entry is; the rest under the unlock key. Everything else a sealed copy is held to
// holds of it: it is written by one write ([`write_sealed_listed`]) under the
// rule that its list only grows and the copy secret rule, and its entries are taken
// into memory custody at the seal and at each unlock and read from memory alone.

/// What a person holds that a copy in the listed form seals, in hand, each
/// entry zeroed when dropped: as the general read answers it before a seal, as
/// a join hands it ([`seal_joined_from_hand`]), or as the copy opens to. No
/// `Debug`, `Clone`, comparison or serialisation.
struct CopyEntries {
    master_secret: Option<zeroize::Zeroizing<[u8; 32]>>,
    identity_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// The content key and its epoch.
    cek: Option<(zeroize::Zeroizing<[u8; 32]>, u32)>,
    device_key: Option<DeviceKey>,
}

impl CopyEntries {
    /// The labels of the entries present, in the listed form's order.
    fn labels(&self) -> Vec<String> {
        let present = [
            ("master_secret", self.master_secret.is_some()),
            ("identity_key", self.identity_key.is_some()),
            ("cek", self.cek.is_some()),
            ("device_key", self.device_key.is_some()),
        ];
        present.iter().filter(|(_, p)| *p).map(|(l, _)| (*l).to_string()).collect()
    }

    /// The entries the unlock key seals, for `core/crypto`'s seal.
    fn under_the_unlock_key(&self) -> kotton_crypto::ListedEntries {
        let copy = |k: &zeroize::Zeroizing<[u8; 32]>| zeroize::Zeroizing::new(**k);
        kotton_crypto::ListedEntries {
            master_secret: self.master_secret.as_ref().map(copy),
            identity_key: self.identity_key.as_ref().map(copy),
            cek: self.cek.as_ref().map(|(k, epoch)| (copy(k), *epoch)),
        }
    }

    /// Each entry custody takes from the copy, with its label: the roots as
    /// hex, the epoch in decimal. Not the device key, which custody's own calls for it take
    /// ([`hold_device_key_from_copy`]).
    fn taken(&self, user_id: &str) -> Vec<(String, zeroize::Zeroizing<String>)> {
        let hex32 = |k: &zeroize::Zeroizing<[u8; 32]>| zeroize::Zeroizing::new(hex::encode(k.as_ref()));
        let mut taken = Vec::new();
        if let Some(k) = &self.master_secret {
            taken.push((kdf_labels::master_secret_keychain_key(user_id), hex32(k)));
        }
        if let Some(k) = &self.identity_key {
            taken.push((kdf_labels::identity_signing_key(user_id), hex32(k)));
        }
        if let Some((k, epoch)) = &self.cek {
            taken.push((kdf_labels::operational_cek(user_id), hex32(k)));
            taken.push((kdf_labels::operational_cek_epoch(user_id), zeroize::Zeroizing::new(epoch.to_string())));
        }
        taken
    }
}

/// What a person's live copy is, or would be at their next seal: a copy of the
/// three roots (versions 1, 2, 5 and 6), or one in the listed form. A person
/// whose live copy is in the listed form, and one with no copy who holds no
/// identity key, are sealed in the listed form; every other person as before.
fn seals_listed(rt: &dyn ProvisioningHost, user_id: &str) -> Result<bool> {
    let dir = rt.base_dir().join("users").join(user_id);
    if let Some(live) = read_copy(&dir.join(VAULT_FILE))? {
        return Ok(live.is_listed());
    }
    Ok(rt
        .secrets()
        .get_secret(&kdf_labels::identity_signing_key(user_id))
        .context("secrets store read failed")?
        .is_none())
}

/// What `user_id` holds that a copy in the listed form seals, through the
/// general read of memory custody; the device key as [`read_device_key`] reads it. Where none
/// is held, an error that says to unlock first: a seal never writes a copy of
/// less than what is held.
fn load_copy_entries(rt: &dyn ProvisioningHost, user_id: &str) -> Result<CopyEntries> {
    let entries = CopyEntries { device_key: read_device_key(rt, user_id)?.map(|held| held.key), ..entries_held(rt, user_id)? };
    if entries.device_key.is_none() {
        anyhow::bail!("no device key of '{user_id}' is held on this device, so no copy is sealed; log in first");
    }
    Ok(entries)
}

/// What memory custody answers of `user_id`'s entries a copy in the listed form
/// seals, but the device key.
fn entries_held(rt: &dyn ProvisioningHost, user_id: &str) -> Result<CopyEntries> {
    let secrets = rt.secrets();
    let read = |label: String| -> Result<Option<zeroize::Zeroizing<String>>> {
        Ok(secrets.get_secret(&label).context("secrets store read failed")?.map(zeroize::Zeroizing::new))
    };
    let key32 = |label: String| -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
        let Some(text) = read(label.clone())? else {
            return Ok(None);
        };
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(text.trim(), bytes.as_mut()).map_err(|_| anyhow!("the entry held under '{label}' is not 32 bytes"))?;
        Ok(Some(bytes))
    };
    let epoch = read(kdf_labels::operational_cek_epoch(user_id))?
        .map(|text| text.trim().parse::<u32>().map_err(|_| anyhow!("the content key's epoch is not a number")))
        .transpose()?
        .unwrap_or(0);
    Ok(CopyEntries {
        master_secret: key32(kdf_labels::master_secret_keychain_key(user_id))?,
        identity_key: key32(kdf_labels::identity_signing_key(user_id))?,
        cek: key32(kdf_labels::operational_cek(user_id))?.map(|k| (k, epoch)),
        device_key: None,
    })
}

/// Seal `entries` under `pin` in the listed form against the stored binding, and
/// write them to `file` under the user's directory through [`write_replacing`]:
/// the one write of a copy in the listed form, under [`write_sealed`]'s two
/// rules. Its list only grows ([`list_only_grows`]); its device key is sealed
/// under the copy secret the live copy names where it may be kept
/// ([`copy_secret_to_keep`]), or a new one, kept before the copy is written and
/// removed again where the copy is not. Answers the label of the copy secret it
/// made, where it made one.
fn write_sealed_listed(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    entries: &CopyEntries,
    file: &str,
) -> Result<Option<String>> {
    let Some(device_key) = entries.device_key.as_ref() else {
        anyhow::bail!("a copy of '{user_id}' in the listed form seals a device key, and none is in hand");
    };
    let binding = device_binding_secret(rt, user_id, Some(pin))?;
    let dir = rt.base_dir().join("users").join(user_id);
    let live = read_copy(&dir.join(VAULT_FILE))?;
    list_only_grows(user_id, live.as_ref(), &entries.labels())?;
    let keep = copy_secret_to_keep(rt, user_id, pin, binding.as_ref(), live.as_ref())?;
    let made = std::cell::RefCell::new(None);
    let seal = |wrap: &EntryWrap| -> Result<kotton_crypto::ListedSealed> {
        let (id, secret) = the_copy_secret(rt, keep.as_ref())?;
        if keep.is_none() {
            *made.borrow_mut() = Some(copy_secret_label(&id));
        }
        let key = entry_key(wrap, &secret);
        let plain = zeroize::Zeroizing::new(device_key.signing_key().to_bytes());
        let sealed_key = seal_under_the_entry_key(&key, plain.as_ref(), &wrap.device_key_aad(&id))?;
        Ok(kotton_crypto::ListedSealed { device_key: sealed_key, copy_secret_id: id })
    };
    let written = kotton_crypto::seal_listed_vault(pin, &entries.under_the_unlock_key(), binding.as_ref(), &seal)
        .context("vault sealing failed")
        .and_then(|vault| serde_json::to_string_pretty(&vault).context("failed to serialise vault"))
        .and_then(|json| write_replacing(&dir.join(file), json.as_bytes()));
    let made = made.into_inner();
    if let (Err(_), Some(label)) = (&written, made.as_ref()) {
        remove_a_secret_no_copy_names(rt, user_id, label);
    }
    written.map(|()| made)
}

/// Take what a copy in the listed form seals, just written or just opened, into
/// `user_id`'s entry in memory custody ([`ProvisioningHost::take_from_copy`]):
/// under their window, or the default where none is open.
fn take_entries_from_copy(rt: &dyn ProvisioningHost, user_id: &str, entries: &CopyEntries) -> Result<()> {
    for (label, value) in entries.taken(user_id) {
        rt.take_from_copy(&label, &value).map_err(|e| anyhow!("could not hold {label} in memory custody: {e}"))?;
    }
    Ok(())
}

/// [`seal_and_hold`] for a copy in the listed form: write the copy, take its entries
/// into memory, then settle it ([`settle_listed`]).
fn seal_listed_and_hold(rt: &dyn ProvisioningHost, user_id: &str, pin: &str, entries: &CopyEntries) -> Result<()> {
    write_sealed_listed(rt, user_id, pin, entries, VAULT_FILE)?;
    take_entries_from_copy(rt, user_id, entries)?;
    settle_listed(rt, user_id, entries);
    Ok(())
}

/// What follows a copy in the listed form written or opened, and its entries taken
/// into memory: a line where it is behind the key log
/// ([`warn_if_behind_the_key_log`]), and the device key it seals taken.
fn settle_listed(rt: &dyn ProvisioningHost, user_id: &str, entries: &CopyEntries) {
    warn_if_behind_the_key_log(rt, user_id, entries.identity_key.as_deref());
    hold_device_key_from_copy(rt, user_id, entries.device_key.as_ref());
}

/// What a join hands a device, for the person it joins, in hand: the content key
/// and its epoch and the master secret. Each is zeroed when dropped; no `Debug`,
/// `Clone`, comparison or serialisation.
pub struct HandedKeys {
    pub master_secret: zeroize::Zeroizing<[u8; 32]>,
    pub cek: zeroize::Zeroizing<[u8; 32]>,
    pub cek_epoch: u32,
}

/// The device key a join seals: the one it made for this person, or the one the
/// person already held here.
#[derive(Clone, Copy)]
pub enum JoinedUnder<'a> {
    Made(&'a DeviceKey),
    Held(&'a DeviceKey),
}

/// **The seal from hand.** A join seals what it handed this device, with the
/// device key it joined under, in a copy in the listed form under `passphrase`,
/// which the person chose for this device, and takes each entry into memory
/// custody. `keys` is what the join handed: the data keys; `None` for a join that
/// handed none, whose copy holds the
/// device key and what the general read answers of the person's here, as
/// [`set_user_pin`] seals a device that joined under an earlier build: the
/// device key alone where nothing else of theirs is held. In order:
///
/// 1. Where a copy of the person's keys stands here, it must open under
///    `passphrase`, its device key included ([`standing_copy_opens_under`]):
///    the seal holds the passphrase to the standing copy. Where it does not, the
///    join is refused and nothing is written.
/// 2. The copy is written ([`write_sealed_listed`]): what was handed, the device
///    key, and, where the data keys were handed, the identity key the general
///    read answers where the person holds one here. Where it cannot be written
///    the join is refused, and nothing of it is kept.
/// 3. Each entry is taken into memory custody ([`take_entries_from_copy`]).
///    Where that fails the copy is undone ([`SealedFromHand::undo`]) and the
///    refusal says that memory took some of it ([`NotSealed::held`]).
///
/// The caller then records the passphrase, and settles the seal
/// ([`SealedFromHand::settle`]) or, where the record fails, undoes it: until it
/// is settled the device key is not taken.
pub fn seal_joined_from_hand(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    passphrase: &str,
    keys: Option<HandedKeys>,
    device_key: JoinedUnder<'_>,
) -> std::result::Result<SealedFromHand, NotSealed> {
    let not_sealed = |error: anyhow::Error| NotSealed { held: false, put_back: true, error };
    let device_key = match device_key {
        JoinedUnder::Made(key) | JoinedUnder::Held(key) => DeviceKey::from_bytes(&zeroize::Zeroizing::new(key.signing_key().to_bytes())),
    };
    let path = rt.base_dir().join("users").join(user_id).join(VAULT_FILE);
    let earlier = match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(not_sealed(anyhow::Error::new(e).context(format!("read {path:?}")))),
    };
    if let Some(bytes) = earlier.as_deref() {
        let standing = serde_json::from_slice::<AtRestVault>(bytes).context("failed to parse vault.json").map_err(not_sealed)?;
        standing_copy_opens_under(rt, user_id, passphrase, &standing).map_err(not_sealed)?;
    }
    let entries = match keys {
        Some(keys) => CopyEntries {
            master_secret: Some(keys.master_secret),
            identity_key: identity_key_held(rt, user_id).map_err(not_sealed)?,
            cek: Some((keys.cek, keys.cek_epoch)),
            device_key: Some(device_key),
        },
        None => CopyEntries { device_key: Some(device_key), ..entries_held(rt, user_id).map_err(not_sealed)? },
    };
    let made_secret = write_sealed_listed(rt, user_id, passphrase, &entries, VAULT_FILE).map_err(not_sealed)?;
    let sealed = SealedFromHand { user_id: user_id.to_string(), earlier, made_secret, entries };
    if let Err(error) = take_entries_from_copy(rt, user_id, &sealed.entries) {
        let (put_back, error) = match sealed.undo(rt) {
            Ok(()) => (true, error),
            Err(undo) => (false, error.context(format!("and the copy just written could not be undone: {undo:#}"))),
        };
        return Err(NotSealed { held: true, put_back, error });
    }
    Ok(sealed)
}

/// The identity key the general read answers for `user_id`, where one reads.
fn identity_key_held(rt: &dyn ProvisioningHost, user_id: &str) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
    rt.secrets()
        .get_secret(&kdf_labels::identity_signing_key(user_id))
        .context("secrets store read failed")?
        .map(|text| {
            let text = zeroize::Zeroizing::new(text);
            let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(text.trim(), bytes.as_mut()).map(|()| bytes)
        })
        .transpose()
        .map_err(|_| anyhow!("the identity key held for '{user_id}' is not 32 bytes"))
}

/// A seal from hand refused ([`seal_joined_from_hand`]): why, whether memory
/// custody took some of what was handed before it was, which the caller lets go
/// of, and whether the copy is as it was before the seal (`put_back`).
pub struct NotSealed {
    pub held: bool,
    pub put_back: bool,
    pub error: anyhow::Error,
}

impl std::fmt::Debug for NotSealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#} (memory took some of it: {}; put back: {})", self.error, self.held, self.put_back)
    }
}

/// A seal from hand whose copy is written and whose entries memory custody
/// holds, not yet settled: the caller records the passphrase, then settles it
/// ([`Self::settle`]), or undoes it ([`Self::undo`]) where the record fails. It
/// keeps the copy that stood before it, as bytes, and the label of the copy
/// secret it made, where it made one. No `Debug` or `Clone`.
#[must_use = "a seal from hand is settled once its passphrase is recorded, or undone"]
pub struct SealedFromHand {
    user_id: String,
    earlier: Option<Vec<u8>>,
    made_secret: Option<String>,
    entries: CopyEntries,
}

impl SealedFromHand {
    /// The passphrase is recorded: take the device key the copy seals
    /// ([`settle_listed`]).
    pub fn settle(self, rt: &dyn ProvisioningHost) {
        settle_listed(rt, &self.user_id, &self.entries);
    }

    /// The join is refused after its copy was written: put back the copy that
    /// stood before it, or remove the copy where none stood, then remove the copy
    /// secret the seal made. The device key was not taken; what memory custody took the caller lets go of. Where
    /// the copy cannot be put back, the secret it names is kept, and the error
    /// says so.
    pub fn undo(self, rt: &dyn ProvisioningHost) -> Result<()> {
        let path = rt.base_dir().join("users").join(&self.user_id).join(VAULT_FILE);
        match self.earlier.as_deref() {
            Some(bytes) => write_replacing(&path, bytes).context("put back the copy that stood before the join")?,
            None => match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(anyhow::Error::new(e).context(format!("remove {path:?}"))),
            },
        }
        if let Some(label) = self.made_secret.as_deref() {
            rt.remove_copy_secret(label, &from_provisioning())
                .context("remove the copy secret the join's copy named; the next start removes it")?;
        }
        Ok(())
    }
}

/// Whether this device keeps nothing of `user_id`'s identity: no sealed copy, no
/// master secret the general read answers, and no device key that reads. Such a
/// person is answered nothing here until they join this device from one that
/// holds their identity, or recover it.
pub fn nothing_kept(rt: &dyn ProvisioningHost, user_id: &str) -> bool {
    let dir = rt.base_dir().join("users").join(user_id);
    !pin_is_set(&dir)
        && rt.secrets().get_secret(&kdf_labels::master_secret_keychain_key(user_id)).ok().flatten().is_none()
        && read_device_key(rt, user_id).ok().flatten().is_none()
}

/// Whether `user_id`'s live copy opens under `pin`, in whichever form it is:
/// proved, and nothing taken, written or answered.
pub fn copy_opens_under(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    match open_live_copy(rt, user_id, pin)? {
        LiveCopy::Roots(Opened { roots, fourth }) => {
            drop(fourth);
            drop(roots);
        }
        LiveCopy::Listed(opened) => drop(opened),
    }
    Ok(())
}

/// How a person this device keeps no sealed copy for gets their keys here again, said to them:
/// the end of each sentence that says so.
pub fn the_way_back(user_id: &str) -> String {
    format!(
        "`kotton id recover {user_id}` restores them from your recovery words, under a passphrase, and \
         `kotton id join {user_id}` brings them from another of your devices"
    )
}

/// What a person's device says to someone it keeps no sealed copy for, or `None` where a copy
/// of theirs stands. It is said to the person, at an unlock and in the daemon's log alike, and
/// is as true of a name this device does not record.
pub fn no_sealed_copy(base_dir: &Path, user_id: &str) -> Option<String> {
    if pin_is_set(&base_dir.join("users").join(user_id)) {
        return None;
    }
    Some(format!("this device keeps no sealed copy of your keys, so it cannot open them. {}", the_way_back(user_id)))
}

/// The live copy, opened under `pin`: its three roots, or what the listed form
/// seals under the unlock key; the entries under the entry key still sealed.
enum LiveCopy {
    Roots(Opened),
    Listed(kotton_crypto::OpenedListed),
}

/// Open `user_id`'s live copy under `pin`, in whichever form it is. A copy in
/// the earlier form is refused in its own words.
fn open_live_copy(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<LiveCopy> {
    let path = rt.base_dir().join("users").join(user_id).join(VAULT_FILE);
    if let Some(none) = no_sealed_copy(rt.base_dir(), user_id) {
        anyhow::bail!("{none}");
    }
    let json = std::fs::read_to_string(&path).with_context(|| format!("read the sealed copy of the keys of '{user_id}'"))?;
    let vault: AtRestVault = serde_json::from_str(&json).context("failed to parse vault.json")?;
    if vault.is_in_the_earlier_form() {
        anyhow::bail!("{}", kotton_crypto::AN_EARLIER_FORM_IS_REFUSED);
    }
    let binding = device_binding_secret(rt, user_id, Some(pin))?;
    if vault.is_listed() {
        return kotton_crypto::open_listed_vault(&vault, pin, binding.as_ref())
            .map(LiveCopy::Listed)
            .context("PIN unlock failed — wrong PIN or corrupted vault.json");
    }
    open_vault(&vault, pin, binding.as_ref())
        .map(LiveCopy::Roots)
        .context("PIN unlock failed — wrong PIN or corrupted vault.json")
}

/// A listed copy, opened: its entries under the unlock key, and those under the
/// entry key where they open with the copy secret this device keeps, or the
/// words of why they did not.
fn open_listed_whole(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    opened: kotton_crypto::OpenedListed,
) -> Result<(CopyEntries, Option<&'static str>)> {
    let kotton_crypto::OpenedListed { master_secret, identity_key, cek, sealed } = opened;
    let (device_key, not_opened) = match open_listed_under_the_entry_key(rt, user_id, sealed) {
        Ok(key) => (Some(key), None),
        Err(words) => (None, Some(words)),
    };
    Ok((CopyEntries { master_secret, identity_key, cek, device_key }, not_opened))
}

/// Open the PIN vault and restore the operational roots it seals into memory
/// custody, and nowhere else.
///
/// The copy is opened under `pin`, a rotation's staged copy settled, and the
/// three roots the copy seals are taken straight into the person's entry in
/// memory ([`take_roots_from_copy`]), under their window or the default where
/// none is open: what is held after it is what the copy seals. Where the key log
/// does not install the identity key the copy seals, or cannot be read, the line
/// at `warn` says what brings the copy up to date
/// ([`copy_behind_the_key_log`]). The device key the copy seals is taken into
/// memory last ([`hold_device_key_from_copy`]).
pub async fn unlock_with_pin(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    let whole = open_the_copy_whole(rt, user_id, pin)?;
    let (roots, device_key, not_opened) = match whole {
        WholeCopy::Roots { roots, device_key, not_opened } => (roots, device_key, not_opened),
        WholeCopy::Listed { entries, not_opened } => {
            let taken = take_entries_from_copy(rt, user_id, &entries);
            if taken.is_ok() {
                settle_listed(rt, user_id, &entries);
                note_device_key_at_unlock(rt, user_id, entries.device_key.as_ref(), not_opened);
            }
            return taken;
        }
    };

    // We just opened the vault, so a durable sealed copy of these roots provably
    // exists — the same precondition `set_user_pin` establishes by writing one.
    let taken = take_roots_from_copy(rt, user_id, &roots);
    if taken.is_ok() {
        warn_if_behind_the_key_log(rt, user_id, Some(&roots.identity_key));
        hold_device_key_from_copy(rt, user_id, device_key.as_ref());
        note_device_key_at_unlock(rt, user_id, device_key.as_ref(), not_opened);
    }
    drop(roots);
    taken
}

/// The whole of what the person's copy opens to under `pin`, for the unlock and
/// the repair, which take it into custody, and no one else: the three roots, and the device
/// key where the copy seals one and this device opens it.
///
/// A copy in the earlier form, live or staged, is refused first, in its own
/// words ([`kotton_crypto::AN_EARLIER_FORM_IS_REFUSED`]), with nothing opened,
/// taken or written. Then the live copy is opened: it is what proves the
/// credential, so a wrong one is refused — and, on a counting binding, counted —
/// once, not once per file. Then a rotation that crashed between its append and
/// its rename is finished, where the credential that sealed its staged copy is in
/// hand. Last, the fourth entry of whichever copy stands is opened, once, with the
/// copy secret the device keeps for it; where it does not open the roots are
/// answered with no device key and the words of why, nothing is made and nothing
/// is written.
fn open_the_copy_whole(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<WholeCopy> {
    let dir = rt.base_dir().join("users").join(user_id);
    for file in [VAULT_FILE, STAGED_VAULT_FILE] {
        if read_copy(&dir.join(file))?.is_some_and(|copy| copy.is_in_the_earlier_form()) {
            anyhow::bail!("{}", kotton_crypto::AN_EARLIER_FORM_IS_REFUSED);
        }
    }
    let mut opened = match open_live_copy(rt, user_id, pin)? {
        LiveCopy::Roots(opened) => opened,
        LiveCopy::Listed(opened) => {
            let (entries, not_opened) = open_listed_whole(rt, user_id, opened)?;
            let live_identity_key = entries.identity_key.clone();
            let (entries, not_opened) =
                settle_staged_listed(rt, user_id, pin, live_identity_key.as_deref()).unwrap_or((entries, not_opened));
            return Ok(WholeCopy::Listed { entries, not_opened });
        }
    };
    if let Some(staged) = settle_staged_copy(rt, user_id, pin, &opened.roots.identity_key) {
        drop(std::mem::replace(&mut opened, staged).roots);
    }
    let Opened { roots, fourth } = opened;
    let (device_key, not_opened) = match fourth.map(|fourth| open_sealed_device_key(rt, user_id, fourth)) {
        None => (None, None),
        Some(Ok(key)) => (Some(key), None),
        Some(Err(words)) => (None, Some(words)),
    };
    Ok(WholeCopy::Roots { roots, device_key, not_opened })
}

/// What [`open_the_copy_whole`] answers. For a copy of the three roots: the
/// roots, the device key where the copy seals one and it opened, and the words
/// of why it did not where it seals one and it did not. For a copy in the listed
/// form: what it holds, its device key where it opened, and the words of why
/// where it did not. A rotation's staged copy is settled for
/// either, in the form the live copy is in.
enum WholeCopy {
    Roots { roots: OperationalRoots, device_key: Option<DeviceKey>, not_opened: Option<&'static str> },
    Listed { entries: CopyEntries, not_opened: Option<&'static str> },
}

/// What [`repair_roots_from_vault`] did: the labels it restored from the sealed
/// copy, the device key's last where the copy seals one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootsRepair {
    pub restored: Vec<String>,
}

/// **The repair: restore from the sealed copy, or say why it is not current.**
/// `kotton id unlock --repair` is the unlock that answers what it did. In order:
///
/// 1. **The copy is opened** under `pin`, and a rotation staged by a crash is
///    settled exactly as [`unlock_with_pin`] settles it.
/// 2. **The key log must install the identity key the copy seals**
///    ([`key_log_installs`] answering `Ok(true)`). Where it does not, or cannot
///    be read, the repair answers an error that says what brings the copy up to
///    date, with nothing taken into memory. A plain unlock takes the copy and
///    logs that line.
/// 3. **What the copy seals is taken into memory** as an unlock takes it.
///
/// Returns the labels restored from the copy, the device key's where the copy
/// seals one, which is taken last and does not answer for itself.
pub fn repair_roots_from_vault(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<RootsRepair> {
    let (roots, device_key, not_opened) = match open_the_copy_whole(rt, user_id, pin)? {
        WholeCopy::Roots { roots, device_key, not_opened } => (roots, device_key, not_opened),
        WholeCopy::Listed { entries, not_opened } => {
            let repaired = repair_listed_from(rt, user_id, &entries);
            if repaired.is_ok() {
                note_device_key_at_unlock(rt, user_id, entries.device_key.as_ref(), not_opened);
            }
            return repaired;
        }
    };
    let repaired = repair_from(rt, user_id, &roots, device_key.as_ref());
    if repaired.is_ok() {
        note_device_key_at_unlock(rt, user_id, device_key.as_ref(), not_opened);
    }
    drop(roots);
    repaired
}

/// The repair's refusal of a copy the key log does not show current
/// ([`copy_behind_the_key_log`]), before anything is taken from it.
fn refuse_a_copy_behind(rt: &dyn ProvisioningHost, user_id: &str, identity_key: Option<&[u8; 32]>) -> Result<()> {
    match copy_behind_the_key_log(rt, user_id, identity_key) {
        Some(said) => Err(anyhow!("{said}. Nothing was taken from the copy")),
        None => Ok(()),
    }
}

/// [`repair_roots_from_vault`]'s work for a copy in the listed form, once it is open.
fn repair_listed_from(rt: &dyn ProvisioningHost, user_id: &str, entries: &CopyEntries) -> Result<RootsRepair> {
    refuse_a_copy_behind(rt, user_id, entries.identity_key.as_deref())?;
    take_entries_from_copy(rt, user_id, entries)?;
    hold_device_key_from_copy(rt, user_id, entries.device_key.as_ref());
    let restored = entries.taken(user_id).into_iter().map(|(label, _)| label);
    Ok(RootsRepair { restored: restored.chain(entries.device_key.as_ref().map(|_| device_key_label(user_id))).collect() })
}

/// [`repair_roots_from_vault`]'s work, once the copy is open.
fn repair_from(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    roots: &OperationalRoots,
    device_key: Option<&DeviceKey>,
) -> Result<RootsRepair> {
    refuse_a_copy_behind(rt, user_id, Some(&roots.identity_key))?;
    take_roots_from_copy(rt, user_id, roots)?;
    hold_device_key_from_copy(rt, user_id, device_key);
    let restored = copy_roots(user_id, roots).into_iter().map(|(label, _)| label);
    Ok(RootsRepair { restored: restored.chain(device_key.map(|_| device_key_label(user_id))).collect() })
}

/// The three roots a sealed copy seals: the master secret, the identity key and
/// the content key, as [`OperationalRoots`] names them, and nothing else. What
/// [`open_vault_under`] answers, whatever the copy seals: a device key the copy
/// seals is not among it. Its bytes are zeroed when it is dropped.
pub struct ThreeRoots {
    pub master_secret: [u8; 32],
    pub identity_key: [u8; 32],
    pub cek: [u8; 32],
}

impl Drop for ThreeRoots {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.master_secret.zeroize();
        self.identity_key.zeroize();
        self.cek.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for ThreeRoots {}

/// Open this user's vault under `pin` and return the three roots it seals,
/// **without** restoring them anywhere: the master secret, the identity key and
/// the content key ([`ThreeRoots`]). A device key the copy seals is not answered:
/// it leaves provisioning in one way, taken into custody by an unlock and read
/// back as [`Held`] ([`read_device_key`]).
///
/// [`unlock_with_pin`] opens the same copy, whole, and then restores it. A caller
/// that must prove the credential before re-sealing — a rotation, which changes
/// one of the roots — uses this alone, so proving the credential never moves
/// custody.
pub fn open_vault_under(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<ThreeRoots> {
    match open_live_copy(rt, user_id, pin)? {
        LiveCopy::Roots(Opened { roots, fourth }) => {
            drop(fourth);
            let three = ThreeRoots { master_secret: roots.master_secret, identity_key: roots.identity_key, cek: roots.cek };
            drop(roots);
            Ok(three)
        }
        LiveCopy::Listed(opened) => match (opened.master_secret, opened.identity_key, opened.cek) {
            (Some(master_secret), Some(identity_key), Some((cek, _))) => {
                Ok(ThreeRoots { master_secret: *master_secret, identity_key: *identity_key, cek: *cek })
            }
            _ => anyhow::bail!(
                "the copy of the keys this device holds for '{user_id}' holds no identity key: this device joined \
                 under another of yours, which holds it"
            ),
        },
    }
}

/// Resolve a user's operational VFS Content Encryption Key from custody.
///
/// The CEK is one of the two random data roots: `create_user` fills it from
/// `generate_cek`, a `Full` enrollment delivers it, and an unlock or a recovery
/// restores it. It derives from nothing. It is read in priority order:
/// - the stored **random operational CEK** (`operational_cek`);
/// - failing that, a CEK derived from a **`seed32`** custody holds.
///   Nothing writes a seed; this is only a read fallback for a store that has
///   one. Its siblings read the same fallback: `core/record`'s
///   `user_record_store` and `core/kuserd`'s `resolve_master` for
///   `master_secret`, and `core/peer`'s `resolve_root` for both roots. A fourth
///   reader, `core/peer`'s `user_has_cek` (through `load_seed32_opt`), asks only
///   whether a seed is present.
///
/// The stored root is read first, so a store holding both answers with the
/// random CEK. Returns `None` when neither is present (a blind relay, or a locked
/// session): the VFS then falls back to plaintext storage / `NoCek` on decrypt,
/// unchanged.
///
/// Note: this resolves only the VFS object-storage CEK. The per-user records.db
/// key, the event-log HMAC key and the history-log key derive from the other
/// random root, `master_secret` ([`resolve_master_secret`]), which is **not**
/// delivered by enrollment — an enrolled node cannot open those until a later
/// slice distributes it.
///
/// A store that could not be read is an error, never "absent": taken for
/// absent, the read fell through to the `seed32` fallback and answered with a
/// key derived from another root, and a caller that wrote it back replaced the
/// one it could not read
/// (`TASK-a-key-the-store-cannot-read-is-taken-for-no-key-and-a-new-one-is-minted`).
pub fn resolve_operational_cek(
    secrets: &(dyn SecretsStore + Send + Sync),
    user_id: &str,
) -> Result<Option<[u8; 32]>> {
    let decode32 = |hex: String| -> Option<[u8; 32]> {
        hex::decode(hex).ok().and_then(|b| b.try_into().ok())
    };

    if let Some(cek) = read_root(secrets, &kdf_labels::operational_cek(user_id))?.and_then(decode32) {
        return Ok(Some(cek));
    }

    // The read fallback: a store that holds a `seed32` and no stored CEK reads
    // the CEK as derived from it. Nothing writes a seed.
    Ok(read_root(secrets, &kdf_labels::seed32_keychain_key(user_id))?
        .and_then(decode32)
        .map(|seed| derive_cek(&seed)))
}

/// One root's stored text: `Ok(None)` only when the store answered that it holds
/// none, and the store's own error, naming the label, when it could not answer.
fn read_root(secrets: &(dyn SecretsStore + Send + Sync), label: &str) -> Result<Option<String>> {
    secrets
        .get_secret(label)
        .map_err(|e| anyhow!("could not read {label} from the secrets store: {e}"))
}

/// Read `master_secret` from the secrets store, if this node holds it — and the
/// store's error when it could not be read, which is not "does not hold it".
pub fn resolve_master_secret(
    secrets: &(dyn SecretsStore + Send + Sync),
    user_id: &str,
) -> Result<Option<[u8; 32]>> {
    Ok(read_root(secrets, &kdf_labels::master_secret_keychain_key(user_id))?
        .and_then(|hex| hex::decode(hex).ok())
        .and_then(|b| b.try_into().ok()))
}

/// Hold `roots` as `user_id`'s in memory custody, with no copy written. For cases.
#[cfg(test)]
fn store_operational_roots(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots) {
    take_roots_from_copy(rt, user_id, roots).unwrap();
}

#[cfg(test)]
mod recovery_set_tests {
    use super::*;

    fn seed(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    /// A legacy single bundle on disk (pre-fix shape) still opens under its
    /// phrase, and adding a second phrase preserves it: `read` falls back to the
    /// `legacy` slot for the old phrase and finds the keyed copy for the new one.
    #[test]
    fn a_legacy_bundle_survives_a_second_phrase() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::fs::create_dir_all(base.join("users").join("u")).unwrap();

        // Write a pre-fix bare bundle directly, sealed under seed A.
        let (ms, cek) = ([1u8; 32], [2u8; 32]);
        let a = seed(0xAA);
        let legacy = RecoveryBundle {
            master_secret: wrap_master_secret_recovery(&a, &ms).unwrap(),
            identity_key: None,
            cek: wrap_cek_recovery(&a, &cek, 0).unwrap(),
            made: None,
        };
        std::fs::write(
            recovery_bundle_path(base, "u"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        // A second phrase (seed B) is added the normal way.
        let b = seed(0xBB);
        write_recovery_bundle(base, "u", &b, &ms, &cek).unwrap();

        // Both open. The legacy phrase falls back to the un-keyed slot; the new
        // one is found under its key.
        let da = read_recovery_bundle(base, "u", &a).unwrap().expect("legacy phrase opens");
        let db = read_recovery_bundle(base, "u", &b).unwrap().expect("new phrase opens");
        assert_eq!(da.master_secret, ms);
        assert_eq!(db.master_secret, ms);
        assert_eq!(da.cek, cek);
        assert_eq!(db.cek, cek);
    }

    /// The copy as it was made before copies were signed, beside the others in the file.
    fn write_recovery_bundle(base: &Path, user_id: &str, seed32: &[u8; 32], ms: &[u8; 32], cek: &[u8; 32]) -> Result<()> {
        write_copy_beside(base, user_id, seed32, sealed_copy_under(seed32, ms, cek)?, None, None)
    }

    /// The identity the cases below sign under, and its log answering the phrases in `of`.
    fn her_log(of: &[u8]) -> (ed25519_dalek::SigningKey, Vec<kotton_wire::kel::KelEvent>) {
        let identity = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let set: Vec<_> = of.iter().map(|n| authority_of(&authority_key_hex(&seed(*n))).unwrap()).collect();
        let log = vec![kotton_crypto::kel_verify::build_inception(&identity, &set)];
        (identity, log)
    }

    /// A file that holds `copy` under phrase `n`'s words.
    fn file_of(n: u8, copy: RecoveryBundle) -> String {
        serde_json::to_string(&RecoveryBundleSet::of(Copies::from([(authority_key_hex(&seed(n)), copy)]), Default::default())).unwrap()
    }

    /// A copy under phrase `n`, its nonces drawn now.
    fn unsigned(n: u8) -> RecoveryBundle {
        sealed_copy_under(&seed(n), &[1; 32], &[2; 32]).unwrap()
    }

    /// The vector: the identity of seed `07` 32 times, at an event whose digest is `0b` 32 times,
    /// signs a copy filed under the authority `0c` 32 times. The signature is OpenSSL's over these
    /// bytes.
    #[test]
    fn a_copy_is_signed_where_it_is_made_and_the_signature_covers_every_sealed_byte() {
        let hex_of = |byte: &str, n: usize| byte.repeat(n);
        let vector: RecoveryBundle = serde_json::from_value(serde_json::json!({
            "master_secret": { "version": 1, "nonce": hex_of("a1", 12), "ciphertext": hex_of("a2", 48) },
            "cek": { "version": 1, "epoch": 0, "nonce": hex_of("b1", 12), "ciphertext": hex_of("b2", 48) },
        }))
        .unwrap();
        let canonical = format!(
            r#"{{"cek":{{"ciphertext":"{}","epoch":0,"nonce":"{}","version":1}},"master_secret":{{"ciphertext":"{}","nonce":"{}","version":1}}}}"#,
            hex_of("b2", 48),
            hex_of("b1", 12),
            hex_of("a2", 48),
            hex_of("a1", 12),
        );
        let signs = [&b"kotton-recovery-copy-v1\0"[..], &[0x0b; 32], &[0x0c; 32], canonical.as_bytes()].concat();
        assert_eq!(kotton_crypto::recovery_copy::message(&vector.sealed().unwrap(), &[0x0c; 32], &[0x0b; 32]), signs);
        let (identity, log) = her_log(&[0xA0, 0xB0]);
        let signature = kotton_crypto::recovery_copy::sign(&canonical, &[0x0c; 32], &[0x0b; 32], &identity);
        assert_eq!(hex::encode(signature), SIGNATURE);

        // As the write makes it, and as any other file of it reads.
        let tmp = tempfile::tempdir().unwrap();
        let made = MadeAt { identity: &identity, event: &log[0] };
        super::write_recovery_bundle(tmp.path(), "u", &seed(0xA0), &[1; 32], &[2; 32], &made).unwrap();
        let words = authority_key_hex(&seed(0xA0));
        let copy = || load_recovery_set(tmp.path(), "u").unwrap().unwrap().copies.remove(&words).unwrap();
        assert!(copy().is_signed(&words, &log));

        // Each member of what was sealed, changed in one digit or one number.
        let as_json = serde_json::to_value(copy()).unwrap();
        let mut changed = 0;
        for root in ["master_secret", "cek"] {
            for (member, value) in as_json[root].as_object().unwrap() {
                let digits = value.as_str().map_or(1, str::len);
                for at in 0..digits {
                    let mut other = as_json.clone();
                    other[root][member] = match value.as_str() {
                        Some(text) => {
                            let digit = if &text[at..=at] == "0" { "1" } else { "0" };
                            format!("{}{digit}{}", &text[..at], &text[at + 1..]).into()
                        }
                        None => (value.as_u64().unwrap() + 1).into(),
                    };
                    let other: RecoveryBundle = serde_json::from_value(other).unwrap();
                    assert!(!other.is_signed(&words, &log), "{root}.{member}, digit {at}");
                    changed += 1;
                }
            }
        }
        assert_eq!(changed, 2 * (24 + 96 + 1) + 1, "a member was not read");

        // Another event of the same log, one the log does not hold, and no event.
        let more = kotton_crypto::kel_verify::build_add_recovery(&log[0], &[[9; 32]], &identity);
        let longer = [log[0].clone(), more.clone()];
        assert!(copy().is_signed(&words, &longer));
        for event in [hex::encode(kotton_crypto::kel_verify::digest(&more)), hex_of("0b", 32), String::new()] {
            let mut other = copy();
            other.made.as_mut().unwrap().event = event.clone();
            assert!(!other.is_signed(&words, &longer), "at event `{event}`");
        }
        // Another key, at the event the log holds.
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let made = MadeAt { identity: &stranger, event: &log[0] };
        assert!(!unsigned(0xA0).signed(&words, &made).unwrap().is_signed(&words, &log));
        assert!(!unsigned(0xA0).is_signed(&words, &log));
    }

    const SIGNATURE: &str = "a00c597c1364dbabf727d0ce10a26b081253e24340e964bff8e2d1751407a01b431e4ed1b55727886b7d0e1450259866afa906e11a73ee56ca3317f7da090a08";

    /// **A signed copy is of the words it was made for.** Filed under another set's key, or under
    /// none, it does not check, and a node that holds or is handed it there keeps the other.
    #[test]
    fn a_signed_copy_filed_under_another_sets_key_is_refused() {
        let (identity, log) = her_log(&[0xA0, 0xB0]);
        let made = MadeAt { identity: &identity, event: &log[0] };
        let [a, b] = [0xA0, 0xB0].map(|n| authority_key_hex(&seed(n)));
        let of_a = || unsigned(0xA0).signed(&a, &made).unwrap();
        assert!(of_a().is_signed(&a, &log));
        for words in [&b, UNKEYED, "no hex"] {
            assert!(!of_a().is_signed(words, &log), "under `{words}`");
        }
        let of_none = unsigned(0xA0).signed(UNKEYED, &made).unwrap();
        assert!(of_none.is_signed(UNKEYED, &log) && !of_none.is_signed(&a, &log));

        let of_b = file_of(0xB0, unsigned(0xB0).signed(&b, &made).unwrap());
        for (kept, delivered) in [(file_of(0xB0, of_a()), &of_b), (of_b.clone(), &file_of(0xB0, of_a()))] {
            assert_eq!(kept_after(&log, &kept, delivered), serde_json::from_str::<serde_json::Value>(&of_b).unwrap());
        }
        assert_eq!(recovery_copies_to_hand(None, Some(&file_of(0xB0, of_a())), &log).unwrap(), ToHand::OnlyUnchecked);
    }

    /// What a node whose log is `log` and whose file is `kept` keeps after `delivered`, less the
    /// note of what came unsigned.
    fn kept_after(log: &[kotton_wire::kel::KelEvent], kept: &str, delivered: &str) -> serde_json::Value {
        let tmp = tempfile::tempdir().unwrap();
        crate::kel_store::save_chain(tmp.path(), "u", log).unwrap();
        write_recovery_file(tmp.path(), "u", kept).unwrap();
        keep_delivered_recovery_copies(tmp.path(), "u", delivered).unwrap();
        let mut file: serde_json::Value = serde_json::from_str(&read_recovery_bundle_raw(tmp.path(), "u").unwrap().unwrap()).unwrap();
        file.as_object_mut().unwrap().remove("taken");
        file
    }

    /// **Of two copies under one set of words, a node keeps the one its log shows the identity
    /// signed**, and the one it had where it shows that of both or of neither. So it does of the
    /// un-keyed copy.
    #[test]
    fn a_host_keeps_the_signed_copy_over_one_it_cannot_check() {
        let (identity, log) = her_log(&[0xA0]);
        let made = MadeAt { identity: &identity, event: &log[0] };
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let words = authority_key_hex(&seed(0xA0));
        let keyed = |copy: RecoveryBundle| file_of(0xA0, copy);
        let bare = |copy: RecoveryBundle| serde_json::to_string(&RecoveryBundleSet { legacy: Some(copy), ..Default::default() }).unwrap();
        for (words, file) in [(words.as_str(), &keyed as &dyn Fn(RecoveryBundle) -> String), (UNKEYED, &bare)] {
            let signed = || file(unsigned(0xA0).signed(words, &made).unwrap());
            let plain = || file(unsigned(0xA0));
            let by_another = || file(unsigned(0xA0).signed(words, &MadeAt { identity: &stranger, event: &log[0] }).unwrap());
            for (case, kept, delivered, takes) in [
                ("unsigned kept, signed delivered", plain(), signed(), true),
                ("another's signature kept, signed delivered", by_another(), signed(), true),
                ("signed kept, unsigned delivered", signed(), plain(), false),
                ("signed kept, another's signature delivered", signed(), by_another(), false),
                ("both signed", signed(), signed(), false),
                ("neither signed", plain(), plain(), false),
                ("neither checked", plain(), by_another(), false),
            ] {
                let stands: serde_json::Value = serde_json::from_str(if takes { &delivered } else { &kept }).unwrap();
                assert_eq!(kept_after(&log, &kept, &delivered), stands, "{case}, under `{words}`");
            }
        }
    }

    /// **A computer keeps from a host only a copy its log shows signed**, under words and under
    /// none: a signed one where it held none or one it cannot check, and never one it cannot
    /// check, whatever it held. One held under words the log answers no longer is dropped, where a
    /// copy is served and where none is. What changes nothing writes nothing.
    #[test]
    fn a_computer_keeps_from_a_host_only_a_copy_its_log_shows_signed() {
        let (identity, log) = her_log(&[0xA0]);
        let made = MadeAt { identity: &identity, event: &log[0] };
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        crate::kel_store::save_chain(base, "u", &log).unwrap();
        // What is held once `offered` was, and whether the file was written.
        let keeps = |held: Option<&str>, offered: Option<&str>| {
            let path = recovery_bundle_path(base, "u");
            let _ = std::fs::remove_file(&path);
            if let Some(held) = held {
                write_recovery_file(base, "u", held).unwrap();
            }
            keep_checked_recovery_copies(base, "u", offered).unwrap();
            read_recovery_bundle_raw(base, "u").unwrap()
        };
        let value = |file: &str| serde_json::from_str::<serde_json::Value>(file).unwrap();

        let words = authority_key_hex(&seed(0xA0));
        let keyed = |copy: RecoveryBundle| file_of(0xA0, copy);
        let bare = |copy: RecoveryBundle| serde_json::to_string(&RecoveryBundleSet { legacy: Some(copy), ..Default::default() }).unwrap();
        for (words, file) in [(words.as_str(), &keyed as &dyn Fn(RecoveryBundle) -> String), (UNKEYED, &bare)] {
            let signed = || file(unsigned(0xA0).signed(words, &made).unwrap());
            let plain = || file(unsigned(0xA0));
            let by_another = || file(unsigned(0xA0).signed(words, &MadeAt { identity: &stranger, event: &log[0] }).unwrap());
            for (case, held, offered, takes) in [
                ("none held, signed", None, signed(), true),
                ("none held, unsigned", None, plain(), false),
                ("none held, another's signature", None, by_another(), false),
                ("unsigned held, signed", Some(plain()), signed(), true),
                ("unsigned held, unsigned", Some(plain()), plain(), false),
                ("signed held, unsigned", Some(signed()), plain(), false),
                ("signed held, signed", Some(signed()), signed(), false),
            ] {
                let stands = keeps(held.as_deref(), Some(&offered));
                match takes {
                    true => assert_eq!(value(&stands.expect(case)), value(&offered), "{case}, under `{words}`"),
                    false => assert_eq!(stands, held, "{case}, under `{words}`: the file was written"),
                }
            }
        }

        let signed = |n: u8| unsigned(n).signed(&authority_key_hex(&seed(n)), &made).unwrap();
        let both = RecoveryBundleSet::of([0xA0, 0xB0].map(|n| (authority_key_hex(&seed(n)), signed(n))).into(), Default::default());
        let (both, retired) = (serde_json::to_string(&both).unwrap(), file_of(0xB0, signed(0xB0)));
        for offered in [None, Some(retired.as_str())] {
            let stands = value(&keeps(Some(&both), offered).unwrap());
            assert_eq!(stands["copies"].as_object().unwrap().keys().collect::<Vec<_>>(), [&words], "served {offered:?}");
        }
        assert_eq!(keeps(None, Some(&retired)), None, "a copy under words the log does not answer");

        // By a log that answers nobody, nothing is kept and nothing dropped.
        crate::kel_store::save_chain(base, "u", &her_log(&[]).1).unwrap();
        assert_eq!(keeps(None, Some(&both)), None);
        assert_eq!(keeps(Some(&both), None), Some(both));
    }

    /// **A copy signed before the identity rotated still checks, at its event**, and the key the
    /// rotation installed does not check there. The key it retired does not check after it.
    #[test]
    fn a_copy_signed_before_the_identity_rotated_still_checks_at_its_event() {
        let (before, mut log) = her_log(&[0xA0]);
        let after = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        log.push(kotton_crypto::kel_verify::rotation_by_phrase(&log, &seed(0xA0), &after, 0).unwrap());
        let words = authority_key_hex(&seed(0xA0));
        for (identity, at, checks) in [(&before, 0, true), (&after, 1, true), (&after, 0, false), (&before, 1, false)] {
            let copy = unsigned(0xA0).signed(&words, &MadeAt { identity, event: &log[at] }).unwrap();
            assert_eq!(copy.is_signed(&words, &log), checks, "{:?} at event {at}", identity.verifying_key());
        }
    }

    /// **A copy made here before copies were signed is signed when it is next handed on, once**, by
    /// the key the log names now and by no other. One that came from another holder with no
    /// signature is handed as it came.
    #[test]
    fn a_copy_made_here_is_signed_when_it_is_next_handed_on() {
        let (identity, log) = her_log(&[0xA0, 0xB0]);
        let [a, b] = [0xA0, 0xB0].map(|n| authority_key_hex(&seed(n)));
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        assert!(own_copies_to_hand(base, "u", Some(&identity)).unwrap().is_none(), "no file");
        crate::kel_store::save_chain(base, "u", &log).unwrap();
        write_recovery_bundle(base, "u", &seed(0xA0), &[1; 32], &[2; 32]).unwrap();
        keep_delivered_recovery_copies(base, "u", &file_of(0xB0, unsigned(0xB0))).unwrap();

        let handed = |identity: Option<&ed25519_dalek::SigningKey>| {
            let text = own_copies_to_hand(base, "u", identity).unwrap().unwrap();
            assert!(!text.contains("taken"), "{text}");
            let set = RecoveryBundleSet::parse(&text).unwrap();
            (text, [&a, &b].map(|words| set.copies.get(words).is_some_and(|copy| copy.is_signed(words, &log))))
        };
        assert_eq!(handed(None).1, [false, false], "a device that holds no identity signs nothing");
        assert_eq!(handed(Some(&ed25519_dalek::SigningKey::from_bytes(&[8; 32]))).1, [false, false], "nor does a key the log does not name");
        let first = handed(Some(&identity));
        assert_eq!(first.1, [true, false]);
        // At a later event the copy is the one signed first.
        let more = kotton_crypto::kel_verify::build_add_recovery(
            &log[0],
            &[&a, &b, &authority_key_hex(&seed(0xC0))].map(|words| authority_of(words).unwrap()),
            &identity,
        );
        crate::kel_store::extend(base, "u", &[more]).unwrap();
        assert!(handed(Some(&identity)).0 == first.0, "it was signed again");

        // A device that recovered: what it was served is not its own, and what it seals is.
        write_recovery_bundle_raw(base, "u", &file_of(0xB0, unsigned(0xB0))).unwrap();
        let served = handed(Some(&identity)).0;
        assert!(!served.contains("made"), "{served}");
        write_recovery_bundle(base, "u", &seed(0xB0), &[1; 32], &[2; 32]).unwrap();
        assert!(handed(Some(&identity)).0.contains("made"), "its own is signed");
    }

    /// **What a move hands on**: this device's copy where the log shows that of it, or where the
    /// other holder's does not check; the other's where it alone checks; and nothing where the one
    /// copy for some words is the other's and does not check. Of an un-keyed one of the other's
    /// that does not check, nothing is handed by a device that keeps no copy.
    #[test]
    fn a_move_hands_its_own_copies_and_those_it_has_checked() {
        let (identity, log) = her_log(&[0xA0, 0xB0]);
        let made = MadeAt { identity: &identity, event: &log[0] };
        let signed = |n: u8| file_of(n, unsigned(n).signed(&authority_key_hex(&seed(n)), &made).unwrap());
        let plain = |n: u8| file_of(n, unsigned(n));
        let hands = |mine: Option<&str>, theirs: Option<&str>| recovery_copies_to_hand(mine, theirs, &log).unwrap();
        let same = |handed: ToHand, file: &str| match handed {
            ToHand::Copies(text) => {
                let value = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
                value(&text) == value(file)
            }
            _ => false,
        };
        let (mine, theirs, old, other) = (signed(0xA0), signed(0xA0), plain(0xA0), plain(0xA0));
        assert!(same(hands(Some(&mine), Some(&theirs)), &mine));
        assert!(same(hands(Some(&old), Some(&theirs)), &theirs));
        assert!(same(hands(Some(&old), Some(&other)), &old));
        assert!(same(hands(None, Some(&theirs)), &theirs));
        assert_eq!(hands(None, Some(&other)), ToHand::OnlyUnchecked);
        assert_eq!(hands(Some(&signed(0xB0)), Some(&other)), ToHand::OnlyUnchecked, "one set of two");
        assert_eq!(hands(None, None), ToHand::Nothing);
        assert_eq!(hands(None, Some(&plain(0xC0))), ToHand::Nothing, "words the log answers no claim by");

        let bare = serde_json::to_string(&unsigned(0xA0)).unwrap();
        assert_eq!(hands(None, Some(&bare)), ToHand::OnlyUnchecked);
        assert!(same(hands(Some(&mine), Some(&bare)), &mine));

        // Read back, the other's copy that does not check is not one of the two.
        let serves = |served: &str, mine, theirs| serves_every_copy(served, mine, theirs, &log).unwrap();
        assert!(serves(&mine, Some(&mine), Some(&theirs)) && serves(&theirs, Some(&mine), Some(&theirs)));
        assert!(!serves(&other, Some(&mine), Some(&other)));
    }

    /// **Each set of words the log lets the person back in with is counted, and those with a
    /// copy**: a copy of other words and the un-keyed one count for none, and after a recovery the
    /// set that made it is the one that stands, by the copy under its first key.
    #[test]
    fn the_words_with_a_copy_are_those_the_log_lets_the_person_back_in_with() {
        let (_, mut log) = her_log(&[0xA0, 0xB0]);
        let next = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let plain = |n: u8| file_of(n, unsigned(n));
        let bare = serde_json::to_string(&unsigned(0xA0)).unwrap();
        let counts = |file: Option<&str>, log: &[_]| words_with_a_copy(file, log).unwrap();
        assert_eq!(counts(Some(&plain(0xA0)), &her_log(&[]).1), (0, 0));
        assert_eq!(counts(Some(&plain(0xA0)), &log), (2, 1));
        for file in [None, Some(plain(0xC0)), Some(bare)] {
            assert_eq!(counts(file.as_deref(), &log), (2, 0), "{file:?}");
        }
        log.push(kotton_crypto::kel_verify::rotation_by_phrase(&log, &seed(0xA0), &next, 0).unwrap());
        assert_eq!(counts(Some(&plain(0xA0)), &log), (1, 1));
        assert_eq!(counts(Some(&plain(0xB0)), &log), (1, 0));
    }

    /// The first rung of each phrase in `of`, as a log that answers them gives it.
    fn answers(of: &[u8]) -> std::collections::BTreeSet<[u8; 32]> {
        of.iter()
            .map(|n| kotton_crypto::kel_verify::kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed(*n), 0)))
            .collect()
    }

    /// Which of the phrases 0xA0, 0xB0, 0xC0 and 0xD0 open a copy in the file under `base`.
    fn opens(base: &Path) -> [bool; 4] {
        [0xA0, 0xB0, 0xC0, 0xD0].map(|n| {
            read_recovery_bundle(base, "u", &seed(n)).unwrap().is_some_and(|d| d.master_secret == [1; 32] && d.cek == [2; 32])
        })
    }

    /// **After a rotation the file holds the copy under the words used and those the log still
    /// answers**, and words added after it are sealed beside them. A write leaves nothing
    /// beside the file it replaced.
    #[test]
    fn after_a_rotation_the_file_holds_the_copies_the_log_answers() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let (ms, cek) = ([1u8; 32], [2u8; 32]);
        for n in [0xA0, 0xB0, 0xC0] {
            write_recovery_bundle(base, "u", &seed(n), &ms, &cek).unwrap();
        }
        let (identity, log) = her_log(&[0xB0]);
        let made = MadeAt { identity: &identity, event: &log[0] };
        write_recovery_bundle_after_a_rotation(base, "u", &seed(0xB0), &ms, &cek, &made, &answers(&[0xA0, 0xB0])).unwrap();
        assert_eq!(opens(base), [true, true, false, false]);
        assert_eq!(recovery_authority_count(base, "u"), 2);
        write_recovery_bundle(base, "u", &seed(0xD0), &ms, &cek).unwrap();
        assert_eq!(opens(base), [true, true, false, true]);
        let left: Vec<_> = std::fs::read_dir(base.join("users/u")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["recovery.json"], "a write left a file beside the one it replaced");
    }

    /// **A node keeps the copies its log answers, whatever a delivery holds or lacks.** The
    /// un-keyed copy it had stands, and an un-keyed one is taken where it had none; a copy
    /// delivered under words its log does not answer is not kept; a delivery that is no bundle,
    /// and one to a node whose log answers nobody, is refused, and the file is as it was.
    #[test]
    fn a_node_keeps_the_copies_its_log_answers() {
        let (ms, cek) = ([1u8; 32], [2u8; 32]);
        let copies = |of: &[u8]| {
            let tmp = tempfile::tempdir().unwrap();
            for n in of {
                write_recovery_bundle(tmp.path(), "u", &seed(*n), &ms, &cek).unwrap();
            }
            read_recovery_bundle_raw(tmp.path(), "u").unwrap().unwrap()
        };
        let bare = |n: u8| serde_json::to_string(&sealed_copy_under(&seed(n), &ms, &cek).unwrap()).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        // Delivered to a node whose log answers the phrases in `of`.
        let deliver = |json: &str, of: &[u8]| {
            let set: Vec<_> = answers(of).into_iter().collect();
            let log = kotton_crypto::kel_verify::build_inception(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]), &set);
            crate::kel_store::save_chain(base, "u", &[log]).unwrap();
            keep_delivered_recovery_copies(base, "u", json)
        };

        deliver(&bare(0xA0), &[0xA0]).unwrap();
        assert_eq!(opens(base), [true, false, false, false], "an un-keyed copy, the first delivered");
        deliver(&bare(0xD0), &[0xA0]).unwrap();
        assert_eq!(opens(base), [true, false, false, false], "the un-keyed copy it had stands");
        deliver(&copies(&[0xB0]), &[0xA0, 0xB0]).unwrap();
        deliver(&copies(&[0xC0, 0xD0]), &[0xA0, 0xB0, 0xC0]).unwrap();
        assert_eq!(opens(base), [true, true, true, false], "a delivery that lacks a copy drops none");

        let before = read_recovery_bundle_raw(base, "u").unwrap();
        assert!(deliver("{}", &[0xA0]).is_err());
        assert!(deliver(&copies(&[0xD0]), &[]).is_err());
        assert_eq!(read_recovery_bundle_raw(base, "u").unwrap(), before, "a refusal changed the file");
        deliver(r#"{"copies":{}}"#, &[0xA0, 0xC0]).unwrap();
        assert_eq!(opens(base), [true, false, true, false], "a copy under words the log answers no longer is kept");
    }

    /// **Deliveries at once, while words are added, drop no copy the log answers.** One device
    /// adds a set of words at a time: the node's log is extended by the event that commits them,
    /// and their copy, alone, is delivered. Two threads meanwhile deliver a file from before any
    /// of them, again and again. When all are done a copy opens under every set the log answers.
    #[test]
    fn deliveries_at_once_while_words_are_added_drop_no_copy_the_log_answers() {
        use kotton_crypto::kel_verify::{build_add_recovery, build_inception, kel_recovery_pubkey};
        use std::sync::atomic::{AtomicBool, Ordering};
        const ADDED: u8 = 40;
        let (ms, cek) = ([1u8; 32], [2u8; 32]);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let rung = |n: u8| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed(n), 0));
        // The copy under each phrase, alone in a file, as a device sends it.
        let copies: Vec<String> = (0..=ADDED)
            .map(|n| {
                let copy = std::collections::BTreeMap::from([(hex::encode(rung(n)), sealed_copy_under(&seed(n), &ms, &cek).unwrap())]);
                serde_json::json!({ "copies": copy }).to_string()
            })
            .collect();
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let mut set = vec![rung(0)];
        let mut tip = build_inception(&sk, &set);
        crate::kel_store::extend(base, "u", std::slice::from_ref(&tip)).unwrap();

        let done = AtomicBool::new(false);
        std::thread::scope(|threads| {
            for _ in 0..2 {
                threads.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        keep_delivered_recovery_copies(base, "u", &copies[0]).unwrap();
                    }
                });
            }
            for n in 1..=ADDED {
                set.push(rung(n));
                tip = build_add_recovery(&tip, &set, &sk);
                crate::kel_store::extend(base, "u", std::slice::from_ref(&tip)).unwrap();
                keep_delivered_recovery_copies(base, "u", &copies[usize::from(n)]).unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });

        let lost: Vec<u8> = (0..=ADDED).filter(|n| read_recovery_bundle(base, "u", &seed(*n)).unwrap().is_none()).collect();
        assert!(lost.is_empty(), "the log answers {} sets and no copy is kept under {lost:?}", set.len());
    }

    /// **A delivery that waited for a write keeps by the log as it stands after it.** A delivery
    /// of an older file waits while another write holds the file. Before that write is done, the
    /// log is extended by the event that commits a second set of words and their copy is
    /// written. The delivery then finishes, and both copies open. The wait before the log is
    /// extended is for a delivery that would read it early; one that is slow to start passes.
    #[test]
    fn a_delivery_that_waited_keeps_by_the_log_as_it_stands_after() {
        use kotton_crypto::kel_verify::{build_add_recovery, build_inception, kel_recovery_pubkey};
        let (ms, cek) = ([1u8; 32], [2u8; 32]);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let rung = |n: u8| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed(n), 0));
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let first = build_inception(&sk, &[rung(0xA0)]);
        crate::kel_store::extend(base, "u", std::slice::from_ref(&first)).unwrap();
        write_recovery_bundle(base, "u", &seed(0xA0), &ms, &cek).unwrap();
        let older = read_recovery_bundle_raw(base, "u").unwrap().unwrap();

        let writing = one_write_at_a_time();
        std::thread::scope(|threads| {
            let delivery = threads.spawn(|| keep_delivered_recovery_copies(base, "u", &older));
            std::thread::sleep(std::time::Duration::from_millis(300));
            let second = build_add_recovery(&first, &[rung(0xA0), rung(0xB0)], &sk);
            crate::kel_store::extend(base, "u", std::slice::from_ref(&second)).unwrap();
            let mut set = load_recovery_set(base, "u").unwrap().unwrap();
            set.copies.insert(authority_key_hex(&seed(0xB0)), sealed_copy_under(&seed(0xB0), &ms, &cek).unwrap());
            write_recovery_set(base, "u", &set).unwrap();
            drop(writing);
            delivery.join().unwrap().unwrap();
        });
        assert_eq!(opens(base), [true, true, false, false]);
    }

    /// `recovery_authority_count` reads what `write_recovery_bundle` wrote, with
    /// no key, no daemon and no session — the property `kotton device reset`
    /// stands on, since the person asking to start fresh is often the one whose
    /// install will not start.
    ///
    /// Written against the real writer rather than a handmade fixture: a file
    /// that fails to parse counts as `0`, which is the same answer as "no
    /// phrase", so a test that built its own JSON could pass while the function
    /// read nothing at all.
    #[test]
    fn the_authority_count_is_readable_from_the_file_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::fs::create_dir_all(base.join("users").join("u")).unwrap();

        assert_eq!(
            recovery_authority_count(base, "u"),
            0,
            "a user who has set up no phrase has no authority"
        );

        let (ms, cek) = ([1u8; 32], [2u8; 32]);
        write_recovery_bundle(base, "u", &seed(0xA1), &ms, &cek).unwrap();
        assert_eq!(recovery_authority_count(base, "u"), 1);

        // A second phrase grows the set rather than replacing it
        // (`TASK-a-second-recovery-phrase-silently-disinherits-the-first`), so
        // the count follows it.
        write_recovery_bundle(base, "u", &seed(0xB2), &ms, &cek).unwrap();
        assert_eq!(recovery_authority_count(base, "u"), 2);
    }

    /// A legacy un-keyed bundle counts as one authority.
    ///
    /// Its phrase is unrecorded, not missing — the copy opens for whoever holds
    /// the phrase that sealed it. Counting it as `0` would tell a person their
    /// identity does not come back when it does.
    #[test]
    fn a_legacy_bundle_counts_as_one_authority() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::fs::create_dir_all(base.join("users").join("u")).unwrap();
        let (ms, cek) = ([5u8; 32], [6u8; 32]);
        let a = seed(0xD4);
        let legacy = RecoveryBundle {
            master_secret: wrap_master_secret_recovery(&a, &ms).unwrap(),
            identity_key: None,
            cek: wrap_cek_recovery(&a, &cek, 0).unwrap(),
            made: None,
        };
        std::fs::write(
            recovery_bundle_path(base, "u"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        assert_eq!(recovery_authority_count(base, "u"), 1);
    }

    /// A file that cannot be parsed counts as **no** authority.
    ///
    /// The safe direction, deliberately. The listing's job is to warn that an
    /// identity may not come back: over-warning costs a person some caution,
    /// under-warning costs them the identity. Claiming a phrase is set up when
    /// the file is unreadable is the failure that matters.
    #[test]
    fn an_unreadable_bundle_counts_as_none() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::fs::create_dir_all(base.join("users").join("u")).unwrap();
        std::fs::write(recovery_bundle_path(base, "u"), b"{ not json").unwrap();
        assert_eq!(recovery_authority_count(base, "u"), 0);
    }

    /// Re-writing a phrase's own copy retires the legacy slot once that phrase
    /// has a keyed home — the fallback does not linger forever.
    #[test]
    fn writing_the_legacy_phrases_own_copy_retires_the_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::fs::create_dir_all(base.join("users").join("u")).unwrap();
        let (ms, cek) = ([3u8; 32], [4u8; 32]);
        let a = seed(0xCC);
        let legacy = RecoveryBundle {
            master_secret: wrap_master_secret_recovery(&a, &ms).unwrap(),
            identity_key: None,
            cek: wrap_cek_recovery(&a, &cek, 0).unwrap(),
            made: None,
        };
        std::fs::write(
            recovery_bundle_path(base, "u"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        // Writing seed A's own copy files it under A's key and clears the slot.
        write_recovery_bundle(base, "u", &a, &ms, &cek).unwrap();
        let set = load_recovery_set(base, "u").unwrap().unwrap();
        assert!(set.legacy.is_none(), "the legacy slot is retired once its phrase has a key");
        assert_eq!(set.copies.len(), 1);
        assert_eq!(read_recovery_bundle(base, "u", &a).unwrap().unwrap().master_secret, ms);
    }
}

/// The credential ladder, end to end, on a machine with no TPM
/// (TASK-the-enclave-does-not-count-attempts).
///
/// The `ProvisioningHost` binding seam is where a test stands a counting
/// double, and this is that test: with the double bound, the bar the daemon
/// would set drops to the hardware-limited figure, a six-digit PIN seals the
/// vault, wrong guesses are counted where the caller cannot reset them, and
/// past the limit even the right PIN is refused.
#[cfg(test)]
mod credential_ladder_tests {
    use super::*;
    use kotton_secret::CountingBinding;
    use kotton_sys::secret::{CustodyBackend, SecretsResult};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// How many wrong credentials the double tolerates before it locks.
    const MAX_WRONG: u32 = 3;

    /// One counter shared by every reopen: the host hands out views onto it,
    /// so a caller reopening the stored bytes gets the same count — as a chip
    /// keeps its own count no matter how many times the key is loaded.
    struct CounterView(Arc<CountingBinding>);

    impl DeviceBinding for CounterView {
        fn backend(&self) -> CustodyBackend {
            self.0.backend()
        }
        fn binding_secret(&self, credential: Option<&str>) -> SecretsResult<[u8; 32]> {
            self.0.binding_secret(credential)
        }
        fn counts_attempts(&self) -> bool {
            self.0.counts_attempts()
        }
        fn requires_credential(&self) -> bool {
            self.0.requires_credential()
        }
    }

    /// A host whose hardware is the counting double. Stored bytes name the
    /// counter, so a rebind under a new credential is a new counter, and the
    /// old one is what `discard` would have deleted from a chip.
    struct CountingHost {
        base: std::path::PathBuf,
        custody: kotton_secret::SealedCustody,
        calls: kotton_secret::DeviceKeyCalls,
        counters: Mutex<Vec<Arc<CountingBinding>>>,
    }

    impl CountingHost {
        fn new(base: &Path) -> Self {
            let (custody, calls) = kotton_secret::custody_on_a_persons_device(base).unwrap();
            Self {
                base: base.to_owned(),
                custody,
                calls,
                counters: Mutex::new(Vec::new()),
            }
        }
        fn counter(&self, stored: &[u8]) -> Arc<CountingBinding> {
            let idx = usize::from(stored[0]);
            self.counters.lock().unwrap()[idx].clone()
        }
    }

    impl ProvisioningHost for CountingHost {
        fn base_dir(&self) -> &Path {
            &self.base
        }
        fn secrets(&self) -> &(dyn SecretsStore + Send + Sync) {
            &self.custody
        }
        fn device_fingerprint(&self) -> &str {
            "fp-test"
        }
        fn shelves(&self) -> &dyn kotton_sys::store::Shelves {
            unreachable!("the credential ladder opens no store")
        }
        fn principal(&self) -> Option<&str> {
            None
        }
        fn register_device(&self, _: String, _: String) {}
        fn unregister_user_devices(&self, _: &str) {}
        fn restore_device_routes(&self, _: HashMap<String, String>) {}
        fn take_from_copy(&self, label: &str, value: &str) -> Result<()> {
            Ok(self.custody.take_from_copy(label, value)?)
        }
        fn held_identity_key(&self, _: &str) -> Option<(zeroize::Zeroizing<String>, i64)> {
            unreachable!("the credential ladder rotates no key")
        }
        fn replace_held_identity_key(&self, _: &str, _: &str) -> Result<bool> {
            unreachable!("the credential ladder rotates no key")
        }
        fn read_device_key_root(&self, label: &str, _: &ReadFromProvisioning) -> Result<Option<DeviceKeyRoot>> {
            Ok(self.calls.read_device_key_root(label)?)
        }
        fn take_device_key_from_copy(&self, label: &str, value: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.take_device_key_from_copy(label, value)?)
        }
        fn remove_device_key_root(&self, label: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.remove_device_key_root(label)?)
        }
        fn read_copy_secret(&self, label: &str, _: &ReadFromProvisioning) -> Result<Option<kotton_secret::CopySecret>> {
            Ok(self.calls.read_copy_secret(label)?)
        }
        fn keep_copy_secret(&self, label: &str, value: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.keep_copy_secret(label, value)?)
        }
        fn remove_copy_secret(&self, label: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.remove_copy_secret(label)?)
        }
        fn device_key_moved(&self, _: &str) {}
        fn copy_secret_labels(&self, _: &ReadFromProvisioning) -> Result<Vec<String>> {
            Ok(self.calls.copy_secret_labels()?)
        }
        fn note_device_key_at_unlock(&self, _: &str, _: Option<&'static str>) {}
        fn device_key_at_unlock(&self, _: &str) -> Option<&'static str> {
            None
        }
        fn binding_from_stored(&self, stored: Vec<u8>) -> Box<dyn DeviceBinding> {
            Box::new(CounterView(self.counter(&stored)))
        }
        fn create_binding(&self, credential: &str) -> Result<(Box<dyn DeviceBinding>, Vec<u8>)> {
            let mut counters = self.counters.lock().unwrap();
            let secret = [0x5A ^ counters.len() as u8; 32];
            let counter = Arc::new(CountingBinding::new(secret, credential, MAX_WRONG));
            let stored = vec![counters.len() as u8];
            counters.push(counter.clone());
            Ok((Box::new(CounterView(counter)), stored))
        }
        fn binding_available(&self) -> bool {
            true
        }
    }

    const USER: &str = "u";
    const PASSPHRASE: &str = "correct horse battery staple kotton";
    const PIN: &str = "135790";

    fn host() -> (tempfile::TempDir, CountingHost) {
        let tmp = tempfile::tempdir().unwrap();
        let host = CountingHost::new(tmp.path());
        std::fs::create_dir_all(tmp.path().join("users").join(USER)).unwrap();
        let roots = OperationalRoots {
            master_secret: [1u8; 32],
            identity_key: [2u8; 32],
            cek: [3u8; 32],
        };
        store_operational_roots(&host, USER, &roots);
        (tmp, host)
    }

    /// `vault.json` is replaced through a temporary file and a rename, so a write
    /// that fails part-way leaves the old sealed copy whole and openable, and
    /// leaves no temporary copy behind. The failure is injected by occupying the
    /// temporary file's path; a plain `write` to the live path would not have
    /// failed there, and would have truncated the vault on any failure that did
    /// (`TASK-a-rotation-whose-vault-reseal-fails-has-landed-with-the-vault-sealing-the-retired-key`).
    #[tokio::test]
    async fn a_vault_write_that_fails_leaves_the_old_vault_whole() {
        let (_tmp, host) = host();
        set_user_pin(&host, USER, PASSPHRASE).await.unwrap();
        let user_dir = host.base_dir().join("users").join(USER);
        let vault = user_dir.join(VAULT_FILE);
        let tmp = vault.with_extension("json.tmp");
        assert!(!tmp.exists(), "a write that succeeds leaves no temporary file");
        let before = std::fs::read(&vault).unwrap();

        // The roots change, and the re-seal cannot finish.
        store_operational_roots(
            &host,
            USER,
            &OperationalRoots { master_secret: [1u8; 32], identity_key: [8u8; 32], cek: [3u8; 32] },
        );
        std::fs::create_dir_all(tmp.join("occupied")).unwrap();
        assert!(seal_vault_under(&host, USER, PASSPHRASE).is_err(), "the write fails");

        assert_eq!(std::fs::read(&vault).unwrap(), before, "the old vault's bytes survive");
        let roots = open_vault_under(&host, USER, PASSPHRASE).expect("and still open");
        assert_eq!(roots.identity_key, [2u8; 32], "to the roots it sealed");

        std::fs::remove_dir_all(&tmp).unwrap();
        seal_vault_under(&host, USER, PASSPHRASE).unwrap();
        assert_eq!(open_vault_under(&host, USER, PASSPHRASE).unwrap().identity_key, [8u8; 32]);
        assert!(!tmp.exists(), "no temporary copy after a write that succeeds");
    }

    fn bits(host: &CountingHost) -> f64 {
        kotton_crypto::provider::daily_credential::required_entropy_bits_for(
            attempt_limiting_for_user(host, USER),
        )
    }

    #[tokio::test]
    async fn the_bar_follows_the_binding_and_the_hardware_locks() {
        let (_tmp, host) = host();

        // Unbound: nothing counts, the full bar stands.
        assert_eq!(attempt_limiting_for_user(&host, USER), AttemptLimiting::None);
        assert_eq!(bits(&host), kotton_common::crypto::daily_credential::MIN_ENTROPY_BITS);

        // A passphrase seals the vault, then the device is bound under it.
        set_user_pin(&host, USER, PASSPHRASE).await.unwrap();
        bind_device(&host, USER, PASSPHRASE).await.unwrap();
        assert_eq!(host.counters.lock().unwrap().len(), 1);

        // Bound to something that counts: the bar drops to the counted figure.
        assert_eq!(attempt_limiting_for_user(&host, USER), AttemptLimiting::Hardware);
        assert_eq!(bits(&host), kotton_common::crypto::daily_credential::MIN_ENTROPY_BITS_HARDWARE_LIMITED);
        assert!(
            bits(&host) < 20.0,
            "a six-digit PIN (19.9 bits) must clear the counted bar"
        );

        // Changing the credential re-keys the hardware under the new one: a
        // second counter, the first retired, and the vault opens with the PIN.
        set_user_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(host.counters.lock().unwrap().len(), 2);
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(host.counter(&[1]).wrong_attempts(), 0);

        // Wrong PINs are counted by the binding, not by us.
        for n in 1..=MAX_WRONG {
            let err = unlock_with_pin(&host, USER, "000000").await.unwrap_err();
            assert!(
                err.to_string().contains("hardware could not supply"),
                "a wrong PIN is refused by the hardware, not by the vault: {err}"
            );
            assert_eq!(host.counter(&[1]).wrong_attempts(), n);
        }

        // Past the limit the right PIN is refused too — the property that
        // makes 19.9 bits enough (DEC-0046).
        let err = unlock_with_pin(&host, USER, PIN).await.unwrap_err();
        assert!(format!("{err:#}").contains("locked"), "{err:#}");
    }

    /// Binding is a choice, not a consequence of the hardware being there: with
    /// no binding file the bar stays where it was even though `create_binding`
    /// would count.
    #[tokio::test]
    async fn an_unbound_user_keeps_the_full_bar() {
        let (_tmp, host) = host();
        set_user_pin(&host, USER, PASSPHRASE).await.unwrap();
        assert_eq!(attempt_limiting_for_user(&host, USER), AttemptLimiting::None);
        unlock_with_pin(&host, USER, PASSPHRASE).await.unwrap();
    }
}

/// The two resolvers above, over a store that cannot read one root
/// (`TASK-a-key-the-store-cannot-read-is-taken-for-no-key-and-a-new-one-is-minted`).
#[cfg(test)]
mod unreadable_root_tests {
    use super::*;
    use kotton_sys::secret::{SecretsError, SecretsResult};

    /// Reads of `broken` fail; every other label is the inner store's.
    struct OneUnreadable {
        inner: kotton_secret::MemorySecrets,
        broken: String,
    }
    impl SecretsStore for OneUnreadable {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            if key == self.broken {
                return Err(SecretsError::Storage("the keychain did not answer".into()));
            }
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            self.inner.delete_secret(key)
        }
    }

    /// A store holding a legacy `seed32` beside a root whose read fails.
    fn with_seed_and_unreadable(broken: String) -> OneUnreadable {
        let inner = kotton_secret::MemorySecrets::new();
        inner.set_secret(&kdf_labels::seed32_keychain_key("u"), &hex::encode([7u8; 32])).unwrap();
        OneUnreadable { inner, broken }
    }

    /// **An operational CEK the store cannot read is an error, never the
    /// `seed32` derivation.** Taken for absent, the read fell through to the
    /// legacy fallback and answered with a key derived from another root — a
    /// CEK the account does not seal under.
    #[test]
    fn an_unreadable_operational_cek_is_an_error_not_the_seed_derivation() {
        let s = with_seed_and_unreadable(kdf_labels::operational_cek("u"));
        let got = format!("{:?}", resolve_operational_cek(&s, "u"));
        assert!(got.contains("the keychain did not answer"), "the read's error is returned: {got}");
    }

    /// **A master secret the store cannot read is an error, never "absent".**
    #[test]
    fn an_unreadable_master_secret_is_an_error_not_absent() {
        let s = with_seed_and_unreadable(kdf_labels::master_secret_keychain_key("u"));
        let got = format!("{:?}", resolve_master_secret(&s, "u"));
        assert!(got.contains("the keychain did not answer"), "the read's error is returned: {got}");
    }
}

#[cfg(test)]
mod device_key_tests {
    use super::*;
    use kotton_secret::{MemorySecrets, SealedCustody};
    use kotton_sys::secret::SecretsResult;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const USER: &str = "avery";
    const PIN: &str = "lantern-quarry-meadow-violet";

    /// A device as provisioning sees it: a person's device's custody, with a seam at custody's own take of the device key from a sealed copy that
    /// refuses, or drops, the take.
    struct Host {
        base: std::path::PathBuf,
        custody: SealedCustody,
        /// Custody's calls for a person's device key, which custody itself has none of.
        calls: kotton_secret::DeviceKeyCalls,
        refuse_device_key_takes: AtomicBool,
        drop_device_key_takes: AtomicBool,
        /// Each person the host was told about, in order ([`ProvisioningHost::device_key_moved`]).
        moved: std::sync::Mutex<Vec<String>>,
        /// The device's store the copy secrets are kept in.
        devices: kotton_secret::DeviceStore,
        /// Each copy secret's label read through the host, in order.
        copy_reads: std::sync::Mutex<Vec<String>>,
        /// The device's store cannot answer a read of a copy secret while set.
        refuse_copy_reads: AtomicBool,
        /// What each person's last unlock noted of their device key.
        noted: std::sync::Mutex<HashMap<String, Option<&'static str>>>,
    }
    impl ProvisioningHost for Host {
        fn base_dir(&self) -> &Path {
            &self.base
        }
        fn secrets(&self) -> &(dyn SecretsStore + Send + Sync) {
            &self.custody
        }
        fn device_fingerprint(&self) -> &str {
            "fp-test"
        }
        fn shelves(&self) -> &dyn kotton_sys::store::Shelves {
            unreachable!("the device key opens no store")
        }
        fn principal(&self) -> Option<&str> {
            None
        }
        fn register_device(&self, _: String, _: String) {}
        fn unregister_user_devices(&self, _: &str) {}
        fn restore_device_routes(&self, _: HashMap<String, String>) {}
        fn take_from_copy(&self, label: &str, value: &str) -> Result<()> {
            Ok(self.custody.take_from_copy(label, value)?)
        }
        fn held_identity_key(&self, user_id: &str) -> Option<(zeroize::Zeroizing<String>, i64)> {
            self.custody.held(&kdf_labels::identity_signing_key(user_id)).map(|(key, until)| (zeroize::Zeroizing::new(key), until))
        }
        fn replace_held_identity_key(&self, user_id: &str, value: &str) -> Result<bool> {
            Ok(self.custody.replace_held(&kdf_labels::identity_signing_key(user_id), value)?)
        }
        fn read_device_key_root(&self, label: &str, _: &ReadFromProvisioning) -> Result<Option<DeviceKeyRoot>> {
            Ok(self.calls.read_device_key_root(label)?)
        }
        fn take_device_key_from_copy(&self, label: &str, value: &str, _: &FromProvisioning) -> Result<()> {
            if self.refuse_device_key_takes.load(Ordering::SeqCst) {
                return Err(anyhow!("custody refused the take"));
            }
            if self.drop_device_key_takes.load(Ordering::SeqCst) {
                return Ok(());
            }
            Ok(self.calls.take_device_key_from_copy(label, value)?)
        }
        fn remove_device_key_root(&self, label: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.remove_device_key_root(label)?)
        }
        fn read_copy_secret(&self, label: &str, _: &ReadFromProvisioning) -> Result<Option<kotton_secret::CopySecret>> {
            self.copy_reads.lock().unwrap().push(label.to_string());
            if self.refuse_copy_reads.load(Ordering::SeqCst) {
                return Err(anyhow!("the device's store did not answer"));
            }
            Ok(self.calls.read_copy_secret(label)?)
        }
        fn keep_copy_secret(&self, label: &str, value: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.keep_copy_secret(label, value)?)
        }
        fn remove_copy_secret(&self, label: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.remove_copy_secret(label)?)
        }
        fn device_key_moved(&self, user_id: &str) {
            self.moved.lock().unwrap().push(user_id.to_string());
        }
        fn copy_secret_labels(&self, _: &ReadFromProvisioning) -> Result<Vec<String>> {
            Ok(self.calls.copy_secret_labels()?)
        }
        fn note_device_key_at_unlock(&self, user_id: &str, words: Option<&'static str>) {
            self.noted.lock().unwrap().insert(user_id.to_string(), words);
        }
        fn device_key_at_unlock(&self, user_id: &str) -> Option<&'static str> {
            self.noted.lock().unwrap().get(user_id).copied().flatten()
        }
        /// A stored binding opens to `BINDING` under `PIN`.
        fn binding_from_stored(&self, _stored: Vec<u8>) -> Box<dyn DeviceBinding> {
            Box::new(kotton_secret::CountingBinding::new(BINDING, PIN, 100))
        }
        fn create_binding(&self, credential: &str) -> Result<(Box<dyn DeviceBinding>, Vec<u8>)> {
            Ok((Box::new(kotton_secret::CountingBinding::new(BINDING, credential, 100)), vec![0]))
        }
        fn binding_available(&self) -> bool {
            true
        }
    }

    const BINDING: [u8; 32] = [7u8; 32];

    fn user_file(host: &Host, file: &str) -> std::path::PathBuf {
        host.base.join("users").join(USER).join(file)
    }

    /// The key log installs the live copy's identity key, as a repair requires.
    fn key_log_installs_the_live_copy(host: &Host) {
        let roots = open_vault_under(host, USER, PIN).unwrap();
        crate::kel_store::save_chain(
            &host.base,
            USER,
            &[kotton_crypto::kel_verify::build_fresh_inception(
                &ed25519_dalek::SigningKey::from_bytes(&roots.identity_key),
            )],
        )
        .unwrap();
    }

    fn label() -> String {
        device_key_label(USER)
    }

    /// What memory custody holds under the label, by its own read of it.
    fn in_memory(host: &Host) -> Option<DeviceKeyRoot> {
        host.calls.read_device_key_root(&label()).unwrap()
    }

    /// Whether memory custody holds `text` under the label, asked and never read out.
    fn memory_holds(host: &Host, text: &str) -> bool {
        in_memory(host).is_some_and(|root| root.holds(text))
    }

    fn random_roots() -> OperationalRoots {
        OperationalRoots {
            master_secret: kotton_crypto::generate_cek().unwrap(),
            identity_key: kotton_crypto::generate_cek().unwrap(),
            cek: kotton_crypto::generate_cek().unwrap(),
        }
    }

    /// A person whose three roots are held and who has no sealed copy yet.
    fn host() -> (tempfile::TempDir, Host) {
        let (tmp, host) = bare_host();
        store_operational_roots(&host, USER, &random_roots());
        (tmp, host)
    }

    /// A person with nothing held and no sealed copy: one a join is about to hand keys.
    fn bare_host() -> (tempfile::TempDir, Host) {
        let tmp = tempfile::tempdir().unwrap();
        let (custody, calls) = kotton_secret::custody_on_a_persons_device(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("users").join(USER)).unwrap();
        let host = Host {
            base: tmp.path().to_owned(),
            custody,
            calls,
            refuse_device_key_takes: AtomicBool::new(false),
            drop_device_key_takes: AtomicBool::new(false),
            moved: Default::default(),
            devices: kotton_secret::DeviceStore::for_base_dir(tmp.path()),
            copy_reads: Default::default(),
            refuse_copy_reads: AtomicBool::new(false),
            noted: Default::default(),
        };
        (tmp, host)
    }

    /// `host()`, a device key made and held, and a credential set: the person
    /// has a sealed copy here. Returns the key's bytes.
    async fn sealed_with_a_device_key(host: &Host) -> [u8; 32] {
        let key = make_device_key();
        hold_device_key_for_cases(host, USER, &key).unwrap();
        set_user_pin(host, USER, PIN).await.unwrap();
        key.signing_key().to_bytes()
    }

    /// The whole of what the live copy opens to under `PIN` here: its roots, and its device
    /// key's bytes where this device opens it.
    fn whole(host: &Host) -> (OperationalRoots, Option<[u8; 32]>) {
        let WholeCopy::Roots { roots, device_key, .. } = open_the_copy_whole(host, USER, PIN).unwrap() else {
            panic!("a copy of the three roots");
        };
        (roots, device_key.map(|key| key.signing_key().to_bytes()))
    }

    fn live_vault(host: &Host, file: &str) -> AtRestVault {
        let path = host.base.join("users").join(USER).join(file);
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn read_bytes(host: &Host) -> Option<([u8; 32], i64)> {
        read_device_key(host, USER)
            .unwrap()
            .map(|held| (held.key.signing_key().to_bytes(), held.until))
    }

    /// One event said: its level and its fields, by name.
    type Line = (tracing::Level, HashMap<String, String>);

    /// Every event said while it is the subscriber.
    #[derive(Clone, Default)]
    struct Said(Arc<std::sync::Mutex<Vec<Line>>>);

    impl tracing::Subscriber for Said {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(HashMap<String, String>);
            impl tracing::field::Visit for Fields {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    self.0.insert(field.name().to_string(), format!("{value:?}"));
                }
            }
            let mut fields = Fields(HashMap::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push((*event.metadata().level(), fields.0));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Of `make_device_key` only: a recovery's device key is its identity key.
    #[test]
    fn a_key_make_device_key_makes_is_none_of_the_persons_other_roots() {
        let (_tmp, host) = host();
        let (roots, _) = load_operational_roots(&host, USER).unwrap();
        for _ in 0..32 {
            let key = make_device_key().signing_key().to_bytes();
            for other in [roots.master_secret, roots.identity_key, roots.cek] {
                assert_ne!(key, other);
            }
        }
    }

    #[test]
    fn bytes_that_are_not_a_key_are_an_error() {
        let (_tmp, host) = host();
        host.calls.take_device_key_from_copy(&label(), "not hex").unwrap();
        assert!(read_device_key(&host, USER).is_err());
        host.calls.take_device_key_from_copy(&label(), &"ab".repeat(16)).unwrap();
        assert!(read_device_key(&host, USER).is_err(), "16 bytes are not a key");
    }

    /// Sealed with the roots: a credential set writes version 5, and the key is read
    /// from memory with the time custody holds it until. After a lock and an
    /// unlock, the same.
    #[tokio::test]
    async fn a_credential_and_an_unlock_leave_the_key_in_memory_alone() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;

        assert_eq!(live_vault(&host, VAULT_FILE).version, 5);
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key, until)));

        assert!(host.custody.lock_identity(USER));
        assert_eq!(read_bytes(&host), None, "locked: not held");

        unlock_with_pin(&host, USER, PIN).await.unwrap();
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key, until)));
    }

    /// **A person's device key is not answered by the general store**: with no
    /// sealed copy, and after a seal and an unlock, the host's store answers
    /// nothing for the label, and the key is read with its time.
    #[tokio::test]
    async fn a_persons_device_key_is_not_answered_by_the_general_store() {
        let (_tmp, host) = host();
        let key = make_device_key();
        hold_device_key_for_cases(&host, USER, &key).unwrap();
        let bytes = key.signing_key().to_bytes();

        assert_eq!(host.secrets().get_secret(&label()).unwrap(), None, "with no sealed copy");
        assert_eq!(read_bytes(&host).map(|(key, _)| key), Some(bytes));

        set_user_pin(&host, USER, PIN).await.unwrap();
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();

        assert_eq!(host.secrets().get_secret(&label()).unwrap(), None, "after a seal and an unlock");
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((bytes, until)));
    }

    /// A rewrite of the copy keeps the key; so does a staged rotation and its
    /// commit, which write version 5.
    #[tokio::test]
    async fn a_rewrite_and_a_staged_rotation_keep_the_key() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;

        seal_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(whole(&host).1, Some(key), "a rewrite keeps it");

        let rotated = kotton_crypto::generate_cek().unwrap();
        stage_rotated_vault(&host, USER, PIN, &rotated).unwrap();
        assert_eq!(live_vault(&host, STAGED_VAULT_FILE).version, 5);
        commit_staged_vault(&host, USER).unwrap();

        let (committed, device_key) = whole(&host);
        assert_eq!(committed.identity_key, rotated);
        assert_eq!(device_key, Some(key), "the commit keeps it");
    }

    /// A staged version 1 over a live version 5 is refused, and nothing is
    /// staged: renamed over the live copy, it would lose the key.
    #[tokio::test]
    async fn a_staged_copy_without_the_key_over_a_live_copy_with_it_is_refused() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        // The device key is not held now; the three roots are.
        remove_device_key(&host, USER).unwrap();
        assert!(read_bytes(&host).is_none());

        let err = stage_rotated_vault(&host, USER, PIN, &kotton_crypto::generate_cek().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("seals a device key"), "got: {err}");
        assert!(!host.base.join("users").join(USER).join(STAGED_VAULT_FILE).exists());
        assert!(seal_vault_under(&host, USER, PIN).is_err(), "and so is a rewrite of the live copy");
        assert_eq!(whole(&host).1, Some(key));
    }

    /// A repair from the copy restores the key where custody does not hold it.
    #[tokio::test]
    async fn a_repair_restores_the_key_from_the_copy() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        key_log_installs_the_live_copy(&host);
        remove_device_key(&host, USER).unwrap();

        let repair = repair_roots_from_vault(&host, USER, PIN).unwrap();

        assert_eq!(repair.restored.last(), Some(&label()), "the repair names the key it restored");
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key));
    }

    /// **A seal holds the roots it sealed, and writes none of them in the clear.** A
    /// person whose roots are held sets a credential: memory holds the three the
    /// copy seals, and no file under the base directory holds one as text.
    #[tokio::test]
    async fn a_seal_holds_the_roots_it_sealed_and_writes_none_in_the_clear() {
        fn texts(dir: &Path, into: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                if entry.is_dir() {
                    texts(&entry, into);
                } else {
                    into.push(String::from_utf8_lossy(&std::fs::read(&entry).unwrap()).into_owned());
                }
            }
        }
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        let sealed = open_vault_under(&host, USER, PIN).unwrap();
        let mut files = Vec::new();
        texts(&host.base, &mut files);
        assert!(files.len() > 1, "the premise: the copy and the device's store are there");
        let roots = OperationalRoots { master_secret: sealed.master_secret, identity_key: sealed.identity_key, cek: sealed.cek };
        for (label, value) in copy_roots(USER, &roots) {
            assert_eq!(host.custody.held(&label).map(|(text, _)| text).as_deref(), Some(value.as_str()), "{label} is held");
            assert!(files.iter().all(|text| !text.contains(value.as_str())), "{label} is in a file in the clear");
        }
        assert!(files.iter().all(|text| !text.contains(&hex::encode(key))), "the device key is in a file in the clear");
    }

    /// **A copy behind the key log is said so**, with what brings it up to date: a
    /// credential change and an unlock do what they were asked and say it at
    /// `warn`; a repair refuses with it and takes nothing. Once the key log
    /// installs the copy's identity key, none says it and the repair answers.
    #[tokio::test]
    async fn a_copy_behind_the_key_log_is_said_by_a_seal_and_an_unlock_and_refused_by_a_repair() {
        const SAYS: &str = "does not install. Bring the copy up to date with your recovery phrase: `kotton id recover avery`";
        let (_tmp, host) = host();
        set_user_pin(&host, USER, PIN).await.unwrap();
        let another = kotton_crypto::kel_verify::build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(
            &random_roots().identity_key,
        ));
        crate::kel_store::save_chain(&host.base, USER, &[another]).unwrap();
        // A second dispatch, kept alive: with one alone, `tracing` settles whether a line is
        // wanted by the default of whichever thread says it first, and another case's thread
        // has none.
        let _second = tracing::Dispatch::new(Said::default());

        for behind in [true, false] {
            if !behind {
                key_log_installs_the_live_copy(&host);
            }
            for step in ["a seal", "an unlock"] {
                let said = Said::default();
                {
                    let _guard = tracing::subscriber::set_default(said.clone());
                    match step {
                        "a seal" => set_user_pin(&host, USER, PIN).await.unwrap(),
                        _ => unlock_with_pin(&host, USER, PIN).await.unwrap(),
                    }
                }
                assert!(host.custody.is_unlocked_for(USER), "{step} did what it was asked");
                let lines = said.0.lock().unwrap();
                let told = lines.iter().filter(|(level, fields)| {
                    *level == tracing::Level::WARN && fields.get("message").is_some_and(|m| m.contains(SAYS))
                });
                assert_eq!(told.count(), usize::from(behind), "{step}, behind: {behind}: {lines:?}");
            }
            assert!(host.custody.lock_identity(USER));
            let repaired = repair_roots_from_vault(&host, USER, PIN).map_err(|e| e.to_string());
            assert_eq!(repaired.is_err(), behind, "{repaired:?}");
            assert_eq!(host.custody.is_unlocked_for(USER), !behind, "a refused repair takes nothing");
            if let Err(said) = repaired {
                assert!(said.contains(SAYS) && said.ends_with("Nothing was taken from the copy"), "{said}");
                unlock_with_pin(&host, USER, PIN).await.unwrap();
            }
        }
    }

    /// Removing the person's device key ([`remove_device_key`]) removes it from memory, and no
    /// recovery copy holds it.
    #[tokio::test]
    async fn removal_takes_the_key_and_no_recovery_copy_holds_it() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        let roots = open_vault_under(&host, USER, PIN).unwrap();
        let identity = ed25519_dalek::SigningKey::from_bytes(&roots.identity_key);
        let made = MadeAt { identity: &identity, event: &kotton_crypto::kel_verify::build_fresh_inception(&identity) };
        write_recovery_bundle(&host.base, USER, &[5u8; 32], &roots.master_secret, &roots.cek, &made).unwrap();

        let json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(recovery_bundle_path(&host.base, USER)).unwrap(),
        )
        .unwrap();
        for copy in json["copies"].as_object().unwrap().values() {
            let fields: Vec<&String> = copy.as_object().unwrap().keys().collect();
            assert_eq!(fields, ["cek", "made", "master_secret"], "a recovery copy seals the data roots alone, beside its signature");
        }

        remove_device_key(&host, USER).unwrap();

        assert!(in_memory(&host).is_none(), "gone from memory");
    }

    /// What memory holds under the label is what the copy seals: a copy that
    /// seals no device key takes none, at an unlock, at a rewrite and at a repair,
    /// and the copy stays version 1.
    #[tokio::test]
    async fn a_copy_that_seals_no_device_key_takes_none() {
        let (_tmp, host) = host();
        set_user_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 1);

        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert!(read_device_key(&host, USER).unwrap().is_none(), "after the unlock");
        assert!(in_memory(&host).is_none());

        seal_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 1, "after a rewrite");
        assert!(read_device_key(&host, USER).unwrap().is_none());

        key_log_installs_the_live_copy(&host);
        repair_roots_from_vault(&host, USER, PIN).unwrap();
        assert!(read_device_key(&host, USER).unwrap().is_none(), "after a repair");
        seal_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 1, "and its rewrite");
    }

    /// A key memory custody holds is answered with its end, though the person
    /// has no sealed copy on this device.
    #[test]
    fn a_key_memory_holds_is_answered_with_its_end_with_no_vault_file() {
        let (_tmp, host) = host();
        let key = make_device_key();
        hold_device_key_for_cases(&host, USER, &key).unwrap();
        assert!(!user_file(&host, VAULT_FILE).exists());

        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key.signing_key().to_bytes(), until)));
    }

    /// A live file that is not a vault opens for nobody, so a write replaces it.
    #[tokio::test]
    async fn a_live_file_that_is_not_a_vault_is_replaced() {
        let (_tmp, host) = host();
        std::fs::write(user_file(&host, VAULT_FILE), b"not a vault").unwrap();
        seal_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 1);

        std::fs::write(user_file(&host, VAULT_FILE), [0xff, 0xfe, 0x00]).unwrap();
        seal_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 1, "nor a file that is not text");
    }

    /// A live copy the write cannot read for another reason is an error, and
    /// nothing is written.
    #[test]
    fn a_live_copy_that_cannot_be_read_is_an_error() {
        let (_tmp, host) = host();
        std::fs::create_dir(user_file(&host, VAULT_FILE)).unwrap();
        assert!(seal_vault_under(&host, USER, PIN).is_err());
        assert!(user_file(&host, VAULT_FILE).is_dir(), "nothing was written over it");
    }

    /// Bound to the device: a staged version 2 over a live version 6 is refused.
    #[test]
    fn a_staged_version_2_over_a_live_version_6_is_refused() {
        let (_tmp, host) = host();
        std::fs::write(user_file(&host, BINDING_FILE), [0u8]).unwrap();
        let key = make_device_key();
        let (live, _) = load_operational_roots(&host, USER).unwrap();
        write_sealed(&host, USER, PIN, &live, Some(&key), VAULT_FILE).unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 6);

        let err = stage_rotated_vault(&host, USER, PIN, &kotton_crypto::generate_cek().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("seals a device key"), "got: {err}");
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists());
    }

    // ── A take that fails is not the operation's failure ───────────────────

    /// The unlock succeeds though custody refuses the take of the key the copy
    /// seals: the three roots are held, and the key is not.
    #[tokio::test]
    async fn an_unlock_whose_key_take_is_refused_succeeds_and_holds_no_key() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        assert!(host.custody.lock_identity(USER));
        host.refuse_device_key_takes.store(true, Ordering::SeqCst);

        unlock_with_pin(&host, USER, PIN).await.unwrap();

        for label in [
            kdf_labels::master_secret_keychain_key(USER),
            kdf_labels::identity_signing_key(USER),
            kdf_labels::operational_cek(USER),
        ] {
            assert!(host.custody.held(&label).is_some(), "{label} is held");
        }
        assert!(read_device_key(&host, USER).unwrap().is_none());
        assert!(in_memory(&host).is_none());
    }

    /// A credential set answers changed though custody refuses the take of the
    /// key the new copy seals, and the copy opens under it.
    #[tokio::test]
    async fn a_credential_set_whose_key_take_is_refused_answers_changed() {
        let (_tmp, host) = host();
        let key = make_device_key();
        hold_device_key_for_cases(&host, USER, &key).unwrap();
        host.refuse_device_key_takes.store(true, Ordering::SeqCst);

        set_user_pin(&host, USER, PIN).await.unwrap();

        assert_eq!(whole(&host).1, Some(key.signing_key().to_bytes()));
        assert!(read_device_key(&host, USER).unwrap().is_none());
    }

    /// A bind keeps its binding though custody refuses the take of the key the
    /// copy seals, and the copy opens on this device.
    #[tokio::test]
    async fn a_bind_whose_key_take_is_refused_keeps_its_binding() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        host.refuse_device_key_takes.store(true, Ordering::SeqCst);

        bind_device(&host, USER, PIN).await.unwrap();

        assert!(user_file(&host, BINDING_FILE).exists(), "the binding is kept");
        assert_eq!(live_vault(&host, VAULT_FILE).version, 6);
        assert_eq!(whole(&host).1, Some(key));
        assert!(read_device_key(&host, USER).unwrap().is_none());
    }

    /// Memory holding a value under the label that is not the copy's has it
    /// removed: the unlock leaves nothing held under the label.
    #[tokio::test]
    async fn a_value_in_memory_that_is_not_the_copys_is_removed() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        host.calls.take_device_key_from_copy(&label(), &"d9".repeat(32)).unwrap();
        assert!(memory_holds(&host, &"d9".repeat(32)));
        host.drop_device_key_takes.store(true, Ordering::SeqCst);

        unlock_with_pin(&host, USER, PIN).await.unwrap();

        assert!(in_memory(&host).is_none());
        assert!(read_device_key(&host, USER).unwrap().is_none());
    }

    /// **Opening a sealed copy answers the three roots, and an unlock still takes the
    /// fourth.** For a person whose copy seals a device key, `open_vault_under` answers the three
    /// roots the copy seals; after a lock, an unlock under the same credential takes the key, and
    /// the read answers the key they held before, with its time.
    #[tokio::test]
    async fn opening_a_sealed_copy_answers_the_three_roots_and_an_unlock_still_takes_the_fourth() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        let (whole, device_key) = whole(&host);
        assert!(device_key.is_some(), "the premise: the copy seals a device key");

        let three = open_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(
            (three.master_secret, three.identity_key, three.cek),
            (whole.master_secret, whole.identity_key, whole.cek),
            "the three roots the copy seals"
        );

        assert!(host.custody.lock_identity(USER));
        assert!(read_device_key(&host, USER).unwrap().is_none(), "the premise: locked, not held");
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key, until)), "the unlock took the key the copy seals");
    }

    /// **Settling a staged copy answers whether it was promoted.** A staged copy whose key the
    /// key log installs is promoted and the answer is `true`, and an unlock after it holds the
    /// device key the promoted copy seals; one whose key the log does not install is removed and
    /// the answer is `false`; with none, `false`.
    #[tokio::test]
    async fn settling_a_staged_copy_answers_whether_it_was_promoted() {
        // Promoted.
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        let rotated = kotton_crypto::generate_cek().unwrap();
        stage_rotated_vault(&host, USER, PIN, &rotated).unwrap();
        crate::kel_store::save_chain(
            &host.base,
            USER,
            &[kotton_crypto::kel_verify::build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(&rotated))],
        )
        .unwrap();
        let live = open_vault_under(&host, USER, PIN).unwrap();
        assert!(settle_staged_vault(&host, USER, PIN, &live), "a staged copy the key log installs is promoted");
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists());
        assert_eq!(open_vault_under(&host, USER, PIN).unwrap().identity_key, rotated, "the promoted copy is the vault");
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key), "the unlock holds the key the promoted copy seals");

        // Removed.
        let (_tmp, host) = self::host();
        sealed_with_a_device_key(&host).await;
        key_log_installs_the_live_copy(&host);
        stage_rotated_vault(&host, USER, PIN, &kotton_crypto::generate_cek().unwrap()).unwrap();
        let live = open_vault_under(&host, USER, PIN).unwrap();
        assert!(!settle_staged_vault(&host, USER, PIN, &live), "a staged copy the key log does not install");
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists(), "and it is removed");

        // None.
        assert!(!settle_staged_vault(&host, USER, PIN, &live), "with no staged copy");
    }

    /// A store that records each label it is asked to delete.
    #[derive(Default)]
    struct Recording {
        inner: MemorySecrets,
        deleted: std::sync::Mutex<Vec<String>>,
    }
    impl SecretsStore for Recording {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            self.deleted.lock().unwrap().push(key.to_string());
            self.inner.delete_secret(key)
        }
    }

    /// **The list of a person's secrets does not name the device key**: handed a store that
    /// records each label it is asked to delete, the list asks for the person's other labels and
    /// not the device key's.
    #[test]
    fn the_list_of_a_persons_secrets_does_not_name_the_device_key() {
        let store = Recording::default();
        delete_all_user_secrets(&store, USER);
        let deleted = store.deleted.lock().unwrap().clone();
        assert!(deleted.contains(&kdf_labels::identity_signing_key(USER)), "the list ran: {deleted:?}");
        assert!(!deleted.contains(&label()), "the list names the device key: {deleted:?}");
    }

    /// **The label made for a person's device key is a root, owned by that person.**
    #[test]
    fn the_label_of_a_persons_device_key_is_a_root_owned_by_them() {
        for person in [USER, "sam", "did:kel:EabcXYZ"] {
            let label = device_key_label(person);
            assert!(kdf_labels::is_operational_root(&label), "{label}");
            assert_eq!(kdf_labels::root_owner(&label), Some(person), "{label}");
            assert_eq!(kdf_labels::device_key_owner(&label), Some(person), "the exact answer: {label}");
        }
        assert_ne!(device_key_label(USER), kdf_labels::device_operational_key(), "not the machine's own key");
    }

    /// What the host was told since the last look, taken.
    fn told(host: &Host) -> Vec<String> {
        std::mem::take(&mut *host.moved.lock().unwrap())
    }

    /// **A take tells its host.** An unlock, a credential set and a bind each tell the host
    /// once for the person when the take is done: where the key is held after it, and where
    /// custody refused the take and nothing is held.
    #[tokio::test]
    async fn a_take_tells_its_host_once_held_or_not() {
        for refused in [false, true] {
            // An unlock.
            let (_tmp, host) = self::host();
            sealed_with_a_device_key(&host).await;
            assert!(host.custody.lock_identity(USER));
            host.refuse_device_key_takes.store(refused, Ordering::SeqCst);
            told(&host);
            unlock_with_pin(&host, USER, PIN).await.unwrap();
            assert_eq!(told(&host), vec![USER.to_string()], "an unlock, refused: {refused}");
            assert_eq!(read_device_key(&host, USER).unwrap().is_some(), !refused, "an unlock, refused: {refused}");

            // A credential set.
            let (_tmp, host) = self::host();
            hold_device_key_for_cases(&host, USER, &make_device_key()).unwrap();
            host.refuse_device_key_takes.store(refused, Ordering::SeqCst);
            told(&host);
            set_user_pin(&host, USER, PIN).await.unwrap();
            assert_eq!(told(&host), vec![USER.to_string()], "a credential set, refused: {refused}");
            assert_eq!(read_device_key(&host, USER).unwrap().is_some(), !refused, "a credential set, refused: {refused}");

            // A bind.
            let (_tmp, host) = self::host();
            sealed_with_a_device_key(&host).await;
            host.refuse_device_key_takes.store(refused, Ordering::SeqCst);
            told(&host);
            bind_device(&host, USER, PIN).await.unwrap();
            assert_eq!(told(&host), vec![USER.to_string()], "a bind, refused: {refused}");
            assert_eq!(read_device_key(&host, USER).unwrap().is_some(), !refused, "a bind, refused: {refused}");
        }
    }

    // ── A sealed copy's fourth entry and its copy secret ──────────────────

    /// The label of the copy secret the live copy names.
    fn copy_secret_of_the_live_copy(host: &Host) -> String {
        copy_secret_label(live_vault(host, VAULT_FILE).copy_secret_id.as_deref().expect("the copy names a secret"))
    }

    /// The device's store's text under `label`, read past custody.
    fn in_the_devices_store(host: &Host, label: &str) -> Option<String> {
        host.devices.get_secret(label).unwrap()
    }

    /// A copy an earlier build wrote, kept as its text: version 3, sealed under `123456` with
    /// the roots 1, 2 and 3 and a device key of 4s.
    const EARLIER: &str = r#"{"version":3,"salt":"c3bc86330e0c810ec23f4192309bc9e8","master_secret":{"nonce":"bcec6a628dbab355b6022bf9","ciphertext":"396b333a53a01b38382fbc355032f663248ed2683028e87e8df87705952b991f61a69ed96125dc60cdb29e36bc2fd1e5"},"identity_key":{"nonce":"e69b0b0c4c36edfb641a58a5","ciphertext":"d818e73ea1dbde5645e805a0b0ba5b012d0f6a4fda4655240aac6bf127e79199e5695278140624244d3beca1f8d005e1"},"cek":{"nonce":"6e3b7db6d11aff91063e1a1a","ciphertext":"4144d6d00f7ef5b07a9c73c46285fc1dd18aa6cd2840b9d8080015ee0c8ebeb8cc9f934cd1debaf44f746ebe680cd4e4"},"device_key":{"nonce":"9f336f3d41e82f3d61be215f","ciphertext":"28a19f8219ae3b48e1b6b7855be6b7c22597c90cb8e49917dbf750e2838843b901166649bd03b08800517acf4fcabaa6"}}"#;

    /// **An unlock of a copy in the earlier form is refused, in words that name recovery**: a
    /// live copy in that form, and a staged one beside a live copy in this form. Custody holds
    /// nothing of the person after it, the live file is byte for byte what it was, and the
    /// staged file is still there, byte for byte.
    #[tokio::test]
    async fn an_unlock_of_a_copy_in_the_earlier_form_is_refused_with_words_that_name_recovery() {
        // Live.
        let (_tmp, host) = host();
        assert!(host.custody.lock_identity(USER), "the premise: a person who is locked");
        std::fs::write(user_file(&host, VAULT_FILE), EARLIER).unwrap();
        let err = unlock_with_pin(&host, USER, "123456").await.unwrap_err().to_string();
        assert_eq!(err, kotton_crypto::AN_EARLIER_FORM_IS_REFUSED);
        assert!(err.contains("recovery phrase") && err.contains("create the identity again"), "{err}");
        assert!(!host.custody.is_unlocked_for(USER), "custody holds nothing of hers");
        assert!(in_memory(&host).is_none());
        assert_eq!(std::fs::read_to_string(user_file(&host, VAULT_FILE)).unwrap(), EARLIER);
        let err = repair_roots_from_vault(&host, USER, "123456").unwrap_err().to_string();
        assert_eq!(err, kotton_crypto::AN_EARLIER_FORM_IS_REFUSED, "and a repair");

        // Staged.
        drop(host);
        let (_tmp, host) = self::host();
        sealed_with_a_device_key(&host).await;
        assert!(host.custody.lock_identity(USER));
        std::fs::write(user_file(&host, STAGED_VAULT_FILE), EARLIER).unwrap();
        let live = std::fs::read(user_file(&host, VAULT_FILE)).unwrap();
        let err = unlock_with_pin(&host, USER, PIN).await.unwrap_err().to_string();
        assert_eq!(err, kotton_crypto::AN_EARLIER_FORM_IS_REFUSED);
        assert!(!host.custody.is_unlocked_for(USER), "custody holds nothing of hers");
        assert!(in_memory(&host).is_none());
        assert_eq!(std::fs::read(user_file(&host, VAULT_FILE)).unwrap(), live, "the live copy is as it was");
        assert_eq!(std::fs::read_to_string(user_file(&host, STAGED_VAULT_FILE)).unwrap(), EARLIER, "kept");
        let three = open_vault_under(&host, USER, PIN).unwrap();
        assert!(!settle_staged_vault(&host, USER, PIN, &three), "not settled");
        assert_eq!(std::fs::read_to_string(user_file(&host, STAGED_VAULT_FILE)).unwrap(), EARLIER, "still kept");
    }

    /// **An unlock writes no copy**: an unlock of a version 5 copy leaves the copy byte for
    /// byte, makes no copy secret and writes nothing to the device's store.
    #[tokio::test]
    async fn an_unlock_writes_no_copy() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        assert!(host.custody.lock_identity(USER));
        let copy = std::fs::read(user_file(&host, VAULT_FILE)).unwrap();
        let store = std::fs::read(host.devices.path()).unwrap();

        unlock_with_pin(&host, USER, PIN).await.unwrap();

        assert!(read_device_key(&host, USER).unwrap().is_some(), "the premise: the key opened");
        assert_eq!(std::fs::read(user_file(&host, VAULT_FILE)).unwrap(), copy, "the copy");
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists());
        assert_eq!(std::fs::read(host.devices.path()).unwrap(), store, "the device's store");
    }

    /// **A copy without its secret opens the roots and no device key**: with the copy secret
    /// removed from the device's store, and with another's in its place. The person is open,
    /// their device key reads as not held, nothing was written (the copy, the device's store),
    /// and the unlock's words say so; they are said at the next unlock too.
    #[tokio::test]
    async fn a_copy_without_its_secret_opens_the_roots_and_no_device_key() {
        for another_in_its_place in [false, true] {
            let (_tmp, host) = host();
            sealed_with_a_device_key(&host).await;
            assert_eq!(device_key_not_opened_here(&host, USER), None, "the premise: it opens");
            let secret = copy_secret_of_the_live_copy(&host);
            host.calls.remove_copy_secret(&secret).unwrap();
            if another_in_its_place {
                host.calls.keep_copy_secret(&secret, &"a7".repeat(32)).unwrap();
            }
            assert!(host.custody.lock_identity(USER));
            let copy = std::fs::read(user_file(&host, VAULT_FILE)).unwrap();
            let store = std::fs::read(host.devices.path()).unwrap();

            for _ in 0..2 {
                unlock_with_pin(&host, USER, PIN).await.unwrap();
                for label in [
                    kdf_labels::master_secret_keychain_key(USER),
                    kdf_labels::identity_signing_key(USER),
                    kdf_labels::operational_cek(USER),
                ] {
                    assert!(host.custody.held(&label).is_some(), "{label} is open");
                }
                assert!(read_device_key(&host, USER).unwrap().is_none(), "not held, another's: {another_in_its_place}");
                assert_eq!(device_key_not_opened_here(&host, USER), Some(DEVICE_KEY_NOT_OPENED_HERE));
                assert_eq!(std::fs::read(user_file(&host, VAULT_FILE)).unwrap(), copy, "nothing was written: the copy");
                assert_eq!(std::fs::read(host.devices.path()).unwrap(), store, "nothing was written: the store");
                assert!(host.custody.lock_identity(USER));
            }
        }
        assert!(DEVICE_KEY_NOT_OPENED_HERE.contains("kotton id recover") && DEVICE_KEY_NOT_OPENED_HERE.contains("joining"));
    }

    /// **The device's store is read once for a sealed person's copy secret**: a seal over their
    /// standing copy (a credential set), an unlock and a repair each read the copy secret's
    /// label once, through the host, and hold the key the copy seals.
    #[tokio::test]
    async fn the_devices_store_is_read_once_for_the_copy_secret() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        key_log_installs_the_live_copy(&host);
        let secret = copy_secret_of_the_live_copy(&host);

        for step in ["a seal", "an unlock", "a repair"] {
            host.copy_reads.lock().unwrap().clear();
            match step {
                "a seal" => set_user_pin(&host, USER, PIN).await.unwrap(),
                "an unlock" => {
                    assert!(host.custody.lock_identity(USER));
                    unlock_with_pin(&host, USER, PIN).await.unwrap();
                }
                _ => {
                    assert!(host.custody.lock_identity(USER));
                    repair_roots_from_vault(&host, USER, PIN).unwrap();
                }
            }
            assert_eq!(*host.copy_reads.lock().unwrap(), vec![secret.clone()], "{step}: one read of the copy secret");
            assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key), "{step}: the key is held");
        }
    }

    /// **Each seal holds the key it sealed**: a create (a first credential, with the key held
    /// before it), a credential change, a binding and a recovery (in a recovery's order: the
    /// person locked, the old copy removed, the roots and a new key held, then the seal). After
    /// each the copy seals the key and memory holds it.
    #[tokio::test]
    async fn each_seal_holds_the_key_it_sealed() {
        let (_tmp, host) = host();
        let mut key = make_device_key().signing_key().to_bytes();
        hold_device_key_for_cases(&host, USER, &DeviceKey::from_bytes(&key)).unwrap();
        for step in ["a create", "a credential change", "a binding", "a recovery"] {
            match step {
                "a create" | "a credential change" => set_user_pin(&host, USER, PIN).await.unwrap(),
                "a binding" => bind_device(&host, USER, PIN).await.unwrap(),
                _ => {
                    assert!(host.custody.lock_identity(USER));
                    assert!(remove_sealed_copy(&host, USER).unwrap());
                    let _ = std::fs::remove_file(user_file(&host, BINDING_FILE));
                    key = make_device_key().signing_key().to_bytes();
                    hold_until_sealed(&host, USER, &random_roots(), &DeviceKey::from_bytes(&key)).unwrap();
                    set_user_pin(&host, USER, PIN).await.unwrap();
                }
            }
            assert_eq!(whole(&host).1, Some(key), "{step}: the copy seals the key");
            assert!(memory_holds(&host, &hex::encode(key)), "{step}: memory holds the key");
        }
    }

    /// **Each cause of a device key not held is told in its own words**: where the device's
    /// store cannot answer the read of the copy secret, where the entry opened and custody
    /// would not take the key, and where custody took it and memory does not hold it, the roots
    /// open, the words say that cause, and none counsels a recovery or a join. No store is asked
    /// for the key on its way into memory, so the words of the last two say the key opened and
    /// memory does not hold it, and name no store. The next unlock, with the cause gone, holds
    /// the key and says nothing.
    #[tokio::test]
    async fn each_cause_of_a_device_key_not_held_is_told_in_its_own_words() {
        for cause in ["the store does not answer", "custody does not take the key", "memory does not hold it"] {
            let (_tmp, host) = host();
            sealed_with_a_device_key(&host).await;
            assert!(host.custody.lock_identity(USER));
            let (switch, words) = match cause {
                "the store does not answer" => (&host.refuse_copy_reads, DEVICE_KEY_STORE_NOT_READ),
                "custody does not take the key" => (&host.refuse_device_key_takes, DEVICE_KEY_NOT_HELD),
                _ => (&host.drop_device_key_takes, DEVICE_KEY_NOT_HELD),
            };
            switch.store(true, Ordering::SeqCst);
            unlock_with_pin(&host, USER, PIN).await.unwrap();
            assert!(host.custody.is_unlocked_for(USER), "{cause}: the roots open");
            assert!(read_device_key(&host, USER).unwrap().is_none(), "{cause}: the key is not held");
            assert_eq!(device_key_not_opened_here(&host, USER), Some(words), "{cause}");
            assert!(!words.contains("recover") && !words.contains("join"), "{cause}: {words}");
            if words == DEVICE_KEY_NOT_HELD {
                assert!(words.contains("it was opened") && words.contains("memory does not hold it"), "{cause}: {words}");
                assert!(!words.contains("store") && !words.contains("keep"), "{cause}: a store is named as a cause: {words}");
            }

            switch.store(false, Ordering::SeqCst);
            assert!(host.custody.lock_identity(USER));
            unlock_with_pin(&host, USER, PIN).await.unwrap();
            assert!(read_device_key(&host, USER).unwrap().is_some(), "{cause}: held once the cause is gone");
            assert_eq!(device_key_not_opened_here(&host, USER), None, "{cause}");
        }
    }

    /// **A recovery on a device that lost its secret seals a key that opens**: what a recovery
    /// does here — the old copy removed, a new device key kept, the roots sealed under the new
    /// passphrase — makes a new copy secret under a new identifier, and the next unlock opens
    /// the new key and says nothing of a key not opened.
    #[tokio::test]
    async fn a_recovery_on_a_device_that_lost_its_secret_seals_a_key_that_opens() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        let lost = copy_secret_of_the_live_copy(&host);
        host.calls.remove_copy_secret(&lost).unwrap();
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(device_key_not_opened_here(&host, USER), Some(DEVICE_KEY_NOT_OPENED_HERE));

        assert!(remove_sealed_copy(&host, USER).unwrap());
        let key = make_device_key();
        hold_device_key_for_cases(&host, USER, &key).unwrap();
        set_user_pin(&host, USER, PIN).await.unwrap();

        let made = copy_secret_of_the_live_copy(&host);
        assert_ne!(made, lost, "a new identifier");
        assert!(in_the_devices_store(&host, &made).is_some(), "and its secret kept");
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key.signing_key().to_bytes()), "the new key opens");
        assert_eq!(device_key_not_opened_here(&host, USER), None);
    }

    /// **The copy secret is kept where the live copy opens under the credential in hand, and
    /// made new where it does not**: a rotation's stage and a re-binding under the credential
    /// the live copy opens under leave the identifier and the device's store's entry byte for
    /// byte the same; a credential change makes a new identifier and a new secret, and leaves
    /// the one no copy names for the start-up's sweep.
    #[tokio::test]
    async fn the_copy_secret_is_kept_where_the_live_copy_opens_and_made_new_at_a_credential_change() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        let first_label = copy_secret_of_the_live_copy(&host);

        set_user_pin(&host, USER, "another-credential-for-avery").await.unwrap();
        let changed = copy_secret_of_the_live_copy(&host);
        assert_ne!(changed, first_label, "a credential change makes a new identifier");
        set_user_pin(&host, USER, PIN).await.unwrap();
        let label = copy_secret_of_the_live_copy(&host);
        assert_ne!(label, changed, "and so does changing it back");
        assert_eq!(sweep_copy_secrets(&host).unwrap(), 2, "the two no copy names are swept");

        let made = in_the_devices_store(&host, &label).expect("kept with the copy");
        let entries = |host: &Host| {
            let id = live_vault(host, VAULT_FILE).copy_secret_id;
            (id, in_the_devices_store(host, &label))
        };
        let first = entries(&host);
        set_user_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(entries(&host), first, "a seal under the credential the copy opens under");
        stage_rotated_vault(&host, USER, PIN, &kotton_crypto::generate_cek().unwrap()).unwrap();
        assert_eq!(live_vault(&host, STAGED_VAULT_FILE).copy_secret_id, first.0, "a rotation's stage");
        discard_staged_vault(&host, USER);
        assert_eq!(entries(&host), first);
        bind_device(&host, USER, PIN).await.unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 6);
        assert_eq!(entries(&host), first, "a re-binding");
        assert_eq!(in_the_devices_store(&host, &label), Some(made), "byte for byte");
        assert!(whole(&host).1.is_some(), "and the key opens under it");
    }

    // ── A copy in the listed form ─────────────────────────────────────────────

    fn handed(master: [u8; 32], cek: [u8; 32]) -> HandedKeys {
        HandedKeys {
            master_secret: zeroize::Zeroizing::new(master),
            cek: zeroize::Zeroizing::new(cek),
            cek_epoch: 3,
        }
    }

    /// Every label a joined person's copy holds an entry under, but the device key's.
    fn listed_labels() -> Vec<String> {
        vec![
            kdf_labels::master_secret_keychain_key(USER),
            kdf_labels::operational_cek(USER),
            kdf_labels::operational_cek_epoch(USER),
        ]
    }

    /// A person a join handed keys to, sealed from hand under `PIN`. Returns the keys handed
    /// and the device key's bytes.
    fn joined(host: &Host) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let (master, cek) = (kotton_crypto::generate_cek().unwrap(), kotton_crypto::generate_cek().unwrap());
        let key = make_device_key();
        seal_joined_from_hand(host, USER, PIN, Some(handed(master, cek)), JoinedUnder::Made(&key)).unwrap().settle(host);
        (master, cek, key.signing_key().to_bytes())
    }

    /// The general read of each of a joined person's entries, as text.
    fn general(host: &Host) -> Vec<Option<String>> {
        listed_labels().iter().map(|label| host.secrets().get_secret(label).unwrap()).collect()
    }

    fn expected(master: [u8; 32], cek: [u8; 32]) -> Vec<Option<String>> {
        vec![
            Some(hex::encode(master)),
            Some(hex::encode(cek)),
            Some("3".to_string()),
        ]
    }

    /// **A join seals what it was handed and holds it**: the copy is in the listed form and
    /// lists what was handed, and memory answers each entry and the device key.
    #[test]
    fn a_join_seals_what_it_was_handed_and_holds_it() {
        let (_tmp, host) = bare_host();
        let (master, cek, key) = joined(&host);
        let copy = live_vault(&host, VAULT_FILE);
        assert_eq!(copy.version, 7);
        assert_eq!(
            copy.entries.as_deref().unwrap(),
            ["master_secret", "cek", "device_key"]
        );
        assert_eq!(general(&host), expected(master, cek), "held in memory");
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key));
    }

    /// **Locked, a joined person reads nothing; an unlock restores all of it**, under a
    /// binding too.
    #[tokio::test]
    async fn locked_a_joined_person_reads_nothing_and_an_unlock_restores_it() {
        let (_tmp, host) = bare_host();
        let (master, cek, key) = joined(&host);
        assert!(host.custody.lock_identity(USER));
        assert_eq!(general(&host), vec![None; 3], "read while locked");
        assert_eq!(read_bytes(&host), None);
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(general(&host), expected(master, cek));
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key));

        bind_device(&host, USER, PIN).await.unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 8);
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(general(&host), expected(master, cek), "bound");
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key));
        assert!(open_vault_under(&host, USER, PIN).is_err(), "three roots from a copy holding no identity key");
    }

    /// **A seal that would drop an entry the live copy holds is refused by name**, and the
    /// copy stands.
    #[tokio::test]
    async fn a_seal_that_would_drop_an_entry_is_refused_and_the_copy_stands() {
        let (_tmp, host) = bare_host();
        joined(&host);
        let before = std::fs::read(user_file(&host, VAULT_FILE)).unwrap();
        host.secrets().delete_secret(&kdf_labels::master_secret_keychain_key(USER)).unwrap();
        host.secrets().delete_secret(&kdf_labels::operational_cek(USER)).unwrap();
        let refused = set_user_pin(&host, USER, PIN).await.unwrap_err();
        assert!(format!("{refused:#}").contains("seals master_secret, cek and this copy would not"), "{refused:#}");
        assert_eq!(std::fs::read(user_file(&host, VAULT_FILE)).unwrap(), before);
    }

    /// **A joined person's copy without an entry its list requires is refused at the
    /// unlock, by name, and nothing is taken**: a listed entry the copy does not hold, and
    /// a content key whose master secret was dropped from the list and the copy both.
    #[tokio::test]
    async fn a_listed_copy_without_a_required_entry_is_refused_and_nothing_is_taken() {
        let (_tmp, host) = bare_host();
        joined(&host);
        assert!(host.custody.lock_identity(USER));
        let whole = live_vault(&host, VAULT_FILE);
        type Edit = fn(&mut AtRestVault);
        let cases: [(Edit, &str); 2] = [
            (|v| v.master_secret = None, "names an entry it does not hold (master_secret)"),
            (
                |v| {
                    v.master_secret = None;
                    v.entries = Some(["cek", "device_key"].map(String::from).to_vec());
                },
                "master secret and the content key without the other",
            ),
        ];
        for (edit, words) in cases {
            let mut copy = whole.clone();
            edit(&mut copy);
            std::fs::write(user_file(&host, VAULT_FILE), serde_json::to_string(&copy).unwrap()).unwrap();
            let refused = unlock_with_pin(&host, USER, PIN).await.unwrap_err();
            assert!(format!("{refused:#}").contains(words), "{refused:#}");
            assert_eq!(general(&host), vec![None; 3], "taken from a copy refused");
            assert_eq!(read_bytes(&host), None, "the device key taken from a copy refused");
        }
    }

    /// **A copy in the listed form that holds an identity key stages a rotation in that
    /// form**, with every entry it lists; the unlock after a rotation that stopped before
    /// its rename puts the staged copy in place where the key log installs its key, and
    /// removes one the key log does not install.
    #[tokio::test]
    async fn a_listed_copy_holding_an_identity_key_stages_and_settles_a_rotation() {
        let (_tmp, host) = bare_host();
        host.take_from_copy(&kdf_labels::identity_signing_key(USER), &hex::encode(kotton_crypto::generate_cek().unwrap()))
            .unwrap();
        let (master, cek, key) = joined(&host);
        let listed = ["master_secret", "identity_key", "cek", "device_key"];
        assert_eq!(live_vault(&host, VAULT_FILE).entries.as_deref().unwrap(), listed);

        let rotated = kotton_crypto::generate_cek().unwrap();
        stage_rotated_vault(&host, USER, PIN, &rotated).unwrap();
        let staged = live_vault(&host, STAGED_VAULT_FILE);
        assert_eq!(staged.version, 7);
        assert_eq!(staged.entries.as_deref().unwrap(), listed);
        crate::kel_store::save_chain(
            &host.base,
            USER,
            &[kotton_crypto::kel_verify::build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(&rotated))],
        )
        .unwrap();
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists(), "the staged copy was not put in place");
        let identity = || host.secrets().get_secret(&kdf_labels::identity_signing_key(USER)).unwrap();
        assert_eq!(identity(), Some(hex::encode(rotated)), "the unlock holds the rotated key");
        assert_eq!(general(&host), expected(master, cek));
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key));

        stage_rotated_vault(&host, USER, PIN, &kotton_crypto::generate_cek().unwrap()).unwrap();
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists(), "a staged copy the key log does not install stands");
        assert_eq!(identity(), Some(hex::encode(rotated)), "a key nothing installed was held");
    }

    /// Write a copy for `other` naming the copy secret `user`'s live copy names.
    fn another_copy_names_ours(host: &Host) {
        let dir = host.base.join("users").join("other");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(VAULT_FILE), std::fs::read(user_file(host, VAULT_FILE)).unwrap()).unwrap();
    }

    /// **An identifier another person's copy names is not kept**: the seal makes a new one,
    /// and the removal of this person's copy leaves the other's secret in the store.
    #[tokio::test]
    async fn an_identifier_another_persons_copy_names_is_not_kept_or_removed() {
        let (_tmp, host) = bare_host();
        joined(&host);
        let ours = copy_secret_of_the_live_copy(&host);
        another_copy_names_ours(&host);
        set_user_pin(&host, USER, PIN).await.unwrap();
        let sealed = copy_secret_of_the_live_copy(&host);
        assert_ne!(sealed, ours, "an identifier another copy names was kept");
        assert!(in_the_devices_store(&host, &ours).is_some());

        // The live copy names `sealed` alone now; name ours again, and remove.
        let mut copy = live_vault(&host, VAULT_FILE);
        copy.copy_secret_id = Some(ours.trim_start_matches("kotton:copy_secret:").to_string());
        std::fs::write(user_file(&host, VAULT_FILE), serde_json::to_string(&copy).unwrap()).unwrap();
        remove_sealed_copy(&host, USER).unwrap();
        assert!(in_the_devices_store(&host, &ours).is_some(), "the other person's copy secret was removed");
    }

    /// **The sweep keeps a listed copy's secret.**
    #[test]
    fn the_sweep_keeps_a_listed_copys_secret() {
        let (_tmp, host) = bare_host();
        joined(&host);
        let label = copy_secret_of_the_live_copy(&host);
        assert_eq!(sweep_copy_secrets(&host).unwrap(), 0);
        assert!(in_the_devices_store(&host, &label).is_some());
    }

    /// **A credential set for a person who holds no identity key and has no copy seals the
    /// listed form**, of what is held.
    #[tokio::test]
    async fn a_credential_set_with_no_identity_key_held_seals_the_listed_form() {
        let (_tmp, host) = bare_host();
        let (master, cek) = (kotton_crypto::generate_cek().unwrap(), kotton_crypto::generate_cek().unwrap());
        for (label, value) in listed_labels().into_iter().zip(expected(master, cek)) {
            host.take_from_copy(&label, &value.unwrap()).unwrap();
        }
        let key = make_device_key();
        hold_device_key_for_cases(&host, USER, &key).unwrap();

        set_user_pin(&host, USER, PIN).await.unwrap();
        let copy = live_vault(&host, VAULT_FILE);
        assert_eq!(copy.version, 7);
        assert_eq!(copy.entries.as_deref().unwrap(), ["master_secret", "cek", "device_key"]);
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(general(&host), expected(master, cek));
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key.signing_key().to_bytes()));
    }

    /// **The repair of a listed copy** takes every entry it holds and answers what it took.
    #[tokio::test]
    async fn the_repair_of_a_listed_copy_takes_every_entry() {
        let (_tmp, host) = bare_host();
        let (master, cek, _) = joined(&host);
        assert!(host.custody.lock_identity(USER));
        let repaired = repair_roots_from_vault(&host, USER, PIN).unwrap();
        let mut restored = listed_labels();
        restored.push(label());
        assert_eq!(repaired.restored, restored);
        assert_eq!(general(&host), expected(master, cek));
    }

    /// **A copy that lists an entry no copy holds is refused at the unlock, in the sentence
    /// that says to join again, and nothing is taken**: a joined person's copy whose list
    /// names two entries beside what it holds, each present.
    #[tokio::test]
    async fn a_copy_that_lists_an_entry_no_copy_holds_is_refused_at_the_unlock_and_says_to_join_again() {
        let (_tmp, host) = bare_host();
        joined(&host);
        assert!(host.custody.lock_identity(USER));
        let mut copy = serde_json::to_value(live_vault(&host, VAULT_FILE)).unwrap();
        let sealed = copy["master_secret"].clone();
        copy["entries"] = serde_json::json!(["master_secret", "cek", "device_key", "an_entry", "another_entry"]);
        copy["an_entry"] = sealed.clone();
        copy["another_entry"] = sealed;
        std::fs::write(user_file(&host, VAULT_FILE), serde_json::to_string(&copy).unwrap()).unwrap();
        let refused = unlock_with_pin(&host, USER, PIN).await.unwrap_err();
        assert!(format!("{refused:#}").contains(kotton_crypto::A_LIST_NO_COPY_HOLDS), "{refused:#}");
        assert_eq!(general(&host), vec![None; 3], "taken from a copy refused");
        assert_eq!(read_bytes(&host), None, "the device key taken from a copy refused");
    }

    /// **The sweep at start-up removes the copy secrets no copy names**: one kept for a copy
    /// never written, and one a dropped staged copy named, go; the live copy's, and a staged
    /// copy's that stands, stay; and where a copy cannot be read nothing is removed.
    #[tokio::test]
    async fn the_sweep_removes_the_copy_secrets_no_copy_names() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        let live = copy_secret_of_the_live_copy(&host);
        let orphan = copy_secret_label(&"ab".repeat(16));
        let staged = copy_secret_label(&"cd".repeat(16));
        host.calls.keep_copy_secret(&orphan, &"0a".repeat(32)).unwrap();
        host.calls.keep_copy_secret(&staged, &"0b".repeat(32)).unwrap();
        let mut copy = live_vault(&host, VAULT_FILE);
        copy.copy_secret_id = Some("cd".repeat(16));
        std::fs::write(user_file(&host, STAGED_VAULT_FILE), serde_json::to_string(&copy).unwrap()).unwrap();

        // A copy that cannot be read: nothing goes.
        std::fs::create_dir_all(host.base.join("users").join("other")).unwrap();
        std::fs::write(host.base.join("users").join("other").join(VAULT_FILE), b"not a copy").unwrap();
        assert!(sweep_copy_secrets(&host).is_err());
        assert!(in_the_devices_store(&host, &orphan).is_some(), "nothing is removed while a copy is unread");
        std::fs::remove_dir_all(host.base.join("users").join("other")).unwrap();

        assert_eq!(sweep_copy_secrets(&host).unwrap(), 1);
        assert!(in_the_devices_store(&host, &orphan).is_none(), "the one no copy names");
        assert!(in_the_devices_store(&host, &live).is_some(), "the live copy's");
        assert!(in_the_devices_store(&host, &staged).is_some(), "the staged copy's");

        discard_staged_vault(&host, USER);
        assert_eq!(sweep_copy_secrets(&host).unwrap(), 1);
        assert!(in_the_devices_store(&host, &staged).is_none(), "a dropped staged copy's");
        assert!(in_the_devices_store(&host, &live).is_some());
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert!(read_device_key(&host, USER).unwrap().is_some(), "and the key still opens");
    }

    /// **The copy secrets a person's copies name are removed by name**: the live copy's and a
    /// staged one's, read from their files, and no other.
    #[tokio::test]
    async fn the_copy_secrets_a_persons_copies_name_are_removed_by_name() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        let label = copy_secret_of_the_live_copy(&host);
        host.calls.keep_copy_secret(&copy_secret_label(&"cd".repeat(16)), &"0b".repeat(32)).unwrap();
        remove_copy_secrets(&host, copy_secrets_of(&host.base, USER)).unwrap();
        assert!(in_the_devices_store(&host, &label).is_none(), "the copy's");
        assert!(in_the_devices_store(&host, &copy_secret_label(&"cd".repeat(16))).is_some(), "no other");
    }
}
