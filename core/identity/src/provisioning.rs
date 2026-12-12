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
//! are generated with, the operational roots derived from them, the keychain
//! labels those live under, the PIN vault that seals them at rest, and the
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
use kotton_crypto::OperationalRoots;
use kotton_device_key::{DeviceKey, Ends, Held};
use kotton_secret::{DeviceKeyRoot, ReadsFrom};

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
use std::sync::Arc;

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
#[derive(Serialize, Deserialize)]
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
    // The keyed set first; a legacy bare bundle (no `copies`) falls through to
    // the `legacy` slot so its one phrase keeps working.
    if let Ok(set) = serde_json::from_str::<RecoveryBundleSet>(&json) {
        return Ok(Some(set));
    }
    let legacy: RecoveryBundle =
        serde_json::from_str(&json).context("recovery file is neither a keyed set nor a bundle")?;
    Ok(Some(RecoveryBundleSet {
        copies: std::collections::BTreeMap::new(),
        legacy: Some(legacy),
    }))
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

/// Seal recovery copies of the two data roots, `master_secret` and `cek`, under
/// the mnemonic seed and write them to the user directory. The mnemonic is used only here (and at unseal
/// during recovery) — never in normal operation.
pub fn write_recovery_bundle(
    base_dir: &std::path::Path,
    user_id: &str,
    seed32: &[u8; 32],
    master_secret: &[u8; 32],
    cek: &[u8; 32],
) -> Result<()> {
    let bundle = RecoveryBundle {
        master_secret: wrap_master_secret_recovery(seed32, master_secret)?,
        identity_key: None,
        cek: wrap_cek_recovery(seed32, cek, 0)?,
    };
    // Grow, never replace. Add this phrase's copy under its reserve pubkey,
    // keeping every other phrase's copy — the mirror of the KEL's `recovery_set`,
    // which only ever gains members (TASK-a-second-recovery-phrase-silently-
    // disinherits-the-first). A second phrase used to overwrite the first here.
    let mut set = load_recovery_set(base_dir, user_id)?.unwrap_or(RecoveryBundleSet {
        copies: std::collections::BTreeMap::new(),
        legacy: None,
    });
    let key = authority_key_hex(seed32);
    // Writing this phrase's own copy retires the un-keyed legacy slot when it was
    // that phrase's: the copy now has a home under its key.
    if set.legacy.is_some() && !set.copies.contains_key(&key) {
        // Only clear it if this seed opens the legacy copy — otherwise the legacy
        // belongs to a different phrase and must be kept.
        if let Some(legacy) = &set.legacy {
            if unwrap_cek_recovery(&legacy.cek, seed32).is_ok() {
                set.legacy = None;
            }
        }
    }
    set.copies.insert(key, bundle);
    let json = serde_json::to_string_pretty(&set).context("serialise recovery bundle set")?;
    let path = recovery_bundle_path(base_dir, user_id);
    if let Some(parent) = path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent).with_context(|| format!("create {parent:?}"))?;
    }
    std::fs::write(&path, json).with_context(|| format!("write {path:?}"))?;
    Ok(())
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

/// Keep a recovery bundle another device wrote, verbatim.
///
/// Parsed before it is written so that a node never stores something it would
/// later fail to serve as a bundle — but the parse checks *shape*, not contents:
/// the copies inside stay sealed, and this node holds nothing that opens them.
pub fn write_recovery_bundle_raw(
    base_dir: &std::path::Path,
    user_id: &str,
    json: &str,
) -> Result<()> {
    // Accept either the keyed set (current) or a legacy single bundle: a node
    // stores the blob opaquely, and both are valid shapes it may be handed.
    if serde_json::from_str::<RecoveryBundleSet>(json).is_err()
        && serde_json::from_str::<RecoveryBundle>(json).is_err()
    {
        anyhow::bail!("recovery bundle is neither a keyed set nor a single bundle");
    }
    let path = recovery_bundle_path(base_dir, user_id);
    if let Some(parent) = path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent).with_context(|| format!("create {parent:?}"))?;
    }
    std::fs::write(&path, json).with_context(|| format!("write {path:?}"))?;
    Ok(())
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
    // The keyed set first: find the copy filed under this phrase's reserve pubkey.
    if let Ok(set) = serde_json::from_str::<RecoveryBundleSet>(&json) {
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
    let bundle: RecoveryBundle = serde_json::from_str(&json).context("parse recovery bundle")?;
    Ok(Some(open_bundle(&bundle, seed32)?))
}

/// Unseal one sealed copy into its two data roots.
fn open_bundle(bundle: &RecoveryBundle, seed32: &[u8; 32]) -> Result<DataRoots> {
    Ok(DataRoots {
        master_secret: unwrap_master_secret_recovery(&bundle.master_secret, seed32)?,
        cek: unwrap_cek_recovery(&bundle.cek, seed32)?,
    })
}

/// Store the three operational roots through the general write of the store:
/// where custody holds a person's roots in memory they are replaced there, and
/// otherwise they go to the platform's store. A create, a login by recovery key
/// and a recovery write them so; an unlock and a seal never do, and take the
/// roots a sealed copy seals into memory instead ([`take_roots_from_copy`]).
///
/// Not the device key, which a sealed copy may carry: that is written and
/// adopted by `adopt_device_key_from_copy`, through custody's own calls for its
/// entry, which leaves nothing held under the label, and says so, where the
/// write fails.
pub fn store_operational_roots(
    secrets: &(dyn SecretsStore + Send + Sync),
    user_id: &str,
    roots: &OperationalRoots,
) {
    let _ = secrets.set_secret(
        &kdf_labels::identity_signing_key(user_id),
        &hex::encode(roots.identity_key),
    );
    let _ = secrets.set_secret(
        &kdf_labels::master_secret_keychain_key(user_id),
        &hex::encode(roots.master_secret),
    );
    let _ = secrets.set_secret(
        &kdf_labels::operational_cek(user_id),
        &hex::encode(roots.cek),
    );
}

/// Read the three operational roots back through the general read (e.g. to seal
/// the vault), with the person's device key where it is held: read as
/// [`read_device_key`] reads it. So a person with a sealed copy here has all
/// four from memory custody alone, and a person with none has them from memory,
/// then the platform's store. Private to provisioning, which seals what it
/// answers: it answers the device key.
fn load_operational_roots(rt: &dyn ProvisioningHost, user_id: &str) -> Result<OperationalRoots> {
    let secrets = rt.secrets();
    let get = |label: String| -> Result<[u8; 32]> {
        let hex = secrets
            .get_secret(&label)
            .context("secrets store read failed")?
            .ok_or_else(|| anyhow!("missing key '{label}'; log in first"))?;
        hex::decode(&hex)
            .ok()
            .and_then(|b| b.get(..32).and_then(|s| s.try_into().ok()))
            .ok_or_else(|| anyhow!("keychain entry '{label}' is not 32 bytes"))
    };
    Ok(OperationalRoots {
        master_secret: get(kdf_labels::master_secret_keychain_key(user_id))?,
        identity_key: get(kdf_labels::identity_signing_key(user_id))?,
        cek: get(kdf_labels::operational_cek(user_id))?,
        device_key: read_device_key(rt, user_id)?.map(|held| held.key.signing_key().to_bytes()),
    })
}

// ── A person's device key ─────────────────────────────────────────────────────
//
// One person's Ed25519 key on this device, a root under the label
// [`device_key_label`] makes. Custody reads, writes, adopts and removes it
// through four calls of its own, which the host forwards
// ([`ProvisioningHost::read_device_key_root`],
// [`ProvisioningHost::keep_device_key_root`],
// [`ProvisioningHost::adopt_device_key_root`],
// [`ProvisioningHost::remove_device_key_root`]) when it is handed a token only
// this module makes: the read's own ([`ReadFromProvisioning`]), and the other
// three's ([`FromProvisioning`]), which the read's does not stand in for. Its
// general calls answer nothing for
// the label and refuse a write, a delete or an adoption of it. Custody answers
// the entry as a `DeviceKeyRoot`, which gives nothing away: it is asked whether
// it holds a value, or opened once, in [`read_device_key_under`] alone. Where the
// person has a sealed copy here (their `VAULT_FILE` exists) it is the copy's
// fourth entry, adopted into memory custody with the other roots and read from
// there alone, with the time custody stops holding it. Where they have none, it
// is kept in the platform's store and is readable until it is removed
// ([`remove_device_key`], [`remove_device_key_at_rest`]). It is in no recovery
// copy.

/// What a host's keep, adoption and removal of a person's device key are handed: the proof
/// that the call is made from this module. It has no size and no public constructor, and is
/// not `Clone`, `Copy` or `Default`; it is made by a function private to this module, handed
/// by reference to the host's call and to nothing else, and a host does nothing with it. No
/// other module of `core/identity` and no other crate can make one, so none can call
/// [`ProvisioningHost::keep_device_key_root`], [`ProvisioningHost::adopt_device_key_root`] or
/// [`ProvisioningHost::remove_device_key_root`] through a host. The read takes a token of its
/// own ([`ReadFromProvisioning`]), which these three do not accept.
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
/// handed one can read the entry and do nothing else with it: the keep, the adoption and the
/// removal take [`FromProvisioning`], which this is not.
///
/// # the_reads_token_opens_the_read_alone
///
/// ```no_run
/// use kotton_identity::{host::ProvisioningHost, provisioning::ReadFromProvisioning};
/// // The read takes it.
/// fn read(rt: &dyn ProvisioningHost, token: &ReadFromProvisioning) {
///     let _ = rt.read_device_key_root("x", kotton_secret::ReadsFrom::Memory, token);
/// }
/// ```
///
/// ```compile_fail
/// use kotton_identity::{host::ProvisioningHost, provisioning::ReadFromProvisioning};
/// // The keep does not.
/// fn keep(rt: &dyn ProvisioningHost, token: &ReadFromProvisioning) {
///     let _ = rt.keep_device_key_root("x", "y", token);
/// }
/// ```
///
/// ```compile_fail
/// use kotton_identity::{host::ProvisioningHost, provisioning::ReadFromProvisioning};
/// // Nor does the adoption.
/// fn adopt(rt: &dyn ProvisioningHost, token: &ReadFromProvisioning) {
///     let _ = rt.adopt_device_key_root("x", token);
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
/// the key take ([`kdf_labels::device_key_owner`]): where they have a sealed copy on the device
/// it is a fourth entry of that copy and is read from memory custody alone; where they have
/// none it is kept in the platform's store. It is in no recovery copy, and it is removed with
/// the person's other secrets by its own removal ([`remove_device_key`],
/// [`remove_device_key_at_rest`]), which the general delete refuses. Not the machine's own key
/// ([`kdf_labels::device_operational_key`]), whose first segment differs.
///
/// Made here and in no other crate, and not public: the label stays with the key, so the
/// three crates that may name the key are the only ones that can name its label to custody,
/// whose general calls answer nothing for it, and a person's device key is read through
/// [`read_device_key`] alone.
fn device_key_label(user_id: &str) -> String {
    format!("kotton:device_key:{user_id}")
}

/// Let go of `user_id`'s device key on this device, in memory custody and in the platform's
/// store, and of nothing else custody holds of them: a person whose unlock stays open and
/// whose key no longer reads, as an adoption that leaves none held leaves them. For cases:
/// [`remove_device_key`].
#[cfg(any(test, feature = "test-support"))]
pub fn forget_device_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    remove_device_key(rt, user_id)
}

/// Remove `user_id`'s device key from this device, from memory custody and from the
/// platform's store, through custody's own removal of it
/// ([`ProvisioningHost::remove_device_key_root`]): the entry's one removal for a host, which
/// custody's general delete refuses. The store's error where it refuses the delete.
pub fn remove_device_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    rt.remove_device_key_root(&device_key_label(user_id), &from_provisioning())
        .map_err(|e| anyhow!("could not remove the device key of '{user_id}': {e}"))
}

/// Remove `user_id`'s device key from `secrets`, the store of a device with no runtime, through
/// custody built over it: the same removal [`remove_device_key`] makes through a host
/// (`DeviceKeyCalls::remove_device_key_root`), so the entry is removed by one path, running or
/// not. The store's error where it refuses the delete.
pub fn remove_device_key_at_rest(secrets: Arc<dyn SecretsStore + Send + Sync>, user_id: &str) -> Result<()> {
    let (_custody, calls) = kotton_secret::SealedCustody::new(secrets);
    calls
        .remove_device_key_root(&device_key_label(user_id))
        .map_err(|e| anyhow!("could not remove the device key of '{user_id}': {e}"))
}

/// A new device key for a person, from the system's randomness. Nothing else of
/// the person's is used to make it, so it is none of their other roots.
pub fn make_device_key() -> DeviceKey {
    DeviceKey::generate()
}

/// Keep `key` as `user_id`'s device key, through custody's own write of it
/// ([`ProvisioningHost::keep_device_key_root`]).
///
/// A call of its own, beside [`store_operational_roots`], so a person who has
/// no sealed copy here (a device that joined) is given a key without the three
/// roots being written. Where the person's roots are held in memory and the key
/// is already among them, it is replaced there; otherwise it goes to the
/// platform's store, and the next seal of a copy takes it from there
/// ([`set_user_pin`] seals it and adopts it into memory).
///
/// Where the person's sealed copy exists and seals no device key, the key this
/// leaves in the platform's store is found by no read and no rewrite of the
/// copy, both of which take a sealed person's key from memory alone, until the
/// person is removed. A change that gives such a person a key seals and adopts
/// it in the same step.
pub fn store_device_key(rt: &dyn ProvisioningHost, user_id: &str, key: &DeviceKey) -> Result<()> {
    let hex_key = zeroize::Zeroizing::new(hex::encode(key.signing_key().to_bytes()));
    rt.keep_device_key_root(&device_key_label(user_id), &hex_key, &from_provisioning())
        .map_err(|e| anyhow!("could not store the device key for '{user_id}': {e}"))
}

/// `user_id`'s device key, and when it stops being readable, through custody's
/// one read of it ([`ProvisioningHost::read_device_key_root`]).
///
/// - A key memory custody holds is answered with [`Ends::Until`] the time
///   custody gave with it, whether or not the person has a sealed copy on this
///   device.
/// - Where memory holds none and the person has a sealed copy, `None`: the read
///   asks for memory alone ([`ReadsFrom::Memory`]), and the platform's store is
///   not read for such a person's key, whatever it holds.
/// - Where memory holds none and the person has no sealed copy, from the
///   platform's store ([`ReadsFrom::MemoryThenPlatform`]):
///   [`Ends::NoSealedCopy`], or `None` where it holds no key.
///
/// The one function that answers a person's device key to a caller of a host, as
/// [`Held`]. It makes the read [`read_device_key_under`] makes, which is the one that makes
/// the key's type from what custody keeps; the two are the only functions of the three crates
/// that answer the key read, and both are names `cargo xtask key-reach-check` guards. Bytes
/// that are not a 32-byte key, and a store that cannot answer, are errors, never "no key".
pub fn read_device_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<Option<Held>> {
    read_device_key_under(rt.base_dir(), user_id, &|label, from, token| rt.read_device_key_root(label, from, token))
}

/// Custody's read of one root: what it holds under a label, with the time it is held until,
/// as [`ProvisioningHost::read_device_key_root`] answers it, handed the read's token
/// ([`ReadFromProvisioning`]), which reaches that read and none of the other three.
pub type RootRead<'a> = dyn Fn(&str, ReadsFrom, &ReadFromProvisioning) -> Result<Option<DeviceKeyRoot>> + 'a;

/// [`read_device_key`], for a holder of custody's one read of the key that is not a whole
/// [`ProvisioningHost`]: `base_dir` is the device's, and `read_root` is
/// [`ProvisioningHost::read_device_key_root`] exactly. The same read, by the same rule, in
/// the same one place: a person with a sealed copy under `base_dir` is read from memory alone.
/// `read_root` is handed the read's token, which the host's read takes and its keep, adoption
/// and removal do not: what it is lent reads, and does nothing else.
///
/// The one place a `DeviceKeyRoot` is opened (`DeviceKeyRoot::open_device_key_root`): the
/// text it holds becomes the key's type here and nowhere else.
pub fn read_device_key_under(
    base_dir: &Path,
    user_id: &str,
    read_root: &RootRead<'_>,
) -> Result<Option<Held>> {
    let label = device_key_label(user_id);
    let from = if pin_is_set(&base_dir.join("users").join(user_id)) {
        ReadsFrom::Memory
    } else {
        ReadsFrom::MemoryThenPlatform
    };
    let Some(root) = read_root(&label, from, &read_from_provisioning())
        .map_err(|e| anyhow!("could not read {label} from custody: {e}"))?
    else {
        return Ok(None);
    };
    let (text, ends) = match root.open_device_key_root() {
        (text, Some(until)) => (text, Ends::Until(until)),
        (text, None) => (text, Ends::NoSealedCopy),
    };
    let bytes = zeroize::Zeroizing::new(
        hex::decode(text.trim()).map_err(|_| anyhow!("{label} is not a 32-byte key"))?,
    );
    let key: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("{label} is not a 32-byte key"))?,
    );
    Ok(Some(Held { key: DeviceKey::from_bytes(&key), ends }))
}

/// Delete all per-user keychain labels for `user_id` (best-effort). Kept in one
/// place so a new secret can't be added without also being purged on removal —
/// the "remove leaves no trace" invariant. Does NOT touch device-level or
/// per-app secrets (not user-scoped).
///
/// Not the person's device key, which custody's general delete refuses: it is
/// removed by its own call, [`remove_device_key`] for a host and
/// [`remove_device_key_at_rest`] for a device with no runtime, which a person's
/// removal and a device's wipe make beside this list.
pub fn delete_all_user_secrets(secrets: &dyn kotton_sys::secret::SecretsStore, user_id: &str) {
    for label in [
        kdf_labels::seed32_keychain_key(user_id),
        kdf_labels::identity_signing_key(user_id),
        kdf_labels::master_secret_keychain_key(user_id),
        kdf_labels::operational_cek(user_id),
        kdf_labels::operational_cek_epoch(user_id),
        kdf_labels::frost_share(user_id),
        kdf_labels::frost_pubkey_package(user_id),
        kdf_labels::warm_signing_key(user_id),
        kdf_labels::warm_key_delegation(user_id),
        kdf_labels::user_records_db(user_id),
    ] {
        let _ = secrets.delete_secret(&label);
    }
}

/// Remove every secret of `user_id`'s that `secrets`, the store of a device with no runtime,
/// keeps: their device key by its own removal through custody ([`remove_device_key_at_rest`]),
/// and then the list of their other labels ([`delete_all_user_secrets`]), which runs whether the
/// removal did or not. The removal's error, where the store refused it, after the list has run.
///
/// What a device's wipe calls for each person resident on it, so the wipe names neither the
/// removal of the key nor its label. A host makes the same two removals by `core/device`'s
/// `remove_person_secrets`.
pub fn remove_person_secrets_at_rest(secrets: Arc<dyn SecretsStore + Send + Sync>, user_id: &str) -> Result<()> {
    let removed = remove_device_key_at_rest(Arc::clone(&secrets), user_id);
    delete_all_user_secrets(secrets.as_ref(), user_id);
    removed
}

/// Delete the **device-level** keychain labels — the ones no user owns.
///
/// The companion to [`delete_all_user_secrets`], kept beside it for the same
/// reason: a new device-scoped secret must not be addable without a purge to add
/// it to. `logout_user` deliberately leaves these alone, because other
/// identities on the machine share them; a whole-device reset is the one caller
/// for which that is no longer true.
///
/// **What it cannot reach, stated rather than implied.** Two label families are
/// named by an id this function has no way to enumerate — `org_signing_key` per
/// org DID and `app_db` per app id — and `SecretsStore` offers get/set/delete
/// with no listing, so there is nothing to sweep them with. They outlive a reset
/// (`TASK-a-device-reset-cannot-name-every-keychain-label`).
pub fn delete_all_device_secrets(secrets: &dyn kotton_sys::secret::SecretsStore) {
    for label in [
        kdf_labels::device_operational_key(),
        kdf_labels::device_operator_key(),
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
    if let Err(e) = seal_and_adopt(rt, user_id, credential) {
        let _ = std::fs::remove_file(&path);
        return Err(e.context(
            "binding was rolled back because the vault could not be re-sealed against it",
        ));
    }
    Ok(())
}

/// Seal the user's operational roots under a PIN and write [`VAULT_FILE`].
///
/// The secrets-store entry must already exist — i.e. the user must be logged in
/// via `create_user` or `login_with_recovery_key`.
///
/// This creates a PIN-based fallback so the user can call `unlock_with_pin`
/// on a cold start when that entry is absent.
pub async fn set_user_pin(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    rebind_if_policied(rt, user_id, pin)?;
    seal_and_adopt(rt, user_id, pin)
}

/// Seal the vault under `pin` against whatever binding is stored, then take
/// the plaintext roots out of the platform's hands.
///
/// The roots taken into memory are the ones in hand, which are the ones the copy
/// just written seals ([`take_roots_from_copy`]); no root is read from the
/// platform's store once the copy is written. Then the platform's entries under
/// the three root labels and the older seed's are deleted
/// ([`clear_roots_on_platform`]):
///
/// - at a first seal, and at a recovery, which removes the old copy before it
///   seals, at once: what was sealed is what the device held;
/// - where a copy stood before this seal (a change of credential, a bind), only
///   where the key log installs the identity key sealed, as an unlock asks it:
///   the roots in hand are the standing copy's, and where that copy is behind
///   the key log, or the key log cannot be read, nothing is deleted and the
///   line at `warn` says what brings the copy up to date.
///
/// A delete the store refuses is logged at `warn`, naming the person and no
/// label, and is not the seal's failure.
fn seal_and_adopt(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    let a_copy_stood = pin_is_set(&rt.base_dir().join("users").join(user_id));
    let roots = seal_and_write(rt, user_id, pin)?;

    // The vault is now on disk, so a durable sealed copy of these roots exists —
    // which is the precondition for taking the plaintext out of the platform's
    // hands (RFC-0053 step 4). Ordering is the whole safety argument: taking
    // before the write would leave the roots in memory only, and a restart would
    // be data loss rather than a re-lock.
    take_roots_from_copy(rt, user_id, &roots)?;
    match a_copy_stood.then(|| copy_not_shown_current(rt, user_id, &roots)).flatten() {
        None => clear_roots_on_platform(rt, user_id),
        Some(why) => tracing::warn!(user_id = %user_id, "{}", copy_behind_the_key_log(user_id, &why)),
    }
    adopt_device_key_from_copy(rt, user_id, &roots);
    Ok(())
}

/// Write the sealed vault, and **leave the platform's plaintext copies alone**.
///
/// The half of [`set_user_pin`] that makes recovery possible, without the half
/// that makes the account locked.
///
/// Split out on 2026-08-29 for `create_user`, which needs the first and must not
/// yet do the second. Purging at creation is *correct* — it is RFC-0053 step 4,
/// and it is what the guest-shell path has always done — but it makes every
/// daemon restart require an unlock, and **nothing in the product can unlock
/// yet**: `lock.rs` is 59 lines and calls no auth verb
/// (`TASK-surface-identity-and-unlock`). Adopting at creation today would seal
/// people out of their own accounts on the next restart.
///
/// So this is a deliberate, temporary concession with the seam left open: the
/// credential is recorded and the vault is sealed, which is the security
/// property that was missing; the purge waits for a surface that can undo it.
/// See `TASK-creation-seals-the-vault-but-does-not-lock-it`.
pub fn seal_vault_under(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    // Seal the three operational roots under U = Argon2id(PIN) into the at-rest
    // vault. `seed32` is never involved (RFC-0039).
    seal_and_write(rt, user_id, pin).map(|_| ())
}

/// [`seal_vault_under`], answering the roots the copy written seals.
fn seal_and_write(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<OperationalRoots> {
    let roots = load_operational_roots(rt, user_id)?;
    write_sealed(rt, user_id, pin, &roots, VAULT_FILE)?;
    Ok(roots)
}

/// Seal `roots` under `pin` against the stored binding and write them to `file`
/// under the user's directory, through [`write_replacing`].
///
/// **A copy that seals a device key is never replaced by one that does not.**
/// The rule is held here, at the write, and not at the rename: the version
/// written is compared with the live [`VAULT_FILE`]'s, whichever file this
/// writes, so a staged version 1 or 2 is never written beside a live version 3
/// or 4, and the rename that later puts a staged copy in place
/// ([`commit_staged_vault`], [`settle_staged_vault`]) has only a copy that kept
/// the key to rename.
fn write_sealed(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    roots: &OperationalRoots,
    file: &str,
) -> Result<()> {
    let binding = device_binding_secret(rt, user_id, Some(pin))?;
    let vault = seal_vault(pin, roots, binding.as_ref()).context("vault sealing failed")?;
    let dir = rt.base_dir().join("users").join(user_id);
    if !vault.seals_a_device_key() && live_vault_seals_a_device_key(&dir.join(VAULT_FILE))? {
        anyhow::bail!(
            "the vault of '{user_id}' seals a device key and this copy would not, so it is \
             not written: the key is not held now — unlock first"
        );
    }
    let path = dir.join(file);
    let json = serde_json::to_string_pretty(&vault).context("failed to serialise vault")?;
    write_replacing(&path, json.as_bytes())
}

/// Whether the copy at `live` seals a device key.
///
/// `false` where there is no copy, and where the file there is not a vault (it
/// does not parse, or is not text): such a file opens for nobody, so it seals
/// nothing a write could lose, and the write replaces it as it replaces any
/// copy. A read that fails for another reason is an error, and nothing is
/// written.
fn live_vault_seals_a_device_key(live: &Path) -> Result<bool> {
    let json = match std::fs::read_to_string(live) {
        Ok(json) => json,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Ok(false),
        Err(e) => return Err(anyhow::Error::new(e).context(format!("read {live:?}"))),
    };
    Ok(serde_json::from_str::<AtRestVault>(&json).is_ok_and(|vault| vault.seals_a_device_key()))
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
/// changes nothing. The live vault is untouched.
pub fn stage_rotated_vault(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    identity_key: &[u8; 32],
) -> Result<()> {
    let mut roots = load_operational_roots(rt, user_id)?;
    roots.identity_key = *identity_key;
    write_sealed(rt, user_id, pin, &roots, STAGED_VAULT_FILE)
}

/// Whether the key log has committed to `identity_key`: its last event installs
/// that key's verifying half. The one test that decides whether a staged vault
/// is the vault or is nothing — asked by the rotation after its append, and by
/// the unlock after a crash — and whether the platform's entries of a person's
/// roots may be deleted at an unlock and a repair: nothing is deleted unless it
/// installs the identity key the copy seals.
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
/// installs. Read from memory alone ([`ProvisioningHost::secrets`]' general
/// read, which answers a person with a sealed copy from memory) and the key log;
/// the platform's store is not read. `None` where they have no sealed copy here, or custody holds no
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
    discard_staged_vault(rt, user_id);
    let path = rt.base_dir().join("users").join(user_id).join(VAULT_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::Error::new(e).context(format!("remove {path:?}"))),
    }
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
    settle_staged_copy(rt, user_id, pin, &live.identity_key).map(wipe).is_some()
}

/// [`settle_staged_vault`]'s work, given the identity key the live copy seals:
/// the whole of the staged copy where it was promoted, its device key with it,
/// for the unlock and the repair to take.
fn settle_staged_copy(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    pin: &str,
    live_identity_key: &[u8; 32],
) -> Option<OperationalRoots> {
    let path = rt.base_dir().join("users").join(user_id).join(STAGED_VAULT_FILE);
    if !path.exists() {
        return None;
    }
    let installs = |identity_key: &[u8; 32]| key_log_installs(rt.base_dir(), user_id, identity_key);
    let staged = std::fs::read_to_string(&path)
        .map_err(anyhow::Error::from)
        .and_then(|json| serde_json::from_str::<AtRestVault>(&json).map_err(Into::into))
        .and_then(|vault| {
            let binding = device_binding_secret(rt, user_id, Some(pin))?;
            open_vault(&vault, pin, binding.as_ref())
        });
    let keep = |why: &str| {
        tracing::warn!(user_id = %user_id, "a rotation's staged vault is kept for a later unlock: {why}");
        None
    };
    match staged {
        Ok(staged) => match installs(&staged.identity_key) {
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
                None
            }
            Err(e) => keep(&format!("the key log could not be read: {e:#}")),
        },
        Err(open_failed) => match installs(live_identity_key) {
            Ok(true) => {
                discard_staged_vault(rt, user_id);
                None
            }
            Ok(false) => keep(&format!(
                "the live vault is not the key the log installs and the staged one did not \
                 open: {open_failed:#}"
            )),
            Err(e) => keep(&format!("the key log could not be read: {e:#}")),
        },
    }
}

/// The labels of `user_id`'s roots the platform's store may hold in the clear:
/// the three a sealed copy seals, then the older seed's. Pre-RFC-0039 accounts
/// still keep a seed there, and it derives all three of the others — leaving it
/// behind would make clearing the others pointless.
fn platform_root_labels(user_id: &str) -> [String; 4] {
    [
        kdf_labels::master_secret_keychain_key(user_id),
        kdf_labels::identity_signing_key(user_id),
        kdf_labels::operational_cek(user_id),
        kdf_labels::seed32_keychain_key(user_id),
    ]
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

/// Take the three roots a sealed copy seals, the copy just written or just
/// opened, straight into `user_id`'s entry in memory custody
/// ([`ProvisioningHost::take_from_copy`]): under their window, or the default
/// where none is open. Nothing is read from the platform's store and nothing is
/// written to it. Called only where a sealed copy of exactly these roots
/// exists, or a restart would be data loss rather than a re-lock.
fn take_roots_from_copy(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots) -> Result<()> {
    for (label, value) in copy_roots(user_id, roots) {
        rt.take_from_copy(&label, &value)
            .map_err(|e| anyhow!("could not hold {label} in memory custody: {e}"))?;
    }
    Ok(())
}

/// Delete the platform's entries under `user_id`'s three root labels and the
/// older seed's ([`ProvisioningHost::clear_on_platform`]), asking the platform
/// for nothing. Once the roots a sealed copy seals are held in memory.
///
/// Failures are logged, not propagated: the caller's operation (setting a
/// credential, unlocking) has already succeeded, and a keychain that refuses a
/// delete should not turn that into an error the user cannot act on. It does
/// mean a plaintext copy may survive on a platform store that misbehaves, so it
/// is logged at `warn`, naming the person and no label, rather than swallowed.
/// No general read answers it for a person with a sealed copy. The repair is
/// the verb that answers a refused delete ([`repair_roots_from_vault`]).
fn clear_roots_on_platform(rt: &dyn ProvisioningHost, user_id: &str) {
    for label in platform_root_labels(user_id) {
        if rt.clear_on_platform(&label).is_err() {
            // The store's error text can name the label or a path, so the line
            // names the person and neither.
            tracing::warn!(
                user_id = %user_id,
                "the platform's store would not delete one of this person's roots; it is read by \
                 nothing here, and `kotton id unlock {user_id} --repair` says which"
            );
        }
    }
}

/// What a person is told where the copy this device holds for them seals an
/// identity key their key log does not install, or the key log cannot be read:
/// the platform's entries under their root labels and the older seed's were
/// neither deleted nor read, and what brings the copy up to date. The device
/// key's entry is outside it: it is adopted as before
/// ([`adopt_device_key_from_copy`]).
fn copy_behind_the_key_log(user_id: &str, why: &str) -> String {
    format!(
        "{why}, so this device's platform store was not asked to delete, or to read, its entries \
         under the master secret, identity key, content key and older seed labels. Bring the copy \
         up to date with your recovery phrase: `kotton id recover {user_id}`; the recovery seals a \
         new copy and then deletes those entries"
    )
}

/// Why the key log does not show the copy current, in the person's words, or
/// `None` where it installs the identity key the copy seals.
fn copy_not_shown_current(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots) -> Option<String> {
    match key_log_installs(rt.base_dir(), user_id, &roots.identity_key) {
        Ok(true) => None,
        Ok(false) => Some(format!(
            "the copy of the keys this device holds for '{user_id}' seals an identity key its key log \
             does not install"
        )),
        Err(e) => Some(format!(
            "the key log for '{user_id}' could not be read ({e:#}), so the copy of the keys this device \
             holds could not be shown current"
        )),
    }
}

/// Put the device key the copy just written or opened seals into memory
/// custody, and take it out of the platform's store.
///
/// Where the copy seals no device key (version 1 or 2), nothing is adopted
/// under the label, from anywhere: the platform's store is not read for a
/// sealed person's device key, at adoption either. Where it seals one, the
/// copy's value is written by custody's own write of the key
/// ([`ProvisioningHost::keep_device_key_root`]), adopted by its own adoption
/// ([`ProvisioningHost::adopt_device_key_root`]), and memory is read back by its
/// own read, from memory alone ([`ProvisioningHost::read_device_key_root`]).
///
/// **Its failure is not the caller's.** It runs once the caller's operation is
/// durable (the copy written, or the three roots taken into memory), as
/// [`clear_roots_on_platform`] does, so it answers nothing. Where the store
/// refuses the write, or memory reads back a value other than the copy's,
/// nothing is left held under the label (a value that is not the copy's is
/// removed) and one line is logged at `warn`. The person's key then reads as
/// not held ([`read_device_key`] answers `None`), a rewrite without it is
/// refused by the rule [`write_sealed`] holds, and the next unlock adopts it
/// again. Where memory holds the key and the platform's store refused the
/// delete of its own copy, the key is read from memory alone
/// ([`read_device_key`]) and one line is logged at `warn`, naming the person
/// and no key, as [`clear_roots_on_platform`] says of the other roots.
///
/// **Its host is told when it is done**, whichever way it ended: held, not
/// held, or nothing to adopt ([`ProvisioningHost::device_key_moved`]). A host
/// that stands the person reads their key again then, so a standing does not
/// outlive what custody holds, at every call that adopts.
fn adopt_device_key_from_copy(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots) {
    adopt_device_key(rt, user_id, roots);
    rt.device_key_moved(user_id);
}

/// [`adopt_device_key_from_copy`]'s work, before its host is told.
fn adopt_device_key(rt: &dyn ProvisioningHost, user_id: &str, roots: &OperationalRoots) {
    let Some(sealed) = &roots.device_key else {
        return;
    };
    let label = device_key_label(user_id);
    let hex_key = zeroize::Zeroizing::new(hex::encode(sealed));
    let token = from_provisioning();
    let why = match rt.keep_device_key_root(&label, &hex_key, &token) {
        // The store's error text can name the label or a path, so the line
        // says only which step failed.
        Err(_) => "the store refused its write",
        Ok(()) => {
            // An adoption that took nothing into memory is caught by the read back below,
            // which finds memory not holding the copy's value. One that took it and was
            // refused the platform's delete is said once memory is read to hold it.
            let refused_delete = match rt.adopt_device_key_root(&label, &token) {
                Ok(true) => {
                    tracing::info!(user_id = %user_id, "purged plaintext {label} from platform storage");
                    false
                }
                Ok(false) => false,
                Err(_) => true,
            };
            // Asked whether memory holds the copy's value, never read out of it.
            let held = rt.read_device_key_root(&label, ReadsFrom::Memory, &read_from_provisioning()).ok().flatten();
            match held {
                Some(root) if root.holds(&hex_key) => {
                    if refused_delete {
                        // The store's error text can name the label or a path, so the line
                        // names the person and neither.
                        tracing::warn!(
                            user_id = %user_id,
                            "the platform's store would not let go of its copy of a device key adopted into memory custody; the key is read from memory alone"
                        );
                    }
                    return;
                }
                Some(_) => "memory read back a value other than the copy's",
                None => "memory does not hold it",
            }
        }
    };
    let _ = remove_device_key(rt, user_id);
    tracing::warn!(
        user_id = %user_id,
        "the device key the sealed copy seals is not held: {why}; it reads as not held until an unlock adopts it"
    );
}

/// Open the PIN vault and restore the operational roots it seals into memory
/// custody, and nowhere else.
///
/// The copy is opened under `pin`, a rotation's staged copy settled, and the
/// three roots the copy seals are taken straight into the person's entry in
/// memory ([`take_roots_from_copy`]), under their window or the default where
/// none is open. No root is read from the platform's store and none is written
/// to it: an entry there that reads, differs or cannot be read neither refuses
/// the unlock nor is written over, and what is held after it is what the copy
/// seals.
///
/// Then, where the key log installs the identity key the copy seals, the
/// platform's entries under the three root labels and the older seed's are
/// deleted ([`clear_roots_on_platform`]); a delete the store refuses is logged
/// at `warn` and is not the unlock's failure. Where the key log does not install
/// it, or cannot be read, nothing is deleted, and the line at `warn` says what
/// brings the copy up to date. The device key the copy seals is adopted last
/// ([`adopt_device_key_from_copy`]).
pub async fn unlock_with_pin(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<()> {
    // The live vault first: it is what proves the credential, so a wrong one is
    // refused — and, on a counting binding, counted — once, not once per file.
    let mut roots = open_whole_copy(rt, user_id, pin)?;
    // Then a rotation that crashed between its append and its rename is finished
    // here, where the credential that sealed its staged vault is in hand.
    if let Some(staged) = settle_staged_copy(rt, user_id, pin, &roots.identity_key) {
        roots = staged;
    }

    // We just opened the vault, so a durable sealed copy of these roots provably
    // exists — the same precondition `set_user_pin` establishes by writing one.
    take_roots_from_copy(rt, user_id, &roots)?;
    match copy_not_shown_current(rt, user_id, &roots) {
        None => clear_roots_on_platform(rt, user_id),
        Some(why) => tracing::warn!(user_id = %user_id, "{}", copy_behind_the_key_log(user_id, &why)),
    }
    adopt_device_key_from_copy(rt, user_id, &roots);
    Ok(())
}

/// What [`repair_roots_from_vault`] did: the labels it restored from the sealed
/// copy. The three root labels first, each one the platform's store was asked
/// to delete and said it did (as it said of the older seed's, not listed); then
/// the device key's where the copy seals one, adopted as an unlock adopts it,
/// whose platform entry's delete is logged and not answered here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootsRepair {
    pub restored: Vec<String>,
}

/// **The repair: restore from the sealed copy, remove the platform's entries,
/// and say whether the platform let go.** `kotton id unlock --repair` is for one
/// thing: a person with a sealed copy on this device who wants the platform's
/// store to hold nothing of their roots, and to be told so. It reads nothing
/// from that store. In order:
///
/// 1. **The copy is opened** under `pin`, and a rotation staged by a crash is
///    settled exactly as [`unlock_with_pin`] settles it.
/// 2. **The key log must install the identity key the copy seals**
///    ([`key_log_installs`] answering `Ok(true)`). Where it does not, or cannot
///    be read, the repair answers an error that says what brings the copy up to
///    date, with nothing deleted and nothing taken into memory.
/// 3. **The platform's entry under each of the three root labels and the older
///    seed's is deleted** ([`ProvisioningHost::clear_on_platform`]). A delete the
///    store refuses is the repair's error: it names the label and the labels
///    already cleared, and nothing is taken into memory.
/// 4. **The copy's three roots are taken into memory**
///    ([`take_roots_from_copy`]), and the device key the copy seals is adopted
///    from it as an unlock adopts it ([`adopt_device_key_from_copy`]).
///
/// Returns the labels restored from the copy: the three, each cleared first,
/// and the device key's where the copy seals one, which step 4 adopts and does
/// not answer for. So after a repair that answers `Ok`,
/// the platform's store holds no entry under the person's master secret,
/// identity key, content key or seed labels, whatever it held before, as far as
/// its own answer to each delete says: none was written and none was read. A
/// plain unlock leaves the same state and only logs where the store would not
/// let go; the repair is the one that answers it.
pub fn repair_roots_from_vault(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<RootsRepair> {
    let mut roots = open_whole_copy(rt, user_id, pin)?;
    if let Some(staged) = settle_staged_copy(rt, user_id, pin, &roots.identity_key) {
        roots = staged;
    }
    if let Some(why) = copy_not_shown_current(rt, user_id, &roots) {
        return Err(anyhow!("{}; nothing was taken from the copy", copy_behind_the_key_log(user_id, &why)));
    }
    let mut cleared: Vec<String> = Vec::new();
    for label in platform_root_labels(user_id) {
        if let Err(e) = rt.clear_on_platform(&label) {
            let so_far = if cleared.is_empty() {
                "nothing was cleared before it".to_string()
            } else {
                format!("already cleared: {}", cleared.join(", "))
            };
            return Err(anyhow!(
                "this device's platform store would not delete {label}: {e}; {so_far}. Nothing was \
                 taken from the copy; a plain unlock opens from it"
            ));
        }
        cleared.push(label);
    }
    take_roots_from_copy(rt, user_id, &roots)?;
    adopt_device_key_from_copy(rt, user_id, &roots);
    let mut restored: Vec<String> = copy_roots(user_id, &roots).into_iter().map(|(label, _)| label).collect();
    if roots.device_key.is_some() {
        restored.push(device_key_label(user_id));
    }
    Ok(RootsRepair { restored })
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
/// it leaves provisioning in one way, adopted into custody by an unlock and read
/// back as [`Held`] ([`read_device_key`]).
///
/// [`unlock_with_pin`] opens the same copy, whole, and then restores it. A caller
/// that must prove the credential before re-sealing — a rotation, which changes
/// one of the roots — uses this alone, so proving the credential never moves
/// custody.
pub fn open_vault_under(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<ThreeRoots> {
    let roots = open_whole_copy(rt, user_id, pin)?;
    let three = ThreeRoots { master_secret: roots.master_secret, identity_key: roots.identity_key, cek: roots.cek };
    wipe(roots);
    Ok(three)
}

/// Zero the roots a sealed copy opened to, its device key included, where they are let go of
/// rather than adopted: `OperationalRoots` is `core/crypto`'s and is not zeroed when dropped.
fn wipe(mut roots: OperationalRoots) {
    use zeroize::Zeroize as _;
    roots.master_secret.zeroize();
    roots.identity_key.zeroize();
    roots.cek.zeroize();
    if let Some(key) = roots.device_key.as_mut() {
        key.zeroize();
    }
}

/// [`open_vault_under`]'s open, answering the whole of what the copy seals, its
/// device key with it: for the unlock and the repair, which adopt it, and no one
/// else.
fn open_whole_copy(rt: &dyn ProvisioningHost, user_id: &str, pin: &str) -> Result<OperationalRoots> {
    let path = rt
        .base_dir()
        .join("users")
        .join(user_id)
        .join(VAULT_FILE);
    let json = std::fs::read_to_string(&path)
        .with_context(|| format!("vault.json not found for '{user_id}'"))?;
    let vault: AtRestVault =
        serde_json::from_str(&json).context("failed to parse vault.json")?;

    // A vault sealed with a binding needs the same device to open it; one sealed
    // without must not be given one. `open_vault` refuses either mismatch by
    // name rather than reporting a wrong credential.
    let binding = device_binding_secret(rt, user_id, Some(pin))?;
    open_vault(&vault, pin, binding.as_ref())
        .context("PIN unlock failed — wrong PIN or corrupted vault.json")
}

/// Resolve a user's operational VFS Content Encryption Key from the keychain.
///
/// The CEK is one of the two random data roots: `create_user` fills it from
/// `generate_cek`, a `Full` enrollment delivers it, and an unlock or a recovery
/// restores it. It derives from nothing. It is read in priority order:
/// - the stored **random operational CEK** (`operational_cek`);
/// - failing that, a CEK derived from a **`seed32`** the keychain still holds.
///   Nothing writes a seed; this is only a read fallback for a keychain that has
///   one. Its siblings read the same fallback: `core/record`'s
///   `user_record_store` and `core/kuserd`'s `resolve_master` for
///   `master_secret`, and `core/peer`'s `resolve_root` for both roots. A fourth
///   reader, `core/peer`'s `user_has_cek` (through `load_seed32_opt`), asks only
///   whether a seed is present.
///
/// The stored root is read first, so a keychain holding both answers with the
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

    // The read fallback: a keychain that holds a `seed32` and no stored CEK reads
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

    /// **Every device-level label the purge names is actually gone afterwards.**
    ///
    /// This is the half `cli_identity`'s process test cannot see: it runs against
    /// a throwaway root, where `secrets_for_base_dir` hands back an in-process
    /// store by design, so the purge there runs against something that persists
    /// nothing. Here the store is loaded first and read after, which is the only
    /// arrangement in which "the entries are gone" is an observation rather than
    /// an assumption.
    ///
    /// It holds the list rather than the mechanism: the failure it exists to
    /// catch is a new device-scoped secret added without a line in
    /// `delete_all_device_secrets`, which is the "remove leaves no trace"
    /// invariant `delete_all_user_secrets` was written in one place to keep.
    #[test]
    fn every_device_label_is_purged() {
        use kotton_sys::secret::SecretsStore;
        let secrets = kotton_secret::MemorySecrets::new();
        let labels = [
            kdf_labels::device_operational_key(),
            kdf_labels::device_operator_key(),
        ];
        for label in &labels {
            secrets.set_secret(label, "deadbeef").unwrap();
        }
        // Loaded is loaded — otherwise the assertion below passes on an empty
        // store and proves nothing.
        for label in &labels {
            assert!(secrets.get_secret(label).unwrap().is_some(), "{label} was not set");
        }

        delete_all_device_secrets(&secrets);

        for label in &labels {
            assert_eq!(
                secrets.get_secret(label).unwrap(),
                None,
                "{label} survived delete_all_device_secrets"
            );
        }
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
    use kotton_secret::{CountingBinding, MemorySecrets};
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
        secrets: Arc<MemorySecrets>,
        /// Custody's calls for a person's device key over `secrets`, whose memory
        /// holds nothing: the platform's store, where asked.
        calls: kotton_secret::DeviceKeyCalls,
        counters: Mutex<Vec<Arc<CountingBinding>>>,
    }

    impl CountingHost {
        fn new(base: &Path) -> Self {
            let secrets = Arc::new(MemorySecrets::new());
            let (_, calls) = kotton_secret::SealedCustody::new(secrets.clone() as Arc<dyn SecretsStore + Send + Sync>);
            Self {
                base: base.to_owned(),
                secrets,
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
            &*self.secrets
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
        /// Memory holds nothing here, and the roots stay in the one store.
        fn take_from_copy(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        fn clear_on_platform(&self, _: &str) -> Result<()> {
            Ok(())
        }
        /// Memory holds nothing here: the platform's store, where asked.
        fn read_device_key_root(&self, label: &str, from: ReadsFrom, _: &ReadFromProvisioning) -> Result<Option<DeviceKeyRoot>> {
            Ok(self.calls.read_device_key_root(label, from)?)
        }
        fn keep_device_key_root(&self, label: &str, value: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.keep_device_key_root(label, value)?)
        }
        fn adopt_device_key_root(&self, _: &str, _: &FromProvisioning) -> Result<bool> {
            Ok(false)
        }
        fn remove_device_key_root(&self, label: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.remove_device_key_root(label)?)
        }
        fn device_key_moved(&self, _: &str) {}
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
        std::fs::create_dir_all(tmp.path().join("users").join(USER)).unwrap();
        let host = CountingHost::new(tmp.path());
        let roots = OperationalRoots {
            master_secret: [1u8; 32],
            identity_key: [2u8; 32],
            cek: [3u8; 32],
            device_key: None,
        };
        store_operational_roots(host.secrets(), USER, &roots);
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
            host.secrets(),
            USER,
            &OperationalRoots { master_secret: [1u8; 32], identity_key: [8u8; 32], cek: [3u8; 32], device_key: None },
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
    use kotton_sys::secret::{SecretsError, SecretsResult};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const USER: &str = "avery";
    const PIN: &str = "lantern-quarry-meadow-violet";

    /// The platform's store, which refuses every delete while `refuse_deletes`
    /// is set: a keychain whose delete fails, so its copy outlives an adoption.
    #[derive(Default)]
    struct Platform {
        inner: MemorySecrets,
        refuse_deletes: AtomicBool,
        /// Refuses every write of the device key's label while set.
        refuse_device_key_writes: AtomicBool,
        /// Where the person's sealed copy is written, once a case watches for it.
        copy: std::sync::Mutex<Option<std::path::PathBuf>>,
        /// Each label read while the copy at `copy` exists, in order.
        read_with_a_copy: std::sync::Mutex<Vec<String>>,
    }
    impl SecretsStore for Platform {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            if self.copy.lock().unwrap().as_ref().is_some_and(|copy| copy.exists()) {
                self.read_with_a_copy.lock().unwrap().push(key.to_string());
            }
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            if key == device_key_label(USER) && self.refuse_device_key_writes.load(Ordering::SeqCst) {
                return Err(SecretsError::Storage("the keychain refused the write".into()));
            }
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            if self.refuse_deletes.load(Ordering::SeqCst) {
                return Err(SecretsError::Storage("the keychain refused the delete".into()));
            }
            self.inner.delete_secret(key)
        }
    }

    /// A device as provisioning sees it: memory custody over `platform`, with a
    /// seam at custody's own write of the device key that refuses, or drops, the
    /// write wherever it would land, memory included.
    struct Host {
        base: std::path::PathBuf,
        platform: Arc<Platform>,
        custody: Arc<SealedCustody>,
        /// Custody's calls for a person's device key, which custody itself has none of.
        calls: kotton_secret::DeviceKeyCalls,
        refuse_device_key_writes: AtomicBool,
        drop_device_key_writes: AtomicBool,
        /// Each person the host was told about, in order ([`ProvisioningHost::device_key_moved`]).
        moved: std::sync::Mutex<Vec<String>>,
    }
    impl ProvisioningHost for Host {
        fn base_dir(&self) -> &Path {
            &self.base
        }
        fn secrets(&self) -> &(dyn SecretsStore + Send + Sync) {
            &*self.custody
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
        fn clear_on_platform(&self, label: &str) -> Result<()> {
            Ok(self.custody.clear_on_platform(label)?)
        }
        fn read_device_key_root(&self, label: &str, from: ReadsFrom, _: &ReadFromProvisioning) -> Result<Option<DeviceKeyRoot>> {
            Ok(self.calls.read_device_key_root(label, from)?)
        }
        fn keep_device_key_root(&self, label: &str, value: &str, _: &FromProvisioning) -> Result<()> {
            if self.refuse_device_key_writes.load(Ordering::SeqCst) {
                return Err(anyhow!("the store refused the write"));
            }
            if self.drop_device_key_writes.load(Ordering::SeqCst) {
                return Ok(());
            }
            Ok(self.calls.keep_device_key_root(label, value)?)
        }
        fn adopt_device_key_root(&self, label: &str, _: &FromProvisioning) -> Result<bool> {
            Ok(self.calls.adopt_device_key_root(label)?)
        }
        fn remove_device_key_root(&self, label: &str, _: &FromProvisioning) -> Result<()> {
            Ok(self.calls.remove_device_key_root(label)?)
        }
        fn device_key_moved(&self, user_id: &str) {
            self.moved.lock().unwrap().push(user_id.to_string());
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
        host.calls.read_device_key_root(&label(), ReadsFrom::Memory).unwrap()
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
            device_key: None,
        }
    }

    /// A person with their three roots in the store and no sealed copy yet.
    fn host() -> (tempfile::TempDir, Host) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("users").join(USER)).unwrap();
        let platform = Arc::new(Platform::default());
        let (custody, calls) = SealedCustody::new(platform.clone() as Arc<dyn SecretsStore + Send + Sync>);
        let host = Host {
            base: tmp.path().to_owned(),
            platform,
            custody: Arc::new(custody),
            calls,
            refuse_device_key_writes: AtomicBool::new(false),
            drop_device_key_writes: AtomicBool::new(false),
            moved: Default::default(),
        };
        store_operational_roots(host.secrets(), USER, &random_roots());
        (tmp, host)
    }

    /// `host()`, a device key made and stored, and a credential set: the person
    /// has a sealed copy here. Returns the key's bytes.
    async fn sealed_with_a_device_key(host: &Host) -> [u8; 32] {
        let key = make_device_key();
        store_device_key(host, USER, &key).unwrap();
        set_user_pin(host, USER, PIN).await.unwrap();
        key.signing_key().to_bytes()
    }

    fn live_vault(host: &Host, file: &str) -> AtRestVault {
        let path = host.base.join("users").join(USER).join(file);
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn read_bytes(host: &Host) -> Option<([u8; 32], Ends)> {
        read_device_key(host, USER)
            .unwrap()
            .map(|held| (held.key.signing_key().to_bytes(), held.ends))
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

    /// **An adoption says where the platform's store would not let go.** The platform's store
    /// refuses every delete; a credential is set, which seals the person's device key and adopts
    /// it into memory custody. The key is held in memory, the read answers it from memory, and
    /// one line is said at `warn` for that adoption, naming the person and neither the key nor
    /// the label it is kept under.
    #[tokio::test]
    async fn an_adoption_says_where_the_platforms_store_would_not_let_go() {
        const LINE: &str = "the platform's store would not let go of its copy of a device key adopted into memory custody; the key is read from memory alone";
        let (_tmp, host) = host();
        host.platform.refuse_deletes.store(true, Ordering::SeqCst);
        let said = Said::default();
        let key = {
            let _guard = tracing::subscriber::set_default(said.clone());
            sealed_with_a_device_key(&host).await
        };
        assert!(host.platform.get_secret(&label()).unwrap().is_some(), "precondition: the platform kept its copy");
        assert!(memory_holds(&host, &hex::encode(key)), "the key is held in memory");
        let until = host.custody.open_until(USER).expect("the unlock is open");
        assert_eq!(read_bytes(&host), Some((key, Ends::Until(until))), "read from memory");

        let lines: Vec<_> = said
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, fields)| fields.get("message").is_some_and(|m| m == LINE))
            .cloned()
            .collect();
        assert_eq!(lines.len(), 1, "the refusal was said once for the adoption: {lines:?}");
        let (level, fields) = &lines[0];
        assert_eq!(*level, tracing::Level::WARN);
        assert_eq!(fields.get("user_id").map(String::as_str), Some(USER), "the line names the person");
        for value in fields.values() {
            assert!(!value.contains(&hex::encode(key)), "the line names the key: {value}");
            assert!(!value.contains(&label()), "the line names the label: {value}");
            assert!(!value.contains("refused the delete"), "the line carries the store's error: {value}");
        }
    }

    /// Of `make_device_key` only: a recovery's device key is its identity key.
    #[test]
    fn a_key_make_device_key_makes_is_none_of_the_persons_other_roots() {
        let (_tmp, host) = host();
        let roots = load_operational_roots(&host, USER).unwrap();
        for _ in 0..32 {
            let key = make_device_key().signing_key().to_bytes();
            for other in [roots.master_secret, roots.identity_key, roots.cek] {
                assert_ne!(key, other);
            }
        }
    }

    /// No sealed copy: the key is the platform's store's, readable until the
    /// person is removed, and the read says so.
    #[test]
    fn a_person_with_no_vault_file_reads_no_sealed_copy() {
        let (_tmp, host) = host();
        assert!(read_device_key(&host, USER).unwrap().is_none(), "no key yet");

        let key = make_device_key();
        store_device_key(&host, USER, &key).unwrap();

        assert_eq!(read_bytes(&host), Some((key.signing_key().to_bytes(), Ends::NoSealedCopy)));
        assert!(host.platform.get_secret(&label()).unwrap().is_some(), "kept by the platform");
    }

    #[test]
    fn bytes_that_are_not_a_key_are_an_error() {
        let (_tmp, host) = host();
        host.platform.set_secret(&label(), "not hex").unwrap();
        assert!(read_device_key(&host, USER).is_err());
        host.platform.set_secret(&label(), &"ab".repeat(16)).unwrap();
        assert!(read_device_key(&host, USER).is_err(), "16 bytes are not a key");
    }

    /// Sealed with the roots: a credential set writes version 3, the platform's
    /// store holds no device key after it, and the key is read from memory with
    /// the time custody holds it until. After a lock and an unlock, the same.
    #[tokio::test]
    async fn a_credential_and_an_unlock_leave_the_key_in_memory_alone() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;

        assert_eq!(live_vault(&host, VAULT_FILE).version, 3);
        assert_eq!(host.platform.get_secret(&label()).unwrap(), None, "after the credential");
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key, Ends::Until(until))));

        assert!(host.custody.lock_identity(USER));
        assert_eq!(read_bytes(&host), None, "locked: not held");

        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(host.platform.get_secret(&label()).unwrap(), None, "after the unlock");
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key, Ends::Until(until))));
    }

    /// A person with a sealed copy, locked, whose platform store refused the
    /// delete of its copy, reads nothing: the platform's store is not read, and
    /// the store answers nothing for the label either. An unlock, with the delete
    /// still refused, answers the key from memory; after a second lock nothing is
    /// answered again.
    #[tokio::test]
    async fn a_locked_person_whose_platform_kept_a_copy_reads_nothing() {
        let (_tmp, host) = host();
        host.platform.refuse_deletes.store(true, Ordering::SeqCst);
        let key = sealed_with_a_device_key(&host).await;
        assert!(
            host.platform.get_secret(&label()).unwrap().is_some(),
            "precondition: the platform kept its copy"
        );
        assert!(read_bytes(&host).is_some(), "held while the unlock is open");

        assert!(host.custody.lock_identity(USER));

        assert_eq!(
            host.secrets().get_secret(&label()).unwrap(),
            None,
            "the store answers nothing for the label, though the platform kept its copy"
        );
        assert_eq!(read_bytes(&host), None);

        unlock_with_pin(&host, USER, PIN).await.unwrap();
        assert!(host.platform.get_secret(&label()).unwrap().is_some(), "the delete is still refused");
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key, Ends::Until(until))), "from memory, after the unlock");

        assert!(host.custody.lock_identity(USER));
        assert_eq!(read_bytes(&host), None, "after a second lock");
    }

    /// **A person's device key is not answered by the general store**: with no
    /// sealed copy, and after a seal and an unlock, the host's store answers
    /// nothing for the label, and the key is read with no sealed copy and with
    /// its time in turn.
    #[tokio::test]
    async fn a_persons_device_key_is_not_answered_by_the_general_store() {
        let (_tmp, host) = host();
        let key = make_device_key();
        store_device_key(&host, USER, &key).unwrap();
        let bytes = key.signing_key().to_bytes();

        assert_eq!(host.secrets().get_secret(&label()).unwrap(), None, "with no sealed copy");
        assert_eq!(read_bytes(&host), Some((bytes, Ends::NoSealedCopy)));

        set_user_pin(&host, USER, PIN).await.unwrap();
        assert!(host.custody.lock_identity(USER));
        unlock_with_pin(&host, USER, PIN).await.unwrap();

        assert_eq!(host.secrets().get_secret(&label()).unwrap(), None, "after a seal and an unlock");
        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((bytes, Ends::Until(until))));
    }

    /// A rewrite of the copy keeps the key; so does a staged rotation and its
    /// commit, which write version 3.
    #[tokio::test]
    async fn a_rewrite_and_a_staged_rotation_keep_the_key() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;

        seal_vault_under(&host, USER, PIN).unwrap();
        let rewritten = open_whole_copy(&host, USER, PIN).unwrap();
        assert_eq!(rewritten.device_key, Some(key), "a rewrite keeps it");

        let rotated = kotton_crypto::generate_cek().unwrap();
        stage_rotated_vault(&host, USER, PIN, &rotated).unwrap();
        assert_eq!(live_vault(&host, STAGED_VAULT_FILE).version, 3);
        commit_staged_vault(&host, USER).unwrap();

        let committed = open_whole_copy(&host, USER, PIN).unwrap();
        assert_eq!(committed.identity_key, rotated);
        assert_eq!(committed.device_key, Some(key), "the commit keeps it");
    }

    /// A staged version 1 over a live version 3 is refused, and nothing is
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
        assert_eq!(open_whole_copy(&host, USER, PIN).unwrap().device_key, Some(key));
    }

    /// A repair from the copy restores the key where the store cannot give it.
    #[tokio::test]
    async fn a_repair_restores_the_key_from_the_copy() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        key_log_installs_the_live_copy(&host);
        remove_device_key(&host, USER).unwrap();

        let repair = repair_roots_from_vault(&host, USER, PIN).unwrap();

        assert_eq!(repair.restored.last(), Some(&label()), "the repair names the key it restored");
        assert_eq!(read_bytes(&host).map(|(k, _)| k), Some(key));
        assert_eq!(host.platform.get_secret(&label()).unwrap(), None, "adopted into memory");
    }

    /// **A seal takes the roots it sealed and asks the platform for none.** A
    /// person with their roots in the platform's store sets a credential: from
    /// the write of the copy on, the platform is asked for none of the four
    /// labels, memory holds the three the copy seals, and the platform holds none
    /// of the four.
    #[tokio::test]
    async fn a_seal_takes_the_roots_it_sealed_and_asks_the_platform_for_none() {
        let (_tmp, host) = host();
        let four = platform_root_labels(USER);
        host.platform.inner.set_secret(&four[3], &"5e".repeat(32)).unwrap();
        let before: Vec<Option<String>> = four[..3].iter().map(|l| host.platform.get_secret(l).unwrap()).collect();
        assert!(before.iter().all(Option::is_some), "precondition: her roots are on the platform");
        *host.platform.copy.lock().unwrap() = Some(user_file(&host, VAULT_FILE));

        set_user_pin(&host, USER, PIN).await.unwrap();

        let read: Vec<String> = host.platform.read_with_a_copy.lock().unwrap().clone();
        assert!(
            read.iter().all(|label| !four.contains(label)),
            "the platform was asked for a root once the copy was written: {read:?}"
        );
        *host.platform.copy.lock().unwrap() = None;
        for (label, value) in four[..3].iter().zip(&before) {
            assert_eq!(host.custody.held(label).map(|(text, _)| text), value.clone(), "{label} is held in memory");
        }
        for label in &four {
            assert_eq!(host.platform.inner.get_secret(label).unwrap(), None, "{label} is left on the platform");
        }
        let sealed = open_vault_under(&host, USER, PIN).unwrap();
        assert_eq!(Some(hex::encode(sealed.master_secret)), before[0], "the copy seals what was held");
    }

    /// **A seal over a standing copy asks the key log before anything of the
    /// platform's is deleted**, as an unlock does. A person with a copy whose
    /// identity key their key log does not install changes their credential: the
    /// platform's entries under the four labels are left byte for byte. Once the
    /// key log installs it, the next seal deletes all four.
    #[tokio::test]
    async fn a_seal_over_a_standing_copy_deletes_only_where_the_key_log_installs_it() {
        let (_tmp, host) = host();
        set_user_pin(&host, USER, PIN).await.unwrap();
        let four = platform_root_labels(USER);
        for (i, label) in four.iter().enumerate() {
            host.platform.inner.set_secret(label, &format!("{i:02x}").repeat(32)).unwrap();
        }
        let before: Vec<Option<String>> = four.iter().map(|l| host.platform.inner.get_secret(l).unwrap()).collect();
        crate::kel_store::save_chain(
            &host.base,
            USER,
            &[kotton_crypto::kel_verify::build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(
                &random_roots().identity_key,
            ))],
        )
        .unwrap();

        set_user_pin(&host, USER, PIN).await.unwrap();

        let after: Vec<Option<String>> = four.iter().map(|l| host.platform.inner.get_secret(l).unwrap()).collect();
        assert_eq!(after, before, "a seal over a copy behind its key log deleted on the platform");

        key_log_installs_the_live_copy(&host);
        set_user_pin(&host, USER, PIN).await.unwrap();
        for label in &four {
            assert_eq!(host.platform.inner.get_secret(label).unwrap(), None, "{label} is left once the key log installs it");
        }
    }

    /// Removing the person's device key ([`remove_device_key`]) removes it from memory and
    /// from the platform's store, and no recovery copy holds it.
    #[tokio::test]
    async fn removal_takes_the_key_and_no_recovery_copy_holds_it() {
        let (_tmp, host) = host();
        host.platform.refuse_deletes.store(true, Ordering::SeqCst);
        sealed_with_a_device_key(&host).await;
        host.platform.refuse_deletes.store(false, Ordering::SeqCst);
        let roots = open_vault_under(&host, USER, PIN).unwrap();
        write_recovery_bundle(&host.base, USER, &[5u8; 32], &roots.master_secret, &roots.cek).unwrap();

        let json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(recovery_bundle_path(&host.base, USER)).unwrap(),
        )
        .unwrap();
        for copy in json["copies"].as_object().unwrap().values() {
            let fields: Vec<&String> = copy.as_object().unwrap().keys().collect();
            assert_eq!(fields, ["cek", "master_secret"], "a recovery copy seals the data roots alone");
        }

        remove_device_key(&host, USER).unwrap();

        assert!(in_memory(&host).is_none(), "gone from memory");
        assert_eq!(host.platform.get_secret(&label()).unwrap(), None, "and from the platform");
    }

    /// What memory holds under the label is what the copy seals: a copy that
    /// seals no device key adopts none, though the platform's store holds one,
    /// at an unlock, at a rewrite and at a repair, and the copy stays version 1.
    #[tokio::test]
    async fn a_copy_that_seals_no_device_key_adopts_none_from_the_platform() {
        let (_tmp, host) = host();
        set_user_pin(&host, USER, PIN).await.unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 1);
        host.platform.set_secret(&label(), &"d1".repeat(32)).unwrap();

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
        store_device_key(&host, USER, &key).unwrap();
        host.calls.adopt_device_key_root(&label()).unwrap();
        assert!(!user_file(&host, VAULT_FILE).exists());

        let until = host.custody.open_until(USER).unwrap();
        assert_eq!(read_bytes(&host), Some((key.signing_key().to_bytes(), Ends::Until(until))));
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

    /// Bound to the device: a staged version 2 over a live version 4 is refused.
    #[test]
    fn a_staged_version_2_over_a_live_version_4_is_refused() {
        let (_tmp, host) = host();
        std::fs::write(user_file(&host, BINDING_FILE), [0u8]).unwrap();
        let key = make_device_key().signing_key().to_bytes();
        let live = OperationalRoots { device_key: Some(key), ..load_operational_roots(&host, USER).unwrap() };
        write_sealed(&host, USER, PIN, &live, VAULT_FILE).unwrap();
        assert_eq!(live_vault(&host, VAULT_FILE).version, 4);

        let err = stage_rotated_vault(&host, USER, PIN, &kotton_crypto::generate_cek().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("seals a device key"), "got: {err}");
        assert!(!user_file(&host, STAGED_VAULT_FILE).exists());
    }

    // ── An adoption that fails is not the operation's failure ──────────────

    /// The unlock succeeds though the platform's store refuses the write of the
    /// key the copy seals: the three roots are held, the key is not.
    #[tokio::test]
    async fn an_unlock_whose_key_write_is_refused_succeeds_and_holds_no_key() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        assert!(host.custody.lock_identity(USER));
        host.platform.refuse_device_key_writes.store(true, Ordering::SeqCst);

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

    /// A credential set answers changed though the platform's store refuses the
    /// write of the key the new copy seals, and the copy opens under it.
    #[tokio::test]
    async fn a_credential_set_whose_key_write_is_refused_answers_changed() {
        let (_tmp, host) = host();
        let key = make_device_key();
        store_device_key(&host, USER, &key).unwrap();
        host.platform.refuse_device_key_writes.store(true, Ordering::SeqCst);

        set_user_pin(&host, USER, PIN).await.unwrap();

        let copy = open_whole_copy(&host, USER, PIN).unwrap();
        assert_eq!(copy.device_key, Some(key.signing_key().to_bytes()));
        assert!(read_device_key(&host, USER).unwrap().is_none());
    }

    /// A bind keeps its binding though the store refuses the write of the key
    /// the copy seals, and the copy opens on this device.
    #[tokio::test]
    async fn a_bind_whose_key_write_is_refused_keeps_its_binding() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        host.refuse_device_key_writes.store(true, Ordering::SeqCst);

        bind_device(&host, USER, PIN).await.unwrap();

        assert!(user_file(&host, BINDING_FILE).exists(), "the binding is kept");
        assert_eq!(live_vault(&host, VAULT_FILE).version, 4);
        assert_eq!(open_whole_copy(&host, USER, PIN).unwrap().device_key, Some(key));
        assert!(read_device_key(&host, USER).unwrap().is_none());
    }

    /// Memory holding a value under the label that is not the copy's has it
    /// removed: the unlock leaves nothing held under the label.
    #[tokio::test]
    async fn a_value_in_memory_that_is_not_the_copys_is_removed() {
        let (_tmp, host) = host();
        sealed_with_a_device_key(&host).await;
        host.calls.keep_device_key_root(&label(), &"d9".repeat(32)).unwrap();
        assert!(memory_holds(&host, &"d9".repeat(32)));
        host.drop_device_key_writes.store(true, Ordering::SeqCst);

        unlock_with_pin(&host, USER, PIN).await.unwrap();

        assert!(in_memory(&host).is_none());
        assert!(read_device_key(&host, USER).unwrap().is_none());
    }

    /// **Opening a sealed copy answers the three roots, and an unlock still adopts the
    /// fourth.** For a person whose copy seals a device key, `open_vault_under` answers the three
    /// roots the copy seals; after a lock, an unlock under the same credential adopts the key, and
    /// the read answers the key they held before, with its time.
    #[tokio::test]
    async fn opening_a_sealed_copy_answers_the_three_roots_and_an_unlock_still_adopts_the_fourth() {
        let (_tmp, host) = host();
        let key = sealed_with_a_device_key(&host).await;
        let whole = open_whole_copy(&host, USER, PIN).unwrap();
        assert!(whole.device_key.is_some(), "the premise: the copy seals a device key");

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
        assert_eq!(read_bytes(&host), Some((key, Ends::Until(until))), "the unlock adopted the key the copy seals");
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

    /// A store that records each label it is asked to delete, and refuses the delete of the
    /// device key's label while `refuse_the_device_keys` is set.
    #[derive(Default)]
    struct Recording {
        inner: MemorySecrets,
        deleted: std::sync::Mutex<Vec<String>>,
        refuse_the_device_keys: AtomicBool,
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
            if key == device_key_label(USER) && self.refuse_the_device_keys.load(Ordering::SeqCst) {
                return Err(SecretsError::Storage("the keychain refused the delete".into()));
            }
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

    /// **A device at rest loses its person's device key by the named removal**: over a bare
    /// store that holds the entry and another root of theirs, the removal at rest leaves no
    /// entry under the label and the other root as it was; the person's removal at rest removes
    /// both.
    #[test]
    fn a_device_at_rest_loses_its_persons_device_key_by_the_named_removal() {
        let store = Arc::new(Recording::default());
        store.set_secret(&label(), &"d1".repeat(32)).unwrap();
        store.set_secret(&kdf_labels::operational_cek(USER), &"c1".repeat(32)).unwrap();

        remove_device_key_at_rest(store.clone(), USER).unwrap();
        assert_eq!(store.get_secret(&label()).unwrap(), None, "the device key is removed");
        assert!(store.get_secret(&kdf_labels::operational_cek(USER)).unwrap().is_some(), "and nothing else");

        store.set_secret(&label(), &"d1".repeat(32)).unwrap();
        remove_person_secrets_at_rest(store.clone(), USER).unwrap();
        for gone in [label(), kdf_labels::operational_cek(USER)] {
            assert_eq!(store.get_secret(&gone).unwrap(), None, "{gone} is removed");
        }
    }

    /// **A removal at rest the store refuses is answered**, after the list has run.
    #[test]
    fn a_removal_at_rest_the_store_refuses_is_answered_after_the_list() {
        let store = Arc::new(Recording::default());
        store.set_secret(&label(), &"d1".repeat(32)).unwrap();
        store.set_secret(&kdf_labels::operational_cek(USER), &"c1".repeat(32)).unwrap();
        store.refuse_the_device_keys.store(true, Ordering::SeqCst);

        let refused = remove_person_secrets_at_rest(store.clone(), USER).expect_err("the refusal is answered");
        assert!(format!("{refused:#}").contains("refused the delete"), "{refused:#}");
        assert_eq!(store.get_secret(&kdf_labels::operational_cek(USER)).unwrap(), None, "the list ran");
        assert!(store.get_secret(&label()).unwrap().is_some(), "the store kept what it refused");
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

    /// **An adoption tells its host.** An unlock, a credential set and a bind each tell the host
    /// once for the person when the adoption is done: where the key is held after it, and
    /// where the store refused the write and nothing is held.
    #[tokio::test]
    async fn an_adoption_tells_its_host_once_held_or_not() {
        for refused in [false, true] {
            // An unlock.
            let (_tmp, host) = self::host();
            sealed_with_a_device_key(&host).await;
            assert!(host.custody.lock_identity(USER));
            host.platform.refuse_device_key_writes.store(refused, Ordering::SeqCst);
            told(&host);
            unlock_with_pin(&host, USER, PIN).await.unwrap();
            assert_eq!(told(&host), vec![USER.to_string()], "an unlock, refused: {refused}");
            assert_eq!(read_device_key(&host, USER).unwrap().is_some(), !refused, "an unlock, refused: {refused}");

            // A credential set.
            let (_tmp, host) = self::host();
            store_device_key(&host, USER, &make_device_key()).unwrap();
            host.platform.refuse_device_key_writes.store(refused, Ordering::SeqCst);
            told(&host);
            set_user_pin(&host, USER, PIN).await.unwrap();
            assert_eq!(told(&host), vec![USER.to_string()], "a credential set, refused: {refused}");
            assert_eq!(read_device_key(&host, USER).unwrap().is_some(), !refused, "a credential set, refused: {refused}");

            // A bind.
            let (_tmp, host) = self::host();
            sealed_with_a_device_key(&host).await;
            host.refuse_device_key_writes.store(refused, Ordering::SeqCst);
            told(&host);
            bind_device(&host, USER, PIN).await.unwrap();
            assert_eq!(told(&host), vec![USER.to_string()], "a bind, refused: {refused}");
            assert_eq!(read_device_key(&host, USER).unwrap().is_some(), !refused, "a bind, refused: {refused}");
        }
    }
}
