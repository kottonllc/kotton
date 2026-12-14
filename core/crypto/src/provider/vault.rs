// SPDX-License-Identifier: AGPL-3.0-or-later
//! At-rest vault for the operational roots (RFC-0039).
//!
//! In the generate-and-seal model the three operational roots — `master_secret`
//! (DB-encryption root), the identity key, and the CEK — are random and stored
//! only wrapped. This module wraps all three at rest under the **device-local
//! unlock credential** `U = Argon2id(PIN, salt)` (the same derivation as
//! [`crate::pin_wrap`]; a biometric-enclave `U` is a later variant).
//!
//! One Argon2 pass derives `U`; each root is sealed with a distinct nonce and a
//! **domain-separating AAD** (`version || root-label`), so a ciphertext sealed for
//! one root cannot be substituted for another and an edited `version` is a
//! decryption failure. The vault is a small JSON blob at
//! `users/{user_id}/vault.json`; on unlock the roots are unwrapped for the
//! session. `seed32` is **never** part of this — the mnemonic seals only the
//! separate recovery copies ([`crate::recovery`]).
//!
//! ## The fourth entry, which this crate does not open
//!
//! A person's device key on this device is sealed beside the three roots as a
//! fourth entry, in a version of the copy that requires it: version 5 under the
//! credential alone, version 6 bound to the device as well. The copy then also
//! carries an identifier, `copy_secret_id`: 16 random bytes in lowercase hex,
//! naming a secret the device keeps in its own store. With no fourth entry the
//! copy is written at version 1 or 2, byte for byte what a reader that knows no
//! fourth entry opens: neither field is serialised when absent. A copy of
//! version 5 or 6 without the entry or its identifier is refused by name, and a
//! copy of version 1 or 2 that carries either is refused, so the version and the
//! entry always agree.
//!
//! The entry is sealed under a key made from two things, and this crate holds
//! one of them. The **entry wrap** is made here, from the copy's unlock key (the
//! one the three roots are sealed under, the binding mixed in where the copy is
//! bound): `HKDF-SHA256(ikm = unlock key, info = FOURTH_ENTRY_INFO)`.
//! It lives for one open or one seal and is in no file. The **copy secret** is
//! the device's, and is read by the identity code alone, which derives the
//! entry's key from the two and seals or opens the entry with it. So:
//!
//! - [`open_vault`] answers the three roots and, where the copy's version
//!   carries a fourth entry, that entry **still sealed** ([`SealedFourth`]): the
//!   ciphertext, the identifier and the entry wrap, and nothing that opens it.
//! - [`seal_vault`] seals the three roots and is handed the fourth entry already
//!   sealed, by a caller it hands the entry wrap to.
//! - Nothing here takes a copy secret, derives the entry's key, or names a
//!   person. The credential and the copy, alone, do not open the fourth entry.
//!
//! ## The earlier form is refused
//!
//! Versions 3 and 4 sealed the device key under the unlock key itself. They are
//! neither read nor written: no released build wrote one. [`open_vault`] refuses
//! either before any derivation, in words of their own
//! ([`AN_EARLIER_FORM_IS_REFUSED`]), and [`seal_vault`] cannot produce one.
//!
//! ## The listed form: versions 7 and 8
//!
//! A copy of version 7 (under the credential alone) or 8 (bound to the device as
//! well) is a set of named entries and a list, `entries`, that names them, in
//! this order and no other: `master_secret`, `identity_key`, `cek`,
//! `device_key`, `threshold_share`, `threshold_package`. It holds what a person
//! holds on a device that has no identity key, such as one that joined: a full
//! joined device's copy is `master_secret, cek, device_key, threshold_share,
//! threshold_package`. [`seal_listed_vault`] writes it and [`open_listed_vault`]
//! opens it; [`seal_vault`] and [`open_vault`] keep versions 1, 2, 5 and 6 as
//! they were, byte for byte, and refuse the listed form, which the other two
//! refuse in turn.
//!
//! - `master_secret`, `identity_key`, `cek` and `threshold_package` are sealed
//!   under the unlock key, here. `cek` carries its epoch beside it, in the clear
//!   (`cek_epoch`): the epoch is not a secret.
//! - `device_key` and `threshold_share` are sealed under the entry key, by the
//!   identity code this crate hands the entry wrap to, as the fourth entry of
//!   versions 5 and 6 is: the credential and the copy do not open either.
//! - Every entry's associated data is `u32le(version) ‖ label ‖ 0x1f ‖ the list
//!   joined by "," ‖ 0x1f ‖ copy_secret_id`, and `cek`'s ends with
//!   `0x1f ‖ u32le(cek_epoch)`: an entry opens only in a copy of its version,
//!   beside the entries it was sealed with, naming the copy secret it was sealed
//!   with, and the content key only with its own epoch.
//!
//! **Which lists are a copy**, held before any key is derived, each refused by
//! name: `device_key` and `copy_secret_id` are always present; `master_secret`
//! and `cek` are both present or both absent; `threshold_share` and
//! `threshold_package` are both present or both absent; `identity_key` is
//! present only where `master_secret` and `cek` are; and a label outside the six,
//! a label twice, a list out of order, an entry the list does not name, a listed
//! entry that is absent, a fixed-size entry of another size and a variable one
//! over its bound ([`THRESHOLD_SHARE_MAX`], [`THRESHOLD_PACKAGE_MAX`]) are each
//! refused, as is an epoch with no content key or a content key with none.

use anyhow::{bail, Context};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::pin_wrap::derive_wrap_key;

/// Version written for a vault sealed under the credential alone.
const VERSION: u32 = 1;
/// Version written for a vault additionally bound to this device's hardware
/// (RFC-0053 step 8 / RFC-0056 `HardwareCustody`).
///
/// A separate version rather than an optional field, so the failure mode is
/// legible: a reader that cannot supply the binding secret refuses a v2 vault by
/// name instead of attempting a decryption that would fail for reasons nobody
/// could diagnose. It is also what makes downgrade explicit — see
/// [`binding_aad`].
const VERSION_BOUND: u32 = 2;
/// Version written for a vault under the credential alone whose fourth entry is
/// sealed under the entry wrap and a copy secret.
const VERSION_SEALED_FOURTH: u32 = 5;
/// Version written for a vault bound to this device's hardware whose fourth
/// entry is sealed under the entry wrap and a copy secret.
const VERSION_BOUND_SEALED_FOURTH: u32 = 6;
/// Version written for a listed copy under the credential alone.
const VERSION_LISTED: u32 = 7;
/// Version written for a listed copy bound to this device's hardware.
const VERSION_BOUND_LISTED: u32 = 8;
const LABEL_MASTER: &[u8] = b"master_secret";
const LABEL_IDENTITY: &[u8] = b"identity_key";
const LABEL_CEK: &[u8] = b"cek";
/// The fourth entry's label in its AAD: the entry holds a person's device key.
const LABEL_DEVICE_KEY: &[u8] = b"device_key";
/// A listed copy's entry holding this device's share of the person's threshold key.
const LABEL_THRESHOLD_SHARE: &[u8] = b"threshold_share";
/// A listed copy's entry holding the threshold's public package.
const LABEL_THRESHOLD_PACKAGE: &[u8] = b"threshold_package";
/// The six labels a listed copy may name, in the one order its list takes.
const LISTED_LABELS: [&str; 6] =
    ["master_secret", "identity_key", "cek", "device_key", "threshold_share", "threshold_package"];
/// The separator between the fields of a listed copy's associated data.
const FIELD: u8 = 0x1f;
/// The most bytes a listed copy's threshold share may hold in the clear.
pub const THRESHOLD_SHARE_MAX: usize = 4 * 1024;
/// The most bytes a listed copy's threshold package may hold in the clear.
pub const THRESHOLD_PACKAGE_MAX: usize = 64 * 1024;
/// HKDF domain separator mixing the device binding into the unlock key.
const BINDING_INFO: &[u8] = b"kotton:vault:device-binding:v1";
/// HKDF domain separator making the entry wrap from the unlock key.
const FOURTH_ENTRY_INFO: &[u8] = b"kotton:vault:fourth-entry:v1";

/// What [`open_vault`] answers for a copy in the listed form, which
/// [`open_listed_vault`] opens.
const IN_THE_LISTED_FORM: &str = "this copy is in the listed form (version 7 or 8), which is opened by its list";

/// What a person is told of a copy in the earlier form: the refusal of
/// [`open_vault`] for it, made before any derivation, whatever the credential.
pub const AN_EARLIER_FORM_IS_REFUSED: &str = "this copy of the keys was sealed by a build of Kotton that was \
     never released, and this build does not read it. Recover with your recovery phrase (`kotton id recover`), \
     or create the identity again";

/// The three operational roots in the clear (in memory only, for a session).
#[derive(Clone)]
pub struct OperationalRoots {
    pub master_secret: [u8; 32],
    pub identity_key: [u8; 32],
    pub cek: [u8; 32],
}

/// One root sealed under `U`. Binary fields are lowercase hex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedRoot {
    /// 12-byte ChaCha20-Poly1305 nonce, hex-encoded.
    pub nonce: String,
    /// 48-byte ciphertext (32 plaintext bytes + 16 auth tag), hex-encoded.
    pub ciphertext: String,
}

/// On-disk at-rest vault: the three operational roots wrapped under `U`, and
/// the fourth entry where its version carries one; or, in the listed form, the
/// entries its list names. Its `Debug` says the version and the list, and
/// nothing sealed and no identifier.
#[derive(Clone, Serialize, Deserialize)]
pub struct AtRestVault {
    /// Format version: 1 under the credential alone, 2 bound to the device;
    /// 5 and 6 the same, each carrying a fourth entry this crate does not open.
    pub version: u32,
    /// 16-byte random Argon2id salt, hex-encoded. `U = Argon2id(PIN, salt)`.
    pub salt: String,
    /// The master secret: present in every copy of version 1, 2, 5 and 6, and
    /// where a listed copy's list names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_secret: Option<SealedRoot>,
    /// The identity key, present as the master secret is, except that a listed
    /// copy may name the master secret and not it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_key: Option<SealedRoot>,
    /// The content key, present as the master secret is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cek: Option<SealedRoot>,
    /// The fourth entry, a person's device key sealed under the entry wrap and
    /// a copy secret, present exactly in versions 5 and 6. Not serialised when
    /// absent, so a copy with none is the bytes a reader that knows no fourth
    /// entry reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<SealedRoot>,
    /// The identifier of the copy secret the fourth entry is sealed under, in
    /// the device's store: present exactly where the fourth entry is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_secret_id: Option<String>,
    /// A listed copy's list of the entries it holds, in [`LISTED_LABELS`]' order;
    /// absent in every other version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<String>>,
    /// The content key's epoch, in the clear, where a listed copy holds `cek`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cek_epoch: Option<u32>,
    /// A listed copy's threshold share, sealed under the entry key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_share: Option<SealedRoot>,
    /// A listed copy's threshold package, sealed under the unlock key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_package: Option<SealedRoot>,
}

impl std::fmt::Debug for AtRestVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestVault").field("version", &self.version).field("entries", &self.entries).finish_non_exhaustive()
    }
}

impl AtRestVault {
    /// Whether this copy seals a device key: a version that carries a fourth
    /// entry (5 or 6), or the listed form (7 or 8), which always does. A copy that
    /// does must never be replaced by one that does not, or the entry is lost.
    pub fn seals_a_device_key(&self) -> bool {
        version_shape(self.version).is_some_and(|(_, carries)| carries) || self.is_listed()
    }

    /// Whether this copy is in the listed form (version 7 or 8).
    pub fn is_listed(&self) -> bool {
        matches!(self.version, VERSION_LISTED | VERSION_BOUND_LISTED)
    }

    /// Whether this copy is bound to a device's hardware (version 2, 6 or 8).
    pub fn is_bound(&self) -> bool {
        matches!(self.version, VERSION_BOUND | VERSION_BOUND_SEALED_FOURTH | VERSION_BOUND_LISTED)
    }

    /// The labels of the entries this copy holds, as its form says: a listed
    /// copy's list, and for versions 1, 2, 5 and 6 the three roots and, in 5 and
    /// 6, `device_key`. Read from the file alone; nothing is opened.
    pub fn entry_labels(&self) -> Vec<String> {
        if self.is_listed() {
            return self.entries.clone().unwrap_or_default();
        }
        let mut labels: Vec<String> = ["master_secret", "identity_key", "cek"].map(String::from).to_vec();
        if self.seals_a_device_key() {
            labels.push("device_key".into());
        }
        labels
    }

    /// Whether this copy is in the earlier form, which is refused and not read
    /// ([`AN_EARLIER_FORM_IS_REFUSED`]).
    pub fn is_in_the_earlier_form(&self) -> bool {
        in_the_earlier_form(self.version)
    }
}

/// Whether `version` is the earlier form's: the fourth entry sealed under the
/// unlock key itself, unbound or bound. No constant names either.
fn in_the_earlier_form(version: u32) -> bool {
    matches!(version, 3 | 4)
}

/// Whether a vault of `version` is bound to a device, and whether it carries a
/// fourth entry; `None` for a version this reader does not know.
fn version_shape(version: u32) -> Option<(bool, bool)> {
    match version {
        VERSION => Some((false, false)),
        VERSION_BOUND => Some((true, false)),
        VERSION_SEALED_FOURTH => Some((false, true)),
        VERSION_BOUND_SEALED_FOURTH => Some((true, true)),
        _ => None,
    }
}

/// The entry wrap: one of the two things the fourth entry's key is made from,
/// derived from the copy's unlock key, with the copy's version and the entry's
/// AAD beside it. Made by [`seal_vault`] and [`open_vault`] and handed to the
/// caller that seals or opens the entry; it lives for that one seal or open and
/// is zeroed when dropped. It opens nothing alone. No `Debug`, `Clone`,
/// comparison or serialisation.
pub struct EntryWrap {
    key: Zeroizing<[u8; 32]>,
    version: u32,
    /// A listed copy's list, joined by ","; `None` for versions 5 and 6.
    listed: Option<String>,
}

impl EntryWrap {
    /// The wrap's 32 bytes: the input key material of the entry's key.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The version of the copy the entry is sealed in.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The fourth entry's associated data in a copy of version 5 or 6: the
    /// copy's version and the entry's label, as each root's is.
    pub fn aad(&self) -> Vec<u8> {
        root_aad(self.version, LABEL_DEVICE_KEY)
    }

    /// The associated data of the device key's entry in this copy: in a listed
    /// copy, with its list and `copy_secret_id` ([`listed_aad`]); in version 5 or
    /// 6, [`Self::aad`].
    pub fn device_key_aad(&self, copy_secret_id: &str) -> Vec<u8> {
        match &self.listed {
            Some(list) => listed_aad(self.version, LABEL_DEVICE_KEY, list, copy_secret_id, None),
            None => self.aad(),
        }
    }

    /// The associated data of the threshold share's entry in this listed copy;
    /// `None` in a copy of version 5 or 6, which holds no share.
    pub fn threshold_share_aad(&self, copy_secret_id: &str) -> Option<Vec<u8>> {
        let list = self.listed.as_ref()?;
        Some(listed_aad(self.version, LABEL_THRESHOLD_SHARE, list, copy_secret_id, None))
    }
}

/// What [`seal_vault`]'s caller hands back for the fourth entry: the entry
/// already sealed, and the identifier of the copy secret it is sealed under.
pub struct FourthEntry {
    /// The sealed entry: a 12-byte nonce and 48 bytes of ciphertext, in hex.
    pub entry: SealedRoot,
    /// The copy secret's identifier: 32 lowercase hex digits.
    pub copy_secret_id: String,
}

/// The fourth entry as [`open_vault`] answers it: still sealed, with what is
/// needed to open it and no more. Its fields are private; the wrap is zeroed
/// when dropped; it has no `Debug`, `Clone`, comparison or serialisation. Its one
/// method consumes it ([`Self::into_parts`]).
pub struct SealedFourth {
    entry: SealedRoot,
    copy_secret_id: String,
    wrap: EntryWrap,
}

impl SealedFourth {
    /// The sealed entry, the copy secret's identifier and the entry wrap (which
    /// carries the copy's version and the entry's AAD): this entry consumed.
    pub fn into_parts(self) -> (SealedRoot, String, EntryWrap) {
        (self.entry, self.copy_secret_id, self.wrap)
    }
}

/// What [`open_vault`] answers: the three roots, and the fourth entry still
/// sealed where the copy's version carries one.
pub struct Opened {
    pub roots: OperationalRoots,
    pub fourth: Option<SealedFourth>,
}

/// AAD binding the format `version` and the per-root `label` into the AEAD tag.
fn root_aad(version: u32, label: &[u8]) -> Vec<u8> {
    let mut aad = version.to_le_bytes().to_vec();
    aad.extend_from_slice(label);
    aad
}

/// A listed copy's associated data for the entry `label`: `u32le(version) ‖
/// label ‖ 0x1f ‖ list ‖ 0x1f ‖ copy_secret_id`, and, for the content key,
/// `‖ 0x1f ‖ u32le(epoch)`.
fn listed_aad(version: u32, label: &[u8], list: &str, copy_secret_id: &str, epoch: Option<u32>) -> Vec<u8> {
    let mut aad = root_aad(version, label);
    aad.push(FIELD);
    aad.extend_from_slice(list.as_bytes());
    aad.push(FIELD);
    aad.extend_from_slice(copy_secret_id.as_bytes());
    if let Some(epoch) = epoch {
        aad.push(FIELD);
        aad.extend_from_slice(&epoch.to_le_bytes());
    }
    aad
}

fn seal_root(
    u: &[u8; 32],
    label: &[u8],
    version: u32,
    secret: &[u8; 32],
) -> anyhow::Result<SealedRoot> {
    // The version is inside the AAD, so a v2 vault edited to claim v1 fails to
    // open rather than silently falling back to an unbound derivation. Downgrade
    // is refused by the cryptography, not only by the version check above.
    seal_bytes(u, &root_aad(version, label), secret)
}

/// Seal `plain` under `u` with `aad`, under a fresh nonce.
fn seal_bytes(u: &[u8; 32], aad: &[u8], plain: &[u8]) -> anyhow::Result<SealedRoot> {
    let mut nonce_bytes = vec![0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("failed to generate random nonce"))?;

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, u)
        .map_err(|_| anyhow::anyhow!("failed to create ChaCha20 key"))?;
    let sealing_key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
        .map_err(|_| anyhow::anyhow!("failed to construct nonce"))?;

    let mut in_out = Zeroizing::new(plain.to_vec());
    in_out.reserve(CHACHA20_POLY1305.tag_len());
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut *in_out)
        .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 encryption failed"))?;

    Ok(SealedRoot {
        nonce: hex::encode(&nonce_bytes),
        ciphertext: hex::encode(&*in_out),
    })
}

fn open_root(u: &[u8; 32], label: &[u8], version: u32, sealed: &SealedRoot) -> anyhow::Result<[u8; 32]> {
    let plaintext = open_bytes(u, &root_aad(version, label), sealed)
        .map_err(|_| anyhow::anyhow!("vault decryption failed — wrong PIN or corrupted vault"))?;
    let bytes: &[u8] = &plaintext;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("decrypted root is not 32 bytes"))
}

/// Open `sealed` under `u` with `aad`: the plaintext, zeroed when dropped.
fn open_bytes(u: &[u8; 32], aad: &[u8], sealed: &SealedRoot) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let nonce_bytes = hex::decode(&sealed.nonce).context("invalid nonce hex in vault")?;
    let mut ciphertext = Zeroizing::new(hex::decode(&sealed.ciphertext).context("invalid ciphertext hex in vault")?);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, u)
        .map_err(|_| anyhow::anyhow!("failed to create ChaCha20 key"))?;
    let opening_key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
        .map_err(|_| anyhow::anyhow!("failed to construct nonce"))?;

    let plaintext = opening_key
        .open_in_place(nonce, Aad::from(aad), &mut ciphertext)
        .map_err(|_| anyhow::anyhow!("the entry does not open"))?;
    Ok(Zeroizing::new(plaintext.to_vec()))
}

/// Mix a device-binding secret into the credential-derived unlock key.
///
/// `U' = HKDF-SHA256(ikm = U, salt = binding, info = BINDING_INFO)`.
///
/// The binding is the **salt** and the credential the **IKM**, which is the
/// right way round: HKDF-Extract is a PRF keyed by the salt, so a binding secret
/// the attacker does not hold makes the output unpredictable even when they know
/// the credential. Reversing them would let someone who copied the vault
/// precompute candidate `U'` values from guessed credentials alone.
fn bind_to_device(u: &[u8; 32], binding: &[u8; 32]) -> [u8; 32] {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(binding), u);
    let mut bound = [0u8; 32];
    hk.expand(BINDING_INFO, &mut bound)
        .expect("32 bytes is a valid HKDF output length");
    bound
}

/// The unlock key for a vault: `U`, optionally bound to this device.
fn unlock_key(pin: &str, salt: &[u8], binding: Option<&[u8; 32]>) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let u = Zeroizing::new(derive_wrap_key(pin, salt)?);
    Ok(match binding {
        Some(b) => Zeroizing::new(bind_to_device(&u, b)),
        None => u,
    })
}

/// The entry wrap of a copy of `version` whose unlock key is `u`:
/// `HKDF-SHA256(ikm = u, info = FOURTH_ENTRY_INFO)`, no salt. The binding, where
/// there is one, is already in `u`, so a bound copy's wrap needs the hardware.
fn entry_wrap(u: &[u8; 32], version: u32) -> EntryWrap {
    entry_wrap_listed(u, version, None)
}

/// [`entry_wrap`], carrying a listed copy's list for the entries' associated data.
fn entry_wrap_listed(u: &[u8; 32], version: u32, listed: Option<String>) -> EntryWrap {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, u);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(FOURTH_ENTRY_INFO, key.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    EntryWrap { key, version, listed }
}

/// Whether `sealed` has the shape of one sealed 32-byte entry: a 12-byte nonce
/// and 48 bytes of ciphertext, in lowercase hex.
fn is_one_sealed_entry(sealed: &SealedRoot) -> bool {
    let hex_of = |text: &str, bytes: usize| {
        text.len() == bytes * 2 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    hex_of(&sealed.nonce, 12) && hex_of(&sealed.ciphertext, 48)
}

/// Whether `id` is a copy secret's identifier: 32 lowercase hex digits.
fn is_a_copy_secret_id(id: &str) -> bool {
    kotton_common::crypto::kdf_labels::is_a_copy_secret_id(id)
}

/// The sealer of a copy's fourth entry, handed the entry wrap: it answers the
/// entry sealed, and the identifier of the copy secret it is sealed under.
pub type SealsTheFourth<'a> = dyn Fn(&EntryWrap) -> anyhow::Result<FourthEntry> + 'a;

/// Seal the three operational roots under `U` derived from `pin`. A fresh salt is
/// generated, so re-sealing the same roots + PIN yields a different vault.
///
/// `binding`, when present, is a secret this device can reproduce and another
/// cannot (RFC-0053 step 8). It makes the vault **useless off this machine**,
/// which is what removes the offline attack — the attacker must guess on the
/// device, at the device's rate, rather than on rented hardware.
///
/// It does **not** by itself justify a short credential. That requires the
/// binding to be held by something that *counts failed attempts*, which is a
/// property of the backend rather than of binding as such — see
/// `kotton_sys::secret::attempt_limiting`.
///
/// `fourth`, where given, seals the fourth entry: it is handed the copy's
/// entry wrap and answers the entry already sealed, with its copy secret's
/// identifier ([`FourthEntry`]), and the copy is written at version 5, or 6
/// where it is bound. With none the copy is version 1 or 2. Nothing here sees
/// the entry in the clear. An entry or identifier of the wrong shape is
/// refused.
pub fn seal_vault(
    pin: &str,
    roots: &OperationalRoots,
    binding: Option<&[u8; 32]>,
    fourth: Option<&SealsTheFourth<'_>>,
) -> anyhow::Result<AtRestVault> {
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("failed to generate random salt"))?;

    let version = match (binding.is_some(), fourth.is_some()) {
        (false, false) => VERSION,
        (true, false) => VERSION_BOUND,
        (false, true) => VERSION_SEALED_FOURTH,
        (true, true) => VERSION_BOUND_SEALED_FOURTH,
    };
    let u = unlock_key(pin, &salt, binding)?;

    let fourth = match fourth {
        None => None,
        Some(seal) => {
            let sealed = seal(&entry_wrap(&u, version))?;
            if !is_one_sealed_entry(&sealed.entry) || !is_a_copy_secret_id(&sealed.copy_secret_id) {
                bail!("the fourth entry handed to the seal is not one sealed entry and a copy secret's identifier");
            }
            Some(sealed)
        }
    };
    let (device_key, copy_secret_id) = match fourth {
        Some(FourthEntry { entry, copy_secret_id }) => (Some(entry), Some(copy_secret_id)),
        None => (None, None),
    };

    Ok(AtRestVault {
        version,
        salt: hex::encode(salt),
        master_secret: Some(seal_root(&u, LABEL_MASTER, version, &roots.master_secret)?),
        identity_key: Some(seal_root(&u, LABEL_IDENTITY, version, &roots.identity_key)?),
        cek: Some(seal_root(&u, LABEL_CEK, version, &roots.cek)?),
        device_key,
        copy_secret_id,
        entries: None,
        cek_epoch: None,
        threshold_share: None,
        threshold_package: None,
    })
}

/// Open the vault with `pin`, recovering the three operational roots, and the
/// fourth entry still sealed where the copy's version carries one
/// ([`SealedFourth`]). Errors if the PIN is wrong, the vault is corrupt, or the
/// version is unrecognised.
///
/// A copy in the earlier form (version 3 or 4) is refused first, before any
/// derivation and whatever the credential, in words of its own
/// ([`AN_EARLIER_FORM_IS_REFUSED`]). A bound vault requires `binding`; an
/// unbound one must not be given one. Both mismatches, and a fourth entry or
/// identifier the version does not agree with, are refused **before** any
/// decryption is attempted, so the error says what is actually wrong rather
/// than reporting a wrong credential.
pub fn open_vault(
    vault: &AtRestVault,
    pin: &str,
    binding: Option<&[u8; 32]>,
) -> anyhow::Result<Opened> {
    if in_the_earlier_form(vault.version) {
        bail!("{AN_EARLIER_FORM_IS_REFUSED}")
    }
    if vault.is_listed() {
        bail!("{IN_THE_LISTED_FORM}")
    }
    let Some((bound, carries_fourth)) = version_shape(vault.version) else {
        bail!("unsupported vault version: {}", vault.version)
    };
    let (Some(master), Some(identity), Some(cek)) = (&vault.master_secret, &vault.identity_key, &vault.cek) else {
        bail!(
            "this vault's version {} carries the three roots and the vault lacks one; it is refused rather than \
             opened without it",
            vault.version
        )
    };
    if vault.entries.is_some() || vault.cek_epoch.is_some() || vault.threshold_share.is_some() || vault.threshold_package.is_some() {
        bail!(
            "this vault's version {} names no list and the vault carries a listed copy's field; it is refused \
             rather than opened with what its version does not name",
            vault.version
        )
    }
    match (bound, binding) {
        (false, None) | (true, Some(_)) => {}
        (true, None) => bail!(
            "this vault is bound to a device's hardware and cannot be opened without it \
             — recover with your recovery phrase on this device, or on another one"
        ),
        (false, Some(_)) => bail!(
            "this vault predates device binding; opening it must not mix in a binding secret"
        ),
    }
    let fourth = match (carries_fourth, &vault.device_key, &vault.copy_secret_id) {
        (true, Some(entry), Some(id)) => {
            if !is_a_copy_secret_id(id) {
                bail!("this vault's copy secret identifier is not one; it is refused rather than read");
            }
            Some((entry.clone(), id.clone()))
        }
        (false, None, None) => None,
        (true, _, _) => bail!(
            "this vault's version {} carries a fourth entry and the vault lacks it or its copy secret \
             identifier; it is refused rather than opened without it",
            vault.version
        ),
        (false, _, _) => bail!(
            "this vault's version {} carries no fourth entry and the vault has one or a copy secret \
             identifier; it is refused rather than opened with what its version does not name",
            vault.version
        ),
    };

    let salt = hex::decode(&vault.salt).context("invalid salt hex in vault")?;
    let u = unlock_key(pin, &salt, binding)?;

    let roots = OperationalRoots {
        master_secret: open_root(&u, LABEL_MASTER, vault.version, master)?,
        identity_key: open_root(&u, LABEL_IDENTITY, vault.version, identity)?,
        cek: open_root(&u, LABEL_CEK, vault.version, cek)?,
    };
    Ok(Opened {
        roots,
        fourth: fourth.map(|(entry, copy_secret_id)| SealedFourth {
            entry,
            copy_secret_id,
            wrap: entry_wrap(&u, vault.version),
        }),
    })
}


// ── The listed form ───────────────────────────────────────────────────────────

/// What a listed copy seals under the unlock key, in the clear, handed to
/// [`seal_listed_vault`]: each entry present or absent as the copy will list it,
/// every plaintext zeroed when dropped. `threshold_share` says whether the
/// sealer of the entries under the entry key seals a share; neither it nor the
/// device key passes through here.
#[derive(Default)]
pub struct ListedEntries {
    pub master_secret: Option<Zeroizing<[u8; 32]>>,
    pub identity_key: Option<Zeroizing<[u8; 32]>>,
    /// The content key and its epoch.
    pub cek: Option<(Zeroizing<[u8; 32]>, u32)>,
    pub threshold_package: Option<Zeroizing<Vec<u8>>>,
    pub threshold_share: bool,
}

impl ListedEntries {
    /// The list a copy of these entries carries, in [`LISTED_LABELS`]' order.
    fn list(&self) -> Vec<String> {
        let present = [
            self.master_secret.is_some(),
            self.identity_key.is_some(),
            self.cek.is_some(),
            true,
            self.threshold_share,
            self.threshold_package.is_some(),
        ];
        LISTED_LABELS.iter().zip(present).filter(|(_, p)| *p).map(|(l, _)| (*l).to_string()).collect()
    }
}

/// What the sealer of a listed copy's entries under the entry key hands back:
/// the device key's entry and, where the copy lists one, the share's, each
/// already sealed, and the identifier of the copy secret they are sealed under.
pub struct ListedSealed {
    pub device_key: SealedRoot,
    pub threshold_share: Option<SealedRoot>,
    pub copy_secret_id: String,
}

/// The sealer of a listed copy's entries under the entry key, handed the entry
/// wrap (which carries the copy's list, for each entry's associated data).
pub type SealsUnderTheEntryKey<'a> = dyn Fn(&EntryWrap) -> anyhow::Result<ListedSealed> + 'a;

/// What [`open_listed_vault`] answers: each entry sealed under the unlock key,
/// in the clear and zeroed when dropped, present as the copy lists it, and the
/// entries sealed under the entry key still sealed ([`SealedUnderTheEntryKey`]).
/// No `Debug`, `Clone`, comparison or serialisation.
pub struct OpenedListed {
    pub master_secret: Option<Zeroizing<[u8; 32]>>,
    pub identity_key: Option<Zeroizing<[u8; 32]>>,
    /// The content key and its epoch.
    pub cek: Option<(Zeroizing<[u8; 32]>, u32)>,
    pub threshold_package: Option<Zeroizing<Vec<u8>>>,
    pub sealed: SealedUnderTheEntryKey,
}

/// A listed copy's entries under the entry key, as [`open_listed_vault`] answers
/// them: still sealed, with the copy secret's identifier and the entry wrap,
/// and nothing that opens them. Its fields are private and its one method
/// consumes it.
pub struct SealedUnderTheEntryKey {
    device_key: SealedRoot,
    threshold_share: Option<SealedRoot>,
    copy_secret_id: String,
    wrap: EntryWrap,
}

impl SealedUnderTheEntryKey {
    /// The device key's entry, the share's where the copy lists one, the copy
    /// secret's identifier and the entry wrap: this consumed.
    pub fn into_parts(self) -> (SealedRoot, Option<SealedRoot>, String, EntryWrap) {
        (self.device_key, self.threshold_share, self.copy_secret_id, self.wrap)
    }
}

/// Whether `sealed` has the shape of one sealed entry of at most `max` bytes in
/// the clear: a 12-byte nonce and 16 to `max + 16` bytes of ciphertext, in
/// lowercase hex.
fn is_a_sealed_entry_of_at_most(sealed: &SealedRoot, max: usize) -> bool {
    let hex = |text: &str| text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let tag = CHACHA20_POLY1305.tag_len();
    let len = sealed.ciphertext.len();
    sealed.nonce.len() == 24
        && hex(&sealed.nonce)
        && len.is_multiple_of(2)
        && len / 2 > tag
        && len / 2 <= max + tag
        && hex(&sealed.ciphertext)
}

/// Seal a listed copy (version 7, or 8 where `binding` is given) under `pin`:
/// the entries of `entries` under the unlock key here, and the device key and
/// share by `seal`, handed the entry wrap. A fresh salt is generated. The copy's
/// list is the entries present, in their one order; the copy is held to the
/// rules every listed copy is opened under before it is answered, so a seal
/// never writes a copy its open would refuse.
pub fn seal_listed_vault(
    pin: &str,
    entries: &ListedEntries,
    binding: Option<&[u8; 32]>,
    seal: &SealsUnderTheEntryKey<'_>,
) -> anyhow::Result<AtRestVault> {
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("failed to generate random salt"))?;
    let version = if binding.is_some() { VERSION_BOUND_LISTED } else { VERSION_LISTED };
    let list = entries.list();
    let joined = list.join(",");
    if let Some(package) = &entries.threshold_package {
        if package.len() > THRESHOLD_PACKAGE_MAX {
            bail!("the threshold package handed to the seal is over {THRESHOLD_PACKAGE_MAX} bytes");
        }
    }
    let u = unlock_key(pin, &salt, binding)?;
    let sealed = seal(&entry_wrap_listed(&u, version, Some(joined.clone())))?;
    if !is_one_sealed_entry(&sealed.device_key) || !is_a_copy_secret_id(&sealed.copy_secret_id) {
        bail!("the device key handed to the seal is not one sealed entry and a copy secret's identifier");
    }
    if sealed.threshold_share.is_some() != entries.threshold_share {
        bail!("the seal was handed a threshold share where the copy lists none, or none where it lists one");
    }
    let id = sealed.copy_secret_id.as_str();
    let under_u = |label: &[u8], plain: &[u8], epoch: Option<u32>| {
        seal_bytes(&u, &listed_aad(version, label, &joined, id, epoch), plain)
    };
    let vault = AtRestVault {
        version,
        salt: hex::encode(salt),
        master_secret: entries.master_secret.as_ref().map(|k| under_u(LABEL_MASTER, k.as_ref(), None)).transpose()?,
        identity_key: entries.identity_key.as_ref().map(|k| under_u(LABEL_IDENTITY, k.as_ref(), None)).transpose()?,
        cek: entries.cek.as_ref().map(|(k, epoch)| under_u(LABEL_CEK, k.as_ref(), Some(*epoch))).transpose()?,
        device_key: Some(sealed.device_key),
        copy_secret_id: Some(sealed.copy_secret_id.clone()),
        entries: Some(list),
        cek_epoch: entries.cek.as_ref().map(|(_, epoch)| *epoch),
        threshold_share: sealed.threshold_share,
        threshold_package: entries
            .threshold_package
            .as_ref()
            .map(|p| under_u(LABEL_THRESHOLD_PACKAGE, p, None))
            .transpose()?,
    };
    listed_rules(&vault)?;
    Ok(vault)
}

/// The rules a listed copy is held to before any key is derived, each broken
/// one refused by name: the list names exactly the entries present, in their one
/// order, each once; `device_key` and `copy_secret_id` are present; the master
/// secret and the content key go together, the share and the package go
/// together, and the identity key only beside the first two; the epoch goes with
/// the content key; each entry has its shape.
fn listed_rules(vault: &AtRestVault) -> anyhow::Result<()> {
    let Some(list) = &vault.entries else {
        bail!("this listed copy carries no list; it is refused rather than read")
    };
    for label in list {
        if !LISTED_LABELS.contains(&label.as_str()) {
            bail!("this listed copy names an entry no copy holds ({label:?}); it is refused rather than read");
        }
    }
    for (i, label) in list.iter().enumerate() {
        if list[..i].contains(label) {
            bail!("this listed copy names the entry {label} twice; it is refused rather than read");
        }
    }
    let order = |label: &String| LISTED_LABELS.iter().position(|l| l == label);
    if list.windows(2).any(|pair| order(&pair[0]) > order(&pair[1])) {
        bail!("this listed copy's list is out of order; it is refused rather than read");
    }
    let present: [(&str, bool); 6] = [
        ("master_secret", vault.master_secret.is_some()),
        ("identity_key", vault.identity_key.is_some()),
        ("cek", vault.cek.is_some()),
        ("device_key", vault.device_key.is_some()),
        ("threshold_share", vault.threshold_share.is_some()),
        ("threshold_package", vault.threshold_package.is_some()),
    ];
    for (label, is) in present {
        let named = list.iter().any(|l| l == label);
        if is && !named {
            bail!("this listed copy holds an entry its list does not name ({label}); it is refused rather than read");
        }
        if named && !is {
            bail!("this listed copy's list names an entry it does not hold ({label}); it is refused rather than read");
        }
    }
    let has = |label: &str| list.iter().any(|l| l == label);
    if !has("device_key") || vault.copy_secret_id.is_none() {
        bail!("this listed copy holds no device key or names no copy secret; a copy at a device always holds both");
    }
    if has("master_secret") != has("cek") {
        bail!("this listed copy holds one of the master secret and the content key without the other; it is refused");
    }
    if has("threshold_share") != has("threshold_package") {
        bail!("this listed copy holds one of the threshold share and its package without the other; it is refused");
    }
    if has("identity_key") && !has("master_secret") {
        bail!("this listed copy holds an identity key without the master secret and the content key; it is refused");
    }
    if has("cek") != vault.cek_epoch.is_some() {
        bail!("this listed copy's content key and its epoch do not go together; it is refused rather than read");
    }
    if !vault.copy_secret_id.as_deref().is_some_and(is_a_copy_secret_id) {
        bail!("this vault's copy secret identifier is not one; it is refused rather than read");
    }
    let fixed = [&vault.master_secret, &vault.identity_key, &vault.cek, &vault.device_key];
    if fixed.into_iter().flatten().any(|entry| !is_one_sealed_entry(entry)) {
        bail!("this listed copy holds a 32-byte entry of another size; it is refused rather than read");
    }
    if vault.threshold_share.as_ref().is_some_and(|e| !is_a_sealed_entry_of_at_most(e, THRESHOLD_SHARE_MAX)) {
        bail!("this listed copy's threshold share is not one sealed entry of at most {THRESHOLD_SHARE_MAX} bytes");
    }
    if vault.threshold_package.as_ref().is_some_and(|e| !is_a_sealed_entry_of_at_most(e, THRESHOLD_PACKAGE_MAX)) {
        bail!("this listed copy's threshold package is not one sealed entry of at most {THRESHOLD_PACKAGE_MAX} bytes");
    }
    Ok(())
}

/// Open a listed copy (version 7 or 8) with `pin`: each entry sealed under the
/// unlock key, and the entries under the entry key still sealed. Its version and
/// `binding` are held to each other as [`open_vault`] holds them, and its rules
/// ([`listed_rules`]) are held, each before any key is derived. An entry that
/// does not open is named: `the entry <label> of this copy does not open`, under
/// a wrong credential, or in a copy whose list, identifier, epoch or entries were
/// changed since it was sealed. A copy of another version is refused.
pub fn open_listed_vault(vault: &AtRestVault, pin: &str, binding: Option<&[u8; 32]>) -> anyhow::Result<OpenedListed> {
    if !vault.is_listed() {
        bail!("this copy is not in the listed form (version 7 or 8); it is opened by its version's own open")
    }
    match (vault.version == VERSION_BOUND_LISTED, binding) {
        (false, None) | (true, Some(_)) => {}
        (true, None) => bail!(
            "this vault is bound to a device's hardware and cannot be opened without it \
             — recover with your recovery phrase on this device, or on another one"
        ),
        (false, Some(_)) => bail!("this vault predates device binding; opening it must not mix in a binding secret"),
    }
    listed_rules(vault)?;
    let list = vault.entries.as_deref().unwrap_or_default().join(",");
    let id = vault.copy_secret_id.clone().unwrap_or_default();
    let salt = hex::decode(&vault.salt).context("invalid salt hex in vault")?;
    let u = unlock_key(pin, &salt, binding)?;
    let open = |label: &[u8], sealed: &SealedRoot, epoch: Option<u32>| {
        open_bytes(&u, &listed_aad(vault.version, label, &list, &id, epoch), sealed).map_err(|_| {
            anyhow::anyhow!(
                "the entry {} of this copy does not open: the passphrase is not the one it was sealed under, or \
                 the copy was changed since",
                String::from_utf8_lossy(label)
            )
        })
    };
    let thirty_two = |label: &[u8], sealed: &Option<SealedRoot>, epoch: Option<u32>| -> anyhow::Result<Option<Zeroizing<[u8; 32]>>> {
        let Some(sealed) = sealed else { return Ok(None) };
        let plain = open(label, sealed, epoch)?;
        let mut key = Zeroizing::new([0u8; 32]);
        if plain.len() != 32 {
            bail!("the entry {} of this copy is not 32 bytes", String::from_utf8_lossy(label));
        }
        key.copy_from_slice(&plain);
        Ok(Some(key))
    };
    let master_secret = thirty_two(LABEL_MASTER, &vault.master_secret, None)?;
    let identity_key = thirty_two(LABEL_IDENTITY, &vault.identity_key, None)?;
    let cek = match vault.cek_epoch {
        Some(epoch) => thirty_two(LABEL_CEK, &vault.cek, Some(epoch))?.map(|key| (key, epoch)),
        None => None,
    };
    let threshold_package = vault.threshold_package.as_ref().map(|p| open(LABEL_THRESHOLD_PACKAGE, p, None)).transpose()?;
    let Some(device_key) = vault.device_key.clone() else {
        bail!("this listed copy holds no device key; a copy at a device always holds one")
    };
    Ok(OpenedListed {
        master_secret,
        identity_key,
        cek,
        threshold_package,
        sealed: SealedUnderTheEntryKey {
            device_key,
            threshold_share: vault.threshold_share.clone(),
            copy_secret_id: id,
            wrap: entry_wrap_listed(&u, vault.version, Some(list)),
        },
    })
}


#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: [u8; 32] = [7u8; 32];
    const OTHER_DEVICE: [u8; 32] = [9u8; 32];

    fn roots() -> OperationalRoots {
        OperationalRoots {
            master_secret: [1u8; 32],
            identity_key: [2u8; 32],
            cek: [3u8; 32],
        }
    }

    #[test]
    fn round_trip() {
        let v = seal_vault("123456", &roots(), None, None).unwrap();
        let out = open_vault(&v, "123456", None).unwrap().roots;
        assert_eq!(out.master_secret, [1u8; 32]);
        assert_eq!(out.identity_key, [2u8; 32]);
        assert_eq!(out.cek, [3u8; 32]);
    }

    #[test]
    fn wrong_pin_fails() {
        let v = seal_vault("111111", &roots(), None, None).unwrap();
        assert!(open_vault(&v, "222222", None).is_err(), "wrong PIN must not open the vault");
    }

    #[test]
    fn fresh_salt_each_seal() {
        let a = seal_vault("000000", &roots(), None, None).unwrap();
        let b = seal_vault("000000", &roots(), None, None).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.master_secret.unwrap().ciphertext, b.master_secret.unwrap().ciphertext);
    }

    #[test]
    fn tampered_root_fails() {
        let mut v = seal_vault("999999", &roots(), None, None).unwrap();
        let identity = v.identity_key.as_mut().unwrap();
        let mut bytes = hex::decode(&identity.ciphertext).unwrap();
        bytes[0] ^= 0xff;
        identity.ciphertext = hex::encode(&bytes);
        assert!(open_vault(&v, "999999", None).is_err());
    }

    #[test]
    fn roots_cannot_be_substituted() {
        // The per-root AAD label must prevent swapping one root's ciphertext for
        // another's — even though all three are sealed under the same U.
        let mut v = seal_vault("424242", &roots(), None, None).unwrap();
        v.identity_key = v.master_secret.clone(); // put master's ciphertext in the identity slot
        assert!(
            open_vault(&v, "424242", None).is_err(),
            "a root sealed under one label must not open under another"
        );
    }

    #[test]
    fn unknown_version_rejected() {
        let mut v = seal_vault("123456", &roots(), None, None).unwrap();
        v.version = 99;
        let err = open_vault(&v, "123456", None).err().expect("refused").to_string();
        assert!(err.contains("unsupported vault version: 99"), "got: {err}");
    }

    // ── Device binding (RFC-0053 step 8) ────────────────────────────────────

    #[test]
    fn a_bound_vault_round_trips_on_its_own_device() {
        let v = seal_vault("123456", &roots(), Some(&BINDING), None).unwrap();
        assert_eq!(v.version, VERSION_BOUND);
        let out = open_vault(&v, "123456", Some(&BINDING)).unwrap().roots;
        assert_eq!(out.master_secret, [1u8; 32]);
    }

    /// The property the whole feature exists for: copying the file to another
    /// machine buys nothing, **even with the correct credential**. This is what
    /// removes the offline attack — guessing has to happen on the device.
    #[test]
    fn a_bound_vault_is_useless_on_another_device() {
        let v = seal_vault("123456", &roots(), Some(&BINDING), None).unwrap();
        assert!(
            open_vault(&v, "123456", Some(&OTHER_DEVICE)).is_err(),
            "the right credential on the wrong device must not open a bound vault"
        );
    }

    /// Stripping the binding must not degrade to an unbound open. An attacker
    /// who edits `version` back to 1 is refused by the version check, and would
    /// be refused by the AAD even if that check were removed.
    #[test]
    fn a_bound_vault_cannot_be_downgraded_to_unbound() {
        let mut v = seal_vault("123456", &roots(), Some(&BINDING), None).unwrap();
        assert!(
            open_vault(&v, "123456", None).is_err(),
            "a v2 vault must not open without its binding"
        );

        v.version = VERSION;
        assert!(
            open_vault(&v, "123456", None).is_err(),
            "editing the version must not produce an openable unbound vault"
        );
    }

    /// The reverse mistake: handing a binding to a vault that was never bound.
    /// Refused explicitly rather than reported as a wrong credential, because
    /// the two have completely different remedies.
    #[test]
    fn an_unbound_vault_refuses_a_binding() {
        let v = seal_vault("123456", &roots(), None, None).unwrap();
        // `.err()` rather than `unwrap_err()`: `Opened` has no `Debug` on
        // purpose — key material should not be printable — and `unwrap_err`
        // would require it.
        let err = open_vault(&v, "123456", Some(&BINDING))
            .err()
            .expect("a binding must be refused")
            .to_string();
        assert!(err.contains("predates device binding"), "got: {err}");
    }

    /// A v1 vault written before this change still opens untouched — the
    /// migration must never strand an existing user's data.
    #[test]
    fn vaults_written_before_binding_still_open() {
        let v = seal_vault("123456", &roots(), None, None).unwrap();
        assert_eq!(v.version, VERSION, "unbound seals must still write v1");
        assert!(open_vault(&v, "123456", None).is_ok());
    }

    // ── The fourth entry, which this crate does not open ───────────────────

    /// The device key the cases seal, and the secret and identifier they seal it
    /// under: a stand-in for the identity code's own, which this crate does not
    /// have. Its derivation's text is the cases' own.
    const DEVICE_KEY: [u8; 32] = [4u8; 32];
    const SECRET: [u8; 32] = [5u8; 32];
    const ID: &str = "abababababababababababababababab";

    /// The cases' stand-in for the entry's key: the wrap and a secret, mixed as
    /// the identity code mixes them, under a text of the cases' own.
    fn cases_entry_key(wrap: &EntryWrap, secret: &[u8; 32]) -> [u8; 32] {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(secret), wrap.key());
        let mut key = [0u8; 32];
        hk.expand(b"the cases' own entry key", &mut key).unwrap();
        key
    }

    /// Seals `key` as the fourth entry under the cases' stand-in.
    fn sealer(key: [u8; 32]) -> impl Fn(&EntryWrap) -> anyhow::Result<FourthEntry> {
        move |wrap: &EntryWrap| {
            Ok(FourthEntry {
                entry: seal_root(&cases_entry_key(wrap, &SECRET), LABEL_DEVICE_KEY, wrap.version(), &key)?,
                copy_secret_id: ID.to_string(),
            })
        }
    }

    fn seal_with_fourth(binding: Option<&[u8; 32]>) -> AtRestVault {
        seal_vault("123456", &roots(), binding, Some(&sealer(DEVICE_KEY))).unwrap()
    }

    /// The fourth entry, opened as the identity code opens it: the wrap and the secret.
    fn open_fourth(fourth: SealedFourth, secret: &[u8; 32]) -> anyhow::Result<[u8; 32]> {
        let (entry, _, wrap) = fourth.into_parts();
        open_root(&cases_entry_key(&wrap, secret), LABEL_DEVICE_KEY, wrap.version(), &entry)
    }

    /// **An open answers the three roots and the fourth entry sealed**, for
    /// versions 5 and 6: the roots as sealed, and the entry as it is in the copy,
    /// with its identifier and the wrap, which with the secret, and only with it,
    /// opens the device key.
    #[test]
    fn an_open_answers_three_roots_and_the_fourth_entry_sealed() {
        for (binding, version) in [(None, VERSION_SEALED_FOURTH), (Some(&BINDING), VERSION_BOUND_SEALED_FOURTH)] {
            let v = seal_with_fourth(binding);
            assert_eq!(v.version, version);
            assert!(v.seals_a_device_key());
            assert_eq!(v.copy_secret_id.as_deref(), Some(ID));
            let opened = open_vault(&v, "123456", binding).unwrap();
            assert_eq!(
                (opened.roots.master_secret, opened.roots.identity_key, opened.roots.cek),
                ([1u8; 32], [2u8; 32], [3u8; 32])
            );
            let (entry, id, wrap) = opened.fourth.expect("the entry, sealed").into_parts();
            assert_eq!(id, ID);
            assert_eq!((entry.nonce.as_str(), entry.ciphertext.as_str()), {
                let sealed = v.device_key.as_ref().unwrap();
                (sealed.nonce.as_str(), sealed.ciphertext.as_str())
            });
            assert_eq!(wrap.version(), version);
            assert_eq!(wrap.aad(), root_aad(version, LABEL_DEVICE_KEY));
            let fourth = open_vault(&v, "123456", binding).unwrap().fourth.unwrap();
            assert_eq!(open_fourth(fourth, &SECRET).unwrap(), DEVICE_KEY, "the wrap and the secret open it");
            let fourth = open_vault(&v, "123456", binding).unwrap().fourth.unwrap();
            assert!(open_fourth(fourth, &[6u8; 32]).is_err(), "another secret does not");
        }
    }

    /// **The credential and the copy do not open the fourth entry.** With the
    /// credential, the binding and the copy: every public function of this
    /// crate that takes a copy is tried, and none answers the device key; the
    /// entry's ciphertext is tried under the unlock key and under the entry
    /// wrap, with the entry's AAD, and opens under neither.
    #[test]
    fn the_credential_and_the_copy_do_not_open_the_fourth_entry() {
        for binding in [None, Some(&BINDING)] {
            let v = seal_with_fourth(binding);
            // The public functions that take a copy: `open_vault`, and the copy's own.
            assert!(v.seals_a_device_key());
            assert!(!v.is_in_the_earlier_form());
            let opened = open_vault(&v, "123456", binding).unwrap();
            for root in [opened.roots.master_secret, opened.roots.identity_key, opened.roots.cek] {
                assert_ne!(root, DEVICE_KEY);
            }
            let (entry, id, wrap) = opened.fourth.unwrap().into_parts();
            assert_ne!(*wrap.key(), DEVICE_KEY, "the wrap is not the key");
            assert!(!id.contains(&hex::encode(DEVICE_KEY)));
            for text in [&entry.nonce, &entry.ciphertext, &serde_json::to_string(&v).unwrap()] {
                assert!(!text.contains(&hex::encode(DEVICE_KEY)), "the key is in no text of the copy");
            }

            // The unlock key, as this crate derives it for the copy.
            let u = unlock_key("123456", &hex::decode(&v.salt).unwrap(), binding).unwrap();
            assert_ne!(*wrap.key(), *u, "the wrap is made from the unlock key, and is not it");
            for key in [*u, *wrap.key()] {
                assert!(
                    open_root(&key, LABEL_DEVICE_KEY, v.version, &entry).is_err(),
                    "the entry does not open under the unlock key or the wrap"
                );
            }
        }
    }

    /// **The fourth entry cannot be substituted, or moved between versions.**
    /// Neither it nor a root opens in the other's place; an entry of version 5
    /// placed in a copy that claims 6, and of 6 in one that claims 5, are each
    /// refused; and the version is in the entry's AAD, so an entry moved between
    /// two copies of one version under one key would open only under its own.
    #[test]
    fn the_fourth_entry_cannot_be_substituted_or_moved_between_versions() {
        // A root in the entry's place, and the entry in a root's.
        let mut v = seal_with_fourth(None);
        v.device_key = v.identity_key.clone();
        let fourth = open_vault(&v, "123456", None).unwrap().fourth.unwrap();
        assert!(open_fourth(fourth, &SECRET).is_err(), "a root does not open as the entry");
        let mut v = seal_with_fourth(None);
        v.identity_key = v.device_key.clone();
        assert!(open_vault(&v, "123456", None).is_err(), "the entry does not open as a root");

        // Between versions: a 5 claiming 6 and a 6 claiming 5, with the binding each claim needs.
        let mut five = seal_with_fourth(None);
        five.version = VERSION_BOUND_SEALED_FOURTH;
        assert!(open_vault(&five, "123456", Some(&BINDING)).is_err(), "a 5 edited to 6 does not open");
        let mut six = seal_with_fourth(Some(&BINDING));
        six.version = VERSION_SEALED_FOURTH;
        assert!(open_vault(&six, "123456", None).is_err(), "a 6 edited to 5 does not open");

        // The entry of a 5 placed in a 6 under the same unlock key's wrap: the AAD's version refuses it.
        let six = seal_with_fourth(Some(&BINDING));
        let u = unlock_key("123456", &hex::decode(&six.salt).unwrap(), Some(&BINDING)).unwrap();
        let wrap_of_six = entry_wrap(&u, VERSION_BOUND_SEALED_FOURTH);
        let key = cases_entry_key(&wrap_of_six, &SECRET);
        let sealed_as_five = seal_root(&key, LABEL_DEVICE_KEY, VERSION_SEALED_FOURTH, &DEVICE_KEY).unwrap();
        let mut moved = six.clone();
        moved.device_key = Some(sealed_as_five);
        let fourth = open_vault(&moved, "123456", Some(&BINDING)).unwrap().fourth.unwrap();
        assert!(open_fourth(fourth, &SECRET).is_err(), "an entry sealed for 5 does not open in a 6");
        let fourth = open_vault(&six, "123456", Some(&BINDING)).unwrap().fourth.unwrap();
        assert_eq!(open_fourth(fourth, &SECRET).unwrap(), DEVICE_KEY, "its own does");
    }

    /// A version that carries a fourth entry and lacks it, or its identifier,
    /// is refused by name; so is a version that carries none and has either.
    #[test]
    fn the_version_and_the_fourth_entry_agree() {
        for binding in [None, Some(&BINDING)] {
            for drop_entry in [true, false] {
                let mut v = seal_with_fourth(binding);
                if drop_entry { v.device_key = None } else { v.copy_secret_id = None }
                let err = open_vault(&v, "123456", binding).err().expect("refused").to_string();
                assert!(err.contains("carries a fourth entry and the vault lacks it"), "got: {err}");
            }
            let carried = seal_with_fourth(binding);
            for (entry, id) in [(true, false), (false, true), (true, true)] {
                let mut v = seal_vault("123456", &roots(), binding, None).unwrap();
                assert!(!v.seals_a_device_key());
                if entry { v.device_key = carried.device_key.clone() }
                if id { v.copy_secret_id = carried.copy_secret_id.clone() }
                let err = open_vault(&v, "123456", binding).err().expect("refused").to_string();
                assert!(err.contains("carries no fourth entry and the vault has one"), "got: {err}");
            }
        }
    }

    /// The seal refuses an entry or an identifier handed to it in the wrong shape.
    #[test]
    fn a_fourth_entry_of_the_wrong_shape_is_not_sealed() {
        let short_id = |wrap: &EntryWrap| -> anyhow::Result<FourthEntry> {
            Ok(FourthEntry { copy_secret_id: "abab".into(), ..sealer(DEVICE_KEY)(wrap)? })
        };
        let no_entry = |_: &EntryWrap| -> anyhow::Result<FourthEntry> {
            Ok(FourthEntry { entry: SealedRoot { nonce: String::new(), ciphertext: String::new() }, copy_secret_id: ID.into() })
        };
        for bad in [&short_id as &SealsTheFourth<'_>, &no_entry] {
            assert!(seal_vault("123456", &roots(), None, Some(bad)).is_err());
        }
    }

    /// The two copies an earlier build wrote, kept as their text: each sealed
    /// under the credential `123456` with the roots 1, 2 and 3 and a device key
    /// of 4s, the second bound with a binding of 7s. Version 3 and version 4.
    const EARLIER_UNBOUND: &str = r#"{"version":3,"salt":"c3bc86330e0c810ec23f4192309bc9e8","master_secret":{"nonce":"bcec6a628dbab355b6022bf9","ciphertext":"396b333a53a01b38382fbc355032f663248ed2683028e87e8df87705952b991f61a69ed96125dc60cdb29e36bc2fd1e5"},"identity_key":{"nonce":"e69b0b0c4c36edfb641a58a5","ciphertext":"d818e73ea1dbde5645e805a0b0ba5b012d0f6a4fda4655240aac6bf127e79199e5695278140624244d3beca1f8d005e1"},"cek":{"nonce":"6e3b7db6d11aff91063e1a1a","ciphertext":"4144d6d00f7ef5b07a9c73c46285fc1dd18aa6cd2840b9d8080015ee0c8ebeb8cc9f934cd1debaf44f746ebe680cd4e4"},"device_key":{"nonce":"9f336f3d41e82f3d61be215f","ciphertext":"28a19f8219ae3b48e1b6b7855be6b7c22597c90cb8e49917dbf750e2838843b901166649bd03b08800517acf4fcabaa6"}}"#;
    const EARLIER_BOUND: &str = r#"{"version":4,"salt":"d2eadad7f45f7a5ca645959d48ce9eaf","master_secret":{"nonce":"702dd81555258f58222cc1ca","ciphertext":"8ef84d38407a3add3ce29d60c67d204e1fa0f6dba55836ab718ba2a10e55f2857f5d4697b3b0ae146a4491f812af2d6c"},"identity_key":{"nonce":"42f3695647b154afe8c70708","ciphertext":"60a5135aa673ed2ae5f3883db7cc704de71cb91dfeba1893092866918684360d06398f3a87871300df648b20625486a4"},"cek":{"nonce":"43b84a7e7bf22964e6db4ef7","ciphertext":"20c437d25b1dcfaf8a7210a2e37efbd70722a4bec80ad8a30082abe5844a9f9f669f62a82f6e43fcc42266cf11181544"},"device_key":{"nonce":"1e9677d0cef9d398bad4cd47","ciphertext":"6c587ac531867dad130805474381b4e52f3e7a396f73a5606c3af75b0a7432cc6b77e1dfcd49ff3f98c503ee4c8323a0"}}"#;

    /// **A copy in the earlier form is refused by name**: each of the two an
    /// earlier build wrote, with the right credential and with a wrong one, and
    /// with the binding it was sealed under, with none and with another, in the
    /// words of its own and not those for a version this reader does not know.
    /// The refusal does not depend on the credential, so it is made before any
    /// derivation.
    #[test]
    fn a_copy_in_the_earlier_form_is_refused_by_name() {
        for text in [EARLIER_UNBOUND, EARLIER_BOUND] {
            let v: AtRestVault = serde_json::from_str(text).unwrap();
            assert!(v.is_in_the_earlier_form());
            assert!(!v.seals_a_device_key(), "no version this reader knows");
            for pin in ["123456", "654321"] {
                for binding in [None, Some(&BINDING), Some(&OTHER_DEVICE)] {
                    let err = open_vault(&v, pin, binding).err().expect("refused").to_string();
                    assert_eq!(err, AN_EARLIER_FORM_IS_REFUSED);
                    assert!(err.contains("recovery phrase") && err.contains("create the identity again"), "{err}");
                    assert!(!err.contains("unsupported vault version"), "{err}");
                }
            }
        }
        assert!(version_shape(3).is_none() && version_shape(4).is_none());
    }

    /// **No seal writes the earlier form.** For every input of the seal, with a
    /// binding and without, with a fourth entry and without, the version
    /// written is 1, 2, 5 or 6.
    #[test]
    fn no_seal_writes_the_earlier_form() {
        let fourth = sealer(DEVICE_KEY);
        for binding in [None, Some(&BINDING)] {
            for with in [None, Some(&fourth as &SealsTheFourth<'_>)] {
                let v = seal_vault("123456", &roots(), binding, with).unwrap();
                assert!(matches!(v.version, 1 | 2 | 5 | 6), "wrote {}", v.version);
                assert!(!v.is_in_the_earlier_form());
                assert_eq!(v.seals_a_device_key(), with.is_some());
            }
        }
    }

    /// The bytes do not move: with no fourth entry the copy serialises to exactly
    /// what the copy did before it had one — the same fields, in the same order,
    /// under the same version — so a reader that knows no fourth entry opens it.
    /// Compared, as the vault file is written, with the shape the vault had
    /// before: a struct of the five fields alone.
    #[test]
    fn with_no_device_key_the_bytes_written_are_the_three_root_copys() {
        #[derive(Serialize, Deserialize)]
        struct ThreeRootVault {
            version: u32,
            salt: String,
            master_secret: SealedRoot,
            identity_key: SealedRoot,
            cek: SealedRoot,
        }
        for binding in [None, Some(&BINDING)] {
            let v = seal_vault("123456", &roots(), binding, None).unwrap();
            let earlier = ThreeRootVault {
                version: v.version,
                salt: v.salt.clone(),
                master_secret: v.master_secret.clone().unwrap(),
                identity_key: v.identity_key.clone().unwrap(),
                cek: v.cek.clone().unwrap(),
            };
            for (now, before) in [
                (serde_json::to_string_pretty(&v).unwrap(), serde_json::to_string_pretty(&earlier).unwrap()),
                (serde_json::to_string(&v).unwrap(), serde_json::to_string(&earlier).unwrap()),
            ] {
                assert_eq!(now.as_bytes(), before.as_bytes());
                assert!(!now.contains("device_key"));
            }
            assert!(matches!(v.version, VERSION | VERSION_BOUND));
            // And a copy written before reads back as one with no device key.
            let read: AtRestVault =
                serde_json::from_str(&serde_json::to_string(&earlier).unwrap()).unwrap();
            assert!(read.device_key.is_none());
            assert!(open_vault(&read, "123456", binding).is_ok());
        }
    }

    // ── The listed form (versions 7 and 8) ─────────────────────────────────

    /// The copies main's code wrote before the listed form, kept as their text:
    /// each sealed under `123456` around the roots 1, 2 and 3; 2 and 6 bound
    /// with a binding of 7s; 5 and 6 with a device key of 4s sealed by the
    /// cases' stand-in under a secret of 5s and the identifier `abab…`.
    const MAIN_V1: &str = r#"{"version":1,"salt":"73105fe62ddbf289eba23b9ee95f321a","master_secret":{"nonce":"77cf97f54d469fdd4220c046","ciphertext":"beee352b6258cd88a62325c2044de39a682b28548daa689008667b1c61b01a14aa0147deda149bfcc95f6d339b3496fd"},"identity_key":{"nonce":"e82249ddb423497aee0445bd","ciphertext":"9f2bb8262eff46237a762eab0b8ed64510ee89d99edf7d7c52205e5e6f84a8376db1d172840a4887b387832fe4e61702"},"cek":{"nonce":"5aa6886eadf14abfc1ab8ad3","ciphertext":"11a48131443c172c9f984fe6f4ec86c936d69d9de6627a4b78f073675ef6e3ee75ca5a9226a8cec014e602d15d85f7a7"}}"#;
    const MAIN_V2: &str = r#"{"version":2,"salt":"0abcbe3d0ac6a6366472a5a8e3359693","master_secret":{"nonce":"432b65005598e40a9ae1bdf1","ciphertext":"57679305337709eb3ff31847b745e8de1283e12d8b16ed5c5cec3e1ff5b6e0c9819fb49964902cba9c1cda301bd5e349"},"identity_key":{"nonce":"8d50f02ad1e2978e440507db","ciphertext":"d81d0e7a888aaa1c5a56b35921b6847bbefb80d0392c69f9e8b38d4d2fa1de4f1d9b3849f9923d216d9ebcddc8978810"},"cek":{"nonce":"17f3f44885d5aa32447a2105","ciphertext":"5557ea83998d126da6b70ee389294d53b77567dbfd1016a64f43718e3c9a413567cb9d9364cd971a53b2ffb1edea9a53"}}"#;
    const MAIN_V5: &str = r#"{"version":5,"salt":"c19ac82e607537b40010079644076fd2","master_secret":{"nonce":"0d2d7ca9388fb60a453b51ea","ciphertext":"bbd831a3ec1f7b8864aeb1dd41bf2ab653523678425337092e6bfd4cccd619e272c41024980edb8a8864c63a221516da"},"identity_key":{"nonce":"17759aca939454be295f5ef6","ciphertext":"8e5bd5fded0cf844d19c37713a14f94cad751ba2853f1b07f41905deb84552b5c51dc5ef845e08e1c784ccd6db1d16e2"},"cek":{"nonce":"5d2a699f585752ebf83420ad","ciphertext":"abb8ca77fa103afd3cd3abfabccc7cd4b3ed6b5eeb4e7bbac59d434b551332b7ab6f66c7cca3f4bb5991558ded517926"},"device_key":{"nonce":"52705edff75300e3f6bf46a1","ciphertext":"26485dfdd5d27700bd5a244096cda1812683ec07ecd1096fdae53579a157b9063a15beab11a1a921a12778b4f7105969"},"copy_secret_id":"abababababababababababababababab"}"#;
    const MAIN_V6: &str = r#"{"version":6,"salt":"0f320f02108dfbbec74951d25a6970fd","master_secret":{"nonce":"d239b000ad3aeeae578b735e","ciphertext":"8762f602f851fab3054d126492e7edb32fb296560a6c1c39424ad75b2ab0c3699c7039ca92edd5d5e7fbc007c542f1e6"},"identity_key":{"nonce":"eb7dbbe01fdbac0ac6a8abee","ciphertext":"5f5ba1477d5b2457ebb79866b4747ae6b043323f85e41927bcc212db5a744beeaa1210e2640b2bfbe8d7c9ba47599cfa"},"cek":{"nonce":"368d0d0c8a889685cba47d86","ciphertext":"c906378472007a5d4e51eb5da29574d74eab07dc8aea1f81201a311ef9db3a18fddb70d33416229674fe900e0ea7d7a5"},"device_key":{"nonce":"3c977c0f6aa6a81efca08b91","ciphertext":"0943cd84e928dff3faa485a1293fe4d149d7013a5142a95e77327f03f5003c3b0483454f7154aa3be2dbd2ae46fa67fe"},"copy_secret_id":"abababababababababababababababab"}"#;

    /// **Copies of version 1, 2, 5 and 6 that main's code sealed open unchanged**,
    /// and are written back byte for byte as they were read.
    #[test]
    fn copies_main_sealed_open_unchanged() {
        for (text, binding, fourth) in [(MAIN_V1, None, false), (MAIN_V2, Some(&BINDING), false), (MAIN_V5, None, true), (MAIN_V6, Some(&BINDING), true)] {
            let v: AtRestVault = serde_json::from_str(text).unwrap();
            assert_eq!(serde_json::to_string(&v).unwrap(), text, "read and written back byte for byte");
            assert!(!v.is_listed());
            let opened = open_vault(&v, "123456", binding).unwrap();
            assert_eq!(
                (opened.roots.master_secret, opened.roots.identity_key, opened.roots.cek),
                ([1u8; 32], [2u8; 32], [3u8; 32])
            );
            assert_eq!(opened.fourth.is_some(), fourth);
            if let Some(sealed) = opened.fourth {
                assert_eq!(open_fourth(sealed, &SECRET).unwrap(), DEVICE_KEY);
            }
            assert!(open_listed_vault(&v, "123456", binding).is_err(), "the listed open refuses it");
        }
    }

    const SHARE: &[u8] = b"a share, as the join hands it";
    const PACKAGE: &[u8] = b"the threshold's public package";

    /// Seals a listed copy's device key, and its share where it lists one, under
    /// the cases' stand-in for the entry key and `id`.
    fn listed_sealer(id: &'static str) -> impl Fn(&EntryWrap) -> anyhow::Result<ListedSealed> {
        move |wrap: &EntryWrap| {
            let key = cases_entry_key(wrap, &SECRET);
            Ok(ListedSealed {
                device_key: seal_bytes(&key, &wrap.device_key_aad(id), &DEVICE_KEY)?,
                threshold_share: wrap.threshold_share_aad(id).filter(|_| wrap.listed.as_deref().unwrap().contains("threshold_share"))
                    .map(|aad| seal_bytes(&key, &aad, SHARE)).transpose()?,
                copy_secret_id: id.to_string(),
            })
        }
    }

    /// The entries of each list the rules allow, in the order of the labels.
    fn every_allowed_list() -> Vec<ListedEntries> {
        let mut out = Vec::new();
        for data in [false, true] {
            for identity in [false, true] {
                if identity && !data {
                    continue;
                }
                for threshold in [false, true] {
                    out.push(ListedEntries {
                        master_secret: data.then(|| Zeroizing::new([1u8; 32])),
                        identity_key: identity.then(|| Zeroizing::new([2u8; 32])),
                        cek: data.then(|| (Zeroizing::new([3u8; 32]), 9)),
                        threshold_package: threshold.then(|| Zeroizing::new(PACKAGE.to_vec())),
                        threshold_share: threshold,
                    });
                }
            }
        }
        out
    }

    fn joined_entries() -> ListedEntries {
        ListedEntries {
            master_secret: Some(Zeroizing::new([1u8; 32])),
            identity_key: None,
            cek: Some((Zeroizing::new([3u8; 32]), 9)),
            threshold_package: Some(Zeroizing::new(PACKAGE.to_vec())),
            threshold_share: true,
        }
    }

    fn seal_joined(binding: Option<&[u8; 32]>) -> AtRestVault {
        seal_listed_vault("123456", &joined_entries(), binding, &listed_sealer(ID)).unwrap()
    }

    /// The entries under the entry key, opened as the identity code opens them.
    fn open_under_the_entry_key(sealed: SealedUnderTheEntryKey, secret: &[u8; 32]) -> anyhow::Result<([u8; 32], Option<Vec<u8>>)> {
        let (device_key, share, id, wrap) = sealed.into_parts();
        let key = cases_entry_key(&wrap, secret);
        let dk = open_bytes(&key, &wrap.device_key_aad(&id), &device_key)?;
        let share = share.map(|s| open_bytes(&key, &wrap.threshold_share_aad(&id).unwrap(), &s).map(|p| p.to_vec())).transpose()?;
        Ok((dk.as_slice().try_into().unwrap(), share))
    }

    /// **Versions 7 and 8 round-trip for each list the rules allow**, the copy
    /// listing what it holds in the one order, and the credential and the copy
    /// open neither entry under the entry key.
    #[test]
    fn a_listed_copy_round_trips_for_each_allowed_list() {
        for binding in [None, Some(&BINDING)] {
            for entries in every_allowed_list() {
                let v = seal_listed_vault("123456", &entries, binding, &listed_sealer(ID)).unwrap();
                assert_eq!(v.version, if binding.is_some() { 8 } else { 7 });
                assert!(v.is_listed() && v.seals_a_device_key());
                assert_eq!(v.entries.as_deref().unwrap(), entries.list().as_slice());
                assert_eq!(v.entry_labels(), entries.list());
                let text = serde_json::to_string(&v).unwrap();
                assert!(!text.contains(&hex::encode(DEVICE_KEY)) && !text.contains(&hex::encode(SHARE)));
                let read: AtRestVault = serde_json::from_str(&text).unwrap();
                let opened = open_listed_vault(&read, "123456", binding).unwrap();
                assert_eq!(opened.master_secret.as_deref(), entries.master_secret.as_deref());
                assert_eq!(opened.identity_key.as_deref(), entries.identity_key.as_deref());
                assert_eq!(opened.cek.as_ref().map(|(k, e)| (**k, *e)), entries.cek.as_ref().map(|(k, e)| (**k, *e)));
                assert_eq!(opened.threshold_package.as_deref().map(|p| p.to_vec()), entries.threshold_package.as_deref().map(|p| p.to_vec()));
                let (dk, share) = open_under_the_entry_key(opened.sealed, &SECRET).unwrap();
                assert_eq!(dk, DEVICE_KEY);
                assert_eq!(share.as_deref(), entries.threshold_share.then_some(SHARE));
                let opened = open_listed_vault(&read, "123456", binding).unwrap();
                assert!(open_under_the_entry_key(opened.sealed, &[6u8; 32]).is_err(), "another secret opens neither");
                assert!(open_vault(&read, "123456", binding).is_err(), "the old open refuses the listed form");
            }
        }
    }

    /// Each of the rules, broken, is refused by name before any key is derived:
    /// with a wrong credential the words are the rule's, not a failed open's.
    #[test]
    fn each_rule_refuses_by_name_before_derivation() {
        let base = seal_joined(None);
        let other = seal_listed_vault("123456", &every_allowed_list().pop().unwrap(), None, &listed_sealer(ID)).unwrap();
        type Edit = Box<dyn Fn(&mut AtRestVault)>;
        let list = |l: &[&str]| Some(l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let cases: Vec<(&str, Edit, &str)> = vec![
            ("no device key", Box::new(move |v| { v.device_key = None; v.entries = list(&["master_secret", "cek", "threshold_share", "threshold_package"]) }), "holds no device key or names no copy secret"),
            ("no identifier", Box::new(|v| v.copy_secret_id = None), "holds no device key or names no copy secret"),
            ("master without cek", Box::new(move |v| { v.cek = None; v.cek_epoch = None; v.entries = list(&["master_secret", "device_key", "threshold_share", "threshold_package"]) }), "master secret and the content key without the other"),
            ("share without package", Box::new(move |v| { v.threshold_package = None; v.entries = list(&["master_secret", "cek", "device_key", "threshold_share"]) }), "threshold share and its package without the other"),
            ("identity alone", Box::new(move |v| { v.master_secret = None; v.cek = None; v.cek_epoch = None; v.identity_key = other.identity_key.clone(); v.entries = list(&["identity_key", "device_key", "threshold_share", "threshold_package"]) }), "identity key without the master secret"),
            ("a seventh label", Box::new(move |v| v.entries = list(&["master_secret", "cek", "device_key", "threshold_share", "threshold_package", "seed32"])), "names an entry no copy holds"),
            ("a label twice", Box::new(move |v| v.entries = list(&["master_secret", "cek", "cek", "device_key", "threshold_share", "threshold_package"])), "names the entry cek twice"),
            ("out of order", Box::new(move |v| v.entries = list(&["cek", "master_secret", "device_key", "threshold_share", "threshold_package"])), "list is out of order"),
            ("an entry the list does not name", Box::new(move |v| v.entries = list(&["master_secret", "cek", "device_key"])), "holds an entry its list does not name"),
            ("a listed entry absent", Box::new(|v| v.threshold_package = None), "names an entry it does not hold (threshold_package)"),
            ("a fixed entry of another size", Box::new(|v| v.cek.as_mut().unwrap().ciphertext.push_str("00")), "32-byte entry of another size"),
            ("a variable entry over its bound", Box::new(|v| v.threshold_share.as_mut().unwrap().ciphertext = "00".repeat(THRESHOLD_SHARE_MAX + 17)), "threshold share is not one sealed entry"),
            ("an epoch with no content key", Box::new(|v| v.cek_epoch = None), "content key and its epoch do not go together"),
            ("no list", Box::new(|v| v.entries = None), "carries no list"),
        ];
        for (name, edit, words) in cases {
            let mut v = base.clone();
            edit(&mut v);
            for pin in ["123456", "654321"] {
                let err = open_listed_vault(&v, pin, None).err().unwrap_or_else(|| panic!("{name}: opened")).to_string();
                assert!(err.contains(words), "{name}: {err}");
                assert!(!err.contains("does not open"), "{name}: refused before derivation, not by a failed open: {err}");
            }
        }
    }

    /// An entry moved between two copies of one person, an entry re-labelled, a
    /// list edited, an identifier edited and an epoch edited each fail to open,
    /// and the refusal says which entry did not open.
    #[test]
    fn an_edited_listed_copy_fails_to_open_and_says_which_entry() {
        let a = seal_joined(None);
        let b = seal_joined(None);
        let opens = |v: &AtRestVault| open_listed_vault(v, "123456", None).map(|_| ()).err().map(|e| e.to_string());
        assert_eq!(opens(&a), None);

        // Moved: b's package into a, under the same credential and list.
        let mut moved = a.clone();
        moved.threshold_package = b.threshold_package.clone();
        assert!(opens(&moved).unwrap().contains("the entry threshold_package of this copy does not open"));

        // Re-labelled: the master secret's ciphertext in the content key's place.
        let mut relabelled = a.clone();
        relabelled.cek = a.master_secret.clone();
        assert!(opens(&relabelled).unwrap().contains("the entry cek of this copy does not open"));

        // The list edited: a co-signer's list over a full copy's entries is refused by the
        // rules; a list kept in shape and rewritten around the same entries fails to open.
        let mut listed = seal_listed_vault("123456", &every_allowed_list()[3], None, &listed_sealer(ID)).unwrap();
        assert_eq!(listed.entries.as_deref().unwrap(), ["master_secret", "cek", "device_key", "threshold_share", "threshold_package"]);
        let full = listed.clone();
        listed.identity_key = seal_listed_vault("123456", &every_allowed_list()[5], None, &listed_sealer(ID)).unwrap().identity_key;
        listed.entries = Some(["master_secret", "identity_key", "cek", "device_key", "threshold_share", "threshold_package"].map(String::from).to_vec());
        assert!(opens(&listed).unwrap().contains("the entry master_secret of this copy does not open"), "the list is in every entry");
        let _ = full;

        // The identifier edited: every entry names it.
        let mut renamed = a.clone();
        renamed.copy_secret_id = Some("cd".repeat(16));
        assert!(opens(&renamed).unwrap().contains("the entry master_secret of this copy does not open"));
        let opened = open_listed_vault(&a, "123456", None).unwrap();
        let (dk, share, _, wrap) = opened.sealed.into_parts();
        let key = cases_entry_key(&wrap, &SECRET);
        assert!(open_bytes(&key, &wrap.device_key_aad(&"cd".repeat(16)), &dk).is_err(), "nor does the device key under another identifier");
        assert!(open_bytes(&key, &wrap.threshold_share_aad(&"cd".repeat(16)).unwrap(), &share.unwrap()).is_err());

        // The epoch edited: the master secret opens, and the content key, which carries the epoch, does not.
        let mut epoch = a.clone();
        epoch.cek_epoch = Some(10);
        assert!(opens(&epoch).unwrap().contains("the entry cek of this copy does not open"));

        // A 7 claiming 8, and an 8 claiming 7.
        let mut seven = a.clone();
        seven.version = 8;
        assert!(open_listed_vault(&seven, "123456", Some(&BINDING)).is_err());
        let mut eight = seal_joined(Some(&BINDING));
        eight.version = 7;
        assert!(open_listed_vault(&eight, "123456", None).is_err());
    }

    /// The seal refuses a share where its list names none, none where it names
    /// one, a package over its bound, and an entry or identifier of the wrong shape.
    #[test]
    fn a_listed_seal_refuses_what_its_list_does_not_name() {
        let no_share = |wrap: &EntryWrap| -> anyhow::Result<ListedSealed> {
            Ok(ListedSealed { threshold_share: None, ..listed_sealer(ID)(wrap)? })
        };
        assert!(seal_listed_vault("123456", &joined_entries(), None, &no_share).is_err());
        let mut no_threshold = joined_entries();
        no_threshold.threshold_share = false;
        no_threshold.threshold_package = None;
        let extra = |wrap: &EntryWrap| -> anyhow::Result<ListedSealed> {
            Ok(ListedSealed { threshold_share: Some(listed_sealer(ID)(wrap)?.device_key), ..listed_sealer(ID)(wrap)? })
        };
        assert!(seal_listed_vault("123456", &no_threshold, None, &extra).is_err());
        let mut big = joined_entries();
        big.threshold_package = Some(Zeroizing::new(vec![0; THRESHOLD_PACKAGE_MAX + 1]));
        assert!(seal_listed_vault("123456", &big, None, &listed_sealer(ID)).is_err());
        let short_id = |wrap: &EntryWrap| -> anyhow::Result<ListedSealed> {
            Ok(ListedSealed { copy_secret_id: "abab".into(), ..listed_sealer(ID)(wrap)? })
        };
        assert!(seal_listed_vault("123456", &joined_entries(), None, &short_id).is_err());
    }

    /// The bounds hold what the tree makes: a 2-of-2 split's share and package,
    /// in the text the join hands them in, are well inside them.
    #[test]
    fn a_two_of_two_share_and_package_are_inside_the_bounds() {
        let (shares, package, _did) = crate::provider::frost::split_existing_identity(&[7u8; 32], 2, 2).unwrap();
        for (_, share) in &shares {
            assert!(share.len() < THRESHOLD_SHARE_MAX, "{}", share.len());
        }
        assert!(package.len() < THRESHOLD_PACKAGE_MAX, "{}", package.len());
    }

    /// A copy's `Debug` names its version and list, and nothing sealed and no identifier.
    #[test]
    fn a_copys_debug_says_its_version_and_list_alone() {
        let v = seal_joined(None);
        let said = format!("{v:?}");
        assert!(said.contains('7') && said.contains("threshold_share"), "{said}");
        assert!(!said.contains(ID) && !said.contains(&v.salt) && !said.contains(&v.device_key.as_ref().unwrap().ciphertext), "{said}");
    }

    /// The binding must actually change the key, not merely the version field.
    #[test]
    fn binding_changes_the_derived_key() {
        let u = [4u8; 32];
        assert_ne!(bind_to_device(&u, &BINDING), u);
        assert_ne!(bind_to_device(&u, &BINDING), bind_to_device(&u, &OTHER_DEVICE));
    }

    /// A bound copy's wrap needs the hardware: the same credential and salt make
    /// another wrap under another binding, and under none.
    #[test]
    fn a_bound_copys_entry_wrap_needs_the_binding() {
        let salt = [8u8; 16];
        let wrap = |binding| *entry_wrap(&unlock_key("123456", &salt, binding).unwrap(), 6).key();
        assert_ne!(wrap(Some(&BINDING)), wrap(Some(&OTHER_DEVICE)));
        assert_ne!(wrap(Some(&BINDING)), wrap(None));
    }
}
