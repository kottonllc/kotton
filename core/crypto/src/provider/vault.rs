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
const LABEL_MASTER: &[u8] = b"master_secret";
const LABEL_IDENTITY: &[u8] = b"identity_key";
const LABEL_CEK: &[u8] = b"cek";
/// The fourth entry's label in its AAD: the entry holds a person's device key.
const LABEL_DEVICE_KEY: &[u8] = b"device_key";
/// HKDF domain separator mixing the device binding into the unlock key.
const BINDING_INFO: &[u8] = b"kotton:vault:device-binding:v1";
/// HKDF domain separator making the entry wrap from the unlock key.
const FOURTH_ENTRY_INFO: &[u8] = b"kotton:vault:fourth-entry:v1";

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
/// the fourth entry where its version carries one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtRestVault {
    /// Format version: 1 under the credential alone, 2 bound to the device;
    /// 5 and 6 the same, each carrying a fourth entry this crate does not open.
    pub version: u32,
    /// 16-byte random Argon2id salt, hex-encoded. `U = Argon2id(PIN, salt)`.
    pub salt: String,
    pub master_secret: SealedRoot,
    pub identity_key: SealedRoot,
    pub cek: SealedRoot,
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
}

impl AtRestVault {
    /// Whether this copy's version carries a fourth entry (5 or 6). A copy that
    /// does must never be replaced by one that does not, or the entry is lost.
    pub fn seals_a_device_key(&self) -> bool {
        version_shape(self.version).is_some_and(|(_, carries)| carries)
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

    /// The entry's associated data: the copy's version and the entry's label,
    /// as each root's is.
    pub fn aad(&self) -> Vec<u8> {
        root_aad(self.version, LABEL_DEVICE_KEY)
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

fn seal_root(
    u: &[u8; 32],
    label: &[u8],
    version: u32,
    secret: &[u8; 32],
) -> anyhow::Result<SealedRoot> {
    let mut nonce_bytes = vec![0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("failed to generate random nonce"))?;

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, u)
        .map_err(|_| anyhow::anyhow!("failed to create ChaCha20 key"))?;
    let sealing_key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
        .map_err(|_| anyhow::anyhow!("failed to construct nonce"))?;

    let mut in_out = secret.to_vec();
    in_out.reserve(CHACHA20_POLY1305.tag_len());
    // The version is inside the AAD, so a v2 vault edited to claim v1 fails to
    // open rather than silently falling back to an unbound derivation. Downgrade
    // is refused by the cryptography, not only by the version check above.
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::from(root_aad(version, label)), &mut in_out)
        .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 encryption failed"))?;

    Ok(SealedRoot {
        nonce: hex::encode(&nonce_bytes),
        ciphertext: hex::encode(&in_out),
    })
}

fn open_root(u: &[u8; 32], label: &[u8], version: u32, sealed: &SealedRoot) -> anyhow::Result<[u8; 32]> {
    let nonce_bytes = hex::decode(&sealed.nonce).context("invalid nonce hex in vault")?;
    let mut ciphertext = hex::decode(&sealed.ciphertext).context("invalid ciphertext hex in vault")?;

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, u)
        .map_err(|_| anyhow::anyhow!("failed to create ChaCha20 key"))?;
    let opening_key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
        .map_err(|_| anyhow::anyhow!("failed to construct nonce"))?;

    let plaintext = opening_key
        .open_in_place(nonce, Aad::from(root_aad(version, label)), &mut ciphertext)
        .map_err(|_| anyhow::anyhow!("vault decryption failed — wrong PIN or corrupted vault"))?;

    plaintext
        .try_into()
        .map_err(|_| anyhow::anyhow!("decrypted root is not 32 bytes"))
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
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, u);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(FOURTH_ENTRY_INFO, key.as_mut())
        .expect("32 bytes is a valid HKDF output length");
    EntryWrap { key, version }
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
        master_secret: seal_root(&u, LABEL_MASTER, version, &roots.master_secret)?,
        identity_key: seal_root(&u, LABEL_IDENTITY, version, &roots.identity_key)?,
        cek: seal_root(&u, LABEL_CEK, version, &roots.cek)?,
        device_key,
        copy_secret_id,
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
    let Some((bound, carries_fourth)) = version_shape(vault.version) else {
        bail!("unsupported vault version: {}", vault.version)
    };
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
        master_secret: open_root(&u, LABEL_MASTER, vault.version, &vault.master_secret)?,
        identity_key: open_root(&u, LABEL_IDENTITY, vault.version, &vault.identity_key)?,
        cek: open_root(&u, LABEL_CEK, vault.version, &vault.cek)?,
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
        assert_ne!(a.master_secret.ciphertext, b.master_secret.ciphertext);
    }

    #[test]
    fn tampered_root_fails() {
        let mut v = seal_vault("999999", &roots(), None, None).unwrap();
        let mut bytes = hex::decode(&v.identity_key.ciphertext).unwrap();
        bytes[0] ^= 0xff;
        v.identity_key.ciphertext = hex::encode(&bytes);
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
        v.device_key = Some(v.identity_key.clone());
        let fourth = open_vault(&v, "123456", None).unwrap().fourth.unwrap();
        assert!(open_fourth(fourth, &SECRET).is_err(), "a root does not open as the entry");
        let mut v = seal_with_fourth(None);
        v.identity_key = v.device_key.clone().unwrap();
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
                master_secret: v.master_secret.clone(),
                identity_key: v.identity_key.clone(),
                cek: v.cek.clone(),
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
