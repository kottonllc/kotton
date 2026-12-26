// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's device key: the Ed25519 signing key one person holds on one device, and what a
//! read of it answers.
//!
//! The key is a root of that person's custody, under the label
//! `kotton:device_key:<user_id>`, kept in its owner's entry beside their other roots. Custody
//! keeps it and answers it through a handle's calls of its own, `read_device_key_root`,
//! `keep_device_key_root`, `adopt_device_key_root`, `take_device_key_from_copy`,
//! `clear_device_key_on_platform` and `remove_device_key_root`, each taking that label alone;
//! its general calls answer nothing for the label and refuse a write, a delete, a take or a
//! clear of it. The read answers the text in a type that gives nothing away, which
//! `core/identity` opens once (`open_device_key_root`) to make this type. Where the person has a
//! sealed copy on the device the key comes into memory custody from the copy, as their other
//! roots do: a seal and an unlock take it there (`take_device_key_from_copy`), asking no store,
//! and delete the platform's entry under its label (`clear_device_key_on_platform`), reading
//! nothing; it is read from memory custody alone, together with the time custody stops holding
//! it. Where they have none it is kept in the platform's store and read from there, but on a
//! person's device, whose custody keeps it nowhere and reads none there, and the
//! read says so. [`Held`] carries the key with that answer, so a holder never has the key
//! without knowing when it ends.
//!
//! A sealed copy carries the key as its fourth entry, sealed under a key made from two parts:
//! the entry wrap, which `core/crypto` makes from the copy's unlock key and answers to the
//! seal and nowhere else, and the copy secret, 32 random bytes per person per device that
//! custody keeps in the device's own store under `kotton:copy_secret:<id>`, the identifier the
//! copy carries, and hands out through a handle's three calls of its own (`read_copy_secret`,
//! `keep_copy_secret`, `remove_copy_secret`). `core/identity` alone makes the entry's key from
//! the two, so neither the credential with the copy, nor the device's store with its own
//! contents, opens the entry: a copy opened without this device's store, moved or restored,
//! opens to the roots and not the key.
//!
//! ## Who may name it
//!
//! Three crates and no others: `core/identity`, which makes, stores, reads and removes it;
//! `core/peer`, which stands and dials under it; `core/device`, which hands one to the other.
//! `cargo xtask key-reach-check` holds the list: no other crate depends on this one or
//! re-exports it; the names its row lists are named in no other crate, but for its keeper:
//! `make_device_key`, `read_device_key`, `store_device_key`, `stand_person`, `device_key_of`,
//! the label's constructor `device_key_label`, custody's calls for the entry
//! (`read_device_key_root`, `keep_device_key_root`, `adopt_device_key_root`,
//! `take_device_key_from_copy`, `clear_device_key_on_platform`, `remove_device_key_root`) and
//! the opener of what its read answers (`open_device_key_root`),
//! the dialer that holds a person's key in hand (`for_person_with_key_in_hand`), the read under
//! a caller's read of custody (`read_device_key_under`, `RootRead`), the key's two removals
//! (`remove_device_key`, `remove_device_key_at_rest`) and the cases' own deletion of it
//! (`forget_device_key`); and the label's prefix, the text its row spells, is written in no
//! other crate, the keeper included, read as written in the `.rs` files of the trees the check
//! reads.
//!
//! The check also reads every public function of the three by its type: one whose answer
//! names this type, [`Held`], the fourth entry a sealed copy answers still sealed
//! (`SealedFourth`), what custody's read answers (`DeviceKeyRoot`) or the copy secret custody
//! answers (`CopySecret`) has a name the row guards. A name it does not read
//! that hands the key out (a field, an alias, a trait's method, an answer that holds the key in
//! another type) joins the row in the change that adds it.
//!
//! The keeper is `core/secret`: custody keeps the key under its label as text, as it keeps
//! every root, without naming this type. It defines the handle's six calls and the opener,
//! names no other name of the row, does not depend on this crate, re-exports nothing of it and
//! spells no label. The text is still read because the platform's store beneath custody keeps
//! the entry under it for a person with no sealed copy on the device.
//!
//! ## What the type gives and keeps
//!
//! - It is made from the system's randomness ([`DeviceKey::generate`]) or from 32 bytes read
//!   back ([`DeviceKey::from_bytes`]). Nothing refuses a key equal to another of the person's
//!   roots: at a recovery the device key is the identity key the rotation installs.
//! - Its bytes are zeroed when it is dropped.
//! - Its `Debug` prints none of its bytes, and neither does [`Held`]'s.
//! - It is not `Clone`, and neither is [`Held`]. A holder that hands the key to more than one
//!   task, as a standing hands it to its reservations, shares one copy through an `Arc`, so
//!   every holder drops the same bytes and none keeps a copy of its own. What leaves through
//!   [`DeviceKey::signing_key`] is the callee's: a `SigningKey` is `Clone` and gives its
//!   bytes, and a copy taken from it is the callee's to drop.
//! - Its public half is a [`kotton_ed25519::VerifyingKey`] or its 32 bytes.
//! - The bare `ed25519_dalek::SigningKey` is handed out by [`DeviceKey::signing_key`] alone,
//!   for the handshake and the transport, which take a signing key of that type.

use std::fmt;

use zeroize::ZeroizeOnDrop;

/// One person's Ed25519 signing key on this device.
pub struct DeviceKey(ed25519_dalek::SigningKey);

impl DeviceKey {
    /// A new key from the system's randomness.
    pub fn generate() -> Self {
        Self(ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng))
    }

    /// The key whose 32 secret bytes these are, as a store reads them back.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(bytes))
    }

    /// The bare signing key, for the handshake and the transport. The one way out of this type
    /// for the secret half.
    pub fn signing_key(&self) -> &ed25519_dalek::SigningKey {
        &self.0
    }

    /// The public half's 32 bytes.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// The public half as the tree holds a public key, or `Refused` where the rule refuses it.
    /// A key made from a signing key passes the rule; the error is kept rather than assumed
    /// away.
    pub fn verifying_key(&self) -> Result<kotton_ed25519::VerifyingKey, kotton_ed25519::Refused> {
        kotton_ed25519::VerifyingKey::from_bytes(&self.public_bytes())
    }
}

/// `ed25519_dalek::SigningKey` zeroes its secret when it is dropped, and this type holds
/// nothing else, so dropping a `DeviceKey` zeroes its bytes.
impl ZeroizeOnDrop for DeviceKey {}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceKey(..)")
    }
}

/// When a held device key stops being readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ends {
    /// The person has a sealed copy on this device, and memory custody holds the key until
    /// this time, in Unix seconds. At or after it the key is not readable.
    Until(i64),
    /// The person has no sealed copy on this device: the key is kept in the platform's store
    /// and is readable until the person is removed.
    NoSealedCopy,
}

impl Ends {
    /// Whether the key is still readable at `now`, in Unix seconds.
    pub fn live_at(&self, now: i64) -> bool {
        match self {
            Ends::Until(until) => *until > now,
            Ends::NoSealedCopy => true,
        }
    }
}

/// A device key as a read answers it: the key, and when it stops being readable.
#[derive(Debug)]
pub struct Held {
    pub key: DeviceKey,
    pub ends: Ends,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroed_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn the_key_and_the_library_key_both_zero_on_drop() {
        assert_zeroed_on_drop::<DeviceKey>();
        assert_zeroed_on_drop::<ed25519_dalek::SigningKey>();
    }

    /// Every run of four bytes of the secret, as hex and as the decimal list `Debug` prints
    /// for an array, is absent from what `{:?}` prints for the key and for a read of it.
    #[test]
    fn debug_prints_none_of_the_keys_bytes() {
        for _ in 0..16 {
            let key = DeviceKey::generate();
            let secret = key.signing_key().to_bytes();
            let printed = [
                format!("{key:?}"),
                format!("{:?}", Held { key: DeviceKey::from_bytes(&secret), ends: Ends::Until(7) }),
                format!("{:#?}", Held { key: DeviceKey::from_bytes(&secret), ends: Ends::NoSealedCopy }),
            ];
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            let decimal = format!("{secret:?}");
            for out in &printed {
                assert!(!out.contains(&hex), "{out}");
                assert!(!out.to_lowercase().contains(&hex), "{out}");
                for w in secret.windows(4) {
                    let h: String = w.iter().map(|b| format!("{b:02x}")).collect();
                    assert!(!out.to_lowercase().contains(&h), "hex run {h} in {out}");
                    let d = format!("{w:?}");
                    let d = &d[1..d.len() - 1];
                    assert!(!out.contains(d), "decimal run {d} in {out}");
                }
                assert!(!out.contains(&decimal[1..decimal.len() - 1]));
            }
        }
    }

    #[test]
    fn bytes_read_back_are_the_same_key() {
        let key = DeviceKey::generate();
        let again = DeviceKey::from_bytes(&key.signing_key().to_bytes());
        assert_eq!(key.public_bytes(), again.public_bytes());
        assert_eq!(key.verifying_key().unwrap().as_bytes(), &key.public_bytes());
    }

    #[test]
    fn two_keys_made_are_two_keys() {
        assert_ne!(DeviceKey::generate().public_bytes(), DeviceKey::generate().public_bytes());
    }

    /// A device key equal to another root is not refused: the type does not know the others.
    #[test]
    fn any_32_bytes_are_a_key() {
        let identity_key = [2u8; 32];
        let key = DeviceKey::from_bytes(&identity_key);
        assert_eq!(key.signing_key().to_bytes(), identity_key);
    }

    #[test]
    fn an_end_is_live_before_its_time_and_a_platform_key_until_removal() {
        assert!(Ends::Until(10).live_at(9));
        assert!(!Ends::Until(10).live_at(10));
        assert!(Ends::NoSealedCopy.live_at(i64::MAX));
    }
}
