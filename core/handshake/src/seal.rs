// SPDX-License-Identifier: AGPL-3.0-or-later
//! The seal of an open, as pure mechanism (kotton-protocol's *A device connects to the relay it
//! stands at, and to nothing else beyond its own network*: "An open is sealed to the relay that
//! admits it").
//!
//! Whoever makes an open seals it to the relay whose channel it is made over, under two values
//! of that relay: its key, and the fresh value it sent in that channel's second message. The
//! seal is one message, `Noise_KNfallback_25519_ChaChaPoly_SHA256`, with the relay in the
//! initiator's place, where it sends nothing:
//!
//! ```text
//! the relay that admits                       the one who opens
//!    -> e, s      its fresh value in this channel and its key: held already, not sent
//!    ...
//!                                             <- e, ee, se     payload: the open
//! ```
//!
//! - The prologue is the ASCII bytes `kotton-relay-open-seal` followed by the channel's hash.
//! - The relay's two values enter the hash in the order written: its fresh value, then its key.
//! - The message is the opener's fresh value, then the open sealed with its tag: 48 bytes more
//!   than the open. Nothing follows it, and no key the pattern would yield after it is kept.
//! - Either side stops if an exchange yields all zeros: the exchange is this crate's own
//!   (`dh.rs`).
//!
//! **The opener's half** ([`seal`]) takes the relay's key in Montgomery form, the relay's fresh
//! value, the channel's hash and the open's bytes, and returns the sealed open. Its fresh
//! private half is drawn inside, zeroed when dropped, and never returned.
//!
//! **The relay's half** ([`unseal`]) takes the relay's static private key, the kept private
//! half of its fresh value by value ([`crate::relay::FreshPrivate`], which a channel gives once),
//! the channel's hash and the sealed open, and returns the open's bytes or [`NotOpened`], one
//! refusal that says nothing of why. The kept value is consumed and zeroed whether or not the
//! seal opened.
//!
//! **The one Noise state `snow` does not run.** `snow` as pinned parses the `fallback` modifier
//! and refuses it, so the one message is a symmetric state written here: the framework's own
//! `MixHash`, `MixKey` and `EncryptAndHash` (revision 34, section 5.2) over SHA-256, its HKDF
//! (section 4.3, which is HKDF-SHA256 with the chaining key as the salt and no info) and
//! ChaCha20-Poly1305 under a nonce of 32 zero bits and the counter's 64, little-endian (section
//! 12.3). No key is derived after the one message, so the counter is 0 for its one encryption.
//! The committed vectors (`vectors/seal-v1.txt`) hold its bytes, and were made a second time by
//! a derivation that shares no code with this one.
//!
//! **No socket, no clock, no authority**, as the crate is. Nothing here writes the opener's
//! fresh value or the relay's kept one down.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::RngCore as _;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::relay::FreshPrivate;
use crate::{dh, Closed};

/// The Noise protocol name of the seal.
pub const PROTOCOL_NAME: &str = "Noise_KNfallback_25519_ChaChaPoly_SHA256";

/// What the seal's prologue begins with; the channel's hash follows.
pub const PROLOGUE_PREFIX: &[u8] = b"kotton-relay-open-seal";

/// What the seal adds to the open: the opener's fresh value and the tag.
pub const OVERHEAD: usize = 32 + TAG;

const TAG: usize = 16;

/// The seal's prologue over the channel of `hash`.
pub fn prologue(hash: &[u8; 32]) -> Vec<u8> {
    [PROLOGUE_PREFIX, &hash[..]].concat()
}

/// A seal that did not open: one value whatever the reason, so a relay that answers on it says
/// nothing of why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOpened;

/// The framework's symmetric state, for the seal's one message.
struct Symmetric {
    ck: Zeroizing<[u8; 32]>,
    h: [u8; 32],
    k: Option<Zeroizing<[u8; 32]>>,
}

impl Symmetric {
    /// `InitializeSymmetric` with the protocol's name, then `MixHash` of the prologue.
    fn new(hash: &[u8; 32]) -> Self {
        // The name is longer than the hash, so `h` is its hash (section 5.2).
        let h: [u8; 32] = Sha256::digest(PROTOCOL_NAME.as_bytes()).into();
        let mut s = Self {
            ck: Zeroizing::new(h),
            h,
            k: None,
        };
        s.mix_hash(&prologue(hash));
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut d = Sha256::new();
        d.update(self.h);
        d.update(data);
        self.h = d.finalize().into();
    }

    /// `MixKey`: the chaining key and the cipher key are the HKDF's two outputs.
    fn mix_key(&mut self, ikm: &[u8; 32]) {
        let mut out = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha256>::new(Some(&self.ck[..]), ikm)
            .expand(&[], &mut out[..])
            .expect("64 bytes is within HKDF-SHA256's bound");
        self.ck.copy_from_slice(&out[..32]);
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&out[32..]);
        self.k = Some(k);
    }

    fn cipher(&self) -> Option<ChaCha20Poly1305> {
        self.k.as_ref().map(|k| ChaCha20Poly1305::new(Key::from_slice(&k[..])))
    }

    /// `EncryptAndHash` under the counter's first value.
    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let sealed = self
            .cipher()?
            .encrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: plaintext, aad: &self.h })
            .ok()?;
        self.mix_hash(&sealed);
        Some(sealed)
    }

    /// `DecryptAndHash` under the counter's first value.
    fn decrypt_and_hash(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let open = self
            .cipher()?
            .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: sealed, aad: &self.h })
            .ok()?;
        self.mix_hash(sealed);
        Some(open)
    }

    /// The pre-message: the relay's fresh value, then its key.
    fn relays_values(hash: &[u8; 32], relay_fresh: &PublicKey, relay_key: &PublicKey) -> Self {
        let mut s = Self::new(hash);
        s.mix_hash(relay_fresh.as_bytes());
        s.mix_hash(relay_key.as_bytes());
        s
    }
}

/// Seal `open` to the relay whose key is `relay_key` (Montgomery form) and whose fresh value in
/// the channel of `hash` is `relay_fresh`. The opener's fresh value is drawn here, used for this
/// one open, and zeroed. An exchange that yields all zeros is [`Closed::LowOrder`].
pub fn seal(
    relay_key: &PublicKey,
    relay_fresh: &PublicKey,
    hash: &[u8; 32],
    open: &[u8],
) -> Result<Vec<u8>, Closed> {
    let mut fresh = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut fresh[..]);
    seal_with(fresh, relay_key, relay_fresh, hash, open)
}

/// [`seal`] under a given fresh value: the crate's tests make the committed vectors with it.
pub(crate) fn seal_with(
    fresh: Zeroizing<[u8; 32]>,
    relay_key: &PublicKey,
    relay_fresh: &PublicKey,
    hash: &[u8; 32],
    open: &[u8],
) -> Result<Vec<u8>, Closed> {
    let e = PublicKey::from(&StaticSecret::from(*fresh));
    let mut s = Symmetric::relays_values(hash, relay_fresh, relay_key);
    s.mix_hash(e.as_bytes());
    s.mix_key(&*dh::exchange(&fresh, relay_fresh.as_bytes()).ok_or(Closed::LowOrder)?);
    s.mix_key(&*dh::exchange(&fresh, relay_key.as_bytes()).ok_or(Closed::LowOrder)?);
    let sealed = s.encrypt_and_hash(open).ok_or(Closed::Malformed)?;
    Ok([&e.as_bytes()[..], &sealed].concat())
}

/// Open a sealed open, as the relay whose static private key is `key` and which kept `fresh`
/// in the channel of `hash`. `fresh` is consumed and zeroed whether or not the seal opens.
pub fn unseal(key: &StaticSecret, fresh: FreshPrivate, hash: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, NotOpened> {
    let FreshPrivate { private, public } = fresh;
    if sealed.len() < OVERHEAD {
        return Err(NotOpened);
    }
    let (e, body) = sealed.split_at(32);
    let e: [u8; 32] = e.try_into().map_err(|_| NotOpened)?;
    let own = Zeroizing::new(key.to_bytes());
    let mut s = Symmetric::relays_values(hash, &public, &PublicKey::from(key));
    s.mix_hash(&e);
    s.mix_key(&*dh::exchange(&private, &e).ok_or(NotOpened)?);
    s.mix_key(&*dh::exchange(&own, &e).ok_or(NotOpened)?);
    s.decrypt_and_hash(body).ok_or(NotOpened)
}

#[cfg(test)]
mod tests;
