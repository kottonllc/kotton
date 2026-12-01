// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's Ed25519 check ([`check`]), the tree's one rule, by which a stand's, an open's and
//! an operator's ask's signatures are read.
//!
//! No route reads a header: every ask (to stand, to come, an open, to be carried, and what an
//! operator says) is read inside the relay's channel, and what each signature is made over is the
//! channel's hash, so the relay reads no clock to admit anything.

use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Signature verification failed")]
    BadSignature,
}

/// The relay's Ed25519 check, by the rule: the key's bytes must pass
/// `kotton_ed25519::VerifyingKey::from_bytes`, and the signature its `verify`. A key or a
/// signature the rule refuses is `BadSignature`.
pub fn check(key: &VerifyingKey, message: &[u8], signature: &Signature) -> Result<(), AuthError> {
    #[cfg(test)]
    CALLED.with(|n| n.set(n.get() + 1));
    let key = kotton_ed25519::VerifyingKey::from_bytes(key.as_bytes()).map_err(|_| AuthError::BadSignature)?;
    // Counted here, where the verification is made, and only where it reaches the equation: a
    // key the rule took, and a signature whose `R` is a point of prime order and whose `S` is
    // reduced, which the strict check reads before the equation.
    #[cfg(test)]
    if reaches_the_equation(signature) {
        VERIFIED.with(|n| n.set(n.get() + 1));
    }
    key.verify(message, signature).map_err(|_| AuthError::BadSignature)
}

#[cfg(test)]
thread_local! {
    /// How many times this thread has asked the check at all, whatever it then found: for a case
    /// that holds an ask was refused before any signature was checked.
    pub(crate) static CALLED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// How many signatures this thread has verified to the equation under a key the rule took,
    /// for a case that counts the relay's work.
    pub(crate) static VERIFIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether the strict check goes on to the equation for `signature`: its `R` passes the tree's
/// rule for a point (it decodes, canonically, and is not of small order), and its `S` is below
/// the group's order. Sufficient, not necessary: an `R` of mixed order also reaches it.
#[cfg(test)]
fn reaches_the_equation(signature: &Signature) -> bool {
    // The order of the prime-order subgroup, little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let bytes = signature.to_bytes();
    let r: [u8; 32] = bytes[..32].try_into().expect("32 bytes");
    let s: [u8; 32] = bytes[32..].try_into().expect("32 bytes");
    let s_reduced = s.iter().rev().cmp(L.iter().rev()) == std::cmp::Ordering::Less;
    kotton_ed25519::VerifyingKey::from_bytes(&r).is_ok() && s_reduced
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use kotton_ed25519::refused::{self, SMALL_ORDER_KEY};

    /// A key of small order is refused by the rule, whatever it signed.
    #[test]
    fn a_signature_under_a_small_order_key_is_refused() {
        let key = VerifyingKey::from_bytes(&SMALL_ORDER_KEY).expect("the library decodes it");
        let signature = Signature::from_bytes(&refused::under_small_order_key_bytes());
        assert!(matches!(check(&key, b"anything", &signature), Err(AuthError::BadSignature)));
    }

    /// The two signatures by a key over a message the rule refuses are refused; the one it takes
    /// is taken.
    #[test]
    fn a_non_canonical_signature_is_refused() {
        let sk = SigningKey::from_bytes(&[0x3c; 32]);
        let msg = b"kotton-relay-operator-ask";
        check(&sk.verifying_key(), msg, &sk.sign(msg)).expect("the signature in its form");
        for sig in refused::non_canonical(&sk, msg) {
            assert!(matches!(check(&sk.verifying_key(), msg, &sig), Err(AuthError::BadSignature)));
        }
    }
}
