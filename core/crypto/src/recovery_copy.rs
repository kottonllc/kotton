// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's identity signing a sealed recovery copy, and the check of that signature.
//!
//! What is signed is the tag `kotton-recovery-copy-v1`, one zero byte, the digest of the event
//! of the person's key log the copy was made at, the recovery authority's key the copy is filed
//! under, and the copy as sealed, in canonical form. The digest and the signature travel beside
//! the copy; the authority's key is where the copy is filed.
//!
//! The check is under the key the log names at that event, so a copy signed before the identity
//! was rotated still checks. It opens nothing: whoever holds the log can make it.

use ed25519_dalek::{Signer as _, SigningKey};
use kotton_wire::kel::KelEvent;

use crate::ed25519::Signature;
use crate::kel_verify::{digest, resolve_current_key, LocalArbiter};

/// The tag that begins what is signed of a recovery copy.
pub const RECOVERY_COPY_TAG: &[u8] = b"kotton-recovery-copy-v1";

/// What stands for the authority's key where a copy is filed under none.
pub const NO_AUTHORITY: [u8; 32] = [0; 32];

/// What the identity signs of `sealed`, a copy's canonical form, filed under `authority` and made
/// at the event whose digest is `event`.
pub fn message(sealed: &str, authority: &[u8; 32], event: &[u8; 32]) -> Vec<u8> {
    [RECOVERY_COPY_TAG, &[0], event, authority, sealed.as_bytes()].concat()
}

/// The signature of `identity` over [`message`].
pub fn sign(sealed: &str, authority: &[u8; 32], event: &[u8; 32], identity: &SigningKey) -> [u8; 64] {
    identity.sign(&message(sealed, authority, event)).to_bytes()
}

/// Whether `log` holds an event whose digest is `event`, and the key it names there signed
/// `sealed`, filed under `authority`, at it.
pub fn is_signed(sealed: &str, authority: &[u8; 32], event: &[u8; 32], signature: &[u8; 64], log: &[KelEvent]) -> bool {
    let Some(at) = log.iter().position(|held| digest(held) == *event) else { return false };
    resolve_current_key(&log[..=at], &LocalArbiter, false)
        .is_ok_and(|key| key.verify(&message(sealed, authority, event), &Signature::from_bytes(signature)).is_ok())
}
