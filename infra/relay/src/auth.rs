// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's Ed25519 check ([`check`]), its one clock, and the operator's header.
//!
//! The one route that reads a header is `POST /operator`, whose `Authorization` carries the
//! operator's key, a time and a signature over the body ([`verify_operator_auth`]). It is not an
//! ask: every ask (to stand, to come, an open) is read inside the relay's channel, and the relay
//! keeps no address for a label and answers none, so no route reads a label, a signature or a
//! tag from a header.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tracing::warn;

/// Maximum clock skew (seconds) tolerated between client and server.
const MAX_CLOCK_SKEW: i64 = 30;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Decoded key is {0} bytes; expected 32")]
    WrongKeyLength(usize),

    #[error("Invalid Ed25519 public key: {0}")]
    InvalidKey(String),

    #[error("Timestamp {ts} rejected: clock skew {skew}s exceeds limit {limit}s")]
    ClockSkew { ts: i64, skew: i64, limit: i64 },

    #[error("Base64 signature decode failed: {0}")]
    SigDecode(String),

    #[error("Signature verification failed")]
    BadSignature,

    #[error("Malformed Authorization header")]
    MalformedAuth,
}

/// The relay's one clock, which the operator's header's timestamp is read against: the seconds
/// since the epoch as the relay's machine keeps them. Nothing else in the relay reads the time,
/// and no ask made in the channel reads it. A test sets it apart from the machine's.
#[derive(Default)]
pub struct Clock {
    #[cfg(test)]
    skew: std::sync::atomic::AtomicI64,
}

impl Clock {
    /// Now, in seconds since the epoch.
    pub fn now(&self) -> i64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        #[cfg(test)]
        let now = now + self.skew.load(std::sync::atomic::Ordering::Relaxed);
        now
    }

    /// Set this clock `secs` apart from the machine's.
    #[cfg(test)]
    pub fn set_skew(&self, secs: i64) {
        self.skew.store(secs, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Verify a timestamp is within the allowed clock skew of `now`, the relay's clock.
pub fn verify_timestamp(timestamp: i64, now: i64) -> Result<(), AuthError> {
    let skew = (now - timestamp).abs();
    if skew > MAX_CLOCK_SKEW {
        warn!(timestamp, now, skew, "relay operator request rejected: clock skew");
        return Err(AuthError::ClockSkew {
            ts: timestamp,
            skew,
            limit: MAX_CLOCK_SKEW,
        });
    }
    Ok(())
}

/// The relay's Ed25519 check, by the rule: the key's bytes must pass
/// `kotton_ed25519::VerifyingKey::from_bytes`, and the signature its `verify`. A key or a
/// signature the rule refuses is `BadSignature`.
pub fn check(key: &VerifyingKey, message: &[u8], signature: &Signature) -> Result<(), AuthError> {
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

/// Parse and verify an operator's `Authorization` header over `body`.
///
/// Expected format: `KottonOperator key=<64 hex> ts=<ts> sig=<base64url>`, the
/// signature over [`kotton_wire::rendezvous::operator_signing_input`]. A scheme of
/// its own, so a handle's header is never read as an operator's or the reverse.
///
/// Returns the key (hex) and the timestamp. Whether the key *is* an operator is
/// the caller's next question.
pub fn verify_operator_auth(header: &str, body: &[u8], now: i64) -> Result<(String, i64), AuthError> {
    let rest = header
        .strip_prefix("KottonOperator ")
        .ok_or(AuthError::MalformedAuth)?;
    let (mut key, mut ts, mut sig) = (None, None, None);
    for part in rest.split_whitespace() {
        if let Some(v) = part.strip_prefix("key=") {
            key = Some(v);
        } else if let Some(v) = part.strip_prefix("ts=") {
            ts = v.parse::<i64>().ok();
        } else if let Some(v) = part.strip_prefix("sig=") {
            sig = Some(v);
        }
    }
    let key = key.ok_or(AuthError::MalformedAuth)?;
    let ts = ts.ok_or(AuthError::MalformedAuth)?;
    let sig = sig.ok_or(AuthError::MalformedAuth)?;
    verify_timestamp(ts, now)?;

    let raw = hex_32(key).ok_or(AuthError::WrongKeyLength(key.len() / 2))?;
    let verifying_key =
        VerifyingKey::from_bytes(&raw).map_err(|e| AuthError::InvalidKey(e.to_string()))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|e| AuthError::SigDecode(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| AuthError::SigDecode(format!("expected 64 bytes, got {}", sig_bytes.len())))?;
    check(
        &verifying_key,
        &kotton_wire::rendezvous::operator_signing_input(key, ts, body),
        &Signature::from_bytes(&sig_arr),
    )?;
    Ok((key.to_owned(), ts))
}

fn hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use kotton_ed25519::refused::{self, SMALL_ORDER_KEY};
    use rand::rngs::OsRng;

    fn make_key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    /// A signature for [`SMALL_ORDER_KEY`], base64url: `R` the identity point, `S` zero.
    fn under_small_order_key() -> String {
        URL_SAFE_NO_PAD.encode(refused::under_small_order_key_bytes())
    }

    /// The two signatures by `key` over `msg` the rule refuses, base64url.
    fn non_canonical(key: &SigningKey, msg: &[u8]) -> [String; 2] {
        refused::non_canonical(key, msg).map(|sig| URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    fn now() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn an_operator_under_a_small_order_key_is_refused() {
        let header = format!("KottonOperator key={} ts={} sig={}", hex(&SMALL_ORDER_KEY), now(), under_small_order_key());
        let result = verify_operator_auth(&header, b"{}", Clock::default().now());
        assert!(matches!(result, Err(AuthError::BadSignature)), "{result:?}");
    }

    #[test]
    fn an_operator_with_a_non_canonical_signature_is_refused() {
        use ed25519_dalek::Signer as _;
        let sk = make_key();
        let key = hex(sk.verifying_key().as_bytes());
        let ts = now();
        let msg = kotton_wire::rendezvous::operator_signing_input(&key, ts, b"{}");
        let good = URL_SAFE_NO_PAD.encode(sk.sign(&msg).to_bytes());
        verify_operator_auth(&format!("KottonOperator key={key} ts={ts} sig={good}"), b"{}", Clock::default().now()).unwrap();
        for sig in non_canonical(&sk, &msg) {
            let result = verify_operator_auth(&format!("KottonOperator key={key} ts={ts} sig={sig}"), b"{}", Clock::default().now());
            assert!(matches!(result, Err(AuthError::BadSignature)), "{result:?}");
        }
    }
}
