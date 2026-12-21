// SPDX-License-Identifier: AGPL-3.0-or-later
//! The key a phrase's authority keeps, kind 1: a pair of an Ed25519 key by this tree's Ed25519
//! rule (`kotton-ed25519`) and an SLH-DSA-SHA2-256s key by FIPS 205.
//!
//! The kept key is the Ed25519 key's 32 bytes and then the SLH-DSA key's 64, which are 96
//! ([`KeptKey`]). A signature under it is the Ed25519 signature, 64 bytes, and then the
//! SLH-DSA signature, 29,792 bytes, each over the same message, the SLH-DSA one in the
//! standard's pure form with an empty context ([`KeptSignature`], 29,856 bytes). It counts only
//! if both halves check ([`KeptKey::verify`]).
//!
//! [`KeptSigningKey::from_seeds`] makes the pair from what a phrase derives for it: the seed of
//! the Ed25519 key, and the 96 bytes that are, in order, the secret seed, the secret PRF key and
//! the public seed FIPS 205's key generation takes. The derivation itself is the caller's.
//!
//! A kept key signs a recovery rotation and nothing else, so the pair signs and checks one message
//! alone outside this module: a recovery rotation's tagged bytes, the tag `kotton-kel-event-v1`,
//! a zero byte and the 208 bytes its digest covers ([`KeptSigningKey::sign_rotation`],
//! [`KeptKey::verify_rotation`]). Signing takes about 0.8 s, and a caller in async code runs it
//! under `spawn_blocking`.
//!
//! SLH-DSA here is the `fips205` crate, which has not been independently audited. This crate
//! holds it to the standard's own test vectors for this parameter set and to a second
//! implementation (`tests/slh_dsa_sha2_256s_vectors.rs` and the tests below). No public item of
//! this module names a type of that crate, so another implementation can stand in its place
//! without changing a caller or a byte written.

use std::fmt;

use ed25519_dalek::Signer as _;
use fips205::slh_dsa_sha2_256s as slh;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use kotton_wire::kel::form1::{Covered, Kind, SIGNED_LEN};
use zeroize::{Zeroize as _, Zeroizing};

use crate::ed25519::{Signature as Ed25519Signature, VerifyingKey as Ed25519Key};

/// The Ed25519 key's length, the first half of a kept key.
const ED25519_KEY_LEN: usize = 32;
/// The SLH-DSA-SHA2-256s public key's length, the second half of a kept key.
const SLH_DSA_KEY_LEN: usize = slh::PK_LEN;
/// The Ed25519 signature's length, the first half of a kept key's signature.
const ED25519_SIGNATURE_LEN: usize = 64;
/// The SLH-DSA-SHA2-256s signature's length, the second half of a kept key's signature.
const SLH_DSA_SIGNATURE_LEN: usize = slh::SIG_LEN;
/// Each of the three values FIPS 205's key generation takes, for this parameter set.
const SLH_DSA_SEED_LEN: usize = 32;

/// A kept key's length: the Ed25519 key, 32 bytes, and then the SLH-DSA key, 64.
pub const KEPT_KEY_LEN: usize = ED25519_KEY_LEN + SLH_DSA_KEY_LEN;
/// A kept key's signature's length: the Ed25519 signature, 64 bytes, and then the SLH-DSA
/// signature, 29,792.
pub const KEPT_SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + SLH_DSA_SIGNATURE_LEN;
/// What a phrase derives for the SLH-DSA key: the secret seed, the secret PRF key and the
/// public seed, 32 bytes each, in that order.
pub const SLH_DSA_SEEDS_LEN: usize = 3 * SLH_DSA_SEED_LEN;

// The lengths the protocol states for kind 1, held against the library's.
const _: () = assert!(KEPT_KEY_LEN == 96);
const _: () = assert!(KEPT_SIGNATURE_LEN == 29_856);

/// Why a kept key, a signature under it, or a signing by it was refused. No variant holds a
/// byte of what it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Bytes offered as a kept key that are not 96 long.
    #[error("a kept key is 96 bytes")]
    KeyLength,
    /// A kept key whose Ed25519 half is not a key by the Ed25519 rule.
    #[error("the Ed25519 half of a kept key is not a key by the Ed25519 rule")]
    Ed25519Key,
    /// Bytes offered as a kept key's signature that are not 29,856 long.
    #[error("a kept key's signature is 29,856 bytes")]
    SignatureLength,
    /// A signature of which one half, or both, does not check.
    #[error("a kept key's signature does not check")]
    Signature,
    /// The randomness a signing draws could not be had.
    #[error("no randomness for a kept key's signature")]
    Randomness,
    /// What was offered to be signed or checked is not a recovery rotation.
    #[error("a kept key signs a recovery rotation and nothing else")]
    NotARotation,
}

/// The tagged bytes of `rotation`, where it is a recovery rotation.
fn rotation_message(rotation: &Covered) -> Result<[u8; SIGNED_LEN], Refused> {
    if rotation.kind != Kind::RecoveryRotation {
        return Err(Refused::NotARotation);
    }
    Ok(rotation.signed_message())
}

/// A kept key of kind 1: an Ed25519 key that passed the Ed25519 rule and an SLH-DSA-SHA2-256s
/// public key. A recovery rotation carries it beside its signature, and nothing before that
/// rotation holds it, so `Debug` prints none of its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptKey {
    ed25519: Ed25519Key,
    slh_dsa: [u8; SLH_DSA_KEY_LEN],
}

impl KeptKey {
    /// `bytes` as a kept key: exactly 96 of them, the first 32 a key by the Ed25519 rule.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Refused> {
        let bytes: &[u8; KEPT_KEY_LEN] = bytes.try_into().map_err(|_| Refused::KeyLength)?;
        let (ed25519, slh_dsa) = bytes.split_at(ED25519_KEY_LEN);
        let ed25519: &[u8; ED25519_KEY_LEN] = ed25519.try_into().map_err(|_| Refused::KeyLength)?;
        let slh_dsa: [u8; SLH_DSA_KEY_LEN] = slh_dsa.try_into().map_err(|_| Refused::KeyLength)?;
        let ed25519 = Ed25519Key::from_bytes(ed25519).map_err(|_| Refused::Ed25519Key)?;
        Ok(Self { ed25519, slh_dsa })
    }

    /// The key's 96 bytes: the Ed25519 key and then the SLH-DSA key.
    pub fn to_bytes(&self) -> [u8; KEPT_KEY_LEN] {
        let mut out = [0u8; KEPT_KEY_LEN];
        out[..ED25519_KEY_LEN].copy_from_slice(self.ed25519.as_bytes());
        out[ED25519_KEY_LEN..].copy_from_slice(&self.slh_dsa);
        out
    }

    /// Whether `signature` is this key's over the tagged bytes of `rotation`, a recovery
    /// rotation: the Ed25519 half by the Ed25519 rule and the SLH-DSA half by FIPS 205's pure
    /// form with an empty context, made with fresh randomness or without. Both are checked, and
    /// it is `Ok` only if both check. Anything but a recovery rotation is refused unchecked.
    pub fn verify_rotation(&self, rotation: &Covered, signature: &KeptSignature) -> Result<(), Refused> {
        self.verify(&rotation_message(rotation)?, signature)
    }

    /// Whether `signature` is this key's over `message`, both halves.
    fn verify(&self, message: &[u8], signature: &KeptSignature) -> Result<(), Refused> {
        let ed25519 = self.ed25519.verify(message, &signature.ed25519()).is_ok();
        let slh_dsa = slh_verify(&self.slh_dsa, message, signature.slh_dsa());
        if ed25519 && slh_dsa {
            Ok(())
        } else {
            Err(Refused::Signature)
        }
    }
}

impl fmt::Debug for KeptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeptKey(..)")
    }
}

/// A signature under a kept key of kind 1: the Ed25519 signature and then the SLH-DSA one.
/// Holding one says nothing of whether it checks: that is [`KeptKey::verify`]'s.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptSignature(Box<[u8; KEPT_SIGNATURE_LEN]>);

impl KeptSignature {
    /// `bytes` as a kept key's signature: exactly 29,856 of them.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Refused> {
        if bytes.len() != KEPT_SIGNATURE_LEN {
            return Err(Refused::SignatureLength);
        }
        let bytes: Box<[u8; KEPT_SIGNATURE_LEN]> =
            bytes.to_vec().into_boxed_slice().try_into().map_err(|_| Refused::SignatureLength)?;
        Ok(Self(bytes))
    }

    /// The signature's 29,856 bytes.
    pub fn as_bytes(&self) -> &[u8; KEPT_SIGNATURE_LEN] {
        &self.0
    }

    fn ed25519(&self) -> Ed25519Signature {
        let mut half = [0u8; ED25519_SIGNATURE_LEN];
        half.copy_from_slice(&self.0[..ED25519_SIGNATURE_LEN]);
        Ed25519Signature::from_bytes(&half)
    }

    fn slh_dsa(&self) -> &[u8; SLH_DSA_SIGNATURE_LEN] {
        self.0[ED25519_SIGNATURE_LEN..].try_into().expect("the second half is the SLH-DSA signature's length")
    }
}

impl fmt::Debug for KeptSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeptSignature({} bytes)", KEPT_SIGNATURE_LEN)
    }
}

/// The secret half of a kept key of kind 1. Made from what a phrase derives, held in memory for
/// the one signing it is made for, and zeroed when dropped (both halves' library types wipe
/// themselves). No `Clone`, comparison or serialisation; `Debug` prints nothing of it.
pub struct KeptSigningKey {
    ed25519: ed25519_dalek::SigningKey,
    slh_dsa: slh::PrivateKey,
}

impl KeptSigningKey {
    /// The pair from `ed25519_seed`, the seed of its Ed25519 key, and `slh_dsa_seeds`, the
    /// secret seed, the secret PRF key and the public seed, in that order, which FIPS 205's key
    /// generation (`slh_keygen_internal`) takes as the whole of its input.
    pub fn from_seeds(ed25519_seed: &[u8; ED25519_KEY_LEN], slh_dsa_seeds: &[u8; SLH_DSA_SEEDS_LEN]) -> Self {
        let seed = |i: usize| -> Zeroizing<[u8; SLH_DSA_SEED_LEN]> {
            let mut s = Zeroizing::new([0u8; SLH_DSA_SEED_LEN]);
            s.copy_from_slice(&slh_dsa_seeds[i * SLH_DSA_SEED_LEN..(i + 1) * SLH_DSA_SEED_LEN]);
            s
        };
        let (sk_seed, sk_prf, pk_seed) = (seed(0), seed(1), seed(2));
        let (_, slh_dsa) = slh::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        Self { ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519_seed), slh_dsa }
    }

    /// The kept key this signs for.
    pub fn kept_key(&self) -> KeptKey {
        let ed25519 = crate::ed25519::verifying_key(&self.ed25519);
        KeptKey { ed25519, slh_dsa: self.slh_dsa.get_public_key().into_bytes() }
    }

    /// Both halves' signatures over the tagged bytes of `rotation`, a recovery rotation, the
    /// SLH-DSA one hedged. Anything but a recovery rotation is refused unsigned. It takes about
    /// 0.8 s: a caller in async code runs it under `spawn_blocking`.
    pub fn sign_rotation(&self, rotation: &Covered) -> Result<KeptSignature, Refused> {
        self.sign(&rotation_message(rotation)?)
    }

    /// Both halves' signatures over `message`, the SLH-DSA one hedged: in the pure form, with an
    /// empty context, and with fresh randomness from the operating system. The signature is
    /// checked under [`Self::kept_key`] before it is returned, and one that does not check is
    /// wiped and refused rather than returned.
    fn sign(&self, message: &[u8]) -> Result<KeptSignature, Refused> {
        let mut slh_dsa = self
            .slh_dsa
            .try_sign_with_rng(&mut rand::rngs::OsRng, message, &[], true)
            .map_err(|_| Refused::Randomness)?;
        let ed25519 = self.ed25519.sign(message);
        let mut out: Box<[u8; KEPT_SIGNATURE_LEN]> = vec![0u8; KEPT_SIGNATURE_LEN]
            .into_boxed_slice()
            .try_into()
            .expect("a buffer of the signature's length");
        out[..ED25519_SIGNATURE_LEN].copy_from_slice(&ed25519.to_bytes());
        out[ED25519_SIGNATURE_LEN..].copy_from_slice(&slh_dsa);
        slh_dsa.zeroize();
        let mut sig = KeptSignature(out);
        held_to(&self.kept_key(), message, &mut sig)?;
        Ok(sig)
    }
}

/// `signature` checked under `kept` over `message`; where it does not check, its bytes are
/// wiped in place before the refusal is returned, so none outlives the buffer it was made in.
fn held_to(kept: &KeptKey, message: &[u8], signature: &mut KeptSignature) -> Result<(), Refused> {
    let checked = kept.verify(message, signature);
    if checked.is_err() {
        signature.0.zeroize();
    }
    checked
}

impl fmt::Debug for KeptSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeptSigningKey(..)")
    }
}

/// FIPS 205's SLH-DSA.Verify in the pure form with an empty context.
fn slh_verify(key: &[u8; SLH_DSA_KEY_LEN], message: &[u8], signature: &[u8; SLH_DSA_SIGNATURE_LEN]) -> bool {
    // Every 64 bytes are a public key of this set: `try_from_bytes` refuses none.
    slh::PublicKey::try_from_bytes(*key).is_ok_and(|key| key.verify(message, signature, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::time::Instant;

    const MESSAGE: &[u8] = b"a recovery rotation";

    fn signer(n: u8) -> KeptSigningKey {
        let mut seeds = [0u8; SLH_DSA_SEEDS_LEN];
        for (i, b) in seeds.iter_mut().enumerate() {
            *b = n.wrapping_add(i as u8);
        }
        KeptSigningKey::from_seeds(&[n; 32], &seeds)
    }

    fn hex(s: &Value) -> Vec<u8> {
        hex::decode(s.as_str().expect("a hex string")).expect("hex")
    }

    fn groups(fixture: &str) -> Vec<Value> {
        let v: Value = serde_json::from_str(fixture).expect("the fixture is JSON");
        v["testGroups"].as_array().expect("testGroups").clone()
    }

    const KEYGEN: &str = include_str!("../../tests/fixtures/slh_dsa_sha2_256s/keygen.json");
    const SIGGEN: &str = include_str!("../../tests/fixtures/slh_dsa_sha2_256s/siggen.json");
    const SIGVER: &str = include_str!("../../tests/fixtures/slh_dsa_sha2_256s/sigver.json");

    // ── the pair ─────────────────────────────────────────────────────────────

    #[test]
    fn a_pair_signs_and_checks_and_both_halves_are_needed() {
        let key = signer(1);
        let kept = key.kept_key();
        let t = Instant::now();
        let sig = key.sign(MESSAGE).expect("signs");
        let signed = t.elapsed();
        let t = Instant::now();
        assert_eq!(kept.verify(MESSAGE, &sig), Ok(()));
        let verified = t.elapsed();
        eprintln!("SLH-DSA-SHA2-256s pair: sign {signed:?}, verify {verified:?} (test profile)");

        // The Ed25519 half alone failing.
        let mut bytes = sig.as_bytes().to_vec();
        bytes[0] ^= 1;
        let one = KeptSignature::from_bytes(&bytes).unwrap();
        assert_eq!(kept.verify(MESSAGE, &one), Err(Refused::Signature));
        // And that its SLH-DSA half on its own does check, so the refusal is the Ed25519 half's.
        assert!(slh_verify(&kept.to_bytes()[32..].try_into().unwrap(), MESSAGE, one.slh_dsa()));

        // The SLH-DSA half alone failing, in its randomizer, in its middle and at its end.
        for at in [ED25519_SIGNATURE_LEN, ED25519_SIGNATURE_LEN + 5_000, KEPT_SIGNATURE_LEN - 1] {
            let mut bytes = sig.as_bytes().to_vec();
            bytes[at] ^= 0x80;
            let other = KeptSignature::from_bytes(&bytes).unwrap();
            assert_eq!(kept.verify(MESSAGE, &other), Err(Refused::Signature), "SLH-DSA byte {at} changed");
            assert!(kept.ed25519.verify(MESSAGE, &other.ed25519()).is_ok(), "the Ed25519 half still checks");
        }
    }

    #[test]
    fn a_signature_over_another_message_or_under_another_key_is_refused() {
        let key = signer(2);
        let sig = key.sign(MESSAGE).unwrap();
        assert_eq!(key.kept_key().verify(b"another message", &sig), Err(Refused::Signature));
        assert_eq!(signer(3).kept_key().verify(MESSAGE, &sig), Err(Refused::Signature));
    }

    #[test]
    fn halves_from_two_signatures_or_swapped_are_refused() {
        let key = signer(4);
        let kept = key.kept_key();
        let a = key.sign(MESSAGE).unwrap();
        let b = key.sign(b"another message").unwrap();
        // Each half valid over its own message, put beside the other's.
        let mut mixed = a.as_bytes()[..ED25519_SIGNATURE_LEN].to_vec();
        mixed.extend_from_slice(&b.as_bytes()[ED25519_SIGNATURE_LEN..]);
        let mixed = KeptSignature::from_bytes(&mixed).unwrap();
        assert_eq!(kept.verify(MESSAGE, &mixed), Err(Refused::Signature));
        assert_eq!(kept.verify(b"another message", &mixed), Err(Refused::Signature));

        // The halves in the other order are not a signature's length; and the key's halves
        // swapped are not a key whose signature checks.
        let mut swapped = a.as_bytes()[ED25519_SIGNATURE_LEN..].to_vec();
        swapped.extend_from_slice(&a.as_bytes()[..ED25519_SIGNATURE_LEN]);
        assert_eq!(swapped.len(), KEPT_SIGNATURE_LEN);
        let swapped = KeptSignature::from_bytes(&swapped).unwrap();
        assert_eq!(kept.verify(MESSAGE, &swapped), Err(Refused::Signature));

        let key_bytes = kept.to_bytes();
        let mut key_swapped = key_bytes[ED25519_KEY_LEN..].to_vec();
        key_swapped.extend_from_slice(&key_bytes[..ED25519_KEY_LEN]);
        if let Ok(k) = KeptKey::from_bytes(&key_swapped) {
            assert_eq!(k.verify(MESSAGE, &a), Err(Refused::Signature));
        }
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let key = signer(5);
        let kept = key.kept_key().to_bytes();
        for len in [0, 32, 64, 95, 97, 128] {
            let bytes: Vec<u8> = kept.iter().copied().cycle().take(len).collect();
            assert_eq!(KeptKey::from_bytes(&bytes), Err(Refused::KeyLength), "{len} bytes as a key");
        }
        assert!(KeptKey::from_bytes(&kept).is_ok());

        let sig = key.sign(MESSAGE).unwrap();
        let s = sig.as_bytes();
        for len in [0, 64, SLH_DSA_SIGNATURE_LEN, KEPT_SIGNATURE_LEN - 1, KEPT_SIGNATURE_LEN + 1] {
            let bytes: Vec<u8> = s.iter().copied().cycle().take(len).collect();
            assert_eq!(KeptSignature::from_bytes(&bytes), Err(Refused::SignatureLength), "{len} bytes as a signature");
        }
    }

    #[test]
    fn a_kept_key_whose_ed25519_half_the_rule_refuses_is_refused() {
        let kept = signer(6).kept_key().to_bytes();
        for (name, bad) in crate::ed25519::refused_keys() {
            let mut bytes = kept;
            bytes[..ED25519_KEY_LEN].copy_from_slice(&bad);
            assert_eq!(KeptKey::from_bytes(&bytes), Err(Refused::Ed25519Key), "{name}");
        }
    }

    #[test]
    fn the_key_round_trips_and_debug_prints_no_secret() {
        let key = signer(7);
        let kept = key.kept_key();
        assert_eq!(KeptKey::from_bytes(&kept.to_bytes()), Ok(kept.clone()));
        assert_eq!(format!("{key:?}"), "KeptSigningKey(..)");
        assert_eq!(format!("{kept:?}"), "KeptKey(..)");
        let sig = key.sign(MESSAGE).unwrap();
        assert_eq!(format!("{sig:?}"), "KeptSignature(29856 bytes)");
        // Hedged: two signatures over one message differ in their SLH-DSA half, and both check.
        let again = key.sign(MESSAGE).unwrap();
        assert_ne!(sig.as_bytes()[ED25519_SIGNATURE_LEN..], again.as_bytes()[ED25519_SIGNATURE_LEN..]);
        assert_eq!(kept.verify(MESSAGE, &again), Ok(()));
    }

    /// A signature its own key does not check is wiped where it lies before it is refused.
    #[test]
    fn a_signature_sign_refuses_is_wiped_before_it_is_dropped() {
        let key = signer(8);
        let mut sig = key.sign(MESSAGE).unwrap();
        assert_eq!(held_to(&key.kept_key(), MESSAGE, &mut sig), Ok(()));
        assert!(sig.as_bytes().iter().any(|&b| b != 0), "one that checks is kept as made");
        assert_eq!(held_to(&key.kept_key(), b"another message", &mut sig), Err(Refused::Signature));
        assert!(sig.as_bytes().iter().all(|&b| b == 0), "one refused is zeros");
    }

    // ── the standard's vectors, through this module's own path ──────────────

    /// FIPS 205's keyGen vectors: the three seeds this module is given make the vector's
    /// public key as the kept key's second half.
    #[test]
    fn the_keygen_vectors_make_the_kept_keys_slh_dsa_half() {
        let mut n = 0;
        for g in groups(KEYGEN) {
            for t in g["tests"].as_array().unwrap() {
                let mut seeds = [0u8; SLH_DSA_SEEDS_LEN];
                seeds[..32].copy_from_slice(&hex(&t["skSeed"]));
                seeds[32..64].copy_from_slice(&hex(&t["skPrf"]));
                seeds[64..].copy_from_slice(&hex(&t["pkSeed"]));
                let kept = KeptSigningKey::from_seeds(&[9; 32], &seeds).kept_key();
                assert_eq!(kept.to_bytes()[ED25519_KEY_LEN..], hex(&t["pk"])[..], "tcId {}", t["tcId"]);
                n += 1;
            }
        }
        assert_eq!(n, 10);
    }

    /// The vectors whose context is empty, which is this module's form, checked by
    /// [`KeptKey::verify`] beside an Ed25519 half that checks: a signature the standard says
    /// checks does, one it says does not is refused, and one of the wrong length is refused at
    /// its length.
    #[test]
    fn the_empty_context_vectors_check_through_the_pair() {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let (mut passed, mut refused, mut length) = (0, 0, 0);
        let mut run = |t: &Value, expect: bool| {
            let msg = hex(&t["message"]);
            let mut key = ed.verifying_key().to_bytes().to_vec();
            key.extend_from_slice(&hex(&t["pk"]));
            let kept = KeptKey::from_bytes(&key).unwrap();
            let mut sig = ed.sign(&msg).to_bytes().to_vec();
            sig.extend_from_slice(&hex(&t["signature"]));
            match KeptSignature::from_bytes(&sig) {
                Err(e) => {
                    assert_eq!(e, Refused::SignatureLength);
                    assert!(!expect);
                    length += 1;
                }
                Ok(sig) => {
                    assert_eq!(kept.verify(&msg, &sig).is_ok(), expect, "tcId {}", t["tcId"]);
                    if expect { passed += 1 } else { refused += 1 }
                }
            }
        };
        for g in groups(SIGGEN) {
            for t in g["tests"].as_array().unwrap() {
                if t["context"].as_str() == Some("") {
                    run(t, true);
                }
            }
        }
        for g in groups(SIGVER) {
            for t in g["tests"].as_array().unwrap() {
                if t["context"].as_str() == Some("") {
                    run(t, t["testPassed"].as_bool().unwrap());
                }
            }
        }
        // sigGen: one deterministic and one hedged case with an empty context; sigVer: one,
        // which must fail.
        assert_eq!((passed, refused, length), (2, 1, 0));
    }

    /// A signature the standard makes under a context that is not empty is not one this key
    /// checks: the kept key's form is the empty context alone. sigGen tcId 195 is the vector's,
    /// with a 35-byte context.
    #[test]
    fn a_vector_signed_under_a_context_is_refused() {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
        let t = groups(SIGGEN)
            .iter()
            .flat_map(|g| g["tests"].as_array().unwrap().clone())
            .find(|t| t["tcId"] == 195)
            .expect("sigGen tcId 195");
        assert!(!hex(&t["context"]).is_empty());
        let msg = hex(&t["message"]);
        let mut key = ed.verifying_key().to_bytes().to_vec();
        key.extend_from_slice(&hex(&t["pk"]));
        let mut sig = ed.sign(&msg).to_bytes().to_vec();
        sig.extend_from_slice(&hex(&t["signature"]));
        let kept = KeptKey::from_bytes(&key).unwrap();
        assert_eq!(kept.verify(&msg, &KeptSignature::from_bytes(&sig).unwrap()), Err(Refused::Signature));
    }

    // ── a second implementation ──────────────────────────────────────────────

    type Rc = slh_dsa::Sha2_256s;

    fn rc_seeds(n: u8) -> ([u8; 32], [u8; 32], [u8; 32]) {
        ([n; 32], [n.wrapping_add(1); 32], [n.wrapping_add(2); 32])
    }

    #[test]
    fn the_same_seeds_make_the_same_key_in_both_implementations() {
        for n in [0u8, 1, 0x5a, 0xff] {
            let (a, b, c) = rc_seeds(n);
            let mut seeds = [0u8; SLH_DSA_SEEDS_LEN];
            seeds[..32].copy_from_slice(&a);
            seeds[32..64].copy_from_slice(&b);
            seeds[64..].copy_from_slice(&c);
            let ours = KeptSigningKey::from_seeds(&[n; 32], &seeds).kept_key().to_bytes();
            let theirs = slh_dsa::SigningKey::<Rc>::slh_keygen_internal(&a, &b, &c);
            assert_eq!(ours[ED25519_KEY_LEN..], theirs.as_ref().to_bytes()[..], "seeds {n}");
        }
    }

    #[test]
    fn each_implementation_checks_what_the_other_signs() {
        let (a, b, c) = rc_seeds(0x21);
        let mut seeds = [0u8; SLH_DSA_SEEDS_LEN];
        seeds[..32].copy_from_slice(&a);
        seeds[32..64].copy_from_slice(&b);
        seeds[64..].copy_from_slice(&c);
        let ours = KeptSigningKey::from_seeds(&[0x21; 32], &seeds);
        let theirs = slh_dsa::SigningKey::<Rc>::slh_keygen_internal(&a, &b, &c);
        let their_key: &slh_dsa::VerifyingKey<Rc> = theirs.as_ref();

        // Theirs checks ours, hedged (as this module signs).
        let sig = ours.sign(MESSAGE).unwrap();
        let half = slh_dsa::Signature::<Rc>::try_from(&sig.as_bytes()[ED25519_SIGNATURE_LEN..]).unwrap();
        assert!(their_key.try_verify_with_context(MESSAGE, &[], &half).is_ok());
        assert!(their_key.try_verify_with_context(b"another message", &[], &half).is_err());

        // Ours checks theirs, hedged and deterministic, through the pair.
        let ed = ours.ed25519.sign(MESSAGE).to_bytes();
        for opt_rand in [Some([0x33u8; 32]), None] {
            let their_sig = theirs.try_sign_with_context(MESSAGE, &[], opt_rand.as_ref().map(|r| &r[..])).unwrap();
            let mut pair = ed.to_vec();
            pair.extend_from_slice(&their_sig.to_bytes());
            assert_eq!(ours.kept_key().verify(MESSAGE, &KeptSignature::from_bytes(&pair).unwrap()), Ok(()));
        }
    }

    #[test]
    fn a_signature_the_other_implementation_makes_under_a_context_is_refused() {
        let (a, b, c) = rc_seeds(0x31);
        let mut seeds = [0u8; SLH_DSA_SEEDS_LEN];
        seeds[..32].copy_from_slice(&a);
        seeds[32..64].copy_from_slice(&b);
        seeds[64..].copy_from_slice(&c);
        let ours = KeptSigningKey::from_seeds(&[0x31; 32], &seeds);
        let theirs = slh_dsa::SigningKey::<Rc>::slh_keygen_internal(&a, &b, &c);
        let mut pair = ours.ed25519.sign(MESSAGE).to_bytes().to_vec();
        pair.extend_from_slice(&theirs.try_sign_with_context(MESSAGE, b"a context", None).unwrap().to_bytes());
        let sig = KeptSignature::from_bytes(&pair).unwrap();
        assert_eq!(ours.kept_key().verify(MESSAGE, &sig), Err(Refused::Signature));
        // The same signing with the empty context checks, so the refusal is the context's.
        let mut pair = ours.ed25519.sign(MESSAGE).to_bytes().to_vec();
        pair.extend_from_slice(&theirs.try_sign_with_context(MESSAGE, &[], None).unwrap().to_bytes());
        assert_eq!(ours.kept_key().verify(MESSAGE, &KeptSignature::from_bytes(&pair).unwrap()), Ok(()));
    }

    #[test]
    fn a_deterministic_signature_is_the_same_bytes_in_both_implementations() {
        let (a, b, c) = rc_seeds(0x42);
        let (_, ours) = slh::KG::keygen_from_seed(&a, &b, &c);
        let theirs = slh_dsa::SigningKey::<Rc>::slh_keygen_internal(&a, &b, &c);
        for (message, context) in [(MESSAGE, &b""[..]), (&b""[..], &b""[..]), (MESSAGE, &b"a context"[..])] {
            let o = ours.try_sign_with_rng(&mut rand::rngs::OsRng, message, context, false).unwrap();
            let t = theirs.try_sign_with_context(message, context, None).unwrap().to_bytes();
            assert_eq!(o[..], t[..]);
        }
        // And hedged with the same randomness.
        let r = [0x77u8; 32];
        let o = ours.try_sign_with_rng(&mut Fixed(r.to_vec()), MESSAGE, &[], true).unwrap();
        let t = theirs.try_sign_with_context(MESSAGE, &[], Some(&r)).unwrap().to_bytes();
        assert_eq!(o[..], t[..]);
    }

    /// Randomness that is the bytes given, once.
    struct Fixed(Vec<u8>);
    impl rand::RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            unreachable!("only fill_bytes is drawn")
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!("only fill_bytes is drawn")
        }
        fn fill_bytes(&mut self, out: &mut [u8]) {
            self.try_fill_bytes(out).expect("enough bytes")
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand::Error> {
            assert_eq!(out.len(), self.0.len(), "drawn once, all of it");
            out.copy_from_slice(&self.0);
            Ok(())
        }
    }
    impl rand::CryptoRng for Fixed {}
}
