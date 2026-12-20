// SPDX-License-Identifier: AGPL-3.0-or-later
//! FIPS 205's own test vectors for SLH-DSA-SHA2-256s, run against the implementation
//! `kotton-crypto` signs and checks the kept pair's second half with (`fips205`).
//!
//! The vectors are NIST ACVP's, vendored under `fixtures/slh_dsa_sha2_256s/` with their source
//! and the groups kept named in the README beside them: key generation from the three seeds,
//! signing in the pure form both deterministic and hedged (with the randomness the vector
//! gives), and verification, the cases that must fail among them. The kept pair's own path is
//! held to the same vectors by the tests in `src/provider/kept_pair.rs`.

use fips205::slh_dsa_sha2_256s as slh;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use serde_json::Value;

const KEYGEN: &str = include_str!("fixtures/slh_dsa_sha2_256s/keygen.json");
const SIGGEN: &str = include_str!("fixtures/slh_dsa_sha2_256s/siggen.json");
const SIGVER: &str = include_str!("fixtures/slh_dsa_sha2_256s/sigver.json");

fn hex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("a hex string")).expect("hex")
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hex(v).try_into().expect("the length the parameter set gives")
}

/// The fixture's groups, each held to be the one parameter set and the pure, external form.
fn groups(fixture: &str, mode: &str) -> Vec<Value> {
    let v: Value = serde_json::from_str(fixture).expect("the fixture is JSON");
    assert_eq!(v["algorithm"], "SLH-DSA");
    assert_eq!(v["mode"], mode);
    assert_eq!(v["revision"], "FIPS205");
    let groups = v["testGroups"].as_array().expect("testGroups").clone();
    for g in &groups {
        assert_eq!(g["parameterSet"], "SLH-DSA-SHA2-256s");
        if mode != "keyGen" {
            assert_eq!(g["signatureInterface"], "external");
            assert_eq!(g["preHash"], "pure");
        }
    }
    groups
}

#[test]
fn keygen_vectors() {
    let mut n = 0;
    for g in groups(KEYGEN, "keyGen") {
        for t in g["tests"].as_array().unwrap() {
            let (pk, sk) = slh::KG::keygen_from_seed::<32>(&arr(&t["skSeed"]), &arr(&t["skPrf"]), &arr(&t["pkSeed"]));
            assert_eq!(pk.into_bytes()[..], hex(&t["pk"])[..], "tcId {} pk", t["tcId"]);
            assert_eq!(sk.into_bytes()[..], hex(&t["sk"])[..], "tcId {} sk", t["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 10, "the keyGen group's cases");
}

#[test]
fn siggen_vectors() {
    let (mut deterministic, mut hedged) = (0, 0);
    for g in groups(SIGGEN, "sigGen") {
        let det = g["deterministic"].as_bool().expect("deterministic");
        for t in g["tests"].as_array().unwrap() {
            let sk = slh::PrivateKey::try_from_bytes(arr(&t["sk"])).expect("the vector's key");
            let pk = slh::PublicKey::try_from_bytes(arr(&t["pk"])).unwrap();
            assert_eq!(sk.get_public_key().into_bytes()[..], hex(&t["pk"])[..]);
            let (msg, ctx) = (hex(&t["message"]), hex(&t["context"]));
            let sig = if det {
                deterministic += 1;
                sk.try_sign_with_rng(&mut Fixed(Vec::new()), &msg, &ctx, false)
            } else {
                hedged += 1;
                sk.try_sign_with_rng(&mut Fixed(hex(&t["additionalRandomness"])), &msg, &ctx, true)
            }
            .expect("signs");
            assert!(sig[..] == hex(&t["signature"])[..], "tcId {} signature", t["tcId"]);
            assert!(pk.verify(&msg, &sig, &ctx), "tcId {} checks", t["tcId"]);
        }
    }
    assert_eq!((deterministic, hedged), (7, 7), "the sigGen groups' cases");
}

#[test]
fn sigver_vectors() {
    let (mut checked, mut refused, mut by_length) = (0, 0, 0);
    for g in groups(SIGVER, "sigVer") {
        for t in g["tests"].as_array().unwrap() {
            let expect = t["testPassed"].as_bool().expect("testPassed");
            let pk = slh::PublicKey::try_from_bytes(arr(&t["pk"])).unwrap();
            let (msg, ctx) = (hex(&t["message"]), hex(&t["context"]));
            let sig = hex(&t["signature"]);
            let got = match <[u8; slh::SIG_LEN]>::try_from(&sig[..]) {
                Ok(sig) => pk.verify(&msg, &sig, &ctx),
                // A signature of another length is not one: refused before any check.
                Err(_) => {
                    by_length += 1;
                    false
                }
            };
            assert_eq!(got, expect, "tcId {} ({})", t["tcId"], t["reason"]);
            if expect { checked += 1 } else { refused += 1 }
        }
    }
    assert_eq!((checked, refused, by_length), (2, 12, 4), "the sigVer group's cases");
}

/// Randomness that is the bytes given: the vector's, or none for a deterministic signing,
/// which draws nothing.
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
