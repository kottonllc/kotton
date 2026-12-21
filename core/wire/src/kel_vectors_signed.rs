// SPDX-License-Identifier: AGPL-3.0-or-later
//! The signed vectors of form 1: the chain of `kel-event-v1.txt` with its signatures, and every
//! event the paper's list of vectors names that a holder answers on, each with the event it
//! follows and what a holder answers. This crate makes the bytes and holds the file to them;
//! `kotton-crypto` checks each answer, from the whole copy and from the roots alone.
//!
//! Every signature is deterministic, so the file is made again byte for byte: an Ed25519
//! signature is, and the SLH-DSA half of a kept key's is made without fresh randomness, which a
//! holder checks as it checks a hedged one.

use super::*;
use ed25519_dalek::Signer as _;

/// Randomness that is never drawn: the SLH-DSA signatures here are made without it.
struct NoRandomness;

impl rand_core::RngCore for NoRandomness {
    fn next_u32(&mut self) -> u32 {
        unreachable!("a deterministic signature draws nothing")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("a deterministic signature draws nothing")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        unreachable!("a deterministic signature draws nothing")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        unreachable!("a deterministic signature draws nothing")
    }
}
impl rand_core::CryptoRng for NoRandomness {}

/// A device of the seed of 32 bytes each `n`, signing under the signers' root over `keys` made
/// from `salt`.
fn by_device(n: u8, salt: u8, keys: &[Key], c: &Covered) -> Signed {
    let mut keys = keys.to_vec();
    keys.sort();
    let k = key(n);
    let path = signers_path(&[salt; 32], &keys, &k).expect("the key is among them");
    let blind = signer_blind(&[salt; 32], &k);
    let signature = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).sign(&c.signed_message()).to_bytes().to_vec();
    Signed { signer: Signer::Device { key: k, blind, path }, signature }
}

/// The phrase's authority, signing under the key it kept, with the values beside its leaf's path
/// under the commitment over `before`.
fn by_kept(p: &Phrase, before: &[[u8; 32]], c: &Covered) -> Signed {
    use fips205::slh_dsa_sha2_256s as slh;
    use fips205::traits::{KeyGen as _, Signer as _};
    let a = p.authority();
    let path = commitment_path(before, &a.leaf()).expect("committed before");
    let m = c.signed_message();
    let part = |i: usize| -> [u8; 32] { p.kept_slh_dsa_seeds[32 * i..32 * (i + 1)].try_into().unwrap() };
    let (_, sk) = slh::KG::keygen_from_seed(&part(0), &part(1), &part(2));
    let slh_dsa = sk.try_sign_with_rng(&mut NoRandomness, &m, &[], false).expect("signs");
    let ed = ed25519_dalek::SigningKey::from_bytes(&p.kept_ed25519_seed).sign(&m).to_bytes();
    Signed {
        signer: Signer::Authority { kind: AUTHORITY_PHRASE, shown: a.shown.clone(), kept: Kept::Key(p.kept.clone()), path },
        signature: [ed.as_slice(), &slh_dsa].concat(),
    }
}

/// The phrase's authority beside a device, under the key it shows, with its kept key's digest.
fn by_shown(p: &Phrase, before: &[[u8; 32]], c: &Covered) -> Signed {
    let a = p.authority();
    let path = commitment_path(before, &a.leaf()).expect("committed before");
    let signature = ed25519_dalek::SigningKey::from_bytes(&p.shown_seed).sign(&c.signed_message()).to_bytes().to_vec();
    Signed { signer: Signer::Authority { kind: AUTHORITY_PHRASE, shown: a.shown, kept: Kept::Digest(a.kept_digest), path }, signature }
}

fn with(e: &Event, signatures: Vec<Signed>) -> Event {
    Event { signatures, ..e.clone() }
}

fn leaves(a: &[Authority]) -> Vec<[u8; 32]> {
    a.iter().map(Authority::leaf).collect()
}

/// The three groups carried beside the digest of an event's bytes: the signatures, the
/// authorities and the devices, each as its bytes.
fn groups(b: &[u8]) -> [Vec<u8>; 3] {
    let mut at = COVERED_LEN;
    let len = |at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    let start = at;
    let n = b[at];
    at += 1;
    for _ in 0..n {
        at += 1;
        at += 4 + len(at);
        at += 4 + len(at);
    }
    let signatures = b[start..at].to_vec();
    let start = at;
    let n = b[at];
    at += 1;
    for _ in 0..n {
        at += 1;
        at += 4 + len(at);
        at += 32;
    }
    [signatures, b[start..at].to_vec(), b[at..].to_vec()]
}

/// What a holder answers on an event.
#[derive(Clone, Copy)]
enum Answer {
    Valid,
    Behind,
    Refused,
    /// The bytes are not form 1.
    NoEvent,
}

impl Answer {
    fn word(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Behind => "behind",
            Self::Refused => "refused",
            Self::NoEvent => "no-event",
        }
    }
}

/// Every signed entry, in the file's order.
pub(super) fn made() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let hex_of = |k: &str, v: &[u8]| (k.to_string(), hex::encode(v));
    let word = |k: &str, w: &str| (k.to_string(), w.to_string());
    let put_event = |out: &mut Vec<(String, String)>, name: &str, bytes: &[u8], after: &str, answer: Answer| {
        out.push(hex_of(&format!("{name}.event"), bytes));
        out.push(word(&format!("{name}.after"), after));
        out.push(word(&format!("{name}.answer"), answer.word()));
    };

    let phrase = Phrase::make(&ENTROPY, 0);
    let rung_1 = Phrase::make(&ENTROPY, 1);
    let c: std::collections::BTreeMap<&str, Event> = chain().into_iter().collect();
    let inception_leaves = leaves(&c["inception"].authorities);
    let added_leaves = leaves(&c["adds_authorities"].authorities);
    let (k31, k32, k33, k34) = (key(0x31), key(0x32), key(0x33), key(0x34));

    // ── The chain, signed ────────────────────────────────────────────────────
    let inception = with(&c["inception"], vec![by_device(0x31, 0x5a, std::slice::from_ref(&k31), &c["inception"].covered)]);
    let adds = with(&c["adds_authorities"], vec![by_device(0x31, 0x5a, std::slice::from_ref(&k31), &c["adds_authorities"].covered)]);
    let admitted = with(&c["device_admitted"], vec![by_device(0x31, 0x5a, std::slice::from_ref(&k31), &c["device_admitted"].covered)]);
    let pair = [k31.clone(), k32.clone()];
    let count = with(&c["count"], vec![by_device(0x31, 0x5b, &pair, &c["count"].covered)]);
    let withdrawn = with(
        &c["device_withdrawn"],
        vec![by_device(0x31, 0x5b, &pair, &c["device_withdrawn"].covered), by_device(0x32, 0x5b, &pair, &c["device_withdrawn"].covered)],
    );
    let alone_c = &c["recovery_rotation_alone"].covered;
    let alone = with(&c["recovery_rotation_alone"], vec![by_kept(&phrase, &added_leaves, alone_c)]);
    let beside_c = &c["recovery_rotation_beside_a_device"].covered;
    let beside = with(
        &c["recovery_rotation_beside_a_device"],
        vec![by_kept(&phrase, &added_leaves, beside_c), by_device(0x32, 0x5c, std::slice::from_ref(&k32), beside_c)],
    );
    let rotated = [k33.clone(), k34.clone()];
    let form = with(
        &c["form"],
        vec![by_device(0x33, 0x5d, &rotated, &c["form"].covered), by_shown(&rung_1, &leaves(std::slice::from_ref(&rung_1.authority())), &c["form"].covered)],
    );
    let signed = [
        ("inception", &inception, "none"),
        ("adds_authorities", &adds, "signed.inception"),
        ("device_admitted", &admitted, "signed.adds_authorities"),
        ("count", &count, "signed.device_admitted"),
        ("device_withdrawn", &withdrawn, "signed.count"),
        ("recovery_rotation_alone", &alone, "signed.device_withdrawn"),
        ("recovery_rotation_beside_a_device", &beside, "signed.device_withdrawn"),
        ("form", &form, "signed.recovery_rotation_alone"),
    ];
    for (name, e, after) in signed {
        put_event(&mut out, &format!("signed.{name}"), &e.encode().unwrap(), after, Answer::Valid);
    }

    // A signer in way 1, and an authority in way 2 beside a device: each copy, and the groups
    // carried beside the digest.
    for (name, e) in [("signed.device_admitted", &admitted), ("signed.form", &form)] {
        out.push(hex_of(&format!("{name}.roots_alone"), &e.root_alone().encode().unwrap()));
        let [s, a, d] = groups(&e.encode().unwrap());
        out.push(hex_of(&format!("{name}.carried.signatures"), &s));
        out.push(hex_of(&format!("{name}.carried.authorities"), &a));
        out.push(hex_of(&format!("{name}.carried.devices"), &d));
    }

    // ── What is carried, stepped over or counting for nothing ────────────────
    let mut stepped = count.clone();
    stepped.signatures.push(Signed { signer: Signer::NotKnown { way: 3, bytes: vec![0x99; 77] }, signature: vec![0x98; 5] });
    put_event(&mut out, "way_not_known_stepped_over", &stepped.encode().unwrap(), "signed.device_admitted", Answer::Valid);

    let mut five = by_device(0x32, 0x5b, &pair, &c["count"].covered);
    let Signer::Device { path, .. } = &mut five.signer else { unreachable!() };
    path.pop();
    let mut short = count.clone();
    short.signatures.push(five.clone());
    put_event(&mut out, "path_of_five_beside_one_that_checks", &short.encode().unwrap(), "signed.device_admitted", Answer::Valid);
    put_event(&mut out, "path_of_five_alone", &with(&count, vec![five]).encode().unwrap(), "signed.device_admitted", Answer::Refused);

    let mut no_key = count.clone();
    no_key.signatures.push(by_device(0x35, 0x5b, &[k31.clone(), key(0x35)], &c["count"].covered));
    put_event(&mut out, "a_signer_the_log_does_not_name", &no_key.encode().unwrap(), "signed.device_admitted", Answer::Valid);
    put_event(&mut out, "one_device_signing_twice", &with(&withdrawn, vec![withdrawn.signatures[0].clone(), withdrawn.signatures[0].clone()]).encode().unwrap(), "signed.count", Answer::Refused);
    put_event(&mut out, "fewer_devices_than_the_kind_needs", &with(&withdrawn, vec![withdrawn.signatures[1].clone()]).encode().unwrap(), "signed.count", Answer::Refused);
    let rung_0_shown = by_shown(&phrase, &added_leaves, &c["device_withdrawn"].covered);
    put_event(&mut out, "one_device_and_a_committed_authority", &with(&withdrawn, vec![withdrawn.signatures[1].clone(), rung_0_shown.clone()]).encode().unwrap(), "signed.count", Answer::Valid);
    put_event(&mut out, "a_committed_authority_and_no_device", &with(&withdrawn, vec![rung_0_shown]).encode().unwrap(), "signed.count", Answer::Refused);

    // ── Bytes that are no event ──────────────────────────────────────────────
    let mut kept_on_count = count.clone();
    kept_on_count.covered.kind = Kind::NotKnown(0x40);
    // The kept key with a signature of its length's first 64 bytes: the bytes are no event
    // before any signature is read.
    let mut kept_signer = by_shown(&phrase, &added_leaves, alone_c);
    let Signer::Authority { kept, .. } = &mut kept_signer.signer else { unreachable!() };
    *kept = Kept::Key(phrase.kept.clone());
    kept_on_count.signatures.push(kept_signer);
    let mut b = kept_on_count.encode().unwrap();
    b[72] = 8;
    put_event(&mut out, "kept_key_on_a_count_event", &b, "signed.device_admitted", Answer::NoEvent);
    put_event(&mut out, "bytes_after_the_devices", &[count.encode().unwrap(), vec![0]].concat(), "signed.device_admitted", Answer::NoEvent);
    let adds_bytes = adds.encode().unwrap();
    let [s, a, d] = groups(&adds_bytes);
    let one = |i: usize| -> Vec<u8> {
        let x = &adds.authorities[i];
        [vec![x.kind], (x.shown.len() as u32).to_be_bytes().to_vec(), x.shown.clone(), x.kept_digest.to_vec()].concat()
    };
    let reordered = [vec![3u8], one(1), one(0), one(2)].concat();
    let twice = [vec![3u8], one(0), one(0), one(2)].concat();
    assert_eq!(a, [vec![3u8], one(0), one(1), one(2)].concat());
    let cov = &adds_bytes[..COVERED_LEN];
    put_event(&mut out, "authorities_out_of_order", &[cov, &s, &reordered, &d].concat(), "signed.inception", Answer::NoEvent);
    put_event(&mut out, "authorities_twice", &[cov, &s, &twice, &d].concat(), "signed.inception", Answer::NoEvent);
    // The rotation unsigned: its keys are no event before any signature is read.
    let alone_bytes = c["recovery_rotation_alone"].encode().unwrap();
    let [s, a, d] = groups(&alone_bytes);
    let tail = 1 + 4 + 32;
    let (k_a, k_b) = (d[d.len() - 2 * tail..d.len() - tail].to_vec(), d[d.len() - tail..].to_vec());
    let head = &d[..d.len() - 2 * tail];
    let cov = &alone_bytes[..COVERED_LEN];
    put_event(&mut out, "keys_out_of_order", &[cov, &s, &a, head, &k_b, &k_a].concat(), "signed.device_withdrawn", Answer::NoEvent);
    put_event(&mut out, "keys_twice", &[cov, &s, &a, head, &k_a, &k_a].concat(), "signed.device_withdrawn", Answer::NoEvent);
    let mut made_on_count = count.encode().unwrap();
    made_on_count[206] = 1;
    put_event(&mut out, "a_value_for_how_it_was_made_on_a_count_event", &made_on_count, "signed.device_admitted", Answer::NoEvent);
    for (name, counts) in [("counts_zero", [0u8, 0, 0]), ("counts_three", [3, 3, 3])] {
        let mut b = count.encode().unwrap();
        b[105..108].copy_from_slice(&counts);
        put_event(&mut out, name, &b, "signed.device_admitted", Answer::NoEvent);
    }

    // ── Inceptions ───────────────────────────────────────────────────────────
    let inception_of = |authorities: Vec<Authority>| {
        let mut e = c["inception"].clone();
        e.covered.commitment = commit(&authorities);
        e.authorities = authorities;
        let s = by_device(0x31, 0x5a, std::slice::from_ref(&k31), &e.covered);
        with(&e, vec![s])
    };
    let two = by_leaf(vec![phrase.authority(), Phrase::make(&ENTROPY, 2).authority()]);
    put_event(&mut out, "inception_of_two_authorities", &inception_of(two).encode().unwrap(), "none", Answer::Valid);
    put_event(&mut out, "inception_of_255_authorities", &inception_of(authorities(255)).encode().unwrap(), "none", Answer::Valid);
    let unknown = inception_of(by_leaf(vec![phrase.authority(), not_known()]));
    put_event(&mut out, "inception_of_an_authority_of_a_kind_not_known", &unknown.encode().unwrap(), "none", Answer::Valid);
    // No commitment is empty: 32 zero bytes are made by no leaves.
    let empty = |authorities: Vec<Authority>| {
        let mut e = c["inception"].clone();
        e.covered.commitment = [0; 32];
        e.authorities = authorities;
        let s = by_device(0x31, 0x5a, std::slice::from_ref(&k31), &e.covered);
        with(&e, vec![s])
    };
    let zeroes = empty(vec![phrase.authority()]).encode().unwrap();
    put_event(&mut out, "empty_commitment_beside_an_authority", &zeroes, "none", Answer::Refused);
    // With none carried, the bytes are no event: an inception carries what its commitment holds.
    let [s, _, d] = groups(&zeroes);
    put_event(&mut out, "empty_commitment_with_no_authority", &[&zeroes[..COVERED_LEN], &s, &[0u8][..], &d].concat(), "none", Answer::NoEvent);

    // ── Recovery rotations ───────────────────────────────────────────────────
    let mut makes_no_leaf = alone.clone();
    let Signer::Authority { kept, .. } = &mut makes_no_leaf.signatures[0].signer else { unreachable!() };
    *kept = Kept::Key(rung_1.kept.clone());
    put_event(&mut out, "rotation_whose_kept_key_makes_no_leaf", &makes_no_leaf.encode().unwrap(), "signed.device_withdrawn", Answer::Refused);

    let mut own = c["recovery_rotation_alone"].clone();
    own.authorities = by_leaf(vec![phrase.authority(), rung_1.authority()]);
    own.covered.commitment = commit(&own.authorities);
    let own_c = own.covered.clone();
    let own = with(&own, vec![by_kept(&phrase, &added_leaves, &own_c)]);
    put_event(&mut out, "rotation_that_commits_its_own_leaf", &own.encode().unwrap(), "signed.device_withdrawn", Answer::Refused);

    let mut drops = c["adds_authorities"].clone();
    drops.authorities = by_leaf(vec![not_known(), keeps_none()]);
    drops.covered.commitment = commit(&drops.authorities);
    let drops_c = drops.covered.clone();
    let drops = with(&drops, vec![by_device(0x31, 0x5a, std::slice::from_ref(&k31), &drops_c)]);
    put_event(&mut out, "event_that_drops_a_leaf", &drops.encode().unwrap(), "signed.inception", Answer::Refused);

    put_event(&mut out, "rotation_beside_a_device_without_its_signature", &with(&beside, vec![beside.signatures[0].clone()]).encode().unwrap(), "signed.device_withdrawn", Answer::Refused);
    put_event(
        &mut out,
        "rotation_alone_with_a_device_beside",
        &with(&alone, vec![alone.signatures[0].clone(), by_device(0x32, 0x5c, std::slice::from_ref(&k32), alone_c)]).encode().unwrap(),
        "signed.device_withdrawn",
        Answer::Valid,
    );
    for (name, v) in [("rotation_that_says_255", 255u8), ("rotation_that_says_a_value_not_known", 0x80)] {
        let mut e = c["recovery_rotation_alone"].clone();
        e.covered.made = Made::NotKnown(v);
        let ec = e.covered.clone();
        put_event(&mut out, name, &with(&e, vec![by_kept(&phrase, &added_leaves, &ec)]).encode().unwrap(), "signed.device_withdrawn", Answer::Behind);
    }
    for (name, at) in [("pair_whose_ed25519_half_fails", 0usize), ("pair_whose_slh_dsa_half_fails", 64 + 5_000)] {
        let mut e = alone.clone();
        e.signatures[0].signature[at] ^= 0x80;
        put_event(&mut out, name, &e.encode().unwrap(), "signed.device_withdrawn", Answer::Refused);
    }

    // Under an authority of a kind not known that the event before commits, its kept key making
    // that leaf: held behind.
    let (devices, root) = whole(0x5e, Change::Admitted, vec![k33.clone(), k34.clone()]);
    let na = not_known();
    let under_not_known = Event {
        covered: Covered {
            identity: inception.digest(),
            seq: 2,
            prev: adds.digest(),
            kind: Kind::RecoveryRotation,
            signers_root: signers_root(&[0x5e; 32], &rotated).unwrap(),
            counts: Counts::TWO,
            commitment: commit(std::slice::from_ref(&rung_1.authority())),
            device_root: Some(root),
            authority_leaf: Some(na.leaf()),
            made: Made::Alone,
            form_after: FORM,
        },
        signatures: vec![Signed {
            signer: Signer::Authority {
                kind: na.kind,
                shown: na.shown.clone(),
                kept: Kept::Key(vec![0x80; 80]),
                path: commitment_path(&added_leaves, &na.leaf()).unwrap(),
            },
            signature: vec![0x81; 100],
        }],
        authorities: vec![rung_1.authority()],
        devices,
    };
    put_event(&mut out, "rotation_under_an_authority_of_a_kind_not_known", &under_not_known.encode().unwrap(), "signed.adds_authorities", Answer::Behind);

    // ── Kinds not known and form events ──────────────────────────────────────
    let unknown_kind = |signers: &[u8]| {
        let mut e = c["count"].clone();
        e.covered.kind = Kind::NotKnown(0x40);
        let ec = e.covered.clone();
        with(&e, signers.iter().map(|&n| by_device(n, 0x5b, &pair, &ec)).collect())
    };
    put_event(&mut out, "kind_not_known_with_enough_signers", &unknown_kind(&[0x31]).encode().unwrap(), "signed.device_admitted", Answer::Behind);
    let mut after_count = c["device_withdrawn"].clone();
    after_count.covered.kind = Kind::NotKnown(0x40);
    after_count.covered.device_root = None;
    after_count.covered.signers_root = c["count"].covered.signers_root;
    after_count.devices = Devices::RootAlone;
    let ac = after_count.covered.clone();
    put_event(&mut out, "kind_not_known_with_too_few_signers", &with(&after_count, vec![by_device(0x31, 0x5b, &pair, &ac)]).encode().unwrap(), "signed.count", Answer::Refused);
    put_event(
        &mut out,
        "kind_not_known_with_enough_signers_after_counts_of_two",
        &with(&after_count, vec![by_device(0x31, 0x5b, &pair, &ac), by_device(0x32, 0x5b, &pair, &ac)]).encode().unwrap(),
        "signed.count",
        Answer::Behind,
    );

    // An event that needs as many signers as the form event, over the same event: a device event
    // admitting key_38, under the first salt from 61..61 that makes its digest the lower, so that
    // the digest is not what stands the form event over it.
    let device_after = (0x61..=0xff)
        .map(|salt: u8| {
            let mut e = c["form"].clone();
            let keys = [k33.clone(), k34.clone(), key(0x38)];
            let (devices, root) = whole(salt, Change::Admitted, vec![key(0x38)]);
            e.covered = Covered {
                kind: Kind::Device,
                signers_root: signers_root(&[salt; 32], &keys).unwrap(),
                device_root: Some(root),
                form_after: FORM,
                ..e.covered
            };
            e.devices = devices;
            let ec = e.covered.clone();
            with(&e, vec![by_device(0x33, 0x5d, &rotated, &ec), by_device(0x34, 0x5d, &rotated, &ec)])
        })
        .find(|e| e.digest() < form.digest())
        .expect("a salt that makes the lower digest");
    put_event(&mut out, "device_event_after_the_rotation", &device_after.encode().unwrap(), "signed.recovery_rotation_alone", Answer::Valid);
    let mut lower = c["form"].clone();
    lower.covered.form_after = FORM;
    let lc = lower.covered.clone();
    let lower = with(&lower, vec![by_device(0x33, 0x5d, &rotated, &lc), by_device(0x34, 0x5d, &rotated, &lc)]);
    put_event(&mut out, "form_event_that_names_no_higher_form", &lower.encode().unwrap(), "signed.recovery_rotation_alone", Answer::Refused);

    // ── Chains to settle ─────────────────────────────────────────────────────
    // A rotation under the phrase the inception commits, made alone, straight after it.
    let (devices, root) = whole(0x5f, Change::Admitted, vec![key(0x36)]);
    let early = Event {
        covered: Covered {
            identity: inception.digest(),
            seq: 1,
            prev: inception.digest(),
            kind: Kind::RecoveryRotation,
            signers_root: signers_root(&[0x5f; 32], &[key(0x36)]).unwrap(),
            counts: Counts::TWO,
            commitment: commit(std::slice::from_ref(&rung_1.authority())),
            device_root: Some(root),
            authority_leaf: Some(phrase.authority().leaf()),
            made: Made::Alone,
            form_after: FORM,
        },
        signatures: vec![],
        authorities: vec![rung_1.authority()],
        devices,
    };
    let ec = early.covered.clone();
    let early = with(&early, vec![by_kept(&phrase, &inception_leaves, &ec)]);
    put_event(&mut out, "rotation_straight_after_the_inception", &early.encode().unwrap(), "signed.inception", Answer::Valid);

    // Another phrase's authority, added after the inception, and a rotation under it made
    // beside a device.
    let other = Phrase::make(&[0x08; 32], 0);
    let mut add_other = c["adds_authorities"].clone();
    add_other.authorities = by_leaf(vec![phrase.authority(), other.authority()]);
    add_other.covered.commitment = commit(&add_other.authorities);
    let aoc = add_other.covered.clone();
    let add_other = with(&add_other, vec![by_device(0x31, 0x5a, std::slice::from_ref(&k31), &aoc)]);
    put_event(&mut out, "adds_another_phrase", &add_other.encode().unwrap(), "signed.inception", Answer::Valid);
    let (devices, root) = whole(0x60, Change::Admitted, vec![key(0x37)]);
    let mut under_other = early.clone();
    under_other.covered = Covered {
        seq: 2,
        prev: add_other.digest(),
        signers_root: signers_root(&[0x60; 32], &[key(0x37)]).unwrap(),
        device_root: Some(root),
        authority_leaf: Some(other.authority().leaf()),
        made: Made::BesideDevice,
        ..early.covered.clone()
    };
    under_other.devices = devices;
    let uc = under_other.covered.clone();
    let under_other = with(
        &under_other,
        vec![by_kept(&other, &leaves(&add_other.authorities), &uc), by_device(0x31, 0x5a, std::slice::from_ref(&k31), &uc)],
    );
    put_event(&mut out, "rotation_under_an_authority_added_after_the_parting", &under_other.encode().unwrap(), "adds_another_phrase", Answer::Valid);

    for (case, first, second, answer) in [
        ("a_rotation_that_counts_against_one_that_does_not", "rotation_under_an_authority_added_after_the_parting", "rotation_straight_after_the_inception", "second"),
        ("two_rotations_that_count", "rotation_straight_after_the_inception", "signed.recovery_rotation_alone", "neither"),
        ("a_rotation_made_alone_against_one_made_beside_a_device", "signed.recovery_rotation_alone", "signed.recovery_rotation_beside_a_device", "neither"),
        ("a_rotation_that_says_255_against_one_made_alone", "rotation_that_says_255", "signed.recovery_rotation_alone", "neither"),
        ("a_rotation_that_says_a_value_not_known_against_one_made_alone", "rotation_that_says_a_value_not_known", "signed.recovery_rotation_alone", "neither"),
        ("a_form_event_against_an_equal_event", "signed.form", "device_event_after_the_rotation", "first"),
        ("a_kind_not_known_against_a_count_event", "kind_not_known_with_enough_signers", "signed.count", {
            let k = unknown_kind(&[0x31]).digest();
            if k < count.digest() { "first" } else { "second" }
        }),
        ("a_chain_that_extends_another", "signed.device_withdrawn", "signed.device_admitted", "first"),
    ] {
        out.push(word(&format!("settle.{case}.first"), first));
        out.push(word(&format!("settle.{case}.second"), second));
        out.push(word(&format!("settle.{case}.answer"), answer));
    }

    out.push(hex_of("identifier.known", &Identifier::of_inception(inception.digest()).to_bytes()));
    let mut other_form = Identifier::of_inception(inception.digest()).to_bytes();
    other_form[0] = 2;
    out.push(hex_of("identifier.form_not_known", &other_form));
    out
}

fn word_of(name: &str) -> String {
    entries().into_iter().find(|(k, _)| k == name).unwrap_or_else(|| panic!("no entry {name}")).1
}

/// Every event the file answers on is read as bytes alike: one answered `no-event` is refused as
/// form 1, and every other is read, written back as read, and has one digest whatever it carries
/// of its devices.
#[test]
fn every_answered_event_is_read_as_its_answer_says() {
    let mut n = 0;
    for (k, answer) in entries().into_iter().filter(|(k, _)| k.ends_with(".answer") && !k.starts_with("settle.")) {
        let name = k.trim_end_matches(".answer");
        let bytes = vector(&format!("{name}.event"));
        let read = Event::decode(&bytes);
        if answer == "no-event" {
            assert!(read.is_err(), "{name}: read");
        } else {
            let e = read.unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(e.encode().unwrap(), bytes, "{name}");
            assert_eq!(e.root_alone().digest(), e.digest(), "{name}");
            assert!(["valid", "behind", "refused"].contains(&answer.as_str()), "{name}: {answer}");
        }
        let after = word_of(&format!("{name}.after"));
        assert!(after == "none" || entries().iter().any(|(k, _)| *k == format!("{after}.event")), "{name}: after {after}");
        n += 1;
    }
    assert_eq!(n, 48);
}

/// The groups carried beside the digest, listed, are the whole copy's bytes after the 208; the
/// copy with the roots alone carries the same signatures and authorities and the byte 0.
#[test]
fn the_carried_groups_listed_are_the_copy() {
    for name in ["signed.device_admitted", "signed.form"] {
        let whole = vector(&format!("{name}.event"));
        let listed = [
            vector(&format!("{name}.carried.signatures")),
            vector(&format!("{name}.carried.authorities")),
            vector(&format!("{name}.carried.devices")),
        ]
        .concat();
        assert_eq!(whole[COVERED_LEN..], listed[..], "{name}");
        let alone = vector(&format!("{name}.roots_alone"));
        let [s, a, _] = groups(&whole);
        assert_eq!(alone, [&whole[..COVERED_LEN], &s, &a, &[0u8][..]].concat(), "{name}");
    }
    let form = Event::decode(&vector("signed.form.event")).unwrap();
    assert_eq!(form.signatures.iter().map(|s| s.signer.way()).collect::<Vec<_>>(), [WAY_DEVICE, WAY_AUTHORITY]);
    let rot = Event::decode(&vector("signed.recovery_rotation_alone.event")).unwrap();
    assert!(matches!(&rot.signatures[0].signer, Signer::Authority { kept: Kept::Key(k), .. } if k.len() == 96));
    assert_eq!(rot.signatures[0].signature.len(), 29_856);
}

/// An identifier whose first byte names a form not known is unequal to one alike but for that
/// byte.
#[test]
fn the_identifier_vectors_are_unequal_but_for_their_first_byte() {
    let known = Identifier::from_bytes(&vector("identifier.known").try_into().unwrap());
    let other = Identifier::from_bytes(&vector("identifier.form_not_known").try_into().unwrap());
    assert_eq!(known.known(), Some(v32("inception.digest")));
    assert_eq!(other.known(), None);
    assert_ne!(known, other);
    assert_eq!(known.to_bytes()[1..], other.to_bytes()[1..]);
}
