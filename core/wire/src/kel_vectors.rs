// SPDX-License-Identifier: AGPL-3.0-or-later
//! The log's form 1 held to its committed golden encodings, `vectors/kel-event-v1.txt`: each kind
//! of event as its 208 covered bytes with the list of its fields beside them and its digest, each
//! root from its leaves, a phrase to its three keys and its leaf, and the leaves of authorities of
//! a kind not known and of a kind that keeps no key. Every entry is made here again and compared
//! with the file, and every way bytes can fail to be the form is refused.

use crate::kel::form1::*;
use sha2::{Digest as _, Sha256};

const VECTORS: &str = include_str!("../vectors/kel-event-v1.txt");

/// Whether an entry's value is a word, not hex: what a holder answers, the event an entry
/// follows, and the chains a settling weighs.
fn is_word(name: &str) -> bool {
    [".answer", ".after", ".first", ".second"].iter().any(|end| name.ends_with(end))
}

/// Every entry as written: its name and its value.
fn entries() -> Vec<(String, String)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once(" = ").expect("a vector line is `name = value`");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn vectors() -> Vec<(String, Vec<u8>)> {
    entries()
        .into_iter()
        .filter(|(k, _)| !is_word(k))
        .map(|(k, v)| {
            let b = hex::decode(&v).unwrap_or_else(|_| panic!("{k} is not hex"));
            (k, b)
        })
        .collect()
}

fn vector(name: &str) -> Vec<u8> {
    vectors()
        .into_iter()
        .find(|(k, _)| k == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
        .1
}

fn v32(name: &str) -> [u8; 32] {
    vector(name).try_into().unwrap_or_else(|_| panic!("{name} is not 32 bytes"))
}

/// The fields of the covered bytes, in the paper's order, with their lengths.
const FIELDS: [(&str, usize); 15] = [
    ("identity", 32),
    ("sequence", 8),
    ("previous", 32),
    ("kind", 1),
    ("signers_root", 32),
    ("count_device", 1),
    ("count_authorities", 1),
    ("count_count", 1),
    ("commitment", 32),
    ("device_root_present", 1),
    ("device_root", 32),
    ("authority_leaf_present", 1),
    ("authority_leaf", 32),
    ("made", 1),
    ("form_after", 1),
];

/// Every event the file holds, by name, with its kind's number.
const EVENTS: [(&str, u8); 8] = [
    ("inception", 1),
    ("adds_authorities", 5),
    ("device_admitted", 7),
    ("count", 8),
    ("device_withdrawn", 7),
    ("recovery_rotation_alone", 3),
    ("recovery_rotation_beside_a_device", 3),
    ("form", 9),
];

// ── What is made: every entry of the file, from fixed inputs ─────────────────

/// The Ed25519 key of the seed of 32 bytes each `n`.
fn ed25519(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn key(n: u8) -> Key {
    Key::ed25519(ed25519(&[n; 32]))
}

/// What a phrase makes at a rung: the 32 bytes, the three seeds, and the three keys.
struct Phrase {
    seed: [u8; 32],
    shown_seed: [u8; 32],
    kept_ed25519_seed: [u8; 32],
    kept_slh_dsa_seeds: [u8; 96],
    shown: [u8; 32],
    kept: Vec<u8>,
}

impl Phrase {
    fn make(entropy: &[u8; 32], rung: u32) -> Self {
        use fips205::slh_dsa_sha2_256s as slh;
        use fips205::traits::{KeyGen as _, SerDes as _};
        let words = bip39::Mnemonic::from_entropy(entropy).expect("256 bits");
        assert_eq!(words.word_count(), 24);
        let seed: [u8; 32] = words.to_seed("")[..32].try_into().unwrap();
        let hk = hkdf::Hkdf::<Sha256>::new(None, &seed);
        let info = |label: &[u8]| [label, &[AUTHORITY_PHRASE], &rung.to_be_bytes()].concat();
        let mut shown_seed = [0u8; 32];
        hk.expand(&info(b"kotton-phrase-shown"), &mut shown_seed).unwrap();
        let mut kept_ed25519_seed = [0u8; 32];
        hk.expand(&info(b"kotton-phrase-kept-ed25519"), &mut kept_ed25519_seed).unwrap();
        let mut kept_slh_dsa_seeds = [0u8; 96];
        hk.expand(&info(b"kotton-phrase-kept-slh-dsa"), &mut kept_slh_dsa_seeds).unwrap();
        let part = |i: usize| -> [u8; 32] { kept_slh_dsa_seeds[32 * i..32 * (i + 1)].try_into().unwrap() };
        let (pk, _) = slh::KG::keygen_from_seed(&part(0), &part(1), &part(2));
        let kept = [ed25519(&kept_ed25519_seed).as_slice(), &pk.into_bytes()].concat();
        Self { seed, shown_seed, kept_ed25519_seed, kept_slh_dsa_seeds, shown: ed25519(&shown_seed), kept }
    }

    fn authority(&self) -> Authority {
        Authority::phrase(self.shown, Authority::kept_digest_of(AUTHORITY_PHRASE, &self.kept))
    }
}

const ENTROPY: [u8; 32] = [0x07; 32];

fn not_known() -> Authority {
    Authority { kind: 0xc8, shown: vec![0x48; 48], kept_digest: Authority::kept_digest_of(0xc8, &[0x80; 80]) }
}

fn keeps_none() -> Authority {
    Authority { kind: 0x0b, shown: vec![0x0b; 32], kept_digest: [0; 32] }
}

fn by_leaf(mut a: Vec<Authority>) -> Vec<Authority> {
    a.sort_by_key(Authority::leaf);
    a
}

fn commit(a: &[Authority]) -> [u8; 32] {
    commitment(&a.iter().map(Authority::leaf).collect::<Vec<_>>()).unwrap()
}

fn whole(salt: u8, change: Change, mut keys: Vec<Key>) -> (Devices, [u8; 32]) {
    keys.sort();
    let root = device_root(&[salt; 32], change, &keys).unwrap();
    (Devices::Whole(Whole { salt: [salt; 32], change, keys }), root)
}

/// The chain the file holds: an inception on key_31 committing the phrase's authority; an
/// addition of an authority of a kind not known and one that keeps no key; key_32 admitted; the
/// counts raised to two; key_31 withdrawn; a recovery rotation under the phrase onto key_33 and
/// key_34, committing the phrase's next rung, made alone and, over the same event, beside a
/// device; and a form event after the first.
fn chain() -> Vec<(&'static str, Event)> {
    let phrase = Phrase::make(&ENTROPY, 0).authority();
    let next = Phrase::make(&ENTROPY, 1).authority();
    let inception = Event::inception([0x5a; 32], key(0x31), phrase.shown.clone().try_into().unwrap(), phrase.kept_digest);
    let identity = inception.digest();
    let after = |prev: &Event, kind: Kind| Covered {
        identity,
        seq: prev.covered.seq + 1,
        prev: prev.digest(),
        kind,
        device_root: None,
        authority_leaf: None,
        made: Made::Alone,
        ..prev.covered.clone()
    };

    let authorities = by_leaf(vec![phrase.clone(), not_known(), keeps_none()]);
    let adds = Event {
        covered: Covered { commitment: commit(&authorities), ..after(&inception, Kind::AddsAuthorities) },
        signatures: vec![],
        authorities,
        devices: Devices::RootAlone,
    };

    let (devices, root) = whole(0x5b, Change::Admitted, vec![key(0x32)]);
    let admitted = Event {
        covered: Covered {
            signers_root: signers_root(&[0x5b; 32], &[key(0x31), key(0x32)]).unwrap(),
            device_root: Some(root),
            ..after(&adds, Kind::Device)
        },
        signatures: vec![],
        authorities: vec![],
        devices,
    };

    let count = Event {
        covered: Covered { counts: Counts::TWO, ..after(&admitted, Kind::Count) },
        signatures: vec![],
        authorities: vec![],
        devices: Devices::RootAlone,
    };

    let (devices, root) = whole(0x5c, Change::Withdrawn, vec![key(0x31)]);
    let withdrawn = Event {
        covered: Covered {
            signers_root: signers_root(&[0x5c; 32], &[key(0x32)]).unwrap(),
            device_root: Some(root),
            ..after(&count, Kind::Device)
        },
        signatures: vec![],
        authorities: vec![],
        devices,
    };

    let (devices, root) = whole(0x5d, Change::Admitted, vec![key(0x33), key(0x34)]);
    let alone = Event {
        covered: Covered {
            signers_root: signers_root(&[0x5d; 32], &[key(0x33), key(0x34)]).unwrap(),
            commitment: commit(std::slice::from_ref(&next)),
            device_root: Some(root),
            authority_leaf: Some(phrase.leaf()),
            ..after(&withdrawn, Kind::RecoveryRotation)
        },
        signatures: vec![],
        authorities: vec![next],
        devices,
    };
    let beside = Event { covered: Covered { made: Made::BesideDevice, ..alone.covered.clone() }, ..alone.clone() };

    let form = Event {
        covered: Covered { form_after: 2, ..after(&alone, Kind::Form) },
        signatures: vec![],
        authorities: vec![],
        devices: Devices::RootAlone,
    };

    vec![
        ("inception", inception),
        ("adds_authorities", adds),
        ("device_admitted", admitted),
        ("count", count),
        ("device_withdrawn", withdrawn),
        ("recovery_rotation_alone", alone),
        ("recovery_rotation_beside_a_device", beside),
        ("form", form),
    ]
}

/// The pairs of a root's rows, each row made from the last: the values in order, two at a time,
/// the lower first under `node`, a last value carried up. Made here apart from the form's own
/// code, so a change to either is seen.
fn rows(first: Vec<[u8; 32]>, node: &[u8]) -> Vec<Vec<[u8; 32]>> {
    let mut out = vec![first];
    while out.last().unwrap().len() > 1 {
        let row = out.last().unwrap();
        let mut next = Vec::new();
        let mut i = 0;
        while i < row.len() {
            if i + 1 < row.len() {
                let (lo, hi) = (row[i].min(row[i + 1]), row[i].max(row[i + 1]));
                next.push(Sha256::new().chain_update(node).chain_update(lo).chain_update(hi).finalize().into());
            } else {
                next.push(row[i]);
            }
            i += 2;
        }
        out.push(next);
    }
    out
}

fn cat(values: &[[u8; 32]]) -> String {
    values.iter().map(hex::encode).collect()
}

/// Everything the file holds, made here, in the file's order.
fn made() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut put = |k: &str, v: &[u8]| {
        assert!(!is_word(k), "{k} is a word's name");
        out.push((k.to_string(), hex::encode(v)))
    };
    for n in 0x31..=0x34u8 {
        put(&format!("key_{n:x}"), &key(n).bytes);
    }

    for (rung, name) in [(0u32, "phrase"), (1, "phrase_rung_1")] {
        let p = Phrase::make(&ENTROPY, rung);
        let a = p.authority();
        if rung == 0 {
            put("phrase.entropy", &ENTROPY);
            put("phrase.seed", &p.seed);
        }
        put(&format!("{name}.shown_seed"), &p.shown_seed);
        put(&format!("{name}.kept_ed25519_seed"), &p.kept_ed25519_seed);
        put(&format!("{name}.kept_slh_dsa_seeds"), &p.kept_slh_dsa_seeds);
        put(&format!("{name}.shown"), &p.shown);
        put(&format!("{name}.kept"), &p.kept);
        put(&format!("{name}.kept_digest"), &a.kept_digest);
        put(&format!("{name}.leaf"), &a.leaf());
    }

    for (name, a) in [("authority_not_known", not_known()), ("authority_keeps_none", keeps_none())] {
        put(&format!("{name}.kind"), &[a.kind]);
        put(&format!("{name}.shown"), &a.shown);
        put(&format!("{name}.kept_digest"), &a.kept_digest);
        put(&format!("{name}.leaf"), &a.leaf());
    }

    // One leaf: the device root of key_32 admitted under the salt 5b..5b.
    let k = key(0x32);
    put("root_one_leaf.salt", &[0x5b; 32]);
    put("root_one_leaf.key", &k.bytes);
    put("root_one_leaf.blind", &device_blind(&[0x5b; 32], Change::Admitted, &k));
    put("root_one_leaf.leaf", &device_leaf(&[0x5b; 32], Change::Admitted, &k));
    put("root_one_leaf.root", &device_root(&[0x5b; 32], Change::Admitted, &[k]).unwrap());

    // An odd row: the commitment over three authorities.
    let mut leaves: Vec<[u8; 32]> =
        [Phrase::make(&ENTROPY, 0).authority(), not_known(), keeps_none()].iter().map(Authority::leaf).collect();
    leaves.sort();
    let r = rows(leaves.clone(), b"kotton-authority-node");
    put("root_odd_row.leaves", &hex::decode(cat(&leaves)).unwrap());
    put("root_odd_row.row_1", &hex::decode(cat(&r[1])).unwrap());
    put("root_odd_row.root", &commitment(&leaves).unwrap());

    // A filled row: the signers' root over key_31 and key_32 under the salt 5b..5b.
    let salt = [0x5b; 32];
    let keys = [key(0x31), key(0x32)];
    let fillers: Vec<[u8; 32]> = (1..=62u8).map(|i| signer_filler(&salt, i)).collect();
    put("root_filled_row.salt", &salt);
    put("root_filled_row.leaves", &hex::decode(cat(&keys.iter().map(|k| signer_leaf(&salt, k)).collect::<Vec<_>>())).unwrap());
    put("root_filled_row.fillers", &hex::decode(cat(&fillers)).unwrap());
    put("root_filled_row.row_0", &hex::decode(cat(&signers_first_row(&salt, &keys).unwrap())).unwrap());
    put("root_filled_row.root", &signers_root(&salt, &keys).unwrap());

    for (name, event) in chain() {
        let c = event.covered.encode();
        put(&format!("{name}.covered"), &c);
        let mut at = 0;
        for (field, len) in FIELDS {
            put(&format!("{name}.field.{field}"), &c[at..at + len]);
            at += len;
        }
        put(&format!("{name}.digest"), &event.digest());
        put(&format!("{name}.event"), &event.encode().unwrap());
    }

    // The count event with unequal counts, one, two and one: refused.
    let (_, count) = chain().into_iter().find(|(n, _)| *n == "count").unwrap();
    let mut c = count.covered.encode();
    c[105..108].copy_from_slice(&[1, 2, 1]);
    let e = [c.as_slice(), &count.encode().unwrap()[COVERED_LEN..]].concat();
    put("counts_unequal.covered", &c);
    put("counts_unequal.event", &e);
    out.extend(signed::made());
    out
}

/// Every entry of the file is what is made here, in the file's order, and nothing else is in it.
#[test]
fn the_vectors_file_is_what_is_made() {
    let made = made();
    let held = entries();
    if held != made {
        let printed: String = made.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
        panic!("kel-event-v1.txt differs from what is made:\n{printed}");
    }
}

// ── The covered bytes and the digest ──────────────────────────────────────────

/// Each event is its 208 bytes, and they are its fields, listed beside it, in the paper's order;
/// read back, each field is where the paper puts it, and the whole copy carries the same bytes
/// first.
#[test]
fn each_kind_of_event_is_its_208_bytes_in_the_order_the_paper_gives() {
    for (name, number) in EVENTS {
        let covered = vector(&format!("{name}.covered"));
        assert_eq!(covered.len(), COVERED_LEN, "{name}");
        let listed: Vec<u8> = FIELDS.iter().flat_map(|(f, len)| {
            let v = vector(&format!("{name}.field.{f}"));
            assert_eq!(v.len(), *len, "{name}: {f}");
            v
        }).collect();
        assert_eq!(listed, covered, "{name}: the fields in the paper's order are the covered bytes");
        let c = Covered::decode(&covered).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(c.encode().to_vec(), covered, "{name}: written as read");
        let field = |f: &str| vector(&format!("{name}.field.{f}"));
        assert_eq!(field("kind"), [number], "{name}");
        assert_eq!(c.kind.number(), number, "{name}");
        assert_eq!(field("identity"), c.identity, "{name}");
        assert_eq!(field("sequence"), c.seq.to_be_bytes(), "{name}");
        assert_eq!(field("previous"), c.prev, "{name}");
        assert_eq!(field("signers_root"), c.signers_root, "{name}");
        assert_eq!(
            [field("count_device"), field("count_authorities"), field("count_count")].concat(),
            [c.counts.device, c.counts.authorities, c.counts.count],
            "{name}"
        );
        assert_eq!(field("commitment"), c.commitment, "{name}");
        assert_eq!(field("device_root_present"), [u8::from(c.device_root.is_some())], "{name}");
        assert_eq!(field("device_root"), c.device_root.unwrap_or_default(), "{name}");
        assert_eq!(field("authority_leaf_present"), [u8::from(c.authority_leaf.is_some())], "{name}");
        assert_eq!(field("authority_leaf"), c.authority_leaf.unwrap_or_default(), "{name}");
        assert_eq!(field("made"), [c.made.byte()], "{name}");
        assert_eq!(field("form_after"), [c.form_after], "{name}");

        let bytes = vector(&format!("{name}.event"));
        let event = Event::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&bytes[..COVERED_LEN], &covered[..], "{name}");
        assert_eq!(event.covered, c, "{name}");
        assert_eq!(event.encode().unwrap(), bytes, "{name}: written as read");
        let alone = event.root_alone();
        assert_eq!(Event::decode(&alone.encode().unwrap()).unwrap(), alone, "{name}: the root alone");
        assert_eq!(alone.digest(), event.digest(), "{name}: one digest whatever is carried");
    }
    assert_eq!(Kind::from_number(9), Kind::Form);
    assert_eq!(vector("form.field.form_after"), [2]);
    assert_eq!(vector("recovery_rotation_beside_a_device.field.made"), [1]);
    assert_eq!(vector("recovery_rotation_alone.field.authority_leaf"), vector("phrase.leaf"));
}

/// The digest is SHA-256 over the 19 bytes of the tag, a zero byte and the 208, which are 228;
/// the identifier is the inception's, and every later event carries its 32 bytes.
#[test]
fn the_digest_is_over_the_tag_a_zero_byte_and_the_208() {
    assert_eq!(SIGNED_LEN, 228);
    for (name, _) in EVENTS {
        let covered = vector(&format!("{name}.covered"));
        let c = Covered::decode(&covered).unwrap();
        let signed = c.signed_message();
        assert_eq!(&signed[..20], b"kotton-kel-event-v1\0", "{name}");
        assert_eq!(&signed[20..], &covered[..], "{name}");
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"kotton-kel-event-v1")
            .chain_update([0])
            .chain_update(&covered)
            .finalize()
            .into();
        assert_eq!(digest.to_vec(), vector(&format!("{name}.digest")), "{name}");
        assert_eq!(c.digest(), digest, "{name}");
        let bare: [u8; 32] = Sha256::digest(&covered).into();
        assert_ne!(bare, digest, "{name}: the digest is not over the bare 208");
    }
    let identifier = Identifier::of_inception(v32("inception.digest"));
    assert_eq!(identifier.to_bytes()[0], 1);
    assert_eq!(identifier.known(), Some(v32("inception.digest")));
    for (name, _) in EVENTS.iter().skip(1) {
        assert_eq!(v32(&format!("{name}.field.identity")), identifier.known().unwrap(), "{name}");
    }
    let mut chain = EVENTS.iter().filter(|(n, _)| *n != "recovery_rotation_beside_a_device");
    let mut prev = v32(&format!("{}.digest", chain.next().unwrap().0));
    for (name, _) in chain {
        assert_eq!(v32(&format!("{name}.field.previous")), prev, "{name}");
        prev = v32(&format!("{name}.digest"));
    }
}

fn set(b: &[u8], at: usize, v: u8) -> Vec<u8> {
    let mut b = b.to_vec();
    b[at] = v;
    b
}

/// A byte past the end, one short, a presence byte that is not 0 or 1, or other bytes in a place
/// that is not there, is no event; so is a place there where the kind has none.
#[test]
fn a_byte_past_the_end_one_short_or_a_value_in_an_absent_place_is_no_event() {
    let inc = vector("inception.covered");
    let count = vector("count.covered");
    let rot = vector("recovery_rotation_alone.covered");
    let cases: Vec<(&str, Vec<u8>, FormError)> = vec![
        ("a byte past the end", [inc.clone(), vec![0]].concat(), FormError::Trailing),
        ("one short", inc[..COVERED_LEN - 1].to_vec(), FormError::Short),
        ("none", vec![], FormError::Short),
        ("a device root's presence byte 2", set(&inc, 140, 2), FormError::Presence),
        ("a leaf's presence byte 2", set(&rot, 173, 2), FormError::Presence),
        ("a byte in an absent device root", set(&count, 141, 1), FormError::Presence),
        ("a byte at the end of an absent device root", set(&count, 172, 0xff), FormError::Presence),
        ("a byte in an absent leaf", set(&inc, 174, 1), FormError::Presence),
        ("a byte at the end of an absent leaf", set(&count, 205, 1), FormError::Presence),
        ("a device root on a count event", set(&count, 140, 1), FormError::PresenceForKind),
        ("a leaf on an inception", set(&inc, 173, 1), FormError::PresenceForKind),
        ("no device root on an inception", { let mut b = set(&inc, 140, 0); b[141..173].fill(0); b }, FormError::PresenceForKind),
        ("no leaf on a recovery rotation", { let mut b = set(&rot, 173, 0); b[174..206].fill(0); b }, FormError::PresenceForKind),
        ("an inception with a sequence number", set(&inc, 39, 1), FormError::Inception),
        ("another event with sequence zero", { let mut b = count.clone(); b[32..40].fill(0); b }, FormError::Inception),
        ("another event with the inception's zeros", { let mut b = count.clone(); b[0..32].fill(0); b }, FormError::Inception),
    ];
    let mut wrong = Vec::new();
    for (what, bytes, expected) in cases {
        let got = Covered::decode(&bytes);
        if got.as_ref().err() != Some(&expected) {
            wrong.push(format!("{what}: {:?}, expected {expected:?}", got.map(|_| "read")));
        }
    }
    for (name, _) in EVENTS {
        let bytes = vector(&format!("{name}.event"));
        if Event::decode(&[bytes.clone(), vec![0]].concat()) != Err(FormError::Trailing) {
            wrong.push(format!("{name}: a byte past the end of the copy"));
        }
        for len in 0..bytes.len() {
            let got = Event::decode(&bytes[..len]);
            if got.as_ref().err() != Some(&FormError::Short) {
                wrong.push(format!("{name} cut to {len}: {:?}", got.map(|_| "read")));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The byte that says how a rotation was made holds zero on every other kind, and any other
/// value there is no event.
#[test]
fn a_value_for_how_it_was_made_on_any_other_kind_is_no_event() {
    for (name, number) in EVENTS.iter().filter(|(_, n)| *n != 3) {
        let covered = vector(&format!("{name}.covered"));
        assert_eq!(covered[206], 0, "{name}");
        for v in [1, 2, 0x7f, 255] {
            assert_eq!(Covered::decode(&set(&covered, 206, v)), Err(FormError::Made), "{name} ({number}) saying {v}");
            let event = set(&vector(&format!("{name}.event")), 206, v);
            assert_eq!(Event::decode(&event), Err(FormError::Made), "{name} ({number}) saying {v}");
        }
    }
    let count = vector("count.covered");
    for n in [2, 4, 6, 10, 255] {
        assert_eq!(Covered::decode(&set(&set(&count, 72, n), 206, 1)), Err(FormError::Made), "kind {n}");
    }
}

/// A rotation that says 255, or a value this version does not know, decodes and keeps the value
/// as it was read; the two it knows are read as themselves.
#[test]
fn a_rotation_that_says_255_or_a_value_not_known_decodes_and_keeps_it() {
    for name in ["recovery_rotation_alone", "recovery_rotation_beside_a_device"] {
        let event = vector(&format!("{name}.event"));
        for v in [2u8, 3, 0x80, 254, 255] {
            let bytes = set(&event, 206, v);
            let read = Event::decode(&bytes).unwrap_or_else(|e| panic!("{name} saying {v}: {e}"));
            assert_eq!(read.covered.made, Made::NotKnown(v), "{name}");
            assert_eq!(read.encode().unwrap(), bytes, "{name} saying {v}: kept as read");
            assert_ne!(read.digest(), Event::decode(&event).unwrap().digest(), "{name}: the value is covered");
        }
    }
    let alone = Covered::decode(&vector("recovery_rotation_alone.covered")).unwrap();
    assert_eq!(alone.made, Made::Alone);
    let beside = Covered::decode(&vector("recovery_rotation_beside_a_device.covered")).unwrap();
    assert_eq!(beside.made, Made::BesideDevice);
    assert_eq!(Made::from_byte(255), Made::NotKnown(255));
}

/// An identifier is one byte and 32, compared whole: one whose first byte names a form not
/// known is no identifier this version knows, and equals no other.
#[test]
fn an_identifier_with_a_first_byte_not_known_equals_no_other() {
    let digest = v32("inception.digest");
    let known = Identifier::of_inception(digest);
    assert_eq!(known.to_bytes().len(), 33);
    let mut bytes = known.to_bytes();
    assert_eq!(Identifier::from_bytes(&bytes), known);
    for first in [0u8, 2, 9, 255] {
        bytes[0] = first;
        let other = Identifier::from_bytes(&bytes);
        assert_eq!(other.known(), None, "first byte {first}");
        assert_ne!(other, known, "first byte {first}: alike but for that byte");
        assert_eq!(other.to_bytes(), bytes, "first byte {first}: carried as read");
    }
    let mut near = known.to_bytes();
    near[32] ^= 1;
    assert_ne!(Identifier::from_bytes(&near), known);
}

// ── Roots and leaves ──────────────────────────────────────────────────────────

/// Each root is made from its leaves: one leaf alone is its root; an odd row carries its last
/// value up; a signers' root's first row is its leaves and its fillers, always 64.
#[test]
fn each_root_is_made_from_its_leaves() {
    // One leaf.
    let salt = v32("root_one_leaf.salt");
    let k = Key::ed25519(v32("root_one_leaf.key"));
    let blind = v32("root_one_leaf.blind");
    let mac = {
        use hmac::Mac as _;
        let mut m = hmac::Hmac::<Sha256>::new_from_slice(&salt).unwrap();
        m.update(b"kotton-device-blind");
        m.update(&[1, 1]);
        m.update(&k.bytes);
        <[u8; 32]>::from(m.finalize().into_bytes())
    };
    assert_eq!(mac, blind);
    assert_eq!(device_blind(&salt, Change::Admitted, &k), blind);
    let leaf: [u8; 32] = Sha256::new()
        .chain_update(b"kotton-device-leaf")
        .chain_update([1, 1])
        .chain_update(&k.bytes)
        .chain_update(blind)
        .finalize()
        .into();
    assert_eq!(leaf, v32("root_one_leaf.leaf"));
    assert_eq!(device_root(&salt, Change::Admitted, std::slice::from_ref(&k)).unwrap(), leaf, "one leaf alone is the root");
    assert_eq!(v32("root_one_leaf.root"), leaf);
    assert_eq!(v32("device_admitted.field.device_root"), leaf);
    assert_eq!(commitment(&[leaf]).unwrap(), leaf);

    // An odd row.
    let leaves: Vec<[u8; 32]> = vector("root_odd_row.leaves").chunks(32).map(|c| c.try_into().unwrap()).collect();
    assert_eq!(leaves.len(), 3);
    assert!(leaves.windows(2).all(|w| w[0] < w[1]), "sorted once");
    let r = rows(leaves.clone(), b"kotton-authority-node");
    assert_eq!(r[1].len(), 2);
    assert_eq!(r[1][1], leaves[2], "the last value is carried up");
    assert_eq!(cat(&r[1]), hex::encode(vector("root_odd_row.row_1")));
    assert_eq!(r[2][0], v32("root_odd_row.root"));
    let mut shuffled = leaves.clone();
    shuffled.reverse();
    assert_eq!(commitment(&shuffled).unwrap(), v32("root_odd_row.root"), "made from the leaves in any order");
    assert_eq!(v32("adds_authorities.field.commitment"), v32("root_odd_row.root"));

    // A filled row.
    let salt = v32("root_filled_row.salt");
    let keys = [key(0x31), key(0x32)];
    let fillers: Vec<[u8; 32]> = vector("root_filled_row.fillers").chunks(32).map(|c| c.try_into().unwrap()).collect();
    assert_eq!(fillers.len(), 62, "64 less two");
    for (i, f) in fillers.iter().enumerate() {
        use hmac::Mac as _;
        let mut m = hmac::Hmac::<Sha256>::new_from_slice(&salt).unwrap();
        m.update(b"kotton-signer-fill");
        m.update(&[u8::try_from(i + 1).unwrap()]);
        assert_eq!(<[u8; 32]>::from(m.finalize().into_bytes()), *f, "filler {}", i + 1);
    }
    let signer_leaves: Vec<[u8; 32]> = vector("root_filled_row.leaves").chunks(32).map(|c| c.try_into().unwrap()).collect();
    for (k, l) in keys.iter().zip(&signer_leaves) {
        assert_eq!(signer_leaf(&salt, k), *l);
        assert_ne!(device_leaf(&salt, Change::Admitted, k), *l, "a signer's leaf is not a device's");
    }
    let mut row: Vec<[u8; 32]> = signer_leaves.iter().chain(&fillers).copied().collect();
    row.sort();
    assert_eq!(cat(&row), hex::encode(vector("root_filled_row.row_0")));
    let r = rows(row, b"kotton-signer-node");
    assert_eq!(r.len(), 7, "64 values, then six rows: a path is six values");
    assert_eq!(r[6][0], v32("root_filled_row.root"));
    assert_eq!(signers_root(&salt, &keys).unwrap(), v32("root_filled_row.root"));
    assert_eq!(v32("root_filled_row.root"), v32("device_admitted.field.signers_root"));
    assert_eq!(signers_first_row(&salt, &[]).unwrap().len(), 64);
    let many: Vec<Key> = (0..64u8).map(|i| Key { kind: KEY_ED25519, bytes: vec![i; 32] }).collect();
    assert_eq!(signers_first_row(&salt, &many).unwrap().len(), 64, "no filler at 64");
    let too_many: Vec<Key> = (0..65u8).map(|i| Key { kind: KEY_ED25519, bytes: vec![i; 32] }).collect();
    assert_eq!(signers_root(&salt, &too_many), Err(RootError::TooMany));
    assert_eq!(device_root(&salt, Change::Admitted, &[k.clone(), k]), Err(RootError::Alike));
}

/// No commitment is empty, nor made over two leaves alike.
#[test]
fn an_empty_commitment_is_refused() {
    assert_eq!(commitment(&[]), Err(RootError::Empty));
    let leaf = v32("phrase.leaf");
    assert_eq!(commitment(&[leaf, leaf]), Err(RootError::Alike));
    assert_eq!(device_root(&[0x5a; 32], Change::Admitted, &[]), Err(RootError::Empty));
    let mut inc = Event::decode(&vector("inception.event")).unwrap();
    inc.authorities.clear();
    assert_eq!(inc.encode(), Err(FormError::Authorities));
    let mut bytes = vector("adds_authorities.event");
    // The authorities' count follows the signatures' count, which is zero.
    assert_eq!(bytes[COVERED_LEN], 0);
    assert_eq!(bytes[COVERED_LEN + 1], 3);
    bytes.truncate(COVERED_LEN + 1);
    bytes.extend_from_slice(&[0, 0]);
    assert_eq!(Event::decode(&bytes), Err(FormError::Authorities));
    // The file's: 32 zero bytes beside an authority are read, and made by none carried; with none
    // carried they are no event.
    let zeroes = Event::decode(&vector("empty_commitment_beside_an_authority.event")).unwrap();
    assert_eq!(zeroes.covered.commitment, [0; 32]);
    assert!(zeroes.committed_authorities().is_none());
    assert_eq!(Event::decode(&vector("empty_commitment_with_no_authority.event")), Err(FormError::Authorities));
}

fn authorities(n: usize) -> Vec<Authority> {
    by_leaf(
        (0..n)
            .map(|i| {
                let mut shown = [0u8; 32];
                shown[..8].copy_from_slice(&(i as u64).to_be_bytes());
                Authority::phrase(shown, Authority::kept_digest_of(AUTHORITY_PHRASE, &shown))
            })
            .collect(),
    )
}

/// An inception commits at least one authority and at most 255: two and 255 are written and read
/// back; 256 and none are refused. The constructor a device is offered writes one, of kind 1.
#[test]
fn an_inception_commits_two_authorities_and_255_and_256_is_refused() {
    let inception = Event::decode(&vector("inception.event")).unwrap();
    let phrase = Phrase::make(&ENTROPY, 0);
    let made = Event::inception(
        [0x5a; 32],
        key(0x31),
        phrase.shown,
        Authority::kept_digest_of(AUTHORITY_PHRASE, &phrase.kept),
    );
    assert_eq!(made, inception, "the constructor writes the inception the file holds");
    assert_eq!(made.authorities.len(), 1);
    assert_eq!(made.authorities[0].kind, AUTHORITY_PHRASE);
    assert_eq!(made.covered.counts, Counts::ONE);

    for n in [2, 255] {
        let a = authorities(n);
        let mut e = inception.clone();
        e.covered.commitment = commit(&a);
        e.authorities = a;
        let bytes = e.encode().unwrap_or_else(|err| panic!("{n}: {err}"));
        assert_eq!(Event::decode(&bytes).unwrap(), e, "{n}");
    }
    let a = authorities(256);
    assert_eq!(commitment(&a.iter().map(Authority::leaf).collect::<Vec<_>>()), Err(RootError::TooMany));
    let mut e = inception.clone();
    e.authorities = a;
    assert_eq!(e.encode(), Err(FormError::Bounds));
    let mut e = inception;
    e.authorities.clear();
    assert_eq!(e.encode(), Err(FormError::Authorities));
}

/// A leaf of a kind not known is made from the bytes carried: the kind's byte, the shown key in
/// the length it came with and the 32 bytes after it; the four bytes of the length are not in it.
#[test]
fn a_leaf_of_a_kind_not_known_is_made_from_the_bytes_carried() {
    let kind = vector("authority_not_known.kind")[0];
    let shown = vector("authority_not_known.shown");
    let kept = v32("authority_not_known.kept_digest");
    assert_eq!(shown.len(), 48, "a length no kind here gives");
    let leaf: [u8; 32] = Sha256::new()
        .chain_update(b"kotton-authority-leaf")
        .chain_update([kind])
        .chain_update(&shown)
        .chain_update(kept)
        .finalize()
        .into();
    assert_eq!(leaf, v32("authority_not_known.leaf"));
    let adds = Event::decode(&vector("adds_authorities.event")).unwrap();
    let carried = adds.authorities.iter().find(|a| a.kind == kind).expect("carried");
    assert_eq!((carried.shown.clone(), carried.kept_digest), (shown, kept));
    assert_eq!(carried.leaf(), leaf);
    assert!(adds.authorities.iter().any(|a| a.leaf() == v32("phrase.leaf")));
}

/// A kind that keeps no key has 32 zero bytes where the kept key's digest is, in the leaf as in
/// what is carried.
#[test]
fn a_leaf_of_a_kind_that_keeps_no_key_holds_zeros() {
    let kind = vector("authority_keeps_none.kind")[0];
    let shown = vector("authority_keeps_none.shown");
    assert_eq!(vector("authority_keeps_none.kept_digest"), [0; 32]);
    let leaf: [u8; 32] = Sha256::new()
        .chain_update(b"kotton-authority-leaf")
        .chain_update([kind])
        .chain_update(&shown)
        .chain_update([0; 32])
        .finalize()
        .into();
    assert_eq!(leaf, v32("authority_keeps_none.leaf"));
    let adds = Event::decode(&vector("adds_authorities.event")).unwrap();
    let carried = adds.authorities.iter().find(|a| a.kind == kind).expect("carried");
    assert!(carried.keeps_no_key());
    assert_eq!(carried.leaf(), leaf);
    assert!(!Phrase::make(&ENTROPY, 0).authority().keeps_no_key());
}

/// A phrase makes its three keys and its leaf by its kind's rule, at each rung.
#[test]
fn a_phrase_makes_its_three_keys_and_its_leaf() {
    let words = bip39::Mnemonic::from_entropy(&vector("phrase.entropy")).unwrap();
    assert_eq!(words.word_count(), 24);
    assert_eq!(words.to_seed("")[..32], vector("phrase.seed")[..]);
    for (rung, name) in [(0, "phrase"), (1, "phrase_rung_1")] {
        let p = Phrase::make(&ENTROPY, rung);
        assert_eq!(p.seed.to_vec(), vector("phrase.seed"));
        assert_eq!(p.shown_seed.to_vec(), vector(&format!("{name}.shown_seed")), "{name}");
        assert_eq!(p.kept_ed25519_seed.to_vec(), vector(&format!("{name}.kept_ed25519_seed")), "{name}");
        assert_eq!(p.kept_slh_dsa_seeds.to_vec(), vector(&format!("{name}.kept_slh_dsa_seeds")), "{name}");
        assert_eq!(p.shown.to_vec(), vector(&format!("{name}.shown")), "{name}");
        assert_eq!(p.kept.len(), 96, "{name}: 32 bytes and then 64");
        assert_eq!(p.kept, vector(&format!("{name}.kept")), "{name}");
        assert_eq!(&p.kept[..32], &ed25519(&p.kept_ed25519_seed), "{name}");
        let digest = Authority::kept_digest_of(AUTHORITY_PHRASE, &p.kept);
        let by_hand: [u8; 32] =
            Sha256::new().chain_update(b"kotton-authority-kept").chain_update([1]).chain_update(&p.kept).finalize().into();
        assert_eq!(digest, by_hand, "{name}");
        assert_eq!(digest.to_vec(), vector(&format!("{name}.kept_digest")), "{name}");
        assert_eq!(p.authority().leaf().to_vec(), vector(&format!("{name}.leaf")), "{name}");
    }
    assert_ne!(vector("phrase.shown"), vector("phrase_rung_1.shown"), "each rung its own keys");
    assert_eq!(vector("inception.field.commitment"), vector("phrase.leaf"), "the inception commits the phrase");
    assert_eq!(vector("recovery_rotation_alone.field.commitment"), vector("phrase_rung_1.leaf"));
}

// ── What is carried beside the digest ─────────────────────────────────────────

fn device_signer(n: u8) -> Signed {
    Signed {
        signer: Signer::Device { key: Key::ed25519([n; 32]), blind: [0xb1; 32], path: vec![[0xa1; 32]; MAX_SIGNER_PATH] },
        signature: vec![n; 64],
    }
}

fn pair_signer(n: u8) -> Signed {
    Signed {
        signer: Signer::Authority {
            kind: AUTHORITY_PHRASE,
            shown: vec![n; 32],
            kept: Kept::Key(vec![n; 96]),
            path: vec![[0xa2; 32]; MAX_AUTHORITY_PATH],
        },
        signature: vec![n; 29_856],
    }
}

/// A key and a signature are each carried with one byte for its kind or its way and four bytes
/// of length, most significant first; a length is never in a leaf.
#[test]
fn a_key_and_a_signature_are_each_carried_with_four_bytes_of_length() {
    let mut e = Event::decode(&vector("count.event")).unwrap();
    e.signatures = vec![device_signer(0x41)];
    let b = e.encode().unwrap();
    let mut at = COVERED_LEN;
    assert_eq!(b[at], 1, "one signature");
    at += 1;
    assert_eq!(b[at], WAY_DEVICE, "the way its signer is shown");
    at += 1;
    let body = 1 + 4 + 32 + 32 + 1 + 32 * MAX_SIGNER_PATH;
    assert_eq!(b[at..at + 4], u32::try_from(body).unwrap().to_be_bytes(), "what shows the signer, with its length");
    at += 4;
    assert_eq!(b[at], KEY_ED25519, "the key's kind");
    assert_eq!(b[at + 1..at + 5], [0, 0, 0, 32], "the key's length");
    assert_eq!(b[at + 5..at + 37], [0x41; 32]);
    at += body;
    assert_eq!(b[at..at + 4], [0, 0, 0, 64], "the signature's length");
    assert_eq!(b[at + 4..at + 68], [0x41; 64]);
    assert_eq!(Event::decode(&b).unwrap(), e);

    // A device key of a kind not known, in a length no kind here gives, is kept in that length.
    let mut d = Event::decode(&vector("device_admitted.event")).unwrap();
    let odd = Key { kind: 0xee, bytes: vec![0x33; 300] };
    let Devices::Whole(w) = &mut d.devices else { panic!("whole") };
    w.keys = vec![odd.clone()];
    let b = d.encode().unwrap();
    let tail = &b[b.len() - 305..];
    assert_eq!(tail[0], 0xee);
    assert_eq!(tail[1..5], [0, 0, 1, 0x2c], "300, most significant first");
    let read = Event::decode(&b).unwrap();
    assert!(matches!(&read.devices, Devices::Whole(w) if w.keys == [odd.clone()]));
    assert_ne!(device_leaf(&[1; 32], Change::Admitted, &odd), device_leaf(&[1; 32], Change::Admitted, &Key { kind: 0xee, bytes: vec![0x33; 299] }));
}

/// A pair's two signatures are one signature of the eight; eight of the largest kind, each beside
/// its kept key and the longest path, fit an event; a ninth is refused.
#[test]
fn a_pairs_two_signatures_are_one_of_the_eight() {
    let mut e = Event::decode(&vector("recovery_rotation_beside_a_device.event")).unwrap();
    e.signatures = vec![pair_signer(0x51), device_signer(0x52)];
    let read = Event::decode(&e.encode().unwrap()).unwrap();
    assert_eq!(read.signatures.len(), 2, "the pair's two are one");
    assert_eq!(read.signatures[0].signature.len(), 29_856);
    assert_eq!(read, e);

    e.signatures = (0..8).map(pair_signer).collect();
    let bytes = e.encode().expect("eight of the largest fit");
    assert!(bytes.len() <= MAX_EVENT_LEN, "{}", bytes.len());
    assert_eq!(Event::decode(&bytes).unwrap().signatures.len(), 8);

    e.signatures.push(device_signer(9));
    assert_eq!(e.encode(), Err(FormError::Bounds));
}

/// Each count is one or two and the three are one number; zero, three and unequal counts are
/// refused, on an inception as on any event.
#[test]
fn counts_of_zero_of_three_and_unequal_are_refused() {
    let unequal = vector("counts_unequal.covered");
    assert_eq!(unequal[105..108], [1, 2, 1]);
    assert_eq!(unequal[..105], vector("count.covered")[..105]);
    assert_eq!(Covered::decode(&unequal), Err(FormError::Counts), "the vector of unequal counts");
    assert_eq!(Event::decode(&vector("counts_unequal.event")), Err(FormError::Counts), "the vector of unequal counts");
    for (name, _) in EVENTS {
        let covered = vector(&format!("{name}.covered"));
        let event = vector(&format!("{name}.event"));
        for counts in [[0, 0, 0], [3, 3, 3], [1, 2, 1], [2, 1, 2], [1, 1, 2], [2, 2, 0], [255, 255, 255]] {
            let mut c = covered.clone();
            c[105..108].copy_from_slice(&counts);
            assert_eq!(Covered::decode(&c), Err(FormError::Counts), "{name}: {counts:?}");
            let mut e = event.clone();
            e[105..108].copy_from_slice(&counts);
            assert_eq!(Event::decode(&e), Err(FormError::Counts), "{name}: {counts:?}");
        }
        for counts in [[1, 1, 1], [2, 2, 2]] {
            let mut c = covered.clone();
            c[105..108].copy_from_slice(&counts);
            assert!(Covered::decode(&c).is_ok(), "{name}: {counts:?}");
        }
    }
}

/// A copy that says more than the form's bounds is refused: a ninth signature, a sixty-fifth
/// key, a seventh value beside a signer's path or a ninth beside an authority's, more than
/// 262,144 bytes in all, or a length past the end.
#[test]
fn a_copy_that_says_more_than_the_bounds_is_refused() {
    let base = vector("recovery_rotation_alone.event");
    let admitted = vector("device_admitted.event");
    let with = |signers: Vec<Signed>| {
        let mut e = Event::decode(&base).unwrap();
        e.signatures = signers;
        e
    };
    // A ninth signature, said in the count byte.
    let mut b = with((0..8).map(device_signer).collect()).encode().unwrap();
    b[COVERED_LEN] = 9;
    assert_eq!(Event::decode(&b), Err(FormError::Bounds), "nine signatures");
    // A sixty-fifth key, said in the count byte.
    let at = admitted.len() - (1 + 4 + 32) - 1;
    assert_eq!(admitted[at], 1, "one key");
    assert_eq!(Event::decode(&set(&admitted, at, 65)), Err(FormError::Bounds), "65 keys");
    let mut e = Event::decode(&admitted).unwrap();
    let Devices::Whole(w) = &mut e.devices else { panic!("whole") };
    w.keys = (0..65u8).map(|i| Key::ed25519([i; 32])).collect();
    assert_eq!(e.encode(), Err(FormError::Bounds), "65 keys written");
    // A seventh value beside a signer's path.
    let b = with(vec![device_signer(1)]).encode().unwrap();
    let path_at = COVERED_LEN + 1 + 1 + 4 + 1 + 4 + 32 + 32;
    assert_eq!(b[path_at], 6);
    assert_eq!(Event::decode(&set(&b, path_at, 7)), Err(FormError::Bounds), "seven beside a signer's path");
    let mut long = device_signer(1);
    let Signer::Device { path, .. } = &mut long.signer else { unreachable!() };
    path.push([0; 32]);
    assert_eq!(with(vec![long]).encode(), Err(FormError::Bounds));
    // A ninth value beside an authority's.
    let mut long = pair_signer(1);
    let Signer::Authority { path, .. } = &mut long.signer else { unreachable!() };
    path.push([0; 32]);
    assert_eq!(with(vec![long]).encode(), Err(FormError::Bounds), "nine beside an authority's path");
    let b = with(vec![pair_signer(1)]).encode().unwrap();
    let path_at = COVERED_LEN + 1 + 1 + 4 + 1 + 4 + 32 + 1 + 4 + 96;
    assert_eq!(b[path_at], 8);
    assert_eq!(Event::decode(&set(&b, path_at, 9)), Err(FormError::Bounds));
    // More than 262,144 bytes in all.
    let big = with(vec![Signed { signer: Signer::NotKnown { way: 0x77, bytes: vec![] }, signature: vec![0; MAX_EVENT_LEN] }]);
    assert_eq!(big.encode(), Err(FormError::Bounds));
    let fits = with(vec![Signed {
        signer: Signer::NotKnown { way: 0x77, bytes: vec![] },
        signature: vec![0; MAX_EVENT_LEN - base.len() - 9],
    }]);
    let b = fits.encode().unwrap();
    assert_eq!(b.len(), MAX_EVENT_LEN);
    assert_eq!(Event::decode(&b).unwrap(), fits);
    assert_eq!(Event::decode(&[b, vec![0]].concat()), Err(FormError::Bounds), "one byte more");
    // A length that says more than follows.
    let mut b = with(vec![device_signer(1)]).encode().unwrap();
    b[COVERED_LEN + 2..COVERED_LEN + 6].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Event::decode(&b), Err(FormError::Short));
}

/// A kind of event, of key or of authority, or a way of showing a signer, that this version does
/// not know decodes, keeps its bytes and its length, and is never read as another.
#[test]
fn a_number_not_known_decodes_keeps_its_bytes_and_is_read_as_no_other() {
    let count = vector("count.event");
    for n in [0u8, 2, 4, 6, 10, 0x80, 255] {
        let b = set(&count, 72, n);
        let e = Event::decode(&b).unwrap_or_else(|err| panic!("kind {n}: {err}"));
        assert_eq!(e.covered.kind, Kind::NotKnown(n));
        assert_eq!(e.encode().unwrap(), b, "kind {n}");
        assert!(!e.covered.kind.names_devices() && !e.covered.kind.sets_commitment());
    }
    for n in [1u8, 3, 5, 7, 8, 9] {
        assert!(!matches!(Kind::from_number(n), Kind::NotKnown(_)), "{n}");
    }
    let mut e = Event::decode(&count).unwrap();
    e.signatures = vec![Signed { signer: Signer::NotKnown { way: 3, bytes: vec![0x99; 77] }, signature: vec![0x98; 5] }];
    let b = e.encode().unwrap();
    let read = Event::decode(&b).unwrap();
    assert_eq!(read, e);
    assert!(matches!(&read.signatures[0].signer, Signer::NotKnown { way: 3, bytes } if bytes.len() == 77));
    e.signatures = vec![Signed { signer: Signer::NotKnown { way: WAY_DEVICE, bytes: vec![] }, signature: vec![] }];
    assert_eq!(e.encode(), Err(FormError::Way), "a known way is not carried as one not known");
    let adds = Event::decode(&vector("adds_authorities.event")).unwrap();
    assert!(adds.authorities.iter().any(|a| a.kind == 0xc8 && a.shown.len() == 48));

    // A kind not known decodes whether or not it carries authorities, in ascending order of leaf.
    for n in [0u8, 2, 10, 255] {
        let mut e = Event::decode(&count).unwrap();
        e.covered.kind = Kind::NotKnown(n);
        for carried in [authorities(1), adds.authorities.clone(), authorities(255)] {
            e.authorities = carried;
            let b = e.encode().unwrap_or_else(|err| panic!("kind {n}: {err}"));
            assert_eq!(Event::decode(&b).unwrap(), e, "kind {n}");
        }
        e.authorities = adds.authorities.iter().rev().cloned().collect();
        assert_eq!(e.encode(), Err(FormError::Order), "kind {n}: the ascending rule is kept");
    }
}

/// A kept key is carried beside a recovery rotation's signature, or an event of a kind not
/// known, and on no other kind: written or read, it is no event there.
#[test]
fn a_kept_key_is_carried_on_a_recovery_rotation_and_on_no_other_known_kind() {
    let with_kept = |name: &str| {
        let mut e = Event::decode(&vector(&format!("{name}.event"))).unwrap();
        e.signatures = vec![pair_signer(0x61), device_signer(0x62)];
        e
    };
    for name in ["recovery_rotation_alone", "recovery_rotation_beside_a_device"] {
        let e = with_kept(name);
        assert_eq!(Event::decode(&e.encode().unwrap()).unwrap(), e, "{name}");
    }
    let mut unknown = with_kept("count");
    unknown.covered.kind = Kind::NotKnown(0x40);
    assert_eq!(Event::decode(&unknown.encode().unwrap()).unwrap(), unknown, "a kind not known");
    for (name, number) in EVENTS.iter().filter(|(_, n)| *n != 3) {
        let e = with_kept(name);
        assert_eq!(e.encode(), Err(FormError::Kept), "{name} ({number}): written");
        // The signatures as a rotation writes them, read under this kind.
        let mut rot = with_kept("recovery_rotation_alone");
        let b = rot.encode().unwrap();
        let carried = &b[COVERED_LEN..];
        let rot_tail_len = {
            rot.signatures.clear();
            rot.encode().unwrap().len() - COVERED_LEN - 1
        };
        let signatures = &carried[..carried.len() - rot_tail_len];
        let mut own = e.clone();
        own.signatures.clear();
        let own_bytes = own.encode().unwrap();
        let bytes = [&own_bytes[..COVERED_LEN], signatures, &own_bytes[COVERED_LEN + 1..]].concat();
        assert_eq!(Event::decode(&bytes), Err(FormError::Kept), "{name} ({number}): read");
        // With the kept key's digest in its place, the same signer is carried.
        let mut digest = e.clone();
        let Signer::Authority { kept, .. } = &mut digest.signatures[0].signer else { unreachable!() };
        *kept = Kept::Digest([0x63; 32]);
        assert_eq!(Event::decode(&digest.encode().unwrap()).unwrap(), digest, "{name} ({number}): a digest");
    }
}

/// The debug form of an event and of its whole copy holds neither the salt nor a key it names.
#[test]
fn the_debug_form_of_a_whole_copy_holds_no_salt_and_no_key() {
    for (name, _) in EVENTS {
        let event = Event::decode(&vector(&format!("{name}.event"))).unwrap();
        let Devices::Whole(w) = &event.devices else { continue };
        for shown in [format!("{w:?}"), format!("{event:?}"), format!("{event:#?}")] {
            for secret in std::iter::once(w.salt.to_vec()).chain(w.keys.iter().map(|k| k.bytes.clone())) {
                for form in [hex::encode(&secret), format!("{secret:?}")] {
                    assert!(!shown.contains(&form), "{name}: the debug form holds {form}");
                }
            }
        }
    }

    // An event carrying a device's signature and an authority's shows each signer by its way,
    // kind and lengths, and no byte of a key, a blind, a path, a signature, a root or a digest.
    let mut event = Event::decode(&vector("recovery_rotation_beside_a_device.event")).unwrap();
    event.signatures = vec![device_signer(0x71), pair_signer(0x72)];
    let Signer::Authority { kept, .. } = &mut event.signatures[1].signer else { unreachable!() };
    *kept = Kept::Key(vec![0x73; 96]);
    let mut digest_signer = pair_signer(0x74);
    let Signer::Authority { kept, .. } = &mut digest_signer.signer else { unreachable!() };
    *kept = Kept::Digest([0x75; 32]);
    event.signatures.push(digest_signer);
    let c = &event.covered;
    let mut secrets: Vec<Vec<u8>> = vec![
        vec![0x71; 32], vec![0xb1; 32], vec![0xa1; 32], vec![0x71; 64],
        vec![0x72; 32], vec![0x73; 96], vec![0xa2; 32], vec![0x72; 29_856],
        vec![0x74; 32], vec![0x75; 32],
        c.identity.to_vec(), c.prev.to_vec(), c.signers_root.to_vec(), c.commitment.to_vec(),
        c.device_root.unwrap().to_vec(), c.authority_leaf.unwrap().to_vec(), event.digest().to_vec(),
    ];
    secrets.extend(event.authorities.iter().flat_map(|a| [a.shown.clone(), a.kept_digest.to_vec()]));
    let identifier = Identifier::of_inception(v32("inception.digest"));
    for shown in [format!("{event:?}"), format!("{event:#?}"), format!("{identifier:?}"), format!("{:?}", event.authorities)] {
        assert!(shown.contains("Device") || shown.contains("Identifier") || shown.contains("Authority"), "{shown}");
        for secret in &secrets {
            for form in [hex::encode(secret), hex::encode(&secret[..8]), format!("{secret:?}"), format!("{:?}", &secret[..4])] {
                assert!(!shown.contains(&form), "the debug form holds {form}: {shown}");
            }
        }
    }
    let shown = format!("{event:?}");
    assert!(shown.contains("29856 bytes") && shown.contains("96 bytes"), "{shown}");
}

#[path = "kel_vectors_signed.rs"]
mod signed;
