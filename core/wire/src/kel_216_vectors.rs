// SPDX-License-Identifier: AGPL-3.0-or-later
//! The log that names devices held to its committed golden encodings, `vectors/kel-event-216.txt`:
//! every event there is read and written again as the same bytes, its covered bytes and its
//! signature are where the form puts them, both shapes of a copy share the covered bytes, and
//! every way bytes can fail to be the form is refused. `kotton-crypto` holds the digests, roots
//! and signatures.

use crate::kel::*;

const VECTORS: &str = include_str!("../vectors/kel-event-216.txt");

fn vectors() -> Vec<(String, Vec<u8>)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once(" = ").expect("a vector line is `name = hex`");
            (k.to_string(), hex::decode(v).expect("hex"))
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

const NAMES: [(&str, DeviceKelKind); 8] = [
    ("inception", DeviceKelKind::Inception),
    ("cooperative", DeviceKelKind::Cooperative),
    ("add_recovery", DeviceKelKind::AddRecovery),
    ("interaction", DeviceKelKind::Interaction),
    ("device_admitted", DeviceKelKind::Device),
    ("device_withdrawn", DeviceKelKind::Device),
    ("phrase_recovery", DeviceKelKind::PhraseRecovery),
    ("guardian_recovery", DeviceKelKind::GuardianRecovery),
];

/// Every committed event reads back, writes as the same bytes, and holds its covered bytes and
/// its signature where the form puts them; a kind that names devices has both shapes, whose
/// covered bytes and signature are one.
#[test]
fn the_committed_event_vectors_are_read_and_written_as_they_are() {
    for (name, kind) in NAMES {
        let bytes = vector(&format!("{name}_event"));
        let event = DeviceKelEvent::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(event.covered.kind, kind, "{name}");
        assert_eq!(event.encode().unwrap(), bytes, "{name}: written as read");
        assert_eq!(event.covered.encode().to_vec(), vector(&format!("{name}_covered")), "{name}");
        assert_eq!(&bytes[..COVERED_LEN], &vector(&format!("{name}_covered"))[..], "{name}");
        assert_eq!(&bytes[COVERED_LEN..COVERED_LEN + SIGNATURE_LEN], &vector(&format!("{name}_signature"))[..], "{name}");
        let signed = event.covered.signed_message();
        assert_eq!(signed.len(), 236);
        assert_eq!(&signed[..20], b"kotton-kel-event-v1\0", "{name}");
        assert_eq!(&signed[20..], &bytes[..COVERED_LEN], "{name}");
        if kind.names_devices() {
            let alone = vector(&format!("{name}_event_root_alone"));
            let a = DeviceKelEvent::decode(&alone).unwrap_or_else(|e| panic!("{name} root alone: {e}"));
            assert_eq!(a.devices, DeviceCopy::RootAlone);
            assert_eq!(a.covered, event.covered, "{name}: one covered form");
            assert_eq!(a.signature, event.signature, "{name}: one signature");
            assert_eq!(a, event.root_alone());
            assert!(matches!(event.devices, DeviceCopy::Whole(_)), "{name}: the committed event is whole");
        } else {
            assert_eq!(event.devices, DeviceCopy::RootAlone, "{name}: shape 0");
        }
    }
    let withdrawn = DeviceKelEvent::decode(&vector("device_withdrawn_event")).unwrap();
    assert!(matches!(&withdrawn.devices, DeviceCopy::Whole(w) if w.change == Change::Withdrawn && w.values.len() == 1));
    let owed = DeviceKelEvent::decode(&vector("owed_event")).unwrap();
    assert_eq!(owed.covered.kind, DeviceKelKind::PhraseRecovery);
    assert!(matches!(&owed.devices, DeviceCopy::Whole(w) if w.values.len() == 4));
    assert_eq!(owed.encode().unwrap(), vector("owed_event"));
}

/// The covered bytes are the table: each field at its offset.
#[test]
fn the_covered_bytes_are_the_table() {
    let phrase = DeviceKelEvent::decode(&vector("phrase_recovery_event")).unwrap();
    let c = phrase.covered.encode();
    assert_eq!(c[72], 4, "kind");
    assert_eq!(u64::from_be_bytes(c[32..40].try_into().unwrap()), phrase.covered.seq);
    assert_eq!((c[141], u64::from_be_bytes(c[142..150].try_into().unwrap())), (1, 86_400), "window");
    assert_eq!(c[150], 1, "device root present");
    assert_eq!(c[183], 1, "authority present");
    assert_eq!(&c[184..216], &vector("key_21")[..], "the authority that signed");
    let inc = DeviceKelEvent::decode(&vector("inception_event")).unwrap().covered.encode();
    assert_eq!(&inc[0..72], &[[0u8; 32].as_slice(), &[0u8; 8], &[0u8; 32]].concat()[..], "the inception's zeros");
    assert_eq!(&inc[73..105], &vector("key_11")[..]);
    assert_eq!((inc[141], inc[150], inc[183]), (0, 1, 0));
}

/// Every way bytes fail to be the form is refused as bytes.
#[test]
fn bytes_that_are_not_the_form_are_refused() {
    let inc = vector("inception_event");
    let coop = vector("cooperative_event");
    let phrase = vector("phrase_recovery_event");
    let admit = vector("device_admitted_event");
    let set = |b: &[u8], at: usize, v: u8| {
        let mut b = b.to_vec();
        b[at] = v;
        b
    };
    let tail = |b: &[u8]| COVERED_LEN + SIGNATURE_LEN + {
        // the path's count and values
        1 + 32 * usize::from(b[COVERED_LEN + SIGNATURE_LEN])
    };
    let cases: Vec<(&str, Vec<u8>, FormError)> = vec![
        ("short", inc[..inc.len() - 1].to_vec(), FormError::Short),
        ("trailing", [inc.clone(), vec![0]].concat(), FormError::Trailing),
        ("kind 0", set(&inc, 72, 0), FormError::Kind),
        ("kind 8", set(&inc, 72, 8), FormError::Kind),
        ("presence 2", set(&inc, 150, 2), FormError::Presence),
        ("absent and not zeros", set(&coop, 151, 1), FormError::Presence),
        ("a root on a cooperative rotation", set(&coop, 150, 1), FormError::PresenceForKind),
        ("no window on a recovery", { let mut b = set(&phrase, 141, 0); b[142..150].fill(0); b }, FormError::PresenceForKind),
        ("an inception with a sequence number", set(&inc, 39, 1), FormError::Inception),
        ("another event with the inception's zeros", { let mut b = coop.clone(); b[0..32].fill(0); b }, FormError::Inception),
        ("a path on a cooperative rotation", {
            let mut b = coop[..COVERED_LEN + SIGNATURE_LEN].to_vec();
            b.push(1);
            b.extend_from_slice(&[7; 32]);
            b.extend_from_slice(&coop[COVERED_LEN + SIGNATURE_LEN + 1..]);
            b
        }, FormError::Path),
        ("authorities carried on a device event", {
            let at = COVERED_LEN + SIGNATURE_LEN + 1;
            let mut b = admit[..at].to_vec();
            b.push(1);
            b.extend_from_slice(&[7; 32]);
            b.extend_from_slice(&admit[at + 1..]);
            b
        }, FormError::Carried),
        ("authorities out of order", {
            let at = tail(&inc);
            let mut b = inc.clone();
            assert_eq!(b[at], 2);
            let (x, y) = (b[at + 1..at + 33].to_vec(), b[at + 33..at + 65].to_vec());
            b[at + 1..at + 33].copy_from_slice(&y);
            b[at + 33..at + 65].copy_from_slice(&x);
            b
        }, FormError::Order),
        ("shape 2", { let mut b = coop.clone(); *b.last_mut().unwrap() = 2; b }, FormError::Shape),
        ("a whole copy on a cooperative rotation", {
            let mut b = coop.clone();
            *b.last_mut().unwrap() = 1;
            b.extend_from_slice(&[7; 32]);
            b.extend_from_slice(&[1, 1]);
            b.extend_from_slice(&[8; 32]);
            b
        }, FormError::Shape),
        ("a withdrawal in an inception", { let at = inc.len() - 32 - 2; set(&inc, at, 2) }, FormError::Change),
        ("change 3", { let at = admit.len() - 32 - 2; set(&admit, at, 3) }, FormError::Change),
        ("a device event naming two", {
            let mut b = admit.clone();
            let at = b.len() - 33;
            b[at] = 2;
            b.extend_from_slice(&[0xff; 32]);
            b
        }, FormError::Values),
        ("a whole copy naming none", { let mut b = inc[..inc.len() - 33].to_vec(); b.push(0); b }, FormError::Values),
        ("a path of 9 on a recovery rotation", {
            let at = COVERED_LEN + SIGNATURE_LEN;
            let n = usize::from(phrase[at]);
            let mut b = phrase[..at].to_vec();
            b.push(9);
            for i in 0..9u8 {
                b.extend_from_slice(&[i + 1; 32]);
            }
            b.extend_from_slice(&phrase[at + 1 + 32 * n..]);
            b
        }, FormError::Path),
        ("an authority on a cooperative rotation", { let mut b = set(&coop, 183, 1); b[184..216].fill(7); b }, FormError::PresenceForKind),
        ("a window on a cooperative rotation", { let mut b = set(&coop, 141, 1); b[142..150].fill(1); b }, FormError::PresenceForKind),
        ("an authority on an inception", { let mut b = set(&inc, 183, 1); b[184..216].fill(7); b }, FormError::PresenceForKind),
        ("a window on a device event", { let mut b = set(&admit, 141, 1); b[142..150].fill(1); b }, FormError::PresenceForKind),
        ("an authority carried twice", {
            let at = tail(&inc);
            let mut b = inc.clone();
            let first = b[at + 1..at + 33].to_vec();
            b[at + 33..at + 65].copy_from_slice(&first);
            b
        }, FormError::Order),
        ("a value named twice", {
            let mut b = phrase.clone();
            let n = b.len();
            let last = b[n - 32..].to_vec();
            b[n - 64..n - 32].copy_from_slice(&last);
            b
        }, FormError::Order),
        ("values out of order", {
            let mut b = phrase.clone();
            let n = b.len();
            let (x, y) = (b[n - 64..n - 32].to_vec(), b[n - 32..].to_vec());
            b[n - 64..n - 32].copy_from_slice(&y);
            b[n - 32..].copy_from_slice(&x);
            b
        }, FormError::Order),
    ];
    let mut wrong = Vec::new();
    for (what, bytes, expected) in cases {
        let got = DeviceKelEvent::decode(&bytes);
        if got.as_ref().err() != Some(&expected) {
            wrong.push(format!("{what}: {:?}, expected {expected:?}", got.map(|_| "read")));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every prefix of every committed event, short of the whole, is refused as ending before the
/// form does.
#[test]
fn every_truncated_event_is_refused() {
    let mut wrong = Vec::new();
    for (name, bytes) in vectors().into_iter().filter(|(k, _)| k.ends_with("_event") || k.ends_with("_event_root_alone")) {
        for len in 0..bytes.len() {
            let got = DeviceKelEvent::decode(&bytes[..len]);
            if got.as_ref().err() != Some(&FormError::Short) {
                wrong.push(format!("{name} cut to {len}: {:?}", got.map(|_| "read")));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The debug form of an event, and of its whole copy, holds neither the salt nor any value it
/// names, as hex or as bytes.
#[test]
fn the_debug_form_of_a_whole_copy_holds_no_salt_and_no_value() {
    for (name, _) in NAMES.iter().filter(|(_, k)| k.names_devices()) {
        let event = DeviceKelEvent::decode(&vector(&format!("{name}_event"))).unwrap();
        let DeviceCopy::Whole(w) = &event.devices else { panic!("{name}: the committed event is whole") };
        for shown in [format!("{w:?}"), format!("{w:#?}"), format!("{event:?}"), format!("{event:#?}")] {
            for secret in std::iter::once(&w.salt).chain(&w.values) {
                for form in [hex::encode(secret), format!("{secret:?}"), format!("{secret:#?}")] {
                    assert!(!shown.contains(&form), "{name}: the debug form holds {form}: {shown}");
                }
            }
        }
    }
}
