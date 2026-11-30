// SPDX-License-Identifier: AGPL-3.0-or-later
//! The asks and answers inside a relay's channel held to their committed golden encodings,
//! `vectors/relay-ask-v1.txt`: every entry is made here from fixed values, and the file is what
//! is made, byte for byte. Each form that is no ask is read and refused.

use crate::relay::*;

const VECTORS: &str = include_str!("../vectors/relay-ask-v1.txt");

fn vectors() -> Vec<(String, String)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once(" = ").expect("a vector line is `name = hex`");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn vector(name: &str) -> Vec<u8> {
    let (_, v) = vectors()
        .into_iter()
        .find(|(k, _)| k == name)
        .unwrap_or_else(|| panic!("no vector {name}"));
    hex::decode(v).expect("hex")
}

const HASH: [u8; CHANNEL_HASH_LEN] = [0xaa; CHANNEL_HASH_LEN];
const LABEL: [u8; LABEL_LEN] = [0x66; LABEL_LEN];
const VALUE: [u8; CIRCUIT_VALUE_LEN] = [0xc1; CIRCUIT_VALUE_LEN];

/// Placeholders for the layout: the signature and the tag are no key's over anything.
fn stand(tag: bool) -> Stand {
    Stand {
        label: LABEL,
        for_strangers: !tag,
        places: if tag { 16 } else { 1 },
        signature: [0x88; SIGNATURE_LEN],
        tag: tag.then_some([0x99; ADMISSION_TAG_LEN]),
    }
}

#[test]
fn the_committed_ask_vectors_are_what_is_made() {
    let made: Vec<(&str, Vec<u8>)> = vec![
        ("stand_signing_input", stand_signing_input(&HASH, &LABEL)),
        ("stand_tag_input", stand_tag_input(&HASH, &LABEL)),
        ("stand_with_tag", stand(true).encode().expect("stand").to_vec()),
        ("stand_without_tag", stand(false).encode().expect("stand").to_vec()),
        ("come", Come { value: VALUE }.encode().to_vec()),
        ("coming", Coming { value: VALUE }.encode().to_vec()),
        ("answer_stands", Answer::Stands.encode()),
        ("answer_joined", Answer::Joined.encode()),
        ("answer_nobody_holds", Answer::NobodyHolds.encode()),
        ("answer_not_admitted", Answer::NotAdmitted.encode()),
        ("answer_full", Answer::Full.encode()),
        ("answer_not_reached", Answer::NotReached.encode()),
        ("answer_far_joined", Answer::FarRelays(FarAnswer::Joined).encode()),
        ("answer_far_nobody_holds", Answer::FarRelays(FarAnswer::NobodyHolds).encode()),
        ("answer_far_not_admitted", Answer::FarRelays(FarAnswer::NotAdmitted).encode()),
        ("answer_far_full", Answer::FarRelays(FarAnswer::Full).encode()),
        ("ask_of_a_kind_not_known", ask_not_known()),
        ("answer_to_an_ask_not_known", Answer::NotAdmitted.encode()),
    ];
    let made: Vec<(String, String)> = made
        .into_iter()
        .map(|(k, v)| (k.to_string(), hex::encode(v)))
        .collect();
    let printed: String = made.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
    assert_eq!(vectors(), made, "vectors/relay-ask-v1.txt differs from what is made:\n{printed}");

    // And each reads back as what made it.
    assert!(Stand::decode(&vector("stand_with_tag")) == Ok(stand(true)));
    assert!(Stand::decode(&vector("stand_without_tag")) == Ok(stand(false)));
    assert!(Come::decode(&vector("come")) == Ok(Come { value: VALUE }));
    assert!(Coming::decode(&vector("coming")) == Ok(Coming { value: VALUE }));
    for (name, answer) in [
        ("answer_stands", Answer::Stands),
        ("answer_joined", Answer::Joined),
        ("answer_nobody_holds", Answer::NobodyHolds),
        ("answer_not_admitted", Answer::NotAdmitted),
        ("answer_full", Answer::Full),
        ("answer_not_reached", Answer::NotReached),
        ("answer_far_joined", Answer::FarRelays(FarAnswer::Joined)),
        ("answer_far_nobody_holds", Answer::FarRelays(FarAnswer::NobodyHolds)),
        ("answer_far_not_admitted", Answer::FarRelays(FarAnswer::NotAdmitted)),
        ("answer_far_full", Answer::FarRelays(FarAnswer::Full)),
    ] {
        assert_eq!(Answer::decode(&vector(name)), Ok(answer), "{name}");
    }
}

/// An ask of the kind no build knows: its kind byte, then the bytes an ask to come would carry.
fn ask_not_known() -> Vec<u8> {
    [&[KIND_NOT_KNOWN][..], &VALUE].concat()
}

#[test]
fn an_ask_of_a_kind_not_known_is_no_ask_of_any_kind_known() {
    let ask = vector("ask_of_a_kind_not_known");
    assert_eq!(ask[0], KIND_NOT_KNOWN, "an ask begins with its kind");
    assert!(Stand::decode(&ask).is_err());
    assert!(Come::decode(&ask).is_err());
    for known in [KIND_STAND, KIND_COME, KIND_OPEN, KIND_CARRY] {
        assert_ne!(known, KIND_NOT_KNOWN);
        assert_ne!(known, 0, "no kind is 0");
    }
    assert_eq!(Answer::decode(&vector("answer_to_an_ask_not_known")), Ok(Answer::NotAdmitted));
}

#[test]
fn an_ask_to_stand_is_one_length_with_a_tag_or_without_and_has_no_time() {
    let (with, without) = (
        stand(true).encode().expect("a stand with a tag"),
        stand(false).encode().expect("a stand without one"),
    );
    assert_eq!(with.len(), without.len());
    assert_eq!(with.len(), STAND_LEN);
    assert!(Stand::decode(&with) == Ok(stand(true)));
    assert!(Stand::decode(&without) == Ok(stand(false)));
    // Kind, label, strangers, places, signature, the tag's place: no byte is left for a time.
    assert_eq!(STAND_LEN, 1 + 32 + 1 + 2 + 64 + 1 + 32);
}

#[test]
fn a_stand_out_of_its_one_form_is_refused() {
    let good = stand(true).encode().expect("stand");
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut with = |name, at: usize, b: u8| {
        let mut s = good.to_vec();
        s[at] = b;
        cases.push((name, s));
    };
    with("another kind", 0, KIND_COME);
    with("strangers neither 0 nor 1", 33, 2);
    with("a tag's place marked neither 0 nor 1", 100, 2);
    let mut none_but_bytes = stand(false).encode().expect("stand").to_vec();
    none_but_bytes[132] = 1;
    cases.push(("a place marked empty that is not zeros", none_but_bytes));
    cases.push(("one byte short", good[..STAND_LEN - 1].to_vec()));
    cases.push(("one byte long", [&good[..], &[0]].concat()));
    let mut no_places = good.to_vec();
    no_places[34] = 0;
    no_places[35] = 0;
    cases.push(("places 0", no_places));
    for (name, bytes) in cases {
        assert!(Stand::decode(&bytes).is_err(), "{name} was read");
    }
    assert!(Stand { places: 0, ..stand(true) }.encode().is_err());
}

#[test]
fn an_ask_to_come_carries_the_circuits_value_and_nothing_more() {
    let come = vector("come");
    assert_eq!(come.len(), 1 + CIRCUIT_VALUE_LEN, "the kind byte and the value");
    assert_eq!(come[0], KIND_COME);
    assert_eq!(come[1..], VALUE, "what follows the kind is the value, whole");
    // Nothing more is read: a byte after the value, or one short of it, is no ask.
    assert!(Come::decode(&[&come[..], &[0]].concat()).is_err());
    assert!(Come::decode(&come[..COME_LEN - 1]).is_err());
    assert!(Come::decode(&[KIND_STAND].iter().chain(&VALUE).copied().collect::<Vec<_>>()).is_err());
    // And the frame that named the circuit to the holder is that value alone.
    assert_eq!(vector("coming"), VALUE);
    assert!(Coming::decode(&come).is_err());
}

#[test]
fn an_answer_is_its_kind_and_no_reason() {
    for b in 0..=u8::MAX {
        let read = Answer::decode(&[b]);
        match b {
            1..=5 | 7 => assert_eq!(read.map(|a| a.encode()), Ok(vec![b])),
            _ => assert!(read.is_err(), "{b} read as an answer alone"),
        }
    }
    // A far relay's answer is one of what a relay answers an open with.
    for far in [ANSWER_STANDS, ANSWER_REACHED, ANSWER_NOT_REACHED, ANSWER_FAR_RELAYS, 0, 9] {
        assert!(Answer::decode(&[ANSWER_FAR_RELAYS, far]).is_err(), "far {far}");
    }
    // A byte past the kind is a reason, and is no answer.
    assert!(Answer::decode(&[ANSWER_NOT_ADMITTED, 0]).is_err());
}
