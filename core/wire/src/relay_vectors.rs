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
const CALLER: [u8; LABEL_LEN] = [0x77; LABEL_LEN];

/// Placeholders for the layout, as [`stand`]'s: the door's label 66…66 and the caller's 77…77.
fn open(tag: bool) -> Open {
    Open {
        door: LABEL,
        caller: CALLER,
        signature: [0x88; SIGNATURE_LEN],
        tag: tag.then_some([0x99; ADMISSION_TAG_LEN]),
    }
}

/// A door for the hour, of 16 places, with a tag: placeholders as [`stand`]'s.
fn stand_for_the_hour() -> Stand {
    Stand { for_strangers: Strangers::Hour, ..stand(true) }
}

/// Placeholders for the layout: the signature and the tag are no key's over anything.
fn stand(tag: bool) -> Stand {
    Stand {
        label: LABEL,
        for_strangers: if tag { Strangers::No } else { Strangers::Ceremony },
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
        ("stand_for_the_hour", stand_for_the_hour().encode().expect("stand").to_vec()),
        ("open_signing_input", open_signing_input(&HASH, &LABEL)),
        ("open_tag_input", open_tag_input(&HASH, &CALLER, &LABEL)),
        ("open_with_tag", open(true).encode().to_vec()),
        ("open_without_tag", open(false).encode().to_vec()),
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
        ("carry_tag_input", carry_tag_input(&HASH, Some(&FAR), one_address().as_bytes())),
        ("carry_tag_input_naming_no_key", carry_tag_input(&HASH, None, one_address().as_bytes())),
        ("ask_to_be_carried_one_address", carry(Some(FAR), one_address()).encode().expect("carry")),
        ("ask_to_be_carried_eight_addresses", carry(Some(FAR), eight_addresses()).encode().expect("carry")),
        ("ask_to_be_carried_naming_no_key", carry(None, one_address()).encode().expect("carry")),
        ("ask_to_be_carried_with_a_padding_byte_set", padding_set()),
        ("answer_to_a_padding_byte_set", Answer::NotAdmitted.encode()),
        ("answer_reached", Answer::Reached(reached()).encode()),
        ("operator_signing_input_read", operator_signing_input(&HASH, &OperatorAsk::signed_part(&OPERATOR, &OperatorSays::Read))),
        ("operator_signing_input_set_naming_three_keys", operator_signing_input(&HASH, &OperatorAsk::signed_part(&OPERATOR, &set_three()))),
        ("operator_ask_read", operator_ask(OperatorSays::Read).encode().to_vec()),
        ("operator_ask_set_naming_three_keys", operator_ask(set_three()).encode().to_vec()),
        ("operator_ask_set_naming_no_key", operator_ask(set_none()).encode().to_vec()),
        ("operator_answer_rule", Answer::Operator(OperatorAnswer::Rule(held())).encode()),
        ("operator_answer_not_kept_no_key_the_rule_reads", Answer::Operator(OperatorAnswer::NoKeyTheRuleReads(held())).encode()),
        ("operator_answer_not_kept_opens_stands", Answer::Operator(OperatorAnswer::OpensStands(held())).encode()),
        ("operator_answer_not_kept_could_not_keep", Answer::Operator(OperatorAnswer::CouldNotKeep(held())).encode()),
        ("operator_ask_of_another_length", operator_ask(OperatorSays::Read).encode()[..OPERATOR_ASK_LEN - 1].to_vec()),
        ("answer_to_an_operator_ask_of_another_length", Answer::NotAdmitted.encode()),
        ("operator_ask_with_a_rule_none_of_the_three", rule_none_of_the_three()),
        ("answer_to_a_rule_none_of_the_three", Answer::NotAdmitted.encode()),
        ("operator_ask_with_a_byte_set_in_a_place_that_holds_none", byte_set_in_a_place_that_holds_none()),
        ("answer_to_a_byte_set_in_a_place_that_holds_none", Answer::NotAdmitted.encode()),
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
    assert!(Stand::decode(&vector("stand_for_the_hour")) == Ok(stand_for_the_hour()));
    assert!(Open::decode(&vector("open_with_tag")) == Ok(open(true)));
    assert!(Open::decode(&vector("open_without_tag")) == Ok(open(false)));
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
    assert!(Carry::decode(&vector("ask_to_be_carried_one_address")) == Ok(carry(Some(FAR), one_address())));
    assert!(Carry::decode(&vector("ask_to_be_carried_eight_addresses")) == Ok(carry(Some(FAR), eight_addresses())));
    assert!(Carry::decode(&vector("ask_to_be_carried_naming_no_key")) == Ok(carry(None, one_address())));
    assert!(Carry::decode(&vector("ask_to_be_carried_with_a_padding_byte_set")).is_err());
    assert_eq!(Answer::decode(&vector("answer_to_a_padding_byte_set")), Ok(Answer::NotAdmitted));
    assert_eq!(Answer::decode(&vector("answer_reached")), Ok(Answer::Reached(reached())));
    assert!(OperatorAsk::decode(&vector("operator_ask_read")) == Ok(operator_ask(OperatorSays::Read)));
    assert!(OperatorAsk::decode(&vector("operator_ask_set_naming_three_keys")) == Ok(operator_ask(set_three())));
    assert!(OperatorAsk::decode(&vector("operator_ask_set_naming_no_key")) == Ok(operator_ask(set_none())));
    for (name, answer) in [
        ("operator_answer_rule", OperatorAnswer::Rule(held())),
        ("operator_answer_not_kept_no_key_the_rule_reads", OperatorAnswer::NoKeyTheRuleReads(held())),
        ("operator_answer_not_kept_opens_stands", OperatorAnswer::OpensStands(held())),
        ("operator_answer_not_kept_could_not_keep", OperatorAnswer::CouldNotKeep(held())),
    ] {
        assert_eq!(Answer::decode(&vector(name)), Ok(Answer::Operator(answer)), "{name}");
    }
    for name in [
        "operator_ask_of_another_length",
        "operator_ask_with_a_rule_none_of_the_three",
        "operator_ask_with_a_byte_set_in_a_place_that_holds_none",
    ] {
        assert!(OperatorAsk::decode(&vector(name)).is_err(), "{name} was read");
    }
    for name in [
        "answer_to_an_operator_ask_of_another_length",
        "answer_to_a_rule_none_of_the_three",
        "answer_to_a_byte_set_in_a_place_that_holds_none",
    ] {
        assert_eq!(Answer::decode(&vector(name)), Ok(Answer::NotAdmitted), "{name}");
    }
}

/// The operator's key named in an operator's ask: a placeholder for the layout.
const OPERATOR: [u8; LABEL_LEN] = [0x5c; LABEL_LEN];

/// An operator's ask: placeholders for the layout, the signature 88…88 under no key.
fn operator_ask(says: OperatorSays) -> OperatorAsk {
    OperatorAsk { key: OPERATOR, says, signature: [0x88; SIGNATURE_LEN] }
}

/// A set of *the people I invite* naming three keys: *mine* 71…71, *invited* 72…72, the key that
/// opens 73…73.
fn set_three() -> OperatorSays {
    OperatorSays::Set {
        rule: crate::rendezvous::AdmissionRule::PeopleIInvite,
        mine: Some([0x71; 32]),
        invited: Some([0x72; 32]),
        opens: Some([0x73; 32]),
    }
}

/// A set of *anyone* naming no key.
fn set_none() -> OperatorSays {
    OperatorSays::Set { rule: crate::rendezvous::AdmissionRule::Anyone, mine: None, invited: None, opens: None }
}

/// The rule an answer carries: *the people I invite*, with counts 1, 2 and 258, so the order of
/// a count's bytes shows.
fn held() -> RuleHeld {
    RuleHeld { rule: crate::rendezvous::AdmissionRule::PeopleIInvite, mine: 1, invited: 2, opens: 258 }
}

/// The set naming no key, its rule's byte 04: a rule that is none of the three.
fn rule_none_of_the_three() -> Vec<u8> {
    let mut ask = operator_ask(set_none()).encode().to_vec();
    ask[34] = 4;
    ask
}

/// The read, with the last byte of the place of the key that opens, a place that holds none, 01.
fn byte_set_in_a_place_that_holds_none() -> Vec<u8> {
    let mut ask = operator_ask(OperatorSays::Read).encode().to_vec();
    ask[OPERATOR_SIGNED_LEN - 1] = 1;
    ask
}

#[test]
fn an_operators_ask_is_one_length_whatever_it_says_and_has_no_time() {
    let asks = [
        vector("operator_ask_read"),
        vector("operator_ask_set_naming_three_keys"),
        vector("operator_ask_set_naming_no_key"),
    ];
    // Kind, key, which, rule, three places, signature: no byte is left for a time.
    assert_eq!(OPERATOR_ASK_LEN, 1 + 32 + 1 + 1 + 3 * 33 + 64);
    assert_eq!(OPERATOR_ASK_LEN, 198);
    for ask in &asks {
        assert_eq!(ask.len(), OPERATOR_ASK_LEN);
        assert_eq!(ask[0], KIND_OPERATOR, "an ask begins with its kind");
        assert_eq!(ask[1..33], OPERATOR, "the operator's key follows its kind");
    }
    // What the signature is made over: the domain, the hash, and the ask from its kind to the
    // last of its places, the signature itself not among it.
    for (input, ask) in [("operator_signing_input_read", &asks[0]), ("operator_signing_input_set_naming_three_keys", &asks[1])] {
        assert_eq!(vector(input), [OPERATOR_SIG_DOMAIN, &HASH, &ask[..OPERATOR_SIGNED_LEN]].concat(), "{input}");
    }
    // Every answer to an operator is one length, whatever its kind.
    for name in [
        "operator_answer_rule",
        "operator_answer_not_kept_no_key_the_rule_reads",
        "operator_answer_not_kept_opens_stands",
        "operator_answer_not_kept_could_not_keep",
    ] {
        let answer = vector(name);
        assert_eq!(answer.len(), OPERATOR_ANSWER_LEN, "{name}");
        assert_eq!(answer[1], 2, "{name}: the rule held");
        assert_eq!(answer[2..], [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 2], "{name}: three counts, most significant byte first");
    }
}

#[test]
fn an_operators_ask_out_of_its_one_form_is_refused() {
    let read = vector("operator_ask_read");
    let set = vector("operator_ask_set_naming_three_keys");
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("one byte short", read[..OPERATOR_ASK_LEN - 1].to_vec()),
        ("one byte long", [&read[..], &[0]].concat()),
        ("a rule none of the three", vector("operator_ask_with_a_rule_none_of_the_three")),
        ("a byte set in a place that holds none", vector("operator_ask_with_a_byte_set_in_a_place_that_holds_none")),
    ];
    let mut with = |name, from: &Vec<u8>, at: usize, b: u8| {
        let mut s = from.clone();
        s[at] = b;
        cases.push((name, s));
    };
    with("another kind", &read, 0, KIND_CARRY);
    with("which, 0", &read, 33, 0);
    with("which, 3", &read, 33, 3);
    with("a read that names a rule", &read, 34, 1);
    with("a read that holds a key", &read, 35, 1);
    with("a set whose rule's place holds none", &set, 34, 0);
    with("a key's place marked neither 0 nor 1", &set, 35, 2);
    for (name, bytes) in cases {
        assert!(OperatorAsk::decode(&bytes).is_err(), "{name} was read");
    }
    // Only the length and the kind are read before the signature.
    assert!(OperatorAsk::named(&read[..OPERATOR_ASK_LEN - 1]).is_err());
    let named = OperatorAsk::named(&set).expect("named");
    assert_eq!(named.key, OPERATOR);
    assert_eq!(named.signed, &set[..OPERATOR_SIGNED_LEN]);
    assert_eq!(named.signature, [0x88; 64]);
}

#[test]
fn an_answer_to_an_operator_is_its_kind_the_rule_and_three_counts() {
    let rule = vector("operator_answer_rule");
    assert!(Answer::decode(&rule[..OPERATOR_ANSWER_LEN - 1]).is_err(), "one byte short");
    assert!(Answer::decode(&[&rule[..], &[0]].concat()).is_err(), "one byte long");
    for b in [0u8, 4, 0xff] {
        let mut r = rule.clone();
        r[1] = b;
        assert!(Answer::decode(&r).is_err(), "a rule byte of {b}");
    }
}

/// The far relay's key named in an ask to be carried: a placeholder for the layout.
const FAR: [u8; LABEL_LEN] = [0xbb; LABEL_LEN];

/// A far relay's list of one address, `http://203.0.113.7:7700`.
fn one_address() -> crate::address::AddressList {
    use crate::address::{Address, AddressList, Host};
    AddressList::write(&[Address::Relay { tls: false, host: Host::V4([203, 0, 113, 7].into()), port: 7700 }]).expect("a list")
}

/// A far relay's list of eight addresses, the most a list holds: names `r1.example` to
/// `r8.example`, each at 443 under TLS, as the one writing orders them.
fn eight_addresses() -> crate::address::AddressList {
    use crate::address::{Address, AddressList, Host};
    let each: Vec<Address> = (1..=8)
        .map(|n| Address::Relay { tls: true, host: Host::Name(format!("r{n}.example")), port: 443 })
        .collect();
    AddressList::write(&each).expect("a list")
}

/// An ask to be carried: placeholders for the layout, the tag 99…99 under no key.
fn carry(far: Option<[u8; LABEL_LEN]>, list: crate::address::AddressList) -> Carry {
    Carry { far, tag: [0x99; ADMISSION_TAG_LEN], list }
}

/// The ask naming one address, with its last padding byte set to 1.
fn padding_set() -> Vec<u8> {
    let mut ask = carry(Some(FAR), one_address()).encode().expect("carry");
    *ask.last_mut().expect("padding") = 1;
    ask
}

/// Reached: the key d1…d1, the hash aa…aa, the fresh value e1…e1.
fn reached() -> Reached {
    Reached { key: [0xd1; 32], hash: HASH, fresh: [0xe1; 32] }
}

#[test]
fn an_ask_to_be_carried_is_one_length_naming_one_address_and_naming_eight() {
    let (one, eight, none) = (
        vector("ask_to_be_carried_one_address"),
        vector("ask_to_be_carried_eight_addresses"),
        vector("ask_to_be_carried_naming_no_key"),
    );
    assert_eq!(CARRY_LEN, 1 + 32 + 32 + 1 + 8 * (1 + 2 + 512), "the longest list sets the one length");
    assert_eq!(CARRY_LEN, 4186);
    for ask in [&one, &eight, &none] {
        assert_eq!(ask.len(), CARRY_LEN);
        assert_eq!(ask[0], KIND_CARRY, "an ask begins with its kind");
    }
    // The key's place is always there: zeros where the device names none, and no byte of presence.
    assert_eq!(none[1..33], [0; 32]);
    assert_eq!(one[1..33], FAR);
    // The list stands as written after the tag, and every byte after it is zero.
    let list = one_address();
    assert_eq!(&one[65..65 + list.as_bytes().len()], list.as_bytes());
    assert!(one[65 + list.as_bytes().len()..].iter().all(|&b| b == 0));
    // The tag is over the hash, the key or zeros, and the list as written, and not the padding.
    let input = vector("carry_tag_input");
    assert_eq!(input, [CARRY_TAG_DOMAIN, &HASH, &FAR, list.as_bytes()].concat());
    assert_eq!(vector("carry_tag_input_naming_no_key"), [CARRY_TAG_DOMAIN, &HASH, &[0; 32], list.as_bytes()].concat());
}

#[test]
fn an_ask_to_be_carried_out_of_its_one_form_is_refused() {
    let good = vector("ask_to_be_carried_one_address");
    let at_list = 65;
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("a padding byte set", vector("ask_to_be_carried_with_a_padding_byte_set")),
        ("one byte short", good[..CARRY_LEN - 1].to_vec()),
        ("one byte long", [&good[..], &[0]].concat()),
    ];
    let mut with = |name, at: usize, b: u8| {
        let mut s = good.clone();
        s[at] = b;
        cases.push((name, s));
    };
    with("another kind", 0, KIND_OPEN);
    with("a list of no address", at_list, 0);
    with("a list of nine", at_list, 9);
    with("an address of kind 0", at_list + 1, 0);
    // The one address made two by its count: the second is zeros, of kind 0.
    with("a count past what is written", at_list, 2);
    // A length that runs past the end of the ask.
    with("a length past the end", at_list + 2, 0xff);
    for (name, bytes) in cases {
        assert!(Carry::decode(&bytes).is_err(), "{name} was read");
    }
    // Two addresses out of order are no list, written or read.
    let mut out_of_order = vec![2u8];
    let eight = eight_addresses();
    let addrs: Vec<&[u8]> = {
        let b = eight.as_bytes();
        let first_len = 3 + usize::from(u16::from_be_bytes([b[2], b[3]]));
        let second_len = 3 + usize::from(u16::from_be_bytes([b[1 + first_len + 1], b[1 + first_len + 2]]));
        vec![&b[1..1 + first_len], &b[1 + first_len..1 + first_len + second_len]]
    };
    out_of_order.extend_from_slice(addrs[1]);
    out_of_order.extend_from_slice(addrs[0]);
    let list = crate::address::AddressList::written(out_of_order);
    assert!(carry(Some(FAR), list.clone()).encode().is_err(), "a list out of order is written");
    let mut ask = good.clone();
    ask[at_list..].fill(0);
    ask[at_list..at_list + list.as_bytes().len()].copy_from_slice(list.as_bytes());
    assert!(Carry::decode(&ask).is_err(), "a list out of order is read");
    // A key named as zeros is how none is written, so it is never named.
    assert!(carry(Some([0; 32]), one_address()).encode().is_err());
}

#[test]
fn reached_is_its_kind_the_key_the_hash_and_the_fresh_value() {
    let bytes = vector("answer_reached");
    assert_eq!(bytes.len(), REACHED_LEN);
    assert_eq!(bytes[0], ANSWER_REACHED);
    assert_eq!(bytes[1..33], [0xd1; 32]);
    assert_eq!(bytes[33..65], HASH);
    assert_eq!(bytes[65..97], [0xe1; 32]);
    assert!(Answer::decode(&bytes[..REACHED_LEN - 1]).is_err());
    assert!(Answer::decode(&[&bytes[..], &[0]].concat()).is_err());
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
    assert!(OperatorAsk::decode(&ask).is_err());
    for known in [KIND_STAND, KIND_COME, KIND_OPEN, KIND_CARRY, KIND_OPERATOR] {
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
    with("strangers neither 0, 1 nor 2", 33, 3);
    with("strangers 0xff", 33, 0xff);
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
    // A ceremony's door asks one place, and no other number.
    let mut two_places = stand(false).encode().expect("stand").to_vec();
    two_places[35] = 2;
    cases.push(("a ceremony's door of two places", two_places));
    for (name, bytes) in cases {
        assert!(Stand::decode(&bytes).is_err(), "{name} was read");
    }
    assert!(Stand { places: 0, ..stand(true) }.encode().is_err());
    assert!(Stand { places: 2, ..stand(false) }.encode().is_err(), "a ceremony's door of two places");
    assert!(Stand { places: 0, ..stand_for_the_hour() }.encode().is_err());
}

/// Each kind of door reads back as itself, and the byte says which.
#[test]
fn a_stand_says_which_door_it_makes_in_one_byte() {
    for (strangers, byte, places) in [(Strangers::No, 0, 16), (Strangers::Ceremony, 1, 1), (Strangers::Hour, 2, 16)] {
        let s = Stand { for_strangers: strangers, places, ..stand(true) };
        let bytes = s.encode().expect("stand");
        assert_eq!(bytes[33], byte, "{strangers:?}");
        assert!(Stand::decode(&bytes) == Ok(s), "{strangers:?}");
        assert_eq!(strangers.admits_strangers(), byte != 0);
    }
}

#[test]
fn an_open_is_one_length_with_a_tag_or_without_and_has_no_time() {
    let (with, without) = (open(true).encode(), open(false).encode());
    assert_eq!(with.len(), OPEN_LEN);
    assert_eq!(without.len(), OPEN_LEN);
    // The door's label, the caller's, the signature, the tag's place: no byte for a time.
    assert_eq!(OPEN_LEN, 32 + 32 + 64 + 1 + 32);
    assert_eq!(SEALED_OPEN_LEN, OPEN_LEN + 48);
    assert_eq!(OPEN_ASK_LEN, 1 + SEALED_OPEN_LEN);
}

#[test]
fn an_open_out_of_its_one_form_is_refused() {
    let good = open(true).encode();
    let mut marked = good.to_vec();
    marked[128] = 2;
    let mut none_but_bytes = open(false).encode().to_vec();
    none_but_bytes[160] = 1;
    for (name, bytes) in [
        ("a tag's place marked neither 0 nor 1", marked),
        ("a place marked empty that is not zeros", none_but_bytes),
        ("one byte short", good[..OPEN_LEN - 1].to_vec()),
        ("one byte long", [&good[..], &[0]].concat()),
    ] {
        assert!(Open::decode(&bytes).is_err(), "{name} was read");
    }
    // The ask an open is made in is its kind and the sealed open, whole.
    let sealed = [0x5e; SEALED_OPEN_LEN];
    let ask = OpenAsk { sealed }.encode();
    assert_eq!(ask[0], KIND_OPEN, "the kind stands before the seal");
    assert!(OpenAsk::decode(&ask) == Ok(OpenAsk { sealed }));
    assert!(OpenAsk::decode(&ask[..OPEN_ASK_LEN - 1]).is_err());
    assert!(OpenAsk::decode(&[&ask[..], &[0]].concat()).is_err());
    let mut another_kind = ask;
    another_kind[0] = KIND_COME;
    assert!(OpenAsk::decode(&another_kind).is_err());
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
