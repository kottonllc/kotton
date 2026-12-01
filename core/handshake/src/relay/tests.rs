// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's channel held to kotton-protocol's page for it, and to its committed vectors
//! (`vectors/relay-channel-v1.txt`).

use super::*;
use crate::tests::{ed, hex, holds_any, mont, mont_pub, Claims, LOW_ORDER};
use crate::{read_opening, Opening};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use kotton_wire::relay::{
    stand_signing_input, stand_tag_input, Answer, Stand, STAND_LEN,
};
use rand::rngs::OsRng;
use zeroize::ZeroizeOnDrop;

const VECTORS: &str = include_str!("../../vectors/relay-channel-v1.txt");

type HmacSha256 = Hmac<sha2::Sha256>;

fn fixed(version: u8, highest: u8, e: u8) -> Run {
    Run {
        version,
        highest,
        ephemeral: Some(Zeroizing::new([e; 32])),
        says: None,
    }
}

/// One channel, made whole: the caller's and the relay's halves, and the two flights.
struct Made {
    caller: CallerChannel,
    relay: RelayChannel,
    opening: Vec<u8>,
    second: Vec<u8>,
}

fn made(caller_run: Run, relay_run: Run, relay_key: &StaticSecret, held: Option<&PublicKey>) -> Made {
    let (caller, opening) = Caller::open_with(caller_run, held).expect("open");
    let Opening::Complete {
        version,
        first,
        consumed,
    } = read_opening(&opening)
    else {
        panic!("the opening is whole");
    };
    assert_eq!(consumed, opening.len());
    let (relay, second) = RelayChannel::answer_with(Run { version, ..relay_run }, relay_key, first)
        .expect("the relay answers");
    let caller = caller.read_second(&second[2..]).expect("second");
    Made {
        caller,
        relay,
        opening,
        second,
    }
}

fn random(relay_ed: &SigningKey, held: Option<&PublicKey>) -> Made {
    made(Run::default(), Run::default(), &mont(relay_ed), held)
}

/// A stand by the door whose label is `label`, over `hash`, with a tag under `admission`.
fn stand_over(hash: &[u8; 32], label: &SigningKey, admission: &[u8; 32]) -> Stand {
    let label_bytes = label.verifying_key().to_bytes();
    let signature = label.sign(&stand_signing_input(hash, &label_bytes)).to_bytes();
    Stand {
        label: label_bytes,
        for_strangers: kotton_wire::relay::Strangers::No,
        places: 16,
        signature,
        tag: Some(tag_over(admission, &stand_tag_input(hash, &label_bytes))),
    }
}

fn tag_over(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("any key length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

/// Whether `stand`'s signature is its label's over the channel of `hash` and the label `label`,
/// by the tree's one strict check.
fn signature_holds(stand: &Stand, hash: &[u8; 32], label: &[u8; 32]) -> bool {
    let Ok(key) = kotton_ed25519::VerifyingKey::from_bytes(label) else {
        return false;
    };
    let signature = kotton_ed25519::Signature::from_bytes(&stand.signature);
    key.verify(&stand_signing_input(hash, label), &signature).is_ok()
}

/// Whether `stand`'s tag is under `admission` over the channel of `hash` and the label `label`.
fn tag_holds(stand: &Stand, admission: &[u8; 32], hash: &[u8; 32], label: &[u8; 32]) -> bool {
    let Some(tag) = stand.tag else { return false };
    let mut mac = HmacSha256::new_from_slice(admission).expect("any key length");
    mac.update(&stand_tag_input(hash, label));
    mac.verify_slice(&tag).is_ok()
}

fn parse_vectors() -> Vec<(String, String)> {
    VECTORS
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l.split_once(" = ").expect("`name = value`");
            (k.to_string(), v.to_string())
        })
        .collect()
}

#[test]
fn the_committed_channel_vectors_are_what_the_channel_makes() {
    let relay_ed = ed(0x22);
    let relay_key = mont(&relay_ed);
    assert_eq!(PublicKey::from(&relay_key), mont_pub(&relay_ed), "one conversion, two halves");
    let mut m = made(
        fixed(VERSION, VERSION, 0x33),
        fixed(VERSION, VERSION, 0x44),
        &relay_key,
        Some(&mont_pub(&relay_ed)),
    );
    assert_eq!(m.caller.hash(), m.relay.hash(), "both halves hold one hash");
    let fresh = m.relay.take_fresh().expect("the kept value");

    // One ask and its answer: a stand over this channel's hash, and the answer that lets it stand.
    let (label, admission) = (ed(0x66), [0x77; 32]);
    let stand = stand_over(m.caller.hash(), &label, &admission);
    let ask_plain = stand.encode().expect("stand");
    let ask = m.caller.channel().seal(&ask_plain).expect("seal");
    let read = m.relay.channel().open(&ask[2..]).expect("open");
    assert!(Stand::decode(&read) == Ok(stand.clone()));
    let answer_plain = Answer::Stands.encode();
    let answer = m.relay.channel().seal(&answer_plain).expect("seal");
    assert_eq!(
        Answer::decode(&m.caller.channel().open(&answer[2..]).expect("open")),
        Ok(Answer::Stands)
    );

    let made = vec![
        ("version", hex(&[VERSION])),
        ("channel_protocol", PROTOCOL_NAME.to_string()),
        ("channel_prologue", hex(&prologue(VERSION))),
        ("relay_ed25519_seed", hex(relay_ed.as_bytes())),
        ("relay_ed25519_public", hex(relay_ed.verifying_key().as_bytes())),
        ("relay_static_private", hex(&relay_key.to_bytes())),
        ("relay_static_public", hex(mont_pub(&relay_ed).as_bytes())),
        ("caller_fresh_private", hex(&[0x33; 32])),
        (
            "caller_fresh_public",
            hex(PublicKey::from(&StaticSecret::from([0x33; 32])).as_bytes()),
        ),
        ("relay_fresh_private", hex(&[0x44; 32])),
        ("relay_fresh_public", hex(fresh.public().as_bytes())),
        ("channel_first", hex(&m.opening)),
        ("channel_second", hex(&m.second)),
        ("channel_second_payload", hex(&[m.caller.highest_version()])),
        ("version_answer", hex(&version_answer())),
        ("channel_hash", hex(m.caller.hash())),
        ("stand_label_ed25519_seed", hex(label.as_bytes())),
        ("stand_admission_key", hex(&admission)),
        ("ask_stand_plaintext", hex(&ask_plain)),
        ("ask_stand", hex(&ask)),
        ("answer_stands_plaintext", hex(&answer_plain)),
        ("answer_stands", hex(&answer)),
    ];
    let made: Vec<(String, String)> = made.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let printed: String = made.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
    assert_eq!(
        parse_vectors(),
        made,
        "vectors/relay-channel-v1.txt differs from what is made:\n{printed}"
    );

    // The shape the page gives each flight.
    assert_eq!(m.opening[0], 1, "the version byte is 1");
    assert_eq!(&m.opening[1..3], &[0, 32], "the first message is the caller's fresh value alone");
    assert_eq!(&m.second[..2], &[0, 97], "the second message of version 1 is 97 bytes");
    assert_eq!(m.second.len() - 2, SECOND_LEN);
    assert_eq!(&m.second[2..34], fresh.public().as_bytes(), "it begins with the relay's fresh value");
    assert_eq!(m.caller.highest_version(), 1, "its one payload byte, the highest version");
    assert_eq!(m.caller.relay_key(), &mont_pub(&relay_ed), "the key delivered is the relay's");
    assert_eq!(m.caller.relay_fresh(), &fresh.public());
    assert_eq!(ask_plain.len(), STAND_LEN);
}

#[test]
fn the_relays_key_is_in_nothing_that_crosses_in_the_clear() {
    for (relay_ed, caller_run, relay_run) in [
        (ed(0x22), fixed(VERSION, VERSION, 0x33), fixed(VERSION, VERSION, 0x44)),
        (SigningKey::generate(&mut OsRng), Run::default(), Run::default()),
    ] {
        let relay_key = mont(&relay_ed);
        let mut m = made(caller_run, relay_run, &relay_key, None);
        let ask_plain = stand_over(m.caller.hash(), &ed(0x66), &[0x77; 32])
            .encode()
            .expect("stand");
        let ask = m.caller.channel().seal(&ask_plain).expect("seal");
        let answer = m.relay.channel().seal(&Answer::Stands.encode()).expect("seal");
        let clear: Vec<u8> = [&m.opening[..], &m.second[..], &ask[..], &answer[..]].concat();

        // The key did cross, sealed: the caller that held none was delivered it.
        assert_eq!(m.caller.relay_key(), &mont_pub(&relay_ed));
        for (name, bytes) in [
            ("the relay's Ed25519 public key", relay_ed.verifying_key().to_bytes().to_vec()),
            ("the relay's Ed25519 seed", relay_ed.to_bytes().to_vec()),
            ("the relay's Montgomery public key", mont_pub(&relay_ed).to_bytes().to_vec()),
            ("the relay's Montgomery private key", relay_key.to_bytes().to_vec()),
        ] {
            assert!(!holds_any(&clear, &bytes), "{name} crossed in the clear");
        }
        // What does cross: the version, two fresh values, four lengths, sealed bytes.
        assert_eq!(
            clear.len(),
            1 + (2 + 32) + (2 + 97) + (2 + STAND_LEN + 16) + (2 + 1 + 16)
        );
    }
}

#[test]
fn a_caller_that_holds_a_key_closes_when_another_is_delivered() {
    let (relay_ed, other) = (ed(0x22), ed(0x23));
    for held in [mont_pub(&other), PublicKey::from([0x09; 32])] {
        let (caller, opening) = Caller::open(Some(&held)).expect("open");
        let (_relay, second) =
            RelayChannel::answer(&mont(&relay_ed), opening[0], &opening[3..]).expect("answer");
        assert!(matches!(caller.read_second(&second[2..]), Err(Closed::AnotherKey)));
    }
    // And with the key it holds, the same flights complete.
    let m = random(&relay_ed, Some(&mont_pub(&relay_ed)));
    assert_eq!(m.caller.relay_key(), &mont_pub(&relay_ed));
}

#[test]
fn a_caller_that_holds_none_takes_the_key_delivered() {
    for relay_ed in [ed(0x22), ed(0x23), SigningKey::generate(&mut OsRng)] {
        let m = random(&relay_ed, None);
        assert_eq!(m.caller.relay_key(), &mont_pub(&relay_ed));
        assert_eq!(m.caller.hash(), m.relay.hash());
    }
}

#[test]
fn a_low_order_value_closes_either_side() {
    let relay_ed = ed(0x22);
    let relay_key = mont(&relay_ed);
    for low in LOW_ORDER {
        // The relay handed a caller's fresh value of low order: its `ee` yields zeros.
        assert!(matches!(
            RelayChannel::answer(&relay_key, VERSION, &low),
            Err(Closed::LowOrder)
        ));

        // The caller handed a relay's fresh value of low order: its `ee` yields zeros.
        let (caller, opening) = Caller::open(None).expect("open");
        let (_relay, second) = RelayChannel::answer(&relay_key, VERSION, &opening[3..]).expect("answer");
        let mut second = second[2..].to_vec();
        second[..32].copy_from_slice(&low);
        assert!(matches!(caller.read_second(&second), Err(Closed::LowOrder)));

        // The caller handed a relay's key of low order: its `es` yields zeros. Such a key has no
        // private half, so the relay here claims the value while it computes with a scalar of
        // its own.
        let (caller, opening) = Caller::open(None).expect("open");
        let mut liar = Builder::with_resolver(
            PROTOCOL_NAME.parse().expect("name"),
            Box::new(snow::resolvers::FallbackResolver::new(
                Box::new(Claims {
                    low,
                    handed: std::sync::atomic::AtomicBool::new(false),
                }),
                Box::new(snow::resolvers::RingResolver),
            )),
        )
        .prologue(&prologue(VERSION))
        .local_private_key(&[0x42; 32])
        .build_responder()
        .expect("build");
        let mut scratch = vec![0u8; MAX_FRAME_LEN];
        liar.read_message(&opening[3..], &mut scratch).expect("first");
        let second = write(&mut liar, &[VERSION]).expect("second");
        assert!(matches!(caller.read_second(&second[2..]), Err(Closed::LowOrder)));
    }
}

#[test]
fn the_version_is_bound_into_the_channels_hash() {
    // The prologue holds the version and enters the hash first, and the second message seals the
    // relay's key and its payload under that hash: so a channel's hash under one version is not
    // its hash under another, and a caller under one version opens no second message made under
    // another. As in the handshake, the prologue enters no key.
    let relay_ed = ed(0x22);
    let relay_key = mont(&relay_ed);
    let at = |version: u8| {
        made(
            fixed(version, version, 0x33),
            fixed(version, 2, 0x44),
            &relay_key,
            Some(&mont_pub(&relay_ed)),
        )
    };
    let (one, two) = (at(1), at(2));
    assert_ne!(one.caller.hash(), two.caller.hash(), "the version is in the hash");
    assert_eq!(one.opening[1..], two.opening[1..], "the same first message: only the version byte differs");
    assert_eq!(one.second[2..34], two.second[2..34], "the same fresh value");
    assert_ne!(one.second[34..], two.second[34..], "what is sealed under the hash differs");

    // A caller under version 1 opens no second message made under 2.
    let (caller, _) = Caller::open_with(fixed(1, 2, 0x33), None).expect("open");
    assert!(matches!(caller.read_second(&two.second[2..]), Err(Closed::Unopened)));
    let (caller, _) = Caller::open_with(fixed(2, 2, 0x33), None).expect("open");
    assert!(matches!(caller.read_second(&one.second[2..]), Err(Closed::Unopened)));

    // A relay that speaks only version 1 refuses version 2 and version 0, writing nothing.
    assert!(matches!(
        RelayChannel::answer(&relay_key, 2, &one.opening[3..]),
        Err(Closed::Refused)
    ));
    assert!(matches!(
        RelayChannel::answer(&relay_key, 0, &one.opening[3..]),
        Err(Closed::Refused)
    ));
}

#[test]
fn no_two_channels_share_a_hash() {
    let relay_ed = ed(0x22);
    let held = mont_pub(&relay_ed);
    let (a, b) = (random(&relay_ed, Some(&held)), random(&relay_ed, Some(&held)));
    assert_eq!(a.caller.hash(), a.relay.hash());
    assert_eq!(b.caller.hash(), b.relay.hash());
    assert_ne!(a.caller.hash(), b.caller.hash(), "one caller, one relay, two channels, two hashes");
    // Each fresh value enters it: the same caller's fresh value with another of the relay's, and
    // the other way about, each give another hash.
    let relay_key = mont(&relay_ed);
    let base = made(fixed(1, 1, 0x33), fixed(1, 1, 0x44), &relay_key, Some(&held));
    let relay_other = made(fixed(1, 1, 0x33), fixed(1, 1, 0x45), &relay_key, Some(&held));
    let caller_other = made(fixed(1, 1, 0x34), fixed(1, 1, 0x44), &relay_key, Some(&held));
    assert_ne!(base.caller.hash(), relay_other.caller.hash());
    assert_ne!(base.caller.hash(), caller_other.caller.hash());
    assert_ne!(relay_other.caller.hash(), caller_other.caller.hash());
}

#[test]
fn the_relays_fresh_value_is_kept_for_one_read_and_zeroed() {
    fn zeroed_when_dropped<T: ZeroizeOnDrop>(_: &T) {}
    let relay_ed = ed(0x22);
    let mut m = random(&relay_ed, Some(&mont_pub(&relay_ed)));
    let fresh = m.relay.take_fresh().expect("kept for its one read");
    zeroed_when_dropped(&fresh.private);
    assert_eq!(
        fresh.public().as_bytes(),
        &m.second[2..34],
        "the private half of the value the second message carried"
    );
    assert_eq!(&fresh.public(), m.caller.relay_fresh());
    assert!(m.relay.take_fresh().is_none(), "a second read finds nothing");
    drop(fresh);
    assert!(m.relay.take_fresh().is_none());
}

#[test]
fn a_stand_verifies_over_the_channel_and_the_label_it_was_made_for_and_over_no_other() {
    let relay_ed = ed(0x22);
    let held = mont_pub(&relay_ed);
    let (mut this, other) = (random(&relay_ed, Some(&held)), random(&relay_ed, Some(&held)));
    let (label, another_label) = (ed(0x66), ed(0x67));
    let (label_bytes, another_bytes) = (
        label.verifying_key().to_bytes(),
        another_label.verifying_key().to_bytes(),
    );
    let (admission, another_key) = ([0x77; 32], [0x78; 32]);

    // Made by the caller over its channel's hash, and read by the relay over its own.
    let stand = stand_over(this.caller.hash(), &label, &admission);
    let sealed = this.caller.channel().seal(&stand.encode().expect("stand")).expect("seal");
    let read = Stand::decode(&this.relay.channel().open(&sealed[2..]).expect("open")).expect("a stand");
    let hash = *this.relay.hash();

    // The signature: over this channel and this label, and over no other.
    assert!(signature_holds(&read, &hash, &label_bytes));
    assert!(!signature_holds(&read, other.relay.hash(), &label_bytes), "another channel");
    assert!(!signature_holds(&read, &hash, &another_bytes), "another label");
    let renamed = Stand {
        label: another_bytes,
        ..read.clone()
    };
    assert!(!signature_holds(&renamed, &hash, &renamed.label), "the label swapped in the ask");
    let mut tag_domain = read.clone();
    tag_domain.signature = label.sign(&stand_tag_input(&hash, &label_bytes)).to_bytes();
    assert!(!signature_holds(&tag_domain, &hash, &label_bytes), "a signature made over the tag's bytes");

    // The tag: under its key, over this channel and this label, and over no other.
    assert!(tag_holds(&read, &admission, &hash, &label_bytes));
    assert!(!tag_holds(&read, &admission, other.relay.hash(), &label_bytes), "another channel");
    assert!(!tag_holds(&read, &admission, &hash, &another_bytes), "another label");
    assert!(!tag_holds(&read, &another_key, &hash, &label_bytes), "another key");
    let mut sig_domain = read.clone();
    sig_domain.tag = Some(tag_over(&admission, &stand_signing_input(&hash, &label_bytes)));
    assert!(!tag_holds(&sig_domain, &admission, &hash, &label_bytes), "a tag made over the signature's bytes");
}

#[test]
fn a_relay_answers_a_version_it_does_not_speak_with_one_byte_its_highest() {
    assert!(speaks(1));
    assert!(!speaks(0), "no version is 0");
    assert!(!speaks(2));
    assert_eq!(version_answer(), [VERSION], "the one byte is the highest version it speaks");
    // A second message of version 1 is 97 bytes, so its length begins with a zero byte: a caller
    // tells a version's answer from a second message cut short by its first byte.
    assert_eq!(u16::try_from(SECOND_LEN).unwrap().to_be_bytes()[0], 0);
    assert_ne!(version_answer()[0], 0);
}

#[test]
fn a_caller_reads_a_version_answered_within_what_its_build_accepts() {
    // This build: it speaks 1 and accepts 1.
    assert_eq!(version_answered(1, 2), VersionAnswered::Newer, "above the version sent");
    assert_eq!(version_answered(1, 9), VersionAnswered::Newer);
    assert_eq!(version_answered(1, 1), VersionAnswered::NoAnswer, "the version sent");
    assert_eq!(version_answered(1, 0), VersionAnswered::NoAnswer, "a byte of 0");
    // A build that speaks 2 to 4, opening with 4.
    assert_eq!(answered_within(4, 3, 2, 4), VersionAnswered::Again(3), "the highest it speaks not above the one named");
    assert_eq!(answered_within(4, 2, 2, 4), VersionAnswered::Again(2));
    assert_eq!(answered_within(4, 1, 2, 4), VersionAnswered::Older, "below what the build accepts");
    assert_eq!(answered_within(4, 5, 2, 4), VersionAnswered::Newer);
    assert_eq!(answered_within(4, 4, 2, 4), VersionAnswered::NoAnswer);
    assert_eq!(answered_within(3, 0, 2, 4), VersionAnswered::NoAnswer);
}

#[test]
fn a_caller_closes_where_the_highest_version_a_relay_names_is_below_the_one_in_use() {
    let relay_ed = ed(0x22);
    let relay_key = mont(&relay_ed);
    let (caller, opening) = Caller::open_with(fixed(2, 2, 0x33), None).expect("open");
    let relay_run = Run {
        says: Some(1),
        ..fixed(2, 2, 0x44)
    };
    let (_, second) = RelayChannel::answer_with(relay_run, &relay_key, &opening[3..]).expect("answer");
    assert!(matches!(caller.read_second(&second[2..]), Err(Closed::EarlierVersion)));

    // The same relay naming the version in use is taken.
    let (caller, opening) = Caller::open_with(fixed(2, 2, 0x33), None).expect("open");
    let (_, second) = RelayChannel::answer_with(fixed(2, 2, 0x44), &relay_key, &opening[3..]).expect("answer");
    assert!(caller.read_second(&second[2..]).is_ok());
}

#[test]
fn a_caller_closes_a_channel_held_below_a_later_version_both_speak() {
    let relay_ed = ed(0x22);
    let relay_key = mont(&relay_ed);
    // The caller speaks up to 2 and was made to open under 1; the relay says it speaks 2.
    let (caller, opening) = Caller::open_with(fixed(1, 2, 0x33), None).expect("open");
    let (_, second) = RelayChannel::answer_with(fixed(1, 2, 0x44), &relay_key, &opening[3..]).expect("answer");
    assert!(matches!(caller.read_second(&second[2..]), Err(Closed::LaterVersion)));
    // A caller that speaks only 1 keeps the channel a relay that speaks 2 completes under 1.
    let (caller, opening) = Caller::open_with(fixed(1, 1, 0x33), None).expect("open");
    let (_, second) = RelayChannel::answer_with(fixed(1, 2, 0x44), &relay_key, &opening[3..]).expect("answer");
    assert_eq!(caller.read_second(&second[2..]).expect("kept").highest_version(), 2);
}

#[test]
fn a_caller_that_holds_a_key_closes_on_another_whatever_the_payload_names() {
    let (relay_key, other) = (mont(&ed(0x22)), mont_pub(&ed(0x23)));
    // The caller speaks up to 2 and opens under 2; the relay names 1 (earlier), 3 (later) or 2.
    for says in [1u8, 3, 2] {
        let (caller, opening) = Caller::open_with(fixed(2, 3, 0x33), Some(&other)).expect("open");
        let relay_run = Run {
            says: Some(says),
            ..fixed(2, 3, 0x44)
        };
        let (_, second) = RelayChannel::answer_with(relay_run, &relay_key, &opening[3..]).expect("answer");
        assert!(
            matches!(caller.read_second(&second[2..]), Err(Closed::AnotherKey)),
            "names {says}: another key is read before the version"
        );
    }
}
