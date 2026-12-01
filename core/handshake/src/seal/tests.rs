// SPDX-License-Identifier: AGPL-3.0-or-later
//! The seal of an open held to kotton-protocol's page for it, and to its committed vectors
//! (`vectors/seal-v1.txt`), over the channel of `vectors/relay-channel-v1.txt`.

use super::*;
use crate::relay::{Caller, RelayChannel};
use crate::tests::{ed, hex, mont, mont_pub, LOW_ORDER};
use crate::{read_opening, Opening};
use kotton_wire::relay::{Open, OpenAsk, OPEN_LEN, SEALED_OPEN_LEN, SEAL_OVERHEAD};
use zeroize::ZeroizeOnDrop;

const VECTORS: &str = include_str!("../../vectors/seal-v1.txt");
const CHANNEL_VECTORS: &str = include_str!("../../vectors/relay-channel-v1.txt");

fn value_in(file: &str, name: &str) -> String {
    file.lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(&format!("{name} = ")))
        .unwrap_or_else(|| panic!("no vector {name}"))
        .to_string()
}

fn vector(name: &str) -> Vec<u8> {
    hex_decode(&value_in(VECTORS, name))
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn fresh_of(private: [u8; 32]) -> FreshPrivate {
    FreshPrivate {
        private: Zeroizing::new(private),
        public: PublicKey::from(&StaticSecret::from(private)),
    }
}

/// The relay of the vectors: its key from the seed 22…22, and its fresh value 44…44.
struct Relay {
    key: StaticSecret,
    fresh: [u8; 32],
}

impl Relay {
    fn of_the_vectors() -> Self {
        Self {
            key: mont(&ed(0x22)),
            fresh: [0x44; 32],
        }
    }

    fn random(seed: u8) -> Self {
        let mut fresh = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut fresh);
        Self {
            key: mont(&ed(seed)),
            fresh,
        }
    }

    fn key_pub(&self) -> PublicKey {
        PublicKey::from(&self.key)
    }

    fn fresh_pub(&self) -> PublicKey {
        PublicKey::from(&StaticSecret::from(self.fresh))
    }

    fn seal(&self, hash: &[u8; 32], open: &[u8]) -> Vec<u8> {
        seal(&self.key_pub(), &self.fresh_pub(), hash, open).expect("seal")
    }

    fn unseal(&self, hash: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, NotOpened> {
        unseal(&self.key, fresh_of(self.fresh), hash, sealed)
    }
}

fn an_open(tag: bool) -> Open {
    Open {
        door: [0xaa; 32],
        caller: [0xbb; 32],
        signature: [0xcc; 64],
        tag: tag.then_some([0xdd; 32]),
    }
}

const HASH: [u8; 32] = [0x87; 32];

#[test]
fn the_committed_seal_vectors_are_what_the_seal_makes() {
    let relay = Relay::of_the_vectors();
    let hash: [u8; 32] = vector("channel_hash").try_into().unwrap();
    // One channel serves both files.
    assert_eq!(hex(&hash), value_in(CHANNEL_VECTORS, "channel_hash"));
    for name in ["relay_static_private", "relay_static_public", "relay_fresh_private", "relay_fresh_public"] {
        assert_eq!(value_in(VECTORS, name), value_in(CHANNEL_VECTORS, name), "{name}");
    }
    assert_eq!(value_in(VECTORS, "seal_protocol"), PROTOCOL_NAME);
    assert_eq!(hex(&relay.key.to_bytes()), value_in(VECTORS, "relay_static_private"));
    assert_eq!(hex(relay.key_pub().as_bytes()), value_in(VECTORS, "relay_static_public"));
    assert_eq!(hex(relay.fresh_pub().as_bytes()), value_in(VECTORS, "relay_fresh_public"));
    assert_eq!(hex(&prologue(&hash)), value_in(VECTORS, "seal_prologue"));
    let opener = [0x55u8; 32];
    assert_eq!(hex(&vector("opener_fresh_private")), hex(&opener));
    assert_eq!(
        hex(PublicKey::from(&StaticSecret::from(opener)).as_bytes()),
        value_in(VECTORS, "opener_fresh_public")
    );

    let open = an_open(true).encode();
    assert_eq!(hex(&open), value_in(VECTORS, "open"), "the open's layout");
    let sealed = seal_with(Zeroizing::new(opener), &relay.key_pub(), &relay.fresh_pub(), &hash, &open).unwrap();
    assert_eq!(hex(&sealed), value_in(VECTORS, "sealed_open"));
    assert_eq!(sealed.len().to_string(), value_in(VECTORS, "sealed_open_length"));
    assert_eq!(sealed.len(), open.len() + OVERHEAD);
    assert_eq!(&sealed[..32], &vector("opener_fresh_public")[..], "the opener's fresh value leads");
    let ask = OpenAsk { sealed: sealed.clone().try_into().unwrap() }.encode();
    assert_eq!(hex(&ask), value_in(VECTORS, "ask_open"), "the kind, then the seal");

    // And the relay's half opens it to the open it was made from.
    let opened = relay.unseal(&hash, &sealed).expect("the relay opens it");
    assert_eq!(opened, open);
    assert!(Open::decode(&opened) == Ok(an_open(true)));
}

#[test]
fn a_seal_opens_on_the_channel_it_was_made_over_and_on_no_other() {
    let relay = Relay::random(0x22);
    let open = an_open(true).encode();
    let sealed = relay.seal(&HASH, &open);
    assert_eq!(relay.unseal(&HASH, &sealed), Ok(open.to_vec()));
    let mut other = HASH;
    other[0] ^= 1;
    assert_eq!(relay.unseal(&other, &sealed), Err(NotOpened), "another channel's hash");
}

#[test]
fn a_seal_does_not_open_under_another_fresh_value_of_the_relay() {
    let relay = Relay::random(0x22);
    let sealed = relay.seal(&HASH, &an_open(true).encode());
    let later = Relay { key: relay.key.clone(), fresh: Relay::random(0x22).fresh };
    assert_eq!(later.unseal(&HASH, &sealed), Err(NotOpened));
}

#[test]
fn a_seal_does_not_open_under_another_relays_key() {
    let relay = Relay::random(0x22);
    let sealed = relay.seal(&HASH, &an_open(true).encode());
    let another = Relay { key: mont(&ed(0x23)), fresh: relay.fresh };
    assert_eq!(another.unseal(&HASH, &sealed), Err(NotOpened));
}

/// The one pattern, with the relay's fresh value replaced by one it did not send.
#[test]
fn a_seal_made_to_the_true_key_and_a_fresh_value_the_relay_did_not_send_does_not_open() {
    let relay = Relay::random(0x22);
    let not_sent = Relay::random(0x22).fresh_pub();
    let sealed = seal(&relay.key_pub(), &not_sent, &HASH, &an_open(true).encode()).unwrap();
    assert_eq!(relay.unseal(&HASH, &sealed), Err(NotOpened));
}

/// The one pattern, with the relay's key replaced by another.
#[test]
fn a_seal_made_to_the_true_fresh_value_and_another_key_does_not_open() {
    let relay = Relay::random(0x22);
    let sealed = seal(&mont_pub(&ed(0x23)), &relay.fresh_pub(), &HASH, &an_open(true).encode()).unwrap();
    assert_eq!(relay.unseal(&HASH, &sealed), Err(NotOpened));
}

#[test]
fn one_bit_changed_is_refused() {
    let relay = Relay::random(0x22);
    let sealed = relay.seal(&HASH, &an_open(false).encode());
    for bit in 0..sealed.len() * 8 {
        let mut changed = sealed.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        // Every refusal is the one value.
        assert_eq!(relay.unseal(&HASH, &changed), Err(NotOpened), "bit {bit}");
    }
    assert_eq!(relay.unseal(&HASH, &sealed[..sealed.len() - 1]), Err(NotOpened), "one byte short");
    assert_eq!(relay.unseal(&HASH, &[sealed.clone(), vec![0]].concat()), Err(NotOpened), "one byte more");
    assert_eq!(relay.unseal(&HASH, &[]), Err(NotOpened), "nothing");
}

#[test]
fn a_low_order_value_stops_either_side() {
    let relay = Relay::random(0x22);
    let open = an_open(true).encode();
    let sealed = relay.seal(&HASH, &open);
    for low in LOW_ORDER {
        let low = PublicKey::from(low);
        // The opener stops on the relay's fresh value, and on the relay's key.
        assert_eq!(seal(&relay.key_pub(), &low, &HASH, &open), Err(Closed::LowOrder));
        assert_eq!(seal(&low, &relay.fresh_pub(), &HASH, &open), Err(Closed::LowOrder));
        // The relay stops on the opener's fresh value.
        let mut forged = sealed.clone();
        forged[..32].copy_from_slice(low.as_bytes());
        assert_eq!(relay.unseal(&HASH, &forged), Err(NotOpened));
    }
}

#[test]
fn a_sealed_open_is_one_length_with_a_tag_or_without() {
    let relay = Relay::random(0x22);
    let with = relay.seal(&HASH, &an_open(true).encode());
    let without = relay.seal(&HASH, &an_open(false).encode());
    assert_eq!(an_open(true).encode().len(), OPEN_LEN);
    assert_eq!(an_open(false).encode().len(), OPEN_LEN);
    assert_eq!(with.len(), SEALED_OPEN_LEN);
    assert_eq!(without.len(), SEALED_OPEN_LEN);
    assert_eq!(OVERHEAD, SEAL_OVERHEAD, "the wire's length and the seal's agree");
    assert!(Open::decode(&relay.unseal(&HASH, &without).unwrap()) == Ok(an_open(false)));
}

#[test]
fn the_openers_fresh_value_is_new_for_each_open() {
    let relay = Relay::random(0x22);
    let open = an_open(true).encode();
    let (a, b) = (relay.seal(&HASH, &open), relay.seal(&HASH, &open));
    assert_ne!(a[..32], b[..32]);
    let shared = a.windows(32).find(|w| b.windows(32).any(|v| v == *w));
    assert!(shared.is_none(), "two seals of one open share 32 bytes");
}

/// The kept value is taken from the channel by value, once; the seal consumes it whether or not
/// it opened; and the slot reads as empty after.
#[test]
fn the_relays_half_consumes_the_kept_value_and_zeroes_it_whether_or_not_the_seal_opened() {
    fn zeroed_when_dropped<T: ZeroizeOnDrop>(_: &T) {}
    let relay_ed = ed(0x22);
    let key = mont(&relay_ed);
    for opens in [true, false] {
        let (caller, opening) = Caller::open(Some(&mont_pub(&relay_ed))).unwrap();
        let Opening::Complete { version, first, .. } = read_opening(&opening) else {
            panic!("whole");
        };
        let (mut rc, second) = RelayChannel::answer(&key, version, first).unwrap();
        let ch = caller.read_second(&second[2..]).unwrap();
        let mut sealed = seal(ch.relay_key(), ch.relay_fresh(), ch.hash(), &an_open(true).encode()).unwrap();
        if !opens {
            sealed[40] ^= 1;
        }
        let fresh = rc.take_fresh().expect("kept for the one ask");
        zeroed_when_dropped(&fresh.private);
        let hash = *rc.hash();
        assert_eq!(unseal(&key, fresh, &hash, &sealed).is_ok(), opens);
        assert!(rc.take_fresh().is_none(), "the slot reads as empty after");
    }
}
