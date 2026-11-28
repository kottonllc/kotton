// SPDX-License-Identifier: AGPL-3.0-or-later
//! The addresses and lists of kotton-protocol ("An address says its kind, and a key may have more
//! than one") held to their committed golden encodings, `vectors/address-v1.txt`: every entry
//! is made here from fixed values, and the file is what is made, byte for byte. Each list that
//! is no list is read and refused for the reason its name gives.

use crate::address::{Address, AddressList, Host, NoList, MAX_BODY, MAX_LIST_BYTES};
use std::net::{Ipv4Addr, Ipv6Addr};

const VECTORS: &str = include_str!("../vectors/address-v1.txt");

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

fn vector(name: &str) -> AddressList {
    let (_, hex) = vectors().into_iter().find(|(k, _)| k == name).unwrap_or_else(|| panic!("no vector {name}"));
    AddressList::from_hex(&hex).expect("hex")
}

fn v4() -> Host {
    Host::V4(Ipv4Addr::new(203, 0, 113, 9))
}

fn v6() -> Host {
    Host::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
}

fn name() -> Host {
    Host::Name("relay.example".into())
}

fn hex(bytes: &[u8]) -> String {
    AddressList::written(bytes.to_vec()).to_hex()
}

/// Bytes written as a list would be, without the writer's order or its checks: how each list
/// that is no list is made.
fn raw_list(count: u8, addresses: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![count];
    addresses.iter().for_each(|a| out.extend(a));
    out
}

fn raw_address(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A kind-1 address's body, written by hand so a refused one can be made.
fn relay_body(form: u8, port: u16, host: &[u8]) -> Vec<u8> {
    let mut b = vec![0, form];
    b.extend_from_slice(&port.to_be_bytes());
    b.extend_from_slice(host);
    b
}

/// Every list that is no list, by name, with the bytes and the refusal its reader gives.
fn refusals() -> Vec<(&'static str, Vec<u8>, NoList)> {
    let a = Address::Relay { tls: false, host: v4(), port: 7700 }.to_bytes();
    let b = Address::Relay { tls: true, host: name(), port: 443 }.to_bytes();
    let not = |why| NoList::NotWritten { kind: 1, why };
    let nine: Vec<Vec<u8>> = (1..=9u16).map(|p| Address::Relay { tls: false, host: v4(), port: p }.to_bytes()).collect();
    vec![
        ("no_list_out_of_order", raw_list(2, &[b.clone(), a.clone()]), NoList::OutOfOrder),
        ("no_list_repeat", raw_list(2, &[a.clone(), a.clone()]), NoList::Repeat),
        ("no_list_of_none", raw_list(0, &[]), NoList::NoAddress),
        ("no_list_of_nine", raw_list(9, &nine), NoList::TooMany(9)),
        ("no_list_address_of_513_bytes", raw_list(1, &[raw_address(9, &[0; MAX_BODY + 1])]), NoList::TooLong(513)),
        ("no_list_kind_0", raw_list(1, &[raw_address(0, &[1, 2])]), NoList::KindZero),
        ("no_list_length_past_its_end", {
            let mut cut = raw_list(1, std::slice::from_ref(&a));
            cut.pop();
            cut
        }, NoList::PastTheEnd),
        ("no_list_bytes_after_the_last", {
            let mut more = raw_list(1, std::slice::from_ref(&a));
            more.push(0);
            more
        }, NoList::Trailing),
        (
            "no_list_kind_1_port_0",
            raw_list(1, &[raw_address(1, &relay_body(1, 0, &[203, 0, 113, 9]))]),
            not("has a port of 0"),
        ),
        (
            "no_list_kind_1_name_in_upper_case",
            raw_list(1, &[raw_address(1, &relay_body(3, 443, b"Relay.example"))]),
            not("names a host outside the alphabet"),
        ),
        (
            "no_list_kind_1_name_with_an_underscore",
            raw_list(1, &[raw_address(1, &relay_body(3, 443, b"relay_example"))]),
            not("names a host outside the alphabet"),
        ),
        (
            "no_list_kind_1_name_whose_last_label_is_all_digits",
            raw_list(1, &[raw_address(1, &relay_body(3, 443, b"relay.42"))]),
            not("names a host outside the alphabet"),
        ),
        (
            "no_list_kind_1_ipv4_mapped",
            raw_list(1, &[raw_address(1, &relay_body(2, 443, &Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped().octets()))]),
            not("is an IPv4-mapped IPv6 address, a second spelling of an IPv4 address"),
        ),
        (
            "no_list_kind_1_of_no_length",
            raw_list(1, &[raw_address(1, &[])]),
            not("has no bytes"),
        ),
        (
            "no_list_kind_1_name_whose_last_label_reads_as_a_number",
            raw_list(1, &[raw_address(1, &relay_body(3, 443, b"relay.0x1f"))]),
            not("names a host outside the alphabet"),
        ),
        (
            "no_list_kind_1_neither_plain_nor_tls",
            raw_list(1, &[raw_address(1, &{
                let mut b = relay_body(1, 443, &[203, 0, 113, 9]);
                b[0] = 2;
                b
            })]),
            not("says neither plain nor TLS"),
        ),
        (
            "no_list_kind_1_form_that_is_none",
            raw_list(1, &[raw_address(1, &relay_body(4, 443, &[203, 0, 113, 9]))]),
            not("says a form of host that is none"),
        ),
        (
            "no_list_kind_1_ipv4_not_of_4_bytes",
            raw_list(1, &[raw_address(1, &relay_body(1, 443, &[203, 0, 113]))]),
            not("says IPv4 and is not 4 bytes of host"),
        ),
        (
            "no_list_kind_2_of_no_length",
            raw_list(1, &[raw_address(2, &[])]),
            NoList::NotWritten { kind: 2, why: "is too short for its form and its port" },
        ),
        (
            "no_list_kind_2_ipv4_mapped",
            raw_list(1, &[raw_address(2, &relay_body(2, 7710, &Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped().octets())[1..])]),
            NoList::NotWritten { kind: 2, why: "is an IPv4-mapped IPv6 address, a second spelling of an IPv4 address" },
        ),
    ]
}

/// What the file holds, made from its fixed values.
fn made() -> Vec<(String, String)> {
    let relay_v4 = Address::Relay { tls: false, host: v4(), port: 7700 };
    let relay_v6 = Address::Relay { tls: true, host: v6(), port: 443 };
    let relay_name = Address::Relay { tls: true, host: name(), port: 443 };
    let vault_v4 = Address::Vault { host: v4(), port: 7710 };
    let unknown = Address::Unknown { kind: 9, body: vec![0x01, 0x02, 0x03] };
    let unknown_empty = Address::Unknown { kind: 7, body: vec![] };
    let list_two = AddressList::write(&[relay_name.clone(), relay_v4.clone()]).expect("a list");
    let list_kept = AddressList::write(&[unknown.clone(), relay_v4.clone(), unknown_empty.clone()]).expect("a list");
    let mut made: Vec<(String, String)> = vec![
        ("address_kind_1_ipv4".into(), hex(&relay_v4.to_bytes())),
        ("address_kind_1_ipv6".into(), hex(&relay_v6.to_bytes())),
        ("address_kind_1_name".into(), hex(&relay_name.to_bytes())),
        ("address_kind_2_ipv4".into(), hex(&vault_v4.to_bytes())),
        ("address_kind_2_ipv6".into(), hex(&Address::Vault { host: v6(), port: 7710 }.to_bytes())),
        ("address_kind_2_name".into(), hex(&Address::Vault { host: name(), port: 7710 }.to_bytes())),
        ("address_kind_not_known".into(), hex(&unknown.to_bytes())),
        ("address_kind_not_known_of_no_length".into(), hex(&unknown_empty.to_bytes())),
        ("list_of_two".into(), list_two.to_hex()),
        ("list_with_kinds_not_known".into(), list_kept.to_hex()),
    ];
    made.extend(refusals().into_iter().map(|(n, b, _)| (n.to_string(), hex(&b))));
    made.push(("no_note_entry_longer_than_any_list".into(), hex(&[0; MAX_LIST_BYTES + 1])));
    made
}

/// The bytes a committed vector spells, read without the bound a list's text is read under.
fn raw_vector(name: &str) -> Vec<u8> {
    let hex = vector_hex(name);
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
}

#[test]
fn the_committed_address_vectors_are_what_the_encoding_makes() {
    let made = made();
    let printed: String = made.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
    // The `note_*` entries are signed, and made by kotton-crypto, which holds them too.
    let committed: Vec<(String, String)> = vectors().into_iter().filter(|(k, _)| !k.starts_with("note_")).collect();
    assert_eq!(committed, made, "vectors/address-v1.txt differs from what is made:\n{printed}");
}

/// **An entry longer than any list is not decoded**: its text is refused before it is read, so
/// what holds it is no note, and bytes that long are no list either way.
#[test]
fn bytes_longer_than_any_list_are_not_read_as_a_list() {
    let bytes = raw_vector("no_note_entry_longer_than_any_list");
    assert_eq!(bytes.len(), MAX_LIST_BYTES + 1);
    assert_eq!(AddressList::from_hex(&vector_hex("no_note_entry_longer_than_any_list")), None);
    assert!(serde_json::from_value::<AddressList>(serde_json::json!(vector_hex("no_note_entry_longer_than_any_list"))).is_err());
    assert!(AddressList::written(bytes).read().is_err());
    let longest = hex(&[0; MAX_LIST_BYTES]);
    assert!(AddressList::from_hex(&longest).is_some(), "the longest a list can be is read, and checked");
}

/// **A reach note's entry, signed as written** (kotton-protocol, "An address says its kind,
/// and a key may have more than one"): the committed signature verifies over the committed
/// signed bytes under the committed key; those bytes hold the entry's list framed as it is
/// written, the bytes of kinds not known and the one of length 0 included; and a change of any
/// one byte of them is refused.
#[test]
fn a_notes_entry_is_signed_as_its_list_is_written_and_one_byte_changed_is_refused() {
    let key: [u8; 32] = raw_vector("note_signer_ed25519_public").try_into().expect("32 bytes");
    let key = kotton_ed25519::VerifyingKey::from_bytes(&key).expect("a key");
    for (name, list) in [("note_entry_of_two", "list_of_two"), ("note_entry_with_kinds_not_known", "list_with_kinds_not_known")] {
        let signed = raw_vector(&format!("{name}_signed_bytes"));
        let sig: [u8; 64] = raw_vector(&format!("{name}_signature")).try_into().expect("64 bytes");
        let sig = kotton_ed25519::Signature::from_bytes(&sig);
        assert_eq!(key.verify(&signed, &sig), Ok(()), "{name}");
        let list = raw_vector(list);
        let mut framed = (list.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&list);
        assert!(signed.windows(framed.len()).any(|w| w == framed.as_slice()), "{name}: the list is signed as written");
        for i in 0..signed.len() {
            let mut bent = signed.clone();
            bent[i] ^= 1;
            assert!(key.verify(&bent, &sig).is_err(), "{name}: byte {i} changed still verifies");
        }
    }
}

#[test]
fn each_address_of_a_kind_this_build_knows_is_read_back_byte_for_byte() {
    for name in [
        "address_kind_1_ipv4",
        "address_kind_1_ipv6",
        "address_kind_1_name",
        "address_kind_2_ipv4",
        "address_kind_2_ipv6",
        "address_kind_2_name",
    ] {
        let one = AddressList::from_hex(&format!("01{}", vector_hex(name))).expect("hex");
        let read = one.read().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(read.len(), 1);
        assert_eq!(hex(&read[0].to_bytes()), vector_hex(name), "{name} is written back as it was read");
    }
    let texts = vector("list_of_two").texts().expect("a list");
    assert_eq!(texts, ["http://203.0.113.9:7700", "https://relay.example:443"]);
}

#[test]
fn an_address_of_a_kind_not_known_is_passed_over_by_its_length_and_kept() {
    let list = vector("list_with_kinds_not_known");
    let read = list.read().expect("a list that holds kinds not known is a list");
    assert_eq!(
        read,
        vec![
            Address::Relay { tls: false, host: v4(), port: 7700 },
            Address::Unknown { kind: 7, body: vec![] },
            Address::Unknown { kind: 9, body: vec![1, 2, 3] },
        ]
    );
    assert_eq!(list.relay_urls().unwrap(), ["http://203.0.113.9:7700"], "only kind 1 is dialled");
    assert_eq!(list.texts().unwrap()[1..], ["kind 7, 0 bytes", "kind 9, 3 bytes"]);
    let again: AddressList = serde_json::from_value(serde_json::to_value(&list).unwrap()).unwrap();
    assert_eq!(again.as_bytes(), list.as_bytes(), "handed on as the same bytes");
}

#[test]
fn each_list_that_is_no_list_is_refused_for_its_reason() {
    for (name, _, why) in refusals() {
        assert_eq!(vector(name).read(), Err(why), "{name}");
    }
}

fn vector_hex(name: &str) -> String {
    vectors().into_iter().find(|(k, _)| k == name).map(|(_, v)| v).unwrap_or_else(|| panic!("no vector {name}"))
}
