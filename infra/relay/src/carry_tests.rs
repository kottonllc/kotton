// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a relay opens outward to, read without a socket: the class of address, the relay's own
//! addresses, and the operator's configuration, which no ask and no operator's request reaches.

use super::*;
use std::time::Duration;

fn v4(s: &str) -> IpAddr {
    IpAddr::V4(s.parse().unwrap())
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse().unwrap())
}

/// **Only an address reached from anywhere is opened to**, by the IANA special-purpose registries
/// and kotton-protocol's own two rules: one row for every entry of each table the relay reads,
/// in IPv4 and IPv6, every exception the registries list as globally reachable inside a range that
/// is not, and a public address of each family. The rows name the protocol's classes where they
/// fall: loopback, link-local, a private range, the shared range (IPv4 only), the unspecified
/// address and a multicast address. `64:ff9b::/96` is read as the registry lists it, reached from
/// anywhere.
#[test]
fn only_an_address_reached_from_anywhere_is_opened_to() {
    for (row, ip) in [
        ("this network, the unspecified address", v4("0.0.0.0")),
        ("this network", v4("0.1.2.3")),
        ("private 10/8", v4("10.1.2.3")),
        ("shared", v4("100.64.0.1")),
        ("loopback", v4("127.0.0.1")),
        ("link-local", v4("169.254.1.1")),
        ("private 172.16/12", v4("172.16.0.1")),
        ("IETF protocol assignments 192.0.0/24", v4("192.0.0.1")),
        ("IETF protocol assignments, 192.0.0.8", v4("192.0.0.8")),
        ("documentation 192.0.2/24", v4("192.0.2.1")),
        ("6to4 relay anycast 192.88.99/24", v4("192.88.99.1")),
        ("private 192.168/16", v4("192.168.1.1")),
        ("benchmarking 198.18/15", v4("198.19.0.1")),
        ("documentation 198.51.100/24", v4("198.51.100.7")),
        ("documentation 203.0.113/24", v4("203.0.113.7")),
        ("multicast", v4("224.0.0.1")),
        ("reserved 240/4", v4("240.0.0.1")),
        ("limited broadcast", v4("255.255.255.255")),
        ("unspecified", v6("::")),
        ("loopback", v6("::1")),
        ("IPv4-mapped", v6("::ffff:8.8.8.8")),
        ("local-use translation 64:ff9b:1::/48", v6("64:ff9b:1::1")),
        ("discard-only 100::/64", v6("100::1")),
        ("dummy prefix 100:0:0:1::/64", v6("100:0:0:1::1")),
        ("IETF protocol assignments 2001::/23", v6("2001::1")),
        ("benchmarking 2001:2::/48, in 2001::/23", v6("2001:2::1")),
        ("documentation 2001:db8::/32", v6("2001:db8::1")),
        ("6to4", v6("2002::1")),
        ("documentation 3fff::/20", v6("3fff::1")),
        ("segment routing 5f00::/16", v6("5f00::1")),
        ("unique-local", v6("fc00::1")),
        ("unique-local", v6("fd12:3456::1")),
        ("link-local", v6("fe80::1")),
        ("multicast", v6("ff02::1")),
    ] {
        assert!(!reached_from_anywhere(ip), "{row}: {ip} was read as reached from anywhere");
    }
    for (row, ip) in [
        ("192.0.0.9", v4("192.0.0.9")),
        ("192.0.0.10", v4("192.0.0.10")),
        ("2001:1::1", v6("2001:1::1")),
        ("2001:1::2", v6("2001:1::2")),
        ("2001:1::3", v6("2001:1::3")),
        ("2001:3::/32", v6("2001:3::1")),
        ("2001:4:112::/48", v6("2001:4:112::1")),
        ("2001:20::/28", v6("2001:20::1")),
        ("2001:30::/28", v6("2001:30::1")),
        ("64:ff9b::/96, as the registry lists it", v6("64:ff9b::808:808")),
        ("public", v4("1.1.1.1")),
        ("public", v4("8.8.8.8")),
        ("public", v6("2606:4700::1111")),
        ("public", v6("2001:4860:4860::8888")),
    ] {
        assert!(reached_from_anywhere(ip), "{row}: {ip} was read as not reached from anywhere");
    }
}

/// **An address outside the class is opened to only where the operator named it**, by address
/// and port; and an address of the relay itself is never opened to, even where named: the
/// address its listener is bound to, any address of this machine at its port where it is bound
/// to the unspecified address, and an address of its own line.
#[test]
fn an_address_outside_the_class_is_opened_to_only_where_named_and_the_relays_own_never() {
    let named: SocketAddr = "127.0.0.1:7801".parse().unwrap();
    let bound: SocketAddr = "127.0.0.1:7800".parse().unwrap();
    let outward = Outward::new(vec![named, bound], 1, Own { bound: Some(bound), line: Vec::new() });
    assert!(outward.opens_to(named), "named by the operator");
    assert!(!outward.opens_to("127.0.0.1:7802".parse().unwrap()), "the same class, at a port not named");
    assert!(!outward.opens_to(bound), "the relay's own listener, even named");
    assert!(Outward::default().named().is_empty(), "empty until named");
    assert!(!Outward::default().opens_to(named), "nothing outside the class until named");

    let everywhere = Outward::new(
        vec!["127.0.0.1:7900".parse().unwrap()],
        1,
        Own { bound: Some("0.0.0.0:7900".parse().unwrap()), line: vec![(Host::V4([1, 1, 1, 1].into()), 443)] },
    );
    assert!(!everywhere.opens_to("127.0.0.1:7900".parse().unwrap()), "an address of this machine at the relay's port");
    assert!(!everywhere.opens_to("1.1.1.1:443".parse().unwrap()), "an address of the relay's own line");
    assert!(everywhere.opens_to("1.1.1.1:444".parse().unwrap()), "the same host at another port is another's");

    // An address named, or the relay's own, in its IPv4-mapped spelling is the same address.
    let own: SocketAddr = "127.0.0.1:7950".parse().unwrap();
    let mapped_own: SocketAddr = "[::ffff:127.0.0.1]:7950".parse().unwrap();
    let mapped_far: SocketAddr = "[::ffff:127.0.0.1]:7951".parse().unwrap();
    let spelled = Outward::new(vec![mapped_own, mapped_far], 1, Own { bound: Some(own), line: Vec::new() });
    assert!(!spelled.opens_to(own), "the relay's own address, named in its mapped spelling");
    assert!(!spelled.opens_to(mapped_own), "the relay's own address, asked in its mapped spelling");
    assert!(spelled.opens_to("127.0.0.1:7951".parse().unwrap()), "an address named in its mapped spelling");
    assert!(spelled.opens_to(mapped_far), "an address named, asked in its mapped spelling");
    // The class is read on the address as it arrived: a mapped address is in the mapped range.
    assert!(!Outward::default().opens_to("[::ffff:8.8.8.8]:443".parse().unwrap()), "a mapped public address");
    assert!(Outward::default().opens_to("8.8.8.8:443".parse().unwrap()), "the control: the address it maps");
    let bound_mapped = Outward::new(Vec::new(), 1, Own { bound: Some(mapped_own), line: Vec::new() });
    assert!(bound_mapped.is_own(own), "a listener bound in the mapped spelling");

    let by_name = Outward::new(Vec::new(), 1, Own { bound: None, line: vec![(Host::Name("relay.example".into()), 443)] });
    assert!(by_name.names_own("relay.example", 443));
    assert!(!by_name.names_own("relay.example", 444));
}

/// **As many at once as the operator set**: places are taken and given back.
#[test]
fn a_relay_carries_as_many_at_once_as_its_operator_set() {
    let outward = Outward::new(Vec::new(), 2, Own::default());
    let (a, b) = (outward.place(), outward.place());
    assert!(a.is_some() && b.is_some());
    assert!(outward.place().is_none(), "a third past the operator's two");
    drop(a);
    assert!(outward.place().is_some(), "a place given back is taken again");
}

/// **No ask and no operator's request names an address the relay carries to.** The operator's
/// requests, in every form, carry no field but the rule and its keys; and a relay that answered
/// each, and an ask to be carried naming an address, carries to what its configuration named and
/// to nothing more.
#[tokio::test]
async fn no_ask_and_no_host_verb_names_an_address_the_relay_carries_to() {
    use kotton_wire::rendezvous::{AdmissionRule, RelayOperatorRequest};
    let requests = [
        RelayOperatorRequest::ReadRule,
        RelayOperatorRequest::SetRule { rule: AdmissionRule::PeopleIInvite, mine: None, invited: None, opens: None },
    ];
    for request in &requests {
        let json: serde_json::Value = serde_json::to_value(request).unwrap();
        let fields: Vec<String> = match &json {
            serde_json::Value::Object(outer) => outer
                .values()
                .flat_map(|inner| inner.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default())
                .collect(),
            _ => Vec::new(),
        };
        for field in fields {
            assert!(["rule", "mine", "invited", "opens"].contains(&field.as_str()), "an operator's request names {field}");
        }
    }
    let named: SocketAddr = "127.0.0.1:7811".parse().unwrap();
    let (addr, state, op) = crate::channel::tests::serve_carrying(vec![named], 4).await;
    for (n, request) in requests.iter().enumerate() {
        let (status, _) = crate::rule_tests::operator_says(&addr, &op, request, crate::rule_tests::now() + n as i64).await;
        assert_eq!(status, 200);
    }
    let elsewhere: SocketAddr = "127.0.0.1:7812".parse().unwrap();
    let _ = crate::channel::tests::carry_to(&addr, &[elsewhere], None, None).await;
    assert_eq!(state.outward.named(), &[named], "what the relay carries to is what its configuration named");
    assert!(!state.outward.opens_to(elsewhere), "an ask named an address the relay now carries to");
}

/// **What the relay reads of a far machine is bounded as its route's reads are**: a far machine
/// whose message is longer than one channel frame ends that connection, even where the message
/// begins with a second message the relay would take. The control: the same second message, alone,
/// is taken.
#[tokio::test]
async fn a_far_message_longer_than_one_channel_frame_ends_that_connection() {
    use futures_util::SinkExt as _;
    use tokio_tungstenite::tungstenite::Message as TMessage;
    async fn far(pad: usize) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = l.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut got = Vec::new();
            while got.len() < 1 + 2 + 32 {
                match futures_util::StreamExt::next(&mut ws).await {
                    Some(Ok(TMessage::Binary(b))) => got.extend(b),
                    _ => return,
                }
            }
            let key = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
            let (_rc, second) = RelayChannel::answer(&key, got[0], &got[3..35]).unwrap();
            let mut message = second.clone();
            message.resize(second.len() + pad, 0);
            let _ = ws.send(TMessage::Binary(message)).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        addr
    }
    let outward = Outward::new(Vec::new(), 1, Own::default());
    let long = far(crate::channel::MAX_MESSAGE).await;
    let (h, p) = (Host::V4([127, 0, 0, 1].into()), long.port());
    let named = Outward::new(vec![long], 1, Own::default());
    assert!(one(h.clone(), p, None, 1, &named).await.is_none(), "a message past one frame was read");
    let short = far(0).await;
    let named = Outward::new(vec![short], 1, Own::default());
    assert!(one(h, short.port(), None, 1, &named).await.is_some(), "the control: the second message alone is taken");
    drop(outward);
}

/// **An ask out of its one form, or naming a key the tree's rule refuses, connects to nothing**:
/// a padding byte set, a list that is no list, and a key of small order, each under a tag that
/// stands, are answered not admitted, and the listener the relay's operator named took no
/// connection.
#[tokio::test]
async fn an_ask_out_of_its_form_or_naming_a_refused_key_connects_to_nothing() {
    use kotton_wire::address::{Address, AddressList};
    use kotton_wire::relay::{carry_tag_input, Answer, Carry};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let named = l.local_addr().unwrap();
    let took = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let t = std::sync::Arc::clone(&took);
    tokio::spawn(async move {
        while let Ok((_s, _)) = l.accept().await {
            t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let (addr, _state, _op) = crate::channel::tests::serve_carrying(vec![named], 4).await;
    let list = AddressList::write(&[Address::Relay { tls: false, host: Host::V4([127, 0, 0, 1].into()), port: named.port() }]).unwrap();
    let mine = crate::channel::tests::CARRY_MINE;
    let made = |hash: &[u8; 32], far: Option<[u8; 32]>, list: &AddressList| {
        let tag = crate::channel::tests::tag(&mine, &carry_tag_input(hash, far.as_ref(), list.as_bytes()));
        Carry { far, tag, list: list.clone() }.encode().unwrap()
    };
    let small_order = kotton_ed25519::refused::SMALL_ORDER_KEYS[4];
    type MakeAsk<'a> = Box<dyn Fn(&[u8; 32]) -> Vec<u8> + 'a>;
    let cases: Vec<(&str, MakeAsk)> = vec![
        ("a padding byte set", Box::new(|h| {
            let mut ask = made(h, None, &list);
            *ask.last_mut().unwrap() = 1;
            ask
        })),
        ("a list that is no list", Box::new(|h| {
            let mut ask = made(h, None, &list);
            ask[65] = 0;
            ask
        })),
        ("a key the rule refuses", Box::new(|h| made(h, Some(small_order), &list))),
    ];
    for (what, ask) in cases {
        let (mut conn, mut ch) = crate::channel::tests::channel(&addr).await;
        let bytes = ask(ch.hash());
        assert_eq!(crate::channel::tests::ask(&mut conn, &mut ch, &bytes).await, Some(Answer::NotAdmitted), "{what}");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(took.load(std::sync::atomic::Ordering::SeqCst), 0, "an ask refused connected to something");
}
