// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a relay opens outward to, read without a socket: the class of address, the relay's own
//! addresses, and the operator's configuration, which no ask and no operator's request reaches.

use super::*;

fn v4(s: &str) -> IpAddr {
    IpAddr::V4(s.parse().unwrap())
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse().unwrap())
}

/// **Only an address reached from anywhere is opened to**, by the IANA special-purpose registries
/// and kotton-protocol's own two rules: one row each for loopback, link-local, a private range,
/// the shared range, the unspecified address and a multicast address, in IPv4 and in IPv6 (which
/// has no shared range; its unique-local range is its private one), and the documentation and
/// translation ranges beside them; and a public address of each family is.
#[test]
fn only_an_address_reached_from_anywhere_is_opened_to() {
    for (row, ip) in [
        ("loopback", v4("127.0.0.1")),
        ("link-local", v4("169.254.1.1")),
        ("private", v4("10.1.2.3")),
        ("private", v4("172.16.0.1")),
        ("private", v4("192.168.1.1")),
        ("shared", v4("100.64.0.1")),
        ("unspecified", v4("0.0.0.0")),
        ("multicast", v4("224.0.0.1")),
        ("broadcast", v4("255.255.255.255")),
        ("documentation", v4("203.0.113.7")),
        ("benchmarking", v4("198.18.0.1")),
        ("loopback", v6("::1")),
        ("link-local", v6("fe80::1")),
        ("private (unique-local)", v6("fc00::1")),
        ("private (unique-local)", v6("fd12:3456::1")),
        ("unspecified", v6("::")),
        ("multicast", v6("ff02::1")),
        ("an IPv4-mapped address", v6("::ffff:8.8.8.8")),
        ("documentation", v6("2001:db8::1")),
        ("6to4", v6("2002::1")),
    ] {
        assert!(!reached_from_anywhere(ip), "{row}: {ip} was read as reached from anywhere");
    }
    for ip in [v4("1.1.1.1"), v4("8.8.8.8"), v4("192.0.0.9"), v6("2606:4700::1111"), v6("2001:4860:4860::8888")] {
        assert!(reached_from_anywhere(ip), "{ip} was read as not reached from anywhere");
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
