// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a Mac's routing table says of the network, as the bytes `sysctl` hands back: the default
//! route's router, that router's hardware address among the neighbours, and the address this
//! computer holds on its network. Every decision is here and is made of bytes alone, so that every
//! platform's tests hold it; `macos` makes the call, and binds each number below to the system's.
//!
//! A table is a run of messages, each a header and then the socket addresses its `addrs` bits name,
//! in the bits' order. A socket address begins with its own length, and is padded to four bytes;
//! one of length 0 takes four.

use std::cmp::Reverse;
use std::net::Ipv4Addr;

use kotton_net::transport::quic::OnLink;

use super::{on_the_link_of, told, HomeNetworkHere};
use crate::local_door::RouterKey;

/// A table's name to `sysctl`: `CTL_NET`, `PF_ROUTE`, 0, `AF_INET`, which table, and of what.
pub(super) type Name = [i32; 6];

pub(super) const CTL_NET: i32 = 4;
pub(super) const PF_ROUTE: i32 = 17;
pub(super) const AF_INET: u8 = 2;
pub(super) const AF_LINK: u8 = 18;
/// The routes that have a flag, and the addresses of an interface.
pub(super) const NET_RT_FLAGS: i32 = 2;
pub(super) const NET_RT_IFLIST: i32 = 3;

pub(super) const RTM_VERSION: u8 = 5;
pub(super) const RTM_GET: u8 = 4;
pub(super) const RTM_NEWADDR: u8 = 12;

pub(super) const RTF_UP: i32 = 0x1;
pub(super) const RTF_GATEWAY: i32 = 0x2;
pub(super) const RTF_LLINFO: i32 = 0x400;
pub(super) const RTF_IFSCOPE: i32 = 0x100_0000;

/// Where a message's socket addresses are among its `addrs` bits.
pub(super) const DST: usize = 0;
pub(super) const GATEWAY: usize = 1;
pub(super) const NETMASK: usize = 2;
pub(super) const IFA: usize = 5;
pub(super) const RTAX_MAX: usize = 8;

/// Where a message's header holds its version and type, after its length; and where a route's
/// (`rt_msghdr`) and an address's (`ifa_msghdr`) hold the rest, and end.
pub(super) const VERSION_AT: usize = 2;
pub(super) const TYPE_AT: usize = 3;
pub(super) const ROUTE: Header = Header { kind: RTM_GET, index: 4, flags: 8, addrs: 12, size: 92 };
pub(super) const ADDRESS: Header = Header { kind: RTM_NEWADDR, index: 12, flags: 8, addrs: 4, size: 20 };

pub(super) struct Header {
    pub(super) kind: u8,
    pub(super) index: usize,
    pub(super) flags: usize,
    pub(super) addrs: usize,
    pub(super) size: usize,
}

/// One message: the interface it is of, its flags, and its socket addresses, each empty where the
/// message has none.
struct Message<'a> {
    interface: u16,
    flags: i32,
    addresses: [&'a [u8]; RTAX_MAX],
}

/// The network this computer is on, of the tables `read` gives. An interface's addresses are read
/// only for a router that `is_home` says yes to.
pub(super) fn here_of_the_tables(
    read: impl Fn(Name) -> Option<Vec<u8>>,
    is_home: impl FnOnce(RouterKey) -> bool,
) -> HomeNetworkHere {
    let table = |which, of| read([CTL_NET, PF_ROUTE, 0, AF_INET.into(), which, of]);
    let found = || {
        let (gateway, interface) = default_router(&table(NET_RT_FLAGS, RTF_GATEWAY)?)?;
        let mac = hardware_address(&table(NET_RT_FLAGS, RTF_LLINFO)?, gateway, interface)?;
        Some((gateway, interface, RouterKey::of_gateway_mac(mac)))
    };
    let Some((gateway, interface, router)) = found() else { return HomeNetworkHere::default() };
    if !is_home(router) {
        return HomeNetworkHere { router: Some(router), on: None };
    }
    let on = table(NET_RT_IFLIST, interface.into()).and_then(|table| address_towards(&table, gateway, interface));
    told(Some(router), on)
}

/// The router of the default route, and the interface it is reached through. A route of one
/// interface alone (`RTF_IFSCOPE`) is not the default one. Of several to `0.0.0.0` the narrowest is
/// what is sent by; where that one has no router's address there is none.
fn default_router(routes: &[u8]) -> Option<(Ipv4Addr, u16)> {
    let default = messages(routes, ROUTE)
        .filter(|route| route.flags & (RTF_UP | RTF_GATEWAY | RTF_IFSCOPE) == RTF_UP | RTF_GATEWAY)
        .filter(|route| ipv4(route.addresses[DST]) == Some(Ipv4Addr::UNSPECIFIED))
        .max_by_key(|route| mask(route.addresses[NETMASK]))?;
    let gateway = ipv4(default.addresses[GATEWAY]).filter(|gateway| !gateway.is_unspecified())?;
    Some((gateway, default.interface))
}

/// The hardware address held for `gateway` on `interface`, or none where the table holds none.
fn hardware_address(neighbours: &[u8], gateway: Ipv4Addr, interface: u16) -> Option<[u8; 6]> {
    messages(neighbours, ROUTE)
        .filter(|row| ipv4(row.addresses[DST]) == Some(gateway))
        .find_map(|row| six_bytes_on(row.addresses[GATEWAY], interface))
}

/// The address `interface` holds on the network that holds `gateway`: of several, the first of
/// those whose network is the smallest.
fn address_towards(addresses: &[u8], gateway: Ipv4Addr, interface: u16) -> Option<OnLink> {
    messages(addresses, ADDRESS)
        .filter(|message| message.interface == interface)
        .filter_map(|message| {
            let prefix = prefix_of(mask(message.addresses[NETMASK]))?;
            Some((prefix, on_the_link_of(gateway, ipv4(message.addresses[IFA])?, prefix)?))
        })
        .min_by_key(|(prefix, _)| Reverse(*prefix))
        .map(|(_, on)| on)
}

/// The messages of `table` that `header` is the header of. One of another type or version is passed
/// over by its own length; one of no length, or that runs past the end, ends the table.
fn messages(table: &[u8], header: Header) -> impl Iterator<Item = Message<'_>> {
    let mut rest = table;
    let each = std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes(bytes_at(rest, 0)?));
        let (message, after) = rest.split_at_checked(length).filter(|_| length > 0)?;
        rest = after;
        Some(message)
    });
    each.filter_map(move |message| {
        let [version] = bytes_at(message, VERSION_AT)?;
        let [kind] = bytes_at(message, TYPE_AT)?;
        if (version, kind) != (RTM_VERSION, header.kind) {
            return None;
        }
        Some(Message {
            interface: u16::from_ne_bytes(bytes_at(message, header.index)?),
            flags: i32::from_ne_bytes(bytes_at(message, header.flags)?),
            addresses: addresses(message.get(header.size..)?, i32::from_ne_bytes(bytes_at(message, header.addrs)?)),
        })
    })
}

/// The socket addresses in `rest`, which `named` has a bit for each of.
fn addresses(mut rest: &[u8], named: i32) -> [&[u8]; RTAX_MAX] {
    std::array::from_fn(|bit| {
        if named & (1 << bit) == 0 {
            return &[][..];
        }
        let length = rest.first().map_or(0, |length| usize::from(*length));
        let address = rest.get(..length).unwrap_or_default();
        rest = rest.get(length.max(1).next_multiple_of(4)..).unwrap_or_default();
        address
    })
}

fn bytes_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

/// The address in a `sockaddr_in`, or none where it is one of another kind.
fn ipv4(address: &[u8]) -> Option<Ipv4Addr> {
    (*address.get(1)? == AF_INET).then_some(())?;
    bytes_at::<4>(address, 4).map(Ipv4Addr::from)
}

/// The mask in a `sockaddr_in` that is cut after its last byte that is not zero. Its family is not
/// written, and may be anything.
fn mask(address: &[u8]) -> u32 {
    u32::from_be_bytes(std::array::from_fn(|byte| address.get(4 + byte).copied().unwrap_or(0)))
}

/// How many leading bits `mask` is, or none where it has a hole.
fn prefix_of(mask: u32) -> Option<u8> {
    (mask.count_ones() == mask.leading_ones()).then_some(mask.leading_ones() as u8)
}

/// The hardware address a row may hold in place of the real one. A row whose hardware address is this
/// placeholder names no router.
const PLACEHOLDER: [u8; 6] = [2, 0, 0, 0, 0, 0];

/// The hardware address in a `sockaddr_dl` of `interface`: its name's length and its address's come
/// before the two, run together. None where it is not six bytes, or is no one computer's.
fn six_bytes_on(link: &[u8], interface: u16) -> Option<[u8; 6]> {
    let [_, AF_LINK, a, b, _, name, 6, _, data @ ..] = link else { return None };
    let mac = bytes_at(data, usize::from(*name))?;
    let names_one = ![[0; 6], [0xff; 6], PLACEHOLDER].contains(&mac);
    (u16::from_ne_bytes([*a, *b]) == interface && names_one).then_some(mac)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    const HOME: [u8; 6] = [0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03];
    const ROUTER: [u8; 4] = [192, 168, 4, 1];
    const SELF: [u8; 4] = [192, 168, 4, 31];
    /// The interface everything is on, and the flags of a default route.
    const EN0: u16 = 11;
    const DEFAULT: i32 = RTF_UP | RTF_GATEWAY | 0x800;

    fn inet(ip: [u8; 4]) -> Vec<u8> {
        let mut address = vec![16, AF_INET, 0, 0];
        address.extend(ip);
        address.resize(16, 0);
        address
    }

    /// A mask as the system writes one: `bytes` of it, and a family that is none.
    fn cut(bytes: &[u8]) -> Vec<u8> {
        [&[4 + bytes.len() as u8, 0xff, 0xff, 0xff], bytes].concat()
    }

    fn link(interface: u16, name: &str, hardware: &[u8]) -> Vec<u8> {
        let [a, b] = interface.to_ne_bytes();
        let mut address = vec![20, AF_LINK, a, b, 6, name.len() as u8, hardware.len() as u8, 0];
        address.extend(name.bytes().chain(hardware.iter().copied()));
        address.resize(20, 0);
        address
    }

    fn message(header: Header, interface: u16, flags: i32, named: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut message = vec![0; header.size];
        for (_, address) in named {
            message.extend(address);
            message.resize(message.len().next_multiple_of(4) + if address.is_empty() { 4 } else { 0 }, 0);
        }
        let length = message.len() as u16;
        message[..2].copy_from_slice(&length.to_ne_bytes());
        (message[VERSION_AT], message[TYPE_AT]) = (RTM_VERSION, header.kind);
        message[header.index..][..2].copy_from_slice(&interface.to_ne_bytes());
        message[header.flags..][..4].copy_from_slice(&flags.to_ne_bytes());
        let bits = named.iter().fold(0i32, |bits, (bit, _)| bits | 1 << bit);
        message[header.addrs..][..4].copy_from_slice(&bits.to_ne_bytes());
        message
    }

    fn route(interface: u16, flags: i32, gateway: Vec<u8>, mask: Vec<u8>) -> Vec<u8> {
        message(ROUTE, interface, flags, &[(DST, inet([0; 4])), (GATEWAY, gateway), (NETMASK, mask)])
    }

    fn neighbour(ip: [u8; 4], link: Vec<u8>) -> Vec<u8> {
        message(ROUTE, EN0, RTF_UP | RTF_LLINFO, &[(DST, inet(ip)), (GATEWAY, link)])
    }

    fn address(interface: u16, ip: [u8; 4], mask: &[u8]) -> Vec<u8> {
        message(ADDRESS, interface, 0, &[(NETMASK, cut(mask)), (IFA, inet(ip)), (7, inet([192, 168, 7, 255]))])
    }

    /// The three tables of a Mac at home.
    #[derive(Clone)]
    struct Tables {
        routes: Vec<u8>,
        neighbours: Vec<u8>,
        addresses: Vec<u8>,
    }

    fn at_home() -> Tables {
        let elsewhere = message(ROUTE, EN0, DEFAULT, &[(DST, inet([10, 9, 0, 0])), (GATEWAY, inet([192, 168, 4, 2])), (NETMASK, cut(&[255, 255]))]);
        // What an interface's table begins with: a message of the interface's own.
        let mut interface = message(ADDRESS, EN0, 0, &[(4, link(EN0, "en0", &HOME))]);
        interface[TYPE_AT] = 0xe;
        Tables {
            routes: [elsewhere, route(EN0, DEFAULT, inet(ROUTER), vec![])].concat(),
            neighbours: [neighbour([192, 168, 4, 9], link(EN0, "", &[2; 6])), neighbour(ROUTER, link(EN0, "", &HOME))].concat(),
            addresses: [interface, address(EN0, SELF, &[255, 255, 252])].concat(),
        }
    }

    fn here(tables: &Tables) -> HomeNetworkHere {
        let read = |name: Name| match name {
            [CTL_NET, PF_ROUTE, 0, 2, NET_RT_FLAGS, RTF_GATEWAY] => Some(tables.routes.clone()),
            [CTL_NET, PF_ROUTE, 0, 2, NET_RT_FLAGS, RTF_LLINFO] => Some(tables.neighbours.clone()),
            [CTL_NET, PF_ROUTE, 0, 2, NET_RT_IFLIST, 11] => Some(tables.addresses.clone()),
            _ => None,
        };
        here_of_the_tables(read, |_| true)
    }

    fn told_at(on: &str) -> HomeNetworkHere {
        HomeNetworkHere { router: Some(RouterKey::of_gateway_mac(HOME)), on: Some(on.parse().unwrap()) }
    }

    /// **What a Mac holds of the default route is the router's mark and this computer's address on
    /// that router's network**; and a hardware address after an interface's name is the same one.
    #[test]
    fn what_a_mac_holds_is_the_router_and_the_address_on_its_network() {
        assert_eq!(here(&at_home()), told_at("192.168.4.31/22"));
        let named = neighbour(ROUTER, link(EN0, "en0", &HOME));
        assert_eq!(here(&Tables { neighbours: named, ..at_home() }), told_at("192.168.4.31/22"));
    }

    /// **An interface's addresses are read only for a router that is home's**, and a table that
    /// cannot be read is no network.
    #[test]
    fn the_address_is_read_only_for_a_router_the_caller_calls_home() {
        let asked = RefCell::new(Vec::new());
        let tables = at_home();
        let read = |name: Name| {
            asked.borrow_mut().push(name[4..].to_vec());
            Some(if name[5] == RTF_GATEWAY { tables.routes.clone() } else { tables.neighbours.clone() })
        };
        let here = here_of_the_tables(read, |_| false);
        assert_eq!(here, HomeNetworkHere { on: None, ..told_at("192.168.4.31/22") });
        assert_eq!(asked.take(), [[NET_RT_FLAGS, RTF_GATEWAY], [NET_RT_FLAGS, RTF_LLINFO]]);
        assert_eq!(here_of_the_tables(|_| None, |_| true), HomeNetworkHere::default());
    }

    /// A tunnel's default route has a link for a gateway, or a router no neighbour is; and one that
    /// takes half of every address beside the router's route is what is sent by.
    #[test]
    fn a_default_route_through_a_tunnel_or_with_no_router_is_no_network() {
        let home = route(EN0, DEFAULT, inet(ROUTER), vec![]);
        let half = route(20, DEFAULT, inet([10, 8, 0, 1]), cut(&[128]));
        for (why, routes) in [
            ("no route", vec![]),
            ("a link for a gateway", route(20, DEFAULT, link(20, "utun4", &[]), vec![])),
            ("a tunnel's router", route(20, DEFAULT, inet([10, 8, 0, 1]), vec![])),
            ("no router between", route(EN0, DEFAULT, inet([0; 4]), vec![])),
            ("not a router's route", route(EN0, RTF_UP, inet(ROUTER), vec![])),
            ("not up", route(EN0, RTF_GATEWAY, inet(ROUTER), vec![])),
            ("a tunnel's half, first", [half.clone(), home.clone()].concat()),
            ("a tunnel's half, last", [home, half].concat()),
        ] {
            assert_eq!(here(&Tables { routes, ..at_home() }), HomeNetworkHere::default(), "{why}");
        }
    }

    #[test]
    fn a_scoped_default_is_not_the_route() {
        let scoped = |interface, gateway| route(interface, DEFAULT | RTF_IFSCOPE, gateway, vec![]);
        let routes = scoped(EN0, inet(ROUTER));
        assert_eq!(here(&Tables { routes, ..at_home() }), HomeNetworkHere::default());
        let routes = [scoped(12, inet([10, 0, 0, 1])), at_home().routes].concat();
        assert_eq!(here(&Tables { routes, ..at_home() }), told_at("192.168.4.31/22"));
    }

    #[test]
    fn a_router_whose_row_is_not_held_is_no_router() {
        for (why, neighbours) in [
            ("no row", neighbour([192, 168, 4, 9], link(EN0, "", &HOME))),
            ("another interface's row", neighbour(ROUTER, link(12, "", &HOME))),
            ("no hardware address", neighbour(ROUTER, link(EN0, "", &[]))),
            ("eight bytes", neighbour(ROUTER, link(EN0, "", &[3; 8]))),
            ("all zero", neighbour(ROUTER, link(EN0, "", &[0; 6]))),
            ("all ones", neighbour(ROUTER, link(EN0, "", &[0xff; 6]))),
            ("the placeholder", neighbour(ROUTER, link(EN0, "", &[2, 0, 0, 0, 0, 0]))),
            ("not a link", neighbour(ROUTER, inet(ROUTER))),
        ] {
            assert_eq!(here(&Tables { neighbours, ..at_home() }), HomeNetworkHere::default(), "{why}");
        }
    }

    #[test]
    fn the_address_is_the_one_whose_network_holds_the_router() {
        let (other, own) = (address(EN0, [10, 1, 2, 3], &[255]), address(EN0, SELF, &[255, 255, 252]));
        let (wide, second) = (address(EN0, [192, 168, 9, 9], &[255, 255]), address(EN0, [192, 168, 4, 32], &[255, 255, 252]));
        let addresses = [wide, other.clone(), own, second].concat();
        assert_eq!(here(&Tables { addresses, ..at_home() }), told_at("192.168.4.31/22"));
        for (why, addresses) in [
            ("another network's", other),
            ("another interface's", address(12, SELF, &[255, 255, 252])),
            ("a public one", address(EN0, [8, 8, 8, 8], &[])),
            ("none", vec![]),
        ] {
            assert_eq!(here(&Tables { addresses, ..at_home() }), HomeNetworkHere::default(), "{why}");
        }
    }

    /// **A network whose address is public is not told**, though its router and its row are there.
    #[test]
    fn a_network_whose_address_is_public_is_not_told() {
        let router = [203, 0, 113, 1];
        let tables = Tables {
            routes: route(EN0, DEFAULT, inet(router), vec![]),
            neighbours: neighbour(router, link(EN0, "", &HOME)),
            addresses: address(EN0, [203, 0, 113, 31], &[255, 255, 255]),
        };
        assert_eq!(here(&tables), HomeNetworkHere::default());
    }

    /// A mask's socket address ends after the last byte that is not zero, and what follows it is
    /// still found.
    #[test]
    fn a_shortened_netmask_reads_as_its_leading_bytes() {
        let whole = inet([255, 255, 255, 0]);
        for (written, bits) in [
            (vec![], 0),
            (cut(&[255]), 8),
            (cut(&[255, 255]), 16),
            (cut(&[255, 255, 252]), 22),
            (cut(&[255, 255, 255, 128]), 25),
            (whole, 24),
        ] {
            let table = message(ADDRESS, EN0, 0, &[(NETMASK, written), (IFA, inet(SELF))]);
            let read = messages(&table, ADDRESS).next().unwrap();
            assert_eq!(prefix_of(mask(read.addresses[NETMASK])), Some(bits));
            assert_eq!(ipv4(read.addresses[IFA]), Some(SELF.into()), "after a mask of {bits} bits");
        }
    }

    #[test]
    fn a_mask_with_a_hole_is_no_prefix() {
        assert_eq!(prefix_of(0xff00_ff00), None);
        let addresses = address(EN0, SELF, &[255, 0, 255]);
        assert_eq!(here(&Tables { addresses, ..at_home() }), HomeNetworkHere::default());
    }

    /// Each table cut after every byte, and messages whose own length or whose addresses' is wrong:
    /// what is not whole is not there.
    #[test]
    fn a_dump_cut_anywhere_is_read_without_a_panic() {
        let home = at_home();
        for cut in 0..home.routes.len() {
            let routes = home.routes[..cut].to_vec();
            assert_eq!(here(&Tables { routes, ..home.clone() }), HomeNetworkHere::default(), "routes at {cut}");
        }
        for cut in 0..home.neighbours.len() {
            let neighbours = home.neighbours[..cut].to_vec();
            assert_eq!(here(&Tables { neighbours, ..home.clone() }), HomeNetworkHere::default(), "neighbours at {cut}");
        }
        for cut in 0..home.addresses.len() {
            let addresses = home.addresses[..cut].to_vec();
            assert_eq!(here(&Tables { addresses, ..home.clone() }), HomeNetworkHere::default(), "addresses at {cut}");
        }
        let row = route(EN0, DEFAULT, inet(ROUTER), vec![]);
        for length in 0..row.len() as u16 + 8 {
            let mut routes = row.clone();
            routes[..2].copy_from_slice(&length.to_ne_bytes());
            here(&Tables { routes, ..home.clone() });
        }
        for length in 0..=u8::MAX {
            let mut routes = row.clone();
            routes[ROUTE.size] = length;
            here(&Tables { routes, ..home.clone() });
        }
    }

    #[test]
    fn a_message_of_another_version_is_passed_over() {
        let mut other = route(EN0, DEFAULT, inet([192, 168, 4, 9]), vec![]);
        other[VERSION_AT] = 4;
        assert_eq!(here(&Tables { routes: other.clone(), ..at_home() }), HomeNetworkHere::default());
        let routes = [other, at_home().routes].concat();
        assert_eq!(here(&Tables { routes, ..at_home() }), told_at("192.168.4.31/22"));
    }
}
