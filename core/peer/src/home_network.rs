// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which network this computer is on, as what keeps or seeks a host asks it: the router's mark, and
//! the address the computer holds on that router's network.
//!
//! **For the keeper of a host, and for a device that seeks one of its hosts, and nothing else.**
//! [`crate::local_door::network_here`] and
//! [`crate::local_door::lan_ip_here`] are what the local-network door, introductions and the
//! dialler read, and they answer nothing off Linux. On Linux this one is those two and the route
//! table's prefix; on Windows it reads the system's own tables (`windows`), and on a Mac the
//! routing table, by `sysctl` (`macos`, and what it comes to in `route_dump`).
//!
//! A home network's address is a private one: a network this computer holds any other on cannot be
//! told ([`told`]). The reads on Linux and on a Mac send nothing, and a router whose hardware
//! address is not held is no router. The one on Windows asks the network for the router's hardware
//! address where Windows does not hold it, and nothing else.

use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
use std::net::Ipv4Addr;

use kotton_net::transport::quic::OnLink;

use crate::local_door::RouterKey;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod route_dump;
#[cfg(windows)]
mod windows;

/// The network this computer is on. The router is none too where the address was asked for and is
/// not to be had, or is not a private one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HomeNetworkHere {
    /// The mark of its router, or none where that cannot be read.
    pub router: Option<RouterKey>,
    /// The address this computer holds on that router's network, or none where it was not asked
    /// for or cannot be read.
    pub on: Option<OnLink>,
}

/// Read it now. The address is asked for only of a router that `is_home` says yes to.
pub fn home_network_here(is_home: impl FnOnce(RouterKey) -> bool) -> HomeNetworkHere {
    #[cfg(target_os = "linux")]
    {
        let router = crate::local_door::network_here().router;
        if !router.is_some_and(is_home) {
            return HomeNetworkHere { router, on: None };
        }
        let on = || {
            let route = std::fs::read_to_string("/proc/net/route").ok()?;
            let (interface, gateway) = crate::local_door::default_gateway(&route)?;
            on_the_link_of(gateway, crate::local_door::lan_ip_here()?, on_link_prefix(&route, &interface, gateway)?)
        };
        told(router, on())
    }
    #[cfg(windows)]
    {
        let here = windows::read().map_or_else(HomeNetworkHere::default, here_of);
        HomeNetworkHere { on: here.on.filter(|_| here.router.is_some_and(is_home)), ..here }
    }
    #[cfg(target_os = "macos")]
    {
        route_dump::here_of_the_tables(macos::dump, is_home)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = is_home;
        HomeNetworkHere::default()
    }
}

/// Whether `at` is on the link of `on`, at an address no other network carries: a private one, a
/// link-local one, or this computer's own.
pub fn is_at_home(on: OnLink, at: IpAddr) -> bool {
    on.holds(at) && matches!(at, IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() || ip.is_loopback())
}

/// The network of `router`, on which this computer holds `on`: one that can be told only where that
/// is a private address (RFC 1918) or a link-local one.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
fn told(router: Option<RouterKey>, on: Option<OnLink>) -> HomeNetworkHere {
    match on.filter(|on| on.ip().is_private() || on.ip().is_link_local()) {
        Some(on) => HomeNetworkHere { router, on: Some(on) },
        None => HomeNetworkHere::default(),
    }
}

/// `ip` on the network of its first `prefix` bits, where `gateway` is on that network too.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
fn on_the_link_of(gateway: Ipv4Addr, ip: Ipv4Addr, prefix: u8) -> Option<OnLink> {
    OnLink::new(ip, prefix).filter(|on| on.holds(IpAddr::V4(gateway)))
}

/// How many leading bits name the network that `gateway` is reached on directly through
/// `interface`, in `/proc/net/route`'s text: the longest, where several rows hold it.
#[cfg(any(target_os = "linux", test))]
fn on_link_prefix(route: &str, interface: &str, gateway: Ipv4Addr) -> Option<u8> {
    let address = |hex: &str| Some(u32::from_be_bytes(u32::from_str_radix(hex, 16).ok()?.to_le_bytes()));
    let prefixes = route.lines().skip(1).filter_map(|line| {
        let row: Vec<&str> = line.split_whitespace().collect();
        if row.len() < 8 || row[0] != interface || address(row[2])? != 0 {
            return None;
        }
        let (network, mask) = (address(row[1])?, address(row[7])?);
        let holds = mask != 0 && u32::from(gateway) & mask == network && mask.count_ones() == mask.leading_ones();
        holds.then_some(mask.leading_ones() as u8)
    });
    prefixes.max()
}

/// What Windows answered of the route off this network, in plain values: [`here_of`] says what it
/// comes to, on every platform's tests.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug)]
struct Answered {
    /// The next hop of the route Windows would take. Unspecified where there is none between.
    next_hop: Ipv4Addr,
    /// The address this computer would send from, how many bits name its network, and whether it
    /// is settled as this computer's.
    source: Ipv4Addr,
    prefix: u8,
    settled: bool,
    /// The next hop's row in the neighbour table: its hardware address, the length of it, and how
    /// far Windows trusts it (`NL_NEIGHBOR_STATE`).
    hardware: [u8; 32],
    hardware_len: u32,
    state: i32,
}

/// The states of a neighbour whose hardware address Windows holds: probe, delay, stale, reachable
/// and permanent. The two below are unreachable and incomplete.
#[cfg(any(windows, test))]
const HELD: std::ops::RangeInclusive<i32> = 2..=6;

/// The hardware address in a neighbour's row, or none where Windows does not hold it.
#[cfg(any(windows, test))]
fn held(hardware: &[u8; 32], len: u32, state: i32) -> Option<[u8; 6]> {
    let mac: [u8; 6] = hardware[..6].try_into().expect("six of thirty-two");
    (len == 6 && mac != [0; 6] && HELD.contains(&state)).then_some(mac)
}

#[cfg(any(windows, test))]
fn here_of(answered: Answered) -> HomeNetworkHere {
    let Answered { next_hop, source, prefix, settled, hardware, hardware_len, state } = answered;
    let router = held(&hardware, hardware_len, state).filter(|_| !next_hop.is_unspecified());
    let Some(mac) = router else { return HomeNetworkHere::default() };
    told(Some(RouterKey::of_gateway_mac(mac)), on_the_link_of(next_hop, source, prefix).filter(|_| settled))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: [u8; 6] = [0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03];

    fn answered() -> Answered {
        let mut hardware = [0; 32];
        hardware[..6].copy_from_slice(&HOME);
        Answered {
            next_hop: [192, 168, 4, 1].into(),
            source: [192, 168, 4, 31].into(),
            prefix: 22,
            settled: true,
            hardware,
            hardware_len: 6,
            state: 4,
        }
    }

    /// **At home is on this computer's link and at an address no other network carries**: a public
    /// one is not, though the link holds it.
    #[test]
    fn an_address_is_at_home_on_the_link_and_at_a_private_address_alone() {
        let is = |on: &str, at: &str| is_at_home(on.parse().unwrap(), at.parse().unwrap());
        assert!(is("192.168.4.31/22", "192.168.7.9"));
        assert!(!is("192.168.4.31/22", "192.168.8.9"));
        assert!(!is("172.16.4.31/8", "172.200.0.1"));
        assert!(is("169.254.4.31/16", "169.254.9.9"));
        assert!(!is("192.168.4.31/22", "fe80::1"));
    }

    /// **What Windows answers of the default route is the router's mark and this computer's address
    /// on that router's network.**
    #[test]
    fn what_windows_answers_is_the_router_and_the_address_on_its_network() {
        let here = here_of(answered());
        assert_eq!(here.router, Some(RouterKey::of_gateway_mac(HOME)));
        assert_eq!(here.on.unwrap().to_string(), "192.168.4.31/22");
    }

    /// A route with no router between, and a router whose hardware address Windows does not hold,
    /// are no network that can be told; and no address goes without a router.
    #[test]
    fn a_router_that_is_not_held_is_no_router_and_has_no_address() {
        let six_of = |hardware: [u8; 32]| Answered { hardware, ..answered() };
        for (why, not) in [
            ("no router between", Answered { next_hop: Ipv4Addr::UNSPECIFIED, ..answered() }),
            ("no hardware address", Answered { hardware_len: 0, ..answered() }),
            ("eight bytes", Answered { hardware_len: 8, ..answered() }),
            ("all zero", six_of([0; 32])),
            ("unreachable", Answered { state: 0, ..answered() }),
            ("incomplete", Answered { state: 1, ..answered() }),
            ("no such state", Answered { state: 7, ..answered() }),
        ] {
            assert_eq!(here_of(not), HomeNetworkHere::default(), "{why}");
        }
    }

    /// A network on which this computer holds no address, or one that is not settled, cannot be told.
    #[test]
    fn an_address_that_is_not_on_the_routers_network_or_not_settled_is_none() {
        for (why, not) in [
            ("another network", Answered { source: [10, 8, 0, 2].into(), ..answered() }),
            ("no network", Answered { prefix: 0, ..answered() }),
            ("no address", Answered { source: Ipv4Addr::UNSPECIFIED, ..answered() }),
            ("not settled", Answered { settled: false, ..answered() }),
        ] {
            assert_eq!(here_of(not), HomeNetworkHere::default(), "{why}");
        }
    }

    /// **A network on which this computer holds an address that is not a private one cannot be
    /// told.**
    #[test]
    fn only_a_private_address_is_a_home_networks() {
        let router = Some(RouterKey::of_gateway_mac(HOME));
        for on in ["10.1.2.3/8", "172.16.0.9/12", "172.31.0.9/16", "192.168.4.31/22", "169.254.7.7/16"] {
            let on = Some(on.parse().unwrap());
            assert_eq!(told(router, on), HomeNetworkHere { router, on });
        }
        for on in ["8.8.8.8/24", "172.32.0.9/16", "192.169.0.1/16", "100.64.0.9/10", "192.0.2.2/24", "127.0.0.1/8"] {
            assert_eq!(told(router, Some(on.parse().unwrap())), HomeNetworkHere::default(), "{on}");
        }
        assert_eq!(told(router, None), HomeNetworkHere::default());
    }

    /// Linux's table: `192.168.4.0/22` directly on `wlan0`, whose router is `192.168.4.1`.
    #[test]
    fn the_network_of_the_router_is_read_from_the_route_table() {
        const TABLE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlan0\t00000000\t0104A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            docker0\t0000A8C0\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
            wlan0\t0004A8C0\t00000000\t0001\t0\t0\t600\t00FCFFFF\t0\t0\t0\n";
        let gateway = Ipv4Addr::from([192, 168, 4, 1]);
        assert_eq!(crate::local_door::default_gateway(TABLE), Some(("wlan0".into(), gateway)));
        assert_eq!(on_link_prefix(TABLE, "wlan0", gateway), Some(22));
        assert_eq!(on_link_prefix(TABLE, "docker0", gateway), Some(16));
        assert_eq!(on_link_prefix(TABLE, "wlan0", [10, 0, 0, 1].into()), None);
        assert_eq!(on_link_prefix("", "wlan0", gateway), None);
    }
}
