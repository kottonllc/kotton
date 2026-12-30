// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which network this computer is on, as the keeper of a host asks it: the router's mark, and the
//! address the computer holds on that router's network.
//!
//! **For the keeper of a host and nothing else.** [`crate::local_door::network_here`] and
//! [`crate::local_door::lan_ip_here`] are what the local-network door, introductions and the
//! dialler read, and they answer nothing on Windows; this one has a read of its own there
//! (`windows`). On Linux it is those two. On a Mac it answers nothing.
//!
//! No read sends anything: nothing is asked of the router, and one that this computer has not
//! heard from is a router that cannot be read.

#[cfg(any(target_os = "linux", windows, test))]
use std::net::{IpAddr, Ipv4Addr};

use kotton_net::transport::quic::OnLink;

use crate::local_door::RouterKey;

#[cfg(windows)]
mod windows;

/// The network this computer is on.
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
        let on = router.filter(|router| is_home(*router)).and_then(|_| {
            let route = std::fs::read_to_string("/proc/net/route").ok()?;
            let (interface, gateway) = crate::local_door::default_gateway(&route)?;
            on_the_link_of(gateway, crate::local_door::lan_ip_here()?, on_link_prefix(&route, &interface, gateway)?)
        });
        HomeNetworkHere { router, on }
    }
    #[cfg(windows)]
    {
        let here = windows::read().map_or_else(HomeNetworkHere::default, here_of);
        HomeNetworkHere { on: here.on.filter(|_| here.router.is_some_and(is_home)), ..here }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = is_home;
        HomeNetworkHere::default()
    }
}

/// `ip` on the network of its first `prefix` bits, where `gateway` is on that network too.
#[cfg(any(target_os = "linux", windows, test))]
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

#[cfg(any(windows, test))]
fn here_of(answered: Answered) -> HomeNetworkHere {
    let Answered { next_hop, source, prefix, settled, hardware, hardware_len, state } = answered;
    let mac: [u8; 6] = hardware[..6].try_into().expect("six of thirty-two");
    if next_hop.is_unspecified() || hardware_len != 6 || mac == [0; 6] || !HELD.contains(&state) {
        return HomeNetworkHere::default();
    }
    let on = on_the_link_of(next_hop, source, prefix).filter(|_| settled);
    HomeNetworkHere { router: Some(RouterKey::of_gateway_mac(mac)), on }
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

    #[test]
    fn an_address_that_is_not_on_the_routers_network_or_not_settled_is_none() {
        for (why, not) in [
            ("another network", Answered { source: [10, 8, 0, 2].into(), ..answered() }),
            ("no network", Answered { prefix: 0, ..answered() }),
            ("no address", Answered { source: Ipv4Addr::UNSPECIFIED, ..answered() }),
            ("not settled", Answered { settled: false, ..answered() }),
        ] {
            let here = here_of(not);
            assert!(here.router.is_some() && here.on.is_none(), "{why}: {here:?}");
        }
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
