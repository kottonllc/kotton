// SPDX-License-Identifier: AGPL-3.0-or-later
//! What Windows holds of the network, read from its own tables by three calls into `iphlpapi`. A
//! fourth asks the network for the router's hardware address, once, where the table does not hold
//! it, and can take seconds. What the answers come to is [`super::here_of`]'s to say.

use std::net::Ipv4Addr;
use std::ptr::null;

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestRoute2, GetIpNetEntry2, GetUnicastIpAddressEntry, ResolveIpNetEntry2, MIB_IPFORWARD_ROW2, MIB_IPNET_ROW2, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    NldsPreferred, NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, AF_INET, SOCKADDR_INET,
};

use super::{held, Answered, HELD};

/// An address on no network of this computer's (RFC 5737), which only the default route leads to.
/// Nothing is sent there.
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

const _: () = assert!(
    NlnsProbe == *HELD.start()
        && NlnsDelay == 3
        && NlnsStale == 4
        && NlnsReachable == 5
        && NlnsPermanent == *HELD.end()
);

fn written(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut address = SOCKADDR_INET::default();
    address.Ipv4.sin_family = AF_INET;
    address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    address
}

/// The IPv4 address in `address`, or none where it holds one of another kind.
#[allow(unsafe_code)]
fn read_from(address: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    // SAFETY: the family is the first field of every arm of the union, and says which arm was
    // written; every arm is plain numbers, and `written` or a zeroed row wrote the whole of it.
    unsafe { (address.si_family == AF_INET).then(|| Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())) }
}

/// The route off this network, its next hop's hardware address and this computer's address there,
/// or none where Windows has no such route or does not know its next hop.
#[allow(unsafe_code)]
pub(super) fn read() -> Option<Answered> {
    let (mut route, mut source) = (MIB_IPFORWARD_ROW2::default(), SOCKADDR_INET::default());
    // SAFETY: the interface and the source are none, which the call takes as "any"; the
    // destination is a whole address, and the two rows are this function's own to be written.
    let found = unsafe { GetBestRoute2(null(), 0, null(), &written(ELSEWHERE), 0, &mut route, &mut source) };
    if found != NO_ERROR {
        return None;
    }
    let next_hop = read_from(&route.NextHop).filter(|hop| !hop.is_unspecified())?;
    let asked = MIB_IPNET_ROW2 { Address: route.NextHop, InterfaceLuid: route.InterfaceLuid, ..Default::default() };
    let mut router = asked;
    // SAFETY: the row is this function's own, and names the address and the interface it asks of.
    let found = unsafe { GetIpNetEntry2(&mut router) };
    if found != NO_ERROR || held(&router.PhysicalAddress, router.PhysicalAddressLength, router.State).is_none() {
        router = asked;
        // SAFETY: as above, and with no source address, which the call takes as "any".
        if unsafe { ResolveIpNetEntry2(&mut router, null()) } != NO_ERROR {
            return None;
        }
    }
    let mut own = MIB_UNICASTIPADDRESS_ROW { Address: source, InterfaceLuid: route.InterfaceLuid, ..Default::default() };
    // SAFETY: as above.
    if unsafe { GetUnicastIpAddressEntry(&mut own) } != NO_ERROR {
        return None;
    }
    Some(Answered {
        next_hop,
        source: read_from(&source)?,
        prefix: own.OnLinkPrefixLength,
        settled: own.DadState == NldsPreferred,
        hardware: router.PhysicalAddress,
        hardware_len: router.PhysicalAddressLength,
        state: router.State,
    })
}
