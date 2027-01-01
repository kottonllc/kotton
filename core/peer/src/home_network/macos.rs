// SPDX-License-Identifier: AGPL-3.0-or-later
// Also on this module's declaration in `home_network.rs`; here because `windows-check` reads a file
// alone.
#![cfg(target_os = "macos")]

//! The one call the read makes on a Mac: `sysctl`, which copies a table the system holds and sends
//! nothing. What the tables come to is [`super::route_dump`]'s to say.

use std::io;
use std::mem::{offset_of, size_of};
use std::ptr::null_mut;

use libc::{c_int, c_uint, ifa_msghdr, rt_msghdr, sockaddr_dl, sockaddr_in};

use super::route_dump::{self as read, Name, ADDRESS, ROUTE};

const _: () = assert!(
    read::CTL_NET == libc::CTL_NET
        && read::PF_ROUTE == libc::PF_ROUTE
        && read::AF_INET as c_int == libc::AF_INET
        && read::AF_LINK as c_int == libc::AF_LINK
        && read::NET_RT_FLAGS == libc::NET_RT_FLAGS
        && read::NET_RT_IFLIST == libc::NET_RT_IFLIST
        && read::RTM_VERSION as c_int == libc::RTM_VERSION
        && read::RTM_GET as c_int == libc::RTM_GET
        && read::RTM_NEWADDR as c_int == libc::RTM_NEWADDR
        && read::RTF_UP == libc::RTF_UP
        && read::RTF_GATEWAY == libc::RTF_GATEWAY
        && read::RTF_LLINFO == libc::RTF_LLINFO
        && read::RTF_IFSCOPE == libc::RTF_IFSCOPE
        && read::DST as c_int == libc::RTAX_DST
        && read::GATEWAY as c_int == libc::RTAX_GATEWAY
        && read::NETMASK as c_int == libc::RTAX_NETMASK
        && read::IFA as c_int == libc::RTAX_IFA
        && read::RTAX_MAX as c_int == libc::RTAX_MAX
);

const _: () = assert!(
    offset_of!(rt_msghdr, rtm_msglen) == 0
        && offset_of!(rt_msghdr, rtm_version) == read::VERSION_AT
        && offset_of!(rt_msghdr, rtm_type) == read::TYPE_AT
        && offset_of!(rt_msghdr, rtm_index) == ROUTE.index
        && offset_of!(rt_msghdr, rtm_flags) == ROUTE.flags
        && offset_of!(rt_msghdr, rtm_addrs) == ROUTE.addrs
        && size_of::<rt_msghdr>() == ROUTE.size
        && offset_of!(ifa_msghdr, ifam_msglen) == 0
        && offset_of!(ifa_msghdr, ifam_version) == read::VERSION_AT
        && offset_of!(ifa_msghdr, ifam_type) == read::TYPE_AT
        && offset_of!(ifa_msghdr, ifam_index) == ADDRESS.index
        && offset_of!(ifa_msghdr, ifam_flags) == ADDRESS.flags
        && offset_of!(ifa_msghdr, ifam_addrs) == ADDRESS.addrs
        && size_of::<ifa_msghdr>() == ADDRESS.size
);

const _: () = assert!(
    offset_of!(sockaddr_in, sin_len) == 0
        && offset_of!(sockaddr_in, sin_family) == 1
        && offset_of!(sockaddr_in, sin_addr) == 4
        && offset_of!(sockaddr_dl, sdl_len) == 0
        && offset_of!(sockaddr_dl, sdl_family) == 1
        && offset_of!(sockaddr_dl, sdl_index) == 2
        && offset_of!(sockaddr_dl, sdl_nlen) == 5
        && offset_of!(sockaddr_dl, sdl_alen) == 6
        && offset_of!(sockaddr_dl, sdl_data) == 8
);

/// The table of that name, or none where the system does not give it. One that grew between being
/// measured and being read is asked for once more.
pub(super) fn dump(name: Name) -> Option<Vec<u8>> {
    for _ in 0..2 {
        let mut table = vec![0; copied(name, &mut []).ok()?];
        match copied(name, &mut table) {
            Ok(length) => {
                table.truncate(length);
                return Some(table);
            }
            Err(error) if error.raw_os_error() == Some(libc::ENOMEM) => {}
            Err(_) => return None,
        }
    }
    None
}

/// Copy the table of that name into `table` and say how long it is; into an empty one nothing is
/// copied, and the length is what one should have room for.
#[allow(unsafe_code)]
fn copied(mut name: Name, table: &mut [u8]) -> io::Result<usize> {
    let into = if table.is_empty() { null_mut() } else { table.as_mut_ptr().cast() };
    let mut length = table.len();
    // SAFETY: `name` is this function's own and as long as it is said to be; `into` is null, which
    // asks the length alone, or `table`, of which `length` is the whole; and no new value is given,
    // so nothing is set.
    let done = unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as c_uint, into, &mut length, null_mut(), 0) };
    if done == 0 { Ok(length) } else { Err(io::Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::process::Command;

    use kotton_net::transport::quic::OnLink;

    use crate::home_network::home_network_here;
    use crate::local_door::RouterKey;

    fn said(program: &str, arguments: &[&str]) -> String {
        let output = Command::new(program).args(arguments).output().unwrap();
        assert!(output.status.success(), "{program} did not answer");
        String::from_utf8(output.stdout).unwrap()
    }

    /// The word after `label` in `text`.
    fn after<'a>(text: &'a str, label: &str) -> &'a str {
        text.split_whitespace().skip_while(|word| *word != label).nth(1).expect(label)
    }

    /// **The read is what this Mac's own tools say**, on a home network with no tunnel. Run by
    /// hand: it depends on the network it is run on. It prints nothing of that network.
    #[test]
    #[ignore = "reads the network this Mac is on: run by hand, at home"]
    fn the_read_is_what_route_and_arp_say() {
        let here = home_network_here(|_| true);
        assert!(here.router.is_some(), "the read answered no router");
        let route = said("/sbin/route", &["-n", "get", "default"]);
        let (gateway, interface) = (after(&route, "gateway:"), after(&route, "interface:"));
        let neighbour = said("/usr/sbin/arp", &["-n", gateway]);
        let mac: Vec<u8> = after(&neighbour, "at").split(':').map(|byte| u8::from_str_radix(byte, 16).unwrap()).collect();
        let router = RouterKey::of_gateway_mac(mac.try_into().ok().expect("six bytes"));
        assert!(here.router == Some(router), "the router is not the one arp says");
        let addresses = said("/sbin/ifconfig", &[interface]);
        let held = addresses.lines().filter(|line| line.trim_start().starts_with("inet ")).any(|line| {
            let mask = u32::from_str_radix(after(line, "netmask").trim_start_matches("0x"), 16).unwrap();
            let ip: Ipv4Addr = after(line, "inet").parse().unwrap();
            here.on == OnLink::new(ip, mask.leading_ones() as u8)
        });
        assert!(held, "the address is not one ifconfig says");
    }
}
