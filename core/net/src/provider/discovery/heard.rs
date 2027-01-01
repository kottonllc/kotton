// SPDX-License-Identifier: AGPL-3.0-or-later
//! Hearing the doors announced on one link, and asking nobody for them.
//!
//! [`browse_doors`](super::browse_doors) asks the network which doors are open and listens for the
//! answers. This only listens: [`hear_doors`] joins the link's mDNS group at one address, and
//! [`DoorListener::next`] gives each announcement that arrives there. It sends no query, no answer
//! and no announcement. The socket is behind a type whose one call receives (`ears::Ears`).
//!
//! An announcement is read whole from one packet, in the one form
//! [`announce_door`](super::announce_door) puts it in, and nothing is remembered between packets:
//! a door announced twice is given twice, and a goodbye is given as nothing.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use super::super::transport::quic::OnLink;
use kotton_sys::net::{DiscoveryError, DiscoveryResult};

/// The longest packet read: what one Ethernet frame carries. A door's announcement is about 200
/// bytes.
const LONGEST_PACKET: usize = 1500;

/// The most records a packet may say it holds. A door's announcement has four.
const MOST_RECORDS: usize = 16;

/// The most pointers followed in one name.
const MOST_POINTERS: usize = 8;

/// The longest name, as RFC 1035 has it.
const LONGEST_NAME: usize = 255;

/// How long the listener rests after a read that failed.
const AFTER_A_FAILED_READ: Duration = Duration::from_millis(100);

/// `_kotton-door._udp.local.` and `local.`, each label with its length before it.
const DOORS: &[u8] = b"\x0c_kotton-door\x04_udp\x05local\x00";
const LOCAL: &[u8] = b"\x05local\x00";

const A: u16 = 1;
const PTR: u16 = 12;
const SRV: u16 = 33;
const INTERNET: u16 = 1;

/// Hears the doors announced on one link, until it is dropped.
pub struct DoorListener {
    ears: ears::Ears,
    on: OnLink,
    packet: Vec<u8>,
}

/// Listen for the doors announced on the link of `on`, at that address.
///
/// Called from within a tokio runtime, which the socket belongs to.
pub fn hear_doors(on: OnLink) -> DiscoveryResult<DoorListener> {
    let ears = ears::Ears::open(on.ip()).map_err(|e| DiscoveryError::Failed(format!("listen for doors: {e}")))?;
    // Any datagram fits, so none is cut short before its length is looked at.
    Ok(DoorListener { ears, on, packet: vec![0; 1 << 16] })
}

impl DoorListener {
    /// The next door announced: its name, and where it says it answers. Every other packet is
    /// dropped, and so is one whose sender is not on the link. Dropping the future loses nothing.
    pub async fn next(&mut self) -> (String, SocketAddrV4) {
        loop {
            match self.ears.receive(&mut self.packet).await {
                Ok((len, from)) if self.on.holds(from.ip()) => {
                    if let Some(door) = door_in(&self.packet[..len]) {
                        return door;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "a read of the doors' announcements failed");
                    tokio::time::sleep(AFTER_A_FAILED_READ).await;
                }
            }
        }
    }
}

mod ears {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use socket2::{Domain, Protocol, Socket, Type};

    /// The link's mDNS group, and the port it is heard on.
    const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
    const PORT: u16 = 5353;

    /// A socket that is received from. The socket is private to this module, which has no call
    /// that sends and gives the socket to nobody.
    pub(super) struct Ears(tokio::net::UdpSocket);

    impl Ears {
        /// Join the group on the interface that holds `at`. The port is shared with whatever else
        /// on this machine hears mDNS. On Unix the socket is bound to the group's address, and
        /// reads what arrives for the group and nothing else.
        pub(super) fn open(at: Ipv4Addr) -> io::Result<Self> {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_reuse_address(true)?;
            #[cfg(unix)]
            socket.set_reuse_port(true)?;
            // Linux gives a socket every group any program has joined, on any interface, unless
            // it is told not to.
            #[cfg(target_os = "linux")]
            socket.set_multicast_all_v4(false)?;
            socket.set_nonblocking(true)?;
            #[cfg(unix)]
            let bound = GROUP;
            #[cfg(not(unix))]
            let bound = Ipv4Addr::UNSPECIFIED;
            socket.bind(&SocketAddrV4::new(bound, PORT).into())?;
            socket.join_multicast_v4(&GROUP, &at)?;
            Ok(Self(tokio::net::UdpSocket::from_std(socket.into())?))
        }

        pub(super) async fn receive(&self, into: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.0.recv_from(into).await
        }
    }
}

/// The one door `packet` announces, or none where it is anything but one door's whole announcement:
/// the service's pointer to one instance, the instance's port at the host of its own name, and that
/// host's one address.
fn door_in(packet: &[u8]) -> Option<(String, SocketAddrV4)> {
    if packet.len() > LONGEST_PACKET {
        return None;
    }
    let mut read = Reader { packet, at: 0 };
    let (_id, flags, questions) = (read.number()?, read.number()?, read.number()?);
    let records = usize::from(read.number()?) + usize::from(read.number()?) + usize::from(read.number()?);
    // A response, of the plain kind, that reports no error.
    if flags & 0xf80f != 0x8000 || questions != 0 || records > MOST_RECORDS {
        return None;
    }
    let (mut instances, mut ports, mut addresses) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..records {
        let owner = read.name()?;
        let (kind, class) = (read.number()?, read.number()?);
        let lives = read.take(4)? != [0; 4];
        let len = usize::from(read.number()?);
        let end = read.at + len;
        // The class's top bit asks a cache to forget what it held, and there is no cache.
        match kind {
            _ if !lives || class & 0x7fff != INTERNET => _ = read.take(len)?,
            PTR if owner == DOORS => instances.push(read.name()?),
            SRV => {
                let _priority_and_weight = read.take(4)?;
                ports.push((owner, read.number()?, read.name()?));
            }
            A => addresses.push((owner, Ipv4Addr::from(<[u8; 4]>::try_from(read.take(4)?).ok()?))),
            _ => _ = read.take(len)?,
        }
        if read.at != end {
            return None;
        }
    }
    if read.at != packet.len() {
        return None;
    }
    let instance = only(instances.into_iter())?;
    let label = instance.strip_suffix(DOORS)?;
    let name = door_name(label)?;
    let (_, port, host) = only(ports.into_iter().filter(|(owner, ..)| *owner == instance))?;
    if port == 0 || host.strip_suffix(LOCAL)? != label {
        return None;
    }
    let (_, ip) = only(addresses.into_iter().filter(|(owner, _)| *owner == host))?;
    Some((name, SocketAddrV4::new(ip, port)))
}

/// The name in `label`, its length before it: the 32 hex digits a door is announced under.
fn door_name(label: &[u8]) -> Option<String> {
    let digits = label.strip_prefix(&[32])?;
    let hex = digits.len() == 32 && digits.iter().all(|d| matches!(d, b'0'..=b'9' | b'a'..=b'f'));
    hex.then(|| digits.iter().copied().map(char::from).collect())
}

/// What `items` gives, where it gives one thing.
fn only<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    let one = items.next()?;
    items.next().is_none().then_some(one)
}

/// Reads a packet from its front. Each read is none where the packet ends first.
struct Reader<'a> {
    packet: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let taken = self.packet.get(self.at..)?.get(..len)?;
        self.at += len;
        Some(taken)
    }

    fn number(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    /// The name here, each label with its length before it and no pointer left in it. A pointer is
    /// followed only to before where the part that holds it began.
    fn name(&mut self) -> Option<Vec<u8>> {
        let mut name = Vec::new();
        let mut part = Reader { packet: self.packet, at: self.at };
        let (mut began, mut pointers) = (self.at, 0);
        loop {
            let len = *part.take(1)?.first()?;
            match len {
                0..=63 => {
                    name.push(len);
                    name.extend_from_slice(part.take(usize::from(len))?);
                    if name.len() > LONGEST_NAME {
                        return None;
                    }
                }
                0xc0.. => {
                    let to = usize::from(len & 0x3f) << 8 | usize::from(*part.take(1)?.first()?);
                    if pointers == 0 {
                        self.at = part.at;
                    }
                    pointers += 1;
                    if to >= began || pointers > MOST_POINTERS {
                        return None;
                    }
                    (began, part.at) = (to, to);
                }
                _ => return None,
            }
            if len == 0 {
                if pointers == 0 {
                    self.at = part.at;
                }
                return Some(name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "5f1c0e7a9b2d4c6e8f0a1b2c3d4e5f60";
    const TXT: u16 = 16;
    const CACHE_FLUSH: u16 = 0x8000;

    /// Labels, each with its length before it, and no end.
    fn labels(text: &str) -> Vec<u8> {
        text.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).collect()
    }

    fn name(text: &str) -> Vec<u8> {
        [labels(text), vec![0]].concat()
    }

    fn pointer(to: usize) -> Vec<u8> {
        (0xc000 | to as u16).to_be_bytes().to_vec()
    }

    fn record(owner: &[u8], kind: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        let class = if kind == PTR { INTERNET } else { INTERNET | CACHE_FLUSH };
        let (kind, class, len) = (kind.to_be_bytes(), class.to_be_bytes(), (data.len() as u16).to_be_bytes());
        [owner, &kind, &class, &ttl.to_be_bytes(), &len, data].concat()
    }

    fn packet(flags: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let counts = [0, flags, 0, records.len() as u16, 0, 0];
        [counts.map(u16::to_be_bytes).concat(), records.concat()].concat()
    }

    fn srv(port: u16, target: &[u8]) -> Vec<u8> {
        [&[0; 4], &port.to_be_bytes()[..], target].concat()
    }

    /// The four records a door of `service` is announced in, with no name shortened.
    fn records(service: &str, host: &str, ttl: u32) -> [Vec<u8>; 4] {
        let instance = name(&format!("{NAME}.{service}"));
        [
            record(&name(service), PTR, ttl, &instance),
            record(&instance, SRV, ttl, &srv(50112, &name(host))),
            record(&instance, TXT, ttl, &[0]),
            record(&name(host), A, ttl, &[192, 168, 1, 23]),
        ]
    }

    fn door_records() -> [Vec<u8>; 4] {
        records("_kotton-door._udp.local", &format!("{NAME}.local"), 120)
    }

    fn a_door() -> Option<(String, SocketAddrV4)> {
        Some((NAME.to_owned(), "192.168.1.23:50112".parse().unwrap()))
    }

    /// The same announcement with its names shortened, as the announcer writes it.
    fn shortened() -> Vec<u8> {
        // The service's name begins at 12, its `local` at 30, and the instance's at 47.
        let instance = [labels(NAME), pointer(12)].concat();
        let host = [labels(NAME), pointer(30)].concat();
        let head = [
            record(&name("_kotton-door._udp.local"), PTR, 120, &instance),
            record(&pointer(47), SRV, 120, &srv(50112, &host)),
        ];
        let host_at = packet(0x8400, &head).len() - host.len();
        let tail = [record(&pointer(47), TXT, 120, &[0]), record(&pointer(host_at), A, 120, &[192, 168, 1, 23])];
        packet(0x8400, &[head, tail].concat())
    }

    #[test]
    fn a_doors_announcement_is_heard_as_its_name_address_and_port() {
        assert_eq!(door_in(&packet(0x8400, &door_records())), a_door());
        assert_eq!(door_in(&shortened()), a_door());
        // The records in any order, and another service's beside them.
        let mut mixed = door_records().to_vec();
        mixed.reverse();
        mixed.extend(records("_printer._tcp.local", "printer.local", 120));
        assert_eq!(door_in(&packet(0x8400, &mixed)), a_door());
    }

    #[test]
    fn another_service_is_heard_as_nothing() {
        for service in ["_kotton-pair._udp.local", "_kotton-door._tcp.local", "_kotton-door._udp.example"] {
            let records = records(service, &format!("{NAME}.local"), 120);
            assert_eq!(door_in(&packet(0x8400, &records)), None, "{service}");
        }
    }

    #[test]
    fn a_query_is_heard_as_nothing() {
        let question = [name("_kotton-door._udp.local"), [0, 12, 0, 1].to_vec()].concat();
        let header = [0u16, 0, 1, 0, 0, 0].map(u16::to_be_bytes).concat();
        assert_eq!(door_in(&[header, question.clone()].concat()), None);
        // The records of an announcement, in a query, and in a response that holds a question.
        assert_eq!(door_in(&packet(0, &door_records())), None);
        let header = [0u16, 0x8400, 1, 4, 0, 0].map(u16::to_be_bytes).concat();
        assert_eq!(door_in(&[header, question, door_records().concat()].concat()), None);
    }

    /// A door that closes says so with the same records, which live for no time.
    #[test]
    fn a_goodbye_is_heard_as_nothing() {
        let goodbye = records("_kotton-door._udp.local", &format!("{NAME}.local"), 0);
        assert_eq!(door_in(&packet(0x8400, &goodbye)), None);
    }

    #[test]
    fn a_pointer_that_points_forward_or_at_itself_ends_the_read() {
        let read = |packet: &[u8], at| {
            let mut reader = Reader { packet, at };
            reader.name().map(|name| (name, reader.at))
        };
        // `local` at 0, then a label with a pointer back to it at 7.
        let back = [name("local"), labels("door"), pointer(0)].concat();
        assert_eq!(read(&back, 7), Some((name("door.local"), back.len())));
        for to in [7, 12, 14] {
            let packet = [name("local"), labels("door"), pointer(to), name("local")].concat();
            assert_eq!(read(&packet, 7), None, "a pointer to {to}");
        }
        // A chain of pointers, each to the one before it: 8 are followed and 9 are not.
        let chain = [name("local"), pointer(0), (0..8).flat_map(|n| pointer(7 + 2 * n)).collect()].concat();
        assert!(read(&chain, 7 + 2 * 7).is_some());
        assert_eq!(read(&chain, 7 + 2 * 8), None);
        // And in a whole packet: the pointer's owner is itself.
        let mut records = door_records();
        records[0] = record(&pointer(12), PTR, 120, &name("local"));
        assert_eq!(door_in(&packet(0x8400, &records)), None);
    }

    #[test]
    fn a_packet_cut_anywhere_is_heard_as_nothing() {
        for whole in [packet(0x8400, &door_records()), shortened()] {
            for cut in 0..whole.len() {
                assert_eq!(door_in(&whole[..cut]), None, "cut at {cut}");
            }
            assert_eq!(door_in(&[&whole[..], &[0]].concat()), None, "a byte past its end");
        }
    }

    #[test]
    fn an_srv_whose_target_is_not_its_own_name_is_heard_as_nothing() {
        for host in [&format!("{}.local", NAME.replace('5', "6")), "router.local", &format!("{NAME}.example")] {
            let records = records("_kotton-door._udp.local", host, 120);
            assert_eq!(door_in(&packet(0x8400, &records)), None, "{host}");
        }
    }

    /// What is not one door with one port and one address is no door, and neither is a name that is
    /// not 32 hex digits.
    #[test]
    fn a_packet_that_is_not_one_whole_announcement_is_heard_as_nothing() {
        let door = door_records();
        for at in [0, 1, 3] {
            let mut less = door.to_vec();
            less.remove(at);
            assert_eq!(door_in(&packet(0x8400, &less)), None, "without record {at}");
            let more = [&door[..], &door[at..=at]].concat();
            assert_eq!(door_in(&packet(0x8400, &more)), None, "record {at} twice");
        }
        let named = |as_name: &str| {
            let from = NAME.as_bytes();
            let mut bytes = packet(0x8400, &door);
            for at in 0..bytes.len() - from.len() {
                if bytes[at..].starts_with(from) {
                    bytes[at..at + from.len()].copy_from_slice(as_name.as_bytes());
                }
            }
            door_in(&bytes)
        };
        assert!(named(&"a".repeat(32)).is_some());
        for not in ["g", "A", " ", "\n"] {
            assert_eq!(named(&not.repeat(32)), None, "{not:?}");
        }
    }

    /// The bounds: 16 records are read and 17 are not, and 1500 bytes and not 1501.
    #[test]
    fn a_packet_past_a_bound_is_heard_as_nothing() {
        let with = |others: usize, len: usize| {
            let other = record(&name("local"), TXT, 120, &vec![0; len]);
            packet(0x8400, &[door_records().to_vec(), vec![other; others]].concat())
        };
        assert_eq!(door_in(&with(12, 1)), a_door());
        assert_eq!(door_in(&with(13, 1)), None);
        let room = LONGEST_PACKET - with(1, 0).len();
        assert_eq!(door_in(&with(1, room)), a_door());
        assert_eq!(door_in(&with(1, room + 1)), None);
    }

    /// Any bytes are read to an end: random ones are nothing, and so are random ones after a
    /// response's header. An announcement with bytes changed is a door or nothing.
    #[test]
    fn random_bytes_are_heard_as_nothing() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(1306);
        for _ in 0..20_000 {
            let mut bytes = vec![0u8; rng.gen_range(0..400)];
            rng.fill(&mut bytes[..]);
            assert_eq!(door_in(&bytes), None);
            let counts = [0, 0x8400, 0, rng.gen_range(1..=16), 0, 0].map(u16::to_be_bytes);
            assert_eq!(door_in(&[&counts.concat(), &bytes[..]].concat()), None);

            let mut changed = shortened();
            for _ in 0..rng.gen_range(1..4) {
                let at = rng.gen_range(0..changed.len());
                changed[at] = rng.gen();
            }
            let _ = door_in(&changed);
        }
    }

    /// **Nothing outside `ears` can send through the listener.** This holds when it compiles: each
    /// name below is this test's own trait's, which a call of the type's own by that name would
    /// take the place of, and a way to the socket beneath would make `Lacks<_>` two things.
    #[test]
    fn the_listener_has_no_call_that_sends() {
        struct NoSuchCall;
        trait Sends {
            fn send(&self) -> NoSuchCall {
                NoSuchCall
            }
            fn send_to(&self) -> NoSuchCall {
                NoSuchCall
            }
            fn try_send(&self) -> NoSuchCall {
                NoSuchCall
            }
            fn try_send_to(&self) -> NoSuchCall {
                NoSuchCall
            }
        }
        impl Sends for DoorListener {}
        impl Sends for ears::Ears {}
        let _listener = |l: &DoorListener| -> [NoSuchCall; 4] { [l.send(), l.send_to(), l.try_send(), l.try_send_to()] };
        let _ears = |e: &ears::Ears| -> [NoSuchCall; 4] { [e.send(), e.send_to(), e.try_send(), e.try_send_to()] };

        trait Lacks<Way> {
            fn holds() {}
        }
        impl<T> Lacks<()> for T {}
        impl<T: std::ops::Deref> Lacks<[(); 1]> for T {}
        impl<T: AsRef<tokio::net::UdpSocket>> Lacks<[(); 2]> for T {}
        #[cfg(unix)]
        impl<T: std::os::fd::AsFd> Lacks<[(); 3]> for T {}
        #[cfg(windows)]
        impl<T: std::os::windows::io::AsSocket> Lacks<[(); 3]> for T {}
        <DoorListener as Lacks<_>>::holds();
        <ears::Ears as Lacks<_>>::holds();
    }
}
