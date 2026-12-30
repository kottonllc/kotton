// SPDX-License-Identifier: AGPL-3.0-or-later
//! A listener at one address that hears one network.
//!
//! [`OnLink`] is an address and the network it is on. A listener bound at one
//! ([`QuicDoorListener::bind_on_link`](super::QuicDoorListener::bind_on_link)) listens at that
//! address and no other, and reads its packets through [`OnLinkSocket`]: one whose source address
//! is not on the network is dropped there, before QUIC is handed a byte of it, and answered
//! nothing. Being on the network admits nobody; the handshake does that.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// An IPv4 address, and how many of its leading bits name the network it is on: `192.168.4.31/22`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnLink {
    ip: Ipv4Addr,
    prefix: u8,
}

impl OnLink {
    /// `ip` on the network of its first `prefix` bits, of which there are 1 to 32. None where `ip`
    /// is no one's address.
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Option<Self> {
        let ones = !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast();
        (ones && (1..=32).contains(&prefix)).then_some(Self { ip, prefix })
    }

    /// The address.
    pub fn ip(self) -> Ipv4Addr {
        self.ip
    }

    /// Whether `other` is on this network.
    pub fn holds(self, other: IpAddr) -> bool {
        let IpAddr::V4(other) = other else { return false };
        (u32::from(self.ip) ^ u32::from(other)) >> (32 - u32::from(self.prefix)) == 0
    }
}

impl fmt::Display for OnLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix)
    }
}

/// What was read is no address with its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOnLink;

impl FromStr for OnLink {
    type Err = NotOnLink;

    /// Read back what [`OnLink`]'s `Display` writes, and nothing else.
    fn from_str(text: &str) -> Result<Self, NotOnLink> {
        let (ip, prefix) = text.split_once('/').ok_or(NotOnLink)?;
        let on = Self::new(ip.parse().map_err(|_| NotOnLink)?, prefix.parse().map_err(|_| NotOnLink)?).ok_or(NotOnLink)?;
        if on.to_string() == text { Ok(on) } else { Err(NotOnLink) }
    }
}

/// How many reads that keep nothing one poll makes.
const READS_IN_ONE_POLL: usize = 32;

/// `inner`, hearing the network of `on` and nothing else.
#[derive(Debug)]
pub(super) struct OnLinkSocket {
    pub(super) inner: Arc<dyn AsyncUdpSocket>,
    pub(super) on: OnLink,
}

impl AsyncUdpSocket for OnLinkSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        for _ in 0..READS_IN_ONE_POLL {
            let read = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut kept = 0;
            for at in 0..read {
                if self.on.holds(meta[at].addr.ip()) {
                    meta.swap(kept, at);
                    bufs.swap(kept, at);
                    kept += 1;
                }
            }
            if kept > 0 || read == 0 {
                return Poll::Ready(Ok(kept));
            }
        }
        // After 32 reads that kept nothing, the socket yields so that other work runs.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    fn on(text: &str) -> OnLink {
        text.parse().unwrap()
    }

    #[test]
    fn a_network_holds_its_own_addresses_and_no_other() {
        for (network, held, not) in [
            ("192.168.4.31/22", vec!["192.168.4.0", "192.168.4.31", "192.168.7.255"], vec!["192.168.3.255", "192.168.8.0", "10.0.0.1"]),
            ("10.0.0.5/32", vec!["10.0.0.5"], vec!["10.0.0.4", "10.0.0.6"]),
            ("127.0.0.1/8", vec!["127.0.0.1", "127.9.9.9"], vec!["128.0.0.1", "::1", "::ffff:127.0.0.1"]),
        ] {
            let holds = |ip: &&str| on(network).holds(ip.parse().unwrap());
            assert!(held.iter().all(holds), "{network}");
            assert!(!not.iter().any(holds), "{network}");
        }
    }

    #[test]
    fn an_address_reads_back_as_it_is_written_and_nothing_else_reads() {
        assert_eq!(on("192.168.4.31/22").to_string(), "192.168.4.31/22");
        for text in [
            "", "192.168.4.31", "192.168.4.31/", "192.168.4.31/0", "192.168.4.31/33", "192.168.4.31/+22", "192.168.4.31/022",
            " 192.168.4.31/22", "0.0.0.0/8", "224.0.0.1/8", "255.255.255.255/8", "::1/64", "home/22",
        ] {
            assert_eq!(text.parse::<OnLink>(), Err(NotOnLink), "{text:?}");
        }
    }

    /// A socket that answers each read with the next of these, a read being who sent each packet
    /// and its one byte.
    #[derive(Debug)]
    struct Reads(Mutex<VecDeque<Vec<(&'static str, u8)>>>);

    impl AsyncUdpSocket for Reads {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!("nothing is sent")
        }
        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            unreachable!("nothing is sent")
        }
        fn poll_recv(&self, _: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
            let Some(read) = self.0.lock().unwrap().pop_front() else { return Poll::Pending };
            for (at, (from, byte)) in read.iter().enumerate() {
                bufs[at][0] = *byte;
                meta[at] = RecvMeta { addr: SocketAddr::new(from.parse().unwrap(), 9), len: 1, stride: 1, ecn: None, dst_ip: None };
            }
            Poll::Ready(Ok(read.len()))
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            unreachable!()
        }
    }

    /// **What is handed on is the packets of this network, each with its own sender, in the order
    /// they came**; a read that holds none of them is not told of.
    #[test]
    fn only_packets_from_the_network_are_handed_on() {
        let reads = [
            vec![("10.0.0.1", 1), ("192.168.4.2", 2), ("8.8.8.8", 3), ("192.168.5.3", 4)],
            vec![("10.0.0.1", 5)],
            vec![("192.168.8.1", 6), ("192.168.4.2", 7)],
        ];
        let inner = Arc::new(Reads(Mutex::new(reads.into())));
        let socket = OnLinkSocket { inner, on: on("192.168.4.31/22") };
        let mut heard = Vec::new();
        let mut data = [[0u8; 1]; 4];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        loop {
            let mut bufs = data.each_mut().map(|byte| IoSliceMut::new(byte));
            let mut meta = [RecvMeta::default(); 4];
            let Poll::Ready(read) = socket.poll_recv(&mut cx, &mut bufs, &mut meta) else { break };
            let read = read.unwrap();
            heard.push((0..read).map(|at| (meta[at].addr.ip().to_string(), bufs[at][0])).collect::<Vec<_>>());
        }
        let from = |ip: &str, byte| (ip.to_owned(), byte);
        assert_eq!(heard, [vec![from("192.168.4.2", 2), from("192.168.5.3", 4)], vec![from("192.168.4.2", 7)]]);
    }

    /// **After 32 reads that kept nothing the socket yields, and asks to be polled again**, which
    /// goes on from the read it stopped at.
    #[test]
    fn a_socket_that_drops_everything_yields_and_is_woken() {
        struct Woken(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let mut reads = VecDeque::from(vec![vec![("10.0.0.1", 0)]; READS_IN_ONE_POLL + 1]);
        reads.push_back(vec![("192.168.4.2", 7)]);
        let inner = Arc::new(Reads(Mutex::new(reads)));
        let socket = OnLinkSocket { inner: Arc::clone(&inner) as Arc<dyn AsyncUdpSocket>, on: on("192.168.4.31/22") };
        let woken = Arc::new(Woken(Default::default()));
        let waker = Arc::clone(&woken).into();
        let mut byte = [0; 1];
        let mut poll = || {
            let mut bufs = [IoSliceMut::new(&mut byte)];
            socket.poll_recv(&mut Context::from_waker(&waker), &mut bufs, &mut [RecvMeta::default()])
        };
        assert!(poll().is_pending());
        assert_eq!((inner.0.lock().unwrap().len(), woken.0.load(std::sync::atomic::Ordering::Relaxed)), (2, 1));
        assert!(matches!(poll(), Poll::Ready(Ok(1))));
        assert_eq!(byte, [7]);
    }

    /// **A packet from an address that is not on the network is answered nothing**, where QUIC
    /// answers the same packet from one that is: that it knows no such version of itself. So it is
    /// dropped before the handshake, and before QUIC read it. Linux alone, whose every address of
    /// `127.0.0.0/8` can be sent from.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_packet_from_off_the_network_is_dropped_before_the_handshake() {
        use super::super::{connection::fixed, QuicDoorListener};
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let door = crate::transport::Door::one(&key, Arc::new(crate::transport::HeldKeys::only(Default::default())));
        let listener = QuicDoorListener::bind_on_link(on("127.0.0.1/32"), 0, fixed(door)).unwrap();
        assert_eq!(listener.local_addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        // A first packet of a version nobody speaks, with an id of eight bytes for each end.
        let mut packet = vec![0u8; 1200];
        packet[..6].copy_from_slice(&[0xc0, 0x0a, 0x1a, 0x2a, 0x3a, 8]);
        packet[14] = 8;
        let answered = |from: &'static str| {
            let (packet, to) = (packet.clone(), listener.local_addr());
            async move {
                let socket = tokio::net::UdpSocket::bind((from, 0)).await.unwrap();
                socket.send_to(&packet, to).await.unwrap();
                let answer = tokio::time::timeout(std::time::Duration::from_secs(1), socket.recv_from(&mut [0; 1500])).await;
                answer.is_ok()
            }
        };
        assert!(!answered("127.0.0.2").await);
        assert!(answered("127.0.0.1").await);
    }
}
