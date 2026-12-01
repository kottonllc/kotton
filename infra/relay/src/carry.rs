// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a relay carries outward, for one who stands at it (kotton-protocol's *A device connects to
//! the relay it stands at, and to nothing else beyond its own network*: "A device asks a relay it
//! stands at to carry one open" and "What a relay carries outward, and what it cannot").
//!
//! The ask to be carried ([`Carry`]) is read in the relay's channel like any ask. The relay:
//!
//! 1. **Admits it** by its tag, HMAC-SHA256 under a key that lets its holder stand, over the
//!    channel's hash, the far relay's key (or zeros) and the list as written
//!    (`admission::RuleState::admits_carry`). A relay whose rule is *anyone* reads no tag and so
//!    carries for nobody. An ask whose list is no list, whose padding is not zeros, whose key is
//!    no key by the tree's rule, or whose tag does not verify is answered not admitted, in the one
//!    form, and nothing is connected to.
//! 2. **Bounds it** by its operator's number of carries at once ([`Outward`]): past it the ask is
//!    answered full, which says to try again, and nothing is connected to.
//! 3. **Makes the far relay's channel**, as its caller, under the version of the channel the ask
//!    was made in and no other, at each address of the list that is of kind 1 and that it opens to
//!    ([`Outward::opens_to`]), together, each once; a name is tried at the first address it
//!    resolves to, and the bound is read on that one. It keeps the first at which the key
//!    delivered is the key named, or where none was named the first to complete, and closes the
//!    others. The wait for the far relay's second message is one wait, [`SECOND_WAIT`], counted
//!    from the ask.
//! 4. **Answers reached** with the key the far relay proved, that channel's hash and its fresh
//!    value; or **not reached**, in one form, at one time, [`SECOND_WAIT`] after the ask, whatever
//!    happened at any address: nothing answered, nothing completed, another key, a version's
//!    answer, or no address it opens to.
//! 5. **Passes on the one open.** The device's next frame is read within [`OPEN_WAIT`]; it is
//!    passed on unchanged as the far channel's one ask where its first byte is an open's kind and
//!    it is a sealed open's one length, and answered not admitted otherwise, with nothing passed.
//!    The relay holds no type for what is inside it and opens nothing of it.
//! 6. **Passes back the far relay's answer**, read within [`ANSWER_WAIT`], marked as the far
//!    relay's ([`Answer::FarRelays`]); and after one that joins, carries the circuit's bytes
//!    between the two connections until either closes, then closes the other.
//!
//! **Nothing outlives the connection that asked.** Every outward connection is made by the ask and
//! held by it: when the device's connection ends, at any step, the outward one is dropped.
//!
//! **Nothing is written down** of what is carried: no log line names a far relay, its key or its
//! address, and the one number kept is the count of circuits carried outward
//! ([`Outward::carried`]). The relay's filter passes nothing below `debug` from its WebSocket
//! library, whatever the operator's filter says (`main.rs`'s `log_filter`), so that nothing the
//! relay writes names where it carried. The suite's conformance run,
//! `relay_carry::a_relay_that_carried_wrote_nothing_of_where_it_carried`, reads everything a relay
//! that carried wrote, under each most verbose `RUST_LOG` it names, and the relay's own
//! `rule_tests::the_relays_state_holds_no_durable_key_after_a_run` reads its log in-process.
//!
//! **Choices this module makes, with the default taken.**
//!
//! - *Where the operator names addresses outside the class*: `--carry-to <ip:port>`
//!   (`KOTTON_RELAY_CARRY_TO`, comma-separated), by address and port, on the relay's machine;
//!   empty until named. No ask and no operator's request reaches it.
//! - *How many at once*: `--carry-at-once <n>` (`KOTTON_RELAY_CARRY_AT_ONCE`), [`AT_ONCE`] unless
//!   the operator sets another.
//! - *A relay's own addresses*: every address its listener is bound to (where it is bound to the
//!   unspecified address, any address of this machine at its port) and each address of its own
//!   line. One is never opened to, even where the operator named it.
//! - *A stream under TLS* (kind 1, its first byte 1) is an address this build opens nothing to:
//!   the device's own stream to a relay is plain in this build, and the relay's stream is the
//!   same. It is passed over as an address of a kind not known is.
//! - *The wait for the device's open* after reached is [`OPEN_WAIT`], the far relay's own wait for
//!   an ask.
//! - *A far relay that does not answer the open within [`ANSWER_WAIT`]*, or answers what is no
//!   answer to an open: the relay closes both, having written nothing more. Reached was already
//!   said, so not reached is not given after it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt as _};
use futures_util::{Sink, Stream};
use kotton_handshake::relay::{Caller, CallerChannel, RelayChannel};
use kotton_wire::address::{Address, Host};
use kotton_wire::relay::{Answer, Carry, FarAnswer, Reached, KIND_OPEN, OPEN_ASK_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::channel::{read_body, send, Asked};
use crate::circuit::Leg;
use crate::server::SharedState;

/// How long a relay that carries waits for the far relay's second message, counted from the ask,
/// whatever the number of addresses; and when it answers not reached.
pub const SECOND_WAIT: Duration = Duration::from_secs(10);

/// How long it waits for the far relay's answer to the open.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// How long it waits, after reached, for the device's open: the far relay's own wait for an ask.
pub const OPEN_WAIT: Duration = crate::channel::ASK_WAIT;

/// How many a relay carries at once where its operator set no other number.
pub const AT_ONCE: usize = 64;

/// The most outward connections one ask opens: one for each address of a list, which holds at
/// most this many.
pub const MAX_OUTWARD: usize = kotton_wire::address::MAX_ADDRESSES;

/// What the relay's operator set for carrying outward, and the one number it keeps.
pub struct Outward {
    /// Addresses outside the class that the operator named, by address and port.
    named: Vec<SocketAddr>,
    /// The relay's own addresses: its listener's, and its line's.
    own: Own,
    /// The places of carries at once.
    at_once: Arc<Semaphore>,
    /// How many circuits have been carried outward since the relay started: a count, and nothing
    /// of where.
    carried: AtomicU64,
}

/// A relay's own addresses, which it opens nothing to.
#[derive(Clone, Debug, Default)]
pub struct Own {
    /// The address its listener is bound to.
    pub bound: Option<SocketAddr>,
    /// Each address of its own line: a literal address and port, or a name and port.
    pub line: Vec<(Host, u16)>,
}

impl Default for Outward {
    fn default() -> Self {
        Self::new(Vec::new(), AT_ONCE, Own::default())
    }
}

impl Outward {
    /// What an operator set: the addresses outside the class it carries to, how many at once, and
    /// the relay's own addresses.
    pub fn new(named: Vec<SocketAddr>, at_once: usize, own: Own) -> Self {
        Self { named, own, at_once: Arc::new(Semaphore::new(at_once)), carried: AtomicU64::new(0) }
    }

    /// How many circuits have been carried outward since the relay started.
    pub fn carried(&self) -> u64 {
        self.carried.load(Ordering::Relaxed)
    }

    /// The addresses outside the class its operator named.
    #[cfg(test)]
    pub fn named(&self) -> &[SocketAddr] {
        &self.named
    }

    /// One place among the carries at once, or `None` where they are all taken.
    pub fn place(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.at_once).try_acquire_owned().ok()
    }

    /// Whether the relay opens an outward connection to `addr`: not one of its own, and either
    /// reached from anywhere, read on the address as it arrived (so an IPv4-mapped address is in
    /// the mapped range the registry lists), or named by its operator. Its own addresses and the
    /// operator's are compared in one spelling.
    pub fn opens_to(&self, addr: SocketAddr) -> bool {
        let one = canonical(addr);
        !self.is_own(one) && (reached_from_anywhere(addr.ip()) || self.named.iter().any(|n| canonical(*n) == one))
    }

    /// Whether `addr` is an address of the relay itself: the address its listener is bound to,
    /// any address of this machine at that port where it is bound to the unspecified address, or
    /// an address of its own line.
    pub fn is_own(&self, addr: SocketAddr) -> bool {
        let addr = canonical(addr);
        let bound = self.own.bound.map(canonical).is_some_and(|b| {
            b == addr || (b.ip().is_unspecified() && b.port() == addr.port() && of_this_machine(addr.ip()))
        });
        let lined = self.own.line.iter().any(|(host, port)| {
            *port == addr.port()
                && match host {
                    Host::V4(a) => IpAddr::V4(*a) == addr.ip(),
                    Host::V6(a) => IpAddr::V6(*a).to_canonical() == addr.ip(),
                    Host::Name(_) => false,
                }
        });
        bound || lined
    }

    /// Whether `name` at `port` is an address of the relay's own line, read before it resolves.
    fn names_own(&self, name: &str, port: u16) -> bool {
        self.own.line.iter().any(|(host, p)| *p == port && matches!(host, Host::Name(n) if n == name))
    }
}

/// `addr` with its address in one spelling: an IPv4-mapped IPv6 address as the IPv4 address it
/// maps, so an address is compared with an operator's and the relay's own however it is spelled.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Whether `ip` is an address of this machine: one a socket can be bound to here.
fn of_this_machine(ip: IpAddr) -> bool {
    std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// Whether `ip` is reached from anywhere: one the IANA special-purpose address registries for IPv4
/// and IPv6 do not list as other than globally reachable, and, as rules of kotton-protocol's own,
/// not a multicast address. An IPv4-mapped IPv6 address is in the mapped range, which the
/// registry lists as not globally reachable, whatever IPv4 address it maps.
pub fn reached_from_anywhere(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_reached(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            // The registry lists the mapped range as not globally reachable.
            Some(_) => false,
            None => v6_reached(a),
        },
    }
}

fn v4_in(a: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(a) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

/// The IPv4 special-purpose registry's entries that are not globally reachable, and multicast.
fn v4_reached(a: Ipv4Addr) -> bool {
    // 192.0.0.9/32 and 192.0.0.10/32 are listed as globally reachable inside 192.0.0.0/24.
    if a == Ipv4Addr::new(192, 0, 0, 9) || a == Ipv4Addr::new(192, 0, 0, 10) {
        return true;
    }
    const NOT: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),        // "this network", the unspecified address among it
        ([10, 0, 0, 0], 8),       // private
        ([100, 64, 0, 0], 10),    // shared
        ([127, 0, 0, 0], 8),      // loopback
        ([169, 254, 0, 0], 16),   // link-local
        ([172, 16, 0, 0], 12),    // private
        ([192, 0, 0, 0], 24),     // IETF protocol assignments
        ([192, 0, 2, 0], 24),     // documentation
        ([192, 88, 99, 0], 24),   // the deprecated 6to4 relay anycast
        ([192, 168, 0, 0], 16),   // private
        ([198, 18, 0, 0], 15),    // benchmarking
        ([198, 51, 100, 0], 24),  // documentation
        ([203, 0, 113, 0], 24),   // documentation
        ([224, 0, 0, 0], 4),      // multicast
        ([240, 0, 0, 0], 4),      // reserved, and the limited broadcast address
    ];
    !NOT.iter().any(|(net, len)| v4_in(a, *net, *len))
}

fn v6_in(a: Ipv6Addr, net: [u16; 8], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    u128::from(a) & mask == u128::from(Ipv6Addr::from(net)) & mask
}

/// The IPv6 special-purpose registry's entries that are not globally reachable, and multicast.
fn v6_reached(a: Ipv6Addr) -> bool {
    // Inside 2001::/23, these are listed as globally reachable.
    const GLOBAL_IN_2001: &[([u16; 8], u32)] = &[
        ([0x2001, 0x1, 0, 0, 0, 0, 0, 0x1], 128),
        ([0x2001, 0x1, 0, 0, 0, 0, 0, 0x2], 128),
        ([0x2001, 0x1, 0, 0, 0, 0, 0, 0x3], 128),
        ([0x2001, 0x3, 0, 0, 0, 0, 0, 0], 32),
        ([0x2001, 0x4, 0x112, 0, 0, 0, 0, 0], 48),
        ([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28),
        ([0x2001, 0x30, 0, 0, 0, 0, 0, 0], 28),
    ];
    if GLOBAL_IN_2001.iter().any(|(net, len)| v6_in(a, *net, *len)) {
        return true;
    }
    const NOT: &[([u16; 8], u32)] = &[
        ([0, 0, 0, 0, 0, 0, 0, 0], 128),            // unspecified
        ([0, 0, 0, 0, 0, 0, 0, 1], 128),            // loopback
        ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),        // IPv4-mapped
        ([0x64, 0xff9b, 0x1, 0, 0, 0, 0, 0], 48),   // local-use IPv4/IPv6 translation
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 64),         // discard-only
        ([0x100, 0, 0, 0x1, 0, 0, 0, 0], 64),       // the dummy prefix
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),        // IETF protocol assignments
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),    // documentation
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),        // 6to4
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20),        // documentation
        ([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16),        // segment routing
        ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),         // unique-local
        ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),        // link-local
        ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),         // multicast
    ];
    !NOT.iter().any(|(net, len)| v6_in(a, *net, *len))
}

/// The one point not reached is answered from, at its one time: [`SECOND_WAIT`] after the ask.
async fn not_reached<S: Leg>(mut stream: S, mut rc: RelayChannel, asked: Instant) -> Asked {
    tokio::time::sleep_until(asked + SECOND_WAIT).await;
    if let Ok(frame) = rc.channel().seal(&Answer::NotReached.encode()) {
        send(&mut stream, &frame).await;
    }
    let _ = stream.shutdown().await;
    Asked::Closed(Answer::NotReached)
}

/// The far relay's channel, made and kept: the connection, and the channel on it.
struct Far {
    stream: WsClientBytes,
    channel: CallerChannel,
}

/// Carry one open for the holder of this channel: the ask is admitted and holds a place already.
/// `version` is the version of the channel the ask was made in.
pub(crate) async fn carry<S: Leg + 'static>(
    stream: S,
    rc: RelayChannel,
    version: u8,
    ask: Carry,
    place: OwnedSemaphorePermit,
    state: &SharedState,
) -> Asked {
    let asked = Instant::now();
    let held = ask.far.map(|far| far_key(&far));
    let (mut stream, mut rc) = (stream, rc);
    // A key named that is no key by the tree's rule is no ask: answered as one is.
    let held = match held {
        Some(None) => {
            if let Ok(frame) = rc.channel().seal(&Answer::NotAdmitted.encode()) {
                send(&mut stream, &frame).await;
            }
            let _ = stream.shutdown().await;
            return Asked::Closed(Answer::NotAdmitted);
        }
        Some(Some(key)) => Some(key),
        None => None,
    };
    let reach = reach(&ask, held, version, &state.outward);
    let mut byte = [0u8; 1];
    let far = tokio::select! {
        far = tokio::time::timeout_at(asked + SECOND_WAIT, reach) => far.ok().flatten(),
        // The device sends nothing until it is answered: a byte, or its end, ends the carry, and
        // every outward connection with it.
        _ = stream.read(&mut byte) => return Asked::Nothing,
    };
    let Some(mut far) = far else {
        return not_reached(stream, rc, asked).await;
    };
    let reached = Reached {
        key: far.channel.relay_key().to_bytes(),
        hash: *far.channel.hash(),
        fresh: far.channel.relay_fresh().to_bytes(),
    };
    let Ok(frame) = rc.channel().seal(&Answer::Reached(reached).encode()) else {
        return Asked::Nothing;
    };
    if !send(&mut stream, &frame).await {
        return Asked::Nothing;
    }
    // The one open, read within the far relay's own wait for an ask.
    let open = match tokio::time::timeout(OPEN_WAIT, read_body(&mut stream)).await {
        Ok(Some(body)) => rc.channel().open(&body).ok(),
        _ => None,
    };
    let Some(open) = open else {
        let _ = stream.shutdown().await;
        return Asked::Nothing;
    };
    if open.len() != OPEN_ASK_LEN || open[0] != KIND_OPEN {
        if let Ok(frame) = rc.channel().seal(&Answer::NotAdmitted.encode()) {
            send(&mut stream, &frame).await;
        }
        let _ = stream.shutdown().await;
        return Asked::Closed(Answer::NotAdmitted);
    }
    // Passed on unchanged, as the far channel's one ask.
    let Ok(frame) = far.channel.channel().seal(&open) else {
        return Asked::Nothing;
    };
    if !send(&mut far.stream, &frame).await {
        let _ = stream.shutdown().await;
        return Asked::Nothing;
    }
    let answer = tokio::select! {
        body = tokio::time::timeout(ANSWER_WAIT, read_body(&mut far.stream)) => {
            body.ok().flatten().and_then(|b| far.channel.channel().open(&b).ok())
        }
        _ = stream.read(&mut byte) => None,
    };
    let far_answer = answer.and_then(|a| match Answer::decode(&a) {
        Ok(Answer::Joined) => Some(FarAnswer::Joined),
        Ok(Answer::NobodyHolds) => Some(FarAnswer::NobodyHolds),
        Ok(Answer::NotAdmitted) => Some(FarAnswer::NotAdmitted),
        Ok(Answer::Full) => Some(FarAnswer::Full),
        _ => None,
    });
    let Some(far_answer) = far_answer else {
        let _ = stream.shutdown().await;
        let _ = far.stream.shutdown().await;
        return Asked::Nothing;
    };
    let given = Answer::FarRelays(far_answer);
    let Ok(frame) = rc.channel().seal(&given.encode()) else {
        return Asked::Nothing;
    };
    let wrote = send(&mut stream, &frame).await;
    if far_answer != FarAnswer::Joined || !wrote {
        let _ = stream.shutdown().await;
        let _ = far.stream.shutdown().await;
        return Asked::Closed(given);
    }
    // The channels end with the answer that joins: what follows is the circuit's.
    drop(rc);
    let Far { stream: far_stream, channel } = far;
    drop(channel);
    state.outward.carried.fetch_add(1, Ordering::Relaxed);
    crate::circuit::bridge(Box::new(stream), Box::new(far_stream)).await;
    drop(place);
    Asked::Carried
}

/// The Montgomery form of a key named in an ask, where it is a key by the tree's rule.
fn far_key(far: &[u8; 32]) -> Option<x25519_dalek::PublicKey> {
    let key = kotton_ed25519::VerifyingKey::from_bytes(far).ok()?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(key.as_bytes()).ok()?;
    Some(x25519_dalek::PublicKey::from(key.to_montgomery().to_bytes()))
}

/// The far relay's channel at each address of the ask's list the relay opens to, together: the
/// first that completes under the key named, or under any where none was named. The others are
/// dropped, closing them. `None` where none completes.
async fn reach(ask: &Carry, held: Option<x25519_dalek::PublicKey>, version: u8, outward: &Outward) -> Option<Far> {
    let addresses = ask.list.read().ok()?;
    let mut tries = FuturesUnordered::new();
    for address in addresses.into_iter().take(MAX_OUTWARD) {
        let Address::Relay { tls: false, host, port } = address else { continue };
        tries.push(one(host, port, held, version, outward));
    }
    while let Some(made) = tries.next().await {
        if let Some(far) = made {
            return Some(far);
        }
    }
    None
}

/// One address of the list: resolved where it is a name, to the first address it resolves to,
/// the bound read on that one, then the channel made at it.
async fn one(host: Host, port: u16, held: Option<x25519_dalek::PublicKey>, version: u8, outward: &Outward) -> Option<Far> {
    let (addr, named) = match &host {
        Host::V4(a) => (SocketAddr::new(IpAddr::V4(*a), port), None),
        Host::V6(a) => (SocketAddr::new(IpAddr::V6(*a), port), None),
        Host::Name(name) => {
            if outward.names_own(name, port) {
                return None;
            }
            let addr = tokio::net::lookup_host((name.as_str(), port)).await.ok()?.next()?;
            (addr, Some(name.clone()))
        }
    };
    if !outward.opens_to(addr) {
        return None;
    }
    let tcp = TcpStream::connect(addr).await.ok()?;
    let authority = match named {
        Some(name) => format!("{name}:{port}"),
        None => addr.to_string(),
    };
    // What the relay reads of a far machine is bounded as what its route reads of a caller is:
    // one channel frame a message.
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        max_message_size: Some(crate::channel::MAX_MESSAGE),
        max_frame_size: Some(crate::channel::MAX_MESSAGE),
        ..Default::default()
    };
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(format!("ws://{authority}/relay"), tcp, Some(config)).await.ok()?;
    let mut stream = WsClientBytes::new(ws);
    let (caller, opening) = Caller::open_under(version, held.as_ref()).ok()?;
    if !send(&mut stream, &opening).await {
        return None;
    }
    // One byte and then the end is a version's answer: a far machine that did not complete.
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut body).await.ok()?;
    let channel = caller.read_second(&body).ok()?;
    Some(Far { stream, channel })
}

// ---------------------------------------------------------------------------
// The far relay's WebSocket as bytes
// ---------------------------------------------------------------------------

/// The relay's outward WebSocket as an `AsyncRead + AsyncWrite` byte stream, as the route's own
/// is (`crate::channel::WsBytes`): each write one binary message, reads drain binary messages in
/// order, a close or the end is the end of the bytes.
pub struct WsClientBytes {
    inner: WebSocketStream<TcpStream>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl WsClientBytes {
    fn new(inner: WebSocketStream<TcpStream>) -> Self {
        Self { inner, read_buf: Vec::new(), read_pos: 0 }
    }
}

impl AsyncRead for WsClientBytes {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    this.read_buf = data;
                    this.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(std::io::Error::other(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsClientBytes {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }
        // Each message at most one channel frame long, as the route reads them.
        let n = data.len().min(crate::channel::MAX_MESSAGE);
        match Pin::new(&mut this.inner).start_send(Message::Binary(data[..n].to_vec())) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx).map_err(std::io::Error::other)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx).map_err(std::io::Error::other)
    }
}

#[cfg(test)]
#[path = "carry_tests.rs"]
mod tests;
