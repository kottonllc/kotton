// SPDX-License-Identifier: AGPL-3.0-or-later
//! An introduced connection: a QUIC socket that hears one address and one token,
//! and nothing else.
//!
//! A relay both of a person's devices are on introduces them — each hands the
//! other its local address and a token over the sealed channel the relay carries
//! but cannot read — and the pair then dials direct. The listener that dial lands
//! on is on a network the person does not control, so what it must not do is
//! parse a stranger's packet: QUIC parses a connection's first packets before any
//! handshake answers, and that is a parse. [`IntroducedSocket`] sits under quinn and drops every
//! datagram that is not **from the introduced address** and **prefixed with the
//! token** before quinn sees a byte of it. A dropped datagram gets no reply,
//! because nothing that could reply ever learned it arrived.
//!
//! Both ends wrap their socket the same way — the listener and the dialer each
//! hear only the other — and both prefix the token to everything they send, so
//! the prefix is the whole framing: sixteen bytes on the front of every datagram,
//! stripped on the way in.
//!
//! Behind the filter is the one handshake, as at the peer listener: TLS that carries no
//! identity ([`super::beneath`]), one stream, and the frames. The listener answers under the
//! key the peer listener answers under, and admits one key, the key of the connection the
//! introduction was asked over, by nothing else: no events, no claim. The dial holds the
//! node's key and offers nothing. The listener holds one session: the first connection
//! admitted is it, and once it is open every connection that arrives is ignored.
//!
//! What the token is not: a secret against someone on the path. It crosses the
//! network in the clear on every datagram, so a machine that can see the pair's
//! traffic can copy it and forge the source address. That reaches quinn's parse
//! and no further — the handshake still admits only the one key the listener was
//! opened for. The filter's job is the stranger who is merely *on the network*,
//! which is every device at the café, and for them it is the whole door.
//!
//! `TASK-a-relay-introduces-your-devices`.

use super::connection::{self, QuicChannel, QuicDoorListener};
use crate::transport::{CircuitOffer, DialEnded, Door, HeldKeys, Openings};
use kotton_crypto::ed25519::VerifyingKey;
use kotton_sys::net::{TransportError, TransportResult};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::HashSet;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

/// How long the token is: 128 random bits, which no stranger guesses.
pub const INTRODUCTION_TOKEN_LEN: usize = 16;

/// The other end of an introduction: where it said it is, and the token both ends
/// put on every datagram.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IntroducedPeer {
    pub addr: SocketAddr,
    pub token: [u8; INTRODUCTION_TOKEN_LEN],
}

impl fmt::Debug for IntroducedPeer {
    // The token is a capability for the socket's parse; it does not go in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntroducedPeer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// What the filter let through and what it dropped — the instrument a test reads
/// to say *no parse*: a datagram counted as dropped never reached quinn.
#[derive(Debug, Default)]
pub struct FilterCounts {
    pub(super) admitted: AtomicU64,
    pub(super) dropped: AtomicU64,
}

impl FilterCounts {
    /// Datagrams handed to quinn.
    pub fn admitted(&self) -> u64 {
        self.admitted.load(Ordering::Relaxed)
    }

    /// Datagrams dropped before quinn saw them.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// A UDP socket that hears one address and one token.
pub struct IntroducedSocket {
    socket: Arc<UdpSocket>,
    expect: IntroducedPeer,
    counts: Arc<FilterCounts>,
}

impl fmt::Debug for IntroducedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntroducedSocket")
            .field("local", &self.socket.local_addr().ok())
            .field("expect", &self.expect)
            .finish_non_exhaustive()
    }
}

impl IntroducedSocket {
    /// Wrap an already-bound socket. It must be non-blocking; a `tokio` socket is
    /// made from it here.
    pub fn new(socket: std::net::UdpSocket, expect: IntroducedPeer) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: Arc::new(UdpSocket::from_std(socket)?),
            expect,
            counts: Arc::new(FilterCounts::default()),
        })
    }

    /// The counters, shared with whoever asked for them before the socket moved
    /// into quinn.
    pub fn counts(&self) -> Arc<FilterCounts> {
        Arc::clone(&self.counts)
    }

    /// Whether `datagram`, from `from`, is the introduced peer's. The token is
    /// compared in constant time, so a stranger cannot learn it a byte at a time
    /// from how long a refusal takes — a refusal it never sees, but the rule costs
    /// nothing.
    fn admits(&self, from: SocketAddr, datagram: &[u8]) -> bool {
        if from != self.expect.addr || datagram.len() <= INTRODUCTION_TOKEN_LEN {
            return false;
        }
        let differ = datagram[..INTRODUCTION_TOKEN_LEN]
            .iter()
            .zip(self.expect.token.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        differ == 0
    }
}

/// Write-readiness from the socket itself, so a full send buffer parks quinn
/// rather than spinning it.
pub(super) struct Writable(pub(super) Arc<UdpSocket>);

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Writable")
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for IntroducedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(Arc::clone(&self.socket)))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // Nobody else was ever heard from, so quinn has nobody else to answer; this
        // is the same rule on the way out, so it holds by construction rather than
        // by inference.
        if transmit.destination != self.expect.addr {
            return Ok(());
        }
        let mut datagram = Vec::with_capacity(INTRODUCTION_TOKEN_LEN + transmit.contents.len());
        datagram.extend_from_slice(&self.expect.token);
        datagram.extend_from_slice(transmit.contents);
        self.socket
            .try_send_to(&datagram, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(buf) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        loop {
            let mut read = ReadBuf::new(buf);
            let from = match self.socket.poll_recv_from(cx, &mut read) {
                Poll::Ready(Ok(from)) => from,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let n = read.filled().len();
            if !self.admits(from, &buf[..n]) {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            buf.copy_within(INTRODUCTION_TOKEN_LEN..n, 0);
            let len = n - INTRODUCTION_TOKEN_LEN;
            meta[0] = RecvMeta {
                addr: from,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            self.counts.admitted.fetch_add(1, Ordering::Relaxed);
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Who a door that admits one key admits: `key`, and nobody by events or a claim. Bytes the
/// Ed25519 rule refuses are no key, and admit nothing.
pub(super) fn admitting_one(key: [u8; 32]) -> Arc<HeldKeys> {
    let keys: HashSet<_> = VerifyingKey::from_bytes(&key).into_iter().collect();
    Arc::new(HeldKeys::only(Arc::new(RwLock::new(keys))))
}

/// Open the listener an introduction asked for: on `bind`, hearing only `expect`, answering
/// the handshake under `device_key`, the key the peer listener answers under, admitting
/// `peer_key` alone, and holding **one** session ([`QuicDoorListener::for_one_session`]). It
/// holds a reservation's places ([`Openings::default`]): it is reached only by a datagram that
/// carries its sixteen bytes.
///
/// Returns the listener and its filter's counters.
pub fn listen_introduced(
    device_key: &ed25519_dalek::SigningKey,
    peer_key: [u8; 32],
    bind: SocketAddr,
    expect: IntroducedPeer,
) -> TransportResult<(QuicDoorListener, Arc<FilterCounts>)> {
    let door = Door::one(device_key, admitting_one(peer_key));
    let std_socket = std::net::UdpSocket::bind(bind)
        .map_err(|e| TransportError::ConnectionFailed(format!("bind {bind}: {e}")))?;
    let socket = IntroducedSocket::new(std_socket, expect)
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    let counts = socket.counts();
    let listener = QuicDoorListener::for_one_session(Arc::new(socket), super::connection::fixed(door), Openings::default())?;
    Ok((listener, counts))
}

/// Dial the other end of an introduction from `socket` — the socket whose address this device
/// handed over, so the far filter hears it — as `own`, to the listener that answers under
/// `peer_key`, offering nothing: the QUIC connection within `within`, then the handshake
/// ([`connection::dial_on`]).
///
/// Returns the handshake's channel and this end's filter counters. The endpoint lives as long
/// as the connection does.
pub async fn dial_introduced(
    own: &ed25519_dalek::SigningKey,
    peer_key: [u8; 32],
    socket: std::net::UdpSocket,
    expect: IntroducedPeer,
    within: Duration,
) -> Result<(QuicChannel, Arc<FilterCounts>), DialEnded> {
    let socket = IntroducedSocket::new(socket, expect)
        .map_err(|e| DialEnded::Unanswered(TransportError::ConnectionFailed(e.to_string())))?;
    let counts = socket.counts();
    let channel =
        connection::dial_on(Arc::new(socket), expect.addr, own, &peer_key, &CircuitOffer::default(), within).await?;
    Ok((channel, counts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_crypto::DidKeyMethod;
    use std::sync::Mutex;

    const TOKEN: [u8; INTRODUCTION_TOKEN_LEN] = [7; INTRODUCTION_TOKEN_LEN];
    const WITHIN: Duration = Duration::from_secs(2);

    fn key(n: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32])
    }

    fn did(n: u8) -> String {
        DidKeyMethod::from_public_key_bytes(&key(n).verifying_key().to_bytes()).unwrap().to_string()
    }

    fn loopback() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    /// Nothing comes back to `socket` within half a second.
    fn hears_nothing(socket: &std::net::UdpSocket) -> bool {
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut buf = [0u8; 2048];
        socket.recv_from(&mut buf).is_err()
    }

    /// A listener under key 1, opened for key 2 at `dialer`'s address, on loopback.
    fn open_for(dialer: SocketAddr) -> (QuicDoorListener, Arc<FilterCounts>, SocketAddr) {
        let (listener, counts) = listen_introduced(
            &key(1),
            key(2).verifying_key().to_bytes(),
            "127.0.0.1:0".parse().unwrap(),
            IntroducedPeer {
                addr: dialer,
                token: TOKEN,
            },
        )
        .unwrap();
        let at = listener.local_addr();
        (listener, counts, at)
    }

    /// Serve every request on `conn` with `echo:` and the request.
    fn echo(conn: QuicChannel) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok(true) = conn
                .serve_one_request(|req: Vec<u8>| async move { [b"echo:".as_slice(), &req].concat() })
                .await
            {}
        })
    }

    /// A socket the listener hears, standing between it and each dialer: what a dialer sends
    /// it goes on to the listener, from the address the introduction named, and what the
    /// listener sends back goes to the dialer that last sent, and is kept. A dialer is
    /// introduced to the forwarder's address, so each dial it makes is heard, and the
    /// forwarder can send the listener a datagram of its own from that address.
    struct Forwarder {
        socket: Arc<UdpSocket>,
        back: Arc<Mutex<Vec<Vec<u8>>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Forwarder {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// The forwarder's socket, bound before the listener it stands in front of.
    async fn forwarder_socket() -> Arc<UdpSocket> {
        Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())
    }

    fn forwarding(socket: Arc<UdpSocket>, listener: SocketAddr) -> Forwarder {
        let back = Arc::new(Mutex::new(Vec::new()));
        let (s, kept) = (Arc::clone(&socket), Arc::clone(&back));
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut dialer = None;
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                if from == listener {
                    kept.lock().unwrap().push(buf[..n].to_vec());
                    if let Some(to) = dialer {
                        let _ = s.send_to(&buf[..n], to).await;
                    }
                } else {
                    dialer = Some(from);
                    let _ = s.send_to(&buf[..n], listener).await;
                }
            }
        });
        Forwarder { socket, back, task }
    }

    /// A listener under key 1 for key 2, heard through a forwarder.
    async fn behind_a_forwarder() -> (QuicDoorListener, Forwarder) {
        let socket = forwarder_socket().await;
        let (listener, _counts, at) = open_for(socket.local_addr().unwrap());
        (listener, forwarding(socket, at))
    }

    /// Dial through `forwarder` as `own`, to the listener under key 1.
    async fn dial_through(forwarder: &Forwarder, own: &ed25519_dalek::SigningKey) -> Result<QuicChannel, DialEnded> {
        let via = IntroducedPeer { addr: forwarder.socket.local_addr().unwrap(), token: TOKEN };
        dial_introduced(own, key(1).verifying_key().to_bytes(), loopback(), via, WITHIN)
            .await
            .map(|(conn, _)| conn)
    }

    /// The first datagram of a dial under the introduced dial's configuration, the token in
    /// front of it, as the introduced address would send it.
    async fn an_opening_datagram() -> Vec<u8> {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = silent.local_addr().unwrap();
        let dialling = tokio::spawn(async move {
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let config = super::super::beneath::prefixed_dial_config().unwrap();
            let _ = endpoint.connect_with(config, to, super::super::beneath::UNSENT_NAME).unwrap().await;
        });
        let mut buf = vec![0u8; 65536];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut buf)).await.unwrap().unwrap();
        dialling.abort();
        [TOKEN.as_slice(), &buf[..n]].concat()
    }

    /// What the listener sends back within a second to `datagram`, sent from the forwarder.
    async fn sent_back_for(forwarder: &Forwarder, listener: SocketAddr, datagram: &[u8]) -> Vec<Vec<u8>> {
        let before = forwarder.back.lock().unwrap().len();
        forwarder.socket.send_to(datagram, listener).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        forwarder.back.lock().unwrap()[before..].to_vec()
    }

    /// The Done-when's own test: a stranger's packet to an introduced listener is
    /// dropped with no reply and no parse. Four strangers, each missing one thing —
    /// no token, the right token from the wrong address, junk from the right
    /// address, and a whole dial carrying the right token *and* the introduced
    /// device's own key from the wrong address — and not one datagram of theirs
    /// reaches quinn.
    #[tokio::test]
    async fn a_strangers_packet_to_an_introduced_listener_gets_no_reply_and_no_parse() {
        let dialer = loopback();
        let (listener, counts, at) = open_for(dialer.local_addr().unwrap());

        let stranger = loopback();
        // A QUIC Initial's first byte and some length, with no token.
        stranger.send_to(&[0xc0; 1200], at).unwrap();
        // The token, from an address the introduction did not name.
        let mut with_token = TOKEN.to_vec();
        with_token.extend_from_slice(&[0xc0; 1200]);
        stranger.send_to(&with_token, at).unwrap();
        // The right address, without the token.
        dialer.send_to(&[0xc0; 1200], at).unwrap();
        // The token alone is not a datagram.
        dialer.send_to(&TOKEN, at).unwrap();
        assert!(hears_nothing(&stranger), "a stranger was answered");
        assert!(hears_nothing(&dialer), "a tokenless datagram was answered");

        // A whole dial from elsewhere, with the token and the introduced key.
        let two = key(2);
        let elsewhere = dial_introduced(
            &two,
            key(1).verifying_key().to_bytes(),
            loopback(),
            IntroducedPeer { addr: at, token: TOKEN },
            WITHIN,
        );
        let elsewhere = tokio::time::timeout(WITHIN + Duration::from_secs(1), elsewhere).await;
        assert!(!matches!(elsewhere, Ok(Ok(_))), "a dial from an address the introduction did not name was admitted");

        assert_eq!(counts.admitted(), 0, "a stranger's datagram reached quinn");
        assert!(counts.dropped() >= 5, "dropped {}", counts.dropped());
        drop(listener);
    }

    /// **An introduced listener admits its one key and no other.** A dial under another key,
    /// from the introduced address with the token, completes the handshake and is asked, so
    /// it ends in the typed refusal, and the listener hands nothing out and closes on it. The
    /// refusal does not spend the introduction: the introduced key, after it, is admitted,
    /// named by its key, and served.
    #[tokio::test]
    async fn an_introduced_listener_admits_its_one_key_and_asks_any_other() {
        let (listener, forwarder) = behind_a_forwarder().await;
        let asked = dial_through(&forwarder, &key(3)).await;
        assert!(
            matches!(asked, Err(DialEnded::Answered(TransportError::NotAdmitted))),
            "another key: {:?}",
            asked.err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), listener.accept()).await.is_err(),
            "the listener handed out a key the introduction did not name"
        );

        let conn = dial_through(&forwarder, &key(2)).await.expect("the introduced key is admitted");
        let served = listener.accept().await.expect("the listener hands out its session");
        assert_eq!(served.peer(), &crate::transport::Peer::Key(did(2)), "named by the key the handshake proved");
        let _serving = echo(served);
        assert_eq!(conn.request(b"hey").await.unwrap(), b"echo:hey");
    }

    /// **After its one session, a connection that arrives is sent nothing.** The same first
    /// packet, with the token, from the introduced address: before the session it is
    /// answered (a Retry, which validates the address); once the session is open it is
    /// answered with no packet at all, and a second dial by the introduced key is not
    /// admitted.
    #[tokio::test]
    async fn after_its_one_session_a_connection_that_arrives_is_sent_nothing() {
        let (listener, forwarder) = behind_a_forwarder().await;
        let opening = an_opening_datagram().await;
        let control = sent_back_for(&forwarder, listener.local_addr(), &opening).await;
        assert_eq!(control.len(), 1, "the control: one packet back");
        assert_eq!(control[0][INTRODUCTION_TOKEN_LEN] & 0xb0, 0xb0, "the control: a Retry");

        let conn = dial_through(&forwarder, &key(2)).await.expect("the session");
        let _serving = echo(listener.accept().await.expect("the session is handed out"));
        assert_eq!(conn.request(b"hey").await.unwrap(), b"echo:hey");
        // The session's own packets settle.
        tokio::time::sleep(Duration::from_millis(500)).await;

        let after = sent_back_for(&forwarder, listener.local_addr(), &opening).await;
        assert!(after.is_empty(), "a connection after the session was sent {} packets", after.len());
        let again = tokio::time::timeout(WITHIN + Duration::from_secs(1), dial_through(&forwarder, &key(2))).await;
        assert!(!matches!(again, Ok(Ok(_))), "a second session was admitted");
    }
}
