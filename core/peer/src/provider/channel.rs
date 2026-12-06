// SPDX-License-Identifier: AGPL-3.0-or-later
//! Peer communication channel abstraction.
//!
//! [`PeerChannel`] is the single I/O primitive used by [`KottonPeerObjectStorage`].
//! [`QuicPeerChannel`] wraps a live `quinn::Connection` — one bi-directional QUIC
//! stream is opened per request, matching the same 4-byte-BE-length-prefix framing
//! used by the local IPC channel (see `crates/03_providers/ipc/src/client.rs`).

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------
// PeerChannel trait
// ---------------------------------------------------------------------------

/// Abstraction over the peer wire transport.
///
/// Each call to [`request`] sends `req_bytes` to the remote peer and returns
/// the response bytes. Implementations may reuse a single connection across
/// multiple calls (expected) or open a new connection per call (valid but
/// wasteful).
///
/// The framing details (length prefix, encoding) are the responsibility of
/// the implementation — callers just pass and receive raw bytes.
#[async_trait]
pub trait PeerChannel: Send + Sync {
    /// Send `req_bytes` to the peer and return the response bytes.
    async fn request(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>>;

    /// Whether this link is already known to be dead — closed by either end, or
    /// timed out idle — so that no request sent on it can succeed.
    ///
    /// `false` means "not known to be dead", never "alive": a link can die the
    /// moment after this answers. [`RedialingChannel`] asks it before a request
    /// and dials again only on `true`, so a request is never sent twice.
    fn is_closed(&self) -> bool {
        false
    }

    /// The peer's refusal of this side's key at the handshake, when that is
    /// how this link ended ([`RefusedAtHandshake`]). `None` for a link that is
    /// alive, or that ended any other way.
    fn refused(&self) -> Option<RefusedAtHandshake> {
        None
    }
}

/// **The peer refused this side's key at the handshake.** The pinned peer
/// closed the connection with a TLS alert after this side's certificate
/// reached it — the one way a peer says *your key is not one I admit*, since
/// a key it does not admit never gets past the handshake to be answered a
/// request. The close arrives under the handshake's keys, which only the peer
/// that proved its pinned key holds, so a relay or a forwarder between the two
/// cannot send it; a connection dropped, reset or timed out is never one.
///
/// A request on a link that ended this way fails with this as its error,
/// found with [`refused_at_handshake`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the peer refused this key at the handshake (TLS alert {alert})")]
pub struct RefusedAtHandshake {
    /// The TLS alert the peer closed with.
    pub alert: u8,
}

/// The peer's refusal of this side's key at the handshake, if `error` is one —
/// a request's error, wherever in its chain the refusal was set.
pub fn refused_at_handshake(error: &anyhow::Error) -> Option<RefusedAtHandshake> {
    error.chain().find_map(|e| e.downcast_ref::<RefusedAtHandshake>().copied())
}

/// Whether `error`, wherever in its chain, is the peer's own word that this side's key is not
/// admitted there as things stand: on the handshake's path, its ask for events when the dial
/// had none to offer ([`kotton_sys::net::TransportError::NotAdmitted`]); on a path whose TLS
/// still carries identity, its alert ([`RefusedAtHandshake`]). Each is said under keys only
/// the peer holds, so nothing between the two can say it. A close with no ask before it, or
/// after an offer was made, is neither.
pub fn refused_this_key(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        matches!(e.downcast_ref::<kotton_sys::net::TransportError>(), Some(kotton_sys::net::TransportError::NotAdmitted))
            || e.downcast_ref::<RefusedAtHandshake>().is_some()
    })
}

/// The refusal a QUIC connection's close is, if it is one: the peer closed it
/// with a crypto error, which carries a TLS alert (RFC 9001 §4.8). A close by
/// this side, an application's close, a reset or a timeout is not.
fn refusal_of(reason: &quinn::ConnectionError) -> Option<RefusedAtHandshake> {
    match reason {
        quinn::ConnectionError::ConnectionClosed(close) => {
            let code = u64::from(close.error_code);
            (0x100..=0x1ff).contains(&code).then_some(RefusedAtHandshake { alert: (code & 0xff) as u8 })
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// RedialingChannel
// ---------------------------------------------------------------------------

/// How a [`RedialingChannel`] makes a fresh link: the same dial, to the same
/// pinned peer, that made the first one.
pub type Redial = Box<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<std::sync::Arc<dyn PeerChannel>>> + Send>,
        > + Send
        + Sync,
>;

/// A peer link that outlives the connection under it.
///
/// A remote is registered once and used for the rest of the session, but a QUIC
/// connection is not a session. The idle close is held off by the keep-alive
/// every rung of the dial now carries (`NatConfig::keepalive`); what is left is
/// a connection that dies anyway — the peer restarted, the path changed, the
/// peer closed it. A remote that held one connection for life would be dead
/// from then on, and every request on it would fail until the remote was added
/// again.
///
/// So the connection is held as a cache of the dial, not as the link. Before
/// each request the current connection is asked [`PeerChannel::is_closed`], and
/// only a connection already known to be dead is replaced — nothing was sent on
/// it, so nothing is sent twice. A request whose connection dies *during* it
/// fails as it did before; the next one dials. That window cannot be closed
/// from this side, which is why the keep-alive, and not this, is what keeps an
/// idle remote alive.
///
/// An answer is read by the request that asked for it and by no other. A request that ends
/// before its whole answer is read — by an error, or by its caller giving up on it — ends its
/// link, which then reads as closed, and the next request dials again. The request that ended
/// is not sent again: it fails to its caller, and whether it took effect at the peer is not
/// known.
///
/// **A new dial is a new handshake.** It runs the whole mTLS exchange against
/// the peer's pinned key, and the peer checks this device against its allowlist
/// as it stands *now*: a device unpaired or a tenant dropped since the first
/// dial is refused at the handshake, exactly as a first dial would be. That
/// holds **by construction**, and it is load-bearing: every rung of the dial
/// builds a fresh client config (and the relay rung a fresh client), so there is
/// no TLS session ticket to resume — and a resumed TLS 1.3 session would not
/// run the peer's client-certificate check again. A redial that reused a config
/// would carry a stale admission. `a_device_unpaired_since_the_first_dial_is_refused_on_the_redial`
/// shows the peer re-asks its allowlist on a fresh handshake; that `open_channel`
/// never reuses a config is the by-construction half, and no test holds it.
pub struct RedialingChannel {
    link: tokio::sync::Mutex<std::sync::Arc<dyn PeerChannel>>,
    redial: Redial,
}

impl RedialingChannel {
    /// Hold `link`, the connection the first dial made, and `redial`, the dial
    /// that makes another when it has closed.
    pub fn new(link: std::sync::Arc<dyn PeerChannel>, redial: Redial) -> Self {
        Self {
            link: tokio::sync::Mutex::new(link),
            redial,
        }
    }
}

#[async_trait]
impl PeerChannel for RedialingChannel {
    async fn request(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        // Held across the dial, so requests that find the same dead connection
        // wait for one new one rather than each dialling their own.
        let link = {
            let mut link = self.link.lock().await;
            if link.is_closed() {
                tracing::debug!("peer connection closed; dialling the peer again");
                *link = (self.redial)().await?;
            }
            std::sync::Arc::clone(&link)
        };
        link.request(req_bytes).await
    }
}

// ---------------------------------------------------------------------------
// DirectChannel
// ---------------------------------------------------------------------------

/// A [`PeerChannel`] over the direct rung: the handshake's channel on a QUIC connection's one
/// stream, to a peer listener. One request crosses at a time, as on a circuit.
pub struct DirectChannel {
    conn: kotton_net::transport::quic::QuicChannel,
}

impl DirectChannel {
    /// Wrap a connection the direct dial made.
    pub fn new(conn: kotton_net::transport::quic::QuicChannel) -> Self {
        Self { conn }
    }
}

#[async_trait]
impl PeerChannel for DirectChannel {
    async fn request(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.conn
            .request(req_bytes)
            .await
            .map_err(|e| {
                let said = format!("direct request failed: {e}");
                anyhow::Error::new(e).context(said)
            })
    }

    fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }
}

// ---------------------------------------------------------------------------
// QuicPeerChannel
// ---------------------------------------------------------------------------

/// A [`PeerChannel`] backed by a live `quinn::Connection`.
///
/// Each [`request`] call opens a single bidirectional QUIC stream, writes the
/// request (4-byte BE length prefix + payload) on the send half, reads the
/// response (4-byte BE length prefix + payload) from the recv half, then closes
/// the send half. The quinn connection is kept alive across multiple calls.
///
/// Concurrency: all operations are safe to call concurrently — quinn multiplexes
/// streams over the same connection in parallel.
#[derive(Clone)]
pub struct QuicPeerChannel {
    conn: std::sync::Arc<quinn::Connection>,
}

impl QuicPeerChannel {
    /// Wrap an established [`quinn::Connection`].
    pub fn new(conn: quinn::Connection) -> Self {
        Self {
            conn: std::sync::Arc::new(conn),
        }
    }

    /// The maximum response size the channel will read (10 MB).
    ///
    /// Responses larger than this are rejected to prevent memory exhaustion by
    /// a misbehaving peer.
    pub const MAX_RESPONSE_BYTES: u32 = 10 * 1024 * 1024;
}

#[async_trait]
impl PeerChannel for QuicPeerChannel {
    /// One exchange ([`Self::exchange`]); when it fails because the peer
    /// refused this key at the handshake, that refusal is its error.
    async fn request(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.exchange(req_bytes).await.map_err(|e| match self.refused() {
            Some(refused) => anyhow::Error::new(refused).context(format!("{e:#}")),
            None => e,
        })
    }

    fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    fn refused(&self) -> Option<RefusedAtHandshake> {
        self.conn.close_reason().as_ref().and_then(refusal_of)
    }
}

impl QuicPeerChannel {
    /// Open a stream, write the framed request, and read the framed answer.
    async fn exchange(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        // Open a bidirectional stream for this single request/response exchange.
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| anyhow::anyhow!("open_bi failed: {e}"))?;

        // Write 4-byte BE length + payload
        let len = req_bytes.len() as u32;
        send.write_u32(len)
            .await
            .map_err(|e| anyhow::anyhow!("write length failed: {e}"))?;
        send.write_all(req_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("write payload failed: {e}"))?;
        send.finish()
            .map_err(|e| anyhow::anyhow!("finish send failed: {e}"))?;

        // Read 4-byte BE length + response payload
        let resp_len = recv
            .read_u32()
            .await
            .map_err(|e| anyhow::anyhow!("read response length failed: {e}"))?;

        if resp_len > Self::MAX_RESPONSE_BYTES {
            anyhow::bail!(
                "peer response too large: {} bytes (max {})",
                resp_len,
                Self::MAX_RESPONSE_BYTES
            );
        }

        let mut buf = vec![0u8; resp_len as usize];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| anyhow::anyhow!("read response payload failed: {e}"))?;

        Ok(buf)
    }
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// An in-process mock channel pre-loaded with (request_matcher → response) pairs.
///
/// Each call to [`request`] pops the first entry from the response queue and
/// returns it.  Returns an error if the queue is empty.
#[cfg(test)]
pub(crate) mod mock {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    pub struct MockPeerChannel {
        responses: Mutex<VecDeque<Vec<u8>>>,
        received: Mutex<Vec<Vec<u8>>>,
    }

    impl MockPeerChannel {
        pub fn new(responses: Vec<Vec<u8>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                received: Mutex::new(Vec::new()),
            }
        }

        pub fn take_received(&self) -> Vec<Vec<u8>> {
            self.received.lock().unwrap().drain(..).collect()
        }
    }

    #[async_trait]
    impl PeerChannel for MockPeerChannel {
        async fn request(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.received.lock().unwrap().push(req_bytes.to_vec());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("MockPeerChannel: no more responses queued"))
        }
    }
}

/// A link that outlives its connection, against a real peer listener on loopback whose idle
/// timeout is short enough to pass inside a test: the handshake's channel on QUIC's one stream.
#[cfg(test)]
pub(crate) mod redial_tests {
    use super::*;
    use kotton_crypto::ed25519::VerifyingKey;
    use kotton_net::transport::quic::beneath;
    use kotton_net::transport::quic::connection;
    use kotton_net::transport::quic::QuicDoorListener;
    use kotton_net::transport::{CircuitOffer, Door, HeldKeys};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    /// What the peer advertises. Quinn's default is 30 s — the half-minute a
    /// registered remote used to survive — and a connection lives by the
    /// smaller of the two ends' values, so the peer's alone decides it here.
    const IDLE: Duration = Duration::from_millis(300);

    /// How long a dial in these cases may take to be answered.
    const WITHIN: Duration = Duration::from_secs(5);

    /// A paired peer on loopback that answers every request with its own
    /// bytes, and times a connection out after `idle` with nothing received.
    pub(crate) fn echo_peer(
        server: &ed25519_dalek::SigningKey,
        client: &ed25519_dalek::SigningKey,
        idle: Duration,
    ) -> std::net::SocketAddr {
        let mut keys = HashSet::new();
        keys.insert(VerifyingKey::from_bytes(&client.verifying_key().to_bytes()).unwrap());
        echo_peer_admitting(server, Arc::new(RwLock::new(keys)), idle)
    }

    /// A peer listener under `server`'s key with QUIC's idle timeout at `idle`, admitting
    /// whoever `allowed` holds *at each connection* — the live set a real peer keeps, so a
    /// test can unpair a device — and serving each admitted connection with `serve`.
    fn peer_listening<F, Fut>(
        server: &ed25519_dalek::SigningKey,
        allowed: Arc<RwLock<HashSet<VerifyingKey>>>,
        idle: Duration,
        serve: F,
    ) -> std::net::SocketAddr
    where
        F: Fn(kotton_net::transport::quic::QuicChannel) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut transport = beneath::listener_transport();
        transport.max_idle_timeout(Some(idle.try_into().unwrap()));
        let config = beneath::listener_config_with(beneath::listener_tls().unwrap(), transport).unwrap();
        let door = Door::new(std::slice::from_ref(server), Arc::new(HeldKeys::only(allowed))).unwrap();
        let listener = QuicDoorListener::bind_with(config, "127.0.0.1:0".parse().unwrap(), door).unwrap();
        let addr = listener.local_addr();
        tokio::spawn(async move {
            while let Some(conn) = listener.accept().await {
                tokio::spawn(serve(conn));
            }
        });
        addr
    }

    /// [`echo_peer`], admitting whoever `allowed` holds at each connection.
    fn echo_peer_admitting(
        server: &ed25519_dalek::SigningKey,
        allowed: Arc<RwLock<HashSet<VerifyingKey>>>,
        idle: Duration,
    ) -> std::net::SocketAddr {
        peer_listening(server, allowed, idle, |conn| async move {
            while let Ok(true) = conn.serve_one_request(|req| async move { req }).await {}
        })
    }

    async fn dial(
        client: &ed25519_dalek::SigningKey,
        server: &ed25519_dalek::SigningKey,
        addr: std::net::SocketAddr,
    ) -> anyhow::Result<Arc<dyn PeerChannel>> {
        let responder = server.verifying_key().to_bytes();
        let conn = connection::dial(addr, client, &responder, &CircuitOffer::default(), None, WITHIN)
            .await
            .map_err(|e| anyhow::Error::new(e.into_error()))?;
        Ok(Arc::new(DirectChannel::new(conn)))
    }

    pub(crate) fn keys() -> (ed25519_dalek::SigningKey, ed25519_dalek::SigningKey) {
        (
            ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]),
            ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]),
        )
    }

    /// The defect, stated on the bare channel: one left quiet past the idle
    /// timeout is dead, says so, and fails the next request.
    #[tokio::test]
    async fn a_connection_left_quiet_past_its_idle_timeout_is_dead_and_says_so() {
        let (server, client) = keys();
        let addr = echo_peer(&server, &client, IDLE);
        let link = dial(&client, &server, addr).await.unwrap();
        assert_eq!(link.request(b"hello").await.unwrap(), b"hello");
        assert!(!link.is_closed());

        tokio::time::sleep(IDLE * 4).await;

        assert!(link.is_closed(), "an idle connection past its timeout is closed");
        assert!(link.request(b"again").await.is_err(), "a dead connection answered");
    }

    fn counting_redial(
        client: ed25519_dalek::SigningKey,
        server: ed25519_dalek::SigningKey,
        addr: std::net::SocketAddr,
        dials: Arc<AtomicUsize>,
    ) -> Redial {
        Box::new(move || {
            let (client, server, dials) = (client.clone(), server.clone(), Arc::clone(&dials));
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                dial(&client, &server, addr).await
            })
        })
    }

    /// The fix: the same quiet half-minute, and the next request is answered —
    /// over a second dial, because the first connection is gone.
    #[tokio::test]
    async fn a_link_whose_connection_idled_out_dials_again_and_is_answered() {
        let (server, client) = keys();
        let addr = echo_peer(&server, &client, IDLE);
        let dials = Arc::new(AtomicUsize::new(0));
        let link = RedialingChannel::new(
            dial(&client, &server, addr).await.unwrap(),
            counting_redial(client.clone(), server.clone(), addr, Arc::clone(&dials)),
        );
        assert_eq!(link.request(b"hello").await.unwrap(), b"hello");

        tokio::time::sleep(IDLE * 4).await;

        assert_eq!(link.request(b"again").await.unwrap(), b"again");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "one new dial, for the dead connection");
    }

    /// A connection that is alive is used, never replaced: the dial is for a
    /// link known to be dead, not a reflex before every request.
    #[tokio::test]
    async fn a_live_connection_is_used_and_not_dialled_again() {
        let (server, client) = keys();
        let addr = echo_peer(&server, &client, IDLE);
        let dials = Arc::new(AtomicUsize::new(0));
        let link = RedialingChannel::new(
            dial(&client, &server, addr).await.unwrap(),
            counting_redial(client.clone(), server.clone(), addr, Arc::clone(&dials)),
        );
        for i in 0u8..5 {
            assert_eq!(link.request(&[i]).await.unwrap(), vec![i]);
        }
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    /// A redial is a first dial, so the peer's live set is asked again: a device
    /// unpaired since the first connection is asked on the second and is not
    /// admitted, and the request fails rather than reaching the peer, said as the
    /// door's refusal. Nothing of the first connection is carried over.
    #[tokio::test]
    async fn a_device_unpaired_since_the_first_dial_is_refused_on_the_redial() {
        let (server, client) = keys();
        let mut keys = HashSet::new();
        keys.insert(VerifyingKey::from_bytes(&client.verifying_key().to_bytes()).unwrap());
        let allowed = Arc::new(RwLock::new(keys));
        let addr = echo_peer_admitting(&server, Arc::clone(&allowed), IDLE);
        let dials = Arc::new(AtomicUsize::new(0));
        let link = RedialingChannel::new(
            dial(&client, &server, addr).await.unwrap(),
            counting_redial(client.clone(), server.clone(), addr, Arc::clone(&dials)),
        );
        assert_eq!(link.request(b"hello").await.unwrap(), b"hello");

        allowed.write().unwrap().clear();
        tokio::time::sleep(IDLE * 4).await;

        let refused = link.request(b"again").await;
        assert!(refused.is_err(), "an unpaired device was answered on the redial: {refused:?}");
        assert!(refused.as_ref().is_err_and(refused_this_key), "not said as a refusal: {refused:?}");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "the refusal came from a new handshake");
    }

    /// **A key the peer does not admit is said as its refusal.** The peer's live set
    /// holds nobody: the handshake completes, the door asks for what admits this key,
    /// the dial offers nothing, and the dial ends in the door's typed refusal. A dial
    /// made again — a live set changes, and a key admitted a moment after its first
    /// handshake is answered on the next — is asked again and says so again.
    #[tokio::test]
    async fn a_key_the_peer_does_not_admit_is_said_as_its_refusal() {
        let (server, client) = keys();
        let addr = echo_peer_admitting(&server, Arc::new(RwLock::new(HashSet::new())), Duration::from_secs(5));
        let dials = Arc::new(AtomicUsize::new(0));
        let redial = counting_redial(client.clone(), server.clone(), addr, Arc::clone(&dials));
        let err = redial().await.err().expect("an unadmitted key was admitted");
        assert!(refused_this_key(&err), "not said as a refusal: {err:#}");
        let again = redial().await.err().expect("an unadmitted key was admitted");
        assert!(refused_this_key(&again), "{again:#}");
        assert_eq!(dials.load(Ordering::SeqCst), 2, "each refusal was a new handshake");
    }

    /// **A connection cut after the handshake is no refusal.** A peer that admits
    /// this key, takes the connection and lets it go — what a forwarder dropping the
    /// wire, or a peer going away, looks like from here — fails the request without
    /// the door's refusal: nothing said the key is not admitted.
    #[tokio::test]
    async fn a_connection_cut_after_the_handshake_is_no_refusal() {
        let (server, client) = keys();
        let mut keys = HashSet::new();
        keys.insert(VerifyingKey::from_bytes(&client.verifying_key().to_bytes()).unwrap());
        let addr = peer_listening(&server, Arc::new(RwLock::new(keys)), Duration::from_secs(5), |conn| async move {
            drop(conn);
        });
        let link = dial(&client, &server, addr).await.expect("the handshake completes");
        let err = link.request(b"hello").await.expect_err("a closed connection answered");
        assert!(!refused_this_key(&err), "a cut wire was said as a refusal: {err:#}");
    }

    /// A dial that fails is the request's error, not a silent success: a peer
    /// that has gone refuses nothing on this side's say-so.
    #[tokio::test]
    async fn a_redial_that_fails_fails_the_request() {
        let (server, client) = keys();
        let addr = echo_peer(&server, &client, IDLE);
        let first = dial(&client, &server, addr).await.unwrap();
        let link = RedialingChannel::new(
            first,
            Box::new(|| Box::pin(async { Err(anyhow::anyhow!("the peer is not there")) })),
        );
        tokio::time::sleep(IDLE * 4).await;
        let err = link.request(b"again").await.unwrap_err().to_string();
        assert!(err.contains("the peer is not there"), "{err}");
    }
}
