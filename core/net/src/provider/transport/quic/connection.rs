// SPDX-License-Identifier: AGPL-3.0-or-later
//! QUIC connection and listener wrappers.
//!
//! `QuicConnection` implements the `Connection` trait over a `quinn::Connection`.
//! `QuicListenerImpl` implements the `Listener` trait over a `quinn::Endpoint`; the local doors
//! listen with it.
//!
//! The peer listener and the direct dial to one ([`QuicDoorListener`], [`dial`]) carry the
//! handshake on one stream instead; what holds of that path is said below, beside them.

use async_trait::async_trait;
use kotton_sys::net::{
    Address, AddressType, Connection, ConnectionError, ConnectionQuality, ConnectionResult,
    Listener, RequestHandler, TransportError, TransportResult,
};
use kotton_crypto::DidKeyMethod;
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, RecvStream, SendStream, TokioRuntime};
use rustls::pki_types::CertificateDer;
use crate::transport::admits::Peer;
use crate::transport::relayed::{CircuitOffer, DialEnded, Door, Openings, Place, RelayedConnection, ADMIT_WAIT};
use kotton_handshake::FIRST_FRAME_WAIT;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Maximum message size (10 MB, same as TCP).
pub(super) const MAX_MESSAGE_SIZE: u32 = 10 * 1024 * 1024;

// ---------------------------------------------------------------------------
// QuicConnection
// ---------------------------------------------------------------------------

/// QUIC connection wrapper — supports multiple bidirectional streams per connection.
pub(super) struct QuicConnection {
    connection: Arc<quinn::Connection>,
    peer_id: String,
}

impl QuicConnection {
    pub(super) fn new(connection: quinn::Connection, peer_id: String) -> Self {
        Self {
            connection: Arc::new(connection),
            peer_id,
        }
    }

    /// Open a new bidirectional stream for one send/receive operation.
    async fn open_stream(&self) -> ConnectionResult<(SendStream, RecvStream)> {
        self.connection
            .open_bi()
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))
    }
}

#[async_trait]
impl Connection for QuicConnection {
    async fn send(&self, message: &[u8]) -> ConnectionResult<()> {
        let len = message.len() as u32;
        if len > MAX_MESSAGE_SIZE {
            return Err(ConnectionError::Framing(format!(
                "Message too large: {} bytes (max {})",
                len, MAX_MESSAGE_SIZE
            )));
        }

        let (mut send, _recv) = self.open_stream().await?;

        send.write_u32(len)
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;
        send.write_all(message)
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;
        send.finish()
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        Ok(())
    }

    async fn receive(&self) -> ConnectionResult<Vec<u8>> {
        let (_send, mut recv) = self
            .connection
            .accept_bi()
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        let len = recv
            .read_u32()
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        if len > MAX_MESSAGE_SIZE {
            return Err(ConnectionError::Framing(format!(
                "Message too large: {} bytes (max {})",
                len, MAX_MESSAGE_SIZE
            )));
        }

        let mut buffer = vec![0u8; len as usize];
        recv.read_exact(&mut buffer)
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        Ok(buffer)
    }

    async fn send_stream(
        &self,
        stream_in: &mut (dyn tokio::io::AsyncRead + Send + Unpin),
    ) -> ConnectionResult<u64> {
        let (mut send, _recv) = self.open_stream().await?;
        tokio::io::copy(stream_in, &mut send)
            .await
            .map_err(ConnectionError::Io)
    }

    async fn receive_stream(
        &self,
        sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
    ) -> ConnectionResult<u64> {
        let (_send, mut recv) = self
            .connection
            .accept_bi()
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;
        tokio::io::copy(&mut recv, sink)
            .await
            .map_err(ConnectionError::Io)
    }

    async fn close(&self) -> ConnectionResult<()> {
        self.connection.close(0u32.into(), b"connection closed");
        Ok(())
    }

    fn peer_id(&self) -> &str {
        &self.peer_id
    }

    fn quality(&self) -> ConnectionQuality {
        ConnectionQuality::default()
    }

    fn transport_type(&self) -> AddressType {
        AddressType::Quic
    }

    async fn serve_one_request(&self, handler: RequestHandler) -> ConnectionResult<bool> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Accept the next inbound bidi-stream opened by the peer.
        // Any error (including clean close) means no more requests to serve.
        let (mut send, mut recv) = match self.connection.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => return Ok(false),
        };

        // Read 4-byte BE length + payload (mirrors QuicPeerChannel::request).
        let len = recv
            .read_u32()
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        if len > MAX_MESSAGE_SIZE {
            return Err(ConnectionError::Framing(format!(
                "peer request too large: {} bytes (max {})",
                len, MAX_MESSAGE_SIZE
            )));
        }

        let mut buf = vec![0u8; len as usize];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        // Dispatch through the caller-supplied handler.
        let resp = handler(buf).await;

        // Write 4-byte BE length + response.
        let resp_len = resp.len() as u32;
        send.write_u32(resp_len)
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;
        send.write_all(&resp)
            .await
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;
        send.finish()
            .map_err(|e| ConnectionError::Io(std::io::Error::other(e)))?;

        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// QuicListenerImpl
// ---------------------------------------------------------------------------

/// QUIC listener wrapper — accepts incoming connections from a bound endpoint.
pub(super) struct QuicListenerImpl {
    pub(super) endpoint: Endpoint,
    pub(super) local_addr: Address,
}

#[async_trait]
impl Listener for QuicListenerImpl {
    async fn accept(&self) -> TransportResult<Box<dyn Connection>> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or(TransportError::ListenerClosed)?;

        let connection = incoming
            .await
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;

        let remote_addr = connection.remote_address();

        // Try to derive the peer's did:key DID from their TLS certificate.
        // Falls back to the remote socket address string if the cert is absent
        // or not an Ed25519 certificate (e.g. non-peer QUIC connections).
        let peer_id = connection
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|certs| certs.into_iter().next())
            .and_then(|cert| super::tls::extract_ed25519_pubkey_from_cert(&cert))
            .map(|pubkey| DidKeyMethod::from_public_key(&pubkey).to_string())
            .unwrap_or_else(|| remote_addr.to_string());

        let quic_conn = QuicConnection::new(connection, peer_id);

        Ok(Box::new(quic_conn))
    }

    fn local_addr(&self) -> &Address {
        &self.local_addr
    }

    async fn close(&self) -> TransportResult<()> {
        self.endpoint.close(0u32.into(), b"listener closed");
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The peer listener's path: the handshake on one stream
// ---------------------------------------------------------------------------
//
// A peer listener and the dial to it carry the handshake on one bidirectional stream, under
// TLS that carries no identity ([`super::beneath`]). The handshake is driven by
// [`RelayedConnection`], as on a relay's circuit: the stream is one more byte stream. Who is
// admitted is the [`Door`]'s answer, as at each reservation's door.
//
// **One close.** Every close either side makes on this path once TLS is complete is QUIC's
// application close with code 0 and an empty reason; one made before that is carried by QUIC
// as its own close, which names no code of ours and no reason. The side that closes neither
// finishes nor resets the stream first.
//
// **Waits and bounds.** A listener holds one [`Openings`] ([`Openings::for_listener`]). The
// first frame's wait ([`FIRST_FRAME_WAIT`]) and admission's ([`ADMIT_WAIT`]) are counted from
// when the listener is handed the incoming connection, before TLS completes, so a connection
// that stalls in TLS, one that opens no stream and one that sends half a frame are all closed
// by the one wait. A connection that arrives while every opening place is held is ignored: it
// is sent no packet. Otherwise one whose address QUIC has not validated is sent a Retry, whose
// token answers that one attempt and is kept by neither side; a place is taken by a connection
// whose address QUIC has validated. On the dialer's side the QUIC connection has the dial's
// own wait, and the handshake then has [`ADMIT_WAIT`] from its first frame.
//
// **What is written.** Nothing on a refusal: no line, no key, no address. An admitted
// connection carries the handshake's [`Peer`]: the admitted key, or a recovery claim's
// standing, which names no key.

/// The one close on this path once TLS is complete: QUIC's application close, code 0, no
/// reason.
fn close(conn: &quinn::Connection) {
    conn.close(0u32.into(), b"");
}

/// The one bidirectional stream of a QUIC connection on the peer listener's path, as a byte
/// stream the handshake runs over. Dropped, it closes the connection ([`close`]) before the
/// stream's halves go, so the stream is neither finished nor reset. The peer's close reads as
/// the stream's end.
pub struct QuicStream {
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl QuicStream {
    fn new(conn: quinn::Connection, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { conn, send, recv }
    }

    /// The QUIC connection the stream is on.
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        close(&self.conn);
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.get_mut().recv).poll_read(cx, buf) {
            Poll::Ready(Err(e)) => match e.get_ref().and_then(|inner| inner.downcast_ref::<quinn::ReadError>()) {
                // The far side's close is how this stream ends: it is never finished.
                Some(quinn::ReadError::ConnectionLost(quinn::ConnectionError::ApplicationClosed(_))) => {
                    Poll::Ready(Ok(()))
                }
                _ => Poll::Ready(Err(e)),
            },
            other => other,
        }
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }

    /// Finishes nothing: the stream ends when the connection closes ([`close`]).
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A connection on the peer listener's path, the handshake done: the handshake's channel on
/// the connection's one stream, one request at a time.
pub struct QuicChannel {
    conn: quinn::Connection,
    inner: RelayedConnection<QuicStream>,
}

impl std::fmt::Debug for QuicChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicChannel").field("peer", self.inner.peer()).finish()
    }
}

impl QuicChannel {
    /// Who the peer is: on the dialer's side the key it dialled; on the listener's the key it
    /// admitted, or the standing of the recovery claim it admitted on, which names no key.
    pub fn peer(&self) -> &Peer {
        self.inner.peer()
    }

    /// The address the far side is reached at.
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    /// Whether the connection has closed, by either side or by its idle timeout, or the link
    /// on it has ended because a request ended before its whole answer was read
    /// ([`RelayedConnection::is_broken`]). The close is made when the link ends, as its stream
    /// is let go ([`QuicStream`]'s drop, the one close); this reads it, so whoever keeps the
    /// link dials again.
    pub fn is_closed(&self) -> bool {
        if self.inner.is_broken() {
            close(&self.conn);
            return true;
        }
        self.conn.close_reason().is_some()
    }

    /// The QUIC connection beneath, for what QUIC alone can say of it.
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Send one request and read its answer (the dialer's side): this request's answer and no
    /// other's. A request that ends before its whole answer is read ends the link and closes
    /// the connection ([`RelayedConnection::request`]); whether it took effect at the peer is
    /// not known.
    pub async fn request(&self, req: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.inner.request(req).await
    }

    /// Read one request, invoke `handler`, and send its answer. Returns `Ok(false)` when the
    /// peer closed the connection between requests.
    pub async fn serve_one_request<F, Fut>(&self, handler: F) -> Result<bool, TransportError>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Vec<u8>>,
    {
        self.inner.serve_one_request(handler).await
    }
}

/// Open a QUIC connection to `addr` under TLS that carries no identity, and its one stream,
/// within `within`. Nothing is written on the stream yet.
pub async fn open_stream(addr: SocketAddr, keepalive: Option<Duration>, within: Duration) -> Result<QuicStream, TransportError> {
    let config = super::beneath::dial_config(keepalive)?;
    let endpoint = Endpoint::client(crate::transport::outbound_bind_addr(addr))
        .map_err(|e| TransportError::ConfigError(e.to_string()))?;
    open_stream_from(&endpoint, config, addr, within).await
}

/// [`open_stream`], going out from `socket`, a socket that puts sixteen bytes on the front of
/// every datagram ([`super::beneath::prefixed_dial_config`]): no keep-alive. The endpoint on the
/// socket lives as long as the connection does.
pub async fn open_stream_on(socket: Arc<dyn AsyncUdpSocket>, addr: SocketAddr, within: Duration) -> Result<QuicStream, TransportError> {
    let config = super::beneath::prefixed_dial_config()?;
    let endpoint = Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, Arc::new(TokioRuntime))
        .map_err(|e| TransportError::ConfigError(e.to_string()))?;
    open_stream_from(&endpoint, config, addr, within).await
}

async fn open_stream_from(
    endpoint: &Endpoint,
    config: quinn::ClientConfig,
    addr: SocketAddr,
    within: Duration,
) -> Result<QuicStream, TransportError> {
    let connecting = endpoint
        .connect_with(config, addr, super::beneath::UNSENT_NAME)
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    let conn = tokio::time::timeout(within, connecting)
        .await
        .map_err(|_| TransportError::ConnectionFailed(format!("no QUIC connection within {within:?}")))?
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    let (send, recv) = match conn.open_bi().await {
        Ok(stream) => stream,
        Err(e) => {
            close(&conn);
            return Err(TransportError::ConnectionFailed(e.to_string()));
        }
    };
    Ok(QuicStream::new(conn, send, recv))
}

/// Dial the peer listener at `addr`, whose key is `responder`, as `own`, offering `offer` if
/// it asks for events: the QUIC connection within `within`, then the handshake on its one
/// stream within [`ADMIT_WAIT`]. Where the dial ended, if it was not admitted, is
/// [`DialEnded`]'s: a connection that did not open is unanswered.
pub async fn dial(
    addr: SocketAddr,
    own: &ed25519_dalek::SigningKey,
    responder: &[u8; 32],
    offer: &CircuitOffer,
    keepalive: Option<Duration>,
    within: Duration,
) -> Result<QuicChannel, DialEnded> {
    let stream = open_stream(addr, keepalive, within).await.map_err(DialEnded::Unanswered)?;
    dial_over(stream, own, responder, offer).await
}

/// [`dial`], going out from `socket`, a socket that puts sixteen bytes on the front of every
/// datagram ([`open_stream_on`]): an introduced dial, or a dial to a contact's door.
pub async fn dial_on(
    socket: Arc<dyn AsyncUdpSocket>,
    addr: SocketAddr,
    own: &ed25519_dalek::SigningKey,
    responder: &[u8; 32],
    offer: &CircuitOffer,
    within: Duration,
) -> Result<QuicChannel, DialEnded> {
    let stream = open_stream_on(socket, addr, within).await.map_err(DialEnded::Unanswered)?;
    dial_over(stream, own, responder, offer).await
}

async fn dial_over(
    stream: QuicStream,
    own: &ed25519_dalek::SigningKey,
    responder: &[u8; 32],
    offer: &CircuitOffer,
) -> Result<QuicChannel, DialEnded> {
    let conn = stream.connection().clone();
    let inner = RelayedConnection::dial(stream, own, responder, offer).await?;
    Ok(QuicChannel { conn, inner })
}

/// A peer listener: QUIC under TLS that carries no identity, answering the handshake at its
/// [`Door`] on each connection's one stream. Admitted connections are handed out by
/// [`Self::accept`]; nothing is handed out, and nothing written, for any other.
///
/// Every door in the tree is one: the peer listener's ([`Self::bind`]), the door for a
/// person's own devices on the local network (the same, on a port made for each opening), and,
/// on a socket that puts sixteen bytes on the front of every datagram, a contact's door and an
/// introduced listener ([`Self::on_socket`], [`Self::for_one_session`]).
pub struct QuicDoorListener {
    endpoint: Endpoint,
    local_addr: SocketAddr,
    admitted: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<QuicChannel>>,
    driver: tokio::task::JoinHandle<()>,
}

impl QuicDoorListener {
    /// Bind at `addr`, answering at `door` under [`super::beneath::listener_config`], holding a
    /// listener's places ([`Openings::for_listener`]).
    pub fn bind(addr: SocketAddr, door: Door) -> Result<Self, TransportError> {
        Self::bind_with(super::beneath::listener_config()?, addr, door)
    }

    /// [`Self::bind`] under `config`.
    pub fn bind_with(config: quinn::ServerConfig, addr: SocketAddr, door: Door) -> Result<Self, TransportError> {
        let endpoint = Endpoint::server(config, addr).map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
        Self::start(endpoint, door, Openings::for_listener(), None)
    }

    /// Answer at `door` on `socket`, a socket that puts sixteen bytes on the front of every
    /// datagram, under [`super::beneath::prefixed_listener_config`], holding `openings`' places.
    pub fn on_socket(socket: Arc<dyn AsyncUdpSocket>, door: Door, openings: Openings) -> Result<Self, TransportError> {
        Self::start(Self::endpoint_on(socket)?, door, openings, None)
    }

    /// [`Self::on_socket`], for one session: the first connection admitted is the session. A
    /// connection refused does not spend it. Once it is open, every connection that arrives is
    /// ignored and sent no packet, and one still in its handshake is closed on.
    pub fn for_one_session(socket: Arc<dyn AsyncUdpSocket>, door: Door, openings: Openings) -> Result<Self, TransportError> {
        let (session, _) = tokio::sync::watch::channel(false);
        Self::start(Self::endpoint_on(socket)?, door, openings, Some(Arc::new(session)))
    }

    fn endpoint_on(socket: Arc<dyn AsyncUdpSocket>) -> Result<Endpoint, TransportError> {
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(super::beneath::prefixed_listener_config()?),
            socket,
            Arc::new(TokioRuntime),
        )
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))
    }

    fn start(endpoint: Endpoint, door: Door, openings: Openings, session: Option<Session>) -> Result<Self, TransportError> {
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| TransportError::ConnectionFailed(format!("the listener's address: {e}")))?;
        let (out, admitted) = tokio::sync::mpsc::channel(16);
        let driver = tokio::spawn(drive(endpoint.clone(), Arc::new(door), openings, session, out));
        Ok(Self {
            endpoint,
            local_addr,
            admitted: tokio::sync::Mutex::new(admitted),
            driver,
        })
    }

    /// Where the listener bound, read back off its socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The next admitted connection; `None` once the listener has closed.
    pub async fn accept(&self) -> Option<QuicChannel> {
        self.admitted.lock().await.recv().await
    }

    /// Close the listener and every connection on it ([`close`]'s one form).
    pub fn close(&self) {
        self.driver.abort();
        self.endpoint.close(0u32.into(), b"");
    }

    /// [`Self::close`], then wait until every connection on it has gone.
    pub async fn close_and_wait(&self) {
        self.close();
        self.endpoint.wait_idle().await;
    }
}

impl Drop for QuicDoorListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// A listener for one session: set once its session is admitted.
type Session = Arc<tokio::sync::watch::Sender<bool>>;

/// Hand each incoming connection a place, or nothing; answer each that has one on a task of
/// its own, so one that sends nothing holds no other up. Once a listener for one session has
/// its session, every connection that arrives is ignored.
async fn drive(
    endpoint: Endpoint,
    door: Arc<Door>,
    openings: Openings,
    session: Option<Session>,
    out: tokio::sync::mpsc::Sender<QuicChannel>,
) {
    while let Some(incoming) = endpoint.accept().await {
        if out.is_closed() {
            break;
        }
        if session.as_ref().is_some_and(|s| *s.borrow()) || !openings.has_room() {
            incoming.ignore();
            continue;
        }
        if !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                e.into_incoming().ignore();
            }
            continue;
        }
        let Some(place) = openings.admit() else {
            incoming.ignore();
            continue;
        };
        tokio::spawn(answer(incoming, Arc::clone(&door), place, session.clone(), out.clone()));
    }
}

/// Answer one connection at `door`, holding `place`: TLS, its one stream and the first frame
/// within [`FIRST_FRAME_WAIT`], admitted within [`ADMIT_WAIT`], both from now. Sent to `out`
/// if admitted; closed on otherwise, without a line. For a listener of one `session`, a
/// connection still answering when the session opens is closed on, and one admitted after it
/// is too.
async fn answer(
    incoming: quinn::Incoming,
    door: Arc<Door>,
    place: Place,
    session: Option<Session>,
    out: tokio::sync::mpsc::Sender<QuicChannel>,
) {
    let answering = admit(incoming, door, place);
    let admitted = match &session {
        None => answering.await,
        Some(session) => {
            let mut opened = session.subscribe();
            tokio::select! {
                admitted = answering => admitted,
                _ = opened.wait_for(|open| *open) => None,
            }
        }
    };
    let Some(channel) = admitted else { return };
    // The first admitted is the session; any other is dropped, which closes it.
    if session.is_some_and(|s| !s.send_if_modified(|open| !std::mem::replace(open, true))) {
        return;
    }
    let _ = out.send(channel).await;
}

/// The handshake on one connection: `None` where it was not admitted, having been closed on.
async fn admit(incoming: quinn::Incoming, door: Arc<Door>, place: Place) -> Option<QuicChannel> {
    let now = tokio::time::Instant::now();
    let (first_by, admitted_by) = (now + FIRST_FRAME_WAIT, now + ADMIT_WAIT);
    let connecting = incoming.accept().ok()?;
    // Before TLS completes, a connection let go is closed by QUIC in its own form.
    let Ok(Ok(conn)) = tokio::time::timeout_at(first_by, connecting).await else { return None };
    let (send, recv) = match tokio::time::timeout_at(first_by, conn.accept_bi()).await {
        Ok(Ok(stream)) => stream,
        _ => {
            close(&conn);
            return None;
        }
    };
    let stream = QuicStream::new(conn.clone(), send, recv);
    let inner = RelayedConnection::accept_by(stream, &door, place, first_by, admitted_by).await.ok()?;
    Some(QuicChannel { conn, inner })
}
