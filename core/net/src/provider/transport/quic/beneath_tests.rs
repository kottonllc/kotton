// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the TLS beneath the peer listener's handshake shows, read off the wire: the dial's
//! hello, the certificate a listener makes, the tokens and tickets neither side keeps, and
//! what a listener writes to a connection that sends nothing or arrives past its bound
//! ([`super::beneath`], [`super::connection`]).

use std::collections::{HashMap, HashSet};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use kotton_crypto::ed25519::VerifyingKey;
use kotton_sys::net::TransportError;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime as _, UdpPoller};
use tokio::net::UdpSocket;

use super::beneath::{self, Ceremony, UNSENT_NAME};
use super::connection::{self, QuicDoorListener};
use super::OnLink;
use crate::transport::relayed::{
    FIRST_FRAME_WAIT, MAX_ADDRESS_OPENING, MAX_ADMITTED, MAX_KEY_ADMITTED, MAX_LISTENER_OPENING, MAX_OPENING,
};
use crate::transport::{CircuitOffer, DialEnded, Door, HeldKeys, Openings, Peer};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn held(keys: &[&SigningKey]) -> Arc<RwLock<HashSet<VerifyingKey>>> {
    Arc::new(RwLock::new(
        keys.iter()
            .map(|k| VerifyingKey::from_bytes(&k.verifying_key().to_bytes()).unwrap())
            .collect(),
    ))
}

/// A peer listener at loopback under `door_key`, admitting `keys`.
fn listening(door_key: &SigningKey, keys: &[&SigningKey]) -> QuicDoorListener {
    let door = Door::one(door_key, Arc::new(HeldKeys::only(held(keys))));
    QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), connection::fixed(door)).unwrap()
}

/// A plain QUIC server at loopback under `config`, completing every connection and holding
/// each open: the far end for what is asserted of the dial alone.
fn serving(config: quinn::ServerConfig) -> (quinn::Endpoint, tokio::task::JoinHandle<()>) {
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let accepting = endpoint.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    conn.closed().await;
                }
            });
        }
    });
    (endpoint, task)
}

/// The first datagram a dial sends to a socket that answers nothing: the dial is `start`ed
/// at that socket's address and stopped once the datagram is read.
async fn first_datagram<F>(start: F) -> Vec<u8>
where
    F: FnOnce(SocketAddr) -> tokio::task::JoinHandle<()>,
{
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dialling = start(socket.local_addr().unwrap());
    let mut buf = vec![0u8; 65536];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("the dial sends its first packet")
        .unwrap();
    dialling.abort();
    buf.truncate(n);
    buf
}

/// A QUIC variable-length integer at `at`, and where the next field starts.
fn varint(d: &[u8], at: usize) -> (u64, usize) {
    let len = 1usize << (d[at] >> 6);
    let mut v = u64::from(d[at] & 0x3f);
    for b in &d[at + 1..at + len] {
        v = (v << 8) | u64::from(*b);
    }
    (v, at + len)
}

/// A client's Initial packet, read as the path reads it: its token, and the plaintext of its
/// frames, decrypted under the keys anyone who reads the packet can derive (RFC 9001 §5.2).
struct Initial {
    token: Vec<u8>,
    plain: Vec<u8>,
}

fn read_initial(datagram: &[u8]) -> Initial {
    let mut d = datagram.to_vec();
    assert_eq!(d[0] & 0xb0, 0x80, "a long header of type Initial: {:#04x}", d[0]);
    assert_eq!(&d[1..5], &[0, 0, 0, 1], "QUIC version 1");
    let dcid_len = usize::from(d[5]);
    let dcid = d[6..6 + dcid_len].to_vec();
    let mut at = 6 + dcid_len;
    let scid_len = usize::from(d[at]);
    at += 1 + scid_len;
    let (token_len, next) = varint(&d, at);
    let token = d[next..next + token_len as usize].to_vec();
    at = next + token_len as usize;
    let (length, pn_offset) = varint(&d, at);
    let end = pn_offset + length as usize;

    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("a TLS 1.3 suite");
    let keys = rustls::quic::Keys::initial(
        rustls::quic::Version::V1,
        suite,
        suite.quic.expect("the suite carries QUIC"),
        &dcid,
        rustls::Side::Server,
    );
    let sample: Vec<u8> = d[pn_offset + 4..pn_offset + 4 + keys.remote.header.sample_len()].to_vec();
    let mut first = d[0];
    keys.remote
        .header
        .decrypt_in_place(&sample, &mut first, &mut d[pn_offset..pn_offset + 4])
        .unwrap();
    d[0] = first;
    let pn_len = usize::from(first & 0x03) + 1;
    let pn = d[pn_offset..pn_offset + pn_len].iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
    let (header, payload) = d[..end].split_at_mut(pn_offset + pn_len);
    let plain = keys.remote.packet.decrypt_in_place(pn, header, payload).expect("the Initial decrypts").to_vec();
    Initial { token, plain }
}

/// The extension types of the ClientHello the Initial's CRYPTO frames carry.
fn hello_extensions(initial: &Initial) -> Vec<u16> {
    let f = &initial.plain;
    let mut crypto: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut at = 0;
    while at < f.len() {
        match f[at] {
            0x00 | 0x01 => at += 1,
            0x06 => {
                let (offset, next) = varint(f, at + 1);
                let (len, next) = varint(f, next);
                crypto.push((offset, f[next..next + len as usize].to_vec()));
                at = next + len as usize;
            }
            other => panic!("a frame a first Initial does not carry: {other:#04x}"),
        }
    }
    crypto.sort();
    let hello: Vec<u8> = crypto.into_iter().flat_map(|(_, data)| data).collect();
    assert_eq!(hello[0], 1, "a ClientHello");
    let body = &hello[4..];
    let mut at = 2 + 32; // legacy version, random
    at += 1 + usize::from(body[at]); // session id
    at += 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]])); // cipher suites
    at += 1 + usize::from(body[at]); // compression methods
    let total = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 2;
    let end = at + total;
    let mut types = Vec::new();
    while at < end {
        types.push(u16::from_be_bytes([body[at], body[at + 1]]));
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        at += 4 + len;
    }
    types
}

const SERVER_NAME: u16 = 0;
const PROTOCOL_NAME: u16 = 16;

/// The extensions of the hello a dial `start`ed at a silent socket sends.
async fn hello_of<F>(start: F) -> Vec<u16>
where
    F: FnOnce(SocketAddr) -> tokio::task::JoinHandle<()>,
{
    hello_extensions(&read_initial(&first_datagram(start).await))
}

/// A raw dial under `config` to `addr`, held open until the task is stopped.
fn raw_dial(config: quinn::ClientConfig) -> impl FnOnce(SocketAddr) -> tokio::task::JoinHandle<()> {
    move |addr| {
        tokio::spawn(async move {
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let _ = endpoint.connect_with(config, addr, UNSENT_NAME).unwrap().await;
        })
    }
}

/// Every dial configuration `beneath` builds, by name.
fn every_dial_config() -> Vec<(&'static str, quinn::ClientConfig)> {
    vec![
        ("dial_config", beneath::dial_config(None).unwrap()),
        ("dial_config with a keep-alive", beneath::dial_config(Some(Duration::from_secs(5))).unwrap()),
        ("prefixed_dial_config", beneath::prefixed_dial_config().unwrap()),
        ("ceremony_dial_config, the issuer listening", beneath::ceremony_dial_config(Ceremony::IssuerListens).unwrap()),
        ("ceremony_dial_config, the joiner listening", beneath::ceremony_dial_config(Ceremony::JoinerListens).unwrap()),
    ]
}

/// Every listener configuration `beneath` builds, by name.
fn every_listener_config() -> Vec<(&'static str, quinn::ServerConfig)> {
    vec![
        ("listener_config", beneath::listener_config().unwrap()),
        ("prefixed_listener_config", beneath::prefixed_listener_config().unwrap()),
        ("ceremony_listener_config, the issuer listening", beneath::ceremony_listener_config(Ceremony::IssuerListens).unwrap()),
        ("ceremony_listener_config, the joiner listening", beneath::ceremony_listener_config(Ceremony::JoinerListens).unwrap()),
    ]
}

/// **The client's hello holds no server name and no protocol name**, under every dial
/// configuration `beneath` builds and on the direct rung's dial. The control is the dial's own
/// TLS with the server name and a protocol name turned on, read the same way: both extensions
/// are found.
#[tokio::test]
async fn a_hello_holds_no_server_name_and_no_protocol_name() {
    // The process's default provider, as every binary installs it at its start.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut control = beneath::dial_tls().unwrap();
    control.enable_sni = true;
    control.alpn_protocols = vec![b"kotton".to_vec()];
    let named = hello_of(raw_dial(beneath::dial_config_with(control, beneath::dial_transport(None)).unwrap())).await;
    assert!(named.contains(&SERVER_NAME) && named.contains(&PROTOCOL_NAME), "the control reads both: {named:?}");

    let own = key(1);
    let responder = key(2).verifying_key().to_bytes();
    let direct = hello_of(|addr| {
        tokio::spawn(async move {
            let _ = connection::dial(addr, &own, &responder, &CircuitOffer::default(), None, Duration::from_secs(5)).await;
        })
    })
    .await;
    let mut read = vec![("the direct dial", direct)];
    for (name, config) in every_dial_config() {
        read.push((name, hello_of(raw_dial(config)).await));
    }
    for (name, extensions) in read {
        assert!(!extensions.is_empty(), "{name}: the hello was read");
        assert!(!extensions.contains(&SERVER_NAME), "{name}: the hello names a server: {extensions:?}");
        assert!(!extensions.contains(&PROTOCOL_NAME), "{name}: the hello names a protocol: {extensions:?}");
    }
}

/// **Two certificates a listener made differ in their key, and in nothing that does not
/// follow from it.** Every field is the same but the key, the serial number, which is the
/// first twenty bytes of the key's SHA-256 with the top bit cleared, and the signature.
/// There is no extension, and so no alternative name. The subject, the issuer and the
/// validity are the tree's constants, read as exact values.
#[test]
fn two_certificates_differ_in_their_key_and_what_follows_from_it() {
    use sha2::Digest;
    use x509_parser::prelude::*;
    let made: Vec<Vec<u8>> = (0..2)
        .map(|_| beneath::made_for_one_connection().unwrap().cert[0].to_vec())
        .collect();
    let parsed: Vec<X509Certificate> = made.iter().map(|der| X509Certificate::from_der(der).unwrap().1).collect();
    let (a, b) = (&parsed[0], &parsed[1]);
    assert_ne!(a.public_key().raw, b.public_key().raw, "two certificates share a key");
    for cert in [a, b] {
        let key = &cert.public_key().subject_public_key.data;
        let mut serial = sha2::Sha256::digest(key.as_ref())[..20].to_vec();
        serial[0] &= 0x7f;
        // The encoding of a number drops its leading zero bytes, so both are read without them.
        let bare = |bytes: &[u8]| -> Vec<u8> { bytes.iter().copied().skip_while(|byte| *byte == 0).collect() };
        assert_eq!(bare(cert.raw_serial()), bare(&serial), "the serial number follows from the key");
        assert!(cert.extensions().is_empty(), "an extension: {:?}", cert.extensions());
        assert!(cert.subject_alternative_name().unwrap().is_none(), "an alternative name");
        // The constants, read off the certificate: one common name and nothing else in the
        // subject or the issuer, and a validity of two fixed days that no clock moves.
        assert_eq!(cert.subject().to_string(), "CN=rcgen self signed cert", "the subject");
        assert_eq!(cert.issuer().to_string(), "CN=rcgen self signed cert", "the issuer");
        assert_eq!(cert.validity().not_before.timestamp(), 157_766_400, "not before 1975-01-01");
        assert_eq!(cert.validity().not_after.timestamp(), 67_090_118_400, "not after 4096-01-01");
    }
    assert_eq!(a.version(), b.version());
    assert_eq!(a.subject().as_raw(), b.subject().as_raw());
    assert_eq!(a.issuer().as_raw(), b.issuer().as_raw());
    assert_eq!(a.validity().not_before, b.validity().not_before);
    assert_eq!(a.validity().not_after, b.validity().not_after);
    assert_eq!(a.signature_algorithm, b.signature_algorithm);
    assert_eq!(a.public_key().algorithm, b.public_key().algorithm);
    assert_eq!(a.tbs_certificate.issuer_uid, b.tbs_certificate.issuer_uid);
    assert_eq!(a.tbs_certificate.subject_uid, b.tbs_certificate.subject_uid);
}

/// A UDP socket that forwards datagrams between one dialer and `server`, keeping the first
/// datagram of each connection the dialer opens through it.
async fn tap(server: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>, tokio::task::JoinHandle<()>) {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(server).await.unwrap();
    let addr = front.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        let (mut up, mut down) = (vec![0u8; 65536], vec![0u8; 65536]);
        let mut dialer = None;
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut up) => {
                    dialer = Some(from);
                    kept.lock().unwrap().push(up[..n].to_vec());
                    let _ = back.send(&up[..n]).await;
                }
                Ok(n) = back.recv(&mut down) => {
                    if let Some(to) = dialer {
                        let _ = front.send_to(&down[..n], to).await;
                    }
                }
            }
        }
    });
    (addr, seen, task)
}

/// Connect under `config` to `server`, then once more through a tap, and give the token the
/// second connection's first packet shows.
async fn token_shown_at_the_next_connection(config: quinn::ClientConfig, server: SocketAddr) -> Vec<u8> {
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let first = endpoint.connect_with(config.clone(), server, UNSENT_NAME).unwrap().await.unwrap();
    // A token is handed after the handshake; give it the time to arrive.
    tokio::time::sleep(Duration::from_millis(500)).await;
    first.close(0u32.into(), b"");
    let (tapped, seen, task) = tap(server).await;
    let second = tokio::time::timeout(Duration::from_secs(5), endpoint.connect_with(config, tapped, UNSENT_NAME).unwrap()).await;
    task.abort();
    assert!(matches!(second, Ok(Ok(_))), "the second connection completes");
    let seen = seen.lock().unwrap();
    read_initial(&seen[0]).token
}

/// **The listener hands out no token, and the dial shows none.** A dialer that keeps tokens
/// shows nothing at its next connection to the peer listener, nor to a listener under any
/// listener configuration `beneath` builds; the control, a listener that hands them, has it
/// show one. Every dial configuration `beneath` builds, to that listener that hands tokens,
/// shows nothing at its next connection.
#[tokio::test]
async fn no_token_is_handed_for_a_next_connection_or_shown_at_one() {
    let keeping = || {
        let mut config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(beneath::dial_tls().unwrap()).unwrap(),
        ));
        config.transport_config(Arc::new(beneath::dial_transport(None)));
        config
    };
    let listener = listening(&key(1), &[]);
    let shown = token_shown_at_the_next_connection(keeping(), listener.local_addr()).await;
    assert!(shown.is_empty(), "the peer listener handed a token: {} bytes shown", shown.len());
    for (name, config) in every_listener_config() {
        let (server, task) = serving(config);
        let shown = token_shown_at_the_next_connection(keeping(), server.local_addr().unwrap()).await;
        task.abort();
        assert!(shown.is_empty(), "{name}: a token was handed, {} bytes shown", shown.len());
    }

    let mut handing = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(beneath::listener_tls().unwrap()).unwrap(),
    ));
    handing.transport_config(Arc::new(beneath::listener_transport()));
    let (server, _task) = serving(handing);
    let control = token_shown_at_the_next_connection(keeping(), server.local_addr().unwrap()).await;
    assert!(!control.is_empty(), "the control: a listener that hands tokens has one shown");

    for (name, config) in every_dial_config() {
        let shown = token_shown_at_the_next_connection(config, server.local_addr().unwrap()).await;
        assert!(shown.is_empty(), "{name}: the dial showed a token, {} bytes", shown.len());
    }
}

/// A session store that counts the tickets it is handed.
#[derive(Debug, Default)]
struct CountsTickets(std::sync::atomic::AtomicUsize);

impl rustls::client::ClientSessionStore for CountsTickets {
    fn set_kx_hint(&self, _: rustls::pki_types::ServerName<'static>, _: rustls::NamedGroup) {}
    fn kx_hint(&self, _: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }
    fn set_tls12_session(&self, _: rustls::pki_types::ServerName<'static>, _: rustls::client::Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &rustls::pki_types::ServerName<'_>) -> Option<rustls::client::Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &rustls::pki_types::ServerName<'static>) {}
    fn insert_tls13_ticket(&self, _: rustls::pki_types::ServerName<'static>, _: rustls::client::Tls13ClientSessionValue) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn take_tls13_ticket(&self, _: &rustls::pki_types::ServerName<'static>) -> Option<rustls::client::Tls13ClientSessionValue> {
        None
    }
}

/// How many tickets a dial whose store counts them is handed by `server`.
async fn tickets_handed(server: SocketAddr) -> usize {
    let store = Arc::new(CountsTickets::default());
    let mut tls = beneath::dial_tls().unwrap();
    tls.resumption = rustls::client::Resumption::store(store.clone());
    let config = beneath::dial_config_with(tls, beneath::dial_transport(None)).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint.connect_with(config, server, UNSENT_NAME).unwrap().await.unwrap();
    // A ticket is handed after the handshake; give it the time to arrive.
    tokio::time::sleep(Duration::from_millis(500)).await;
    conn.close(0u32.into(), b"");
    store.0.load(std::sync::atomic::Ordering::SeqCst)
}

/// **A dial is handed no ticket.** A dial whose session store counts what it is handed is
/// handed nothing by the peer listener, nor by a listener under any listener configuration
/// `beneath` builds; the control, a server under the same TLS that keeps sessions and sends
/// tickets, hands it some.
#[tokio::test]
async fn a_dial_is_handed_no_ticket() {
    let listener = listening(&key(1), &[]);
    assert_eq!(tickets_handed(listener.local_addr()).await, 0, "the peer listener handed a ticket");
    for (name, config) in every_listener_config() {
        let (server, task) = serving(config);
        let handed = tickets_handed(server.local_addr().unwrap()).await;
        task.abort();
        assert_eq!(handed, 0, "{name}: a ticket was handed");
    }

    let mut tls = beneath::listener_tls().unwrap();
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(16);
    tls.send_tls13_tickets = 2;
    let (server, _task) = serving(beneath::listener_config_with(tls, beneath::listener_transport()).unwrap());
    assert!(tickets_handed(server.local_addr().unwrap()).await > 0, "the control hands tickets");
}

/// **A connection that opens no stream is closed at the first frame's wait**, having been
/// written nothing: no stream, and the one close, QUIC's application close with code 0 and no
/// reason. It is not closed before the wait.
#[tokio::test]
async fn a_connection_that_opens_no_stream_is_closed_at_the_first_frames_wait() {
    let listener = listening(&key(1), &[]);
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let started = tokio::time::Instant::now();
    let conn = endpoint
        .connect_with(beneath::dial_config(None).unwrap(), listener.local_addr(), UNSENT_NAME)
        .unwrap()
        .await
        .unwrap();
    let written = {
        let conn = conn.clone();
        tokio::spawn(async move { (conn.accept_bi().await.is_ok(), conn.accept_uni().await.is_ok()) })
    };
    let reason = tokio::time::timeout(FIRST_FRAME_WAIT + Duration::from_secs(5), conn.closed())
        .await
        .expect("closed at the wait");
    assert!(started.elapsed() >= FIRST_FRAME_WAIT, "closed before the wait ran out");
    assert_eq!(
        reason,
        quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose { error_code: 0u32.into(), reason: Default::default() }),
        "the one close"
    );
    assert_eq!(written.await.unwrap(), (false, false), "the listener opened a stream to it");
}

/// What a listener sends back, within `wait`, to a dial's first packet: the dial is made to
/// a socket that hands its first packet on to the listener and keeps what comes back.
async fn sent_back_within(listener: SocketAddr, wait: Duration) -> Vec<Vec<u8>> {
    sent_back_to(UdpSocket::bind("127.0.0.1:0").await.unwrap(), listener, wait).await
}

/// [`sent_back_within`], handing the packet on from `socket`.
async fn sent_back_to(socket: UdpSocket, listener: SocketAddr, wait: Duration) -> Vec<Vec<u8>> {
    let front = socket.local_addr().unwrap();
    let dialled = raw_dial(beneath::dial_config(None).unwrap())(front);
    let mut buf = vec![0u8; 65536];
    let (n, _) = socket.recv_from(&mut buf).await.unwrap();
    socket.send_to(&buf[..n], listener).await.unwrap();
    let mut back = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) if from == listener => back.push(buf[..n].to_vec()),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    dialled.abort();
    back
}

/// A listener's socket at loopback that shows each dialler placed on it ([`Self::place`]) at the
/// address it was placed at, and any other at loopback: so one machine dials from as many
/// addresses as a case needs, whatever addresses it has.
#[derive(Debug)]
struct Elsewhere {
    inner: Arc<dyn AsyncUdpSocket>,
    /// The address each dialler's port is shown at.
    at: Mutex<HashMap<u16, IpAddr>>,
}

impl Elsewhere {
    fn new() -> Arc<Self> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket).unwrap();
        Arc::new(Self { inner, at: Mutex::new(HashMap::new()) })
    }

    /// Show what comes from `dialler`'s port as from the `n`th address.
    fn place(&self, dialler: SocketAddr, n: u8) {
        self.at.lock().unwrap().insert(dialler.port(), Ipv4Addr::new(192, 0, 2, n).into());
    }

    /// A dialler's endpoint, shown at the `n`th address.
    fn dialler(&self, n: u8) -> quinn::Endpoint {
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        self.place(endpoint.local_addr().unwrap(), n);
        endpoint
    }

    /// What is sent back within a second to a first packet shown at the `n`th address.
    async fn sent_back_at(&self, n: u8) -> Vec<Vec<u8>> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        self.place(socket.local_addr().unwrap(), n);
        sent_back_to(socket, self.local_addr().unwrap(), Duration::from_secs(1)).await
    }
}

impl AsyncUdpSocket for Elsewhere {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, transmit.destination.port()));
        self.inner.try_send(&Transmit { destination, ..transmit.clone() })
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let read = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let at = self.at.lock().unwrap();
        for meta in &mut meta[..read] {
            if let Some(shown) = at.get(&meta.addr.port()) {
                meta.addr.set_ip(*shown);
            }
        }
        Poll::Ready(Ok(read))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A listener on `socket` at the door `doors` gives, holding the places the peer listener does.
fn listening_on(socket: &Arc<Elsewhere>, doors: connection::Doors) -> QuicDoorListener {
    let socket: Arc<dyn AsyncUdpSocket> = Arc::clone(socket) as _;
    QuicDoorListener::on_socket(socket, doors, Openings::for_listener().shared_by_address()).unwrap()
}

/// `count` connections from `endpoint` to `listener`, each validated and holding an opening
/// place, having sent no first frame.
async fn holding(endpoint: &quinn::Endpoint, listener: SocketAddr, count: usize) -> Vec<quinn::Connection> {
    let mut held = Vec::new();
    for _ in 0..count {
        let conn = endpoint
            .connect_with(beneath::dial_config(None).unwrap(), listener, UNSENT_NAME)
            .unwrap()
            .await
            .expect("a place is free");
        held.push(conn);
    }
    held
}

/// Every opening place of the listener on `socket` held, each address holding its whole share.
async fn every_place_held(socket: &Elsewhere) -> Vec<quinn::Connection> {
    let mut held = Vec::new();
    for n in 1..=MAX_LISTENER_OPENING.div_ceil(MAX_ADDRESS_OPENING) {
        let count = MAX_ADDRESS_OPENING.min(MAX_LISTENER_OPENING - held.len());
        held.extend(holding(&socket.dialler(n as u8), socket.local_addr().unwrap(), count).await);
    }
    held
}

/// **One address holds a share of the opening places, and another is admitted beside it.** With
/// one address holding its whole share, one more first packet from it is answered with no packet
/// at all, where the same packet a place earlier is answered with a Retry; and in the same
/// moment a device at a second address is admitted. The share holds at the peer listener however
/// it is bound ([`QuicDoorListener::bind`], [`QuicDoorListener::bind_on_link`]).
#[tokio::test]
async fn one_address_holds_a_share_of_the_opening_places_and_another_is_admitted_beside_it() {
    let (door_key, device) = (key(1), key(2));
    let door = || connection::fixed(Door::one(&door_key, Arc::new(HeldKeys::only(held(&[&device])))));
    let socket = Elsewhere::new();
    let listener = listening_on(&socket, door());
    let addr = listener.local_addr();
    let one = socket.dialler(1);
    let mut holds = holding(&one, addr, MAX_ADDRESS_OPENING - 1).await;
    let control = socket.sent_back_at(1).await;
    assert_eq!(control.len(), 1, "the control: one packet back");
    assert_eq!(control[0][0] & 0xb0, 0xb0, "the control: a Retry, {:#04x}", control[0][0]);
    holds.extend(holding(&one, addr, 1).await);
    let past = socket.sent_back_at(1).await;
    assert!(past.is_empty(), "a connection past its address's share was sent {} packets", past.len());

    let responder = door_key.verifying_key().to_bytes();
    let beside = connection::dial(addr, &device, &responder, &CircuitOffer::default(), None, Duration::from_secs(5)).await;
    assert!(beside.is_ok(), "a second address was not admitted: {:?}", beside.err());
    for conn in &holds {
        assert!(conn.close_reason().is_none(), "the first address no longer held its share: {:?}", conn.close_reason());
    }

    let on: OnLink = "127.0.0.1/8".parse().unwrap();
    for listener in [
        QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), door()).unwrap(),
        QuicDoorListener::bind_on_link(on, 0, door()).unwrap(),
    ] {
        let one = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let _holds = holding(&one, listener.local_addr(), MAX_ADDRESS_OPENING).await;
        let past = sent_back_within(listener.local_addr(), Duration::from_secs(1)).await;
        assert!(past.is_empty(), "past its share at a bound listener, sent {} packets", past.len());
    }
}

/// **A key holding its admitted connections is closed on for one more, and another key is admitted
/// in the same moment**, at the peer listener however it is bound. The key is admitted again once
/// one of its connections ends; and at a listener on a carrying socket it holds as many as it asks.
#[tokio::test]
async fn a_key_holding_its_admitted_connections_is_closed_on_and_another_is_admitted() {
    let (door_key, one, other) = (key(1), key(2), key(3));
    let door = || connection::fixed(Door::one(&door_key, Arc::new(HeldKeys::only(held(&[&one, &other])))));
    let responder = door_key.verifying_key().to_bytes();
    let (offer, soon) = (CircuitOffer::default(), Duration::from_secs(5));
    let on: OnLink = "127.0.0.1/8".parse().unwrap();
    for listener in [
        QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), door()).unwrap(),
        QuicDoorListener::bind_on_link(on, 0, door()).unwrap(),
    ] {
        let addr = listener.local_addr();
        let dial = |own: SigningKey| {
            let offer = offer.clone();
            async move { connection::dial(addr, &own, &responder, &offer, None, soon).await }
        };
        let mut holds = Vec::new();
        for _ in 0..MAX_KEY_ADMITTED {
            holds.push((dial(one.clone()).await.expect("within the key's bound"), listener.accept().await.unwrap()));
        }
        let (past, beside) = tokio::join!(dial(one.clone()), dial(other.clone()));
        assert!(matches!(past, Err(DialEnded::Answered(TransportError::ConnectionFailed(_)))), "past the bound: {past:?}");
        assert!(beside.is_ok(), "another key was not admitted: {:?}", beside.err());
        assert!(holds.iter().all(|(conn, _)| !conn.is_closed()), "a connection within the bound was closed");
        holds.pop();
        assert!(dial(one.clone()).await.is_ok(), "not admitted once one of its own ended");
    }

    let socket = Elsewhere::new();
    let carrying = listening_on(&socket, door());
    let mut holds = Vec::new();
    for _ in 0..MAX_KEY_ADMITTED + 1 {
        let dialled = connection::dial(carrying.local_addr(), &one, &responder, &offer, None, soon).await;
        holds.push((dialled.expect("no bound on a carrying socket"), carrying.accept().await.unwrap()));
    }
}

/// **With every admitted place held, a connection that arrives is sent nothing, and one is
/// admitted when another ends.** All the listener's places but one are held as its connections
/// hold them; a device is admitted in the last, one more first packet is then answered with no
/// packet at all, and once that device's connection ends the next is answered and admitted.
#[tokio::test]
async fn with_every_admitted_place_held_a_connection_is_sent_nothing() {
    let (door_key, device) = (key(1), key(2));
    let openings = Openings::for_listener().shared_by_address().bounding_admitted();
    let socket = Elsewhere::new();
    let doors = connection::fixed(Door::one(&door_key, Arc::new(HeldKeys::only(held(&[&device])))));
    let listener = QuicDoorListener::on_socket(Arc::clone(&socket) as _, doors, openings.clone()).unwrap();
    let (addr, responder) = (listener.local_addr(), door_key.verifying_key().to_bytes());
    let offer = CircuitOffer::default();
    let dial = || connection::dial(addr, &device, &responder, &offer, None, Duration::from_secs(5));
    let places = openings.admitted.as_ref().unwrap();
    let holds: Vec<_> = (0..MAX_ADMITTED - 1)
        .map(|n| places.admit(&Peer::Key(format!("key {}", n / MAX_KEY_ADMITTED))).expect("a place"))
        .collect();

    let last = (dial().await.expect("admitted in the last place"), listener.accept().await.unwrap());
    let past = socket.sent_back_at(1).await;
    assert!(past.is_empty(), "past the bound, sent {} packets", past.len());
    drop(last);
    assert_eq!(socket.sent_back_at(1).await.len(), 1, "a place is free");
    let next = dial().await;
    assert!(next.is_ok(), "not admitted once another ended: {:?}", next.err());
    drop(holds);
}

/// **A share is given back when its connection ends.** With one address a place short of its
/// share, a device admitted from it, a key refused from it and connections whose wait for a
/// first frame ran out each give their place back: a first packet from that address is answered
/// again after each. The admitted connection is still open, and holds no part of the share.
#[tokio::test]
async fn a_share_is_given_back_when_its_connection_ends() {
    let (door_key, device) = (key(1), key(2));
    let socket = Elsewhere::new();
    let listener = listening_on(&socket, connection::fixed(Door::one(&door_key, Arc::new(HeldKeys::only(held(&[&device]))))));
    let addr = listener.local_addr();
    let one = socket.dialler(1);
    let started = tokio::time::Instant::now();
    let mut holds = holding(&one, addr, MAX_ADDRESS_OPENING - 1).await;

    let responder = door_key.verifying_key().to_bytes();
    let dial = |own: SigningKey| {
        // A socket of the dial's own, placed before anything is sent from it.
        let from = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.place(from.local_addr().unwrap(), 1);
        let from = quinn::TokioRuntime.wrap_udp_socket(from).unwrap();
        async move { connection::dial_on(from, addr, &own, &responder, &CircuitOffer::default(), Duration::from_secs(5)).await }
    };
    let admitted = dial(device).await.expect("admitted in the last place of the share");
    assert_eq!(socket.sent_back_at(1).await.len(), 1, "an admitted connection kept its place");
    let refused = dial(key(3)).await;
    assert!(matches!(refused, Err(DialEnded::Answered(TransportError::NotAdmitted))), "refused: {:?}", refused.err());
    assert_eq!(socket.sent_back_at(1).await.len(), 1, "a refused connection kept its place");

    holds.extend(holding(&one, addr, 1).await);
    assert!(socket.sent_back_at(1).await.is_empty(), "the share is not held whole");
    assert!(started.elapsed() < FIRST_FRAME_WAIT, "the first wait ran out before the share was held whole");
    for conn in &holds {
        tokio::time::timeout(FIRST_FRAME_WAIT + Duration::from_secs(5), conn.closed()).await.expect("closed at the wait");
    }
    assert_eq!(socket.sent_back_at(1).await.len(), 1, "a connection timed out kept its place");
    assert!(!admitted.is_closed(), "the admitted connection was closed");
}

/// **A listener on a carrying socket counts no address.** On a socket it is handed, a listener
/// holds the places it is handed and no share of them: one address holds every place, for a
/// listener of many sessions and for one of one session, and only then is one more first packet
/// sent nothing.
#[tokio::test]
async fn a_carrying_listener_counts_no_address() {
    const _: () = assert!(MAX_OPENING > MAX_ADDRESS_OPENING);
    let door = || connection::fixed(Door::one(&key(1), Arc::new(HeldKeys::only(held(&[])))));
    for one_session in [false, true] {
        let socket = Elsewhere::new();
        let carrying: Arc<dyn AsyncUdpSocket> = Arc::clone(&socket) as _;
        let listener = if one_session {
            QuicDoorListener::for_one_session(carrying, door(), Openings::default())
        } else {
            QuicDoorListener::on_socket(carrying, door(), Openings::default())
        }
        .unwrap();
        let one = socket.dialler(1);
        let mut holds = holding(&one, listener.local_addr(), MAX_OPENING - 1).await;
        assert_eq!(socket.sent_back_at(1).await.len(), 1, "a place is free, one session: {one_session}");
        holds.extend(holding(&one, listener.local_addr(), 1).await);
        assert!(socket.sent_back_at(1).await.is_empty(), "every place is held, one session: {one_session}");
        drop(holds);
    }
}

/// **A connection past the listener's bound is sent nothing.** With every opening place held
/// by a validated connection that has not sent its first frame, one more dial's first packet
/// is answered with no packet at all. The control, the same first packet while a place is
/// free, is answered with a Retry.
#[tokio::test]
async fn a_connection_past_the_listeners_bound_is_sent_nothing() {
    let socket = Elsewhere::new();
    let listener = listening_on(&socket, connection::fixed(Door::one(&key(1), Arc::new(HeldKeys::only(held(&[]))))));
    let addr = listener.local_addr();
    let control = sent_back_within(addr, Duration::from_secs(1)).await;
    assert_eq!(control.len(), 1, "the control: one packet back");
    assert_eq!(control[0][0] & 0xb0, 0xb0, "the control: a Retry, {:#04x}", control[0][0]);

    let held = every_place_held(&socket).await;
    let past = sent_back_within(addr, Duration::from_secs(1)).await;
    assert!(past.is_empty(), "a connection past the bound was sent {} packets", past.len());
    drop(held);
}

/// **A dial that offered nothing and was asked ends in the typed refusal, and a close with no
/// ask before it does not.** A key the listener does not hold, offering nothing, is asked for
/// its events and ends in [`TransportError::NotAdmitted`], answered. A dial under another
/// responder key meets a close with no ask before it: it ends unanswered, and not in the
/// refusal. A dial that offered events and was refused meets a close after its offer: it ends
/// answered, and not in the refusal.
#[tokio::test]
async fn a_dial_that_offered_nothing_and_was_asked_ends_in_the_typed_refusal() {
    let door_key = key(1);
    let listener = listening(&door_key, &[&key(2)]);
    let addr = listener.local_addr();
    let door_pub = door_key.verifying_key().to_bytes();
    let within = Duration::from_secs(5);

    let asked = connection::dial(addr, &key(3), &door_pub, &CircuitOffer::default(), None, within).await;
    assert!(
        matches!(asked, Err(DialEnded::Answered(TransportError::NotAdmitted))),
        "offered nothing and asked: {:?}",
        asked.err()
    );

    let other = key(9).verifying_key().to_bytes();
    let unasked = connection::dial(addr, &key(3), &other, &CircuitOffer::default(), None, within).await;
    assert!(
        matches!(unasked, Err(DialEnded::Unanswered(ref e)) if !matches!(e, TransportError::NotAdmitted)),
        "a close with no ask: {:?}",
        unasked.err()
    );

    let event = kotton_crypto::kel_verify::build_inception(&key(30), &[key(31).verifying_key().to_bytes()]);
    let offered = CircuitOffer { events: vec![event], claim: None };
    let after_an_offer = connection::dial(addr, &key(3), &door_pub, &offered, None, within).await;
    assert!(
        matches!(after_an_offer, Err(DialEnded::Answered(ref e)) if !matches!(e, TransportError::NotAdmitted)),
        "a close after an offer: {:?}",
        after_an_offer.err()
    );
}

/// **A listener asks for its door at each connection.** A listener handed a source of doors
/// asks it once for each connection it is handed: a door that changes between two connections
/// is the door the second is answered at, with no new bind. A key the door no longer answers
/// under is unanswered there.
#[tokio::test]
async fn a_listener_asks_for_its_door_at_each_connection() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (first, second, dialer) = (key(80), key(81), key(82));
    let door_of = |k: &SigningKey| Arc::new(Door::one(k, Arc::new(HeldKeys::only(held(&[&dialer])))));
    let current = Arc::new(Mutex::new(door_of(&first)));
    let asked = Arc::new(AtomicUsize::new(0));
    let doors: connection::Doors = {
        let (current, asked) = (Arc::clone(&current), Arc::clone(&asked));
        Arc::new(move || {
            asked.fetch_add(1, Ordering::SeqCst);
            Arc::clone(&current.lock().unwrap())
        })
    };
    let listener = Arc::new(QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), doors).unwrap());
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the door is asked for at a connection, not at the bind");
    let addr = listener.local_addr();
    let accepting = {
        let listener = Arc::clone(&listener);
        tokio::spawn(async move {
            let mut answered = Vec::new();
            while let Some(conn) = listener.accept().await {
                answered.push(conn.answered_under());
            }
            answered
        })
    };
    let dial = |towards: &SigningKey| {
        let (dialer, towards) = (dialer.clone(), towards.verifying_key().to_bytes());
        async move {
            connection::dial(addr, &dialer, &towards, &CircuitOffer::default(), None, Duration::from_secs(5))
                .await
                .map(|c| c.answered_under())
        }
    };

    assert_eq!(dial(&first).await.expect("admitted at the first door"), first.verifying_key().to_bytes());
    assert_eq!(asked.load(Ordering::SeqCst), 1, "asked once for the first connection");

    *current.lock().unwrap() = door_of(&second);
    assert_eq!(
        dial(&second).await.expect("admitted at the door asked for at this connection"),
        second.verifying_key().to_bytes()
    );
    assert!(
        matches!(dial(&first).await, Err(DialEnded::Unanswered(_))),
        "a key the door no longer answers under is unanswered"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 3, "asked once for each connection");

    listener.close();
    let answered = accepting.await.unwrap();
    assert_eq!(answered, vec![first.verifying_key().to_bytes(), second.verifying_key().to_bytes()]);
}

/// **A connection given no place asks the source of doors for nothing.** With every opening
/// place held by a validated connection that has not sent its first frame, the door was asked
/// once for each of them, and one more dial, given no place, asks for none.
#[tokio::test]
async fn a_connection_given_no_place_asks_for_no_door() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let door = Arc::new(Door::one(&key(83), Arc::new(HeldKeys::only(held(&[])))));
    let asked = Arc::new(AtomicUsize::new(0));
    let doors: connection::Doors = {
        let asked = Arc::clone(&asked);
        Arc::new(move || {
            asked.fetch_add(1, Ordering::SeqCst);
            Arc::clone(&door)
        })
    };
    let socket = Elsewhere::new();
    let listener = listening_on(&socket, doors);
    let addr = listener.local_addr();
    let held = every_place_held(&socket).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while asked.load(Ordering::SeqCst) < MAX_LISTENER_OPENING && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(asked.load(Ordering::SeqCst), MAX_LISTENER_OPENING, "asked once for each connection given a place");
    let past = sent_back_within(addr, Duration::from_secs(1)).await;
    assert!(past.is_empty(), "a connection past the bound was sent {} packets", past.len());
    assert_eq!(asked.load(Ordering::SeqCst), MAX_LISTENER_OPENING, "a connection given no place asked for a door");
    drop(held);
}
