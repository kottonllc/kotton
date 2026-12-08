// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the TLS beneath the peer listener's handshake shows, read off the wire: the dial's
//! hello, the certificate a listener makes, the tokens and tickets neither side keeps, and
//! what a listener writes to a connection that sends nothing or arrives past its bound
//! ([`super::beneath`], [`super::connection`]).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use kotton_crypto::ed25519::VerifyingKey;
use kotton_sys::net::{Address, Transport, TransportError};
use tokio::net::UdpSocket;

use super::beneath::{self, Ceremony, UNSENT_NAME};
use super::connection::{self, QuicDoorListener};
use super::QuicTransport;
use crate::transport::relayed::{FIRST_FRAME_WAIT, MAX_LISTENER_OPENING};
use crate::transport::{CircuitOffer, DialEnded, Door, HeldKeys};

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
/// configuration `beneath` builds, on the direct rung's dial and on every `QuicTransport`'s
/// connect. The control is the dial's own TLS with the server name and a protocol name turned
/// on, read the same way: both extensions are found.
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
    let transports: [(&str, QuicTransport); 1] = [("new", QuicTransport::new().unwrap())];
    let mut read = vec![("the direct dial", direct)];
    for (name, config) in every_dial_config() {
        read.push((name, hello_of(raw_dial(config)).await));
    }
    for (name, transport) in transports {
        let extensions = hello_of(|addr| {
            tokio::spawn(async move {
                let _ = transport.connect(&Address::Quic(addr)).await;
            })
        })
        .await;
        read.push((name, extensions));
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
        assert_eq!(cert.raw_serial(), serial.as_slice(), "the serial number follows from the key");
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
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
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

/// **A connection past the listener's bound is sent nothing.** With every opening place held
/// by a validated connection that has not sent its first frame, one more dial's first packet
/// is answered with no packet at all. The control, the same first packet while a place is
/// free, is answered with a Retry.
#[tokio::test]
async fn a_connection_past_the_listeners_bound_is_sent_nothing() {
    let listener = listening(&key(1), &[]);
    let addr = listener.local_addr();
    let control = sent_back_within(addr, Duration::from_secs(1)).await;
    assert_eq!(control.len(), 1, "the control: one packet back");
    assert_eq!(control[0][0] & 0xb0, 0xb0, "the control: a Retry, {:#04x}", control[0][0]);

    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut held = Vec::new();
    for _ in 0..MAX_LISTENER_OPENING {
        let conn = endpoint
            .connect_with(beneath::dial_config(None).unwrap(), addr, UNSENT_NAME)
            .unwrap()
            .await
            .expect("a place is free");
        held.push(conn);
    }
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
    let listener = QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), doors).unwrap();
    let addr = listener.local_addr();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut held = Vec::new();
    for _ in 0..MAX_LISTENER_OPENING {
        let conn = endpoint
            .connect_with(beneath::dial_config(None).unwrap(), addr, UNSENT_NAME)
            .unwrap()
            .await
            .expect("a place is free");
        held.push(conn);
    }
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
