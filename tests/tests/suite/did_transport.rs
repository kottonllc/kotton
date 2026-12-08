// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests — RFC-0004: DID-Addressed Transport
//!
//! All tests are pure in-process (no external services), so `cargo test` works
//! with zero external infrastructure.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use ed25519_dalek::SigningKey;
use kotton_sys::net::Discovery;
use kotton_schemas::AppManifest;
use rand::rngs::OsRng;

// ---------------------------------------------------------------------------
// The peer listener's QUIC path: the handshake on one stream, beneath it TLS
// that carries no identity (kotton-protocol's *One handshake admits a device,
// by the identity's log*).
// ---------------------------------------------------------------------------

use kotton_net::transport::quic::introduced::{listen_introduced, IntroducedPeer, IntroducedSocket};
use kotton_net::transport::quic::knocked::KnockFront;
use kotton_net::transport::quic::{beneath, QuicDoorListener};
use kotton_net::transport::{CircuitOffer, DialEnded, Door, HeldKeys, Peer, RelayedConnection};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How a recorded stream's reading ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ended {
    /// The far side finished the stream.
    Finished,
    /// The far side reset the stream.
    Reset,
    /// The connection was lost under the close it carried.
    Lost(quinn::ConnectionError),
}

/// What a recorded stream read and wrote, and how its reading ended.
#[derive(Default)]
struct Record {
    read: Vec<u8>,
    written: Vec<u8>,
    ended: Option<Ended>,
}

/// One QUIC stream, opened raw, read and written as the handshake reads and writes it, with
/// every byte and the end of its reading recorded. A connection lost under its close reads as
/// the stream's end, as the transport's own stream reads it.
struct Recorded {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    record: Arc<std::sync::Mutex<Record>>,
}

impl AsyncRead for Recorded {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let record = Arc::clone(&self.record);
        match Pin::new(&mut self.recv).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let got = &buf.filled()[before..];
                let mut record = record.lock().unwrap();
                if got.is_empty() {
                    record.ended.get_or_insert(Ended::Finished);
                }
                record.read.extend_from_slice(got);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                let read = e.get_ref().and_then(|i| i.downcast_ref::<quinn::ReadError>()).cloned();
                let mut record = record.lock().unwrap();
                match read {
                    Some(quinn::ReadError::ConnectionLost(lost)) => {
                        record.ended.get_or_insert(Ended::Lost(lost));
                        Poll::Ready(Ok(()))
                    }
                    Some(quinn::ReadError::Reset(_)) => {
                        record.ended.get_or_insert(Ended::Reset);
                        Poll::Ready(Err(e))
                    }
                    _ => Poll::Ready(Err(e)),
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let record = Arc::clone(&self.record);
        match AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf) {
            Poll::Ready(Ok(n)) => {
                record.lock().unwrap().written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A QUIC connection to the listener at `addr`, dialled as the direct rung dials (the dial's
/// own configuration), and its one stream opened.
async fn raw_open(addr: std::net::SocketAddr) -> (quinn::Endpoint, quinn::Connection, quinn::SendStream, quinn::RecvStream) {
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(beneath::dial_config(None).unwrap(), addr, beneath::UNSENT_NAME)
        .unwrap()
        .await
        .expect("the listener completes QUIC with anyone");
    let (send, recv) = conn.open_bi().await.unwrap();
    (endpoint, conn, send, recv)
}

/// [`raw_open`] from `socket`, behind the sixteen bytes `at` names, as an introduced dial and a
/// dial to a contact's door go out (the dial's configuration for such a socket).
async fn raw_open_behind(
    socket: std::net::UdpSocket,
    at: IntroducedPeer,
) -> (quinn::Endpoint, quinn::Connection, quinn::SendStream, quinn::RecvStream) {
    let socket = IntroducedSocket::new(socket, at).unwrap();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::new(socket),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let conn = endpoint
        .connect_with(beneath::prefixed_dial_config().unwrap(), at.addr, beneath::UNSENT_NAME)
        .unwrap()
        .await
        .expect("the door completes QUIC with anyone behind its sixteen bytes");
    let (send, recv) = conn.open_bi().await.unwrap();
    (endpoint, conn, send, recv)
}

/// A recorded stream to a door, the connection it is on, and the listener it landed on.
struct Opened {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    stream: Recorded,
    record: Arc<std::sync::Mutex<Record>>,
    listener: Arc<QuicDoorListener>,
}

fn opened(
    (endpoint, conn, send, recv): (quinn::Endpoint, quinn::Connection, quinn::SendStream, quinn::RecvStream),
    listener: Arc<QuicDoorListener>,
) -> Opened {
    let record = Arc::new(std::sync::Mutex::new(Record::default()));
    Opened { _endpoint: endpoint, conn, stream: Recorded { send, recv, record: Arc::clone(&record) }, record, listener }
}

/// How a door the cases read is reached: each call opens a connection of its own and a
/// recorded stream on it.
type Opens = Box<dyn Fn() -> Pin<Box<dyn std::future::Future<Output = Opened> + Send>> + Send + Sync>;

/// A door reached at its address, with nothing in front of a datagram.
fn plain(listener: QuicDoorListener) -> Opens {
    let listener = Arc::new(listener);
    let addr = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listener.local_addr().port());
    Box::new(move || {
        let listener = Arc::clone(&listener);
        Box::pin(async move { opened(raw_open(addr).await, listener) })
    })
}

/// The peer listener as a device that holds people binds it
/// ([`kotton_peer::Reachability::bind_peer_listener`]): at the door kept from the device's
/// standings, padded to a door's bound in trials, under `door_key`, admitting `admitted` from
/// its live set.
async fn a_devices_peer_listener(door_key: &SigningKey, admitted: &SigningKey) -> Opens {
    let reachability = kotton_peer::Reachability::new(Default::default());
    reachability.holds_people();
    reachability.stand_node(door_key.clone()).expect("the door's standing");
    // A door holds a standing once it is served. Nothing is asked of this door's handler: every
    // case here is answered or refused at the handshake.
    reachability.serve_standing(
        &door_key.verifying_key().to_bytes(),
        kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ()),
    );
    reachability
        .set_of(&door_key.verifying_key().to_bytes())
        .expect("the door's standing")
        .write()
        .unwrap()
        .insert(kotton_crypto::ed25519::VerifyingKey::from_bytes(&admitted.verifying_key().to_bytes()).unwrap());
    plain(reachability.bind_peer_listener(0).await.expect("the peer listener binds"))
}

/// A contact's door behind a knock front: answering under `door_key` and admitting
/// `admitted`, the pair's two keys, reached behind the pair's knock.
fn contacts_door(door_key: &SigningKey, admitted: &SigningKey) -> Opens {
    let front = Arc::new(KnockFront::bind("127.0.0.1:0".parse().unwrap()).unwrap());
    let knock = rand::random::<[u8; 16]>();
    let listener = Arc::new(front.open_door(knock, door_key, admitted.verifying_key().to_bytes()).unwrap());
    let at = IntroducedPeer { addr: front.local_addr(), token: knock };
    Box::new(move || {
        let (front, listener) = (Arc::clone(&front), Arc::clone(&listener));
        Box::pin(async move {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let reached = raw_open_behind(socket, at).await;
            drop(front);
            opened(reached, listener)
        })
    })
}

/// An introduced listener under `door_key`, admitting `admitted`: one for each connection,
/// since an introduction is one session, each hearing only the socket that dials it.
fn introduced_listener(door_key: &SigningKey, admitted: &SigningKey) -> Opens {
    let (door_key, peer) = (door_key.clone(), admitted.verifying_key().to_bytes());
    let kept: Arc<std::sync::Mutex<Vec<Arc<QuicDoorListener>>>> = Arc::default();
    Box::new(move || {
        let (door_key, kept) = (door_key.clone(), Arc::clone(&kept));
        Box::pin(async move {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let token = rand::random::<[u8; 16]>();
            let expect = IntroducedPeer { addr: socket.local_addr().unwrap(), token };
            let (listener, _) = listen_introduced(&door_key, peer, "127.0.0.1:0".parse().unwrap(), expect).unwrap();
            let listener = Arc::new(listener);
            kept.lock().unwrap().push(Arc::clone(&listener));
            let at = IntroducedPeer { addr: listener.local_addr(), token };
            opened(raw_open_behind(socket, at).await, listener)
        })
    })
}

/// A listener at loopback answering under `door_key`, admitting the live set `keys`.
fn listening(door_key: &SigningKey, keys: Arc<RwLock<HashSet<kotton_crypto::ed25519::VerifyingKey>>>) -> QuicDoorListener {
    let door = Door::one(door_key, Arc::new(HeldKeys::only(keys)));
    QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), kotton_net::transport::quic::connection::fixed(door)).unwrap()
}

fn held(keys: &[&SigningKey]) -> Arc<RwLock<HashSet<kotton_crypto::ed25519::VerifyingKey>>> {
    Arc::new(RwLock::new(
        keys.iter()
            .map(|k| kotton_crypto::ed25519::VerifyingKey::from_bytes(&k.verifying_key().to_bytes()).unwrap())
            .collect(),
    ))
}

/// The certificate the listener showed on `conn`.
fn shown(conn: &quinn::Connection) -> Vec<u8> {
    let identity = conn.peer_identity().expect("the listener shows a certificate");
    let chain = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .expect("a certificate chain");
    assert_eq!(chain.len(), 1, "one certificate, and no chain");
    chain[0].to_vec()
}

/// Every byte string a key is: its Ed25519 form and its Montgomery form.
fn forms_of(key: &SigningKey) -> [[u8; 32]; 2] {
    let public = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    [*public.as_bytes(), kotton_crypto::x25519::ed25519_pub_to_x25519(&public).to_bytes()]
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// **The first flights on the QUIC path hold no durable key**, at the peer listener (one at a
/// fixed door, and one as a device binds it, at the door built from its standings), a
/// contact's door and an introduced listener. Each listener's
/// certificate is neither the listener's key nor the dialer's, in either form, and two
/// connections are shown two different certificates. The dialer presents no certificate: the
/// listener's side of the admitted connection has no peer identity from TLS. And every byte
/// the handshake wrote and read on the stream, the first three frames and what follows, holds
/// neither side's static in either form. The connection is admitted all the same, as the
/// dialer's key.
#[tokio::test]
async fn the_first_flights_on_quic_hold_no_durable_key() {
    let door_key = SigningKey::generate(&mut OsRng);
    let dialer = SigningKey::generate(&mut OsRng);
    let doors: [(&str, Opens); 4] = [
        ("the peer listener", plain(listening(&door_key, held(&[&dialer])))),
        ("a device's peer listener", a_devices_peer_listener(&door_key, &dialer).await),
        ("a contact's door", contacts_door(&door_key, &dialer)),
        ("an introduced listener", introduced_listener(&door_key, &dialer)),
    ];
    for (which, opens) in &doors {
        first_flights_at(which, opens, &door_key, &dialer).await;
    }
}

/// [`the_first_flights_on_quic_hold_no_durable_key`] at the door `opens` reaches.
async fn first_flights_at(which: &str, opens: &Opens, door_key: &SigningKey, dialer: &SigningKey) {
    let door_pub = door_key.verifying_key().to_bytes();
    let mut certificates = Vec::new();
    for _ in 0..2 {
        let Opened { conn, stream, record, listener, .. } = opens().await;
        certificates.push(shown(&conn));
        let dialled = RelayedConnection::dial(stream, dialer, &door_pub, &CircuitOffer::default()).await;
        assert!(dialled.is_ok(), "{which}: the held key is admitted: {:?}", dialled.err());
        let admitted = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the listener hands out the admitted connection")
            .expect("the listener is open");
        assert!(
            admitted.connection().peer_identity().is_none(),
            "{which}: the dialer presented a certificate"
        );
        assert_eq!(
            admitted.peer(),
            &Peer::Key(kotton_crypto::DidKeyMethod::from_public_key_bytes(&dialer.verifying_key().to_bytes()).unwrap().to_string()),
            "{which}: the handshake names the dialer by its key"
        );
        let record = record.lock().unwrap();
        assert!(record.written.len() > 3 && !record.read.is_empty(), "{which}: the handshake crossed the stream");
        for key in [door_key, dialer] {
            for form in forms_of(key) {
                assert!(!holds(&record.written, &form), "{which}: a static crossed in the dialer's frames");
                assert!(!holds(&record.read, &form), "{which}: a static crossed in the listener's frames");
            }
        }
    }
    for certificate in &certificates {
        for key in [door_key, dialer] {
            for form in forms_of(key) {
                assert!(!holds(certificate, &form), "{which}: the listener's certificate holds a durable key");
            }
        }
    }
    assert_ne!(certificates[0], certificates[1], "{which}: two connections were shown one certificate");
}

/// The frames a stream read, each as its two length bytes say.
fn frames(mut read: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while read.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([read[0], read[1]]));
        assert!(read.len() >= 2 + len, "a frame read in part: {} of {len} bytes", read.len() - 2);
        out.push(read[2..2 + len].to_vec());
        read = &read[2 + len..];
    }
    assert!(read.is_empty(), "bytes after the last whole frame: {read:?}");
    out
}

/// The one close: QUIC's application close, code 0, no reason.
fn the_one_close() -> Ended {
    Ended::Lost(quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
        error_code: 0u32.into(),
        reason: Default::default(),
    }))
}

/// **Every refusal on the QUIC path reads the same**, at the peer listener (one at a fixed
/// door, and one as a device binds it, at the door built from its standings), a contact's door
/// and an introduced listener. A dial under another
/// responder key and
/// an opening in a version the listener does not speak are read one frame and written
/// nothing. A key the listener does not hold, offering nothing, has completed the handshake,
/// so it is written the second message and the ask, as anyone who holds the listener's key
/// is; the ask is the length the admitting frame is. A stream that stops in the middle of its
/// first frame is closed when the wait runs out, having been written nothing. After each,
/// the stream's reading ends in the connection lost under the one close, the application
/// close with code 0 and no reason, and not in the stream finished or reset; and no byte
/// follows the last handshake frame. Nothing of timing is asserted.
///
/// The gateway's door reads the same: `kquicd`, run against the suite's daemon on a carrier's
/// token, carries each dial to the peer listener's door, and each refusal there is read as it
/// is read at a listener of the device's own.
#[tokio::test]
async fn every_refusal_reads_the_same() {
    let door_key = SigningKey::generate(&mut OsRng);
    let (admitted, stranger) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
    let door_pub = door_key.verifying_key().to_bytes();
    let doors: [(&str, Opens); 4] = [
        ("the peer listener", plain(listening(&door_key, held(&[&admitted])))),
        ("a device's peer listener", a_devices_peer_listener(&door_key, &admitted).await),
        ("a contact's door", contacts_door(&door_key, &admitted)),
        ("an introduced listener", introduced_listener(&door_key, &admitted)),
    ];
    for (which, opens) in &doors {
        reads_the_same(which, opens, door_pub, &admitted, &stranger).await;
    }

    let mut env = crate::common::TestEnv::spawn().await;
    env.client.create_user("owner", crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let door = kotton_peer::daemon::nodes::load_device_operational_key(&*env.secrets).expect("the device's key");
    env.daemon
        .insert_paired_node(
            "owner",
            kotton_crypto::ed25519::VerifyingKey::from_bytes(&admitted.verifying_key().to_bytes()).unwrap(),
            "127.0.0.1:9".parse().unwrap(),
        )
        .await
        .expect("the admitted key, paired");
    let gateway = crate::common::a_gateway(&env).await;
    let at_the_gateway = plain_at(gateway.addr);
    reads_the_same("the gateway's door", &at_the_gateway, door.verifying_key().to_bytes(), &admitted, &stranger).await;
}

/// A door reached at `addr` whose listener is not this process's: only the stream is read.
fn plain_at(addr: std::net::SocketAddr) -> Opens {
    let nobody = Arc::new(listening(&SigningKey::generate(&mut OsRng), held(&[])));
    Box::new(move || {
        let nobody = Arc::clone(&nobody);
        Box::pin(async move { opened(raw_open(addr).await, nobody) })
    })
}

/// Each refusal of [`every_refusal_reads_the_same`], at the door `opens` reaches, which answers
/// under `door_pub` and admits `admitted` and not `stranger`.
async fn reads_the_same(which: &str, opens: &Opens, door_pub: [u8; 32], admitted: &SigningKey, stranger: &SigningKey) {
    // The control: the held key is written the second message and the admitting frame.
    let Opened { stream, record, .. } = opens().await;
    RelayedConnection::dial(stream, admitted, &door_pub, &CircuitOffer::default())
        .await
        .unwrap_or_else(|e| panic!("{which}: the held key is admitted: {e:?}"));
    let admitting = frames(&record.lock().unwrap().read);
    assert_eq!(admitting.len(), 2, "{which}: the second message and the admitting frame: {admitting:?}");

    // Another responder key: one frame read, nothing written.
    let other = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
    let Opened { conn, stream, record, .. } = opens().await;
    let dialled = RelayedConnection::dial(stream, admitted, &other, &CircuitOffer::default()).await;
    assert!(matches!(dialled, Err(DialEnded::Unanswered(_))), "{which}: {:?}", dialled.err());
    conn.closed().await;
    {
        let record = record.lock().unwrap();
        assert!(record.read.is_empty(), "{which}: another key's dial was written {} bytes", record.read.len());
        assert_eq!(record.ended, Some(the_one_close()), "{which}: another key: the close");
    }

    // A version the listener does not speak: the opening, with its version byte changed, sent
    // on a recorded stream and read to its end.
    let (_, mut opening) = kotton_handshake::Initiator::open(
        &kotton_crypto::x25519::ed25519_priv_to_x25519(admitted),
        &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::VerifyingKey::from_bytes(&door_pub).unwrap()),
        None,
        None,
    )
    .unwrap();
    opening[0] = opening[0].wrapping_add(0x70);
    let record = sent_and_read_to_the_end(opens, &opening).await;
    assert!(record.read.is_empty(), "{which}: an unspoken version was written {} bytes", record.read.len());
    assert_eq!(record.ended, Some(the_one_close()), "{which}: an unspoken version: the close");

    // A key the listener does not hold, offering nothing: the second message and the ask,
    // the ask the admitting frame's length, then the close.
    let Opened { conn, stream, record, .. } = opens().await;
    let dialled = RelayedConnection::dial(stream, stranger, &door_pub, &CircuitOffer::default()).await;
    match dialled {
        Err(DialEnded::Answered(kotton_sys::net::TransportError::NotAdmitted)) => {}
        other => panic!("{which}: a key not held, offering nothing: {:?}", other.err()),
    }
    conn.closed().await;
    {
        let record = record.lock().unwrap();
        let asked = frames(&record.read);
        assert_eq!(asked.len(), 2, "{which}: the second message and the ask: {asked:?}");
        assert_eq!(asked[0].len(), admitting[0].len(), "{which}: the second message is the second message");
        assert_eq!(asked[1].len(), admitting[1].len(), "{which}: the ask is not the admitting frame's length");
        assert_eq!(record.ended, Some(the_one_close()), "{which}: a key not held: the close");
    }

    // A stream stopped in its first frame: closed at the wait, having been written nothing.
    let record = sent_and_read_to_the_end(opens, &opening[..2]).await;
    assert!(record.read.is_empty(), "{which}: a stopped first frame was written {} bytes", record.read.len());
    assert_eq!(record.ended, Some(the_one_close()), "{which}: a wait run out: the close");
}

/// `bytes` written on a recorded stream to the door `opens` reaches, then the stream read until
/// it ends: what was read, and how the reading ended.
async fn sent_and_read_to_the_end(opens: &Opens, bytes: &[u8]) -> Record {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Opened { conn, mut stream, record, .. } = opens().await;
    stream.write_all(bytes).await.unwrap();
    stream.flush().await.unwrap();
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest).await;
    conn.closed().await;
    let mut record = record.lock().unwrap();
    std::mem::take(&mut *record)
}

/// **A key removed from the live set is refused at its next connection**, with no restart:
/// admitted before, and after the removal its dial ends in the listener's answer that the key
/// is not admitted.
#[tokio::test]
async fn a_removed_key_is_refused_at_its_next_connection() {
    use kotton_net::transport::quic::connection::dial;
    let door_key = SigningKey::generate(&mut OsRng);
    let device = SigningKey::generate(&mut OsRng);
    let keys = held(&[&device]);
    let listener = listening(&door_key, Arc::clone(&keys));
    let addr = listener.local_addr();
    let door_pub = door_key.verifying_key().to_bytes();
    let within = Duration::from_secs(5);

    let before = dial(addr, &device, &door_pub, &CircuitOffer::default(), None, within).await;
    assert!(before.is_ok(), "the held key is admitted: {:?}", before.err());

    keys.write()
        .unwrap()
        .remove(&kotton_crypto::ed25519::VerifyingKey::from_bytes(&device.verifying_key().to_bytes()).unwrap());

    match dial(addr, &device, &door_pub, &CircuitOffer::default(), None, within).await {
        Err(DialEnded::Answered(kotton_sys::net::TransportError::NotAdmitted)) => {}
        other => panic!("the removed key's next dial: {:?}", other.err()),
    }
}

// ---------------------------------------------------------------------------
// Task 10 — mDNS loopback peer discovery
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires mDNS multicast on loopback; may not be available in all CI environments"]
fn mdns_loopback_peer_discovery() {
    use kotton_net::MdnsDiscovery;

    let did_a = "did:key:z6MkTestNodeA".to_string();
    let did_b = "did:key:z6MkTestNodeB".to_string();

    let mut meta_a = HashMap::new();
    meta_a.insert("did".to_string(), did_a.clone());
    let mut meta_b = HashMap::new();
    meta_b.insert("did".to_string(), did_b.clone());

    let _discovery_a = MdnsDiscovery::new("kotton-test-peer-a".to_string(), 51824, meta_a)
        .expect("create mDNS discovery A");
    let discovery_b = MdnsDiscovery::new("kotton-test-peer-b".to_string(), 51825, meta_b)
        .expect("create mDNS discovery B");

    // Allow time for mDNS advertisement to propagate on the local network.
    std::thread::sleep(std::time::Duration::from_secs(3));

    let peers = discovery_b.discover_peers().expect("discover peers");
    let found = peers
        .iter()
        .any(|p| p.metadata.get("did").map(|d| d == &did_a).unwrap_or(false));
    assert!(found, "peer A should be discoverable via mDNS on loopback");
}

// ---------------------------------------------------------------------------
// Task 11 — WASM network capability: defaults to false when not declared
// ---------------------------------------------------------------------------

const MANIFEST_NO_NETWORK_CAPS: &str = r#"
[app]
id = "test.kotton.app.no-net"
name = "No-network test app"
version = "0.1.0"

[[permissions]]
type = "storage:read"
path = "/test"
"#;

#[test]
fn wasm_network_cap_not_set_defaults_false() {
    let manifest = AppManifest::from_toml(MANIFEST_NO_NETWORK_CAPS).expect("manifest must parse");
    assert!(
        !manifest.call_initiate,
        "call_initiate must default to false when not declared in manifest"
    );
    assert!(
        !manifest.call_receive,
        "call_receive must default to false when not declared in manifest"
    );
}
