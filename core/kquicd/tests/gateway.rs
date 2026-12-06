// SPDX-License-Identifier: AGPL-3.0-or-later
//! The gateway's own tests: the real `kquicd` binary, over real QUIC connections, with the
//! daemon stood in for by a door on a real socket that answers the carrier's two verbs.
#![cfg(unix)]

use kotton_net::transport::quic::beneath;
use kotton_net::transport::relayed::{FIRST_FRAME_WAIT, MAX_CARRIED, MAX_LISTENER_OPENING};
use kotton_sys::ipc::IpcEndpoint;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use daemon::{a_daemon, Answers, Seen};

/// The daemon, stood in for: a test's door on a real socket, in no binary that serves anyone.
#[cfg(test)]
mod daemon {
    use kotton_ipc::{ChannelAcceptor, HandlerOutput, PeerUsers};
    use kotton_sys::ipc::IpcEndpoint;
    use kotton_wire::{UserRequest, UserResponse};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;

    /// How the stood-in daemon answers `GatewayOpen`.
    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Answers {
        /// Opens the link and writes back each byte handed in, in order.
        Echoing,
        /// Gives the link no place: the stream ends with no frame.
        Refusing,
        /// Never answers.
        Silent,
        /// Opens the link and ends it at once.
        OpeningThenEnding,
        /// Opens the link, writes to it, and ends it.
        WritingThenEnding,
        /// Opens the link and never takes what is handed in: no `GatewayBytes` is answered.
        NeverTaking,
        /// Opens the link and writes back each byte handed in, as [`Answers::Echoing`], except
        /// that bytes that begin with a zero are never taken, as [`Answers::NeverTaking`].
        TakingAllButZero,
    }

    /// What the stood-in daemon saw.
    #[derive(Debug, PartialEq)]
    pub(crate) enum Seen {
        /// The scope the carrier authenticated with.
        Scope(Option<Vec<String>>),
        /// Bytes handed in.
        Handed(Vec<u8>),
        /// The connection reading the link's stream closed.
        LinkClosed,
    }

    /// The daemon, stood in for at `endpoint`.
    pub(crate) async fn a_daemon(endpoint: IpcEndpoint, answers: Answers) -> mpsc::UnboundedReceiver<Seen> {
        let (seen, saw) = mpsc::unbounded_channel();
        let server = ChannelAcceptor::<UserRequest, UserResponse>::listen(endpoint, PeerUsers::OwnUser).await.expect("bind");
        let link: Arc<Mutex<Option<mpsc::Sender<UserResponse>>>> = Arc::default();
        let held: Arc<Mutex<Vec<mpsc::Sender<UserResponse>>>> = Arc::default();
        tokio::spawn(async move {
            let _ = server
                .accept_with_session_streaming(move |request, _caller, _session: Arc<Mutex<Option<()>>>| {
                    let (seen, link, held) = (seen.clone(), Arc::clone(&link), Arc::clone(&held));
                    async move {
                        Ok(match request {
                            UserRequest::Authenticate { scope, .. } => {
                                let _ = seen.send(Seen::Scope(scope));
                                HandlerOutput::Single(UserResponse::ActiveSession { user_id: "u".into() })
                            }
                            UserRequest::GatewayOpen => {
                                let (tx, rx) = mpsc::channel(1);
                                match answers {
                                    Answers::Refusing => drop(tx),
                                    Answers::Silent => held.lock().unwrap().push(tx),
                                    Answers::OpeningThenEnding => {
                                        let _ = tx.send(UserResponse::GatewayOpened { link: "l".into() }).await;
                                    }
                                    Answers::WritingThenEnding => {
                                        tokio::spawn(async move {
                                            let _ = tx.send(UserResponse::GatewayOpened { link: "l".into() }).await;
                                            let _ = tx.send(UserResponse::GatewayBytes { bytes: vec![1; 4096] }).await;
                                        });
                                    }
                                    Answers::Echoing | Answers::NeverTaking | Answers::TakingAllButZero => {
                                        let _ = tx.send(UserResponse::GatewayOpened { link: "l".into() }).await;
                                        let watching = tx.clone();
                                        let seen = seen.clone();
                                        tokio::spawn(async move {
                                            watching.closed().await;
                                            let _ = seen.send(Seen::LinkClosed);
                                        });
                                        *link.lock().unwrap() = Some(tx);
                                    }
                                }
                                HandlerOutput::Stream(rx)
                            }
                            UserRequest::GatewayBytes { bytes, .. } => {
                                let _ = seen.send(Seen::Handed(bytes.clone()));
                                if answers == Answers::NeverTaking
                                    || (answers == Answers::TakingAllButZero && bytes.first() == Some(&0))
                                {
                                    std::future::pending::<()>().await;
                                }
                                let out = link.lock().unwrap().clone();
                                if let Some(out) = out {
                                    let _ = out.send(UserResponse::GatewayBytes { bytes }).await;
                                }
                                HandlerOutput::Single(UserResponse::Ok)
                            }
                            _ => HandlerOutput::Single(UserResponse::NotAllowed),
                        })
                    }
                })
                .await;
        });
        saw
    }
}

/// The gateway, started as the daemon starts it, beside a daemon that `answers`; and where it
/// listens, read off its start line. `allow` is `KQUICD_ALLOW`, if any.
struct Gateway {
    addr: SocketAddr,
    saw: mpsc::UnboundedReceiver<Seen>,
    _child: tokio::process::Child,
    _dir: tempfile::TempDir,
}

async fn a_gateway(answers: Answers, allow: Option<&str>) -> Gateway {
    // `0o700` at `mkdir`: a socket is bound only in a directory that is this
    // user's alone.
    let dir = {
        use std::os::unix::fs::PermissionsExt as _;
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir_in("/tmp").unwrap()
    };
    let socket = dir.path().join("kuserd.sock");
    let saw = a_daemon(IpcEndpoint::UnixSocket(socket.clone()), answers).await;
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_kquicd"));
    command
        .env("KQUICD_BOOTSTRAP_TOKEN", "a-carriers-token")
        .env("KUSERD_IPC_SOCKET", &socket)
        .env("KQUICD_PORT", "0")
        .env("KQUICD_BIND", "loopback")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .env_remove("KQUICD_ALLOW")
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(allow) = allow {
        command.env("KQUICD_ALLOW", allow);
    }
    let mut child = command.spawn().expect("kquicd starts");
    let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some(at) = line.split("local_addr=").nth(1) {
                return at.split_whitespace().next().unwrap().parse::<SocketAddr>().unwrap();
            }
        }
        panic!("kquicd ended before it listened");
    })
    .await
    .expect("kquicd said where it listens");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Gateway { addr, saw, _child: child, _dir: dir }
}

/// A dial as a peer makes it, under the dial's own configuration.
async fn a_dial(addr: SocketAddr) -> (quinn::Endpoint, quinn::Connection) {
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(beneath::dial_config(None).unwrap(), addr, beneath::UNSENT_NAME)
        .unwrap()
        .await
        .expect("the dial completes TLS");
    (endpoint, conn)
}

/// The one close: QUIC's application close, code 0, no reason.
fn the_one_close(reason: &quinn::ConnectionError) -> bool {
    matches!(reason, quinn::ConnectionError::ApplicationClosed(c) if c.error_code == 0u32.into() && c.reason.is_empty())
}

/// **Bytes cross both ways unchanged and in order**, and the carrier asks with the two verbs
/// as its scope. What the peer writes on its stream reaches the daemon as written, and what
/// the daemon writes reaches the peer as written.
#[tokio::test]
async fn bytes_cross_both_ways_unchanged_and_in_order() {
    let mut gateway = a_gateway(Answers::Echoing, None).await;
    let (_endpoint, conn) = a_dial(gateway.addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let written: Vec<u8> = (0..3u8).flat_map(|i| vec![i; 1000 + usize::from(i)]).collect();
    for chunk in written.chunks(700) {
        send.write_all(chunk).await.unwrap();
    }
    let mut read = vec![0u8; written.len()];
    tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut read)).await.expect("echoed").unwrap();
    assert_eq!(read, written, "the bytes the daemon wrote did not reach the peer unchanged and in order");

    let mut handed = Vec::new();
    let mut scopes = Vec::new();
    while handed.len() < written.len() {
        match tokio::time::timeout(Duration::from_secs(5), gateway.saw.recv()).await.expect("seen").unwrap() {
            Seen::Handed(bytes) => handed.extend(bytes),
            Seen::Scope(scope) => scopes.push(scope),
            Seen::LinkClosed => panic!("the link closed while bytes were crossing"),
        }
    }
    assert_eq!(handed, written, "the bytes the peer wrote did not reach the daemon unchanged and in order");
    let asked = Some(vec!["GatewayOpen".to_string(), "GatewayBytes".to_string()]);
    assert!(!scopes.is_empty() && scopes.iter().all(|s| *s == asked), "the carrier's scope: {scopes:?}");
}

/// **A QUIC connection that ends is followed by its link's connection closing.**
#[tokio::test]
async fn a_quic_connection_that_ends_closes_its_links_connection() {
    let mut gateway = a_gateway(Answers::Echoing, None).await;
    let (_endpoint, conn) = a_dial(gateway.addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"x").await.unwrap();
    let mut one = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut one)).await.expect("echoed").unwrap();
    conn.close(0u32.into(), b"");
    assert!(the_link_closed(&mut gateway.saw).await, "the QUIC connection ended, and the link's connection stayed open");
}

/// The link's connection seen closed within five seconds.
async fn the_link_closed(saw: &mut mpsc::UnboundedReceiver<Seen>) -> bool {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Seen::LinkClosed) = saw.recv().await {
                return;
            }
        }
    })
    .await
    .is_ok()
}

/// **A QUIC connection that ends while what it handed in is not yet taken closes its link's
/// connection**: the daemon has not answered the `GatewayBytes`, and the link is ended all the
/// same.
#[tokio::test]
async fn a_quic_connection_that_ends_while_bytes_wait_closes_its_link() {
    let mut gateway = a_gateway(Answers::NeverTaking, None).await;
    let (_endpoint, conn) = a_dial(gateway.addr).await;
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"x").await.unwrap();
    let handed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(Seen::Handed(_)) = gateway.saw.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(handed.is_ok(), "the bytes were not handed in");
    conn.close(0u32.into(), b"");
    assert!(the_link_closed(&mut gateway.saw).await, "the QUIC connection ended, and the link's connection stayed open");
}

/// **A link's end is read while a write to the QUIC stream waits**: the dial grants no stream
/// window, so what the daemon writes cannot be written; the daemon then ends the link, and the
/// one close comes within the wait.
#[tokio::test]
async fn a_links_end_is_read_while_a_write_waits() {
    let gateway = a_gateway(Answers::WritingThenEnding, None).await;
    let mut transport = beneath::dial_transport(None);
    transport.stream_receive_window(0u32.into());
    let config = beneath::dial_config_with(beneath::dial_tls().unwrap(), transport).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint.connect_with(config, gateway.addr, beneath::UNSENT_NAME).unwrap().await.expect("the dial completes TLS");
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"the first frame").await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the link ended while a write waited, and the connection stayed open");
    assert!(the_one_close(&reason), "closed with {reason:?}");
}

/// **The hello is answered with a certificate that differs between two connections.**
#[tokio::test]
async fn each_connection_is_answered_with_a_certificate_of_its_own() {
    let gateway = a_gateway(Answers::Echoing, None).await;
    let leaf = |conn: &quinn::Connection| {
        conn.peer_identity()
            .unwrap()
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .unwrap()[0]
            .to_vec()
    };
    let (_a, first) = a_dial(gateway.addr).await;
    let (_b, second) = a_dial(gateway.addr).await;
    assert_ne!(leaf(&first), leaf(&second), "two connections were answered with one certificate");
}

/// The token in the long header of a QUIC Initial: read in the clear, before what is sealed.
fn token_of(datagram: &[u8]) -> Vec<u8> {
    assert_eq!(datagram[0] & 0xb0, 0x80, "a long header of type Initial");
    let mut at = 5;
    at += 1 + usize::from(datagram[at]);
    at += 1 + usize::from(datagram[at]);
    let first = datagram[at];
    let (len, size) = match first >> 6 {
        0 => (u64::from(first & 0x3f), 1),
        1 => (u64::from(u16::from_be_bytes([first & 0x3f, datagram[at + 1]])), 2),
        _ => panic!("a token longer than this reader reads"),
    };
    datagram[at + size..at + size + len as usize].to_vec()
}

/// A UDP socket forwarding between one dialer and `server`, keeping every datagram each way.
async fn tap(server: SocketAddr) -> (SocketAddr, Arc<Mutex<(Vec<Vec<u8>>, usize)>>) {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(server).await.unwrap();
    let addr = front.local_addr().unwrap();
    let seen: Arc<Mutex<(Vec<Vec<u8>>, usize)>> = Arc::default();
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut up, mut down) = (vec![0u8; 65536], vec![0u8; 65536]);
        let mut dialer = None;
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut up) => {
                    dialer = Some(from);
                    kept.lock().unwrap().0.push(up[..n].to_vec());
                    let _ = back.send(&up[..n]).await;
                }
                Ok(n) = back.recv(&mut down) => {
                    kept.lock().unwrap().1 += 1;
                    if let Some(to) = dialer {
                        let _ = front.send_to(&down[..n], to).await;
                    }
                }
            }
        }
    });
    (addr, seen)
}

/// A client configuration that keeps the tokens it is handed.
fn keeping_tokens() -> quinn::ClientConfig {
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(beneath::dial_tls().unwrap()).unwrap(),
    ));
    config.transport_config(Arc::new(beneath::dial_transport(None)));
    config
}

/// The token a second connection to `server` shows, after a first under the same endpoint.
async fn token_shown_at_the_next_connection(server: SocketAddr) -> Vec<u8> {
    // One configuration for both connections: its store is where a token is kept.
    let keeping = keeping_tokens();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let first = endpoint.connect_with(keeping.clone(), server, beneath::UNSENT_NAME).unwrap().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    first.close(0u32.into(), b"");
    let (tapped, seen) = tap(server).await;
    let second = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect_with(keeping, tapped, beneath::UNSENT_NAME).unwrap(),
    )
    .await;
    assert!(matches!(second, Ok(Ok(_))), "the second connection completes");
    let seen = seen.lock().unwrap();
    token_of(&seen.0[0])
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
    let conn = endpoint.connect_with(config, server, beneath::UNSENT_NAME).unwrap().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    conn.close(0u32.into(), b"");
    store.0.load(std::sync::atomic::Ordering::SeqCst)
}

/// A server that accepts whatever arrives under `config`, for the controls.
fn serving(config: quinn::ServerConfig) -> (quinn::Endpoint, SocketAddr) {
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let accepting = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    conn.closed().await;
                }
            });
        }
    });
    (endpoint, addr)
}

/// **The gateway hands no token for a next connection and no ticket.** A dialer that keeps
/// tokens shows none at its next connection to the gateway, and a dial whose store counts
/// tickets is handed none; the controls, a server that hands both, have one shown and some
/// handed, so the reading is not what makes them none.
#[tokio::test]
async fn the_gateway_hands_no_token_and_no_ticket() {
    let gateway = a_gateway(Answers::Echoing, None).await;
    let shown = token_shown_at_the_next_connection(gateway.addr).await;
    assert!(shown.is_empty(), "the gateway handed a token: {} bytes shown", shown.len());
    assert_eq!(tickets_handed(gateway.addr).await, 0, "the gateway handed a ticket");

    let mut tls = beneath::listener_tls().unwrap();
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(16);
    tls.send_tls13_tickets = 2;
    let mut handing = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
    handing.transport_config(Arc::new(beneath::listener_transport()));
    // Two tokens a connection, as quinn hands where its token log is built in.
    let mut tokens = quinn::ValidationTokenConfig::default();
    tokens.sent(2);
    handing.validation_token_config(tokens);
    let (_control, addr) = serving(handing);
    assert!(!token_shown_at_the_next_connection(addr).await.is_empty(), "the control: a token is shown");
    assert!(tickets_handed(addr).await > 0, "the control: tickets are handed");
}

/// A dial that opens the stream, writes `bytes` and reads it to its end: what the gateway
/// wrote on it, and how the stream's reading ended.
async fn written_then_read_to_the_end(addr: SocketAddr, bytes: &[u8]) -> (Vec<u8>, quinn::ReadError) {
    let (_endpoint, conn) = a_dial(addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(bytes).await.unwrap();
    let mut read = Vec::new();
    let mut buf = [0u8; 1024];
    let ended = tokio::time::timeout(FIRST_FRAME_WAIT + Duration::from_secs(5), async {
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) => read.extend_from_slice(&buf[..n]),
                Ok(None) => panic!("the gateway finished the stream"),
                Err(e) => return e,
            }
        }
    })
    .await
    .expect("the stream ended");
    (read, ended)
}

/// **A link's end, a link refused and a daemon that does not answer close the same way**: the
/// one close, code 0 and no reason, with no byte written on the stream by the gateway and the
/// stream neither finished nor reset: its reading ends in the connection lost to that close.
#[tokio::test]
async fn every_end_of_a_link_closes_the_same_way() {
    for (answers, what) in [
        (Answers::OpeningThenEnding, "a link's end"),
        (Answers::Refusing, "a link refused"),
        (Answers::Silent, "a daemon that does not answer"),
    ] {
        let gateway = a_gateway(answers, None).await;
        let (read, ended) = written_then_read_to_the_end(gateway.addr, b"the first frame").await;
        assert!(read.is_empty(), "{what}: the gateway wrote {} bytes on the stream", read.len());
        match ended {
            quinn::ReadError::ConnectionLost(reason) => assert!(the_one_close(&reason), "{what}: closed with {reason:?}"),
            other => panic!("{what}: the stream's reading ended in {other:?}, not the one close"),
        }
    }
}

/// **A connection that opens no stream is closed at the wait**, with the one close, and not
/// before.
#[tokio::test]
async fn a_connection_that_opens_no_stream_is_closed_at_the_wait() {
    let gateway = a_gateway(Answers::Echoing, None).await;
    let (_endpoint, conn) = a_dial(gateway.addr).await;
    let started = tokio::time::Instant::now();
    let reason = tokio::time::timeout(FIRST_FRAME_WAIT + Duration::from_secs(5), conn.closed())
        .await
        .expect("closed at the wait");
    assert!(started.elapsed() + Duration::from_millis(500) >= FIRST_FRAME_WAIT, "closed before the wait ran out");
    assert!(the_one_close(&reason), "closed with {reason:?}");
}

/// Whether a dial through a tap to `addr` is sent any packet within two seconds.
async fn sent_anything(addr: SocketAddr) -> usize {
    let (tapped, seen) = tap(addr).await;
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = endpoint.connect_with(beneath::dial_config(None).unwrap(), tapped, beneath::UNSENT_NAME).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), connecting).await;
    let sent = seen.lock().unwrap().1;
    sent
}

/// **A connection past the bound, and a source outside the allowed set, are sent nothing.**
/// With every opening place held by a connection that has no link, the next dial is sent no
/// packet; and a gateway whose allowed set leaves out this machine sends a dial from it none.
/// The control: a dial to a gateway with a place free is answered.
#[tokio::test]
async fn past_the_bound_and_outside_the_allowed_set_nothing_is_sent() {
    let gateway = a_gateway(Answers::Echoing, None).await;
    assert!(sent_anything(gateway.addr).await > 0, "the control: a dial with a place free is answered");
    let mut holding = Vec::new();
    for _ in 0..MAX_LISTENER_OPENING {
        holding.push(a_dial(gateway.addr).await);
    }
    assert_eq!(sent_anything(gateway.addr).await, 0, "a dial past the bound was sent a packet");
    drop(holding);

    let outside = a_gateway(Answers::Echoing, Some("10.0.0.0/8")).await;
    assert_eq!(sent_anything(outside.addr).await, 0, "a source outside the allowed set was sent a packet");
}

/// Held by each case that fills the carried bound, so one fills at a time: a fill holds about
/// two descriptors a connection in this process, for the stood-in daemon's side of each link,
/// and two at once would pass a limit of 1024.
static FILLING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One client endpoint for many dials, so filling the carried bound costs the test one socket.
fn a_client() -> quinn::Endpoint {
    quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap()
}

/// A dial from `endpoint` that completes TLS, with a keep-alive so it outlasts the fill. A dial
/// the gateway ignores is tried again a few times: a place given back a moment ago may not be
/// free yet.
async fn a_dial_from(endpoint: &quinn::Endpoint, addr: SocketAddr) -> quinn::Connection {
    for _ in 0..5 {
        let connecting = endpoint
            .connect_with(beneath::dial_config(Some(Duration::from_secs(5))).unwrap(), addr, beneath::UNSENT_NAME)
            .unwrap();
        if let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(3), connecting).await {
            return conn;
        }
    }
    panic!("the gateway answered no dial");
}

/// A connection the gateway carries, its link open and passing bytes: dialled, its one stream
/// opened, and one byte written and read back from an echoing daemon. The echo is written only
/// once `GatewayOpened` was read, so the connection's opening place is back and only its
/// carried place is held.
async fn a_carried(endpoint: &quinn::Endpoint, addr: SocketAddr) -> (quinn::Connection, quinn::SendStream, quinn::RecvStream) {
    let conn = a_dial_from(endpoint, addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[7]).await.unwrap();
    let mut read = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut read)).await.expect("echoed").unwrap();
    assert_eq!(read, [7], "the byte came back changed");
    (conn, send, recv)
}

/// A connection the gateway carries whose bytes the daemon has not taken: dialled, its one
/// stream opened, a zero written, and the zero seen handed in to a daemon that does not take
/// it. Handed in, the link was opened, so the opening place is back.
async fn a_waiting(endpoint: &quinn::Endpoint, gateway: &mut Gateway) -> (quinn::Connection, quinn::SendStream, quinn::RecvStream) {
    let conn = a_dial_from(endpoint, gateway.addr).await;
    let (mut send, recv) = conn.open_bi().await.unwrap();
    send.write_all(&[0]).await.unwrap();
    let handed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(Seen::Handed(bytes)) = gateway.saw.recv().await {
                if bytes == [0] {
                    return;
                }
            }
        }
    })
    .await;
    assert!(handed.is_ok(), "the zero was not handed in");
    (conn, send, recv)
}

/// **A connection past the carried bound is sent nothing.** With one place short of
/// `MAX_CARRIED` held by connections whose links are open, a dial is answered; with every place
/// held, each held connection still open, the next dial is sent no packet. No carried
/// connection holds an opening place, so only the carried bound is met.
#[tokio::test]
async fn a_connection_past_the_carried_bound_is_sent_nothing() {
    let _filling = FILLING.lock().await;
    let gateway = a_gateway(Answers::Echoing, None).await;
    let client = a_client();
    let mut held = Vec::new();
    for _ in 0..MAX_CARRIED - 1 {
        held.push(a_carried(&client, gateway.addr).await);
    }
    assert!(sent_anything(gateway.addr).await > 0, "with a carried place free, a dial was sent nothing");
    held.push(a_carried(&client, gateway.addr).await);
    for (conn, _, _) in &held {
        assert!(conn.close_reason().is_none(), "a carried connection was closed: {:?}", conn.close_reason());
    }
    assert_eq!(sent_anything(gateway.addr).await, 0, "a dial past the carried bound was sent a packet");
}

/// **A place is given back at a connection's close.** From the carried bound, one carried
/// connection closes, and a dial is then answered.
#[tokio::test]
async fn a_place_is_given_back_at_a_connections_close() {
    let _filling = FILLING.lock().await;
    let gateway = a_gateway(Answers::Echoing, None).await;
    let client = a_client();
    let mut held = Vec::new();
    for _ in 0..MAX_CARRIED {
        held.push(a_carried(&client, gateway.addr).await);
    }
    assert_eq!(sent_anything(gateway.addr).await, 0, "the precondition: at the carried bound, a dial was sent a packet");
    let (conn, _, _) = held.pop().unwrap();
    conn.close(0u32.into(), b"");
    let by = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut answered = false;
    while tokio::time::Instant::now() < by {
        if sent_anything(gateway.addr).await > 0 {
            answered = true;
            break;
        }
    }
    assert!(answered, "a carried connection closed, and its place was not given back");
}

/// **A connection keeps its place whatever its link is doing.** The carried bound is met at
/// one gateway by connections whose links are open and passing bytes and by connections whose
/// bytes the daemon has not taken, together, about half of each; every one is still open, and
/// the next dial is sent no packet.
#[tokio::test]
async fn a_connection_keeps_its_place_whatever_its_link_is_doing() {
    let _filling = FILLING.lock().await;
    let client = a_client();
    let mut gateway = a_gateway(Answers::TakingAllButZero, None).await;
    let (mut passing, mut waiting) = (Vec::new(), Vec::new());
    for i in 0..MAX_CARRIED {
        if i % 2 == 0 {
            passing.push(a_carried(&client, gateway.addr).await);
        } else {
            waiting.push(a_waiting(&client, &mut gateway).await);
        }
    }
    assert_eq!(passing.len() + waiting.len(), MAX_CARRIED);
    assert!(!passing.is_empty() && !waiting.is_empty(), "the bound was not met by both kinds");
    for (conn, _, _) in passing.iter().chain(&waiting) {
        assert!(conn.close_reason().is_none(), "a carried connection was closed: {:?}", conn.close_reason());
    }
    assert_eq!(sent_anything(gateway.addr).await, 0, "a dial past the carried bound was sent a packet");
}
