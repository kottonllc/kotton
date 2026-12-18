// SPDX-License-Identifier: AGPL-3.0-or-later
//! **A contact ceremony ends with the stream that started it (#436).**
//!
//! A ceremony runs as a task of its own, and before #436 nothing ended it when
//! its stream did: once the six digits were shown, a session that logged out
//! ended the stream (`streamed::while_live`, #397), but the ceremony waited out
//! its ttl, and the session-less `PairConfirmCode` could still confirm it and
//! admit a contact into the logged-out person's store.
//!
//! Through a booted daemon, the streamed door's own `answer` (so the stream is
//! driven by `while_live`, as at the door), and a relay at a loopback port that
//! bridges the two halves as `kotton-relay` does: a reservation per handle, a
//! circuit per dial. Alice starts; the other side is the joiner's half of the
//! ceremony itself (`contact_pairing::run_joiner`), which says yes at once.
//! Nothing binds the daemon's door path: `answer` is called in-process.
//!
//! Platform: every one. The relay listens on `127.0.0.1`, and every wait is
//! bounded generously (seconds where the fixed code takes milliseconds).

use super::*;
use kotton_peer::contact_pairing::{self, ContactIdentity};
use kotton_peer::membership::Membership as _;
use kotton_wire::ipc::{Principal, SecretText, UserRequest, UserResponse};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// How long anything here may take where the fixed code is immediate.
const BOUND: Duration = Duration::from_secs(10);

/// A relay at a loopback port: `/relay` is its channel, as `kotton-relay` answers it, in which
/// a holder stands under the label its stand names (the signature is not verified here), an open
/// is made to a label, sealed to this relay (answered nobody holds that door when nobody stands
/// there, which a joiner waits out), and a holder comes with the value it was sent, which joins
/// its leg to the open's. What it holds is what a test reads.
pub(super) mod relay {
    use kotton_handshake::relay::RelayChannel;
    use kotton_net::transport::relayed::WsByteStream;
    use kotton_wire::relay::{Answer, Come, Coming, Open, OpenAsk, Stand, KIND_COME, KIND_OPEN, KIND_STAND};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    type Ws = tokio_tungstenite::WebSocketStream<TcpStream>;
    type Bytes = WsByteStream<Ws>;

    #[derive(Default)]
    struct State {
        /// Each handle stood at, and where to tell its holder of a circuit.
        reserved: HashMap<String, mpsc::UnboundedSender<[u8; 32]>>,
        /// Where each open waits for its holder's leg, under the value its holder was sent.
        circuits: HashMap<[u8; 32], tokio::sync::oneshot::Sender<Bytes>>,
    }

    pub struct Relay {
        pub url: String,
        state: Arc<Mutex<State>>,
    }

    impl Relay {
        /// Whether a reservation is held under `handle` now.
        pub fn holds(&self, handle: &str) -> bool {
            self.state.lock().unwrap().reserved.contains_key(handle)
        }

        /// Whether any reservation is held now.
        pub fn holds_any(&self) -> bool {
            !self.state.lock().unwrap().reserved.is_empty()
        }
    }

    pub async fn spawn() -> Relay {
        spawn_under(x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng)).await
    }

    /// [`spawn`], answering its channel under the Montgomery form of `key`: a relay a
    /// device can hold by its line, which names `key`'s public half.
    pub async fn spawn_as(key: &ed25519_dalek::SigningKey) -> Relay {
        spawn_under(kotton_crypto::x25519::ed25519_priv_to_x25519(key)).await
    }

    async fn spawn_under(key: x25519_dalek::StaticSecret) -> Relay {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind the relay");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(serve(tcp, Arc::clone(&shared), key.clone()));
            }
        });
        Relay { url, state }
    }

    /// One connection: its upgrade is taken whatever it asks for, as the relay's
    /// one route reads no header, and every refusal is given inside the channel.
    async fn serve(tcp: TcpStream, state: Arc<Mutex<State>>, key: x25519_dalek::StaticSecret) {
        let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
            return;
        };
        channel(WsByteStream::new(ws), state, key).await;
    }

    async fn frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
        let mut len = [0u8; 2];
        r.read_exact(&mut len).await.ok()?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        r.read_exact(&mut body).await.ok()?;
        Some(body)
    }

    /// One channel: its one ask, to stand or to come, and its answer.
    async fn channel(mut s: Bytes, state: Arc<Mutex<State>>, key: x25519_dalek::StaticSecret) {
        let mut version = [0u8; 1];
        if s.read_exact(&mut version).await.is_err() {
            return;
        }
        let Some(first) = frame(&mut s).await else { return };
        let Ok((mut rc, second)) = RelayChannel::answer(&key, version[0], &first) else { return };
        if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
            return;
        }
        let Some(body) = frame(&mut s).await else { return };
        let fresh = rc.take_fresh();
        let Ok(ask) = rc.channel().open(&body) else { return };
        let hash = *rc.hash();
        let mut answer = |a: Answer| rc.channel().seal(&a.encode()).unwrap();
        match ask.first() {
            Some(&KIND_STAND) => {
                let Ok(stand) = Stand::decode(&ask) else { return };
                let handle = kotton_crypto::DidKeyMethod::from_public_key_bytes(&stand.label)
                    .unwrap()
                    .to_string();
                let stands = answer(Answer::Stands);
                if s.write_all(&stands).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                let (tell, mut values) = mpsc::unbounded_channel();
                state.lock().unwrap().reserved.insert(handle.clone(), tell);
                let (mut from, mut to) = tokio::io::split(s);
                let mut byte = [0u8; 1];
                loop {
                    tokio::select! {
                        value = values.recv() => match value {
                            Some(value) => {
                                let f = rc.channel().seal(&Coming { value }.encode()).unwrap();
                                if to.write_all(&f).await.is_err() || to.flush().await.is_err() { break }
                            }
                            None => break,
                        },
                        _ = from.read(&mut byte) => break,
                    }
                }
                state.lock().unwrap().reserved.remove(&handle);
            }
            Some(&KIND_OPEN) => {
                let opened = OpenAsk::decode(&ask)
                    .ok()
                    .zip(fresh)
                    .and_then(|(a, fresh)| kotton_handshake::seal::unseal(&key, fresh, &hash, &a.sealed).ok())
                    .and_then(|b| Open::decode(&b).ok());
                let Some(open) = opened else { return };
                let handle = kotton_crypto::DidKeyMethod::from_public_key_bytes(&open.door).unwrap().to_string();
                let value: [u8; 32] = rand::random();
                let (came, coming) = tokio::sync::oneshot::channel();
                let tell = {
                    let mut st = state.lock().unwrap();
                    let tell = st.reserved.get(&handle).cloned();
                    if tell.is_some() {
                        st.circuits.insert(value, came);
                    }
                    tell
                };
                let Some(tell) = tell.filter(|t| t.send(value).is_ok()) else {
                    let nobody = answer(Answer::NobodyHolds);
                    let _ = s.write_all(&nobody).await;
                    let _ = s.flush().await;
                    return;
                };
                let _ = tell;
                let Ok(Ok(holder)) = tokio::time::timeout(std::time::Duration::from_secs(20), coming).await else {
                    state.lock().unwrap().circuits.remove(&value);
                    return;
                };
                let joined = answer(Answer::Joined);
                if s.write_all(&joined).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                bridge(s, holder).await;
            }
            Some(&KIND_COME) => {
                let Ok(come) = Come::decode(&ask) else { return };
                let open = state.lock().unwrap().circuits.remove(&come.value);
                let Some(open) = open else { return };
                let joined = answer(Answer::Joined);
                if s.write_all(&joined).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                let _ = open.send(s);
            }
            _ => {}
        }
    }

    /// Carry each side's bytes to the other until either goes; then both go.
    async fn bridge<A, B>(a: A, b: B)
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut a_in, mut a_out) = tokio::io::split(a);
        let (mut b_in, mut b_out) = tokio::io::split(b);
        tokio::select! {
            _ = tokio::io::copy(&mut a_in, &mut b_out) => {}
            _ = tokio::io::copy(&mut b_in, &mut a_out) => {}
        }
        let _ = a_out.shutdown().await;
        let _ = b_out.shutdown().await;
    }
}

/// A daemon booted at `base`, meeting strangers at `relay_url`, with alice
/// created and unlocked, and alice's connection holding her live session.
async fn alice_at(base: &Path, relay_url: &str) -> (DeviceDaemon, streamed::ConnSession) {
    let keychain: Arc<dyn SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
    let runtime = DeviceRuntime::new_with_secrets(
        base.to_path_buf(),
        kotton_device::config::RuntimeConfig::default(),
        keychain.clone(),
    )
    .await
    .unwrap();
    runtime.create_user("alice", PASSPHRASE).await.unwrap();
    drop(runtime);
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    let daemon = DeviceDaemon::new_with_base_secrets_and_relay(
        base.to_path_buf(),
        endpoint,
        keychain,
        RelayChoice::At(relay_url.to_string()),
    )
    .await
    .expect("the daemon boots");
    let resp = dispatch::handle_request(
        &daemon.agent_context(),
        UserRequest::UnlockWithPin { user_id: "alice".into(), pin: SecretText::new(PASSPHRASE), repair: false },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .unwrap();
    assert!(matches!(resp, UserResponse::UnlockOk { .. }), "alice unlocks: {resp:?}");

    let ctx = daemon.agent_context();
    sessions::insert(&ctx.sessions, "alice-session".to_string(), "alice".to_string());
    let principal = Principal::LocalOperator;
    let conn: streamed::ConnSession = Arc::new(std::sync::Mutex::new(Some(ConnSessionData {
        origin: principal.trust_origin(),
        token: "alice-session".to_string(),
        scope: None,
        cek_available: true,
        principal,
        browser_key: None,
    })));
    (daemon, conn)
}

/// Alice's `ContactPairStart`, opened through the streamed door's `answer`, so
/// its stream is driven by `while_live` as at the door.
async fn alice_starts(ctx: &AgentContext, conn: &streamed::ConnSession) -> mpsc::Receiver<UserResponse> {
    let (changes, _) = broadcast::channel(16);
    let (_watching, watcher) = watch::channel(kotton_sync::engine::FsWatchState::Watching);
    let vfs = streamed::VfsWatchSource { changes: &changes, watcher: &watcher };
    let request = UserRequest::ContactPairStart { user_id: "alice".into(), as_name: None, ttl_seconds: 60 };
    streamed::answer(ctx, &request, conn, vfs)
        .await
        .expect("answered as a stream")
        .expect("the ceremony starts")
}

/// The next frame on `stream`, or a panic naming `what` was awaited.
async fn next(stream: &mut mpsc::Receiver<UserResponse>, what: &str) -> UserResponse {
    match tokio::time::timeout(BOUND, stream.recv()).await {
        Ok(Some(frame)) => frame,
        Ok(None) => panic!("the stream ended before {what}"),
        Err(_) => panic!("no frame within {BOUND:?}, waiting for {what}"),
    }
}

/// The code alice's ceremony advertises, from its opening frame.
async fn advertised(stream: &mut mpsc::Receiver<UserResponse>) -> String {
    match next(stream, "the advertising frame").await {
        UserResponse::PairAdvertising { code, .. } => code.expose().to_string(),
        other => panic!("expected the advertising frame, got {other:?}"),
    }
}

/// The joiner's yes, given at once: the other person, comparing nothing.
struct Yes;

#[async_trait::async_trait]
impl kotton_peer::pair_channel::SasConfirmer for Yes {
    async fn confirm(&self, _sas: u32, _label: Option<&str>) -> bool {
        true
    }
}

/// Bob, the other side: a key of his own, the log its inception begins, and a
/// reach note it signs.
fn bob() -> (ContactIdentity, ed25519_dalek::SigningKey) {
    let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let public_key = key.verifying_key().to_bytes();
    let kel = vec![kotton_crypto::kel_verify::build_fresh_inception(&key)];
    let aid = kel[0].aid.to_string();
    let relay = kotton_crypto::reach_note::RelayRef { key: None, addresses: kotton_crypto::reach_note::AddressList::of_relay_url("http://relay.bob.test").unwrap(), admit: None };
    let reach = kotton_crypto::reach_note::next(None, &aid, &[relay], &[], &key, kotton_peer::rendezvous::unix_now())
        .expect("bob's note");
    (ContactIdentity { aid, public_key, display_name: "bob".into(), reach, kel }, key)
}

/// Bob joins alice's ceremony at `relay_url` by `code`, on a task of his own.
fn bob_joins(relay_url: &str, code: &str) -> tokio::task::JoinHandle<anyhow::Result<contact_pairing::PairedContact>> {
    let (relay_url, code) = (relay_url.to_string(), code.to_string());
    tokio::spawn(async move {
        let (ours, key) = bob();
        contact_pairing::run_joiner(
            &relay_url,
            None,
            &code,
            &ours,
            &key,
            &Yes,
        )
        .await
    })
}

/// The confirmation token alice's ceremony shows, once bob has arrived.
async fn shown(stream: &mut mpsc::Receiver<UserResponse>) -> String {
    loop {
        match next(stream, "the six digits").await {
            UserResponse::PairShowCode { token, .. } => return token.expose().to_string(),
            UserResponse::PairFailed { reason } => panic!("the ceremony failed before the digits: {reason}"),
            _ => {}
        }
    }
}

/// What `stream` carries to its end.
async fn to_the_end(mut stream: mpsc::Receiver<UserResponse>) -> Vec<UserResponse> {
    let mut frames = vec![];
    loop {
        match tokio::time::timeout(BOUND, stream.recv()).await {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => return frames,
            Err(_) => panic!("the stream had not ended {BOUND:?} after {frames:?}"),
        }
    }
}

/// `PairConfirmCode` with alice's yes, on a connection holding no session, as
/// the session-less verb arrives: what the door answers.
async fn confirm_yes(ctx: &AgentContext, token: &str) -> UserResponse {
    dispatch::handle_request(
        ctx,
        UserRequest::PairConfirmCode { user_id: "alice".into(), token: SecretText::new(token), matches: true },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .expect("the door answers")
}

/// After the ceremony's stream has closed, with the digits shown: a later yes
/// reaches nothing, the ceremony has ended (bob's half sees the circuit go),
/// nothing is parked, and alice holds no contact.
async fn the_ceremony_ended_and_admitted_nothing(
    ctx: &AgentContext,
    token: &str,
    joiner: tokio::task::JoinHandle<anyhow::Result<contact_pairing::PairedContact>>,
) {
    // The session-less verb is answered as any late token is: read, and
    // taken by nothing.
    let answer = confirm_yes(ctx, token).await;
    assert!(matches!(answer, UserResponse::PairConfirmAck), "PairConfirmCode answered {answer:?}");

    let joined = tokio::time::timeout(BOUND, joiner)
        .await
        .expect("bob's half had not ended: alice's ceremony did not end with its stream")
        .expect("bob's half ran");
    assert!(
        joined.is_err(),
        "bob paired with alice after her ceremony's stream had closed: the ceremony went on and took the yes"
    );
    assert!(
        ctx.pending_confirms.lock().await.is_empty(),
        "a confirmation is still parked for a ceremony whose stream closed"
    );
    let alice = ctx.users.get("alice").expect("alice is resident");
    let contacts = alice.list_contacts().await.expect("alice's contacts read");
    assert!(contacts.is_empty(), "a contact was admitted after the ceremony's stream closed: {contacts:?}");
}

/// **A ceremony whose session is revoked after the code is shown admits
/// nothing (#436).**
///
/// Alice starts, bob joins and says yes, and alice's stream shows the digits.
/// Alice logs out (`remove_user`, which drops her tokens and not her
/// residency), so her stream ends with the gate's refusal. Then a yes for the
/// shown token arrives on the session-less `PairConfirmCode`: it is answered
/// `PairConfirmAck` and reaches nothing; the ceremony has ended, so bob's half
/// fails; and alice holds no contact.
///
/// Red before #436: the ceremony waited out its ttl behind the ended stream,
/// the yes reached it, and bob was admitted into the logged-out alice's store.
#[tokio::test]
async fn a_ceremony_whose_session_is_revoked_after_the_code_is_shown_admits_nothing() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let mut stream = alice_starts(&ctx, &conn).await;
    let code = advertised(&mut stream).await;
    let joiner = bob_joins(&relay.url, &code);
    let token = shown(&mut stream).await;

    sessions::remove_user(&ctx.sessions, "alice");
    let rest = to_the_end(stream).await;
    assert!(
        matches!(rest.last(), Some(UserResponse::NoActiveSession)),
        "the stream did not end with the gate's refusal: {rest:?}"
    );

    the_ceremony_ended_and_admitted_nothing(&ctx, &token, joiner).await;
}

/// **The same, when the client goes away instead.** Nothing is revoked:
/// alice's client drops the stream once the digits are shown, as a closed
/// window or a dead connection does, and the ceremony ends with it.
///
/// Red before #436, as above: a client that had gone away left a ceremony a
/// later yes could still confirm.
#[tokio::test]
async fn a_ceremony_whose_client_goes_away_after_the_code_is_shown_admits_nothing() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let mut stream = alice_starts(&ctx, &conn).await;
    let code = advertised(&mut stream).await;
    let joiner = bob_joins(&relay.url, &code);
    let token = shown(&mut stream).await;

    drop(stream);
    // The client's going is seen by `while_live` as its sender closing, at
    // once; give its task the turn to drop the ceremony's receiver.
    tokio::time::sleep(Duration::from_millis(200)).await;

    the_ceremony_ended_and_admitted_nothing(&ctx, &token, joiner).await;
}

/// **A ceremony nobody has joined is withdrawn from the relay when its stream
/// closes.** Alice starts and her code's handle is reserved at the relay;
/// her client goes away before anyone joins, and the reservation goes with
/// it — not at the end of the ttl (here 60 s).
///
/// Red before #436: the issuer held the reservation until a joiner came or
/// the ttl ran out.
#[tokio::test]
async fn a_ceremony_nobody_joined_withdraws_its_reservation_when_its_stream_closes() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let mut stream = alice_starts(&ctx, &conn).await;
    let code = advertised(&mut stream).await;
    let handle = contact_pairing::rendezvous_for(&contact_pairing::normalize_code(&code)).unwrap().handle;

    let started = std::time::Instant::now();
    while !relay.holds(&handle) {
        assert!(started.elapsed() < BOUND, "alice's code was never reserved at the relay");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    drop(stream);
    let closed = std::time::Instant::now();
    while relay.holds(&handle) {
        assert!(
            closed.elapsed() < BOUND,
            "the code was still reserved at the relay {BOUND:?} after its ceremony's stream closed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ctx.pending_confirms.lock().await.is_empty(), "nothing was ever shown, and something is parked");
}

/// The desk's own ceremony for alice, as the shell's `pair_start` begins one: not on a
/// session, and tied to alice holding one (`Ceremonies::while_its_person_is_on`). Returns
/// once its code is reserved at `relay`.
async fn the_desk_starts(ctx: &AgentContext, relay: &relay::Relay) {
    ctx.ceremonies
        .start("alice".into(), super::ceremony::Side::Start { label: None, ttl_seconds: 60 })
        .await
        .expect("the desk's ceremony starts");
    let started = std::time::Instant::now();
    while !relay.holds_any() {
        assert!(started.elapsed() < BOUND, "the desk's ceremony reserved nothing at the relay");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(ctx.ceremonies.runs_for("alice").await, (true, false), "the premise: the ceremony is entered");
}

/// The ceremony the desk began for alice has ended: it is entered no more, and its code is
/// withdrawn from the relay within `within`.
async fn the_desks_ceremony_ended(ctx: &AgentContext, relay: &relay::Relay, within: Duration) {
    let ended = std::time::Instant::now();
    while relay.holds_any() || ctx.ceremonies.runs_for("alice").await != (false, false) {
        assert!(
            ended.elapsed() < within,
            "the desk's ceremony ran on {within:?} after alice's sessions ended (entered: {:?})",
            ctx.ceremonies.runs_for("alice").await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// **A ceremony the desk began ends once its person holds no session.** The desk runs for
/// its one person and not on a session. Alice is unlocked, so a session acts as her, and
/// the desk starts a ceremony, which reserves its code at the relay. Every session of hers
/// is removed from the daemon's map, by nothing that knows of ceremonies: within a tick of
/// the read the ceremony is ended, by the abort its cancel makes, and its code is
/// withdrawn, though its ttl is a minute.
#[tokio::test]
async fn a_ceremony_the_desk_began_ends_once_its_person_holds_no_session() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, _conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    the_desk_starts(&ctx, &relay).await;

    sessions::remove_user(&ctx.sessions, "alice");
    the_desks_ceremony_ended(&ctx, &relay, BOUND).await;
}

/// **A removal of the person ends the desk's ceremony at once, not at the next read.**
/// The ceremony's reads of whether alice holds a session (the tick's, and the one before
/// its first frame is pushed) are each held before they read, so no read can end it. Alice
/// is removed on her session: when the removal has answered, the ceremony is entered no
/// more, and its code is withdrawn from the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_of_the_person_ends_the_desks_ceremony_at_once() {
    use super::custody_window::holds;
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let tick = ctx.gates.holds.hold(holds::PERSON_TICK, "alice");
    let frame = ctx.gates.holds.hold(holds::PERSON_FRAME, "alice");
    the_desk_starts(&ctx, &relay).await;
    tokio::time::timeout(BOUND, tick.reached()).await.expect("the ceremony's tick never read whether alice holds a session");
    tokio::time::timeout(BOUND, frame.reached()).await.expect("the ceremony pushed no frame");

    let removed = dispatch::handle_request(&ctx, UserRequest::LogoutUser { user_id: "alice".into() }, kotton_ipc::Caller::anonymous(), conn)
        .await
        .unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "alice is removed: {removed:?}");
    assert_eq!(ctx.ceremonies.runs_for("alice").await, (false, false), "the ceremony is entered after her removal");
    the_desks_ceremony_ended(&ctx, &relay, BOUND).await;
}

/// A connection code whose far side answers nothing: a UDP socket that reads nothing,
/// held for as long as the socket lives. An admit of it does not end of its own.
pub(super) async fn a_code_nobody_answers() -> (String, tokio::net::UdpSocket) {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("a loopback port");
    let code = kotton_peer::pairing::encode_connection_code(&[7u8; 16], udp.local_addr().expect("its address"));
    (code, udp)
}

/// The desk's join for alice, as the shell's door admits one: not on a session, and tied
/// to alice holding one. Returns once the join has its first frame, which `frame`, a hold
/// at the frame's read, keeps from being read.
pub(super) async fn the_desk_admits(ctx: &AgentContext, code: &str, frame: &super::custody_window::holds::Hold) {
    ctx.ceremonies.admit("alice".into(), code.into()).await.expect("the desk's join starts");
    tokio::time::timeout(BOUND, frame.reached()).await.expect("the join read no frame");
    assert_eq!(ctx.ceremonies.runs_for("alice").await, (false, true), "the premise: the join is entered");
}

/// The join the desk began for alice is entered no more, within `within`.
pub(super) async fn the_desks_join_ended(ctx: &AgentContext, within: Duration) {
    let ended = std::time::Instant::now();
    while ctx.ceremonies.runs_for("alice").await != (false, false) {
        assert!(
            ended.elapsed() < within,
            "the desk's join ran on {within:?} after alice's sessions ended (entered: {:?})",
            ctx.ceremonies.runs_for("alice").await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// **A join the desk began ends once its person holds no session, at the tick.** Alice is
/// unlocked and the desk admits a code whose far side answers nothing; the join's first
/// frame is held before its read, so no frame can end it. Every session of hers is removed
/// from the daemon's map: within a tick of the read the join is entered no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_the_desk_began_ends_at_the_tick_once_its_person_holds_no_session() {
    use super::custody_window::holds;
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, _conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let (code, _udp) = a_code_nobody_answers().await;
    let frame = ctx.gates.holds.hold(holds::PERSON_FRAME, "alice");
    the_desk_admits(&ctx, &code, &frame).await;

    sessions::remove_user(&ctx.sessions, "alice");
    the_desks_join_ended(&ctx, BOUND).await;
}

/// **A join the desk began ends at its next frame once its person holds no session.** The
/// join's reads at the tick are held, so no tick can end it, and so is its first frame's
/// read. Every session of alice's is removed and the frame's read let go: the join is
/// entered no more within a moment, as its far side, which answers nothing, never ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_the_desk_began_ends_at_its_next_frame_once_its_person_holds_no_session() {
    use super::custody_window::holds;
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, _conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let (code, _udp) = a_code_nobody_answers().await;
    let tick = ctx.gates.holds.hold(holds::PERSON_TICK, "alice");
    let frame = ctx.gates.holds.hold(holds::PERSON_FRAME, "alice");
    the_desk_admits(&ctx, &code, &frame).await;
    tokio::time::timeout(BOUND, tick.reached()).await.expect("the join's tick never read whether alice holds a session");

    sessions::remove_user(&ctx.sessions, "alice");
    frame.release();
    the_desks_join_ended(&ctx, Duration::from_secs(3)).await;
}

/// Alice created and unlocked at a daemon meeting strangers at `relay`, and every session
/// of hers removed: no live session acts as her.
async fn alice_with_no_session(base: &Path, relay: &relay::Relay) -> DeviceDaemon {
    let (daemon, _conn) = alice_at(base, &relay.url).await;
    sessions::remove_user(&daemon.agent_context().sessions, "alice");
    daemon
}

/// **The desk begins no ceremony for a person no live session acts as.** Every session of
/// alice's is removed; the desk's ceremony for her is refused at the door, in a sentence
/// that says to unlock, and nothing is entered or reserved.
#[tokio::test]
async fn the_desk_begins_no_ceremony_for_a_person_with_no_session() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let daemon = alice_with_no_session(temp.path(), &relay).await;
    let ctx = daemon.agent_context();

    let started = ctx
        .ceremonies
        .start("alice".into(), super::ceremony::Side::Start { label: None, ttl_seconds: 60 })
        .await;
    assert_eq!(started, Err(super::ceremony::NOT_ON.to_string()), "a ceremony began with no session");
    assert!(super::ceremony::NOT_ON.contains("Unlock"), "the refusal says to unlock: {}", super::ceremony::NOT_ON);
    assert_eq!(ctx.ceremonies.runs_for("alice").await, (false, false), "a ceremony is entered");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!relay.holds_any(), "a code was reserved at the relay");
}

/// **The desk begins no join for a person no live session acts as.** Every session of
/// alice's is removed; the desk's admit of a code is refused at the door, in the same
/// sentence, and no join is entered.
#[tokio::test]
async fn the_desk_begins_no_join_for_a_person_with_no_session() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let daemon = alice_with_no_session(temp.path(), &relay).await;
    let ctx = daemon.agent_context();
    let (code, _udp) = a_code_nobody_answers().await;

    let admitted = ctx.ceremonies.admit("alice".into(), code).await;
    assert_eq!(admitted, Err(super::ceremony::NOT_ON.to_string()), "a join began with no session");
    assert_eq!(ctx.ceremonies.runs_for("alice").await, (false, false), "a join is entered");
}

/// What the shell is told when both sides meet, through this file's daemon and
/// relay.
#[path = "ceremony_compare_tests.rs"]
mod compare;
