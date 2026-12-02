// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's channel on its route, spoken to as a device speaks to it, and the relay's own
//! verifier of a stand. The client here is written from `kotton_handshake::relay`'s caller's
//! half and `kotton_wire::relay`'s asks, and is what `rule_tests` stands and comes with.

use super::*;
use crate::channel::MAX_MESSAGE;
use crate::admission::{Admission, RuleState, Tier};
use crate::circuit::Circuits;
use crate::server::{build_router, AppState};
use ed25519_dalek::{Signer as _, SigningKey};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use kotton_handshake::relay::{Caller, CallerChannel};
use kotton_wire::relay::{open_tag_input, stand_tag_input, Strangers, KIND_CARRY, KIND_NOT_KNOWN, OPEN_ASK_LEN};
use kotton_wire::rendezvous::AdmissionRule;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::Message as TMessage;

type TWs = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A connection to the relay's route, as bytes.
pub(crate) struct Conn {
    ws: TWs,
    buf: Vec<u8>,
}

impl Conn {
    pub(crate) async fn to(addr: &str) -> Self {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/relay"))
            .await
            .expect("the route upgrades for anyone");
        Self { ws, buf: Vec::new() }
    }

    pub(crate) async fn send(&mut self, bytes: &[u8]) {
        let _ = self.ws.send(TMessage::Binary(bytes.to_vec())).await;
    }

    /// `n` bytes, or `None` where the connection ended first.
    pub(crate) async fn read_exact(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            match self.ws.next().await {
                Some(Ok(TMessage::Binary(b))) => self.buf.extend(b),
                Some(Ok(TMessage::Close(_))) | None | Some(Err(_)) => return None,
                Some(Ok(_)) => {}
            }
        }
        Some(self.buf.drain(..n).collect())
    }

    pub(crate) async fn read_frame(&mut self) -> Option<Vec<u8>> {
        let len = self.read_exact(2).await?;
        self.read_exact(usize::from(u16::from_be_bytes([len[0], len[1]]))).await
    }

    /// Everything the relay writes until the connection ends, within `wait`; `None` where it
    /// had not ended by then.
    pub(crate) async fn rest(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let mut all = std::mem::take(&mut self.buf);
        let read = async {
            loop {
                match self.ws.next().await {
                    Some(Ok(TMessage::Binary(b))) => all.extend(b),
                    Some(Ok(TMessage::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(_)) => {}
                }
            }
        };
        tokio::time::timeout(wait, read).await.ok()?;
        Some(all)
    }
}

/// A channel opened to the relay at `addr`, holding no key for it.
pub(crate) async fn channel(addr: &str) -> (Conn, CallerChannel) {
    let mut conn = Conn::to(addr).await;
    let (caller, opening) = Caller::open(None).expect("open");
    conn.send(&opening).await;
    let second = conn.read_frame().await.expect("the second message");
    (conn, caller.read_second(&second).expect("the channel"))
}

/// Make `ask` on the channel and read its one answer; `None` where none came.
pub(crate) async fn ask(conn: &mut Conn, ch: &mut CallerChannel, ask: &[u8]) -> Option<Answer> {
    conn.send(&ch.channel().seal(ask).expect("seal")).await;
    let body = conn.read_frame().await?;
    Answer::decode(&ch.channel().open(&body).ok()?).ok()
}

pub(crate) fn tag(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

/// A stand by `sk` over `hash`, with a tag under `key` where given.
pub(crate) fn stand_by(hash: &[u8; 32], sk: &SigningKey, key: Option<&[u8; 32]>) -> Stand {
    let label = sk.verifying_key().to_bytes();
    Stand {
        label,
        for_strangers: kotton_wire::relay::Strangers::No,
        places: 16,
        signature: sk.sign(&stand_signing_input(hash, &label)).to_bytes(),
        tag: key.map(|k| tag(k, &stand_tag_input(hash, &label))),
    }
}

/// A holder that stands, its channel open.
pub(crate) struct Holder {
    conn: Conn,
    ch: CallerChannel,
}

impl Holder {
    /// A holder whose stand was answered that it stands, on `conn` in the channel `ch`.
    pub(crate) fn of(conn: Conn, ch: CallerChannel) -> Self {
        Self { conn, ch }
    }

    /// The next circuit's value sent on the standing channel; `None` where it ended.
    pub(crate) async fn value(&mut self) -> Option<[u8; 32]> {
        // Bounded, so a case whose open was not admitted fails rather than waits forever.
        let body = tokio::time::timeout(Duration::from_secs(10), self.conn.read_frame()).await.ok()??;
        let plain = self.ch.channel().open(&body).ok()?;
        Coming::decode(&plain).ok().map(|c| c.value)
    }

    pub(crate) fn conn(&mut self) -> &mut Conn {
        &mut self.conn
    }
}

/// Stand at the relay at `addr` as `sk`, with a tag under `key` where given. `Err` is the answer
/// given in its place, or `None` where none came.
pub(crate) async fn stand(addr: &str, sk: &SigningKey, key: Option<&[u8; 32]>) -> Result<Holder, Option<Answer>> {
    let (mut conn, mut ch) = channel(addr).await;
    let stand = stand_by(ch.hash(), sk, key);
    match ask(&mut conn, &mut ch, &stand.encode().expect("stand")).await {
        Some(Answer::Stands) => Ok(Holder { conn, ch }),
        other => Err(other),
    }
}

/// Come with `value`. `Ok` is the connection, carrying the circuit's bytes.
pub(crate) async fn come(addr: &str, value: [u8; 32]) -> Result<Conn, Option<Answer>> {
    let (mut conn, mut ch) = channel(addr).await;
    match ask(&mut conn, &mut ch, &Come { value }.encode()).await {
        Some(Answer::Joined) => Ok(conn),
        other => Err(other),
    }
}

async fn serve(rule: AdmissionRule) -> (String, Arc<AppState>) {
    serve_under(RuleState { rule, ..RuleState::default() }).await
}

pub(crate) async fn serve_under(rule: RuleState) -> (String, Arc<AppState>) {
    serve_bounded(&"ab".repeat(32), rule, MAX_UNASKED).await
}

/// A relay serving under `rule`, whose operators' file names `operators`, and that holds at most
/// `unasked` channels with no ask read yet.
async fn serve_bounded(operators: &str, rule: RuleState, unasked: usize) -> (String, Arc<AppState>) {
    let state = Arc::new(AppState {
        admission: Admission::in_memory(operators, rule),
        circuits: Circuits::new(),
        identity: crate::identity::RelayKey::in_memory(),
        operator_asks: Default::default(),
        unasked: Unasked::new(unasked),
        outward: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let router = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (addr, state)
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn did_of(sk: &SigningKey) -> String {
    let mut prefixed = vec![0xed_u8, 0x01];
    prefixed.extend_from_slice(sk.verifying_key().as_bytes());
    format!("did:key:z{}", bs58::encode(&prefixed).into_string())
}

/// The open `caller` makes to the door `door` in the channel `ch`, with a tag under `key`,
/// before it is sealed.
pub(crate) fn open_over(ch: &CallerChannel, caller: &SigningKey, door: &[u8; 32], key: Option<&[u8; 32]>) -> Open {
    let hash = *ch.hash();
    let label = caller.verifying_key().to_bytes();
    Open {
        door: *door,
        caller: label,
        signature: caller.sign(&open_signing_input(&hash, door)).to_bytes(),
        tag: key.map(|k| tag(k, &open_tag_input(&hash, &label, door))),
    }
}

/// `open`, sealed to the relay of `ch` in that channel, as the ask it is made in.
pub(crate) fn sealed_ask(ch: &CallerChannel, open: &Open) -> Vec<u8> {
    let sealed = kotton_handshake::seal::seal(ch.relay_key(), ch.relay_fresh(), ch.hash(), &open.encode())
        .expect("seal");
    OpenAsk { sealed: sealed.try_into().expect("one length") }.encode().to_vec()
}

/// Open the door `target` holds at `addr` as `caller`, in a channel, with a tag under `key`.
/// `Ok` is the connection, carrying the circuit's bytes; `Err` is the answer given in its place.
pub(crate) async fn open_to(
    addr: &str,
    caller: &SigningKey,
    target: &SigningKey,
    key: Option<&[u8; 32]>,
) -> Result<Conn, Option<Answer>> {
    let (mut conn, mut ch) = channel(addr).await;
    let open = open_over(&ch, caller, &target.verifying_key().to_bytes(), key);
    let made = sealed_ask(&ch, &open);
    match ask(&mut conn, &mut ch, &made).await {
        Some(Answer::Joined) => Ok(conn),
        other => Err(other),
    }
}

/// An open, and its holder's coming: the open waits for the holder, so it runs on a task of
/// its own while the holder reads its value and comes. Returns the two connections, the open's
/// and the coming's, each carrying the circuit's bytes.
pub(crate) async fn joined(addr: &str, holder: &mut Holder, caller: &SigningKey, target: &SigningKey) -> (Conn, Conn) {
    let (a, c, t) = (addr.to_owned(), caller.clone(), target.clone());
    let open = tokio::spawn(async move { open_to(&a, &c, &t, None).await });
    let value = holder.value().await.expect("a value on the standing channel");
    let came = come(addr, value).await.expect("the holder comes");
    let open = open.await.unwrap().expect("the open joins");
    (open, came)
}

// ---------------------------------------------------------------------------
// The relay's key, and its verifier
// ---------------------------------------------------------------------------

#[test]
fn the_relays_channel_key_is_the_one_conversion_of_its_ed25519_key() {
    // The fixed values of `kotton-handshake`'s `relay-channel-v1.txt`.
    let relay = crate::identity::RelayKey::from_bytes([0x22; 32]);
    let x = relay.montgomery();
    assert_eq!(
        hex_of(&x.to_bytes()),
        "68c3eb1cd6dbdd0037d503e6655229500a83f464be62ca753bff884c43788778"
    );
    assert_eq!(
        hex_of(x25519_dalek::PublicKey::from(&x).as_bytes()),
        "9d8d78b9c9e6661e552f2f1af02095ee2f8743fa2e6183f41bb7077ef51b5379"
    );
}

/// The stand's cases held against the relay's own verifier: the signature by `verifies`, over
/// `stand_signing_input` and the tree's one strict check, and the tag by the rule, over
/// `stand_tag_input`, under the key the rule reads.
#[test]
fn a_stand_verifies_over_the_channel_and_the_label_it_was_made_for_and_over_no_other() {
    let (hash, other_hash) = ([0xaa; 32], [0xab; 32]);
    let (holder, another) = (key(0x66), key(0x67));
    let (label, another_label) = (holder.verifying_key().to_bytes(), another.verifying_key().to_bytes());
    let (mine, another_key) = ([0x77; 32], [0x78; 32]);
    let rule = RuleState {
        rule: AdmissionRule::OnlyMyDevices,
        mine: Tier {
            epoch: 1,
            current: Some(mine),
            previous: None,
        },
        ..RuleState::default()
    };
    let stand = stand_by(&hash, &holder, Some(&mine));

    assert!(verifies(&hash, &stand), "made over this channel and this label");
    assert!(!verifies(&other_hash, &stand), "another channel");
    assert!(!verifies(&hash, &Stand { label: another_label, ..stand.clone() }), "another label");
    let by_another_key = Stand {
        signature: another.sign(&stand_signing_input(&hash, &label)).to_bytes(),
        ..stand.clone()
    };
    assert!(!verifies(&hash, &by_another_key), "another key");
    let other_domain = Stand {
        signature: holder.sign(&stand_tag_input(&hash, &label)).to_bytes(),
        ..stand.clone()
    };
    assert!(!verifies(&hash, &other_domain), "the other domain");

    assert!(rule.admits_stand(&hash, &label, stand.tag.as_ref()), "the tag, over this channel and label");
    assert!(!rule.admits_stand(&other_hash, &label, stand.tag.as_ref()), "another channel");
    assert!(!rule.admits_stand(&hash, &another_label, stand.tag.as_ref()), "another label");
    let under_another = tag(&another_key, &stand_tag_input(&hash, &label));
    assert!(!rule.admits_stand(&hash, &label, Some(&under_another)), "another key");
    let tag_other_domain = tag(&mine, &stand_signing_input(&hash, &label));
    assert!(!rule.admits_stand(&hash, &label, Some(&tag_other_domain)), "the other domain");
    assert!(!rule.admits_stand(&hash, &label, None), "no tag under a narrowed rule");
    let anyone = RuleState { rule: AdmissionRule::Anyone, ..rule };
    assert!(anyone.admits_stand(&hash, &label, None), "anyone reads no tag");
}

// ---------------------------------------------------------------------------
// The route
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_version_the_relay_does_not_speak_is_answered_on_its_byte_alone() {
    let (addr, _) = serve(AdmissionRule::Anyone).await;
    for (what, sent) in [
        ("version 2, alone", vec![2]),
        ("version 0, alone", vec![0]),
        ("version 2 and a first frame", [&[2u8, 0, 32][..], &[0x33; 32]].concat()),
    ] {
        let mut conn = Conn::to(&addr).await;
        conn.send(&sent).await;
        let written = conn.rest(Duration::from_secs(5)).await.expect("the relay closed");
        assert_eq!(written, vec![1], "{what}: one byte, its highest version, and nothing else");
    }
}

/// On reading any ask, of whatever kind, and when its wait runs out, the route takes the
/// private half of its fresh value and drops it.
#[tokio::test]
async fn the_route_takes_and_drops_the_kept_fresh_value_on_any_ask_and_when_its_wait_runs_out() {
    let relay = crate::identity::RelayKey::from_bytes([0x22; 32]);
    let made = |ask: Option<Vec<u8>>, ended: bool| {
        let x = relay.montgomery();
        async move {
            let (caller, opening) = Caller::open(None).unwrap();
            let (mut rc, second) = RelayChannel::answer(&x, opening[0], &opening[3..]).unwrap();
            let mut ch = caller.read_second(&second[2..]).unwrap();
            let (mut near, mut far) = tokio::io::duplex(4096);
            if let Some(ask) = ask {
                near.write_all(&ch.channel().seal(&ask).unwrap()).await.unwrap();
            }
            if ended {
                drop(near);
                let (near, _) = tokio::io::duplex(1);
                let read = take_ask(&mut far, &mut rc, Duration::from_secs(5)).await;
                return (read.map(|(a, _)| a), rc.take_fresh().is_none(), near);
            }
            let read = take_ask(&mut far, &mut rc, Duration::from_millis(200)).await;
            // The value comes out with the ask, for an open's seal, and leaves the channel.
            assert!(read.as_ref().is_none_or(|(_, fresh)| fresh.is_some()));
            (read.map(|(a, _)| a), rc.take_fresh().is_none(), near)
        }
    };
    for (what, ask) in [
        ("a stand", vec![KIND_STAND; STAND_LEN_FOR_TEST]),
        ("a coming", Come { value: [0xc1; 32] }.encode().to_vec()),
        ("an open", vec![KIND_OPEN, 1, 2, 3]),
        ("an ask to be carried", vec![KIND_CARRY]),
        ("a kind not known", vec![KIND_NOT_KNOWN, 9]),
    ] {
        let (read, dropped, _near) = made(Some(ask.clone()), false).await;
        assert_eq!(read, Some(ask), "{what} is read");
        assert!(dropped, "{what}: the kept value is gone once the ask is read");
    }
    let (read, dropped, _near) = made(None, false).await;
    assert_eq!(read, None, "no ask came");
    assert!(dropped, "the kept value is gone when the wait runs out");
    let (read, dropped, _near) = made(None, true).await;
    assert_eq!(read, None, "the connection ended before an ask");
    assert!(dropped, "the kept value is gone when the connection ends first");
}

const STAND_LEN_FOR_TEST: usize = kotton_wire::relay::STAND_LEN;

#[tokio::test]
async fn an_ask_of_a_kind_not_known_is_answered_not_admitted_and_the_relay_closes() {
    let (addr, _) = serve(AdmissionRule::Anyone).await;
    let holder = key(0x66);
    let mut bad_stand = stand_by(&[0; 32], &holder, None).encode().unwrap().to_vec();
    bad_stand[33] = 2;
    for (what, ask_bytes) in [
        ("a kind not known", vec![KIND_NOT_KNOWN, 1, 2, 3]),
        ("kind 0", vec![0]),
        ("an open out of its one form", vec![KIND_OPEN; 40]),
        ("an open of its one length whose seal does not open", vec![KIND_OPEN; OPEN_ASK_LEN]),
        ("an ask to be carried out of its one form", vec![KIND_CARRY; 40]),
        ("a stand out of its one form", bad_stand),
        ("a stand signed over another channel", stand_by(&[0; 32], &holder, None).encode().unwrap().to_vec()),
        ("a coming no value was drawn for", Come { value: [0xc1; 32] }.encode().to_vec()),
    ] {
        let (mut conn, mut ch) = channel(&addr).await;
        assert_eq!(ask(&mut conn, &mut ch, &ask_bytes).await, Some(Answer::NotAdmitted), "{what}");
        assert_eq!(conn.rest(Duration::from_secs(5)).await, Some(Vec::new()), "{what}: then closed");
    }
}

/// A holder stands, an open is made to its label in a channel, the holder is sent the circuit's
/// value on its channel and comes with it on a new one, both are answered joined, and the two
/// legs carry bytes each way.
#[tokio::test]
async fn a_holder_stands_and_comes_and_the_circuit_carries_bytes_each_way() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let (target, opener) = (key(0x66), key(0x67));
    let mut holder = stand(&addr, &target, None).await.expect("the holder stands");
    assert_eq!(state.circuits.holders_of(&target.verifying_key().to_bytes()), 1);

    let (mut open, mut came) = joined(&addr, &mut holder, &opener, &target).await;
    open.send(b"hello").await;
    assert_eq!(came.read_exact(5).await.unwrap(), b"hello");
    came.send(b"world").await;
    assert_eq!(open.read_exact(5).await.unwrap(), b"world");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(state.circuits.bridged_count(), 1);
}

#[tokio::test]
async fn an_open_to_a_label_nobody_stands_at_is_answered_nobody_holds() {
    let (addr, _) = serve(AdmissionRule::Anyone).await;
    assert_eq!(open_to(&addr, &key(0x67), &key(0x66), None).await.err(), Some(Some(Answer::NobodyHolds)));
}

/// An open to a door whose holder does not come within the wait, or whose caller ends its
/// connection first, ends its circuit: the holder's place comes back, and the value it was told
/// admits no coming.
#[tokio::test]
async fn an_open_no_holder_comes_to_ends_its_circuit() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let (target, opener) = (key(0x66), key(0x67));
    let mut holder = stand(&addr, &target, None).await.expect("the holder stands");
    let (mut conn, mut ch) = channel(&addr).await;
    let open = open_over(&ch, &opener, &target.verifying_key().to_bytes(), None);
    let made = sealed_ask(&ch, &open);
    conn.send(&ch.channel().seal(&made).unwrap()).await;
    let value = holder.value().await.expect("told");
    assert_eq!(state.circuits.drawn_count(), 1);
    drop(conn);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(state.circuits.drawn_count(), 0, "the caller's end ended the circuit");
    assert_eq!(come(&addr, value).await.err(), Some(Some(Answer::NotAdmitted)));
}

/// An open whose holder does not come within the wait, its caller still there, is answered
/// nobody holds that door, and its circuit ends. The wait is the relay's twenty seconds, set
/// shorter here.
#[tokio::test]
async fn an_open_whose_holder_does_not_come_in_time_is_answered_nobody_holds() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    state.circuits.set_come_wait(Duration::from_millis(300));
    let (target, opener) = (key(0x66), key(0x67));
    let mut holder = stand(&addr, &target, None).await.expect("the holder stands");
    let open = tokio::spawn({
        let (a, t) = (addr.clone(), target.clone());
        async move { open_to(&a, &opener, &t, None).await }
    });
    let value = holder.value().await.expect("told");
    assert_eq!(open.await.unwrap().err(), Some(Some(Answer::NobodyHolds)), "the caller is answered");
    assert_eq!(state.circuits.drawn_count(), 0, "the circuit ended");
    assert_eq!(come(&addr, value).await.err(), Some(Some(Answer::NotAdmitted)), "its value with it");
}

/// An open is admitted by its seal, the caller's signature over this channel and the door's
/// label, and the rule's reading of its tag over this channel and both labels; each other open
/// is answered not admitted, in the one form, and the door's holder is told of nothing.
#[tokio::test]
async fn an_open_is_admitted_by_its_seal_signature_and_tag_and_by_nothing_else() {
    let mine = [0x77; 32];
    let (addr, state) = serve_under(RuleState {
        rule: AdmissionRule::OnlyMyDevices,
        mine: Tier { epoch: 1, current: Some(mine), previous: None },
        ..RuleState::default()
    })
    .await;
    let (target, opener, another) = (key(0x66), key(0x67), key(0x68));
    let door = target.verifying_key().to_bytes();
    let _holder = stand(&addr, &target, Some(&mine)).await.expect("the holder stands");
    type Making = fn(&CallerChannel, &Open, &SigningKey) -> Vec<u8>;
    let cases: Vec<(&str, Making)> = vec![
        ("no tag", |ch, o, _| sealed_ask(ch, &Open { tag: None, ..o.clone() })),
        ("a tag under another key", |ch, o, _| {
            let t = tag(&[0x78; 32], &open_tag_input(ch.hash(), &o.caller, &o.door));
            sealed_ask(ch, &Open { tag: Some(t), ..o.clone() })
        }),
        ("a tag made for another caller", |ch, o, a| {
            let t = tag(&[0x77; 32], &open_tag_input(ch.hash(), &a.verifying_key().to_bytes(), &o.door));
            sealed_ask(ch, &Open { tag: Some(t), ..o.clone() })
        }),
        ("a signature by another key", |ch, o, a| {
            sealed_ask(ch, &Open { signature: a.sign(&open_signing_input(ch.hash(), &o.door)).to_bytes(), ..o.clone() })
        }),
        ("a signature over another channel", |ch, o, a| {
            let _ = a;
            let mut other = *ch.hash();
            other[0] ^= 1;
            let sk = SigningKey::from_bytes(&[0x67; 32]);
            sealed_ask(ch, &Open { signature: sk.sign(&open_signing_input(&other, &o.door)).to_bytes(), ..o.clone() })
        }),
        ("an open not sealed", |_, o, _| {
            let mut ask = vec![KIND_OPEN];
            ask.extend_from_slice(&o.encode());
            ask.resize(OPEN_ASK_LEN, 0);
            ask
        }),
        ("a seal to another fresh value", |ch, o, _| {
            let other = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x45; 32]));
            let sealed = kotton_handshake::seal::seal(ch.relay_key(), &other, ch.hash(), &o.encode()).unwrap();
            OpenAsk { sealed: sealed.try_into().unwrap() }.encode().to_vec()
        }),
    ];
    for (what, making) in cases {
        let (mut conn, mut ch) = channel(&addr).await;
        let good = open_over(&ch, &opener, &door, Some(&mine));
        let made = making(&ch, &good, &another);
        assert_eq!(ask(&mut conn, &mut ch, &made).await, Some(Answer::NotAdmitted), "{what}");
        assert_eq!(conn.rest(Duration::from_secs(5)).await, Some(Vec::new()), "{what}: then closed");
    }
    assert_eq!(state.circuits.drawn_count(), 0, "the holder was told of none of them");
    // And the open made right is admitted: its holder is told.
    let (mut conn, mut ch) = channel(&addr).await;
    let good = open_over(&ch, &opener, &door, Some(&mine));
    let made = sealed_ask(&ch, &good);
    conn.send(&ch.channel().seal(&made).unwrap()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(state.circuits.drawn_count(), 1, "the holder is told of the one admitted");
}

/// A sealed open is good for the one channel it was made over: the same bytes given again in a
/// second channel do not open, and are answered not admitted.
#[tokio::test]
async fn a_sealed_open_is_good_for_one_channel() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let (target, opener) = (key(0x66), key(0x67));
    let mut holder = stand(&addr, &target, None).await.expect("the holder stands");
    let (mut first, mut ch) = channel(&addr).await;
    let ask_bytes = sealed_ask(&ch, &open_over(&ch, &opener, &target.verifying_key().to_bytes(), None));
    first.send(&ch.channel().seal(&ask_bytes).unwrap()).await;
    let _ = holder.value().await.expect("the first is admitted");
    let (mut second, mut ch2) = channel(&addr).await;
    assert_eq!(ask(&mut second, &mut ch2, &ask_bytes).await, Some(Answer::NotAdmitted));
    assert_eq!(state.circuits.drawn_count(), 1, "the second told nobody");
}

/// The channel carries one ask: a holder that sends anything after its stand stands no longer.
#[tokio::test]
async fn a_holder_that_sends_after_its_stand_stands_no_longer() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let target = key(0x66);
    let mut holder = stand(&addr, &target, None).await.ok().unwrap();
    let again = stand_by(holder.ch.hash(), &target, None).encode().unwrap();
    let frame = holder.ch.channel().seal(&again).unwrap();
    holder.conn.send(&frame).await;
    assert_eq!(holder.conn.rest(Duration::from_secs(5)).await, Some(Vec::new()), "no answer, and closed");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(state.circuits.reservation_count(), 0);
}

// ---------------------------------------------------------------------------
// Bounds, and what a stand may ask
// ---------------------------------------------------------------------------

/// What the route reads of a caller it has not admitted is bounded to the channel's frames: a
/// message one byte past them ends the connection, and the relay answers nothing. A coming's
/// circuit written in the largest messages a device sends passes whole.
#[tokio::test]
async fn a_message_past_the_channels_frame_ends_the_connection_and_the_largest_circuit_write_passes() {
    let (addr, _) = serve(AdmissionRule::Anyone).await;
    let mut conn = Conn::to(&addr).await;
    // An opening the relay would answer, carried in a message one byte past the bound.
    let (_, opening) = Caller::open(None).unwrap();
    let mut past = opening;
    past.resize(MAX_MESSAGE + 1, 0);
    conn.send(&past).await;
    assert_eq!(conn.rest(Duration::from_secs(5)).await, Some(Vec::new()), "ended, having answered nothing");

    let (target, opener) = (key(0x66), key(0x67));
    let mut holder = stand(&addr, &target, None).await.expect("the holder stands");
    let (mut open, mut came) = joined(&addr, &mut holder, &opener, &target).await;
    let largest: Vec<u8> = (0..MAX_MESSAGE).map(|i| i as u8).collect();
    came.send(&largest).await;
    let got = open.read_exact(largest.len()).await.expect("the bytes");
    let _ = &mut open;
    assert_eq!(got, largest, "the largest message a coming's circuit is written in passes whole");
}

/// A stand asks for at most the places the relay gives one reservation, a door for strangers
/// among them; a stand for a door for strangers, of either kind, stands as any other does.
#[tokio::test]
async fn a_stand_past_the_relays_places_is_not_admitted_and_one_for_strangers_stands() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let holder = key(0x66);
    let mut held = Vec::new();
    for (what, places, for_strangers, answer) in [
        ("the relay's places", crate::circuit::MAX_PLACES, Strangers::No, Answer::Stands),
        ("one place more", crate::circuit::MAX_PLACES + 1, Strangers::No, Answer::NotAdmitted),
        ("a ceremony's door", 1, Strangers::Ceremony, Answer::Stands),
        ("a door for the hour, at the relay's places", crate::circuit::MAX_PLACES, Strangers::Hour, Answer::Stands),
        ("a door for the hour, one place more", crate::circuit::MAX_PLACES + 1, Strangers::Hour, Answer::NotAdmitted),
    ] {
        let (mut conn, mut ch) = channel(&addr).await;
        let stand = Stand {
            places,
            for_strangers,
            ..stand_by(ch.hash(), &holder, None)
        };
        assert_eq!(ask(&mut conn, &mut ch, &stand.encode().unwrap()).await, Some(answer), "{what}");
        held.push(conn);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(state.circuits.reservation_count(), 3, "only the stands within the places stand");
}

/// The relay holds at most its bound of channels that have not yet asked: a connection past it
/// is closed having been written nothing, and a channel that asks gives its place back.
#[tokio::test]
async fn channels_that_have_not_yet_asked_are_bounded_relay_wide() {
    let (addr, _) = serve_bounded(&"ab".repeat(32), RuleState { rule: AdmissionRule::Anyone, ..RuleState::default() }, 2).await;
    let (mut a, mut a_ch) = channel(&addr).await;
    let (_b, _b_ch) = channel(&addr).await;
    // A third, while two have not asked: nothing is written, not even a version's answer.
    let mut past = Conn::to(&addr).await;
    let (_, opening) = Caller::open(None).unwrap();
    past.send(&opening).await;
    assert_eq!(past.rest(Duration::from_secs(5)).await, Some(Vec::new()), "closed, having written nothing");
    // One asks; its place comes back, and a new channel is answered.
    let stand_bytes = stand_by(a_ch.hash(), &key(0x66), None).encode().unwrap();
    assert_eq!(ask(&mut a, &mut a_ch, &stand_bytes).await, Some(Answer::Stands));
    let (_c, c_ch) = channel(&addr).await;
    assert_eq!(c_ch.highest_version(), 1, "answered");
}

/// No route a circuit is made on reads a label, a signature or a tag from a header: the open's
/// header route is gone, and the channel's route, handed a header that would have admitted an
/// open, reads none of it (a stand with no tag under a narrowed rule is refused as it is without
/// the header, and one with a tag is admitted as it is without).
#[tokio::test]
async fn no_route_a_circuit_is_made_on_reads_a_label_a_signature_or_a_tag_from_a_header() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mine = [0x77; 32];
    let (addr, state) = serve_under(RuleState {
        rule: AdmissionRule::OnlyMyDevices,
        mine: Tier { epoch: 1, current: Some(mine), previous: None },
        ..RuleState::default()
    })
    .await;
    let caller = key(0x67);
    let header = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        let did = did_of(&caller);
        let ts = 1_790_000_000u64;
        let sig = URL_SAFE_NO_PAD.encode(caller.sign(format!("{did}\n{ts}").as_bytes()).to_bytes());
        let admit = URL_SAFE_NO_PAD.encode(tag(&mine, format!("{did}\n{ts}").as_bytes()));
        format!("Ed25519 fingerprint={did} ts={ts} sig={sig} admit={admit}")
    };
    // The open's header route is no route.
    let mut req = format!("ws://{addr}/relay/open?to={}", did_of(&key(0x66))).into_client_request().unwrap();
    req.headers_mut().insert("Authorization", header.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => assert_eq!(resp.status().as_u16(), 404),
        other => panic!("the open's header route answered: {:?}", other.map(|_| ())),
    }
    // The channel's route, with that header on its upgrade: what admits is inside the channel.
    for (with_tag, answer) in [(false, Answer::NotAdmitted), (true, Answer::Stands)] {
        let mut req = format!("ws://{addr}/relay").into_client_request().unwrap();
        req.headers_mut().insert("Authorization", header.parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(req).await.expect("the route upgrades");
        let mut conn = Conn { ws, buf: Vec::new() };
        let (caller_half, opening) = Caller::open(None).unwrap();
        conn.send(&opening).await;
        let second = conn.read_frame().await.expect("the second message");
        let mut ch = caller_half.read_second(&second).unwrap();
        let stand = stand_by(ch.hash(), &caller, with_tag.then_some(&mine));
        assert_eq!(ask(&mut conn, &mut ch, &stand.encode().unwrap()).await, Some(answer), "tag {with_tag}");
    }
    assert_eq!(state.circuits.reservation_count(), 1);
}

/// **An open's three refusals are one form and one work.** At a relay whose rule reads a tag,
/// an open whose seal does not open, one whose signature does not verify, and one whose tag the
/// rule does not read are each not admitted, in the one form, and each cost the relay the same
/// work: one unseal, one signature checked, and the rule's tag read under every key it holds.
/// An open with no tag is read under every key too, and a caller's label the tree's rule refuses
/// (one the library decodes among them) is checked as any label is. Signatures are counted where
/// the verification is made under a key the rule took (`auth::check`), and each refused open's
/// signature is in its form, so each count is a verification that reaches the equation; the case
/// holds what the relay does and not how long a machine takes to do it.
#[tokio::test]
async fn an_opens_three_refusals_are_one_form_and_one_work() {
    use crate::admission::{Tier, TAGS_READ};
    use crate::auth::VERIFIED as CHECKED;
    let k = |b: u8| Tier { epoch: 1, current: Some([b; 32]), previous: Some([b ^ 0xff; 32]) };
    let rule = RuleState { rule: AdmissionRule::PeopleIInvite, mine: k(0x71), invited: k(0x72), opens: k(0x73) };
    let (_, state) = serve_under(rule).await;
    let caller = SigningKey::from_bytes(&[0x41; 32]);
    let door = [0x42; 32];

    // Each case: the ask made in a fresh channel, as `make` builds it from that channel.
    let work = |make: &dyn Fn(&CallerChannel) -> Vec<u8>| {
        let (caller_half, opening) = Caller::open(None).expect("open");
        let (mut rc, second) =
            kotton_handshake::relay::RelayChannel::answer(&state.identity.montgomery(), opening[0], &opening[3..]).expect("answer");
        let ch = caller_half.read_second(&second[2..]).expect("the channel");
        let ask = make(&ch);
        let fresh = rc.take_fresh();
        let (checked, read) = (CHECKED.with(|n| n.get()), TAGS_READ.with(|n| n.get()));
        let admitted = super::admitted_open(&state, &rc, &ask, fresh).is_some();
        (admitted, CHECKED.with(|n| n.get()) - checked, TAGS_READ.with(|n| n.get()) - read)
    };
    let tagged = |ch: &CallerChannel| sealed_ask(ch, &open_over(ch, &caller, &door, Some(&[0x72; 32])));
    let admitted = work(&tagged);
    assert!(admitted.0, "an open with a tag the rule reads is admitted");

    let seal_refused = work(&|ch| {
        let mut ask = tagged(ch);
        let last = ask.len() - 1;
        ask[last] ^= 1;
        ask
    });
    // A bit of `S` changed, so `R` stays a point and `S` stays reduced: the equation refuses it.
    let signature_refused = work(&|ch| {
        let mut open = open_over(ch, &caller, &door, Some(&[0x72; 32]));
        open.signature[32] ^= 1;
        sealed_ask(ch, &open)
    });
    let tag_refused = work(&|ch| sealed_ask(ch, &open_over(ch, &caller, &door, Some(&[0x99; 32]))));
    let no_key_label = work(&|ch| {
        let mut open = open_over(ch, &caller, &door, Some(&[0x72; 32]));
        open.caller = [0xff; 32];
        sealed_ask(ch, &open)
    });
    // A label the library decodes and the tree's rule refuses: a point of mixed order.
    let refused_by_the_rule = work(&|ch| {
        let mut open = open_over(ch, &caller, &door, Some(&[0x72; 32]));
        open.caller = kotton_ed25519::refused::mixed_order_key();
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&open.caller).is_ok(), "the library decodes it");
        sealed_ask(ch, &open)
    });
    let refusals = [seal_refused, signature_refused, tag_refused, no_key_label, refused_by_the_rule];
    assert!(refusals.iter().all(|r| !r.0), "each is not admitted: {refusals:?}");
    assert!(
        refusals.iter().all(|r| (r.1, r.2) == (refusals[0].1, refusals[0].2)),
        "a refused open costs one work whichever check refused it (signatures checked, tags read): {refusals:?}"
    );
    assert_eq!(refusals[0].1, 1, "one signature is verified for each");
    assert_eq!(admitted.1, 1, "and one for an open admitted");
    // Under *the people I invite*, the rule reads a tag under mine, invited and the key that
    // opens, each current and previous.
    assert_eq!(refusals[0].2, 6, "the rule reads the tag under every key it holds");

    // An open with no tag is read under every key too.
    let no_tag = work(&|ch| sealed_ask(ch, &open_over(ch, &caller, &door, None)));
    assert_eq!((no_tag.1, no_tag.2), (refusals[0].1, refusals[0].2), "no tag costs the same reading");
}

/// **An operator's ask not admitted is one answer, and the first two refusals one work.** At a
/// relay whose operators' file names one key: a key that is no operator's, with a signature that
/// holds, and the operator's key with a signature that does not hold are each not admitted, after
/// the same work: the operators read and one signature verified to its equation, as for the
/// operator's own read, which is admitted.
#[test]
fn an_operators_ask_not_admitted_is_one_answer_and_the_first_two_one_work() {
    use crate::auth::VERIFIED as CHECKED;
    use kotton_wire::relay::OperatorSays;
    let op = crate::rule_tests::Operator::new();
    let (state, mut fresh_channel) = bare_state(&op);
    let stranger = crate::rule_tests::Operator::new();
    let work = |make: &dyn Fn(&[u8; 32]) -> Vec<u8>, ch: &mut dyn FnMut() -> (kotton_handshake::relay::RelayChannel, [u8; 32])| {
        let (rc, hash) = ch();
        let ask = make(&hash);
        let checked = CHECKED.with(|n| n.get());
        let answer = super::operator_at(&state, &rc, &ask);
        (answer, CHECKED.with(|n| n.get()) - checked)
    };
    let no_operator = work(&|h| stranger.ask(h, &OperatorSays::Read), &mut fresh_channel);
    let bad_signature = work(
        &|h| {
            let mut ask = op.ask(h, &OperatorSays::Read);
            // A bit of `S` changed, so `R` stays a point and `S` stays reduced: the equation refuses it.
            ask[kotton_wire::relay::OPERATOR_SIGNED_LEN + 32] ^= 1;
            ask
        },
        &mut fresh_channel,
    );
    let admitted = work(&|h| op.ask(h, &OperatorSays::Read), &mut fresh_channel);
    assert_eq!(no_operator, (Answer::NotAdmitted, 1), "a key that is no operator's: one signature checked");
    assert_eq!(bad_signature, (Answer::NotAdmitted, 1), "a signature that does not hold: the same work");
    assert!(matches!(admitted, (Answer::Operator(_), 1)), "the operator's read: {admitted:?}");
}

/// **An ask under the operator's own signature that is out of its one form is not admitted, and
/// changes nothing.** A read whose first place holds a key, and a set whose rule's byte is none of
/// the three, each signed by the operator over the channel's hash so that the signature holds: not
/// admitted after one signature verified, so the refusal is the form's, and the rule and its counts
/// read after them are the rule read before.
#[test]
fn an_ask_under_the_operators_signature_out_of_its_one_form_is_not_admitted_and_changes_nothing() {
    use crate::auth::VERIFIED as CHECKED;
    use kotton_wire::relay::{OperatorAsk, OperatorSays, OPERATOR_READ};
    let op = crate::rule_tests::Operator::new();
    let (state, mut fresh_channel) = bare_state(&op);
    let read = |fresh_channel: &mut dyn FnMut() -> (kotton_handshake::relay::RelayChannel, [u8; 32])| {
        let (rc, hash) = fresh_channel();
        super::operator_at(&state, &rc, &op.ask(&hash, &OperatorSays::Read))
    };
    let before = read(&mut fresh_channel);
    assert!(matches!(before, Answer::Operator(_)), "the operator's read: {before:?}");
    let key = [7u8; 32];
    // A read whose first place holds a key: a set's bytes, its kind made a read's, its rule none.
    let mut read_naming_a_key =
        OperatorAsk::signed_part(&op.key(), &OperatorSays::Set { rule: AdmissionRule::OnlyMyDevices, mine: Some(key), invited: None, opens: None });
    read_naming_a_key[33] = OPERATOR_READ;
    read_naming_a_key[34] = 0;
    // A set whose rule's byte is 4, with a key in a place that would take it.
    let mut rule_of_four =
        OperatorAsk::signed_part(&op.key(), &OperatorSays::Set { rule: AdmissionRule::OnlyMyDevices, mine: Some(key), invited: None, opens: None });
    rule_of_four[34] = 4;
    for (what, signed) in [("a read naming a key", read_naming_a_key), ("a rule byte of 4", rule_of_four)] {
        let (rc, hash) = fresh_channel();
        let ask = op.sign_as_written(&hash, &signed);
        let checked = CHECKED.with(|n| n.get());
        assert_eq!(super::operator_at(&state, &rc, &ask), Answer::NotAdmitted, "{what}");
        assert_eq!(CHECKED.with(|n| n.get()) - checked, 1, "{what}: one signature verified");
        assert_eq!(read(&mut fresh_channel), before, "{what}: the rule or its counts changed");
    }
}

/// **Over the route, the three are one answer**: a key that is no operator's, the operator's own
/// key under a signature that does not hold, and an ask of a kind the relay does not know are each
/// answered not admitted, the same bytes once opened, and the relay closes after each. The
/// operator's own read under a signature that holds is admitted at the same relay.
#[tokio::test]
async fn an_operators_ask_not_admitted_and_a_kind_not_known_are_one_answer_on_the_route() {
    use kotton_wire::relay::OperatorSays;
    let op = crate::rule_tests::Operator::new();
    let (addr, _) = serve_bounded(&op.hex(), RuleState { rule: AdmissionRule::Anyone, ..RuleState::default() }, MAX_UNASKED).await;
    let stranger = crate::rule_tests::Operator::new();
    {
        let (mut conn, mut ch) = channel(&addr).await;
        let ask_bytes = op.ask(ch.hash(), &OperatorSays::Read);
        conn.send(&ch.channel().seal(&ask_bytes).expect("seal")).await;
        let body = conn.read_frame().await.expect("an answer");
        let plain = ch.channel().open(&body).expect("opens");
        assert!(matches!(Answer::decode(&plain), Ok(Answer::Operator(_))), "the operator's own read is admitted");
    }
    let cases: [(&str, MakeAsk); 3] = [
        ("a key that is no operator's", Box::new(|h: &[u8; 32]| stranger.ask(h, &OperatorSays::Read))),
        ("a signature that does not hold", Box::new(|h: &[u8; 32]| {
            let mut ask = op.ask(h, &OperatorSays::Read);
            ask[kotton_wire::relay::OPERATOR_SIGNED_LEN + 32] ^= 1;
            ask
        })),
        ("a kind the relay does not know", Box::new(|h: &[u8; 32]| {
            let mut ask = stranger.ask(h, &OperatorSays::Read);
            ask[0] = KIND_NOT_KNOWN;
            ask
        })),
    ];
    let mut answers = Vec::new();
    for (what, make) in cases {
        let (mut conn, mut ch) = channel(&addr).await;
        let ask_bytes = make(ch.hash());
        conn.send(&ch.channel().seal(&ask_bytes).expect("seal")).await;
        let body = conn.read_frame().await.expect("an answer");
        let plain = ch.channel().open(&body).expect("opens");
        assert_eq!(Answer::decode(&plain), Ok(Answer::NotAdmitted), "{what}");
        assert_eq!(conn.rest(Duration::from_secs(5)).await, Some(Vec::new()), "{what}: then closed");
        answers.push((body.len(), plain));
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "one form: {answers:?}");
}

/// **Bytes that are no key are refused with no signature checked**, and so is an ask of another
/// length: not admitted, and no signature verified. Bytes the library does not decode, and a key
/// of small order the library decodes and the tree's rule refuses, are each no key.
#[test]
fn bytes_that_are_no_key_are_refused_with_no_signature_checked() {
    use crate::auth::{CALLED, VERIFIED as CHECKED};
    use kotton_wire::relay::OperatorSays;
    let op = crate::rule_tests::Operator::new();
    let (state, mut fresh_channel) = bare_state(&op);
    let mut cases: Vec<(&str, MakeAsk)> = Vec::new();
    cases.push(("bytes the library does not decode", Box::new(|h: &[u8; 32]| {
        let mut ask = op.ask(h, &OperatorSays::Read);
        ask[1..33].copy_from_slice(&[0xff; 32]);
        ask
    })));
    cases.push(("a key of small order", Box::new(|h: &[u8; 32]| {
        let mut ask = op.ask(h, &OperatorSays::Read);
        ask[1..33].copy_from_slice(&kotton_ed25519::refused::SMALL_ORDER_KEY);
        ask
    })));
    cases.push(("one byte short", Box::new(|h: &[u8; 32]| {
        let ask = op.ask(h, &OperatorSays::Read);
        ask[..ask.len() - 1].to_vec()
    })));
    cases.push(("one byte long", Box::new(|h: &[u8; 32]| [op.ask(h, &OperatorSays::Read), vec![0]].concat())));
    for (what, make) in cases {
        let (rc, hash) = fresh_channel();
        let ask = make(&hash);
        let (checked, called) = (CHECKED.with(|n| n.get()), CALLED.with(|n| n.get()));
        assert_eq!(super::operator_at(&state, &rc, &ask), Answer::NotAdmitted, "{what}");
        assert_eq!(CHECKED.with(|n| n.get()) - checked, 0, "{what}: a signature was checked");
        assert_eq!(CALLED.with(|n| n.get()) - called, 0, "{what}: the check was asked");
    }
}

/// An ask made over a channel's hash.
type MakeAsk<'a> = Box<dyn Fn(&[u8; 32]) -> Vec<u8> + 'a>;

/// A relay's state whose operator is `op`, served nowhere, and a maker of fresh channels to it:
/// the relay's half and the channel's hash.
#[allow(clippy::type_complexity)]
fn bare_state(op: &crate::rule_tests::Operator) -> (Arc<AppState>, Box<dyn FnMut() -> (kotton_handshake::relay::RelayChannel, [u8; 32])>) {
    let state = Arc::new(AppState {
        admission: Admission::in_memory(&op.hex(), RuleState { rule: AdmissionRule::Anyone, ..RuleState::default() }),
        circuits: Circuits::new(),
        identity: crate::identity::RelayKey::in_memory(),
        operator_asks: Default::default(),
        unasked: Default::default(),
        outward: Default::default(),
    });
    let montgomery = state.identity.montgomery();
    let fresh = Box::new(move || {
        let (caller_half, opening) = Caller::open(None).expect("open");
        let (rc, second) = kotton_handshake::relay::RelayChannel::answer(&montgomery, opening[0], &opening[3..]).expect("answer");
        let ch = caller_half.read_second(&second[2..]).expect("the channel");
        (rc, *ch.hash())
    });
    (state, fresh)
}

/// The stand-in key and its signature are fixed bytes, and they are what they say: the signature
/// verifies under the key over `STAND_IN_MESSAGE`, by the tree's one rule, and the key is the
/// public key of the seed it is said to be.
#[test]
fn the_fixed_stand_in_signature_verifies_under_the_fixed_key() {
    let key = kotton_ed25519::VerifyingKey::from_bytes(&super::STAND_IN_KEY).expect("a key by the rule");
    let signature = ed25519_dalek::Signature::from_bytes(&super::STAND_IN_SIGNATURE);
    assert!(key.verify(super::STAND_IN_MESSAGE, &signature).is_ok(), "the fixed signature does not verify");
    assert_eq!(SigningKey::from_bytes(&[0x5a; 32]).verifying_key().to_bytes(), super::STAND_IN_KEY);
    assert!(key.verify(b"another message", &signature).is_err());
}

/// The key a relay that carries, served by [`serve_carrying`], lets its holder stand under.
pub(crate) const CARRY_MINE: [u8; 32] = [0x7c; 32];

/// A relay whose rule is *only my devices* under [`CARRY_MINE`], whose operator named `named` as
/// addresses outside the class it carries to, and which carries `at_once` at once; its address,
/// its state and its operator.
pub(crate) async fn serve_carrying(
    named: Vec<std::net::SocketAddr>,
    at_once: usize,
) -> (String, Arc<AppState>, crate::rule_tests::Operator) {
    let op = crate::rule_tests::Operator::new();
    let rule = RuleState {
        rule: AdmissionRule::OnlyMyDevices,
        mine: Tier { epoch: 1, current: Some(CARRY_MINE), previous: None },
        ..RuleState::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let state = Arc::new(AppState {
        admission: Admission::in_memory(&op.hex(), rule),
        circuits: Circuits::new(),
        identity: crate::identity::RelayKey::in_memory(),
        operator_asks: Default::default(),
        unasked: Default::default(),
        outward: crate::carry::Outward::new(named, at_once, crate::carry::Own { bound: Some(bound), line: Vec::new() }),
    });
    let router = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (bound.to_string(), state, op)
}

/// Ask the relay at `addr` to carry, naming the far relay `far` (or none) at `addresses`, with a
/// tag under `key` (or a tag of zeros where none): its answer, within fifteen seconds.
pub(crate) async fn carry_to(
    addr: &str,
    addresses: &[std::net::SocketAddr],
    far: Option<[u8; 32]>,
    key: Option<&[u8; 32]>,
) -> Option<Answer> {
    use kotton_wire::address::{Address, AddressList, Host};
    let list = AddressList::write(
        &addresses
            .iter()
            .map(|a| Address::Relay {
                tls: false,
                host: match a.ip() {
                    std::net::IpAddr::V4(v4) => Host::V4(v4),
                    std::net::IpAddr::V6(v6) => Host::V6(v6),
                },
                port: a.port(),
            })
            .collect::<Vec<_>>(),
    )
    .expect("a list");
    let (mut conn, mut ch) = channel(addr).await;
    let input = kotton_wire::relay::carry_tag_input(ch.hash(), far.as_ref(), list.as_bytes());
    let tag = key.map(|k| tag(k, &input)).unwrap_or([0; 32]);
    let ask = kotton_wire::relay::Carry { far, tag, list }.encode().expect("an ask");
    tokio::time::timeout(Duration::from_secs(15), ask_on(&mut conn, &mut ch, &ask)).await.ok().flatten()
}

async fn ask_on(conn: &mut Conn, ch: &mut CallerChannel, bytes: &[u8]) -> Option<Answer> {
    ask(conn, ch, bytes).await
}

/// One open of the door `door`, as `caller`, carried by the relay at `addr` (whose rule lets
/// `mine` stand) to the far relay at `far`, made as a device makes it: the ask to be carried, then
/// an open over the far channel's hash, sealed to what reached reported. The answer the device is
/// given, and its connection, which carries the circuit after an answer that joins.
pub(crate) async fn carry_one_open(
    addr: &str,
    far: std::net::SocketAddr,
    mine: &[u8; 32],
    door: [u8; 32],
    caller: &SigningKey,
) -> (Option<Answer>, Conn) {
    use kotton_wire::address::{Address, AddressList, Host};
    use kotton_wire::relay::{carry_tag_input, Carry};
    let std::net::IpAddr::V4(ip) = far.ip() else { panic!("an IPv4 far relay") };
    let list = AddressList::write(&[Address::Relay { tls: false, host: Host::V4(ip), port: far.port() }]).unwrap();
    let (mut conn, mut ch) = channel(addr).await;
    let carry = Carry { far: None, tag: tag(mine, &carry_tag_input(ch.hash(), None, list.as_bytes())), list };
    let Some(Answer::Reached(reached)) = ask(&mut conn, &mut ch, &carry.encode().unwrap()).await else {
        return (None, conn);
    };
    let open = Open {
        door,
        caller: caller.verifying_key().to_bytes(),
        signature: caller.sign(&open_signing_input(&reached.hash, &door)).to_bytes(),
        tag: None,
    };
    let sealed = kotton_handshake::seal::seal(
        &x25519_dalek::PublicKey::from(reached.key),
        &x25519_dalek::PublicKey::from(reached.fresh),
        &reached.hash,
        &open.encode(),
    )
    .expect("sealed");
    let ask_bytes = OpenAsk { sealed: sealed.try_into().expect("one length") }.encode();
    let answer = ask(&mut conn, &mut ch, &ask_bytes).await;
    (answer, conn)
}
