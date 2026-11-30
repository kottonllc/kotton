// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's channel on its route, spoken to as a device speaks to it, and the relay's own
//! verifier of a stand. The client here is written from `kotton_handshake::relay`'s caller's
//! half and `kotton_wire::relay`'s asks, and is what `rule_tests` stands and comes with.

use super::*;
use crate::channel::MAX_MESSAGE;
use crate::admission::{Admission, RuleState, Tier};
use crate::circuit::Circuits;
use crate::server::{build_router, AppState};
use crate::store::RendezvousStore;
use ed25519_dalek::{Signer as _, SigningKey};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use kotton_handshake::relay::{Caller, CallerChannel};
use kotton_wire::relay::{stand_tag_input, KIND_CARRY, KIND_NOT_KNOWN, KIND_OPEN};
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
        for_strangers: false,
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
    /// The next circuit's value sent on the standing channel; `None` where it ended.
    pub(crate) async fn value(&mut self) -> Option<[u8; 32]> {
        let body = self.conn.read_frame().await?;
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

async fn serve_under(rule: RuleState) -> (String, Arc<AppState>) {
    let state = Arc::new(AppState {
        store: RendezvousStore::new(),
        ttl_secs: 60,
        require_lookup_auth: true,
        admission: Admission::in_memory(&"ab".repeat(32), rule),
        circuits: Circuits::new(),
        identity: crate::identity::RelayKey::in_memory(),
        advertise: String::new(),
        clock: Default::default(),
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

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn did_of(sk: &SigningKey) -> String {
    let mut prefixed = vec![0xed_u8, 0x01];
    prefixed.extend_from_slice(sk.verifying_key().as_bytes());
    format!("did:key:z{}", bs58::encode(&prefixed).into_string())
}

fn open_header(sk: &SigningKey) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let did = did_of(sk);
    let ts = crate::auth::Clock::default().now();
    let sig = URL_SAFE_NO_PAD.encode(sk.sign(format!("{did}\n{ts}").as_bytes()).to_bytes());
    format!("Ed25519 fingerprint={did} ts={ts} sig={sig}")
}

/// An open to `target`, by its header, as `sk`.
pub(crate) async fn open_to(addr: &str, sk: &SigningKey, target: &SigningKey) -> Result<TWs, u16> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{addr}/relay/open?to={}", did_of(target))
        .into_client_request()
        .unwrap();
    req.headers_mut().insert("Authorization", open_header(sk).parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("the open failed for a reason that is not a refusal: {e}"),
    }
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
                return (read, rc.take_fresh().is_none(), near);
            }
            let read = take_ask(&mut far, &mut rc, Duration::from_millis(200)).await;
            (read, rc.take_fresh().is_none(), near)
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
        ("an open, not yet made in the channel", vec![KIND_OPEN; 40]),
        ("an ask to be carried, not yet built", vec![KIND_CARRY; 40]),
        ("a stand out of its one form", bad_stand),
        ("a stand signed over another channel", stand_by(&[0; 32], &holder, None).encode().unwrap().to_vec()),
        ("a coming no value was drawn for", Come { value: [0xc1; 32] }.encode().to_vec()),
    ] {
        let (mut conn, mut ch) = channel(&addr).await;
        assert_eq!(ask(&mut conn, &mut ch, &ask_bytes).await, Some(Answer::NotAdmitted), "{what}");
        assert_eq!(conn.rest(Duration::from_secs(5)).await, Some(Vec::new()), "{what}: then closed");
    }
}

/// A holder stands, an open is made to its label, the holder is sent the circuit's value on
/// its channel and comes with it on a new one, and the two legs carry bytes each way.
#[tokio::test]
async fn a_holder_stands_and_comes_and_the_circuit_carries_bytes_each_way() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let (target, opener) = (key(0x66), key(0x67));
    let mut holder = stand(&addr, &target, None).await.expect("the holder stands");
    assert_eq!(state.circuits.holders_of(&target.verifying_key().to_bytes()), 1);

    let mut open = open_to(&addr, &opener, &target).await.expect("the open");
    let value = holder.value().await.expect("a value on the standing channel");
    let mut came = come(&addr, value).await.expect("the holder comes");

    open.send(TMessage::Binary(b"hello".to_vec())).await.unwrap();
    assert_eq!(came.read_exact(5).await.unwrap(), b"hello");
    came.send(b"world").await;
    let mut got = Vec::new();
    while got.len() < 5 {
        match open.next().await {
            Some(Ok(TMessage::Binary(b))) => got.extend(b),
            other => panic!("expected bytes, got {other:?}"),
        }
    }
    assert_eq!(got, b"world");
    assert_eq!(state.circuits.bridged_count(), 1);

    // The value was good for one coming.
    assert_eq!(come(&addr, value).await.err(), Some(Some(Answer::NotAdmitted)));
}

#[tokio::test]
async fn an_open_to_a_label_nobody_stands_at_is_refused() {
    let (addr, _) = serve(AdmissionRule::Anyone).await;
    assert_eq!(open_to(&addr, &key(0x67), &key(0x66)).await.err(), Some(404));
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
    let mut open = open_to(&addr, &opener, &target).await.expect("the open");
    let value = holder.value().await.unwrap();
    let mut came = come(&addr, value).await.expect("the holder comes");
    let largest: Vec<u8> = (0..MAX_MESSAGE).map(|i| i as u8).collect();
    came.send(&largest).await;
    let mut got = Vec::new();
    while got.len() < largest.len() {
        match open.next().await {
            Some(Ok(TMessage::Binary(b))) => got.extend(b),
            other => panic!("expected bytes, got {other:?}"),
        }
    }
    assert_eq!(got, largest, "the largest message a coming's circuit is written in passes whole");
}

/// A stand asks for at most the places the relay gives one reservation, and a stand for a door
/// for strangers is not admitted until that door is built.
#[tokio::test]
async fn a_stand_past_the_relays_places_or_for_strangers_is_not_admitted() {
    let (addr, state) = serve(AdmissionRule::Anyone).await;
    let holder = key(0x66);
    let mut held = Vec::new();
    for (what, places, for_strangers, answer) in [
        ("the relay's places", crate::circuit::MAX_PLACES, false, Answer::Stands),
        ("one place more", crate::circuit::MAX_PLACES + 1, false, Answer::NotAdmitted),
        ("a door for strangers", 1, true, Answer::NotAdmitted),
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
    assert_eq!(state.circuits.reservation_count(), 1, "only the stand within the places stands");
}

/// The relay's clock a day ahead and a day behind: a header request is refused, which shows the
/// clock moved, and a stand is admitted, and so is one carrying a tag under a narrowed rule. A
/// stand reads no clock.
#[tokio::test]
async fn a_relay_whose_clock_is_a_day_off_admits_a_stand() {
    let mine = [0x77; 32];
    let (addr, state) = serve_under(RuleState {
        rule: AdmissionRule::OnlyMyDevices,
        mine: Tier {
            epoch: 1,
            current: Some(mine),
            previous: None,
        },
        ..RuleState::default()
    })
    .await;
    for skew in [86_400, -86_400] {
        state.clock.set_skew(skew);
        let (status, _) =
            crate::rule_tests::http(&addr, "GET", "/lookup/x", Some(&open_header(&key(0x67))), b"").await;
        assert_eq!(status, 401, "{skew}: a header stamped by the machine's clock is refused");
        let tagged = key(if skew > 0 { 0x68 } else { 0x69 });
        assert!(stand(&addr, &tagged, Some(&mine)).await.is_ok(), "{skew}: a stand with a tag is admitted");
        assert_eq!(
            stand(&addr, &key(0x6a), None).await.err(),
            Some(Some(Answer::NotAdmitted)),
            "{skew}: the rule still reads the tag"
        );
    }
    let (anyone, anyone_state) = serve(AdmissionRule::Anyone).await;
    for skew in [86_400, -86_400] {
        anyone_state.clock.set_skew(skew);
        assert!(stand(&anyone, &key(0x6b), None).await.is_ok(), "{skew}: a stand is admitted");
    }
}
