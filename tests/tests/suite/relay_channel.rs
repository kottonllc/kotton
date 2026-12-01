// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's channel, through a **real** `kotton-relay` process (kotton-protocol's *A device
//! connects to the relay it stands at, and to nothing else beyond its own network*: "A relay
//! answers every ask under its key" and "A reservation is made in the channel, and a holder
//! comes in one").
//!
//! A holder stands at a door in a channel on the relay's one route, is sent one sealed frame
//! for each open to that door, and comes to each circuit on a new channel whose one ask is the
//! circuit's value. Where a case reads what crossed, every connection passes through a tap that
//! keeps each byte both ways, and the WebSocket frames are read back out of it. The holder here
//! is written from `kotton_handshake::relay`'s caller's half and `kotton_wire::relay`'s asks, so
//! a case can send what a device never would; the device's own half is `kotton_net`'s
//! `relay_channel`, which `RelayClient` stands with.
//!
//! # Running
//!
//! ```sh
//! KOTTON_PAIR_LOCAL_ONLY=1 cargo test -p kotton-integration-tests --test suite -- relay_channel::
//! ```
//!
//! Starts a `kotton-relay` of its own (`common::relay::spawn`, which asks `common::bins` for the
//! built binary and fails naming it when it is not).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use kotton_crypto::DidKeyMethod;
use kotton_handshake::relay::{Caller, CallerChannel, SECOND_LEN};
use kotton_net::rendezvous::AdmissionKey;
use kotton_net::transport::relayed::WsByteStream;
use kotton_net::transport::relay_channel::open_ask;
use kotton_net::transport::RelayClient;
use kotton_wire::handshake::TAG_LEN;
use kotton_wire::relay::{
    open_signing_input, stand_signing_input, Answer, Come, Coming, Open, OpenAsk, Stand, COME_LEN, COMING_LEN,
    KIND_NOT_KNOWN, OPEN_ASK_LEN, STAND_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

type Bytes = WsByteStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>;

fn random_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

fn did_of(k: &SigningKey) -> String {
    DidKeyMethod::from_public_key_bytes(&k.verifying_key().to_bytes()).unwrap().to_string()
}

fn montgomery(k: &SigningKey) -> [u8; 32] {
    kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(k)).to_bytes()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ── A holder written here ─────────────────────────────────────────────────────

/// A connection to the relay's route, as bytes.
async fn route(addr: &str) -> Bytes {
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/relay"))
        .await
        .expect("the route upgrades for anyone");
    WsByteStream::new(ws)
}

async fn frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

/// Everything the relay writes until it ends the connection, within `wait`; `None` where it
/// had not ended it by then.
async fn rest(s: &mut Bytes, wait: Duration) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    tokio::time::timeout(wait, s.read_to_end(&mut all)).await.ok()?.ok()?;
    Some(all)
}

/// A channel opened on the route at `addr`, holding no key for the relay.
async fn channel(addr: &str) -> (Bytes, CallerChannel) {
    let mut s = route(addr).await;
    let (caller, opening) = Caller::open(None).unwrap();
    s.write_all(&opening).await.unwrap();
    s.flush().await.unwrap();
    let second = frame(&mut s).await.expect("the second message");
    (s, caller.read_second(&second).expect("the channel"))
}

async fn send_ask(s: &mut Bytes, ch: &mut CallerChannel, ask: &[u8]) {
    s.write_all(&ch.channel().seal(ask).unwrap()).await.unwrap();
    s.flush().await.unwrap();
}

async fn answer(s: &mut Bytes, ch: &mut CallerChannel) -> Option<Answer> {
    let body = frame(s).await?;
    Answer::decode(&ch.channel().open(&body).ok()?).ok()
}

/// A stand by `sk` over `hash`, with a tag under `key` where given.
fn stand_by(hash: &[u8; 32], sk: &SigningKey, key: Option<&AdmissionKey>) -> Stand {
    let label = sk.verifying_key().to_bytes();
    Stand {
        label,
        for_strangers: kotton_wire::relay::Strangers::No,
        places: 16,
        signature: sk.sign(&stand_signing_input(hash, &label)).to_bytes(),
        tag: key.map(|k| k.stand_tag(hash, &label)),
    }
}

struct Holder {
    s: Bytes,
    ch: CallerChannel,
}

impl Holder {
    async fn value(&mut self) -> Option<[u8; 32]> {
        // Bounded, so a case whose open was not admitted fails rather than waits forever.
        let body = tokio::time::timeout(Duration::from_secs(25), frame(&mut self.s)).await.ok()??;
        assert_eq!(body.len(), COMING_LEN + TAG_LEN, "one sealed frame: the value and its tag");
        let plain = self.ch.channel().open(&body).ok()?;
        Coming::decode(&plain).ok().map(|c| c.value)
    }
}

async fn stand(addr: &str, sk: &SigningKey) -> Holder {
    let (mut s, mut ch) = channel(addr).await;
    let stand = stand_by(ch.hash(), sk, None);
    send_ask(&mut s, &mut ch, &stand.encode().unwrap()).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands), "the holder stands");
    Holder { s, ch }
}

async fn come(addr: &str, value: [u8; 32]) -> (Bytes, Option<Answer>) {
    let (mut s, mut ch) = channel(addr).await;
    send_ask(&mut s, &mut ch, &Come { value }.encode()).await;
    let a = answer(&mut s, &mut ch).await;
    (s, a)
}

/// An open to `target` in a channel, as a stranger, made at the device's one site
/// (`relay_channel::open_ask`): the connection and its channel, the ask sent. The relay answers
/// once the door's holder has come, so the answer is read with [`answer`] after it has.
async fn open_to(addr: &str, target: &SigningKey) -> (Bytes, CallerChannel) {
    let (mut s, mut ch) = channel(addr).await;
    let ask = open_ask(&ch, &target.verifying_key().to_bytes(), &random_key(), None).unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    (s, ch)
}

/// An open to `target`, and its holder's coming: the open's connection once both are answered
/// joined, and the coming's.
async fn joined(addr: &str, holder: &mut Holder, target: &SigningKey) -> (Bytes, Bytes) {
    let (mut s, mut ch) = open_to(addr, target).await;
    let value = holder.value().await.expect("one frame for the open");
    let (came, a) = come(addr, value).await;
    assert_eq!(a, Some(Answer::Joined), "the coming joins");
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Joined), "the open joins");
    (s, came)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// An operator's request, `ReadRule`, stamped `ts` by the machine's clock under a key that is no
/// operator of the relay: the status. The operator's door is the relay's one route that reads a
/// time, so this is the control that a clock a day off is a clock the relay refuses (401); in
/// step, the request is read on and refused as no operator's (403). It is no ask, and nothing in
/// the channel reads it.
async fn an_operators_request_at(addr: &str, ts: i64) -> u16 {
    let k = random_key();
    let key: String = k.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let body = serde_json::to_vec(&kotton_wire::rendezvous::RelayOperatorRequest::ReadRule).unwrap();
    let sig = URL_SAFE_NO_PAD.encode(k.sign(&kotton_wire::rendezvous::operator_signing_input(&key, ts, &body)).to_bytes());
    reqwest::Client::new()
        .post(format!("http://{addr}/operator"))
        .header("Authorization", format!("KottonOperator key={key} ts={ts} sig={sig}"))
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .expect("the relay answers")
        .status()
        .as_u16()
}

// ── The tap ───────────────────────────────────────────────────────────────────

#[derive(Default, Clone)]
struct Leg {
    up: Vec<u8>,
    down: Vec<u8>,
}

type Legs = Arc<Mutex<Vec<Arc<Mutex<Leg>>>>>;

/// A listener that forwards every connection to `relay_addr` and keeps what crossed.
async fn tap(relay_addr: &str) -> (String, Legs) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let legs: Legs = Arc::default();
    let all = Arc::clone(&legs);
    let relay_addr = relay_addr.to_string();
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let Ok(far) = tokio::net::TcpStream::connect(&relay_addr).await else { continue };
            let leg = Arc::new(Mutex::new(Leg::default()));
            all.lock().unwrap().push(Arc::clone(&leg));
            let (mut near_r, mut near_w) = near.into_split();
            let (mut far_r, mut far_w) = far.into_split();
            let up = Arc::clone(&leg);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = near_r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    up.lock().unwrap().up.extend_from_slice(&buf[..n]);
                    if far_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = far_w.shutdown().await;
            });
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = far_r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    leg.lock().unwrap().down.extend_from_slice(&buf[..n]);
                    if near_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = near_w.shutdown().await;
            });
        }
    });
    (addr, legs)
}

/// One direction of a WebSocket connection: the HTTP head, and the binary payloads in order,
/// unmasked.
struct Read {
    head: Vec<u8>,
    binary: Vec<u8>,
}

fn read_ws(raw: &[u8]) -> Read {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).unwrap_or(raw.len());
    let (head, mut rest) = raw.split_at(end);
    let mut out = Read { head: head.to_vec(), binary: Vec::new() };
    while rest.len() >= 2 {
        let opcode = rest[0] & 0x0f;
        let masked = rest[1] & 0x80 != 0;
        let (len, mut at) = match rest[1] & 0x7f {
            126 if rest.len() >= 4 => (usize::from(u16::from_be_bytes([rest[2], rest[3]])), 4),
            127 if rest.len() >= 10 => (usize::try_from(u64::from_be_bytes(rest[2..10].try_into().unwrap())).unwrap(), 10),
            n if n < 126 => (usize::from(n), 2),
            _ => break,
        };
        let mask = if masked {
            if rest.len() < at + 4 {
                break;
            }
            let m = [rest[at], rest[at + 1], rest[at + 2], rest[at + 3]];
            at += 4;
            Some(m)
        } else {
            None
        };
        if rest.len() < at + len {
            break;
        }
        let mut payload = rest[at..at + len].to_vec();
        if let Some(m) = mask {
            payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= m[i % 4]);
        }
        if matches!(opcode, 0 | 2) {
            out.binary.extend_from_slice(&payload);
        }
        rest = &rest[at + len..];
    }
    out
}

/// The legs on the relay's channel route, each way, as read.
fn channel_legs(legs: &Legs) -> Vec<(Read, Read)> {
    legs.lock()
        .unwrap()
        .iter()
        .map(|l| l.lock().unwrap().clone())
        .filter(|l| l.up.starts_with(b"GET /relay "))
        .map(|l| (read_ws(&l.up), read_ws(&l.down)))
        .collect()
}

/// The frames in `stream` behind their two-byte lengths, from `at`; `None` unless it is those
/// frames and nothing else.
fn frames(mut stream: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !stream.is_empty() {
        let len = usize::from(u16::from_be_bytes([*stream.first()?, *stream.get(1)?]));
        out.push(stream.get(2..2 + len)?);
        stream = &stream[2 + len..];
    }
    Some(out)
}

// ── The cases ─────────────────────────────────────────────────────────────────

/// A device's reservation is made in the relay's channel, by `RelayClient` as a device and a
/// vault make it: one ask that names one label, on a route whose request carries no header of
/// the device's. An open reaches that label and no other.
#[tokio::test]
async fn a_reservation_is_made_in_the_channel_and_names_one_label() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (tap_addr, legs) = tap(&relay_addr).await;
    let label = random_key();
    let key = crate::common::relay::key_in_its_line(&relay_addr).await;
    let client = RelayClient::new(&format!("http://{tap_addr}"), label.clone()).holding(Some(key));
    let reservation = client.reserve().await.expect("the device stands, holding the relay's key");
    assert_eq!(crate::common::relay::reservations(&relay_addr).await, 1);

    let legs_now = channel_legs(&legs);
    assert_eq!(legs_now.len(), 1, "one channel, on the relay's one route");
    let (up, down) = &legs_now[0];
    let head = String::from_utf8_lossy(&up.head).to_lowercase();
    assert!(!head.contains("authorization"), "the route's request carries no header of the device's");
    assert!(!head.contains(&did_of(&label).to_lowercase()));
    let sent = frames(&up.binary[1..]).expect("a version byte, then frames");
    assert_eq!(sent.len(), 2, "the first message and one ask");
    assert_eq!(sent[1].len(), STAND_LEN + TAG_LEN, "one stand, sealed: one label's place");
    let got = frames(&down.binary).expect("frames");
    assert_eq!((got[0].len(), got[1].len()), (SECOND_LEN, 1 + TAG_LEN), "the second message and one answer");

    // An open reaches the label it names; one to another label finds nobody.
    let _open = open_to(&tap_addr, &label).await;
    let (mut s, mut ch) = open_to(&tap_addr, &random_key()).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::NobodyHolds));
    // Held by another holder under another label is another reservation, not this one's.
    let other = stand(&relay_addr, &random_key()).await;
    assert_eq!(crate::common::relay::reservations(&relay_addr).await, 2);
    drop((other, reservation));
}

/// The ask to stand has no field for a time: its length is its kind, the label, the strangers'
/// byte, the places, the signature and the tag's place, and nothing else. A device whose clock
/// is a day apart from the relay's stands, beside a control that an operator's request stamped a
/// day off is refused. The relay's own clock, moved a day ahead and a day behind, is held by the relay's
/// own test, `channel::tests::a_relay_whose_clock_is_a_day_off_admits_a_stand`: this suite
/// runs the built relay and cannot move its clock.
#[tokio::test]
async fn a_relay_whose_clock_is_a_day_off_admits_a_reservation() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let label = random_key();
    let _holder = stand(&relay_addr, &label).await;
    assert_eq!(an_operators_request_at(&relay_addr, now()).await, 403, "in step, the request is read on");
    for skew in [-86_400, 86_400] {
        assert_eq!(
            an_operators_request_at(&relay_addr, now() + skew).await,
            401,
            "the control: a request a day off the relay's clock is refused"
        );
        let other = random_key();
        let (mut s, mut ch) = channel(&relay_addr).await;
        let ask = stand_by(&{ *ch.hash() }, &other, None).encode().unwrap();
        send_ask(&mut s, &mut ch, &ask).await;
        assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands), "a stand {skew} seconds off is admitted");
    }
    // And the ask to stand has no field for a time: its kind, the label, strangers, places, the
    // signature, and the tag's place, and nothing else.
    assert_eq!(STAND_LEN, 1 + 32 + 1 + 2 + 64 + 1 + 32);
}

/// Three opens to one door: the holder is sent three sealed frames on the channel it stands
/// on, each a value of its own, and comes to each on a new connection in a new channel, and
/// each circuit carries bytes.
#[tokio::test]
async fn a_holder_is_sent_one_sealed_frame_for_each_open_and_comes_on_a_new_channel() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (tap_addr, legs) = tap(&relay_addr).await;
    let label = random_key();
    let mut holder = stand(&tap_addr, &label).await;
    let mut opens = Vec::new();
    let mut values = Vec::new();
    for _ in 0..3 {
        opens.push(open_to(&tap_addr, &label).await);
        values.push(holder.value().await.expect("one frame for the open"));
    }
    assert_eq!(values.iter().collect::<std::collections::HashSet<_>>().len(), 3, "a value for each");
    for (i, value) in values.into_iter().enumerate() {
        let (mut came, a) = come(&tap_addr, value).await;
        assert_eq!(a, Some(Answer::Joined));
        let (open, ch) = &mut opens[i];
        assert_eq!(answer(open, ch).await, Some(Answer::Joined), "the open is answered joined");
        let msg = format!("circuit {i}");
        open.write_all(msg.as_bytes()).await.unwrap();
        open.flush().await.unwrap();
        let mut got = vec![0u8; msg.len()];
        came.read_exact(&mut got).await.unwrap();
        assert_eq!(got, msg.as_bytes(), "the circuit carries the open's bytes to the holder");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let channels = channel_legs(&legs);
    assert_eq!(channels.len(), 7, "the standing channel, three opens and three comings, each its own connection");
    let (_, standing_down) = &channels[0];
    let got = frames(&standing_down.binary).expect("frames");
    assert_eq!(got.len(), 2 + 3, "the second message, the answer, and one frame for each open");
    assert!(got[2..].iter().all(|f| f.len() == COMING_LEN + TAG_LEN));
    let comings: Vec<_> = channels[1..].iter().filter(|(up, _)| up.binary.len() >= 1 + 2 + 32 + 2 + COME_LEN + TAG_LEN && frames(&up.binary[1..1 + 2 + 32 + 2 + COME_LEN + TAG_LEN]).is_some_and(|f| f.len() == 2 && f[1].len() == COME_LEN + TAG_LEN)).collect();
    assert_eq!(comings.len(), 3, "three comings");
    for (up, _) in comings {
        let sent = frames(&up.binary[1..1 + 2 + 32 + 2 + COME_LEN + TAG_LEN]).expect("frames");
        assert_eq!(sent[1].len(), COME_LEN + TAG_LEN, "a coming's one ask is the value and nothing more");
    }
}

/// A value is good for one coming and for 20 seconds, and it went to the holder of that door
/// and to no other connection: not to another holder, not to the open, and not in the clear.
#[tokio::test]
async fn a_circuits_value_is_good_for_one_coming_and_for_20_seconds() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (tap_addr, legs) = tap(&relay_addr).await;
    let (label, elsewhere) = (random_key(), random_key());
    let mut holder = stand(&tap_addr, &label).await;
    let mut bystander = stand(&tap_addr, &elsewhere).await;

    let (_open, value) = {
        let open = open_to(&tap_addr, &label).await;
        (open, holder.value().await.unwrap())
    };
    let (_came, a) = come(&tap_addr, value).await;
    assert_eq!(a, Some(Answer::Joined), "the first coming joins");
    let (_again, a) = come(&tap_addr, value).await;
    assert_eq!(a, Some(Answer::NotAdmitted), "a second coming with the same value is not admitted");

    let _late = open_to(&tap_addr, &label).await;
    let late = holder.value().await.unwrap();
    tokio::time::sleep(Duration::from_secs(21)).await;
    let (_s, a) = come(&tap_addr, late).await;
    assert_eq!(a, Some(Answer::NotAdmitted), "a value past its 20 seconds is not admitted");

    assert!(
        tokio::time::timeout(Duration::from_millis(300), bystander.value()).await.is_err(),
        "another holder was sent a value"
    );
    for l in legs.lock().unwrap().iter() {
        let l = l.lock().unwrap();
        for raw in [&l.up, &l.down] {
            let read = read_ws(raw);
            for v in [value, late] {
                assert!(!contains(raw, &v) && !contains(&read.binary, &v), "a value crossed in the clear");
            }
        }
    }
}

/// A channel carries one ask and one answer: a second ask, sent behind the first, is not read
/// as one, whether the first was a stand or an ask the relay answers and closes on.
#[tokio::test]
async fn a_channel_carries_one_ask_and_one_answer() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let label = random_key();

    // A stand, and behind it a second stand: one answer, and the relay ends the reservation.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let first = stand_by(&{ *ch.hash() }, &label, None).encode().unwrap();
    let first = ch.channel().seal(&first).unwrap();
    let second = stand_by(&{ *ch.hash() }, &random_key(), None).encode().unwrap();
    let second = ch.channel().seal(&second).unwrap();
    s.write_all(&[first, second].concat()).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands));
    assert_eq!(rest(&mut s, Duration::from_secs(5)).await, Some(Vec::new()), "no second answer, and closed");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(crate::common::relay::reservations(&relay_addr).await, 0);

    // An ask of a kind not known, and behind it a stand: one answer, not admitted, then the end.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let first = ch.channel().seal(&[KIND_NOT_KNOWN, 1, 2, 3]).unwrap();
    let second = stand_by(&{ *ch.hash() }, &label, None).encode().unwrap();
    let second = ch.channel().seal(&second).unwrap();
    s.write_all(&[first, second].concat()).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::NotAdmitted));
    assert_eq!(rest(&mut s, Duration::from_secs(5)).await, Some(Vec::new()));
    assert_eq!(crate::common::relay::reservations(&relay_addr).await, 0, "the second ask stood nobody");
}

/// The relay waits 10 seconds from taking a connection for the version byte and the first
/// frame, and 10 more, from its second message, for the ask; then it closes, having written
/// nothing after its second message. The caller here sends its first frame at once, so each
/// wait is 10 seconds from the connection.
#[tokio::test]
async fn a_relay_waits_10_seconds_for_the_first_frame_and_10_more_for_the_ask_and_closes_having_written_nothing_after_its_second_message()
{
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let silent = async {
        let mut s = route(&relay_addr).await;
        let started = Instant::now();
        let written = rest(&mut s, Duration::from_secs(20)).await;
        (written, started.elapsed())
    };
    let version_only = async {
        let mut s = route(&relay_addr).await;
        let started = Instant::now();
        s.write_all(&[1]).await.unwrap();
        s.flush().await.unwrap();
        let written = rest(&mut s, Duration::from_secs(20)).await;
        (written, started.elapsed())
    };
    let no_ask = async {
        let mut s = route(&relay_addr).await;
        let started = Instant::now();
        let (caller, opening) = Caller::open(None).unwrap();
        s.write_all(&opening).await.unwrap();
        s.flush().await.unwrap();
        let second = frame(&mut s).await.expect("the second message");
        let _ = caller.read_second(&second).expect("the channel");
        let written = rest(&mut s, Duration::from_secs(30)).await;
        (written, started.elapsed())
    };
    let ((a, a_took), (b, b_took), (c, c_took)) = tokio::join!(silent, version_only, no_ask);
    for (what, written, took, wait) in [
        ("nothing sent", a, a_took, 10),
        ("a version byte alone", b, b_took, 10),
        ("no ask after the second message", c, c_took, 10),
    ] {
        assert_eq!(written, Some(Vec::new()), "{what}: closed, having written nothing more");
        let wait = Duration::from_secs(wait);
        assert!(took >= wait - Duration::from_millis(500), "{what}: closed at {took:?}, before {wait:?}");
        assert!(took < wait + Duration::from_secs(4), "{what}: held open past {wait:?}: {took:?}");
    }
}

/// After any answer but the one that joins and the one that lets a holder stand, the relay
/// closes: not admitted, for an ask of a kind it does not know, a stand its label did not sign
/// and a coming with no value drawn; and full, for an open past its door's places. After the two
/// that keep it, the connection stays.
#[tokio::test]
async fn after_any_answer_but_one_that_joins_or_lets_a_holder_stand_the_relay_closes() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let label = random_key();

    let unsigned = |hash: &[u8; 32]| {
        let mut s = stand_by(hash, &random_key(), None);
        s.label = random_key().verifying_key().to_bytes();
        s.encode().unwrap().to_vec()
    };
    for (what, expected) in [("a kind not known", Answer::NotAdmitted), ("a stand its label did not sign", Answer::NotAdmitted), ("a coming no value was drawn for", Answer::NotAdmitted)] {
        let (mut s, mut ch) = channel(&relay_addr).await;
        let ask = match what {
            "a kind not known" => vec![KIND_NOT_KNOWN, 0],
            "a stand its label did not sign" => unsigned(ch.hash()),
            _ => Come { value: rand::random() }.encode().to_vec(),
        };
        send_ask(&mut s, &mut ch, &ask).await;
        assert_eq!(answer(&mut s, &mut ch).await, Some(expected), "{what}");
        assert_eq!(rest(&mut s, Duration::from_secs(5)).await, Some(Vec::new()), "{what}: then closed");
    }

    // Full: an open to a door whose one holder has its one place taken.
    let narrow = random_key();
    let (mut ns, mut nch) = channel(&relay_addr).await;
    let one_place = Stand { places: 1, ..stand_by(&{ *nch.hash() }, &narrow, None) }.encode().unwrap();
    send_ask(&mut ns, &mut nch, &one_place).await;
    assert_eq!(answer(&mut ns, &mut nch).await, Some(Answer::Stands));
    let mut narrow_holder = Holder { s: ns, ch: nch };
    let _first = open_to(&relay_addr, &narrow).await;
    // The first open holds the door's one place once its holder is told of it; only then is the
    // second sent, so it is the one past the places.
    narrow_holder.value().await.expect("the holder is told of the first open");
    let (mut s, mut ch) = open_to(&relay_addr, &narrow).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Full), "an open past its door's places");
    assert_eq!(rest(&mut s, Duration::from_secs(5)).await, Some(Vec::new()), "full: then closed");

    // The two answers that keep the connection.
    let mut holder = stand(&relay_addr, &label).await;
    assert!(rest(&mut holder.s, Duration::from_millis(500)).await.is_none(), "a holder that stands is kept");
    let (mut open, mut came) = joined(&relay_addr, &mut holder, &label).await;
    open.write_all(b"kept").await.unwrap();
    open.flush().await.unwrap();
    let mut got = [0u8; 4];
    came.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"kept", "a coming that joined is kept, carrying the circuit");
}

/// A listener on the leg reads, of a reservation, the version byte, two fresh values, lengths
/// and sealed bytes, and no window of the label, in either form or as a `did:key`, of the
/// signature, or of the tag.
#[tokio::test]
async fn nothing_a_listener_reads_of_a_reservation_holds_its_label_signature_or_tag() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (tap_addr, legs) = tap(&relay_addr).await;
    let label = random_key();
    let admission = AdmissionKey::generate();
    let (mut s, mut ch) = channel(&tap_addr).await;
    let stand = stand_by(ch.hash(), &label, Some(&admission));
    send_ask(&mut s, &mut ch, &stand.encode().unwrap()).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let channels = channel_legs(&legs);
    assert_eq!(channels.len(), 1);
    let (up, down) = &channels[0];
    assert_eq!(up.binary[0], kotton_handshake::relay::VERSION, "the version byte");
    let sent = frames(&up.binary[1..]).expect("then frames, only");
    let got = frames(&down.binary).expect("frames, only");
    assert_eq!(sent.iter().map(|f| f.len()).collect::<Vec<_>>(), vec![32, STAND_LEN + TAG_LEN]);
    assert_eq!(got.iter().map(|f| f.len()).collect::<Vec<_>>(), vec![SECOND_LEN, 1 + TAG_LEN]);
    let fresh = (sent[0].to_vec(), got[0][..32].to_vec());
    assert_ne!(fresh.0, fresh.1, "two fresh values");

    let mut saw = Vec::new();
    for l in legs.lock().unwrap().iter() {
        let l = l.lock().unwrap();
        for raw in [&l.up, &l.down] {
            saw.extend_from_slice(raw);
            saw.extend_from_slice(&read_ws(raw).binary);
        }
    }
    let needles: Vec<(&str, Vec<u8>)> = vec![
        ("the label", label.verifying_key().to_bytes().to_vec()),
        ("the label, Montgomery form", montgomery(&label).to_vec()),
        // Past `did:key:`, which names no one.
        ("the label's did:key", did_of(&label).into_bytes()[8..].to_vec()),
        ("the signature", stand.signature.to_vec()),
        ("the tag", stand.tag.unwrap().to_vec()),
    ];
    for (what, needle) in needles {
        // No window of it: not the whole, and not any 8 bytes of it.
        for window in needle.windows(8) {
            assert!(!contains(&saw, window), "a listener read a window of {what}");
        }
    }
}

// ── An open, made in the channel ──────────────────────────────────────────────

/// A relay whose rule is narrowed to the operator's devices, under `mine`.
async fn narrowed(mine: &AdmissionKey) -> (crate::common::relay::Relay, String) {
    let operator = random_key();
    let (relay, addr) = crate::common::relay::spawn_with_operator(&hex::encode(operator.verifying_key().to_bytes())).await;
    let set = kotton_wire::rendezvous::RelayOperatorRequest::SetRule {
        rule: kotton_wire::rendezvous::AdmissionRule::OnlyMyDevices,
        mine: Some(mine.to_text()),
        invited: None,
        opens: None,
    };
    match kotton_net::rendezvous::say_as_operator(&format!("http://{addr}"), crate::common::relay::held_at(&addr).as_ref(), &operator, &set).await {
        Ok(kotton_wire::rendezvous::RelayOperatorResponse::Rule { .. }) => {}
        other => panic!("the rule was not set: {other:?}"),
    }
    (relay, addr)
}

/// A holder that stands at `addr` as `label` with a tag under `key`.
async fn stand_with(addr: &str, label: &SigningKey, key: &AdmissionKey) -> Holder {
    let (mut s, mut ch) = channel(addr).await;
    let ask = stand_by(&{ *ch.hash() }, label, Some(key)).encode().unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands), "the holder stands");
    Holder { s, ch }
}

/// Whether the relay at `addr` admits an open by a caller of its own, with a tag under `key`
/// where given, to a door nobody holds: answered anything but not admitted. Made at the device's
/// one site.
pub(crate) async fn an_open_is_admitted(addr: &str, key: Option<&AdmissionKey>) -> bool {
    let (mut s, mut ch) = channel(addr).await;
    let (door, caller) = (random_key(), random_key());
    let ask = open_ask(&ch, &door.verifying_key().to_bytes(), &caller, key).unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    answer(&mut s, &mut ch).await != Some(Answer::NotAdmitted)
}

/// `open`, sealed to the relay of `ch`, as the ask it is made in.
fn sealed(ch: &CallerChannel, open: &Open) -> Vec<u8> {
    let sealed = kotton_handshake::seal::seal(ch.relay_key(), ch.relay_fresh(), ch.hash(), &open.encode()).unwrap();
    OpenAsk { sealed: sealed.try_into().unwrap() }.encode().to_vec()
}

/// An open whose signature was made over one door's label is refused at another door, even where
/// the open names that other door: not admitted, and that door's holder is told of nothing. The
/// same open, naming the door it was made for, joins.
#[tokio::test]
async fn an_open_made_for_one_door_is_refused_at_another() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (made_for, another, caller) = (random_key(), random_key(), random_key());
    let mut holder_of_another = stand(&relay_addr, &another).await;
    let mut holder = stand(&relay_addr, &made_for).await;
    let (mut s, mut ch) = channel(&relay_addr).await;
    let door = made_for.verifying_key().to_bytes();
    let made = Open {
        door: another.verifying_key().to_bytes(),
        caller: caller.verifying_key().to_bytes(),
        signature: caller.sign(&open_signing_input(ch.hash(), &door)).to_bytes(),
        tag: None,
    };
    let ask = sealed(&ch, &made);
    send_ask(&mut s, &mut ch, &ask).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::NotAdmitted), "made for one door, presented at another");
    assert!(
        tokio::time::timeout(Duration::from_millis(500), holder_of_another.value()).await.is_err(),
        "the other door's holder was told of it"
    );
    // The control: made for that door, at that door, it joins.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let right = Open { door, ..made };
    let right = Open { signature: caller.sign(&open_signing_input(ch.hash(), &door)).to_bytes(), ..right };
    let ask = sealed(&ch, &right);
    send_ask(&mut s, &mut ch, &ask).await;
    let value = holder.value().await.expect("told");
    let (_came, a) = come(&relay_addr, value).await;
    assert_eq!(a, Some(Answer::Joined));
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Joined));
}

/// A tag made for one caller is refused for another at a narrowed relay: the tag is over the
/// channel's hash, the caller's label and the door's, so a second caller signing its own open and
/// presenting the first caller's tag is not admitted. The first caller, with it, is.
#[tokio::test]
async fn a_tag_made_for_one_caller_is_refused_for_another() {
    let mine = AdmissionKey::generate();
    let (_relay, relay_addr) = narrowed(&mine).await;
    let (target, made_for, another) = (random_key(), random_key(), random_key());
    let mut holder = stand_with(&relay_addr, &target, &mine).await;
    let door = target.verifying_key().to_bytes();
    let (mut s, mut ch) = channel(&relay_addr).await;
    let hash = *ch.hash();
    let tag = mine.open_tag(&hash, &made_for.verifying_key().to_bytes(), &door);
    let by_another = Open {
        door,
        caller: another.verifying_key().to_bytes(),
        signature: another.sign(&open_signing_input(&hash, &door)).to_bytes(),
        tag: Some(tag),
    };
    let ask = sealed(&ch, &by_another);
    send_ask(&mut s, &mut ch, &ask).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::NotAdmitted), "another caller with that tag");
    assert!(tokio::time::timeout(Duration::from_millis(500), holder.value()).await.is_err(), "the holder was told");
    // The control: the caller it was made for, in its own channel, made at the device's one site.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let ask = open_ask(&ch, &door, &made_for, Some(&mine)).unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    let value = holder.value().await.expect("the holder is told");
    let (_came, a) = come(&relay_addr, value).await;
    assert_eq!(a, Some(Answer::Joined));
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Joined));
}

/// After the answer that joins, the connection carries the circuit's bytes as they are: a
/// listener on the open's leg reads, after the sealed answer, exactly the bytes the holder wrote,
/// with no frame and no seal of the relay's around them, and the holder reads the open's so.
#[tokio::test]
async fn after_the_answer_that_joins_the_connection_carries_the_circuits_bytes_as_they_are() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (tap_addr, legs) = tap(&relay_addr).await;
    let label = random_key();
    let mut holder = stand(&relay_addr, &label).await;
    let (mut open, mut came) = joined(&tap_addr, &mut holder, &label).await;
    let (down, up) = (b"the holder's own bytes, as written".to_vec(), b"and the opener's".to_vec());
    came.write_all(&down).await.unwrap();
    came.flush().await.unwrap();
    let mut got = vec![0u8; down.len()];
    open.read_exact(&mut got).await.unwrap();
    assert_eq!(got, down);
    open.write_all(&up).await.unwrap();
    open.flush().await.unwrap();
    let mut got = vec![0u8; up.len()];
    came.read_exact(&mut got).await.unwrap();
    assert_eq!(got, up);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The open's leg, as a listener read it: the second message and the sealed answer, then the
    // circuit's bytes as the holder wrote them.
    let channels = channel_legs(&legs);
    let ask_len = u16::try_from(OPEN_ASK_LEN + TAG_LEN).unwrap().to_be_bytes();
    let (open_up, open_down) = channels
        .iter()
        .find(|(up, _)| up.binary.get(1 + 2 + 32..1 + 2 + 32 + 2) == Some(&ask_len[..]))
        .expect("the open's leg");
    let head = 2 + SECOND_LEN + 2 + 1 + TAG_LEN;
    assert_eq!(&open_down.binary[head..], &down[..], "after the answer, the holder's bytes as they are");
    let asked = 1 + 2 + 32 + 2 + OPEN_ASK_LEN + TAG_LEN;
    assert_eq!(&open_up.binary[asked..], &up[..], "after the ask, the opener's bytes as they are");
}

// ── An operator's requests to many relays ─────────────────────────────────────

/// **An operator's request times are kept for each relay**: a process that says more than thirty
/// requests, as their operator, to several relays inside a few seconds has each taken. Every
/// request is a set, which a relay takes only within thirty seconds of its clock and only newer
/// than the last set it took; four relays are each said twelve, in turn, so a sequence kept for
/// the process would sign the last of them more than thirty seconds ahead of every relay's clock.
#[tokio::test]
async fn more_than_thirty_operator_requests_across_several_relays_are_each_taken() {
    const RELAYS: usize = 4;
    const EACH: usize = 12;
    let operator = random_key();
    let operator_hex = hex::encode(operator.verifying_key().to_bytes());
    let mut relays = Vec::new();
    for _ in 0..RELAYS {
        relays.push(crate::common::relay::spawn_with_operator(&operator_hex).await);
    }
    let set = kotton_wire::rendezvous::RelayOperatorRequest::SetRule {
        rule: kotton_wire::rendezvous::AdmissionRule::Anyone,
        mine: None,
        invited: None,
        opens: None,
    };
    let started = Instant::now();
    for round in 0..EACH {
        for (n, (_relay, addr)) in relays.iter().enumerate() {
            let said = kotton_net::rendezvous::say_as_operator(
                &format!("http://{addr}"),
                crate::common::relay::held_at(addr).as_ref(),
                &operator,
                &set,
            )
            .await;
            assert!(
                matches!(said, Ok(kotton_wire::rendezvous::RelayOperatorResponse::Rule { .. })),
                "request {} of {} (relay {n}, its request {round}) was not taken: {said:?}",
                round * RELAYS + n + 1,
                RELAYS * EACH,
            );
        }
    }
    // Inside a few seconds: well under the forty-eight less thirty a process-wide sequence
    // would need for the clock to keep up with it.
    let took = started.elapsed();
    assert!(took < Duration::from_secs(15), "the requests took {took:?}, too long to say anything of the sequence");
}
