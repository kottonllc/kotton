// SPDX-License-Identifier: AGPL-3.0-or-later
//! The seal of an open, at the one relay that admits it, through a **real** `kotton-relay`
//! process (kotton-protocol's *A device connects to the relay it stands at, and to nothing else
//! beyond its own network*: "An open is sealed to the relay that admits it" and "An open is good
//! for one channel").
//!
//! These are the cases one relay holds. An open is made at the device's one site,
//! `kotton_net`'s `relay_channel::open_ask`, which seals it; a case reads the ask as the relay
//! opens it in its channel, before the seal, and then gives it to the relay. The cases that need
//! a relay that carries, and two relays, are built with the carry.
//!
//! # Running
//!
//! ```sh
//! KOTTON_PAIR_LOCAL_ONLY=1 cargo test -p kotton-integration-tests --test suite -- relay_carry::
//! ```

use std::time::Duration;

use ed25519_dalek::SigningKey;
use kotton_handshake::relay::{Caller, CallerChannel};
use kotton_net::transport::relay_channel::open_ask;
use kotton_net::transport::relayed::WsByteStream;
use kotton_wire::relay::{Answer, Come, Coming, Stand, KIND_OPEN, OPEN_ASK_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

type Bytes = WsByteStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>;

fn random_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

async fn frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn channel(addr: &str) -> (Bytes, CallerChannel) {
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/relay")).await.expect("the route");
    let mut s = WsByteStream::new(ws);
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

/// Everything the relay writes until it ends the connection, within `wait`.
async fn rest(s: &mut Bytes, wait: Duration) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    tokio::time::timeout(wait, s.read_to_end(&mut all)).await.ok()?.ok()?;
    Some(all)
}

/// A holder standing at `addr` as `label`.
async fn stand(addr: &str, label: &SigningKey) -> (Bytes, CallerChannel) {
    use ed25519_dalek::Signer as _;
    let (mut s, mut ch) = channel(addr).await;
    let l = label.verifying_key().to_bytes();
    let ask = Stand {
        label: l,
        for_strangers: kotton_wire::relay::Strangers::No,
        places: 16,
        signature: label.sign(&kotton_wire::relay::stand_signing_input(ch.hash(), &l)).to_bytes(),
        tag: None,
    }
    .encode()
    .unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands));
    (s, ch)
}

async fn value(holder: &mut (Bytes, CallerChannel)) -> Option<[u8; 32]> {
    // Bounded, so a case whose open was not admitted fails rather than waits forever.
    let body = tokio::time::timeout(Duration::from_secs(10), frame(&mut holder.0)).await.ok()??;
    Coming::decode(&holder.1.channel().open(&body).ok()?).ok().map(|c| c.value)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A sealed open is good for one channel. The ask the device makes, as the relay it stands at
/// opens it in its channel, holds no window of the door's label or of the caller's label in
/// either form: they are inside the seal. That ask, given in its own channel,
/// is admitted and joins; the same bytes given again in a second channel are refused, not
/// admitted, and the door's holder is told of nothing more.
#[tokio::test]
async fn a_sealed_open_is_good_for_one_channel() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (door, caller) = (random_key(), random_key());
    let door_label = door.verifying_key().to_bytes();
    let mut holder = stand(&relay_addr, &door).await;

    let (mut s, mut ch) = channel(&relay_addr).await;
    let ask = open_ask(&ch, &door_label, &caller, None).expect("the device makes its open");
    // The plaintext the relay opens in its channel: the kind, and the seal's message.
    assert_eq!(ask.len(), OPEN_ASK_LEN);
    assert_eq!(ask[0], KIND_OPEN);
    let caller_mont =
        kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&caller)).to_bytes();
    for (what, needle) in [
        ("the door's label", door_label.to_vec()),
        ("the caller's label", caller.verifying_key().to_bytes().to_vec()),
        ("the caller's label, Montgomery form", caller_mont.to_vec()),
    ] {
        for window in needle.windows(8) {
            assert!(!contains(&ask, window), "the relay read a window of {what} in its channel");
        }
    }

    send_ask(&mut s, &mut ch, &ask).await;
    let v = value(&mut holder).await.expect("the open was admitted: its holder is told");
    let (mut c, mut cch) = channel(&relay_addr).await;
    send_ask(&mut c, &mut cch, &Come { value: v }.encode()).await;
    assert_eq!(answer(&mut c, &mut cch).await, Some(Answer::Joined));
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Joined), "the open joins in its own channel");

    let (mut again, mut ach) = channel(&relay_addr).await;
    send_ask(&mut again, &mut ach, &ask).await;
    assert_eq!(answer(&mut again, &mut ach).await, Some(Answer::NotAdmitted), "the same seal in another channel");
    assert_eq!(rest(&mut again, Duration::from_secs(5)).await, Some(Vec::new()), "then closed");
    assert!(
        tokio::time::timeout(Duration::from_millis(500), value(&mut holder)).await.is_err(),
        "the holder was told of the replay"
    );
}

/// The relay keeps the private half of its fresh value for one channel until it has read that
/// channel's one ask, or its wait for the ask has run out, and no longer. Read from outside: an
/// open sealed to a channel's fresh value is answered in that channel when it is the ask; sent
/// after the ask's wait has run out, it is answered nothing at all, since the connection was
/// closed having been written nothing; and after another ask has been read, no second ask is
/// read, so no open made to that value is opened. That the value itself is taken and dropped on
/// every ask and when the wait runs out is held in-process by the relay's own
/// `channel::tests::the_route_takes_and_drops_the_kept_fresh_value_on_any_ask_and_when_its_wait_runs_out`.
#[tokio::test]
async fn the_relay_drops_its_fresh_value_when_the_ask_is_read_or_its_wait_runs_out() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (door, caller) = (random_key(), random_key());
    let door_label = door.verifying_key().to_bytes();
    let mut holder = stand(&relay_addr, &door).await;

    // The wait runs out: the open made to that channel is answered nothing.
    let (mut late, mut lch) = channel(&relay_addr).await;
    let ask = open_ask(&lch, &door_label, &caller, None).unwrap();
    tokio::time::sleep(Duration::from_secs(11)).await;
    let frame_bytes = lch.channel().seal(&ask).unwrap();
    let _ = late.write_all(&frame_bytes).await;
    let _ = late.flush().await;
    assert_eq!(rest(&mut late, Duration::from_secs(5)).await, Some(Vec::new()), "nothing is written after the wait");
    assert!(tokio::time::timeout(Duration::from_millis(300), value(&mut holder)).await.is_err());

    // Another ask is read first: the open behind it, made to the same value, is never read.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let open = open_ask(&ch, &door_label, &caller, None).unwrap();
    let first = ch.channel().seal(&[kotton_wire::relay::KIND_NOT_KNOWN, 0]).unwrap();
    let behind = ch.channel().seal(&open).unwrap();
    s.write_all(&[first, behind].concat()).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::NotAdmitted));
    assert_eq!(rest(&mut s, Duration::from_secs(5)).await, Some(Vec::new()), "one answer, then closed");
    assert!(tokio::time::timeout(Duration::from_millis(300), value(&mut holder)).await.is_err());

    // The control: the open as the channel's ask is admitted.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let open = open_ask(&ch, &door_label, &caller, None).unwrap();
    send_ask(&mut s, &mut ch, &open).await;
    assert!(value(&mut holder).await.is_some(), "the open as the ask is admitted");
}
