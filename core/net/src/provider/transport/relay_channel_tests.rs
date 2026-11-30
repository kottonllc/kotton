// SPDX-License-Identifier: AGPL-3.0-or-later
//! The device's half of a relay's channel, against relays written here over pipes: what it
//! makes of a version's answer, of a second message cut short, of another key, and of the
//! asks' answers.

use super::*;
use kotton_handshake::relay::RelayChannel;
use kotton_wire::relay::{KIND_COME, KIND_STAND};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::DuplexStream;
use x25519_dalek::StaticSecret;

fn relay_key(n: u8) -> (SigningKey, StaticSecret, PublicKey) {
    let ed = SigningKey::from_bytes(&[n; 32]);
    let x = kotton_crypto::x25519::ed25519_priv_to_x25519(&ed);
    let public = PublicKey::from(&x);
    (ed, x, public)
}

/// A relay written here: what it does with each connection, given the connection's index.
type Behaviour = Arc<dyn Fn(usize, DuplexStream) -> tokio::task::JoinHandle<()> + Send + Sync>;

/// Connections to a relay that does what `behaviour` says, counting them.
fn connections(behaviour: Behaviour) -> (impl FnMut() -> std::future::Ready<Result<DuplexStream, TransportError>>, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let made = Arc::clone(&count);
    let connect = move || {
        let (near, far) = tokio::io::duplex(4096);
        let i = made.fetch_add(1, Ordering::SeqCst);
        behaviour(i, far);
        std::future::ready(Ok(near))
    };
    (connect, count)
}

/// A relay that reads the version byte and writes `bytes`, then ends the connection.
fn answers(bytes: Vec<u8>) -> Behaviour {
    Arc::new(move |_, mut far: DuplexStream| {
        let bytes = bytes.clone();
        tokio::spawn(async move {
            let mut v = [0u8; 1];
            let _ = far.read_exact(&mut v).await;
            let _ = far.write_all(&bytes).await;
            let _ = far.shutdown().await;
        })
    })
}

/// A relay of version 1 under `key`, answering the one ask with `answer`.
fn speaking(key: StaticSecret, answer: Answer) -> Behaviour {
    Arc::new(move |_, mut far: DuplexStream| {
        let key = key.clone();
        tokio::spawn(async move {
            let mut head = [0u8; 3];
            far.read_exact(&mut head).await.unwrap();
            let mut first = vec![0u8; usize::from(u16::from_be_bytes([head[1], head[2]]))];
            far.read_exact(&mut first).await.unwrap();
            let (mut rc, second) = RelayChannel::answer(&key, head[0], &first).unwrap();
            far.write_all(&second).await.unwrap();
            let Some(body) = read_body(&mut far).await else { return };
            let _ = rc.channel().open(&body).unwrap();
            let frame = rc.channel().seal(&answer.encode()).unwrap();
            far.write_all(&frame).await.unwrap();
            let _ = far.shutdown().await;
        })
    })
}

fn said(e: TransportError) -> String {
    e.to_string()
}

#[tokio::test]
async fn a_version_above_the_one_sent_is_said_as_a_newer_relay_and_not_begun_again() {
    let (connect, count) = connections(answers(vec![2]));
    let e = open_with(connect, None).await.err().expect("refused");
    assert!(said(e).contains("newer version than this device"), "said by name");
    assert_eq!(count.load(Ordering::SeqCst), 1, "not begun again");
}

#[tokio::test]
async fn a_byte_of_0_or_the_version_sent_is_a_relay_that_did_not_answer() {
    for byte in [VERSION] {
        let (connect, count) = connections(answers(vec![byte]));
        let e = open_with(connect, None).await.err().expect("refused");
        assert!(said(e).contains("did not answer"), "{byte}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    // A zero byte and then the end: a second message cut short, which is no answer either.
    let (connect, _) = connections(answers(vec![0]));
    assert!(said(open_with(connect, None).await.err().unwrap()).contains("did not answer"));
    // A second message's length, and then the end.
    let (connect, _) = connections(answers(vec![0, 97, 1, 2, 3]));
    assert!(said(open_with(connect, None).await.err().unwrap()).contains("did not answer"));
}

#[tokio::test]
async fn one_byte_then_more_is_not_a_versions_answer() {
    let (connect, _) = connections(answers(vec![2, 0, 0]));
    assert!(said(open_with(connect, None).await.err().unwrap()).contains("did not answer"));
}

#[tokio::test]
async fn a_caller_that_holds_a_key_closes_on_another_and_says_so() {
    let (_, x, public) = relay_key(0x22);
    let (_, _, other) = relay_key(0x23);
    let (connect, _) = connections(speaking(x.clone(), Answer::Stands));
    let e = open_with(connect, Some(&other)).await.err().expect("another key");
    assert!(matches!(e, TransportError::AuthenticationFailed(_)), "{e}");
    let (connect, _) = connections(speaking(x, Answer::Stands));
    let opened = open_with(connect, Some(&public)).await.expect("the key held");
    assert_eq!(opened.relay_key(), &public);
}

#[tokio::test]
async fn a_stand_is_answered_and_the_refusal_is_the_one_form() {
    let (_, x, _) = relay_key(0x22);
    let label = SigningKey::from_bytes(&[0x66; 32]);
    let (connect, _) = connections(speaking(x.clone(), Answer::Stands));
    let opened = open_with(connect, None).await.unwrap();
    assert!(opened.stand(&label, None, PLACES).await.is_ok());
    for (answer, refused) in [(Answer::NotAdmitted, true), (Answer::Full, false), (Answer::Joined, false)] {
        let (connect, _) = connections(speaking(x.clone(), answer));
        let e = open_with(connect, None).await.unwrap().stand(&label, None, PLACES).await.err().unwrap();
        assert_eq!(matches!(e, TransportError::AuthenticationFailed(_)), refused, "{answer:?}: {e}");
    }
}

/// The ask a device makes begins with its kind, written by the device: to stand, the stand's;
/// to come, the come's.
#[tokio::test]
async fn an_ask_begins_with_its_kind_written_by_the_device() {
    let (_, x, _) = relay_key(0x22);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let keep = Arc::clone(&seen);
    let behaviour: Behaviour = Arc::new(move |_, mut far: DuplexStream| {
        let (x, keep) = (x.clone(), Arc::clone(&keep));
        tokio::spawn(async move {
            let mut head = [0u8; 3];
            far.read_exact(&mut head).await.unwrap();
            let mut first = vec![0u8; usize::from(u16::from_be_bytes([head[1], head[2]]))];
            far.read_exact(&mut first).await.unwrap();
            let (mut rc, second) = RelayChannel::answer(&x, head[0], &first).unwrap();
            far.write_all(&second).await.unwrap();
            let body = read_body(&mut far).await.unwrap();
            let ask = rc.channel().open(&body).unwrap();
            keep.lock().unwrap().push(ask[0]);
            let answer = if ask[0] == KIND_STAND { Answer::Stands } else { Answer::Joined };
            far.write_all(&rc.channel().seal(&answer.encode()).unwrap()).await.unwrap();
        })
    });
    let (mut connect, _) = connections(behaviour);
    let label = SigningKey::from_bytes(&[0x66; 32]);
    let opened = open_with(&mut connect, None).await.unwrap();
    let _standing = opened.stand(&label, None, PLACES).await.unwrap();
    let opened = open_with(&mut connect, None).await.unwrap();
    let _ = opened.come([0xc1; 32]).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![KIND_STAND, KIND_COME]);
}
