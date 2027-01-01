// SPDX-License-Identifier: AGPL-3.0-or-later
//! The answer to an ask made on a local network (kotton-protocol's *A device asks the network it is
//! on where its host is*): the host that recognised the ask calls the asker, and says where it
//! listens and which key is its own. An answer is taken only where that key's Montgomery form is
//! the one the handshake delivered.
//!
//! The ask's sixteen bytes are on the front of every datagram, both ways. The asker listens behind
//! a [`KnockFront`] that holds them ([`KnockFront::hear_answers`]), which drops every other
//! datagram unread, and the host's socket hears the asker alone ([`answer_ask`]).
//!
//! The connection carries the one handshake, the host its initiator, and ends at the third message:
//! neither side has a frame to send after it. It admits nobody, on either side, and is not a
//! [`QuicChannel`](super::QuicChannel).

use super::connection::{drive, open_stream_on, stream_of, QuicDoorListener};
use super::introduced::{IntroducedPeer, IntroducedSocket};
use super::knocked::{Knock, KnockFront};
use crate::transport::relayed::{from_door, read_body, read_opening_bytes, send, to_door, ADMIT_WAIT};
use crate::transport::{Openings, Place};
use kotton_crypto::x25519::{ed25519_priv_to_x25519, ed25519_pub_to_x25519};
use kotton_handshake::{read_opening, Initiator, Opening, Responder, FIRST_FRAME_WAIT};
use kotton_sys::net::{TransportError, TransportResult};
use kotton_wire::handshake::AnswerPayload;
use quinn::Endpoint;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::{timeout, timeout_at, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

/// What one host answered an ask with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The Ed25519 key of the host, whose private half the handshake proved it holds.
    pub key: [u8; 32],
    /// The form of that key the handshake delivered, which the key's negative shares: one host,
    /// whichever of the two it names.
    pub proved: [u8; 32],
    /// Where it says it listens.
    pub at: SocketAddr,
}

/// The answers to one ask, until it is dropped.
pub struct Answers {
    endpoint: Endpoint,
    given: mpsc::Receiver<Answer>,
    driver: tokio::task::JoinHandle<()>,
}

impl Answers {
    /// The next answer. Dropping the future loses nothing.
    pub async fn next(&mut self) -> Option<Answer> {
        self.given.recv().await
    }
}

impl Drop for Answers {
    fn drop(&mut self) {
        self.driver.abort();
        self.endpoint.close(0u32.into(), b"");
    }
}

fn montgomery(key: &[u8; 32]) -> TransportResult<PublicKey> {
    let key = kotton_crypto::ed25519::VerifyingKey::from_bytes(key);
    Ok(ed25519_pub_to_x25519(&key.map_err(|e| TransportError::ConfigError(e.to_string()))?))
}

impl KnockFront {
    /// Hear the answers to an ask whose answers begin with `front` and are made to the key `own`.
    /// With `from` a host's key, a connection whose initiator is any other is closed on, and
    /// nothing is given of it.
    pub fn hear_answers(&self, front: Knock, own: &ed25519_dalek::SigningKey, from: Option<[u8; 32]>) -> TransportResult<Answers> {
        let own = ed25519_priv_to_x25519(own);
        self.behind(front, |socket| {
            let endpoint = QuicDoorListener::endpoint_on(socket)?;
            let (out, given) = mpsc::channel(4);
            let gives = out.clone();
            let driver = tokio::spawn(drive(endpoint.clone(), Openings::default(), None, out, move |incoming, place| {
                let (own, gives) = (own.clone(), gives.clone());
                async move {
                    if let Some(answer) = read(incoming, place, &own, from).await {
                        let _ = gives.send(answer).await;
                    }
                }
            }));
            Ok(Answers { endpoint, given, driver })
        })
    }
}

/// Read one connection as an answer, within the waits every door has: `None` where it is none,
/// names a key the handshake did not prove, or is not `from`'s. Closed on either way.
async fn read(incoming: quinn::Incoming, place: Place, own: &StaticSecret, from: Option<[u8; 32]>) -> Option<Answer> {
    let now = Instant::now();
    let first_by = now + FIRST_FRAME_WAIT;
    let mut stream = stream_of(incoming, first_by).await?;
    let answer = async {
        let opening = timeout_at(first_by, read_opening_bytes(&mut stream)).await.ok()?.ok()?;
        let _reading = place.advance()?;
        let Opening::Complete { version, first, .. } = read_opening(&opening) else { return None };
        let (responder, second) = Responder::answer_opening(std::slice::from_ref(own), version, first).ok()?;
        send(&mut stream, &second).await.ok()?;
        let third = read_body(&mut stream).await.ok()??;
        let (proved, AnswerPayload { at, key }) = responder.read_answer(&third).ok()?;
        let is_its_own = montgomery(&key).is_ok_and(|form| form == proved);
        (is_its_own && from.is_none_or(|from| from == key)).then_some(Answer { key, proved: proved.to_bytes(), at })
    };
    timeout_at(now + ADMIT_WAIT, answer).await.ok()?
}

/// Answer, as the host whose key is `own`, the ask of `asker`, from a socket at `ip`: one
/// connection to where the ask says it listens, with the ask's sixteen bytes on the front of each
/// datagram, and on it that the host listens at `at`. Done once the asker has closed.
pub async fn answer_ask(
    own: &ed25519_dalek::SigningKey,
    asker: &[u8; 32],
    ip: IpAddr,
    ask: IntroducedPeer,
    at: SocketAddr,
) -> TransportResult<()> {
    say(own, asker, ip, ask, AnswerPayload { at, key: own.verifying_key().to_bytes() }).await
}

async fn say(
    own: &ed25519_dalek::SigningKey,
    asker: &[u8; 32],
    ip: IpAddr,
    ask: IntroducedPeer,
    says: AnswerPayload,
) -> TransportResult<()> {
    let failed = |e: std::io::Error| TransportError::ConnectionFailed(format!("answer from {ip}: {e}"));
    let socket = std::net::UdpSocket::bind((ip, 0)).and_then(|socket| IntroducedSocket::new(socket, ask)).map_err(failed)?;
    let asker = montgomery(asker)?;
    let closed = || TransportError::ConnectionFailed("the asker closed".into());
    let call = async {
        let mut stream = open_stream_on(Arc::new(socket), ask.addr, FIRST_FRAME_WAIT).await?;
        let (host, opening) =
            Initiator::open_answer(&ed25519_priv_to_x25519(own), &asker, says).map_err(|_| closed())?;
        to_door(&mut stream, &opening).await?;
        let second = from_door(&mut stream).await?;
        to_door(&mut stream, &host.read_second(&second).map_err(|_| closed())?).await?;
        // A close here would outrun the third message.
        stream.connection().closed().await;
        Ok(())
    };
    timeout(ADMIT_WAIT, call).await.map_err(|_| closed())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::time::Duration;

    const HERE: &str = "192.168.4.31:7710";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn pub_of(n: u8) -> [u8; 32] {
        key(n).verifying_key().to_bytes()
    }

    fn front() -> KnockFront {
        KnockFront::bind("127.0.0.1:0".parse().unwrap()).unwrap()
    }

    /// Host `host` answers the ask of asker 1 that listens behind `front` for `token`.
    async fn answers(host: u8, front: &KnockFront, token: Knock) -> TransportResult<()> {
        let ask = IntroducedPeer { addr: front.local_addr(), token };
        let (own, asker) = (key(host), pub_of(1));
        let answer = answer_ask(&own, &asker, "127.0.0.1".parse().unwrap(), ask, HERE.parse().unwrap());
        timeout(Duration::from_secs(20), answer).await.expect("the answer ends")
    }

    /// **An answer from another key is closed on and given to nobody**: a host that is not the one
    /// sought finishes the handshake and its answer is not given; the one sought is heard after it,
    /// with its key and where it listens. With no host named, each that answers is given.
    #[tokio::test]
    async fn an_answer_from_another_key_is_closed_on_and_given_to_nobody() {
        let front = front();
        let mut heard = front.hear_answers([7; 16], &key(1), Some(pub_of(2))).unwrap();
        answers(3, &front, [7; 16]).await.expect("it was read, and closed on");
        answers(2, &front, [7; 16]).await.expect("it was read, and closed on");
        let proved = montgomery(&pub_of(2)).unwrap().to_bytes();
        assert_eq!(heard.next().await, Some(Answer { key: pub_of(2), proved, at: HERE.parse().unwrap() }));

        let mut all = front.hear_answers([8; 16], &key(1), None).unwrap();
        for host in [3, 2] {
            answers(host, &front, [8; 16]).await.unwrap();
            assert_eq!(all.next().await.unwrap().key, pub_of(host));
        }
    }

    /// **A key the handshake did not prove is no answer**, to an asker that seeks that very key and
    /// to one that seeks none alike: another host's, and the zeros of a payload that names none.
    /// Nor is the key sought with its sign turned, whose Montgomery form is the same. An asker that
    /// seeks none takes the turned one, as the same host under the other key.
    #[tokio::test]
    async fn an_answer_that_names_a_key_the_handshake_did_not_prove_is_closed_on() {
        let front = front();
        let (own, asker, at) = (key(3), pub_of(1), HERE.parse().unwrap());
        let mut turned = pub_of(3);
        turned[31] ^= 0x80;
        let says = async |key: [u8; 32], token: Knock| {
            let ask = IntroducedPeer { addr: front.local_addr(), token };
            say(&own, &asker, "127.0.0.1".parse().unwrap(), ask, AnswerPayload { at, key }).await.expect("it is read, and closed on");
        };
        let mut sought = front.hear_answers([7; 16], &key(1), Some(pub_of(2))).unwrap();
        let mut itself = front.hear_answers([8; 16], &key(1), Some(pub_of(3))).unwrap();
        let mut all = front.hear_answers([9; 16], &key(1), None).unwrap();
        for not_its_own in [pub_of(2), [0; 32]] {
            for token in [[7; 16], [8; 16], [9; 16]] {
                says(not_its_own, token).await;
            }
        }
        says(turned, [8; 16]).await;
        says(turned, [9; 16]).await;
        // Whatever was given before is given first: the next of each is the host's own.
        answers(2, &front, [7; 16]).await.unwrap();
        assert_eq!(sought.next().await.unwrap().key, pub_of(2));
        let other = all.next().await.unwrap();
        assert_eq!(other.key, turned);
        assert_eq!(other.proved, montgomery(&pub_of(3)).unwrap().to_bytes());
        for (heard, token) in [(&mut itself, [8; 16]), (&mut all, [9; 16])] {
            answers(3, &front, token).await.unwrap();
            assert_eq!(heard.next().await.unwrap().key, pub_of(3));
        }
    }

    /// **What answered one ask is dropped unread at the next**, where that one listens at the same
    /// address and port: the front counts each of its datagrams as dropped and hands none on.
    #[tokio::test]
    async fn what_answered_one_ask_is_dropped_unread_at_the_next() {
        let front = front();
        let first = front.hear_answers([7; 16], &key(1), Some(pub_of(2))).unwrap();
        answers(2, &front, [7; 16]).await.unwrap();
        drop(first);
        front.shut_door(&[7; 16]);

        let mut next = front.hear_answers([8; 16], &key(1), Some(pub_of(2))).unwrap();
        let (counts, before) = (front.counts(), front.counts().admitted());
        answers(2, &front, [7; 16]).await.expect_err("it was answered");
        assert_eq!(counts.admitted(), before, "a datagram of the ask before was read");
        assert!(counts.dropped() > 0);
        answers(2, &front, [8; 16]).await.unwrap();
        assert!(next.next().await.is_some());
    }

    /// A device's dial is no answer, and a door that is not an ask's reads none: each is closed on.
    #[tokio::test]
    async fn a_dial_is_no_answer_and_an_answer_is_no_dial() {
        let front = front();
        let mut heard = front.hear_answers([7; 16], &key(1), None).unwrap();
        let socket = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let within = Duration::from_secs(5);
        let device = key(2);
        let dial = super::super::knocked::dial_knocked(&device, pub_of(1), socket(), front.local_addr(), [7; 16], within);
        assert!(dial.await.is_err());
        let door = front.open_door([9; 16], &key(1), pub_of(2)).unwrap();
        answers(2, &front, [9; 16]).await.expect("it was closed on");
        answers(2, &front, [7; 16]).await.unwrap();
        assert!(heard.next().await.is_some(), "the dial was given as an answer, or the answer was not");
        assert!(timeout(Duration::ZERO, door.accept()).await.is_err(), "an answer was admitted as a dial");
    }
}
