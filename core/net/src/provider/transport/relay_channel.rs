// SPDX-License-Identifier: AGPL-3.0-or-later
//! The device's half of a relay's channel: to stand at a door, and to come to a circuit
//! (kotton-protocol's *A device connects to the relay it stands at, and to nothing else beyond
//! its own network*: "A relay answers every ask under its key", "A relay answers a version it
//! does not speak, and an ask it does not know" and "A reservation is made in the channel, and a
//! holder comes in one").
//!
//! Each ask is made on a connection of its own, to the relay's one route ([`ROUTE`]), inside a
//! channel the relay keys (`kotton_handshake::relay`). The caller holds the relay's key, from a
//! note or a line, or none; where it holds one and another is delivered it closes, by name.
//!
//! **Versions.** The caller opens with the latest version it speaks. A relay that does not
//! speak it answers with one byte and the end of the connection, told from a second message cut
//! short because no version is 0 and the second message's length begins with a zero byte. The
//! byte is read by `kotton_handshake::relay::version_answered`: a newer version than this device
//! speaks, and an older one than it accepts, are each said by name; otherwise the caller begins
//! again, once, on a new connection, and a second such answer is a relay that did not answer.
//! Inside the channel the relay's sealed payload names the highest version it speaks: a channel
//! held below it, where this device speaks a later one too, or above it, is closed and said. A
//! build that speaks one version never begins again on that path; where one that speaks two
//! would, it begins again under the highest version both speak, and that is built with the
//! second version.
//!
//! **To stand** ([`stand`]): the ask names the door's label (the key the holder signs with),
//! says the door is not for strangers, gives the places ([`kotton_wire::relay::Stand`]), and
//! carries the label's signature over the channel's hash and the label, and, where the device
//! holds the relay's admission key, a tag over the same. No time is in it. On the answer that
//! lets it stand the channel stays, and the relay sends one sealed frame for each open it admits
//! to that door: the circuit's value ([`Standing::next`]).
//!
//! **To come** ([`Standing::come`]): a new connection and a new channel, held to the key the
//! standing channel delivered, whose one ask is the value and nothing more. On the answer that
//! joins, the connection carries the circuit's bytes as they are.
//!
//! **Choices this module makes, with the default taken.**
//!
//! - *A door at a relay whose key is not on record* takes the key delivered and keeps nothing;
//!   a relay named in this build is recorded with its key. Each stand takes the key afresh.
//! - *A coming* is held to the key its standing channel delivered, for that reservation's life.
//! - *Places.* A device's door stands with [`PLACES`]; a ceremony's one-time handle with one.
//! - *Each message* this side writes is at most one channel frame (`relayed::MAX_MESSAGE`).
//!
//! **What is said.** Not admitted is [`TransportError::AuthenticationFailed`], the one refusal
//! a relay gives whatever the caller lacked; a relay that did not answer, full, and every other
//! end are [`TransportError::ConnectionFailed`].

use ed25519_dalek::{Signer as _, SigningKey};
use kotton_handshake::relay::{version_answered, Caller, CallerChannel, VersionAnswered, VERSION};
use kotton_handshake::Closed;
use kotton_sys::net::TransportError;
use kotton_wire::relay::{stand_signing_input, Answer, Come, Coming, Stand};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::PublicKey;

use super::relayed::{RelayedByteStream, WsByteStream};
use crate::provider::rendezvous::AdmissionKey;
use kotton_handshake::FIRST_FRAME_WAIT;

/// The relay's one route: its channel.
pub const ROUTE: &str = "/relay";

/// The places a device's reservation asks for: as many circuits at once as a door holds
/// opening (`relayed::MAX_OPENING`).
pub const PLACES: u16 = super::relayed::MAX_OPENING as u16;

fn no_answer() -> TransportError {
    TransportError::ConnectionFailed("the relay did not answer".into())
}

fn not_admitted() -> TransportError {
    TransportError::AuthenticationFailed("the relay refused: not admitted by this relay's rule".into())
}

/// The Montgomery form of a relay's key, as a note or a line gives it (Ed25519).
pub fn held_key(relay: &[u8; 32]) -> Result<PublicKey, TransportError> {
    let key = kotton_crypto::ed25519::VerifyingKey::from_bytes(relay)
        .map_err(|e| TransportError::ConfigError(format!("the relay's key: {e}")))?;
    Ok(kotton_crypto::x25519::ed25519_pub_to_x25519(&key))
}

/// A channel open to a relay, its second message read, and the bytes it runs over.
pub struct Opened<S> {
    stream: S,
    channel: CallerChannel,
}

impl<S> Opened<S> {
    /// The key the relay's channel delivered, Montgomery form.
    pub fn relay_key(&self) -> &PublicKey {
        self.channel.relay_key()
    }

    /// The channel's hash.
    pub fn hash(&self) -> &[u8; 32] {
        self.channel.hash()
    }
}

/// What the first flight back from a relay was.
enum Flight<S> {
    Channel(Box<Opened<S>>),
    /// One byte, then the end of the connection: the version the relay names.
    Version(u8),
}

async fn read_byte<R: AsyncRead + Unpin>(r: &mut R) -> Option<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).await.ok().map(|_| b[0])
}

/// Run the channel's opening on `stream` under `version`, holding `held` for the relay.
async fn open_on<S>(mut stream: S, held: Option<&PublicKey>, version: u8) -> Result<Flight<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (caller, opening) = Caller::open_under(version, held).map_err(|_| no_answer())?;
    stream.write_all(&opening).await.map_err(|_| no_answer())?;
    stream.flush().await.map_err(|_| no_answer())?;
    let read = async {
        let first = read_byte(&mut stream).await.ok_or_else(no_answer)?;
        if first != 0 {
            // A version's answer is one byte and then the end of the connection.
            let mut more = [0u8; 1];
            return match stream.read(&mut more).await {
                Ok(0) => Ok(Err(first)),
                _ => Err(no_answer()),
            };
        }
        let low = read_byte(&mut stream).await.ok_or_else(no_answer)?;
        let mut body = vec![0u8; usize::from(low)];
        stream.read_exact(&mut body).await.map_err(|_| no_answer())?;
        Ok(Ok(body))
    };
    let body = match tokio::time::timeout(FIRST_FRAME_WAIT, read).await.map_err(|_| no_answer())?? {
        Ok(body) => body,
        Err(named) => return Ok(Flight::Version(named)),
    };
    let channel = caller.read_second(&body).map_err(|e| match e {
        Closed::AnotherKey => TransportError::AuthenticationFailed(
            "the machine at this relay's address does not hold the relay's key".into(),
        ),
        Closed::EarlierVersion => TransportError::ConnectionFailed(
            "the relay named a version below the one its channel was made under".into(),
        ),
        Closed::LaterVersion => TransportError::ConnectionFailed(
            "the relay's channel was held below a later version this device speaks too".into(),
        ),
        _ => no_answer(),
    })?;
    Ok(Flight::Channel(Box::new(Opened { stream, channel })))
}

/// Open a channel over the streams `connect` makes, beginning again once where the relay
/// answers a version this device can try.
pub async fn open_with<S, F, Fut>(mut connect: F, held: Option<&PublicKey>) -> Result<Opened<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, TransportError>>,
{
    let mut version = VERSION;
    let mut begun_again = false;
    loop {
        let named = match open_on(connect().await?, held, version).await? {
            Flight::Channel(opened) => return Ok(*opened),
            Flight::Version(named) => named,
        };
        if begun_again {
            return Err(no_answer());
        }
        match version_answered(version, named) {
            VersionAnswered::Again(v) => {
                version = v;
                begun_again = true;
            }
            VersionAnswered::Newer => {
                return Err(TransportError::ConnectionFailed(
                    "this relay speaks a newer version than this device speaks".into(),
                ))
            }
            VersionAnswered::Older => {
                return Err(TransportError::ConnectionFailed(
                    "this relay speaks an older version than this device accepts".into(),
                ))
            }
            VersionAnswered::NoAnswer => return Err(no_answer()),
        }
    }
}

/// Open a channel to the relay whose WebSocket base is `ws_base`.
pub async fn open(ws_base: &str, held: Option<&PublicKey>) -> Result<Opened<RelayedByteStream>, TransportError> {
    let url = format!("{ws_base}{ROUTE}");
    open_with(
        || async { super::relayed::connect_ws(&url, None).await.map(WsByteStream::new) },
        held,
    )
    .await
}

impl<S> Opened<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Make the channel's one ask and read its one answer.
    pub async fn ask(&mut self, ask: &[u8]) -> Result<Answer, TransportError> {
        let frame = self.channel.channel().seal(ask).map_err(|_| no_answer())?;
        self.stream.write_all(&frame).await.map_err(|_| no_answer())?;
        self.stream.flush().await.map_err(|_| no_answer())?;
        let body = tokio::time::timeout(FIRST_FRAME_WAIT, read_body(&mut self.stream))
            .await
            .map_err(|_| no_answer())?
            .ok_or_else(no_answer)?;
        let plain = self.channel.channel().open(&body).map_err(|_| no_answer())?;
        Answer::decode(&plain).map_err(|_| no_answer())
    }

    /// Stand at the door `label` signs for, with a tag under `admission` where the device holds
    /// the relay's key for it, taking `places` circuits at once.
    pub async fn stand(
        mut self,
        label: &SigningKey,
        admission: Option<&AdmissionKey>,
        places: u16,
    ) -> Result<Standing<S>, TransportError> {
        let label_bytes = label.verifying_key().to_bytes();
        let hash = *self.channel.hash();
        let stand = Stand {
            label: label_bytes,
            for_strangers: false,
            places,
            signature: label.sign(&stand_signing_input(&hash, &label_bytes)).to_bytes(),
            tag: admission.map(|k| k.stand_tag(&hash, &label_bytes)),
        };
        let ask = stand
            .encode()
            .map_err(|_| TransportError::ConfigError("a stand of no places".into()))?;
        match self.ask(&ask).await? {
            Answer::Stands => Ok(Standing {
                relay: *self.channel.relay_key(),
                opened: self,
            }),
            Answer::NotAdmitted => Err(not_admitted()),
            Answer::Full => Err(TransportError::ConnectionFailed("the relay is full; try again".into())),
            _ => Err(no_answer()),
        }
    }

    /// Come to a circuit whose value a standing channel was sent. On the answer that joins, the
    /// stream carries the circuit's bytes.
    pub async fn come(mut self, value: [u8; 32]) -> Result<S, TransportError> {
        match self.ask(&Come { value }.encode()).await? {
            Answer::Joined => Ok(self.stream),
            Answer::NotAdmitted => Err(not_admitted()),
            _ => Err(no_answer()),
        }
    }
}

/// A holder that stands: its channel stays, and carries one frame for each open admitted.
pub struct Standing<S> {
    opened: Opened<S>,
    /// The key the standing channel delivered: a coming is held to it.
    relay: PublicKey,
}

impl<S> Standing<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// The next circuit's value the relay sends, or `None` where the channel ended.
    pub async fn next(&mut self) -> Result<Option<[u8; 32]>, TransportError> {
        let Some(body) = read_body(&mut self.opened.stream).await else {
            return Ok(None);
        };
        let plain = self.opened.channel.channel().open(&body).map_err(|_| no_answer())?;
        Coming::decode(&plain).map(|c| Some(c.value)).map_err(|_| no_answer())
    }

    /// The key a coming is held to.
    pub fn relay_key(&self) -> &PublicKey {
        &self.relay
    }
}

/// Come to the circuit `value` names, at the relay whose WebSocket base is `ws_base`, holding the
/// key `relay` its standing channel delivered.
pub async fn come(ws_base: &str, relay: &PublicKey, value: [u8; 32]) -> Result<RelayedByteStream, TransportError> {
    open(ws_base, Some(relay)).await?.come(value).await
}

/// Stand at the relay whose WebSocket base is `ws_base`.
pub async fn stand(
    ws_base: &str,
    held: Option<&PublicKey>,
    label: &SigningKey,
    admission: Option<&AdmissionKey>,
    places: u16,
) -> Result<Standing<RelayedByteStream>, TransportError> {
    open(ws_base, held).await?.stand(label, admission, places).await
}

async fn read_body<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

#[cfg(test)]
#[path = "relay_channel_tests.rs"]
mod tests;
