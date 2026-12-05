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
//! says whether the door is for strangers and of which kind ([`Strangers`]: a device's door is
//! not; a ceremony's is, and admits one open and ends), gives the places
//! ([`kotton_wire::relay::Stand`]), and
//! carries the label's signature over the channel's hash and the label, and, where the device
//! holds the relay's admission key, a tag over the same. No time is in it. On the answer that
//! lets it stand the channel stays, and the relay sends one sealed frame for each open it admits
//! to that door: the circuit's value ([`Standing::next`]).
//!
//! **To come** ([`Standing::come`]): a new connection and a new channel, held to the key the
//! standing channel delivered, whose one ask is the value and nothing more. On the answer that
//! joins, the connection carries the circuit's bytes as they are.
//!
//! **An open** ([`Opened::open_door`]): the ask names the door's label and the caller's, carries
//! the caller's signature over the channel's hash and the door's label and, where the device
//! holds the relay's admission key, a tag over the hash and both labels
//! ([`kotton_wire::relay::Open`]), and is sealed to the key and the fresh value this channel
//! delivered (`kotton_handshake::seal`). [`open_ask`] is the one site a device or a vault makes an
//! open at, and it seals it there: the open's fresh private half is drawn, used and zeroed inside
//! the seal, in the process that makes the open. Its kind stands before the seal. The relay
//! answers once a holder of the door has come, or its wait for one has run out, so the answer is
//! read within [`OPEN_ANSWER_WAIT`]; on the answer that joins, the connection carries the
//! circuit's bytes as they are.
//!
//! **To be carried** ([`Opened::carry`]): at a relay the device stands at, the ask names the far
//! relay by its key, or none, and its addresses as written, under a tag over the channel's hash,
//! the key and the list. On reached, the device makes its one open over the far channel's hash, at
//! the one site an open is made ([`seal_open`]), sealed to the far relay's fresh value as reported
//! and to the key it holds for the far relay, or to the key reported only where it holds none; and
//! reads the far relay's answer as the far relay's. What its relay reported makes that one open
//! and is dropped with it.
//!
//! **Choices this module makes, with the default taken.**
//!
//! - *A door at a relay whose key is not on record* takes the key delivered and keeps nothing.
//!   A relay is added by its line, and one named by its address alone records no key, so a
//!   device stands at such a relay taking the key each channel delivers. Each stand takes the
//!   key afresh.
//! - *A relay is proved by its channel* ([`prove`]): it signs nothing, so every verb that names
//!   a relay completes a channel and reads the key delivered, compared with the key held in the
//!   Montgomery form. What an operator says to a relay is an ask in such a channel, completed
//!   under the key held for that relay ([`crate::rendezvous::say_as_operator`]).
//! - *A coming* is held to the key its standing channel delivered, for that reservation's life.
//! - *Places.* A device's door stands with [`PLACES`]; a ceremony's one-time handle with one.
//! - *Each message* this side writes is at most one channel frame (`relayed::MAX_MESSAGE`).
//! - *An open's answer* is waited for [`OPEN_ANSWER_WAIT`]: the relay waits twenty seconds for a
//!   holder to come before it answers, and the answer to a carried open is given within thirty.
//! - *An open is sealed to the key held.* Where the device holds the relay's key (its line, a
//!   note, or the key an invite's code names, which the issuer has just proved), the channel
//!   closes on any other key before an ask, so the open is sealed to the key held. Only where
//!   it holds none, a joiner at first contact, is it sealed to the key the channel delivered.
//! - *An upgrade's status is no relay's word.* A relay refuses inside its channel; an upgrade
//!   answered with any status is a failure to reach the channel (`relayed::connect_ws`).
//!
//! **What is said.** Not admitted is [`TransportError::AuthenticationFailed`], the one refusal
//! a relay gives whatever the caller lacked; a relay that did not answer, nobody holds that
//! door, full, and every other end are [`TransportError::ConnectionFailed`]. A channel that
//! delivers another key than the one held is [`TransportError::AnotherKey`]: that machine is not
//! the relay held, so nothing it says is the relay's, and it is never read as a refusal. A stand
//! that is not held says besides where it ended ([`NotStood`]): short of a channel completed under
//! the key held, or inside one, where what was read is the relay's answer at that address.

use ed25519_dalek::{Signer as _, SigningKey};
use kotton_handshake::relay::{version_answered, Caller, CallerChannel, VersionAnswered, VERSION};
use kotton_handshake::Closed;
use kotton_sys::net::TransportError;
use kotton_wire::relay::{
    open_signing_input, stand_signing_input, Answer, Carry, Come, Coming, FarAnswer, Open, OpenAsk, Reached, Stand,
    Strangers, OPEN_ASK_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::PublicKey;

use super::relayed::{RelayedByteStream, WsByteStream};
use crate::provider::rendezvous::AdmissionKey;
use kotton_handshake::FIRST_FRAME_WAIT;

/// The relay's one route: its channel.
pub const ROUTE: &str = "/relay";

/// The places a device's reservation asks for: the most a relay admits a stand for, the wire's
/// one bound, which is as many circuits at once as a door holds opening (`relayed::MAX_OPENING`,
/// held equal to it by a test).
pub const PLACES: u16 = kotton_wire::relay::MAX_PLACES;

/// How long a caller waits for the answer to an open: the relay answers once a holder has come
/// or its twenty seconds' wait for one has run out.
pub const OPEN_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a device waits for the answer to an ask to be carried: a relay that carries answers
/// reached once the far relay's channel is made, and not reached ten seconds after the ask.
pub const CARRY_REACHED_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a device waits for the far relay's answer to a carried open, as the relay that carries
/// passes it back: that relay waits thirty seconds for it.
pub const CARRY_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(35);

/// The ask an open is made in, in the channel `channel`: `caller`'s open of the door `door`,
/// signed over the channel's hash and the door's label, with a tag under `admission` over the hash
/// and both labels where the device holds the relay's key for it, sealed to the relay's key and
/// fresh value this channel delivered. The one site a device or a vault makes an open at.
pub fn open_ask(
    channel: &CallerChannel,
    door: &[u8; 32],
    caller: &SigningKey,
    admission: Option<&AdmissionKey>,
) -> Result<[u8; OPEN_ASK_LEN], TransportError> {
    seal_open(channel.relay_key(), channel.relay_fresh(), channel.hash(), door, caller, admission)
}

/// The one site a device or a vault makes an open at: `caller`'s open of the door `door` in the
/// channel of `hash`, signed over the hash and the door's label, with a tag under `admission` over
/// the hash and both labels, sealed to the relay's key `relay` and its fresh value `fresh` in that
/// channel (`kotton_handshake::seal`), its kind before the seal. The open's fresh private half is
/// drawn, used and zeroed inside the seal. [`open_ask`] makes an open at the relay a channel is
/// made with; [`Opened::carry`] makes one over the far channel a relay that carries reports.
pub fn seal_open(
    relay: &PublicKey,
    fresh: &PublicKey,
    hash: &[u8; 32],
    door: &[u8; 32],
    caller: &SigningKey,
    admission: Option<&AdmissionKey>,
) -> Result<[u8; OPEN_ASK_LEN], TransportError> {
    let hash = *hash;
    let label = caller.verifying_key().to_bytes();
    let open = Open {
        door: *door,
        caller: label,
        signature: caller.sign(&open_signing_input(&hash, door)).to_bytes(),
        tag: admission.map(|k| k.open_tag(&hash, &label, door)),
    };
    let sealed = kotton_handshake::seal::seal(relay, fresh, &hash, &open.encode())
        .map_err(|_| no_answer())?;
    let sealed = sealed.try_into().map_err(|_| no_answer())?;
    Ok(OpenAsk { sealed }.encode())
}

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
        Closed::AnotherKey => TransportError::AnotherKey(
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
        || async { super::relayed::connect_ws(&url).await.map(WsByteStream::new) },
        held,
    )
    .await
}

/// How long a proof of a relay waits for its channel to complete: a person naming a relay is
/// waiting on it. A stand waits as long for its channel ([`stand_with`]), so an address that
/// completes none is left within a known time.
pub const PROVE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Prove the relay at the HTTP address `relay_url`: complete a channel with it, holding `held`
/// for it where this device holds the relay's key (Ed25519, as a line, a note or a code gives
/// it), and answer the key the channel delivered, Montgomery form, having asked nothing. Where a
/// key is held the channel closes on any other ([`TransportError::AnotherKey`]), so what is
/// answered is the key held. Where none is held the answer is the key whatever completed the
/// channel delivered: the caller records it nowhere as the relay's key, since two Ed25519 keys
/// share one Montgomery form and an address is not where a key comes from.
/// Every verb that names a relay proves it here (kotton-protocol, "A relay's key has one use,
/// and a channel is not continued"): a relay signs nothing, so a channel is the one proof.
pub async fn prove(relay_url: &str, held: Option<&[u8; 32]>) -> Result<PublicKey, TransportError> {
    let held = held.map(held_key).transpose()?;
    let opened = tokio::time::timeout(PROVE_WAIT, open(&super::relayed::ws_base_of(relay_url.trim()), held.as_ref()))
        .await
        .map_err(|_| no_answer())??;
    Ok(*opened.relay_key())
}

impl<S> Opened<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Make the channel's one ask and read its one answer.
    pub async fn ask(&mut self, ask: &[u8]) -> Result<Answer, TransportError> {
        self.ask_within(ask, FIRST_FRAME_WAIT).await
    }

    /// The channel itself: its hash, the key it delivered and the relay's fresh value in it.
    pub fn channel(&self) -> &CallerChannel {
        &self.channel
    }

    async fn ask_within(&mut self, ask: &[u8], wait: std::time::Duration) -> Result<Answer, TransportError> {
        self.ask_by(ask, tokio::time::Instant::now() + wait).await
    }

    /// Make the channel's one ask and read its one answer by `by`: an operator's ask, whose
    /// answer is waited for until ten seconds after the second message was read
    /// (`crate::rendezvous::OPERATOR_ANSWER_WAIT`).
    pub async fn ask_by(&mut self, ask: &[u8], by: tokio::time::Instant) -> Result<Answer, TransportError> {
        let frame = self.channel.channel().seal(ask).map_err(|_| no_answer())?;
        self.stream.write_all(&frame).await.map_err(|_| no_answer())?;
        self.stream.flush().await.map_err(|_| no_answer())?;
        let body = tokio::time::timeout_at(by, read_body(&mut self.stream))
            .await
            .map_err(|_| no_answer())?
            .ok_or_else(no_answer)?;
        let plain = self.channel.channel().open(&body).map_err(|_| no_answer())?;
        Answer::decode(&plain).map_err(|_| no_answer())
    }

    /// Stand at the door `label` signs for, with a tag under `admission` where the device holds
    /// the relay's key for it, taking `places` circuits at once; `for_strangers` says whether the
    /// door admits an open that carries no tag, and of which kind.
    pub async fn stand(
        mut self,
        label: &SigningKey,
        admission: Option<&AdmissionKey>,
        places: u16,
        for_strangers: Strangers,
    ) -> Result<Standing<S>, TransportError> {
        let label_bytes = label.verifying_key().to_bytes();
        let hash = *self.channel.hash();
        let stand = Stand {
            label: label_bytes,
            for_strangers,
            places,
            signature: label.sign(&stand_signing_input(&hash, &label_bytes)).to_bytes(),
            tag: admission.map(|k| k.stand_tag(&hash, &label_bytes)),
        };
        let ask = stand
            .encode()
            .map_err(|_| TransportError::ConfigError("a stand of no places, or a ceremony's of more than one".into()))?;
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

    /// Open the door `door` as `caller`, with a tag under `admission` where the device holds the
    /// relay's key for it: the channel's one ask, sealed ([`open_ask`]). On the answer that
    /// joins, the stream carries the circuit's bytes.
    pub async fn open_door(
        mut self,
        door: &[u8; 32],
        caller: &SigningKey,
        admission: Option<&AdmissionKey>,
    ) -> Result<S, TransportError> {
        let ask = open_ask(&self.channel, door, caller, admission)?;
        match self.ask_within(&ask, OPEN_ANSWER_WAIT).await? {
            Answer::Joined => Ok(self.stream),
            Answer::NotAdmitted => Err(not_admitted()),
            Answer::NobodyHolds => Err(TransportError::ConnectionFailed(
                "nobody holds that door at the relay".into(),
            )),
            Answer::Full => Err(TransportError::ConnectionFailed("the relay is full; try again".into())),
            _ => Err(no_answer()),
        }
    }

    /// Ask the relay this channel is made with, one this device stands at, to carry one open:
    /// to the far relay named by `far` (its Ed25519 key, as a note or a line gives it, or none
    /// at first contact) and `list` (its addresses as written), under a tag `admission` makes,
    /// a key that lets this device stand here. On reached, the open of the door `door` is made as
    /// `caller` over the far channel's hash, with a tag under `far_admission` where this device
    /// holds the far relay's key for it, and sealed to the far relay's fresh value as reported and
    /// to the key held, or the key reported only where none is held ([`seal_open`]). What was
    /// reported makes that one open and is dropped with it: nothing of it is returned or kept. On
    /// the far relay's answer that joins, the stream carries the circuit's bytes.
    #[allow(clippy::too_many_arguments)]
    pub async fn carry(
        mut self,
        far: Option<&[u8; 32]>,
        list: &kotton_wire::address::AddressList,
        admission: &AdmissionKey,
        door: &[u8; 32],
        caller: &SigningKey,
        far_admission: Option<&AdmissionKey>,
    ) -> Result<S, TransportError> {
        let held = far.map(held_key).transpose()?;
        let hash = *self.channel.hash();
        let ask = Carry { far: far.copied(), tag: admission.carry_tag(&hash, far, list.as_bytes()), list: list.clone() }
            .encode()
            .map_err(|_| TransportError::ConfigError("the far relay's list of addresses is no list".into()))?;
        let reached = match self.ask_within(&ask, CARRY_REACHED_WAIT).await? {
            Answer::Reached(reached) => reached,
            Answer::NotReached => {
                return Err(TransportError::ConnectionFailed("the relay did not reach the far relay".into()))
            }
            Answer::NotAdmitted => return Err(not_admitted()),
            Answer::Full => return Err(TransportError::ConnectionFailed("the relay is full; try again".into())),
            _ => return Err(no_answer()),
        };
        let open = {
            let Reached { key, hash, fresh } = reached;
            let key = held.unwrap_or_else(|| PublicKey::from(key));
            seal_open(&key, &PublicKey::from(fresh), &hash, door, caller, far_admission)?
        };
        match self.ask_within(&open, CARRY_ANSWER_WAIT).await? {
            Answer::FarRelays(FarAnswer::Joined) => Ok(self.stream),
            Answer::FarRelays(FarAnswer::NotAdmitted) => Err(TransportError::AuthenticationFailed(
                "the far relay refused the open, by its own word: not admitted by its rule".into(),
            )),
            Answer::FarRelays(FarAnswer::NobodyHolds) => Err(TransportError::ConnectionFailed(
                "nobody holds that door at the far relay, by its own word".into(),
            )),
            Answer::FarRelays(FarAnswer::Full) => Err(TransportError::ConnectionFailed(
                "the far relay is full, by its own word; try again".into(),
            )),
            Answer::NotAdmitted => Err(not_admitted()),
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

/// Open the door `door` at the relay whose WebSocket base is `ws_base`, as `caller`, holding
/// `held` for the relay, or none.
pub async fn open_door(
    ws_base: &str,
    held: Option<&PublicKey>,
    door: &[u8; 32],
    caller: &SigningKey,
    admission: Option<&AdmissionKey>,
) -> Result<RelayedByteStream, TransportError> {
    open(ws_base, held).await?.open_door(door, caller, admission).await
}

/// Stand at the relay whose WebSocket base is `ws_base`, at a door `for_strangers` or not.
pub async fn stand(
    ws_base: &str,
    held: Option<&PublicKey>,
    label: &SigningKey,
    admission: Option<&AdmissionKey>,
    places: u16,
    for_strangers: Strangers,
) -> Result<Standing<RelayedByteStream>, TransportError> {
    open(ws_base, held).await?.stand(label, admission, places, for_strangers).await
}

/// A stand that was not held, by where it ended. The seam a device that stands reads to tell an
/// address where the relay does not answer from the relay's answer there (kotton-protocol, "An
/// address says its kind, and a key may have more than one": a device that stands at a relay
/// tries another of its addresses where that one does not answer).
#[derive(Debug)]
pub enum NotStood {
    /// No channel completed at the address within [`PROVE_WAIT`] under the key held for the
    /// relay: nothing there answered, or a machine there completed its channel under another key
    /// ([`TransportError::AnotherKey`]). Nothing was asked.
    NoChannel(TransportError),
    /// A channel completed under the key held, or under the key delivered where none is held, and
    /// the stand ended inside it: the relay's answer at that address, not admitted or full, or
    /// the channel ending before one.
    InChannel(TransportError),
    /// The key on record for the relay is no key: text that is not 32 bytes of hex, or 32 bytes
    /// that are not an Ed25519 key. Nothing was dialled and nothing was asked, so nothing is
    /// learned of any address; the relay is added again to stand there.
    NoKey(TransportError),
}

impl NotStood {
    /// What failed, as every other ask says it.
    pub fn error(&self) -> &TransportError {
        match self {
            Self::NoChannel(e) | Self::InChannel(e) | Self::NoKey(e) => e,
        }
    }
}

impl From<NotStood> for TransportError {
    fn from(not: NotStood) -> Self {
        match not {
            NotStood::NoChannel(e) | NotStood::InChannel(e) | NotStood::NoKey(e) => e,
        }
    }
}

impl std::fmt::Display for NotStood {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error().fmt(f)
    }
}

impl std::error::Error for NotStood {}

/// Stand over the streams `connect` makes, as [`Opened::stand`] does, waiting [`PROVE_WAIT`] for
/// the channel to complete, and saying where a stand not held ended ([`NotStood`]).
pub async fn stand_with<S, F, Fut>(
    connect: F,
    held: Option<&PublicKey>,
    label: &SigningKey,
    admission: Option<&AdmissionKey>,
    places: u16,
    for_strangers: Strangers,
) -> Result<Standing<S>, NotStood>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, TransportError>>,
{
    let opened = tokio::time::timeout(PROVE_WAIT, open_with(connect, held))
        .await
        .map_err(|_| NotStood::NoChannel(no_answer()))?
        .map_err(NotStood::NoChannel)?;
    opened.stand(label, admission, places, for_strangers).await.map_err(NotStood::InChannel)
}

/// [`stand_with`] at the relay whose WebSocket base is `ws_base`.
pub async fn stand_at_address(
    ws_base: &str,
    held: Option<&PublicKey>,
    label: &SigningKey,
    admission: Option<&AdmissionKey>,
    places: u16,
    for_strangers: Strangers,
) -> Result<Standing<RelayedByteStream>, NotStood> {
    let url = format!("{ws_base}{ROUTE}");
    stand_with(
        || async { super::relayed::connect_ws(&url).await.map(WsByteStream::new) },
        held,
        label,
        admission,
        places,
        for_strangers,
    )
    .await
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
