// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's channel, on its one route (kotton-protocol's *A device connects to the relay it
//! stands at, and to nothing else beyond its own network*: "A relay answers every ask under its
//! key" and "A reservation is made in the channel, and a holder comes in one").
//!
//! `GET /relay` is a WebSocket whose bytes are the channel: no header is read on it, and nothing
//! about the caller is kept or written down. The channel is `kotton_handshake::relay`'s, under
//! the Montgomery form of the relay's key ([`crate::identity::RelayKey::montgomery`]):
//!
//! 1. **The version byte**, read first and alone. A version this relay does not speak is
//!    answered with one byte, the highest version it speaks, having read nothing after it, and
//!    the connection closes: no frame, no key, no fresh value.
//! 2. **The first frame**, which with the version byte must be whole within [`FIRST_WAIT`] of
//!    the connection being taken; then the relay's second message, whose sealed payload is the
//!    highest version it speaks.
//! 3. **The one ask**, within [`ASK_WAIT`] more. On reading any ask, whatever its kind, or when
//!    that wait runs out, the relay takes the private half of its fresh value in this channel
//!    and drops it, zeroed. A connection that sent no ask in time is closed having been written
//!    nothing after the second message.
//! 4. **The one answer.** An ask begins with its kind. To stand ([`Stand`]): the label's
//!    signature over the channel's hash and the label, by the tree's one strict check, then the
//!    rule, which reads a tag over the same; the answer lets the holder stand, and the channel
//!    stays, carrying one sealed frame ([`kotton_wire::relay::Coming`]) for each open admitted to
//!    that door. To come ([`Come`]): the circuit's value, compared in constant time; the answer
//!    joins, and the connection then carries the circuit's bytes as they are. An open
//!    ([`OpenAsk`]): its seal, opened with the relay's key and the fresh value kept for this
//!    channel ([`kotton_handshake::seal::unseal`]), then the caller's signature over the channel's
//!    hash and the door's label, then the rule, which reads a tag over the hash and both labels;
//!    then the door. To be carried ([`Carry`]): `crate::carry`, which answers reached or not
//!    reached and, after reached, passes on one open and the far relay's answer. What an operator
//!    says ([`OperatorAsk`]): [`operator_at`], below. Any other kind, or an ask out of its one
//!    form, is answered not admitted, in the one form. After any answer but one that joins, lets a
//!    holder stand or says reached, the relay closes.
//!
//! **What an operator says** (kotton-protocol, "What an operator says to a relay is an ask, and the
//! relay's answer is the channel's"). An ask of the operator's kind and of another length is not
//! admitted before any signature is checked, and so is one whose bytes named as the operator's
//! key are no key by the tree's one rule (`kotton_ed25519::VerifyingKey::from_bytes`): each tells
//! the caller only what it wrote. Of one that names a key, the relay reads its operators
//! ([`crate::admission::Admission::is_operator`], read when the ask is read) and checks the one
//! signature under the key named, over the channel's hash and the ask from its kind to its last
//! place, whether or not that key is an operator's, and only then answers: so between a key that
//! is an operator's and one that is not, not admitted is one in its form and in the work done
//! before it. Then the ask's form whole (a read whose places hold none, a set whose rule is one of
//! the three, a place that holds none all zeros), and then the rule, read or set
//! ([`crate::admission::Admission::answer_operator`]). A set is kept before it is answered, and a
//! reservation the rule now held would not let stand, asked over the hash and the tag it was made
//! with, ends: its channel closes. The relay writes no operator's key and nothing made from one:
//! of an operator's ask it writes that one was answered, and with which kind, and counts them as
//! one number (`/metrics`).
//!
//! **An open.** A seal that does not open, a signature that does not verify, a tag the rule
//! does not read, and an open with no tag at a relay whose rule reads one to a label where no
//! door for strangers stands are one answer, not admitted, given at one point ([`open_at`]). The
//! first three are one work too, the default taken where it was left open whether they are one
//! time: each of seal, signature and tag is read whatever the one before found, so a refused open
//! costs one unseal, one signature verified under a key the tree's rule takes, to its equation
//! where the signature is in its form, and the rule's reading under every key it holds
//! ([`admitted_open`]); how long that work takes on a machine is not held by a case. So
//! a narrowed relay answers an open with no tag the same, byte for byte, at a door not for
//! strangers and at no door. An open with no tag to a door for strangers is admitted whatever
//! the rule (`crate::circuit`'s *A door for strangers*). An open the rule admits by its tag to a
//! door nobody stands at, or whose last holder has just gone, is answered nobody holds that
//! door; the door is read once, as its holders are told. One whose holders
//! have no place free is answered full, which says to try again. Otherwise each holder
//! is told, and the relay waits [`COME_WAIT`](crate::circuit::COME_WAIT) for one to come: the
//! first that does is joined to this connection, both are answered joined, and the two are
//! carried byte for byte. Where none comes in that time, or the caller sends a byte or ends its
//! connection before it is answered, the circuit ends; the caller still there is answered nobody
//! holds that door. No clock is read: what an open is made over is the channel's hash, and its
//! freshness is the relay's fresh value, kept for this channel's one ask and no longer.
//!
//! **One ask, one answer.** Nothing a holder sends after its stand is read as an ask: the relay
//! ends the reservation and closes on any byte the holder sends on that channel. This is the
//! default taken where kotton-protocol leaves open how a holder shows it still stands on an
//! idle channel; a holder sends nothing there.
//!
//! **A value nobody holds.** An ask to come whose value is not one the relay drew, or has ended,
//! is answered not admitted: the one form a caller that lacks what admits it is answered with.
//!
//! **Full.** A stand the relay has no room for (its reservations at their bound) is answered
//! full, which says to try again. A label at its bound of holders is not full to its own key: its
//! oldest reservation ends (`crate::circuit`).
//!
//! **Places.** A stand asks for at most [`MAX_PLACES`] circuits at once; one that asks for more
//! is answered not admitted. The relay bounds a reservation's places itself.
//!
//! **A door for strangers is made by one the rule lets stand.** A stand that says its door is
//! for strangers, of either kind, meets the rule as any stand does: the same tag, under a key
//! that lets its holder stand. One the rule does not let stand is answered not admitted and makes
//! no door. A ceremony's door asks one place; the stand's one form holds it.
//!
//! **The waits' starts.** The first wait is counted from the upgrade, when the relay takes the
//! connection; the ask's ten seconds from the relay's second message.
//!
//! **What is bounded.** What the route reads of a caller it has not admitted is bounded to the
//! channel's frames ([`MAX_MESSAGE`]). The relay holds at most [`MAX_UNASKED`] channels at once
//! that have not yet made their ask, from the upgrade to the ask read or the wait run out; a
//! connection taken past that bound is closed having been written nothing, as one whose wait ran
//! out is. A channel whose ask is read gives its place back, whatever the ask was, so a holder
//! that stands or a circuit that is carried holds none.
//!
//! **No clock.** Nothing here reads the time to admit an ask: what a stand and an open are made
//! over is the channel's hash. The waits are the relay's own, on its connection.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use futures_util::{Sink, Stream};
use kotton_handshake::relay::{speaks, version_answer, FreshPrivate, RelayChannel};
use kotton_wire::relay::{
    open_signing_input, operator_signing_input, stand_signing_input, Answer, Carry, Come, Coming, Open, OpenAsk,
    OperatorAnswer, OperatorAsk, Stand, KIND_CARRY, KIND_COME, KIND_OPEN, KIND_OPERATOR, KIND_STAND,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::info;

use crate::admission::Opener;
use crate::circuit::{Leg, NotTold, Presented, MAX_PLACES};
use crate::server::SharedState;

/// How long the relay waits, from taking a connection, for the version byte and the first frame.
pub const FIRST_WAIT: Duration = Duration::from_secs(10);

/// How long the relay waits, after its second message, for the one ask.
pub const ASK_WAIT: Duration = Duration::from_secs(10);

/// The most one message or frame on the route carries: one channel frame, its two-byte length
/// and the most a frame's body can be. What the route reads of a caller it has not admitted is
/// bounded to the channel's frames; a coming's circuit is written in messages no longer (the
/// device's writer, `kotton_net`'s `WsByteStream`, sends none longer).
pub const MAX_MESSAGE: usize = 2 + kotton_wire::handshake::MAX_FRAME_LEN;

/// The most channels the relay holds at once that have not yet made their ask.
pub const MAX_UNASKED: usize = 1024;

/// The places of channels that have not yet asked ([`MAX_UNASKED`]), relay-wide.
pub struct Unasked(Arc<Semaphore>);

impl Unasked {
    /// A bound of `places` channels at once.
    pub fn new(places: usize) -> Self {
        Self(Arc::new(Semaphore::new(places)))
    }

    fn take(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.0).try_acquire_owned().ok()
    }
}

impl Default for Unasked {
    fn default() -> Self {
        Self::new(MAX_UNASKED)
    }
}

/// `GET /relay`: the channel.
pub async fn channel_handler(State(state): State<SharedState>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            answer(WsBytes::new(socket), state).await;
        })
}

/// One frame's body behind its two-byte length; `None` where the stream ended or failed first.
pub(crate) async fn read_body<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

pub(crate) async fn send<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> bool {
    w.write_all(bytes).await.is_ok() && w.flush().await.is_ok()
}

/// What the ask read in a channel was, once answered.
#[derive(Debug, PartialEq, Eq)]
pub enum Asked {
    /// No ask came: the connection ended, a frame did not open, or a wait ran out.
    Nothing,
    /// The answer was given and the relay closes.
    Closed(Answer),
    /// The holder stood, and its channel has ended.
    Stood,
    /// The holder came, and the circuit was carried.
    Came,
    /// The open was joined to a holder that came, and the circuit was carried.
    Opened,
    /// An open was carried to a far relay, joined there, and its circuit carried outward.
    Carried,
}

/// Answer one connection's channel. Generic over the bytes, so a test can run it over a pipe.
pub async fn answer<S: Leg + 'static>(mut stream: S, state: SharedState) -> Asked {
    let taken = Instant::now();
    // A place among the channels that have not yet asked, or nothing written at all.
    let Some(unasked) = state.unasked.take() else {
        let _ = stream.shutdown().await;
        return Asked::Nothing;
    };
    match run(&mut stream, &state, taken, unasked).await {
        Run::Done => {
            let _ = stream.shutdown().await;
            Asked::Nothing
        }
        Run::Closes(answer, mut rc) => {
            if let Ok(frame) = rc.channel().seal(&answer.encode()) {
                send(&mut stream, &frame).await;
            }
            let _ = stream.shutdown().await;
            Asked::Closed(answer)
        }
        Run::Stand(stand, rc) => stand_at(stream, rc, stand, &state).await,
        Run::Come(sender, mut rc) => {
            let Ok(joined) = rc.channel().seal(&Answer::Joined.encode()) else {
                return Asked::Nothing;
            };
            if !send(&mut stream, &joined).await {
                return Asked::Nothing;
            }
            // The channel ends with the answer that joins: what follows is the circuit's.
            drop(rc);
            // The open that waits takes the connection and carries it, and that is a circuit
            // bridged; if it has gone, the connection ends here and nothing is counted.
            if sender.send(Box::new(stream)).is_ok() {
                state.circuits.joined();
            }
            Asked::Came
        }
        Run::Open(circuit, coming, rc) => carry_open(stream, rc, circuit, coming, &state).await,
        Run::Carry(ask, place, rc, version) => crate::carry::carry(stream, rc, version, *ask, place, &state).await,
    }
}

/// Wait for a holder to come to the circuit an admitted open drew, then join the two.
async fn carry_open<S: Leg + 'static>(
    mut stream: S,
    mut rc: RelayChannel,
    circuit: u64,
    coming: tokio::sync::oneshot::Receiver<crate::circuit::Coming>,
    state: &SharedState,
) -> Asked {
    let mut byte = [0u8; 1];
    let holder = tokio::select! {
        came = tokio::time::timeout(state.circuits.come_wait(), coming) => came.ok().and_then(|c| c.ok()),
        // The caller sends nothing until it is answered: a byte, or its end, ends the circuit.
        _ = stream.read(&mut byte) => None,
    };
    let Some(holder) = holder else {
        state.circuits.cancel(circuit);
        if let Ok(frame) = rc.channel().seal(&Answer::NobodyHolds.encode()) {
            send(&mut stream, &frame).await;
        }
        let _ = stream.shutdown().await;
        return Asked::Closed(Answer::NobodyHolds);
    };
    let Ok(joined) = rc.channel().seal(&Answer::Joined.encode()) else {
        return Asked::Nothing;
    };
    if !send(&mut stream, &joined).await {
        return Asked::Nothing;
    }
    // The channel ends with the answer that joins: what follows is the circuit's.
    drop(rc);
    info!("relay circuit bridged");
    crate::circuit::bridge(Box::new(stream), holder).await;
    Asked::Opened
}

enum Run {
    /// Nothing is answered: the connection closes having been written nothing more.
    Done,
    /// This answer, and then the relay closes.
    Closes(Answer, RelayChannel),
    Stand(Stand, RelayChannel),
    Come(tokio::sync::oneshot::Sender<crate::circuit::Coming>, RelayChannel),
    /// An admitted open: its circuit, and where the holder that comes is handed.
    Open(u64, tokio::sync::oneshot::Receiver<crate::circuit::Coming>, RelayChannel),
    /// An admitted ask to be carried, its place among the carries at once, and the version of the
    /// channel it was made in.
    Carry(Box<Carry>, OwnedSemaphorePermit, RelayChannel, u8),
}

async fn run<S: Leg>(stream: &mut S, state: &SharedState, taken: Instant, unasked: OwnedSemaphorePermit) -> Run {
    let first_by = taken + FIRST_WAIT;
    // The version byte, alone: a version this relay does not speak is answered on it.
    let mut version = [0u8; 1];
    if !matches!(tokio::time::timeout_at(first_by, stream.read_exact(&mut version)).await, Ok(Ok(_))) {
        return Run::Done;
    }
    if !speaks(version[0]) {
        send(stream, &version_answer()).await;
        return Run::Done;
    }
    let Ok(Some(first)) = tokio::time::timeout_at(first_by, read_body(stream)).await else {
        return Run::Done;
    };
    let Ok((mut rc, second)) = RelayChannel::answer(&state.identity.montgomery(), version[0], &first) else {
        return Run::Done;
    };
    if !send(stream, &second).await {
        return Run::Done;
    }
    let read = take_ask(stream, &mut rc, ASK_WAIT).await;
    // The ask is read, or its wait ran out: the channel's place among those not yet asked goes.
    drop(unasked);
    let Some((ask, fresh)) = read else {
        return Run::Done;
    };
    // The kept fresh value serves an open's seal and nothing else: for any other kind it is
    // dropped, zeroed, here.
    let fresh = fresh.filter(|_| ask.first() == Some(&KIND_OPEN));
    match ask.first() {
        Some(&KIND_STAND) => match Stand::decode(&ask) {
            // A stand asks for at most the places the relay gives one reservation.
            Ok(stand) if stand.places <= MAX_PLACES && verifies(rc.hash(), &stand) => {
                Run::Stand(stand, rc)
            }
            _ => Run::Closes(Answer::NotAdmitted, rc),
        },
        Some(&KIND_COME) => match Come::decode(&ask).ok().and_then(|c| state.circuits.come(&c.value)) {
            Some(sender) => Run::Come(sender, rc),
            None => Run::Closes(Answer::NotAdmitted, rc),
        },
        Some(&KIND_OPEN) => match open_at(state, &rc, &ask, fresh) {
            Ok((circuit, coming)) => Run::Open(circuit, coming, rc),
            Err(answer) => Run::Closes(answer, rc),
        },
        Some(&KIND_CARRY) => match carry_at(state, &rc, &ask) {
            Ok((carry, place)) => Run::Carry(Box::new(carry), place, rc, version[0]),
            Err(answer) => Run::Closes(answer, rc),
        },
        Some(&KIND_OPERATOR) => {
            let answer = operator_at(state, &rc, &ask);
            state.operator_asks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            info!(answer = operator_answer_kind(&answer), "an operator's ask was answered");
            Run::Closes(answer, rc)
        }
        // An ask of a kind this relay does not serve, whatever follows its kind.
        _ => Run::Closes(Answer::NotAdmitted, rc),
    }
}

/// The one ask, read within `wait`, opened under the channel, with the relay's kept fresh value.
/// The value is taken from the channel here whatever happens: on reading any ask, of whatever
/// kind, it is handed back with the ask for an open's seal (and dropped by the caller for any
/// other kind), and when the wait runs out, the connection ends first or the frame does not open
/// it is dropped, zeroed, here.
pub(crate) async fn take_ask<S: AsyncRead + Unpin>(
    stream: &mut S,
    rc: &mut RelayChannel,
    wait: Duration,
) -> Option<(Vec<u8>, Option<FreshPrivate>)> {
    let body = tokio::time::timeout(wait, read_body(stream)).await;
    let fresh = rc.take_fresh();
    let ask = rc.channel().open(&body.ok()??).ok()?;
    Some((ask, fresh))
}

/// What an operator said, answered. Of an ask of the one length that names a key by the tree's
/// one rule, the operators are read and the one signature checked under the key named, whichever
/// it is, before anything is answered; any other is not admitted before either. Not admitted is
/// given here, in the one form, for every refusal; otherwise the answer is the rule's
/// ([`crate::admission::Admission::answer_operator`]), and a kept set drops what the rule it now
/// holds would not let stand.
pub(crate) fn operator_at(state: &SharedState, rc: &RelayChannel, ask: &[u8]) -> Answer {
    let Ok(named) = OperatorAsk::named(ask) else {
        return Answer::NotAdmitted;
    };
    // Bytes that are no key by the tree's rule: refused before any signature is checked.
    if kotton_ed25519::VerifyingKey::from_bytes(&named.key).is_err() {
        return Answer::NotAdmitted;
    }
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&named.key) else {
        return Answer::NotAdmitted;
    };
    let operator = state.admission.is_operator(&hex_of(&named.key));
    let signature = ed25519_dalek::Signature::from_bytes(&named.signature);
    let signed = crate::auth::check(&key, &operator_signing_input(rc.hash(), named.signed), &signature).is_ok();
    let (operator, signed) = std::hint::black_box((operator, signed));
    if !(operator && signed) {
        return Answer::NotAdmitted;
    }
    let Ok(ask) = OperatorAsk::decode(ask) else {
        return Answer::NotAdmitted;
    };
    Answer::Operator(state.admission.answer_operator(&ask.says, |rule| {
        // What the relay holds is asked the rule it now keeps: a reservation made under a wider
        // rule is not carried past the set that narrowed it.
        let dropped = state
            .circuits
            .drop_unadmitted(|label, p| rule.admits_stand(&p.hash, label, p.tag.as_ref()));
        if dropped > 0 {
            info!(dropped, "reservations the rule now held does not let stand were ended");
        }
    }))
}

/// Which kind an answer to an operator's ask is, for the one line written of it.
fn operator_answer_kind(answer: &Answer) -> &'static str {
    match answer {
        Answer::Operator(OperatorAnswer::Rule(_)) => "the rule",
        Answer::Operator(OperatorAnswer::NoKeyTheRuleReads(_)) => "not kept: no key the rule reads",
        Answer::Operator(OperatorAnswer::OpensStands(_)) => "not kept: the key to open stands",
        Answer::Operator(OperatorAnswer::CouldNotKeep(_)) => "not kept: could not keep it",
        _ => "not admitted",
    }
}

/// Bytes as lower-case hex, as the operators' file writes a key: compared in memory, and written
/// nowhere.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An ask to be carried, admitted: in its one form (a list that is a list, padding that is zeros),
/// its tag one the rule reads under a key that lets its holder stand, and a place free among the
/// carries at once. Not admitted is given for the first two, in the one form, and nothing is
/// connected to; full for the third.
fn carry_at(state: &SharedState, rc: &RelayChannel, ask: &[u8]) -> Result<(Carry, OwnedSemaphorePermit), Answer> {
    let carry = Carry::decode(ask).map_err(|_| Answer::NotAdmitted)?;
    if !state.admission.admit_carry(rc.hash(), carry.far.as_ref(), carry.list.as_bytes(), &carry.tag) {
        return Err(Answer::NotAdmitted);
    }
    let place = state.outward.place().ok_or(Answer::Full)?;
    Ok((carry, place))
}

/// An open, answered: admitted by the rule ([`admitted_open`]), then the door it names, read
/// once, as it is told. Not admitted is given here and nowhere else for an open, whether the rule
/// refused it or it carried no tag and no door for strangers stands under its label; a door whose
/// last holder has just gone is one nobody holds, and one whose holders have no place free is
/// full.
fn open_at(
    state: &SharedState,
    rc: &RelayChannel,
    ask: &[u8],
    fresh: Option<FreshPrivate>,
) -> Result<(u64, tokio::sync::oneshot::Receiver<crate::circuit::Coming>), Answer> {
    let told = admitted_open(state, rc, ask, fresh).map(|(open, opener)| state.circuits.try_open(&open.door, opener));
    match told {
        Some(Ok(circuit)) => Ok(circuit),
        Some(Err(NotTold::NobodyHolds)) => Err(Answer::NobodyHolds),
        Some(Err(NotTold::Full)) => Err(Answer::Full),
        None | Some(Err(NotTold::NotForStrangers)) => Err(Answer::NotAdmitted),
    }
}

/// An open, admitted: its seal opened under the relay's key and `fresh`, the value kept for this
/// channel; its form read; its signature the caller's over the channel's hash and the door's
/// label, by the tree's one strict check; and a tag the rule reads over the hash and both labels,
/// or none, which admits it as a stranger's ([`Opener::Stranger`]). `None` is not admitted, in
/// the one form whichever of these failed.
///
/// **One form and one work.** Each of the three is read whatever the one before it found: a seal
/// that does not open, or whose plaintext does not hold an open's form, is read on as
/// [`stand_in_open`], whose signature (in its form, by the stand-in key over another message) is
/// verified to the equation and whose tag the rule reads as any open's are, and a caller's label
/// that the tree's rule does not take as a key is checked under the stand-in's key. So a refused
/// open costs the relay one unseal, one signature verified and the rule's reading, whichever of the
/// seal, the signature and the tag refused it, and the rule reads a tag under every key it holds
/// whether or not one came (`admission::RuleState::admits_open`). This is the default taken where
/// it was left open whether the three refusals are one time too: they are one work, which is what
/// the relay can make one; how long that work takes on a given machine is not held by a case.
fn admitted_open(
    state: &SharedState,
    rc: &RelayChannel,
    ask: &[u8],
    fresh: Option<FreshPrivate>,
) -> Option<(Open, Opener)> {
    let hash = *rc.hash();
    let sealed = OpenAsk::decode(ask).ok()?;
    let opened = fresh
        .and_then(|fresh| kotton_handshake::seal::unseal(&state.identity.montgomery(), fresh, &hash, &sealed.sealed).ok())
        .and_then(|plain| Open::decode(&plain).ok());
    let read = opened.clone().unwrap_or_else(stand_in_open);
    let signed = open_signature_holds(&hash, &read);
    let opener = state.admission.admit_open(&hash, &read.caller, &read.door, read.tag.as_ref());
    let (signed, opener) = std::hint::black_box((signed, opener));
    match (opened, signed, opener) {
        (Some(open), true, Ok(opener)) => Some((open, opener)),
        _ => None,
    }
}

/// The open a refused seal is read on as, so the signature and the tag are checked for it as for
/// any: a caller's label that is a key by the tree's rule, a signature in its form (the stand-in
/// key's own over [`STAND_IN_MESSAGE`], so its check reaches the equation and fails there), and a
/// tag.
fn stand_in_open() -> Open {
    Open { door: [0; 32], caller: STAND_IN_KEY, signature: STAND_IN_SIGNATURE, tag: Some([0; 32]) }
}

/// What the stand-in key signed: no open's signing input, which begins with the open's domain.
/// Read by the case that holds [`STAND_IN_SIGNATURE`] to it; the relay signs nothing.
#[cfg_attr(not(test), allow(dead_code))]
const STAND_IN_MESSAGE: &[u8] = b"kotton-relay-stand-in";

/// The stand-in key: the Ed25519 public key of the seed `[0x5a; 32]`, fixed here so the relay
/// derives nothing and signs nothing to make it.
const STAND_IN_KEY: [u8; 32] = [0x0d, 0x75, 0x50, 0x75, 0x4e, 0x08, 0x00, 0xa5, 0xd2, 0x37, 0xee, 0xf5, 0x82, 0x60, 0x35, 0x76, 0x6b, 0x9b, 0x3e, 0x5a, 0x15, 0x86, 0x8a, 0x94, 0x0a, 0xb2, 0x89, 0x95, 0x87, 0x88, 0xe3, 0xb0];

/// The stand-in key's signature over [`STAND_IN_MESSAGE`], fixed: a signature whose `R` and `S`
/// are in their form, so checked over anything else it is refused at the equation and not before.
const STAND_IN_SIGNATURE: [u8; 64] = [0xd6, 0x61, 0xa0, 0x3e, 0x1d, 0xdb, 0x38, 0xd6, 0x68, 0x04, 0x0a, 0xdd, 0x48, 0x90, 0xa9, 0xf4, 0xdd, 0x04, 0xba, 0xdf, 0x7b, 0x09, 0xd2, 0xfe, 0xdc, 0x7f, 0x9d, 0xa3, 0xbd, 0xcb, 0x94, 0x36, 0x43, 0x5c, 0xac, 0x1f, 0x95, 0xad, 0x5a, 0x83, 0x99, 0x67, 0xe4, 0x32, 0x8b, 0x4a, 0x44, 0x7f, 0xec, 0x4e, 0xbc, 0xf1, 0xf7, 0x1f, 0x10, 0x51, 0x8d, 0xa2, 0xb5, 0xfd, 0x5f, 0xac, 0xed, 0x05];

/// The key a caller's label that is no key by the tree's rule is checked under, so its check
/// costs what any costs.
fn stand_in_key() -> ed25519_dalek::VerifyingKey {
    ed25519_dalek::VerifyingKey::from_bytes(&STAND_IN_KEY).expect("the stand-in key is a key")
}

/// Whether `open`'s signature is its caller's over the channel of `hash` and the door's label, by
/// [`open_signing_input`] and the tree's one strict check. A label is a key where the tree's rule
/// takes it (`kotton_ed25519::VerifyingKey::from_bytes`); one it refuses, whether or not the
/// library decodes it, is checked under [`stand_in_key`] and refused.
fn open_signature_holds(hash: &[u8; 32], open: &Open) -> bool {
    let is_key = kotton_ed25519::VerifyingKey::from_bytes(&open.caller).is_ok();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&open.caller).ok().filter(|_| is_key);
    let signature = ed25519_dalek::Signature::from_bytes(&open.signature);
    let checked = crate::auth::check(&key.unwrap_or_else(stand_in_key), &open_signing_input(hash, &open.door), &signature);
    std::hint::black_box(key.is_some()) && checked.is_ok()
}

/// Whether `stand`'s signature is its label's over the channel of `hash` and that label: the
/// relay's own verifier, by [`stand_signing_input`] and the tree's one strict check.
pub(crate) fn verifies(hash: &[u8; 32], stand: &Stand) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&stand.label) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&stand.signature);
    crate::auth::check(&key, &stand_signing_input(hash, &stand.label), &signature).is_ok()
}

/// A holder whose stand verified: the rule, then the reservation, then the frames.
async fn stand_at<S: Leg>(mut stream: S, mut rc: RelayChannel, stand: Stand, state: &SharedState) -> Asked {
    let hash = *rc.hash();
    let presented = Presented { hash, tag: stand.tag };
    // The door and the holding are one step: a set waits for it, so a reservation is never
    // taken under a rule the set's sweep has already passed.
    let reserved = state.admission.admit_stand_then(&hash, &stand.label, stand.tag.as_ref(), || {
        state.circuits.reserve(stand.label, presented, stand.places, stand.for_strangers)
    });
    let answer = match &reserved {
        Err(_) => Answer::NotAdmitted,
        Ok(None) => Answer::Full,
        Ok(Some(_)) => Answer::Stands,
    };
    let Ok(frame) = rc.channel().seal(&answer.encode()) else {
        if let Ok(Some((generation, _))) = reserved {
            state.circuits.release(&stand.label, generation);
        }
        let _ = stream.shutdown().await;
        return Asked::Nothing;
    };
    let wrote = send(&mut stream, &frame).await;
    let Ok(Some((generation, mut values))) = reserved else {
        let _ = stream.shutdown().await;
        return Asked::Closed(answer);
    };
    info!(active = state.circuits.reservation_count(), "a holder stands");
    let (mut from_holder, mut to_holder) = tokio::io::split(stream);
    if wrote {
        let mut byte = [0u8; 1];
        loop {
            tokio::select! {
                value = values.recv() => {
                    let Some(value) = value else { break };
                    let Ok(frame) = rc.channel().seal(&Coming { value }.encode()) else { break };
                    if !send(&mut to_holder, &frame).await {
                        break;
                    }
                }
                // The channel carries one ask: whatever the holder sends after it is not read
                // as one, and ends the reservation.
                _ = from_holder.read(&mut byte) => break,
            }
        }
    }
    state.circuits.release(&stand.label, generation);
    let _ = to_holder.shutdown().await;
    info!(active = state.circuits.reservation_count(), "a holder no longer stands");
    Asked::Stood
}

// ---------------------------------------------------------------------------
// The WebSocket as bytes
// ---------------------------------------------------------------------------

/// A binary WebSocket as an `AsyncRead + AsyncWrite` byte stream: each write is one binary
/// message, reads drain binary messages in order, other messages are passed over, and a close
/// or the stream's end is the end of the bytes.
pub struct WsBytes {
    inner: WebSocket,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl WsBytes {
    pub fn new(inner: WebSocket) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

impl AsyncRead for WsBytes {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    this.read_buf = data;
                    this.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(std::io::Error::other(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsBytes {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.inner).start_send(Message::Binary(data.to_vec())) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_flush(cx)
            .map_err(std::io::Error::other)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_close(cx)
            .map_err(std::io::Error::other)
    }
}

#[cfg(test)]
#[path = "channel_tests.rs"]
pub(crate) mod tests;
