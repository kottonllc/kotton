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
//!    joins, and the connection then carries the circuit's bytes as they are. Any other kind,
//!    or an ask out of its one form, is answered not admitted, in the one form. After any answer
//!    but one that joins or lets a holder stand, the relay closes.
//!
//! **One ask, one answer.** Nothing a holder sends after its stand is read as an ask: the relay
//! ends the reservation and closes on any byte the holder sends on that channel. This is the
//! default taken where kotton-protocol leaves open how a holder shows it still stands on an
//! idle channel; a holder sends nothing there.
//!
//! **A value nobody holds.** An ask to come whose value is not one the relay drew, or has ended,
//! is answered not admitted: the one form a caller that lacks what admits it is answered with.
//!
//! **Full.** A stand the relay has no room for (its reservations, or a label's holders, at their
//! bound) is answered full, which says to try again.
//!
//! **Places.** A stand asks for at most [`MAX_PLACES`] circuits at once; one that asks for more
//! is answered not admitted. The relay bounds a reservation's places itself.
//!
//! **No door for strangers yet.** A stand that says its door is for strangers is answered not
//! admitted until that door is built. The ask keeps the byte, and its golden encoding is
//! unchanged.
//!
//! **The waits' starts.** The first wait is counted from the upgrade, when the relay takes the
//! connection; the ask's ten seconds from the relay's second message.
//!
//! **What is bounded.** What the route reads of a caller it has not admitted is bounded to the
//! channel's frames ([`MAX_MESSAGE`]).
//!
//! **No clock.** Nothing here reads the time to admit an ask: what a stand is made over is the
//! channel's hash. The waits are the relay's own, on its connection.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use futures_util::{Sink, Stream};
use kotton_handshake::relay::{speaks, version_answer, RelayChannel};
use kotton_wire::relay::{stand_signing_input, Answer, Come, Coming, Stand, KIND_COME, KIND_STAND};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;
use tracing::info;

use crate::circuit::{Leg, Presented, MAX_PLACES};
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

/// `GET /relay`: the channel.
pub async fn channel_handler(State(state): State<SharedState>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            answer(WsBytes::new(socket), state).await;
        })
}

/// One frame's body behind its two-byte length; `None` where the stream ended or failed first.
async fn read_body<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> bool {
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
}

/// Answer one connection's channel. Generic over the bytes, so a test can run it over a pipe.
pub async fn answer<S: Leg + 'static>(mut stream: S, state: SharedState) -> Asked {
    let taken = Instant::now();
    match run(&mut stream, &state, taken).await {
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
    }
}

enum Run {
    /// Nothing is answered: the connection closes having been written nothing more.
    Done,
    /// This answer, and then the relay closes.
    Closes(Answer, RelayChannel),
    Stand(Stand, RelayChannel),
    Come(tokio::sync::oneshot::Sender<crate::circuit::Coming>, RelayChannel),
}

async fn run<S: Leg>(stream: &mut S, state: &SharedState, taken: Instant) -> Run {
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
    let Some(ask) = take_ask(stream, &mut rc, ASK_WAIT).await else {
        return Run::Done;
    };
    match ask.first() {
        Some(&KIND_STAND) => match Stand::decode(&ask) {
            // A door for strangers is not built yet, and a stand asks for at most the places
            // the relay gives one reservation.
            Ok(stand) if !stand.for_strangers && stand.places <= MAX_PLACES && verifies(rc.hash(), &stand) => {
                Run::Stand(stand, rc)
            }
            _ => Run::Closes(Answer::NotAdmitted, rc),
        },
        Some(&KIND_COME) => match Come::decode(&ask).ok().and_then(|c| state.circuits.come(&c.value)) {
            Some(sender) => Run::Come(sender, rc),
            None => Run::Closes(Answer::NotAdmitted, rc),
        },
        // An ask of a kind this relay does not serve, whatever follows its kind.
        _ => Run::Closes(Answer::NotAdmitted, rc),
    }
}

/// The one ask, read within `wait`, opened under the channel. The relay's kept fresh value is
/// taken and dropped here whatever happens: on reading any ask, of whatever kind, and when the
/// wait runs out or the connection ends first.
pub(crate) async fn take_ask<S: AsyncRead + Unpin>(
    stream: &mut S,
    rc: &mut RelayChannel,
    wait: Duration,
) -> Option<Vec<u8>> {
    let body = tokio::time::timeout(wait, read_body(stream)).await;
    drop(rc.take_fresh());
    rc.channel().open(&body.ok()??).ok()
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
        state.circuits.reserve(stand.label, presented, stand.places)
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
