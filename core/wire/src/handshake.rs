// SPDX-License-Identifier: AGPL-3.0-or-later
//! The bytes the handshake carries inside its channel (kotton-protocol's *One handshake
//! admits a device, by the identity's log*).
//!
//! The handshake itself, its version byte, its prologue and its three Noise messages, is
//! `core/handshake`'s. What is here is what crosses sealed once Noise has keyed the channel,
//! each with one fixed binary encoding:
//!
//! - [`ThirdPayload`]: the payload of the third message. The identity the initiator acts for,
//!   or none; the latest event of that identity's log it holds, or none; the versions it
//!   speaks. Every field has a fixed place and an absent one is zeros, so the payload is
//!   [`THIRD_PAYLOAD_LEN`] bytes whoever sends it: a device, an operator, or one with a claim
//!   to make. The path cannot tell them apart by its length.
//! - [`AnswerPayload`]: the payload of the third message where a host answers an ask made on its
//!   home network, of that one length too. It carries where the host listens there, and the
//!   host's own key. No frame follows it.
//! - [`ResponderFrame`]: the responder's first frame, to any initiator that completed the
//!   handshake. It states the versions the responder speaks, and either that the initiator is
//!   admitted (with the latest event the responder holds, or none) or the one ask for events,
//!   which reads the same whatever the reason it was asked.
//! - [`AskReply`]: the frame an initiator sends in answer to that ask. It begins with one
//!   kind byte: [`KIND_EVENTS`] for its events, at most [`MAX_EVENTS`] or none, or
//!   [`KIND_RECOVERY_CLAIM`] for a [`RecoveryClaim`] in their place. An event is carried as
//!   the bytes of its canonical form, and a claim as its bytes; this module reads neither.
//! - [`split_message`] and [`MessageReader`]: one request, or one answer, across as many
//!   transport frames as it takes.
//!
//! Nothing here but an [`AnswerPayload`] names a key. The initiator's static key reaches the
//! responder through the pattern, and the one an answer names is that key in its Ed25519 form.

use std::net::{IpAddr, SocketAddr};

use thiserror::Error;

/// The handshake's version this tree speaks. There is no version before it.
pub const VERSION_1: u8 = 1;

/// The longest frame, its two-byte length excluded: the most two bytes can say.
pub const MAX_FRAME_LEN: usize = 65535;

/// The tag ChaCha20-Poly1305 appends to every sealed frame.
pub const TAG_LEN: usize = 16;

/// The most plaintext one transport frame carries.
pub const MAX_FRAME_PLAINTEXT: usize = MAX_FRAME_LEN - TAG_LEN;

/// The most events one [`AskReply`] carries.
pub const MAX_EVENTS: usize = 64;

/// The longest request or answer [`split_message`] frames, its length prefix excluded. The
/// same bound the transports this channel replaces put on one message.
pub const MAX_MESSAGE_LEN: usize = 10 * 1024 * 1024;

/// One malformed or over-long value. The channel closes on any of them, the same way.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Malformed {
    #[error("the bytes are not this value's length")]
    Length,
    #[error("a tag byte is not one this value defines")]
    Tag,
    #[error("an absent field is not zeros")]
    NotZero,
    #[error("the version set is empty or names version 0")]
    Versions,
    #[error("an address has no port")]
    NoPort,
    #[error("an event is named without the identity it belongs to")]
    EventWithoutIdentity,
    #[error("more events than one frame carries")]
    TooManyEvents,
    #[error("an event is empty")]
    EmptyEvent,
    #[error("the value does not fit one frame")]
    TooLong,
}

// ── Versions ──────────────────────────────────────────────────────────────────

/// The length of a [`Versions`] on the wire.
pub const VERSIONS_LEN: usize = 32;

/// A set of handshake versions, as 256 bits: version `v` is bit `v % 8` of byte `v / 8`.
/// Version 0 is never in it, and it is never empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions([u8; VERSIONS_LEN]);

impl Versions {
    /// The set holding exactly these versions. `None` where one is 0 or none is given.
    pub fn of(versions: &[u8]) -> Option<Self> {
        let mut bits = [0u8; VERSIONS_LEN];
        for &v in versions {
            if v == 0 {
                return None;
            }
            bits[usize::from(v / 8)] |= 1 << (v % 8);
        }
        Self::from_bytes(bits).ok()
    }

    /// The versions this tree speaks.
    pub fn spoken() -> Self {
        Self::of(&[VERSION_1]).expect("version 1 is a version")
    }

    pub fn contains(&self, v: u8) -> bool {
        self.0[usize::from(v / 8)] & (1 << (v % 8)) != 0
    }

    /// The latest version both sets hold, if any.
    pub fn latest_common(&self, other: &Versions) -> Option<u8> {
        (1..=u8::MAX)
            .rev()
            .find(|&v| self.contains(v) && other.contains(v))
    }

    pub fn to_bytes(&self) -> [u8; VERSIONS_LEN] {
        self.0
    }

    pub fn from_bytes(bits: [u8; VERSIONS_LEN]) -> Result<Self, Malformed> {
        if bits[0] & 1 != 0 || bits.iter().all(|&b| b == 0) {
            return Err(Malformed::Versions);
        }
        Ok(Self(bits))
    }
}

// ── An event, named ───────────────────────────────────────────────────────────

/// One event of an identity's log, named by its sequence number and its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRef {
    pub seq: u64,
    pub digest: [u8; 32],
}

/// The length of an optional [`EventRef`] on the wire: a presence byte, the sequence number
/// as eight bytes most significant first, and the digest.
const EVENT_REF_LEN: usize = 1 + 8 + 32;

fn put_event(out: &mut Vec<u8>, event: Option<&EventRef>) {
    match event {
        Some(e) => {
            out.push(1);
            out.extend_from_slice(&e.seq.to_be_bytes());
            out.extend_from_slice(&e.digest);
        }
        None => out.extend_from_slice(&[0u8; EVENT_REF_LEN]),
    }
}

fn take_event(bytes: &[u8]) -> Result<Option<EventRef>, Malformed> {
    debug_assert_eq!(bytes.len(), EVENT_REF_LEN);
    match bytes[0] {
        0 if bytes[1..].iter().all(|&b| b == 0) => Ok(None),
        0 => Err(Malformed::NotZero),
        1 => Ok(Some(EventRef {
            seq: u64::from_be_bytes(bytes[1..9].try_into().expect("eight bytes")),
            digest: bytes[9..].try_into().expect("32 bytes"),
        })),
        _ => Err(Malformed::Tag),
    }
}

// ── The third message's payload ───────────────────────────────────────────────

/// The length of a [`ThirdPayload`] on the wire, whoever sends it.
pub const THIRD_PAYLOAD_LEN: usize = 1 + 32 + EVENT_REF_LEN + VERSIONS_LEN;

/// The payload of the handshake's third message.
///
/// On the wire: a presence byte and the 32 bytes of the identity's identifier (its
/// inception's digest), the latest event as [`EventRef`] with its presence byte, then
/// [`Versions`]. An absent field is its presence byte 0 and zeros.
///
/// It does not belong in a log line on refusal: it names the identity an initiator acts for
/// and where its log stands, and a responder that writes it down on a refusal keeps the record
/// the handshake was built not to show. It derives `Debug` for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThirdPayload {
    /// The identity the initiator acts for, as its inception's digest; `None` for one that
    /// names none (an operator, a contact's door, a device that holds only a recovery
    /// authority).
    pub identity: Option<[u8; 32]>,
    /// The latest event of that identity's log the initiator holds.
    pub latest: Option<EventRef>,
    /// The versions the initiator speaks.
    pub versions: Versions,
}

impl ThirdPayload {
    pub fn encode(&self) -> [u8; THIRD_PAYLOAD_LEN] {
        let mut out = Vec::with_capacity(THIRD_PAYLOAD_LEN);
        match &self.identity {
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id);
            }
            None => out.extend_from_slice(&[0u8; 33]),
        }
        put_event(&mut out, self.latest.as_ref());
        out.extend_from_slice(&self.versions.to_bytes());
        out.try_into()
            .expect("the layout is THIRD_PAYLOAD_LEN bytes")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() != THIRD_PAYLOAD_LEN {
            return Err(Malformed::Length);
        }
        let identity = match bytes[0] {
            0 if bytes[1..33].iter().all(|&b| b == 0) => None,
            0 => return Err(Malformed::NotZero),
            1 => Some(bytes[1..33].try_into().expect("32 bytes")),
            _ => return Err(Malformed::Tag),
        };
        let latest = take_event(&bytes[33..33 + EVENT_REF_LEN])?;
        if latest.is_some() && identity.is_none() {
            return Err(Malformed::EventWithoutIdentity);
        }
        let versions = Versions::from_bytes(
            bytes[33 + EVENT_REF_LEN..]
                .try_into()
                .expect("VERSIONS_LEN bytes"),
        )?;
        Ok(Self {
            identity,
            latest,
            versions,
        })
    }
}

// ── The payload of an answer to an ask ────────────────────────────────────────

/// The payload of the handshake's third message where its initiator is a host that answers an
/// ask on its home network: where it listens there, and the host's own key. It names nobody else.
/// The pattern delivers that key in its Montgomery form, which a key and its negative share; this
/// is the form a host is kept by. It is the host's word until its reader finds its Montgomery form
/// to be the key the pattern delivered. A key and its negative have one Montgomery form and one
/// holder; a reader that seeks no key takes whichever is named.
///
/// On the wire: a first byte 2, which no [`ThirdPayload`] has; the address's length, 4 or 16; 16
/// bytes that are the address and then zeros; the port as two bytes, most significant first, never
/// 0; the key's 32 bytes; and zeros to [`THIRD_PAYLOAD_LEN`], so every third message is one length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnswerPayload {
    pub at: SocketAddr,
    /// The Ed25519 key of the host that answers.
    pub key: [u8; 32],
}

impl AnswerPayload {
    pub fn encode(&self) -> [u8; THIRD_PAYLOAD_LEN] {
        let mut out = [0u8; THIRD_PAYLOAD_LEN];
        out[0] = 2;
        match self.at.ip() {
            IpAddr::V4(ip) => {
                out[1] = 4;
                out[2..6].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out[1] = 16;
                out[2..18].copy_from_slice(&ip.octets());
            }
        }
        out[18..20].copy_from_slice(&self.at.port().to_be_bytes());
        out[20..52].copy_from_slice(&self.key);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() != THIRD_PAYLOAD_LEN {
            return Err(Malformed::Length);
        }
        let address: [u8; 16] = bytes[2..18].try_into().expect("16 bytes");
        let (ip, unused) = match (bytes[0], bytes[1]) {
            (2, 4) => (IpAddr::from([address[0], address[1], address[2], address[3]]), &address[4..]),
            (2, 16) => (IpAddr::from(address), &address[16..]),
            _ => return Err(Malformed::Tag),
        };
        let port = u16::from_be_bytes([bytes[18], bytes[19]]);
        if port == 0 {
            return Err(Malformed::NoPort);
        }
        if unused.iter().chain(&bytes[52..]).any(|&b| b != 0) {
            return Err(Malformed::NotZero);
        }
        Ok(Self { at: SocketAddr::new(ip, port), key: bytes[20..52].try_into().expect("32 bytes") })
    }
}

// ── The responder's first frame ───────────────────────────────────────────────

/// What the responder answers the third message with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The initiator is admitted. `latest` is the latest event the responder holds of the
    /// identity's log, or `None` where it admits the key by no log.
    Admitted { latest: Option<EventRef> },
    /// The one ask for events: the same bytes whatever the reason it was asked.
    AskForEvents,
}

/// The length of a [`ResponderFrame`] on the wire, whichever its answer.
pub const RESPONDER_FRAME_LEN: usize = 1 + VERSIONS_LEN + EVENT_REF_LEN;

/// The responder's first frame: the versions it speaks, and its answer.
///
/// On the wire: a tag byte (1 admitted, 2 the ask), [`Versions`], then the latest event as
/// an [`EventRef`] with its presence byte, which is zeros for the ask. Both answers are one
/// length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponderFrame {
    pub versions: Versions,
    pub answer: Answer,
}

impl ResponderFrame {
    pub fn encode(&self) -> [u8; RESPONDER_FRAME_LEN] {
        let mut out = Vec::with_capacity(RESPONDER_FRAME_LEN);
        let latest = match &self.answer {
            Answer::Admitted { latest } => {
                out.push(1);
                latest.as_ref()
            }
            Answer::AskForEvents => {
                out.push(2);
                None
            }
        };
        out.extend_from_slice(&self.versions.to_bytes());
        put_event(&mut out, latest);
        out.try_into()
            .expect("the layout is RESPONDER_FRAME_LEN bytes")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() != RESPONDER_FRAME_LEN {
            return Err(Malformed::Length);
        }
        let versions =
            Versions::from_bytes(bytes[1..1 + VERSIONS_LEN].try_into().expect("VERSIONS_LEN"))?;
        let latest = take_event(&bytes[1 + VERSIONS_LEN..])?;
        let answer = match bytes[0] {
            1 => Answer::Admitted { latest },
            2 if latest.is_none() => Answer::AskForEvents,
            2 => return Err(Malformed::NotZero),
            _ => return Err(Malformed::Tag),
        };
        Ok(Self { versions, answer })
    }
}

// ── The frame that answers the ask ────────────────────────────────────────────

/// The kind byte of an [`AskReply`] that carries events.
pub const KIND_EVENTS: u8 = 1;

/// The kind byte of an [`AskReply`] that carries a recovery claim.
pub const KIND_RECOVERY_CLAIM: u8 = 2;

/// The length of a [`RecoveryClaim`] on the wire.
pub const RECOVERY_CLAIM_LEN: usize = 32 + 32;

/// A recovery claim, carried as an opaque body of [`RECOVERY_CLAIM_LEN`] bytes.
///
/// What a claim carries is the public key of the recovery authority its maker holds, then the
/// tag, 32 bytes each (the handshake page's *Recovery keeps its door*). kotton-protocol has no
/// type for it yet, so this module carries the bytes in that order and checks neither: the
/// caller that checks a claim reads the key by [`RecoveryClaim::key`] and checks the tag by
/// [`RecoveryClaim::tag_matches`], which compares in constant time, as the handshake page
/// requires of the check. Its `Debug` shows neither part.
#[derive(Clone, Copy)]
pub struct RecoveryClaim {
    key: [u8; 32],
    tag: [u8; 32],
}

impl RecoveryClaim {
    /// The claim of the authority whose public key is `key`, with `tag`.
    pub fn new(key: [u8; 32], tag: [u8; 32]) -> Self {
        Self { key, tag }
    }

    /// The public key of the authority the claim is made under.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The tag, as the claim's maker sent it.
    pub fn tag(&self) -> &[u8; 32] {
        &self.tag
    }

    /// Whether the tag is `expected`, compared in constant time, as the handshake page requires
    /// of the check: how long the comparison takes says nothing of where the two differ.
    pub fn tag_matches(&self, expected: &[u8; 32]) -> bool {
        use subtle::ConstantTimeEq;
        self.tag.ct_eq(expected).into()
    }

    fn to_bytes(self) -> [u8; RECOVERY_CLAIM_LEN] {
        let mut out = [0u8; RECOVERY_CLAIM_LEN];
        out[..32].copy_from_slice(&self.key);
        out[32..].copy_from_slice(&self.tag);
        out
    }

    fn from_body(body: &[u8]) -> Result<Self, Malformed> {
        if body.len() != RECOVERY_CLAIM_LEN {
            return Err(Malformed::Length);
        }
        Ok(Self::new(
            body[..32].try_into().expect("32 bytes"),
            body[32..].try_into().expect("32 bytes"),
        ))
    }
}

impl std::fmt::Debug for RecoveryClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryClaim").finish_non_exhaustive()
    }
}

/// The frame an initiator sends when the responder asks for its events: the events, or a
/// recovery claim in their place.
///
/// On the wire: one kind byte, [`KIND_EVENTS`] or [`KIND_RECOVERY_CLAIM`], then the body.
/// An events body is, for each event, its length as two bytes most significant first, then
/// its bytes; no count, so an initiator that holds no event sends the kind byte alone. A
/// claim's body is its [`RECOVERY_CLAIM_LEN`] bytes. A frame with no kind byte, or with any
/// other kind, is refused. It derives no equality, since a claim has none; a caller matches
/// on it.
#[derive(Clone, Debug)]
pub enum AskReply {
    /// At most [`MAX_EVENTS`], in the log's order. Each is the bytes of one event: today's log
    /// as each event's JSON, until a connection carries the log that names devices, whose events
    /// are [`crate::kel::DeviceKelEvent`]'s fixed bytes.
    Events(Vec<Vec<u8>>),
    /// A recovery claim, in place of events.
    Claim(RecoveryClaim),
}

impl AskReply {
    /// The events reply for the latest events of `log` (oldest first): as many as one frame
    /// holds beside its kind byte, and at most [`MAX_EVENTS`].
    pub fn latest_of(log: &[Vec<u8>]) -> Self {
        let mut taken = 0usize;
        let mut len = 1usize;
        for event in log.iter().rev() {
            let next = len + 2 + event.len();
            if taken == MAX_EVENTS || event.is_empty() || next > MAX_FRAME_PLAINTEXT {
                break;
            }
            len = next;
            taken += 1;
        }
        Self::Events(log[log.len() - taken..].to_vec())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Malformed> {
        match self {
            Self::Events(events) => {
                if events.len() > MAX_EVENTS {
                    return Err(Malformed::TooManyEvents);
                }
                let mut out = vec![KIND_EVENTS];
                for event in events {
                    if event.is_empty() {
                        return Err(Malformed::EmptyEvent);
                    }
                    let len = u16::try_from(event.len()).map_err(|_| Malformed::TooLong)?;
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(event);
                }
                if out.len() > MAX_FRAME_PLAINTEXT {
                    return Err(Malformed::TooLong);
                }
                Ok(out)
            }
            Self::Claim(claim) => {
                let mut out = Vec::with_capacity(1 + RECOVERY_CLAIM_LEN);
                out.push(KIND_RECOVERY_CLAIM);
                out.extend_from_slice(&claim.to_bytes());
                Ok(out)
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() > MAX_FRAME_PLAINTEXT {
            return Err(Malformed::TooLong);
        }
        let Some((&kind, mut body)) = bytes.split_first() else {
            return Err(Malformed::Length);
        };
        match kind {
            KIND_EVENTS => {
                let mut events = Vec::new();
                while !body.is_empty() {
                    if events.len() == MAX_EVENTS {
                        return Err(Malformed::TooManyEvents);
                    }
                    if body.len() < 2 {
                        return Err(Malformed::Length);
                    }
                    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
                    if len == 0 {
                        return Err(Malformed::EmptyEvent);
                    }
                    let rest = &body[2..];
                    if rest.len() < len {
                        return Err(Malformed::Length);
                    }
                    events.push(rest[..len].to_vec());
                    body = &rest[len..];
                }
                Ok(Self::Events(events))
            }
            KIND_RECOVERY_CLAIM => Ok(Self::Claim(RecoveryClaim::from_body(body)?)),
            _ => Err(Malformed::Tag),
        }
    }
}

// ── A request across transport frames ─────────────────────────────────────────

/// The plaintexts of the transport frames that carry `message`, one request or one answer.
///
/// The message is its length as four bytes most significant first, then its bytes, cut into
/// frames of [`MAX_FRAME_PLAINTEXT`] each but the last, which holds the rest. A frame
/// carries bytes of one message only: a connection carries one request at a time.
pub fn split_message(message: &[u8]) -> Result<Vec<Vec<u8>>, Malformed> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Malformed::TooLong);
    }
    let len = u32::try_from(message.len()).map_err(|_| Malformed::TooLong)?;
    let mut whole = Vec::with_capacity(4 + message.len());
    whole.extend_from_slice(&len.to_be_bytes());
    whole.extend_from_slice(message);
    Ok(whole
        .chunks(MAX_FRAME_PLAINTEXT)
        .map(<[u8]>::to_vec)
        .collect())
}

/// Reassembles one message from the plaintexts [`split_message`] cut it into.
#[derive(Debug, Default)]
pub struct MessageReader {
    expected: Option<usize>,
    body: Vec<u8>,
}

impl MessageReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one frame's plaintext. `Ok(Some(message))` once the message is whole, after which
    /// the reader starts on the next. A frame that is not the length the framing gives it is
    /// refused: every frame but a message's last is full, and none runs past its message.
    pub fn push(&mut self, plaintext: &[u8]) -> Result<Option<Vec<u8>>, Malformed> {
        let (expected, rest) = match self.expected {
            Some(n) => (n, plaintext),
            None => {
                if plaintext.len() < 4 {
                    return Err(Malformed::Length);
                }
                let n = u32::from_be_bytes(plaintext[..4].try_into().expect("four bytes"));
                let n = usize::try_from(n).map_err(|_| Malformed::TooLong)?;
                if n > MAX_MESSAGE_LEN {
                    return Err(Malformed::TooLong);
                }
                (n, &plaintext[4..])
            }
        };
        let remaining = expected - self.body.len();
        let full = plaintext.len() == MAX_FRAME_PLAINTEXT;
        if rest.len() > remaining || (rest.len() < remaining && !full) {
            return Err(Malformed::Length);
        }
        self.expected = Some(expected);
        self.body.extend_from_slice(rest);
        if self.body.len() == expected {
            self.expected = None;
            return Ok(Some(std::mem::take(&mut self.body)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn event() -> EventRef {
        EventRef {
            seq: 0x0102_0304_0506_0708,
            digest: [0xd1; 32],
        }
    }

    #[test]
    fn versions_are_bits_and_never_version_zero() {
        let v = Versions::of(&[1, 9]).unwrap();
        let bytes = v.to_bytes();
        assert_eq!(bytes[0], 0b10, "version 1 is bit 1 of byte 0");
        assert_eq!(bytes[1], 0b10, "version 9 is bit 1 of byte 1");
        assert!(Versions::of(&[0]).is_none());
        assert!(Versions::of(&[]).is_none());
        assert_eq!(Versions::from_bytes([0; 32]), Err(Malformed::Versions));
        assert_eq!(v.latest_common(&Versions::of(&[1, 2, 9]).unwrap()), Some(9));
        assert_eq!(v.latest_common(&Versions::of(&[2]).unwrap()), None);
        assert!(Versions::spoken().contains(VERSION_1));
    }

    #[test]
    fn the_third_payload_is_one_length_whoever_sends_it() {
        let device = ThirdPayload {
            identity: Some([0xaa; 32]),
            latest: Some(event()),
            versions: Versions::spoken(),
        };
        let none = ThirdPayload {
            identity: None,
            latest: None,
            versions: Versions::spoken(),
        };
        assert_eq!(device.encode().len(), THIRD_PAYLOAD_LEN);
        assert_eq!(none.encode().len(), THIRD_PAYLOAD_LEN);
        assert_eq!(ThirdPayload::decode(&device.encode()), Ok(device));
        assert_eq!(ThirdPayload::decode(&none.encode()), Ok(none));
        // The vector: these bytes, and no others, are the payload.
        let device_bytes = format!(
            "01{}01{}{}02{}",
            "aa".repeat(32),
            "0102030405060708",
            "d1".repeat(32),
            "00".repeat(31),
        );
        assert_eq!(hex(&device.encode()), device_bytes);
        let none_bytes = format!("{}02{}", "00".repeat(1 + 32 + 41), "00".repeat(31));
        assert_eq!(hex(&none.encode()), none_bytes);
    }

    #[test]
    fn a_third_payload_out_of_its_one_form_is_refused() {
        let good = ThirdPayload {
            identity: Some([0xaa; 32]),
            latest: Some(event()),
            versions: Versions::spoken(),
        }
        .encode();
        assert_eq!(
            ThirdPayload::decode(&good[..THIRD_PAYLOAD_LEN - 1]),
            Err(Malformed::Length)
        );
        let mut b = good;
        b[0] = 2;
        assert_eq!(ThirdPayload::decode(&b), Err(Malformed::Tag));
        let mut b = good;
        b[0] = 0;
        assert_eq!(ThirdPayload::decode(&b), Err(Malformed::NotZero));
        let mut b = [0u8; THIRD_PAYLOAD_LEN];
        b[33..].copy_from_slice(&good[33..]);
        assert_eq!(
            ThirdPayload::decode(&b),
            Err(Malformed::EventWithoutIdentity)
        );
        let mut b = good;
        b[33 + 41] |= 1;
        assert_eq!(ThirdPayload::decode(&b), Err(Malformed::Versions));
    }

    /// **The golden encoding of an answer's payload**: these bytes, and no others, are it, for an
    /// address of four bytes and for one of sixteen, in the length every third message has.
    #[test]
    fn an_answers_payload_in_its_bytes() {
        for (at, bytes) in [
            ("192.168.4.31:7710", format!("0204c0a8041f{}1e1e{}{}", "00".repeat(12), "a7".repeat(32), "00".repeat(54))),
            ("[fe80::1]:443", format!("0210fe80{}0101bb{}{}", "00".repeat(13), "a7".repeat(32), "00".repeat(54))),
        ] {
            let answer = AnswerPayload { at: at.parse().unwrap(), key: [0xa7; 32] };
            assert_eq!(hex(&answer.encode()), bytes);
            assert_eq!(AnswerPayload::decode(&answer.encode()), Ok(answer));
        }
    }

    /// **A build that does not know an answer closes on it**, as it does on any first byte it does
    /// not know; and nothing a device sends reads as an answer.
    #[test]
    fn a_device_payload_is_no_answer_and_an_answer_is_no_device_payload() {
        let answer = AnswerPayload { at: "192.168.4.31:7710".parse().unwrap(), key: [0xa7; 32] }.encode();
        assert_eq!(ThirdPayload::decode(&answer), Err(Malformed::Tag));
        for identity in [None, Some([0xaa; 32])] {
            let device = ThirdPayload { identity, latest: None, versions: Versions::spoken() };
            assert_eq!(AnswerPayload::decode(&device.encode()), Err(Malformed::Tag));
        }
    }

    #[test]
    fn an_answers_payload_out_of_its_one_form_is_refused() {
        let good = AnswerPayload { at: "192.168.4.31:7710".parse().unwrap(), key: [0xa7; 32] }.encode();
        assert_eq!(AnswerPayload::decode(&good[1..]), Err(Malformed::Length));
        for (at, to, why) in [
            (1, 5, Malformed::Tag),
            (6, 1, Malformed::NotZero),
            (52, 1, Malformed::NotZero),
            (THIRD_PAYLOAD_LEN - 1, 1, Malformed::NotZero),
        ] {
            let mut bad = good;
            bad[at] = to;
            assert_eq!(AnswerPayload::decode(&bad), Err(why), "byte {at}");
        }
        let mut no_port = good;
        no_port[18..20].fill(0);
        assert_eq!(AnswerPayload::decode(&no_port), Err(Malformed::NoPort));
    }

    #[test]
    fn the_responders_first_frame_is_one_length_for_either_answer() {
        let admitted = ResponderFrame {
            versions: Versions::spoken(),
            answer: Answer::Admitted {
                latest: Some(event()),
            },
        };
        let ask = ResponderFrame {
            versions: Versions::spoken(),
            answer: Answer::AskForEvents,
        };
        assert_eq!(admitted.encode().len(), ask.encode().len());
        assert_eq!(ResponderFrame::decode(&admitted.encode()), Ok(admitted));
        assert_eq!(ResponderFrame::decode(&ask.encode()), Ok(ask));
        assert_eq!(
            hex(&admitted.encode()),
            format!(
                "0102{}010102030405060708{}",
                "00".repeat(31),
                "d1".repeat(32)
            )
        );
        assert_eq!(
            hex(&ask.encode()),
            format!("0202{}{}", "00".repeat(31), "00".repeat(41))
        );
        let mut b = ask.encode();
        b[RESPONDER_FRAME_LEN - 1] = 1;
        assert_eq!(ResponderFrame::decode(&b), Err(Malformed::NotZero));
        let mut b = admitted.encode();
        b[0] = 3;
        assert_eq!(ResponderFrame::decode(&b), Err(Malformed::Tag));
    }

    /// The events of a reply that must carry events. `AskReply` derives no equality, since a
    /// claim has none, so the tests compare what it carries.
    fn events_of(reply: AskReply) -> Vec<Vec<u8>> {
        match reply {
            AskReply::Events(events) => events,
            AskReply::Claim(_) => panic!("events, not a claim"),
        }
    }

    /// The refusal of a decode that must be refused.
    fn refused(decoded: Result<AskReply, Malformed>) -> Malformed {
        decoded.expect_err("refused")
    }

    #[test]
    fn the_ask_reply_holds_at_most_64_events_and_an_empty_one_is_its_kind_byte() {
        let none = AskReply::Events(vec![]);
        assert_eq!(hex(&none.encode().unwrap()), "01");
        assert!(events_of(AskReply::decode(&[KIND_EVENTS]).unwrap()).is_empty());
        let two = vec![vec![0xe1], vec![0xe2, 0xe3]];
        let encoded = AskReply::Events(two.clone()).encode().unwrap();
        assert_eq!(hex(&encoded), "010001e10002e2e3");
        assert_eq!(events_of(AskReply::decode(&encoded).unwrap()), two);

        let log: Vec<Vec<u8>> = (0..100u8).map(|i| vec![i; 10]).collect();
        let events = events_of(AskReply::latest_of(&log));
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(events[0], vec![36u8; 10], "the latest 64, oldest first");
        assert_eq!(events[63], vec![99u8; 10]);
        assert!(events_of(AskReply::latest_of(&[])).is_empty());

        let over = AskReply::Events(vec![vec![1]; MAX_EVENTS + 1]);
        assert_eq!(over.encode(), Err(Malformed::TooManyEvents));
        let mut bytes = vec![KIND_EVENTS];
        for _ in 0..=MAX_EVENTS {
            bytes.extend_from_slice(&[0, 1, 7]);
        }
        assert_eq!(refused(AskReply::decode(&bytes)), Malformed::TooManyEvents);
        assert_eq!(refused(AskReply::decode(&[1, 0, 0])), Malformed::EmptyEvent);
        assert_eq!(refused(AskReply::decode(&[1, 0, 3, 1])), Malformed::Length);
        assert_eq!(refused(AskReply::decode(&[1, 0])), Malformed::Length);

        // As many as one frame holds beside its kind byte: three events of 30000 bytes do not
        // fit, two do; and two that fill the frame exactly without it do not both fit with it.
        let big: Vec<Vec<u8>> = (0..3u8).map(|i| vec![i; 30000]).collect();
        assert_eq!(events_of(AskReply::latest_of(&big)), big[1..].to_vec());
        let half = (MAX_FRAME_PLAINTEXT - 4) / 2;
        let exact: Vec<Vec<u8>> = vec![vec![1; half], vec![2; MAX_FRAME_PLAINTEXT - 4 - half]];
        assert_eq!(events_of(AskReply::latest_of(&exact)), exact[1..].to_vec());
        assert!(AskReply::latest_of(&exact).encode().is_ok());
        assert_eq!(
            AskReply::Events(exact).encode(),
            Err(Malformed::TooLong),
            "the kind byte counts against the frame"
        );
    }

    #[test]
    fn an_ask_reply_longer_than_one_frame_is_refused() {
        // One byte past the most one transport frame carries: 65520 bytes.
        let mut over = vec![KIND_EVENTS];
        while over.len() < MAX_FRAME_PLAINTEXT + 1 {
            let len = (MAX_FRAME_PLAINTEXT + 1 - over.len() - 2).min(30000);
            over.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            over.extend(std::iter::repeat_n(0xe1, len));
        }
        assert_eq!(over.len(), 65520);
        assert_eq!(refused(AskReply::decode(&over)), Malformed::TooLong);
        let mut claim = vec![KIND_RECOVERY_CLAIM];
        claim.resize(65520, 0);
        assert_eq!(refused(AskReply::decode(&claim)), Malformed::TooLong);
    }

    #[test]
    fn a_recovery_claim_is_its_kind_byte_and_64_bytes() {
        let claim = RecoveryClaim::new([0xc1; 32], [0x7a; 32]);
        let bytes = AskReply::Claim(claim).encode().unwrap();
        // The vector: these bytes, and no others, are a claim.
        assert_eq!(
            hex(&bytes),
            format!("02{}{}", "c1".repeat(32), "7a".repeat(32))
        );
        let AskReply::Claim(read) = AskReply::decode(&bytes).unwrap() else {
            panic!("a claim, not events");
        };
        assert_eq!(read.key(), &[0xc1; 32]);
        assert_eq!(read.tag(), &[0x7a; 32]);
        assert_eq!(
            refused(AskReply::decode(&bytes[..bytes.len() - 1])),
            Malformed::Length
        );
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(refused(AskReply::decode(&long)), Malformed::Length);
        assert_eq!(
            refused(AskReply::decode(&[KIND_RECOVERY_CLAIM])),
            Malformed::Length
        );
    }

    #[test]
    fn a_claims_tag_matches_only_its_own_and_its_debug_shows_neither_part() {
        let claim = RecoveryClaim::new([0xc1; 32], [0x7a; 32]);
        assert!(claim.tag_matches(&[0x7a; 32]));
        assert!(!claim.tag_matches(&[0xc1; 32]), "the key is not the tag");
        let mut last = [0x7a; 32];
        last[31] ^= 1;
        assert!(!claim.tag_matches(&last));
        let mut first = [0x7a; 32];
        first[0] ^= 0x80;
        assert!(!claim.tag_matches(&first));

        let shown = format!("{claim:?} {:?}", AskReply::Claim(claim));
        assert!(shown.contains("RecoveryClaim { .. }"), "{shown}");
        assert!(!shown.to_lowercase().contains("c1"), "no key: {shown}");
        assert!(!shown.to_lowercase().contains("7a"), "no tag: {shown}");
        assert!(!shown.contains("193") && !shown.contains("122"), "{shown}");
    }

    #[test]
    fn an_ask_reply_with_no_kind_or_another_kind_is_refused() {
        assert_eq!(refused(AskReply::decode(&[])), Malformed::Length);
        for kind in [0u8, 3, 0xff] {
            assert_eq!(refused(AskReply::decode(&[kind])), Malformed::Tag);
            assert_eq!(refused(AskReply::decode(&[kind, 0, 1, 7])), Malformed::Tag);
        }
        // An events body without its kind byte is not an events frame.
        assert_eq!(refused(AskReply::decode(&[0, 1, 0xe1])), Malformed::Tag);
    }

    #[test]
    fn a_message_crosses_frames_and_comes_back_whole() {
        let small = b"{\"Ping\":null}".to_vec();
        let frames = split_message(&small).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(hex(&frames[0][..4]), "0000000d");
        let mut r = MessageReader::new();
        assert_eq!(r.push(&frames[0]).unwrap(), Some(small));

        let big: Vec<u8> = (0..(MAX_FRAME_PLAINTEXT * 2 + 5))
            .map(|i| i as u8)
            .collect();
        let frames = split_message(&big).unwrap();
        assert_eq!(frames.len(), 3);
        assert!(frames[..2].iter().all(|f| f.len() == MAX_FRAME_PLAINTEXT));
        let mut r = MessageReader::new();
        assert_eq!(r.push(&frames[0]).unwrap(), None);
        assert_eq!(r.push(&frames[1]).unwrap(), None);
        assert_eq!(r.push(&frames[2]).unwrap(), Some(big));

        let empty = split_message(&[]).unwrap();
        assert_eq!(empty, vec![vec![0, 0, 0, 0]]);
        assert_eq!(MessageReader::new().push(&empty[0]).unwrap(), Some(vec![]));
    }

    #[test]
    fn a_message_out_of_its_framing_is_refused() {
        assert_eq!(
            split_message(&vec![0; MAX_MESSAGE_LEN + 1]),
            Err(Malformed::TooLong)
        );
        let mut r = MessageReader::new();
        assert_eq!(r.push(&[0, 0xa0, 0, 1]), Err(Malformed::TooLong));
        // A short frame that is not the message's last.
        let mut r = MessageReader::new();
        assert_eq!(r.push(&[0, 0, 0, 5, 1, 2]), Err(Malformed::Length));
        // A frame that runs past its message.
        let mut r = MessageReader::new();
        assert_eq!(r.push(&[0, 0, 0, 1, 1, 2]), Err(Malformed::Length));
        assert_eq!(
            MessageReader::new().push(&[0, 0, 0]),
            Err(Malformed::Length)
        );
    }
}
