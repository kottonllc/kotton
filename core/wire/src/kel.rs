// SPDX-License-Identifier: AGPL-3.0-or-later
//! Key Event Log (KEL) event schema — RFC-0038.
//!
//! The identity-continuity layer replaces `did:key` (identifier == a single key)
//! with a stable **AID** whose authoritative key is established by an append-only,
//! hash-chained, **pre-rotated** key event log. This module is the tier-02 wire
//! schema for a KEL event plus its **canonical encoding** — the deterministic
//! byte form that the event digest and signatures are taken over.
//!
//! Tier boundary: this crate defines the *types* and the *canonical form* only.
//! Hashing (the SHA-256 digest / AID derivation) and signature verification —
//! including `validate(prev, event)` and the pre-rotation reveal checks — live in
//! tier-03 (`kotton-providers-crypto`), which owns the crypto primitives. Keeping
//! the canonical form here means every tier produces byte-identical pre-images.
//!
//! The canonical form is a **domain-tagged, newline-joined**
//! string of **hex-encoded** fields in a **fixed order**, so there is no
//! map/key-order ambiguity and no dependency on a canonical serializer.
//!
//! # Two forms, until every identity is written anew
//!
//! [`KelEvent`] is the form every log the reference holds today is written in: its JSON, and
//! the canonical text above. It stays, and its logs verify as before, with one refusal added
//! (kotton-protocol's *One handshake admits a device, by the identity's log*: an event that sets
//! a commitment "carries the keys under it and is not valid unless they make that root"): an
//! inception, an addition of recovery authorities and a recovery rotation carry the set that
//! makes their commitment, and an event of any kind that carries a set its commitment does not
//! make is refused.
//!
//! [`DeviceKelEvent`] is the log that names devices, the form that page decides: the inception
//! names the key of the device it is made on, a recovery rotation names every key that stands
//! after it, and a device event admits or withdraws one key. A chain is in one form from its
//! inception on; nothing reads a [`KelEvent`]'s identity key as a device. No daemon writes or
//! reads this form yet. Its golden encodings are `vectors/kel-event-216.txt`, held byte for byte
//! by this crate's tests and, for every digest, root and signature, by `kotton-crypto`'s.
//!
//! [`form1`] is the log's form 1, the form kotton-protocol's page fixes: 208 covered bytes, no
//! key that stands for the identity, and the counts, roots and commitment that page gives. It
//! is written and read there, held to `vectors/kel-event-v1.txt`; no daemon writes it yet, and
//! [`DeviceKelEvent`] stays until the checks that read it read form 1 instead.
//!
//! ## What an event's digest covers: 216 bytes, every field in a fixed place
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 32 | the identifier; zeros in the inception |
//! | 32 | 8 | sequence number, most significant first |
//! | 40 | 32 | previous event's digest; zeros in the inception |
//! | 72 | 1 | kind |
//! | 73 | 32 | identity key |
//! | 105 | 2 + 2 | threshold, participants, most significant first |
//! | 109 | 32 | recovery commitment |
//! | 141 | 1 + 8 | contest window: presence, seconds |
//! | 150 | 1 + 32 | device root: presence, root |
//! | 183 | 1 + 32 | signing authority: presence, key |
//!
//! - **Kinds:** 1 inception, 2 cooperative rotation, 3 guardian recovery rotation, 4 phrase
//!   recovery rotation, 5 addition of recovery authorities, 6 interaction, 7 device event. No
//!   other is read, and no contest event has a number in this form.
//! - **Presence** is 1 with the value, or 0 with zeros, and the kind fixes it: the window and the
//!   authority on kinds 3 and 4 only; the device root on kinds 1, 3, 4 and 7 only. Any other is
//!   refused.
//! - **The identifier** is the inception's digest. Kind 1 has sequence 0 and zeros in the
//!   identifier's and the previous digest's places; no other event has sequence 0 or zeros in
//!   either.
//! - **What each kind keeps.** Kinds 2, 6 and 7 keep their predecessor's commitment, and 5, 6 and
//!   7 its key state. The set an event commits is the one carried by the last event of kind 1, 3,
//!   4 or 5 at or before it; kind 5 holds every member of its predecessor's.
//!
//! ## What is signed, and the digest
//!
//! The signed message is the 19 ASCII bytes [`EVENT_TAG`] (`kotton-kel-event-v1`), one zero byte,
//! and the 216 bytes: [`SIGNED_LEN`], 236 bytes. The digest is SHA-256 over the same 236. This is
//! kotton-protocol's *every signature says what it is*: a signature over the bare 216 bytes is
//! refused. The signer is the event's own identity key for kind 1, the predecessor's for kinds 2,
//! 5, 6 and 7, and the covered authority for kinds 3 and 4.
//!
//! ## What follows the 216 bytes, outside the digest, in this order
//!
//! 1. The signature, 64 bytes.
//! 2. The path from the authority to the predecessor's commitment: one byte of count, at most
//!    [`MAX_PATH`], then 32 bytes each. The count is 0 but on kinds 3 and 4.
//! 3. The recovery authorities carried: one byte of count, then 32 bytes each, strictly
//!    ascending. The count is 0 on kinds 2, 6 and 7, and at least 1 on kind 5. On kinds 1, 3, 4
//!    and 5 the event is refused unless they make its commitment; none makes the empty
//!    commitment and no other.
//! 4. One byte of shape: 0, the root alone, or 1, whole. It is 0 on kinds 2, 5 and 6. Whole is
//!    then the salt (32), the change (1 a key admitted, 2 a key withdrawn; 2 only on kind 7), one
//!    byte of count (at least 1, and exactly 1 on kind 7), and the values, 32 bytes each,
//!    strictly ascending.
//!
//! Nothing follows. A copy whose bytes are not this form is refused as bytes; the event is not
//! judged by it, and events compare by digest, never by bytes. A copy that carries the root alone
//! carries no change, no count and no salt, so it shows that an event names devices and not which
//! way. Everything outside the digest is checked against something inside it: the path against
//! the predecessor's commitment, the carried authorities against the event's own commitment, the
//! values and the salt against the device root (`kotton-crypto` makes each of those checks; this
//! form's code here makes no hash).
//!
//! A device event names one key and one change. Its key state and commitment are its
//! predecessor's, and it carries no window, no authority and no carried set.

use serde::{Deserialize, Serialize};

pub mod form1;

/// Domain-separation tag prefixing the canonical event pre-image (so an event
/// digest can never collide with an AID digest or any other hash in the system).
pub const CANONICAL_DOMAIN: &str = "kotton:kel:event:v1";

/// A self-certifying **autonomic identifier**: `"did:kel:" || multibase(digest of
/// the inception event)`. Stable across every rotation (the digest never changes).
/// The value is computed in tier-03 at inception; this is the wire wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Aid(pub String);

impl std::fmt::Display for Aid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The operational key-state a KEL event installs: the identity's operational
/// Ed25519 key, the key the identity signs under, with a count `threshold` of
/// `participants`. Every event this build writes names 1 of
/// 1: the key is one Ed25519 key, held whole and never split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyState {
    /// The identity's operational Ed25519 verifying key.
    pub group_key: [u8; 32],
    /// How many signatures the key state requires: 1 in every event this build writes.
    pub threshold: u16,
    /// How many keys the key state names: 1 in every event this build writes.
    pub participants: u16,
}

/// The kind of a KEL event. Establishment events (`Inception`, the three
/// `Rotation*` kinds) change the key-state; `Interaction` anchors data without
/// rotating; `Contest` vetoes a pending recovery (RFC-0038 §"Contestable recovery").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    /// seq 0 — establishes the AID, first key-state, first recovery commitment.
    Inception,
    /// Quorum-authorized rotation (add/remove device); carries the recovery
    /// commitment forward unchanged.
    RotationCooperative,
    /// Tier-1 guardian-authorized recovery rotation (evicts a full-device compromise).
    RotationGuardian,
    /// Tier-2 mnemonic-authorized recovery rotation (disaster / override).
    RotationMnemonic,
    /// Quorum-authorized **addition** of recovery authorities. Grows the committed
    /// set; may never shrink or replace it.
    ///
    /// This is how "add a device, add a guardian, add a storage node" works after
    /// first run, which is the whole point of an identity that starts with none.
    /// Growth-only is what keeps it safe to authorize with the key already on the
    /// device: whoever holds it can add a way in but cannot take yours away, so a
    /// stolen device still cannot lock its owner out — they recover with the
    /// authority that is still there, then rotate the intruder's out.
    RotationAddRecovery,
    /// A veto of a pending recovery event.
    Contest,
    /// Acts under the current key-state without changing it (anchors a data epoch).
    Interaction,
}

impl EventKind {
    /// Stable canonical tag (never change these strings — they are hashed).
    pub fn tag(self) -> &'static str {
        match self {
            EventKind::Inception => "inception",
            EventKind::RotationCooperative => "rot-coop",
            EventKind::RotationGuardian => "rot-guardian",
            EventKind::RotationMnemonic => "rot-mnemonic",
            EventKind::RotationAddRecovery => "rot-add-recovery",
            EventKind::Contest => "contest",
            EventKind::Interaction => "interaction",
        }
    }
}

/// Who authorized a KEL event, and the proof. The signature is **excluded from the
/// canonical pre-image it signs**; the revealed keys are checked against the prior
/// event's `recovery_commitment` in tier-03 validation (pre-rotation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Authorization {
    /// Signed by the prior event's `key_state.group_key` (FROST aggregate ≡ Ed25519).
    Quorum { sig: Vec<u8> },
    /// Reveals the guardian group key (must be a member of the prior
    /// `recovery_commitment` set) and signs with it.
    Guardian {
        revealed_group_key: [u8; 32],
        /// Sibling path proving the revealed key is in the committed set. Empty
        /// for a one-member set, where the root *is* the leaf.
        #[serde(default)]
        proof: Vec<[u8; 32]>,
        sig: Vec<u8>,
    },
    /// Reveals the mnemonic-derived recovery key (must be a member of the prior
    /// `recovery_commitment` set) and signs with it.
    Mnemonic {
        revealed_rec_pubkey: [u8; 32],
        /// Sibling path proving the revealed key is in the committed set. Empty
        /// for a one-member set, where the root *is* the leaf.
        #[serde(default)]
        proof: Vec<[u8; 32]>,
        sig: Vec<u8>,
    },
    /// A veto of the event whose digest is `contested_digest`, authorized by `by`.
    Contest {
        contested_digest: [u8; 32],
        by: Box<Authorization>,
        sig: Vec<u8>,
    },
}

impl Authorization {
    /// Stable canonical tag for the authorization kind.
    pub fn tag(&self) -> &'static str {
        match self {
            Authorization::Quorum { .. } => "quorum",
            Authorization::Guardian { .. } => "guardian",
            Authorization::Mnemonic { .. } => "mnemonic",
            Authorization::Contest { .. } => "contest",
        }
    }
}

/// The contest/dispute window for a recovery event (RFC-0038).
///
/// Named `Window` until 2026-08-24, which is how the field below came to be
/// `contest_window: Option<Window>` — the field name was carrying the meaning
/// the type name had dropped. When a field has to re-state what its type is,
/// the type is under-named. It also collided with the shell's UI `Window`,
/// which is a different thing entirely.
///
/// Finalization — how the window is witnessed and closed — is the deferred
/// `RecoveryArbiter` substrate
/// (`IDEA-recovery-arbiter`); this only carries the parameters that
/// must be committed (signed) so they cannot be tampered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContestWindow {
    /// Minimum wall-clock seconds the announcement must stand before it can finalize.
    pub min_seconds: u64,
}

/// A single key event. The log is per-identity, append-only, and hash-chained via
/// `prev_event_digest`; each establishment event pre-commits `recovery_commitment`
/// = the digest of the next recovery authority (pre-rotation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KelEvent {
    /// The identity this event belongs to.
    pub aid: Aid,
    /// Monotonic sequence number; 0 at inception.
    pub seq: u64,
    /// SHA-256 digest of the canonical form of the previous event; `None` at seq 0.
    pub prev_event_digest: Option<[u8; 32]>,
    pub kind: EventKind,
    /// The operational key-state this event installs.
    pub key_state: KeyState,
    /// Merkle root over the set of recovery authorities. Carried forward unchanged
    /// by a cooperative rotation; set fresh by a recovery rotation; grown by a
    /// `RotationAddRecovery`.
    pub recovery_commitment: [u8; 32],
    /// The recovery authorities `recovery_commitment` commits to, carried by an
    /// `Inception`, a `RotationAddRecovery` and a recovery rotation
    /// (`RotationMnemonic`, `RotationGuardian`), each of which is refused unless the set it
    /// carries makes its commitment; a cooperative rotation and an interaction carry none, and
    /// an event of any kind that carries a set its commitment does not make is refused. A
    /// carried set is read only through `kotton_crypto::kel_verify::carried_set`, the one
    /// function that checks it against `recovery_commitment`.
    ///
    /// Carried in the clear because a verifier cannot check "this set grew" from two
    /// roots — a Merkle root proves membership, never containment. These are public
    /// keys of authorities the user chose, so the leak is the *shape* of someone's
    /// recovery (how many, and which are guardian groups), not anything that opens
    /// it.
    ///
    /// It is also what a recovering device needs to build its own inclusion proof:
    /// a phrase knows its own member and not the others
    /// (`TASK-a-recovering-device-cannot-build-its-own-inclusion-proof`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_set: Vec<[u8; 32]>,
    pub authorization: Authorization,
    /// Present on recovery events (`RotationGuardian`/`RotationMnemonic`); `None`
    /// on cooperative rotations, interactions, and inception.
    pub contest_window: Option<ContestWindow>,
}

impl KelEvent {
    /// The canonical, deterministic pre-image the event digest and the
    /// authorization signature are taken over.
    ///
    /// Domain-tagged, newline-joined, hex-encoded fields in a fixed order. Excludes
    /// the `authorization` (a signature cannot cover itself) — the revealed keys in
    /// the authorization are bound instead by the pre-rotation commitment check in
    /// validation. Every committed field is included so a tampered `seq`,
    /// `key_state`, `recovery_commitment`, or window is a signature/digest failure.
    pub fn canonical(&self) -> String {
        let prev = self
            .prev_event_digest
            .map(hex::encode)
            .unwrap_or_default();
        let window = self
            .contest_window
            .as_ref()
            .map(|w| w.min_seconds.to_string())
            .unwrap_or_default();
        [
            CANONICAL_DOMAIN,
            &self.aid.0,
            &self.seq.to_string(),
            &prev,
            self.kind.tag(),
            &hex::encode(self.key_state.group_key),
            &self.key_state.threshold.to_string(),
            &self.key_state.participants.to_string(),
            &hex::encode(self.recovery_commitment),
            &window,
        ]
        .join("\n")
    }
}

// ── The log that names devices ────────────────────────────────────────────────

/// The tag every signature over a [`DeviceKelEvent`] begins with, before one zero byte.
pub const EVENT_TAG: &[u8; 19] = b"kotton-kel-event-v1";

/// The length of what an event's digest covers.
pub const COVERED_LEN: usize = 216;

/// The length of the signed message: [`EVENT_TAG`], one zero byte, and the covered bytes.
pub const SIGNED_LEN: usize = EVENT_TAG.len() + 1 + COVERED_LEN;

/// The length of a signature.
pub const SIGNATURE_LEN: usize = 64;

/// The most values a path from an authority to a commitment holds.
pub const MAX_PATH: usize = 8;

/// The kind of a [`DeviceKelEvent`], by its number in the covered bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceKelKind {
    /// 1: establishes the identity, its key, its first commitment and its first device.
    Inception,
    /// 2: a new identity key under the predecessor's; the commitment is kept.
    Cooperative,
    /// 3: a recovery rotation under a guardian authority the predecessor committed.
    GuardianRecovery,
    /// 4: a recovery rotation under a phrase's authority the predecessor committed.
    PhraseRecovery,
    /// 5: recovery authorities added; the key state is kept and the set only grows.
    AddRecovery,
    /// 6: acts under the predecessor's keys and changes nothing.
    Interaction,
    /// 7: a device event, admitting or withdrawing one key; the keys are kept.
    Device,
}

impl DeviceKelKind {
    /// The kind's number.
    pub fn number(self) -> u8 {
        match self {
            Self::Inception => 1,
            Self::Cooperative => 2,
            Self::GuardianRecovery => 3,
            Self::PhraseRecovery => 4,
            Self::AddRecovery => 5,
            Self::Interaction => 6,
            Self::Device => 7,
        }
    }

    /// The kind numbered `n`, or `None`: no other number is read.
    pub fn from_number(n: u8) -> Option<Self> {
        Some(match n {
            1 => Self::Inception,
            2 => Self::Cooperative,
            3 => Self::GuardianRecovery,
            4 => Self::PhraseRecovery,
            5 => Self::AddRecovery,
            6 => Self::Interaction,
            7 => Self::Device,
            _ => return None,
        })
    }

    /// A recovery rotation: kinds 3 and 4, which carry a window and a covered authority.
    pub fn is_recovery(self) -> bool {
        matches!(self, Self::GuardianRecovery | Self::PhraseRecovery)
    }

    /// An event that names device keys under a device root: kinds 1, 3, 4 and 7.
    pub fn names_devices(self) -> bool {
        matches!(self, Self::Inception | Self::GuardianRecovery | Self::PhraseRecovery | Self::Device)
    }

    /// An event that sets a recovery commitment from the set it carries: kinds 1, 3, 4 and 5.
    pub fn sets_commitment(self) -> bool {
        matches!(self, Self::Inception | Self::GuardianRecovery | Self::PhraseRecovery | Self::AddRecovery)
    }
}

/// The change a whole copy names: 1 a key admitted, 2 a key withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change {
    Admitted,
    Withdrawn,
}

impl Change {
    /// The change's byte, which is also the byte its leaf and blind are made over.
    pub fn byte(self) -> u8 {
        match self {
            Self::Admitted => 1,
            Self::Withdrawn => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Admitted),
            2 => Some(Self::Withdrawn),
            _ => None,
        }
    }
}

/// What an event's digest covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covered {
    /// The identity's identifier, its inception's digest; zeros in the inception.
    pub identifier: [u8; 32],
    pub seq: u64,
    /// The previous event's digest; zeros in the inception.
    pub prev: [u8; 32],
    pub kind: DeviceKelKind,
    /// The identity key, its threshold and its participants.
    pub key_state: KeyState,
    pub recovery_commitment: [u8; 32],
    /// Seconds; present on kinds 3 and 4 only.
    pub contest_window: Option<u64>,
    /// Present on kinds 1, 3, 4 and 7 only.
    pub device_root: Option<[u8; 32]>,
    /// The authority that signed a recovery rotation; present on kinds 3 and 4 only.
    pub authority: Option<[u8; 32]>,
}

/// A copy of what an event names, beside its device root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceCopy {
    /// Shape 0: the root alone. No salt, no change, no values.
    RootAlone,
    /// Shape 1: the salt, the change and the values, which a holder checks against the root.
    Whole(WholeCopy),
}

/// What a whole copy carries beside the root.
///
/// Its debug form shows the change and how many values, and neither the salt nor a value: the
/// salt goes only where the keys go (kotton-protocol's *One handshake admits a device, by the
/// identity's log*), and a debug form goes wherever a log does.
#[derive(Clone, PartialEq, Eq)]
pub struct WholeCopy {
    pub salt: [u8; 32],
    pub change: Change,
    /// At least one, strictly ascending, read as bytes whether or not each is a key.
    pub values: Vec<[u8; 32]>,
}

/// An event of the log that names devices: what its digest covers, and what travels beside it.
///
/// Its debug form shows the covered bytes and the copy's shape through [`WholeCopy`]'s, so it
/// holds no salt and no device key. The path shows as a count, and the carried authorities not
/// at all, since they are read only through their one reader.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceKelEvent {
    pub covered: Covered,
    pub signature: [u8; SIGNATURE_LEN],
    /// The path from the covered authority to the predecessor's commitment; empty but on kinds
    /// 3 and 4.
    pub path: Vec<[u8; 32]>,
    /// The recovery authorities the event carries, strictly ascending. Read only through
    /// `kotton_crypto::kel_verify::devices::committed_authorities`, the one function that checks
    /// them against the commitment (`cargo xtask recovery-set-check` holds that), and as bytes
    /// by this type's own form checks.
    pub carried_authorities: Vec<[u8; 32]>,
    pub devices: DeviceCopy,
}

impl std::fmt::Debug for WholeCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WholeCopy")
            .field("change", &self.change)
            .field("values", &self.values.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for DeviceKelEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKelEvent")
            .field("covered", &self.covered)
            .field("path", &self.path.len())
            .field("devices", &self.devices)
            .finish_non_exhaustive()
    }
}

/// Why bytes, or a value, are not the form of a [`DeviceKelEvent`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormError {
    #[error("the bytes end before the form does")]
    Short,
    #[error("bytes follow the form")]
    Trailing,
    #[error("no kind has that number")]
    Kind,
    #[error("a presence byte is not 0 or 1, or an absent value is not zeros")]
    Presence,
    #[error("a value is present or absent where the kind fixes the other")]
    PresenceForKind,
    #[error("the inception's places, or another event's, are not as the kind fixes them")]
    Inception,
    #[error("a path is longer than eight, or present where the kind has none")]
    Path,
    #[error("carried authorities where the kind carries none, or none where it carries some")]
    Carried,
    #[error("values are not strictly ascending")]
    Order,
    #[error("the shape byte is not one this kind takes")]
    Shape,
    #[error("the change byte is not one this kind takes")]
    Change,
    #[error("a whole copy names no value, or a device event names more than one")]
    Values,
}

impl Covered {
    /// The 216 bytes, in the table's order.
    pub fn encode(&self) -> [u8; COVERED_LEN] {
        let mut out = [0u8; COVERED_LEN];
        out[0..32].copy_from_slice(&self.identifier);
        out[32..40].copy_from_slice(&self.seq.to_be_bytes());
        out[40..72].copy_from_slice(&self.prev);
        out[72] = self.kind.number();
        out[73..105].copy_from_slice(&self.key_state.group_key);
        out[105..107].copy_from_slice(&self.key_state.threshold.to_be_bytes());
        out[107..109].copy_from_slice(&self.key_state.participants.to_be_bytes());
        out[109..141].copy_from_slice(&self.recovery_commitment);
        if let Some(w) = self.contest_window {
            out[141] = 1;
            out[142..150].copy_from_slice(&w.to_be_bytes());
        }
        if let Some(r) = self.device_root {
            out[150] = 1;
            out[151..183].copy_from_slice(&r);
        }
        if let Some(a) = self.authority {
            out[183] = 1;
            out[184..216].copy_from_slice(&a);
        }
        out
    }

    /// The signed message, and what the digest is taken over: [`EVENT_TAG`], one zero byte, and
    /// the 216 bytes.
    pub fn signed_message(&self) -> [u8; SIGNED_LEN] {
        let mut out = [0u8; SIGNED_LEN];
        out[..EVENT_TAG.len()].copy_from_slice(EVENT_TAG);
        out[EVENT_TAG.len() + 1..].copy_from_slice(&self.encode());
        out
    }

    /// The covered bytes read back, refused unless every place is as the table and the kind fix
    /// it.
    pub fn decode(b: &[u8; COVERED_LEN]) -> Result<Self, FormError> {
        let kind = DeviceKelKind::from_number(b[72]).ok_or(FormError::Kind)?;
        let present = |at: usize, len: usize| -> Result<Option<&[u8]>, FormError> {
            let value = &b[at + 1..at + 1 + len];
            match b[at] {
                0 if value.iter().all(|&x| x == 0) => Ok(None),
                1 => Ok(Some(value)),
                _ => Err(FormError::Presence),
            }
        };
        let covered = Self {
            identifier: b[0..32].try_into().expect("32"),
            seq: u64::from_be_bytes(b[32..40].try_into().expect("8")),
            prev: b[40..72].try_into().expect("32"),
            kind,
            key_state: KeyState {
                group_key: b[73..105].try_into().expect("32"),
                threshold: u16::from_be_bytes([b[105], b[106]]),
                participants: u16::from_be_bytes([b[107], b[108]]),
            },
            recovery_commitment: b[109..141].try_into().expect("32"),
            contest_window: present(141, 8)?.map(|v| u64::from_be_bytes(v.try_into().expect("8"))),
            device_root: present(150, 32)?.map(|v| v.try_into().expect("32")),
            authority: present(183, 32)?.map(|v| v.try_into().expect("32")),
        };
        covered.well_formed()?;
        Ok(covered)
    }

    /// Whether every place is as the kind fixes it.
    pub fn well_formed(&self) -> Result<(), FormError> {
        let kind = self.kind;
        if self.contest_window.is_some() != kind.is_recovery()
            || self.authority.is_some() != kind.is_recovery()
            || self.device_root.is_some() != kind.names_devices()
        {
            return Err(FormError::PresenceForKind);
        }
        let inception = kind == DeviceKelKind::Inception;
        let zeros = |v: &[u8; 32]| v.iter().all(|&x| x == 0);
        let as_inception = self.seq == 0 && zeros(&self.identifier) && zeros(&self.prev);
        let as_other = self.seq != 0 && !zeros(&self.identifier) && !zeros(&self.prev);
        if (inception && !as_inception) || (!inception && !as_other) {
            return Err(FormError::Inception);
        }
        Ok(())
    }
}

/// Whether `values` is strictly ascending as bytes.
fn ascending(values: &[[u8; 32]]) -> bool {
    values.windows(2).all(|w| w[0] < w[1])
}

/// Read one count byte and that many 32-byte values from `b` at `*at`.
fn take_values(b: &[u8], at: &mut usize) -> Result<Vec<[u8; 32]>, FormError> {
    let n = usize::from(*b.get(*at).ok_or(FormError::Short)?);
    *at += 1;
    let end = *at + 32 * n;
    let bytes = b.get(*at..end).ok_or(FormError::Short)?;
    *at = end;
    Ok(bytes.chunks_exact(32).map(|c| c.try_into().expect("32")).collect())
}

fn put_values(out: &mut Vec<u8>, values: &[[u8; 32]]) {
    out.push(u8::try_from(values.len()).expect("a well-formed event's counts fit a byte"));
    for v in values {
        out.extend_from_slice(v);
    }
}

impl DeviceKelEvent {
    /// The event's bytes: the covered 216, then what follows them. A value that is not this
    /// form is refused, never written.
    pub fn encode(&self) -> Result<Vec<u8>, FormError> {
        self.well_formed()?;
        let mut out = Vec::with_capacity(COVERED_LEN + SIGNATURE_LEN + 3);
        out.extend_from_slice(&self.covered.encode());
        out.extend_from_slice(&self.signature);
        put_values(&mut out, &self.path);
        put_values(&mut out, &self.carried_authorities);
        match &self.devices {
            DeviceCopy::RootAlone => out.push(0),
            DeviceCopy::Whole(w) => {
                out.push(1);
                out.extend_from_slice(&w.salt);
                out.push(w.change.byte());
                put_values(&mut out, &w.values);
            }
        }
        Ok(out)
    }

    /// An event read from its bytes, refused as bytes unless they are this form.
    pub fn decode(b: &[u8]) -> Result<Self, FormError> {
        let covered_bytes: &[u8; COVERED_LEN] = b
            .get(..COVERED_LEN)
            .ok_or(FormError::Short)?
            .try_into()
            .expect("216");
        let covered = Covered::decode(covered_bytes)?;
        let mut at = COVERED_LEN;
        let signature = b
            .get(at..at + SIGNATURE_LEN)
            .ok_or(FormError::Short)?
            .try_into()
            .expect("64");
        at += SIGNATURE_LEN;
        let path = take_values(b, &mut at)?;
        let carried = take_values(b, &mut at)?;
        let devices = match *b.get(at).ok_or(FormError::Short)? {
            0 => {
                at += 1;
                DeviceCopy::RootAlone
            }
            1 => {
                at += 1;
                let salt = b.get(at..at + 32).ok_or(FormError::Short)?.try_into().expect("32");
                at += 32;
                let change = Change::from_byte(*b.get(at).ok_or(FormError::Short)?).ok_or(FormError::Change)?;
                at += 1;
                let values = take_values(b, &mut at)?;
                DeviceCopy::Whole(WholeCopy { salt, change, values })
            }
            _ => return Err(FormError::Shape),
        };
        if at != b.len() {
            return Err(FormError::Trailing);
        }
        let event = Self {
            covered,
            signature,
            path,
            carried_authorities: carried,
            devices,
        };
        event.well_formed()?;
        Ok(event)
    }

    /// Whether the value is this form: the covered places as the kind fixes them, and every
    /// count, order, shape and change as the form allows the kind. Checks bytes only; whether the
    /// path, the carried authorities and the copy make what the digest covers is
    /// `kotton-crypto`'s.
    pub fn well_formed(&self) -> Result<(), FormError> {
        self.covered.well_formed()?;
        let kind = self.covered.kind;
        if self.path.len() > MAX_PATH || (!kind.is_recovery() && !self.path.is_empty()) {
            return Err(FormError::Path);
        }
        let carried = &self.carried_authorities;
        if carried.len() > usize::from(u8::MAX)
            || (!kind.sets_commitment() && !carried.is_empty())
            || (kind == DeviceKelKind::AddRecovery && carried.is_empty())
        {
            return Err(FormError::Carried);
        }
        if !ascending(carried) {
            return Err(FormError::Order);
        }
        match &self.devices {
            DeviceCopy::RootAlone => Ok(()),
            DeviceCopy::Whole(_) if !kind.names_devices() => Err(FormError::Shape),
            DeviceCopy::Whole(w) => {
                if w.change == Change::Withdrawn && kind != DeviceKelKind::Device {
                    return Err(FormError::Change);
                }
                if w.values.is_empty()
                    || w.values.len() > usize::from(u8::MAX)
                    || (kind == DeviceKelKind::Device && w.values.len() != 1)
                {
                    return Err(FormError::Values);
                }
                if !ascending(&w.values) {
                    return Err(FormError::Order);
                }
                Ok(())
            }
        }
    }

    /// The same event with the root alone beside it: the copy a holder of no device keys keeps.
    pub fn root_alone(&self) -> Self {
        Self {
            devices: DeviceCopy::RootAlone,
            ..self.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> KelEvent {
        KelEvent {
            aid: Aid("did:kel:zTEST".into()),
            seq: 3,
            prev_event_digest: Some([7u8; 32]),
            kind: EventKind::RotationCooperative,
            key_state: KeyState {
                group_key: [9u8; 32],
                threshold: 2,
                participants: 3,
            },
            recovery_commitment: [1u8; 32],
            recovery_set: Vec::new(),
            authorization: Authorization::Quorum { sig: vec![0u8; 64] },
            contest_window: None,
        }
    }

    #[test]
    fn canonical_is_deterministic() {
        let e = event();
        assert_eq!(e.canonical(), e.canonical(), "canonical form must be stable");
    }

    #[test]
    fn canonical_excludes_the_authorization_signature() {
        // Two events identical except for the authorization signature must share a
        // canonical pre-image (a signature cannot cover itself).
        let a = event();
        let mut b = event();
        b.authorization = Authorization::Quorum { sig: vec![255u8; 64] };
        assert_eq!(a.canonical(), b.canonical());
    }

    #[test]
    fn canonical_changes_when_a_committed_field_changes() {
        let base = event();
        let canon = base.canonical();

        let mut seq = event();
        seq.seq = 4;
        assert_ne!(canon, seq.canonical(), "seq must be committed");

        let mut key = event();
        key.key_state.group_key = [10u8; 32];
        assert_ne!(canon, key.canonical(), "group_key must be committed");

        let mut thr = event();
        thr.key_state.threshold = 3;
        assert_ne!(canon, thr.canonical(), "threshold must be committed");

        let mut rec = event();
        rec.recovery_commitment = [2u8; 32];
        assert_ne!(canon, rec.canonical(), "recovery_commitment must be committed");

        let mut kind = event();
        kind.kind = EventKind::Interaction;
        assert_ne!(canon, kind.canonical(), "kind must be committed");

        let mut win = event();
        win.contest_window = Some(ContestWindow { min_seconds: 3600 });
        assert_ne!(canon, win.canonical(), "contest window must be committed");
    }

    #[test]
    fn inception_has_no_prev_digest_in_canonical() {
        let mut e = event();
        e.kind = EventKind::Inception;
        e.seq = 0;
        e.prev_event_digest = None;
        // The prev-digest slot is empty (not the string "None"); still deterministic.
        assert_eq!(e.canonical(), e.canonical());
        assert!(!e.canonical().contains("None"));
    }

    #[test]
    fn serde_round_trips() {
        let e = event();
        let json = serde_json::to_string(&e).unwrap();
        let back: KelEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(e, back);
    }
}
