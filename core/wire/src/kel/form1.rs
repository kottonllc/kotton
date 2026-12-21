// SPDX-License-Identifier: AGPL-3.0-or-later
//! The identity log's form 1, as bytes (kotton-protocol's *One handshake admits a device, by the
//! identity's log*, and *Every signature says what it is* for the tag).
//!
//! No key stands for the identity: the keys that sign are the devices' under the signers' root,
//! and the recovery authorities' under the commitment. An identity's identifier is its
//! inception's digest, carried as one byte that says the form and the 32 ([`Identifier`]).
//!
//! This module writes and reads the bytes, and makes the roots, the leaves, the paths under a
//! root and the digest. It checks no signature and judges no event against the one before it;
//! whether an event is valid, and which of two chains stands, are `kotton-crypto`'s.
//!
//! What an event carries of its authorities, and of the keys a whole copy names, is read outside
//! this crate through one reader each, which returns them only where they make what the digest
//! covers: [`Event::committed_authorities`] where they make the commitment, and
//! [`Event::named_keys`] where they make the device root.
//!
//! ## What an event's digest covers: 208 bytes, in the paper's order
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 32 | the identity; zeros in an inception |
//! | 32 | 8 | sequence number, most significant first; zero in an inception and in no other |
//! | 40 | 32 | the digest of the event before; zeros in an inception |
//! | 72 | 1 | kind: 1 inception, 3 recovery rotation, 5 adds authorities, 7 device, 8 count, 9 form |
//! | 73 | 32 | the signers' root |
//! | 105 | 1 + 1 + 1 | the counts: a device event's, an addition's, a count event's |
//! | 108 | 32 | the recovery commitment |
//! | 140 | 1 + 32 | the device root: whether it is there, and its 32; on kinds 1, 3 and 7 only |
//! | 173 | 1 + 32 | the leaf of the authority that signed: whether, and its 32; on kind 3 only |
//! | 206 | 1 | how a recovery rotation was made; zero on every other kind |
//! | 207 | 1 | the form of the event after |
//!
//! A byte that says whether a place is there is 1 or 0, and a place that is not there holds
//! zeros. Each count is 1 or 2 and the three are equal. A kind this version does not know is read
//! as [`Kind::NotKnown`], with no device root, no leaf and a zero for how it was made. The
//! signed message, and what the digest is taken over, is [`EVENT_TAG`], one zero byte and the
//! 208: [`SIGNED_LEN`], 228 bytes.
//!
//! ## What is carried beside the digest, in this order
//!
//! The paper lays this out once (*What is carried beside the digest is laid out once, and every
//! holder reads it alike*): the three groups in this order, every length four bytes, most
//! significant first, and every count one byte.
//!
//! 1. **Signatures**: a count, at most [`MAX_SIGNATURES`]; each is one byte for the way its signer
//!    is shown, the length and bytes of what shows the signer, and the length and bytes of the
//!    signature. A signature made of several, a pair's two, is one. What shows the signer, by way:
//!    - way 1, a device: one byte for the key's kind, the key's length and the key, its blind
//!      (32), a count of path values, at most [`MAX_SIGNER_PATH`], and the values (32 each);
//!    - way 2, an authority: one byte for its kind, the shown key's length and the key, one byte
//!      that says whether the kept key's digest (0, then 32 bytes) or the kept key itself (1,
//!      then its length and bytes, on a recovery rotation and a kind not known only) follows, a
//!      count of path values, at most [`MAX_AUTHORITY_PATH`], and the values;
//!    - any other way is carried as the bytes it came with ([`Signer::NotKnown`]).
//! 2. **Authorities**: a count, then each as one byte for its kind, the shown key's length and
//!    the key, and the kept key's digest (32), in ascending order of their leaves, no two alike.
//!    At least one on kinds 1, 3 and 5, none on 7, 8 and 9, and any number up to 255 on a kind not
//!    known.
//! 3. **Devices**: one byte, 0 for the root alone or 1 for whole, which is then the salt (32),
//!    the change (1 a key admitted, 2 withdrawn, on kind 7 only), a count of keys, from 1 to
//!    [`MAX_DEVICE_KEYS`] and exactly 1 on kind 7, and each key as one byte for its kind, its
//!    length and its bytes, ascending by kind and then bytes, no two alike. Whole on kinds 1, 3
//!    and 7 only.
//!
//! Nothing follows, and the whole event is at most [`MAX_EVENT_LEN`] bytes.

use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};

/// The tag every signature over an event of form 1 begins with, before one zero byte.
pub const EVENT_TAG: &[u8; 19] = b"kotton-kel-event-v1";

/// The length of what an event's digest covers.
pub const COVERED_LEN: usize = 208;

/// The length of the signed message: [`EVENT_TAG`], one zero byte, and the covered bytes.
pub const SIGNED_LEN: usize = EVENT_TAG.len() + 1 + COVERED_LEN;

/// This form's number, the first byte of an identifier made under it.
pub const FORM: u8 = 1;

/// The most signatures an event carries.
pub const MAX_SIGNATURES: usize = 8;
/// The most device keys an event names, and the most a signers' root is made over.
pub const MAX_DEVICE_KEYS: usize = 64;
/// The most authorities under a commitment.
pub const MAX_AUTHORITIES: usize = 255;
/// The values beside a signer's path under a signers' root.
pub const MAX_SIGNER_PATH: usize = 6;
/// The most values beside an authority's path under a commitment.
pub const MAX_AUTHORITY_PATH: usize = 8;
/// The most bytes an event is, with everything carried beside its digest.
pub const MAX_EVENT_LEN: usize = 262_144;

/// A device key's kind, 1: an Ed25519 key.
pub const KEY_ED25519: u8 = 1;
/// An authority's kind, 1: a phrase's.
pub const AUTHORITY_PHRASE: u8 = 1;
/// The way a signer is shown, 1: a device under the signers' root.
pub const WAY_DEVICE: u8 = 1;
/// The way a signer is shown, 2: an authority under the commitment.
pub const WAY_AUTHORITY: u8 = 2;

const DEVICE_BLIND: &[u8] = b"kotton-device-blind";
const DEVICE_LEAF: &[u8] = b"kotton-device-leaf";
const DEVICE_NODE: &[u8] = b"kotton-device-node";
const SIGNER_BLIND: &[u8] = b"kotton-signer-blind";
const SIGNER_LEAF: &[u8] = b"kotton-signer-leaf";
const SIGNER_NODE: &[u8] = b"kotton-signer-node";
const SIGNER_FILL: &[u8] = b"kotton-signer-fill";
const AUTHORITY_LEAF: &[u8] = b"kotton-authority-leaf";
const AUTHORITY_KEPT: &[u8] = b"kotton-authority-kept";
const AUTHORITY_NODE: &[u8] = b"kotton-authority-node";

// ── The identifier ────────────────────────────────────────────────────────────

/// An identity's identifier: one byte for the form of its inception, and that inception's
/// digest. Two are one only where all 33 bytes are.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identifier {
    form: u8,
    digest: [u8; 32],
}

impl Identifier {
    /// The identifier's length as carried.
    pub const LEN: usize = 33;

    /// The identifier of the inception whose digest, under this form, is `digest`.
    pub fn of_inception(digest: [u8; 32]) -> Self {
        Self { form: FORM, digest }
    }

    /// The identifier carried as `bytes`, whatever its first byte says.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        Self { form: bytes[0], digest: bytes[1..].try_into().expect("32") }
    }

    /// The 33 bytes it is carried as.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.form;
        out[1..].copy_from_slice(&self.digest);
        out
    }

    /// The 32 bytes that stand for it inside an event of this form, or `None` where its first
    /// byte names a form this version does not know: no identifier it knows.
    pub fn known(&self) -> Option<[u8; 32]> {
        (self.form == FORM).then_some(self.digest)
    }
}

// ── What the digest covers ────────────────────────────────────────────────────

/// The kind of an event, by its number in the covered bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// 1: the identity's first event.
    Inception,
    /// 3: a recovery rotation, under one authority the event before commits.
    RecoveryRotation,
    /// 5: an event that adds recovery authorities.
    AddsAuthorities,
    /// 7: a device event, admitting or withdrawing one key.
    Device,
    /// 8: a count event, which changes the counts and nothing else.
    Count,
    /// 9: a form event, which names the form of the event after.
    Form,
    /// A number this version gives to no kind, kept as it was read.
    NotKnown(u8),
}

impl Kind {
    /// The kind's number.
    pub fn number(self) -> u8 {
        match self {
            Self::Inception => 1,
            Self::RecoveryRotation => 3,
            Self::AddsAuthorities => 5,
            Self::Device => 7,
            Self::Count => 8,
            Self::Form => 9,
            Self::NotKnown(n) => n,
        }
    }

    /// The kind numbered `n`; a number no kind has here is [`Kind::NotKnown`], never another.
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::Inception,
            3 => Self::RecoveryRotation,
            5 => Self::AddsAuthorities,
            7 => Self::Device,
            8 => Self::Count,
            9 => Self::Form,
            n => Self::NotKnown(n),
        }
    }

    /// Whether the event names device keys under a device root: kinds 1, 3 and 7.
    pub fn names_devices(self) -> bool {
        matches!(self, Self::Inception | Self::RecoveryRotation | Self::Device)
    }

    /// Whether the event sets a commitment from the authorities it carries: kinds 1, 3 and 5.
    pub fn sets_commitment(self) -> bool {
        matches!(self, Self::Inception | Self::RecoveryRotation | Self::AddsAuthorities)
    }
}

/// How a recovery rotation was made: who backed it beside the authority that signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Made {
    /// 0: no one; the authority alone. The byte every other kind holds.
    Alone,
    /// 1: a device of the person's.
    BesideDevice,
    /// A value this version does not know, 255 among them, kept as it was read.
    NotKnown(u8),
}

impl Made {
    /// The value's byte.
    pub fn byte(self) -> u8 {
        match self {
            Self::Alone => 0,
            Self::BesideDevice => 1,
            Self::NotKnown(n) => n,
        }
    }

    /// The value of `b`; one not known here is [`Made::NotKnown`], never another.
    pub fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Alone,
            1 => Self::BesideDevice,
            n => Self::NotKnown(n),
        }
    }
}

/// How many signers each kind of event needs: a device event, an event that adds authorities,
/// and a count event, in that order. In this form each is 1 or 2 and the three are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Counts {
    pub device: u8,
    pub authorities: u8,
    pub count: u8,
}

impl Counts {
    /// Every count one, as an inception writes them.
    pub const ONE: Self = Self { device: 1, authorities: 1, count: 1 };
    /// Every count two.
    pub const TWO: Self = Self { device: 2, authorities: 2, count: 2 };

    fn well_formed(self) -> bool {
        matches!(self.device, 1 | 2) && self.device == self.authorities && self.device == self.count
    }
}

/// What an event's digest covers.
#[derive(Clone, PartialEq, Eq)]
pub struct Covered {
    /// The identity's 32 bytes, its inception's digest; zeros in an inception.
    pub identity: [u8; 32],
    pub seq: u64,
    /// The digest of the event before; zeros in an inception.
    pub prev: [u8; 32],
    pub kind: Kind,
    pub signers_root: [u8; 32],
    pub counts: Counts,
    pub commitment: [u8; 32],
    /// Present on kinds 1, 3 and 7 only.
    pub device_root: Option<[u8; 32]>,
    /// The leaf of the authority that signed; present on kind 3 only.
    pub authority_leaf: Option<[u8; 32]>,
    /// How a recovery rotation was made; [`Made::Alone`] on every other kind.
    pub made: Made,
    /// The form of the event after.
    pub form_after: u8,
}

/// Why bytes, or a value, are not form 1.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormError {
    #[error("the bytes end before the form does")]
    Short,
    #[error("bytes follow the form")]
    Trailing,
    #[error("a presence byte is not 0 or 1, or an absent place is not zeros")]
    Presence,
    #[error("a place is present or absent where the kind fixes the other")]
    PresenceForKind,
    #[error("the inception's places, or another event's, are not as the kind fixes them")]
    Inception,
    #[error("a value for how it was made on a kind that is no recovery rotation")]
    Made,
    #[error("a count is not 1 or 2, or the three differ")]
    Counts,
    #[error("more than the form's bounds")]
    Bounds,
    #[error("values are not in ascending order, or two are alike")]
    Order,
    #[error("authorities where the kind carries none, or none where it carries some")]
    Authorities,
    #[error("the shape byte is not one this kind takes")]
    Shape,
    #[error("the change byte is not one this kind takes")]
    Change,
    #[error("a whole copy names no key, or a device event names more than one")]
    Keys,
    #[error("a kept key's byte is not 0 or 1, or a kept key carried on a kind that carries none")]
    Kept,
    #[error("a way this version knows, held as one it does not")]
    Way,
}

impl Covered {
    /// The 208 bytes, in the paper's order.
    pub fn encode(&self) -> [u8; COVERED_LEN] {
        let mut out = [0u8; COVERED_LEN];
        out[0..32].copy_from_slice(&self.identity);
        out[32..40].copy_from_slice(&self.seq.to_be_bytes());
        out[40..72].copy_from_slice(&self.prev);
        out[72] = self.kind.number();
        out[73..105].copy_from_slice(&self.signers_root);
        out[105] = self.counts.device;
        out[106] = self.counts.authorities;
        out[107] = self.counts.count;
        out[108..140].copy_from_slice(&self.commitment);
        if let Some(r) = self.device_root {
            out[140] = 1;
            out[141..173].copy_from_slice(&r);
        }
        if let Some(l) = self.authority_leaf {
            out[173] = 1;
            out[174..206].copy_from_slice(&l);
        }
        out[206] = self.made.byte();
        out[207] = self.form_after;
        out
    }

    /// The signed message, and what the digest is taken over: [`EVENT_TAG`], one zero byte, and
    /// the 208 bytes.
    pub fn signed_message(&self) -> [u8; SIGNED_LEN] {
        let mut out = [0u8; SIGNED_LEN];
        out[..EVENT_TAG.len()].copy_from_slice(EVENT_TAG);
        out[EVENT_TAG.len() + 1..].copy_from_slice(&self.encode());
        out
    }

    /// The event's digest: SHA-256 over [`Self::signed_message`].
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.signed_message()).into()
    }

    /// The covered bytes read back, refused unless they are 208 and every place is as the form
    /// and the kind fix it.
    pub fn decode(b: &[u8]) -> Result<Self, FormError> {
        let b: &[u8; COVERED_LEN] = match b.len() {
            n if n < COVERED_LEN => return Err(FormError::Short),
            n if n > COVERED_LEN => return Err(FormError::Trailing),
            _ => b.try_into().expect("208"),
        };
        let present = |at: usize| -> Result<Option<[u8; 32]>, FormError> {
            let value: [u8; 32] = b[at + 1..at + 33].try_into().expect("32");
            match b[at] {
                0 if value == [0; 32] => Ok(None),
                1 => Ok(Some(value)),
                _ => Err(FormError::Presence),
            }
        };
        let covered = Self {
            identity: b[0..32].try_into().expect("32"),
            seq: u64::from_be_bytes(b[32..40].try_into().expect("8")),
            prev: b[40..72].try_into().expect("32"),
            kind: Kind::from_number(b[72]),
            signers_root: b[73..105].try_into().expect("32"),
            counts: Counts { device: b[105], authorities: b[106], count: b[107] },
            commitment: b[108..140].try_into().expect("32"),
            device_root: present(140)?,
            authority_leaf: present(173)?,
            made: Made::from_byte(b[206]),
            form_after: b[207],
        };
        covered.well_formed()?;
        Ok(covered)
    }

    /// Whether every place is as the form and the kind fix it.
    pub fn well_formed(&self) -> Result<(), FormError> {
        let kind = self.kind;
        if self.device_root.is_some() != kind.names_devices()
            || self.authority_leaf.is_some() != (kind == Kind::RecoveryRotation)
        {
            return Err(FormError::PresenceForKind);
        }
        if kind != Kind::RecoveryRotation && self.made != Made::Alone {
            return Err(FormError::Made);
        }
        if !self.counts.well_formed() {
            return Err(FormError::Counts);
        }
        let inception = kind == Kind::Inception;
        let as_inception = self.seq == 0 && self.identity == [0; 32] && self.prev == [0; 32];
        let as_other = self.seq != 0 && self.identity != [0; 32] && self.prev != [0; 32];
        if (inception && !as_inception) || (!inception && !as_other) {
            return Err(FormError::Inception);
        }
        Ok(())
    }
}

// ── Keys, authorities and the roots made from them ────────────────────────────

/// A device's key as carried: one byte for its kind, and its bytes in the length they came
/// with, whether or not the kind is one this version knows.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub kind: u8,
    pub bytes: Vec<u8>,
}

impl Key {
    /// An Ed25519 key, kind 1.
    pub fn ed25519(bytes: [u8; 32]) -> Self {
        Self { kind: KEY_ED25519, bytes: bytes.to_vec() }
    }
}

/// The change a device event names: 1 a key admitted, 2 a key withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change {
    Admitted,
    Withdrawn,
}

impl Change {
    /// The change's byte, which its blind and leaf are made over.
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

/// A recovery authority as an event that sets a commitment carries it: its kind, the key it
/// shows in the length it came with, and the digest of the key it keeps (32 zero bytes for a
/// kind that keeps none).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Authority {
    pub kind: u8,
    pub shown: Vec<u8>,
    pub kept_digest: [u8; 32],
}

impl Authority {
    /// A phrase's authority, kind 1, from the key it shows and the digest of the key it keeps.
    pub fn phrase(shown: [u8; 32], kept_digest: [u8; 32]) -> Self {
        Self { kind: AUTHORITY_PHRASE, shown: shown.to_vec(), kept_digest }
    }

    /// The digest of a kept key: SHA-256 over `kotton-authority-kept`, the kind's byte and the
    /// key.
    pub fn kept_digest_of(kind: u8, kept: &[u8]) -> [u8; 32] {
        Sha256::new().chain_update(AUTHORITY_KEPT).chain_update([kind]).chain_update(kept).finalize().into()
    }

    /// Whether the authority keeps no key: its digest's place holds zeros, and it signs no
    /// recovery rotation.
    pub fn keeps_no_key(&self) -> bool {
        self.kept_digest == [0; 32]
    }

    /// The leaf: SHA-256 over `kotton-authority-leaf`, the kind's byte, the shown key and the
    /// kept key's digest, made from the bytes carried for a kind this version does not know as
    /// for one it does. No length is in it.
    pub fn leaf(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(AUTHORITY_LEAF)
            .chain_update([self.kind])
            .chain_update(&self.shown)
            .chain_update(self.kept_digest)
            .finalize()
            .into()
    }
}

/// Why a root was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RootError {
    #[error("no leaf to make a root of")]
    Empty,
    #[error("more leaves than the root holds")]
    TooMany,
    #[error("two leaves are alike")]
    Alike,
}

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// One pair's value: the SHA-256 of `node` and the two, the lower first.
fn pair(node: &[u8], a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    sha256(&[node, lo, hi])
}

/// The row after `row`: pairs taken in order, a last value with no pair carried up as it is.
fn next_row(row: &[[u8; 32]], node: &[u8]) -> Vec<[u8; 32]> {
    row.chunks(2)
        .map(|p| match p {
            [a, b] => pair(node, a, b),
            [carried] => *carried,
            _ => unreachable!("chunks of two"),
        })
        .collect()
}

/// The root over `row`, already in its first order.
fn root_of(mut row: Vec<[u8; 32]>, node: &[u8]) -> [u8; 32] {
    while row.len() > 1 {
        row = next_row(&row, node);
    }
    row[0]
}

/// The values beside the path of `row[index]` up the root made from `row`, from the first row
/// up; a row in which the value is carried up gives none.
fn path_of(mut row: Vec<[u8; 32]>, mut index: usize, node: &[u8]) -> Vec<[u8; 32]> {
    let mut path = Vec::new();
    while row.len() > 1 {
        if let Some(beside) = row.get(index ^ 1) {
            path.push(*beside);
        }
        row = next_row(&row, node);
        index /= 2;
    }
    path
}

/// The root `leaf` reaches with the values beside its path.
fn fold(leaf: [u8; 32], path: &[[u8; 32]], node: &[u8]) -> [u8; 32] {
    path.iter().fold(leaf, |at, beside| pair(node, &at, beside))
}

/// Leaves sorted once, refused where two are alike.
fn sorted(mut leaves: Vec<[u8; 32]>) -> Result<Vec<[u8; 32]>, RootError> {
    leaves.sort_unstable();
    if leaves.windows(2).any(|w| w[0] == w[1]) {
        return Err(RootError::Alike);
    }
    Ok(leaves)
}

/// A key's blind under a device root: HMAC-SHA256 keyed with the salt over
/// `kotton-device-blind`, the change's byte, the key's kind and the key.
pub fn device_blind(salt: &[u8; 32], change: Change, key: &Key) -> [u8; 32] {
    hmac(salt, &[DEVICE_BLIND, &[change.byte(), key.kind], &key.bytes])
}

/// A key's leaf under a device root: SHA-256 over `kotton-device-leaf`, the same two bytes, the
/// key and its blind.
pub fn device_leaf(salt: &[u8; 32], change: Change, key: &Key) -> [u8; 32] {
    let blind = device_blind(salt, change, key);
    sha256(&[DEVICE_LEAF, &[change.byte(), key.kind], &key.bytes, &blind])
}

/// The device root over the keys an event names: their leaves, sorted once, paired with
/// `kotton-device-node`; one leaf alone is the root.
pub fn device_root(salt: &[u8; 32], change: Change, keys: &[Key]) -> Result<[u8; 32], RootError> {
    if keys.is_empty() {
        return Err(RootError::Empty);
    }
    if keys.len() > MAX_DEVICE_KEYS {
        return Err(RootError::TooMany);
    }
    let leaves = sorted(keys.iter().map(|k| device_leaf(salt, change, k)).collect())?;
    Ok(root_of(leaves, DEVICE_NODE))
}

/// A key's blind under a signers' root: as a device root's, with `kotton-signer-blind` and the
/// byte for a key admitted.
pub fn signer_blind(salt: &[u8; 32], key: &Key) -> [u8; 32] {
    hmac(salt, &[SIGNER_BLIND, &[Change::Admitted.byte(), key.kind], &key.bytes])
}

/// A key's leaf under a signers' root, with `kotton-signer-leaf`.
pub fn signer_leaf(salt: &[u8; 32], key: &Key) -> [u8; 32] {
    signer_leaf_shown(key, &signer_blind(salt, key))
}

/// A key's leaf under a signers' root from the key and its blind, as a signer shows it.
pub fn signer_leaf_shown(key: &Key, blind: &[u8; 32]) -> [u8; 32] {
    sha256(&[SIGNER_LEAF, &[Change::Admitted.byte(), key.kind], &key.bytes, blind])
}

/// The `i`-th filler of a signers' root, counted from 1: HMAC-SHA256 keyed with the salt over
/// `kotton-signer-fill` and `i` as one byte.
pub fn signer_filler(salt: &[u8; 32], i: u8) -> [u8; 32] {
    hmac(salt, &[SIGNER_FILL, &[i]])
}

/// The first row of a signers' root over `keys`: their leaves and 64 less as many fillers,
/// sorted together, always 64 values.
pub fn signers_first_row(salt: &[u8; 32], keys: &[Key]) -> Result<Vec<[u8; 32]>, RootError> {
    if keys.len() > MAX_DEVICE_KEYS {
        return Err(RootError::TooMany);
    }
    let fillers = (1..=MAX_DEVICE_KEYS - keys.len()).map(|i| signer_filler(salt, u8::try_from(i).expect("at most 64")));
    sorted(keys.iter().map(|k| signer_leaf(salt, k)).chain(fillers).collect())
}

/// The signers' root over the device keys that stand once an event is applied, made from its
/// salt: [`signers_first_row`], paired with `kotton-signer-node`. A path under it is six values.
pub fn signers_root(salt: &[u8; 32], keys: &[Key]) -> Result<[u8; 32], RootError> {
    Ok(root_of(signers_first_row(salt, keys)?, SIGNER_NODE))
}

/// The six values beside `key`'s path under the signers' root over `keys` made from `salt`, or
/// `None` where `key` is not among them or they make no root.
pub fn signers_path(salt: &[u8; 32], keys: &[Key], key: &Key) -> Option<Vec<[u8; 32]>> {
    if !keys.contains(key) {
        return None;
    }
    let row = signers_first_row(salt, keys).ok()?;
    let leaf = signer_leaf(salt, key);
    let index = row.iter().position(|v| *v == leaf)?;
    Some(path_of(row, index, SIGNER_NODE))
}

/// Whether a key shown with its blind and the values beside its path is under `root`: the path
/// is six values, as every path under a signers' root is, and they take the key's leaf to the
/// root. A path of any other length shows the key under no root.
pub fn under_signers_root(key: &Key, blind: &[u8; 32], path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    path.len() == MAX_SIGNER_PATH && fold(signer_leaf_shown(key, blind), path, SIGNER_NODE) == *root
}

/// The values beside `leaf`'s path under the commitment over `leaves`, or `None` where it is not
/// among them or they make no commitment.
pub fn commitment_path(leaves: &[[u8; 32]], leaf: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
    if leaves.is_empty() || leaves.len() > MAX_AUTHORITIES {
        return None;
    }
    let row = sorted(leaves.to_vec()).ok()?;
    let index = row.iter().position(|v| v == leaf)?;
    Some(path_of(row, index, AUTHORITY_NODE))
}

/// Whether an authority's leaf, with the values beside its path, is under `commitment`: at most
/// eight values, which take the leaf to it.
pub fn under_commitment(leaf: &[u8; 32], path: &[[u8; 32]], commitment: &[u8; 32]) -> bool {
    path.len() <= MAX_AUTHORITY_PATH && fold(*leaf, path, AUTHORITY_NODE) == *commitment
}

/// A recovery commitment over authorities' leaves: at least one, at most 255, no two alike,
/// sorted once and paired with `kotton-authority-node`, never filled; one leaf alone is the
/// root.
pub fn commitment(leaves: &[[u8; 32]]) -> Result<[u8; 32], RootError> {
    if leaves.is_empty() {
        return Err(RootError::Empty);
    }
    if leaves.len() > MAX_AUTHORITIES {
        return Err(RootError::TooMany);
    }
    Ok(root_of(sorted(leaves.to_vec())?, AUTHORITY_NODE))
}

// ── What is carried beside the digest ─────────────────────────────────────────

/// The key an authority keeps, as a signature under the authority carries it: its digest where
/// the authority signs under the key it shows, or the key itself beside the recovery rotation it
/// signs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Kept {
    /// 0: the kept key's digest.
    Digest([u8; 32]),
    /// 1: the kept key, in the length it came with.
    Key(Vec<u8>),
}

/// How a signer is shown, by the way's byte.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Signer {
    /// Way 1: a device's key with its blind and the values beside its path, under the signers'
    /// root.
    Device { key: Key, blind: [u8; 32], path: Vec<[u8; 32]> },
    /// Way 2: an authority's shown key, with its kept key or that key's digest, and the values
    /// beside its path under the commitment.
    Authority { kind: u8, shown: Vec<u8>, kept: Kept, path: Vec<[u8; 32]> },
    /// A way this version does not know: its byte, and the bytes that show the signer as they
    /// came, never read as another way.
    NotKnown { way: u8, bytes: Vec<u8> },
}

impl Signer {
    /// The way's byte.
    pub fn way(&self) -> u8 {
        match self {
            Self::Device { .. } => WAY_DEVICE,
            Self::Authority { .. } => WAY_AUTHORITY,
            Self::NotKnown { way, .. } => *way,
        }
    }
}

/// One signature an event carries, with how its signer is shown. A signature made of several,
/// a pair's two, is one, in the bytes its kind says.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signed {
    pub signer: Signer,
    pub signature: Vec<u8>,
}

/// What an event carries of the device keys it names, beside its device root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Devices {
    /// Shape 0: the root alone.
    RootAlone,
    /// Shape 1: the salt, the change and the keys, which a holder makes the root from.
    Whole(Whole),
}

/// A whole copy of what an event names. Its debug form shows the change and how many keys, and
/// neither the salt nor a key: the salt goes only where the keys go. The keys are read through
/// [`Event::named_keys`], which returns them only where they make the event's device root.
#[derive(Clone, PartialEq, Eq)]
pub struct Whole {
    pub salt: [u8; 32],
    pub change: Change,
    /// At least one, ascending by kind and then bytes, no two alike.
    pub(crate) keys: Vec<Key>,
}

impl Whole {
    /// A whole copy of `keys`, named under `salt` with `change`. Whether it is this form, and
    /// whether it makes an event's root, is read where it is carried.
    pub fn new(salt: [u8; 32], change: Change, keys: Vec<Key>) -> Self {
        Self { salt, change, keys }
    }
}

impl std::fmt::Debug for Whole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Whole")
            .field("change", &self.change)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// An event of form 1: what its digest covers, and what is carried beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub covered: Covered,
    pub signatures: Vec<Signed>,
    /// The authorities under the commitment, on kinds 1, 3 and 5; ascending by leaf. Read
    /// through [`Event::committed_authorities`].
    pub(crate) authorities: Vec<Authority>,
    pub devices: Devices,
}

fn put_len(out: &mut Vec<u8>, n: usize) -> Result<(), FormError> {
    let n = u32::try_from(n).map_err(|_| FormError::Bounds)?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), FormError> {
    put_len(out, b.len())?;
    out.extend_from_slice(b);
    Ok(())
}

fn put_count(out: &mut Vec<u8>, n: usize, max: usize) -> Result<(), FormError> {
    if n > max {
        return Err(FormError::Bounds);
    }
    out.push(u8::try_from(n).map_err(|_| FormError::Bounds)?);
    Ok(())
}

fn put_path(out: &mut Vec<u8>, path: &[[u8; 32]], max: usize) -> Result<(), FormError> {
    put_count(out, path.len(), max)?;
    for v in path {
        out.extend_from_slice(v);
    }
    Ok(())
}

/// A reader over carried bytes, which refuses a length that says more than is there before it
/// takes anything.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormError> {
        let end = self.at.checked_add(n).ok_or(FormError::Short)?;
        let out = self.b.get(self.at..end).ok_or(FormError::Short)?;
        self.at = end;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, FormError> {
        Ok(self.take(1)?[0])
    }

    fn value(&mut self) -> Result<[u8; 32], FormError> {
        Ok(self.take(32)?.try_into().expect("32"))
    }

    fn bytes(&mut self) -> Result<&'a [u8], FormError> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4"));
        self.take(usize::try_from(n).map_err(|_| FormError::Short)?)
    }

    fn count(&mut self, max: usize) -> Result<usize, FormError> {
        let n = usize::from(self.byte()?);
        if n > max {
            return Err(FormError::Bounds);
        }
        Ok(n)
    }

    fn path(&mut self, max: usize) -> Result<Vec<[u8; 32]>, FormError> {
        let n = self.count(max)?;
        (0..n).map(|_| self.value()).collect()
    }

    fn done(&self) -> Result<(), FormError> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(FormError::Trailing)
        }
    }
}

impl Signer {
    fn encode_body(&self) -> Result<Vec<u8>, FormError> {
        let mut out = Vec::new();
        match self {
            Self::Device { key, blind, path } => {
                out.push(key.kind);
                put_bytes(&mut out, &key.bytes)?;
                out.extend_from_slice(blind);
                put_path(&mut out, path, MAX_SIGNER_PATH)?;
            }
            Self::Authority { kind, shown, kept, path } => {
                out.push(*kind);
                put_bytes(&mut out, shown)?;
                match kept {
                    Kept::Digest(d) => {
                        out.push(0);
                        out.extend_from_slice(d);
                    }
                    Kept::Key(k) => {
                        out.push(1);
                        put_bytes(&mut out, k)?;
                    }
                }
                put_path(&mut out, path, MAX_AUTHORITY_PATH)?;
            }
            Self::NotKnown { bytes, .. } => out.extend_from_slice(bytes),
        }
        Ok(out)
    }

    fn decode_body(way: u8, body: &[u8]) -> Result<Self, FormError> {
        let mut r = Reader { b: body, at: 0 };
        let signer = match way {
            WAY_DEVICE => {
                let kind = r.byte()?;
                let key = Key { kind, bytes: r.bytes()?.to_vec() };
                let blind = r.value()?;
                let path = r.path(MAX_SIGNER_PATH)?;
                Self::Device { key, blind, path }
            }
            WAY_AUTHORITY => {
                let kind = r.byte()?;
                let shown = r.bytes()?.to_vec();
                let kept = match r.byte()? {
                    0 => Kept::Digest(r.value()?),
                    1 => Kept::Key(r.bytes()?.to_vec()),
                    _ => return Err(FormError::Kept),
                };
                let path = r.path(MAX_AUTHORITY_PATH)?;
                Self::Authority { kind, shown, kept, path }
            }
            way => return Ok(Self::NotKnown { way, bytes: body.to_vec() }),
        };
        r.done()?;
        Ok(signer)
    }
}

impl Event {
    /// An event of what its digest covers and what is carried beside it. Whether it is this form
    /// is read when it is written ([`Self::encode`]).
    pub fn new(covered: Covered, signatures: Vec<Signed>, authorities: Vec<Authority>, devices: Devices) -> Self {
        Self { covered, signatures, authorities, devices }
    }

    /// The authorities the event carries, where there is at least one and their leaves make the
    /// commitment its digest covers; `None` otherwise. This is the one reader of what an event
    /// carries of its authorities: a carried authority is committed only where it makes the
    /// commitment.
    pub fn committed_authorities(&self) -> Option<&[Authority]> {
        let leaves: Vec<[u8; 32]> = self.authorities.iter().map(Authority::leaf).collect();
        (commitment(&leaves).ok()? == self.covered.commitment).then_some(self.authorities.as_slice())
    }

    /// How many authorities the event carries, whether or not they make its commitment.
    pub fn carried_authorities(&self) -> usize {
        self.authorities.len()
    }

    /// The keys a whole copy names, where they make the device root its digest covers; `None`
    /// for a copy with the root alone, a kind that names no devices, or keys that make another
    /// root. This is the one reader of a whole copy's keys.
    pub fn named_keys(&self) -> Option<&[Key]> {
        let Devices::Whole(w) = &self.devices else { return None };
        let root = device_root(&w.salt, w.change, &w.keys).ok()?;
        (Some(root) == self.covered.device_root).then_some(w.keys.as_slice())
    }

    /// The inception this version offers a device: it names the device's one key, admitted,
    /// under a device root and a signers' root made from `salt`, writes every count as one, and
    /// commits one authority, a phrase's, of kind 1. It carries no signature; the device signs
    /// it under its key.
    pub fn inception(salt: [u8; 32], device: Key, phrase_shown: [u8; 32], phrase_kept_digest: [u8; 32]) -> Self {
        let authority = Authority::phrase(phrase_shown, phrase_kept_digest);
        let keys = vec![device];
        let device_root = device_root(&salt, Change::Admitted, &keys).expect("one key");
        let signers_root = signers_root(&salt, &keys).expect("one key");
        let commitment = commitment(&[authority.leaf()]).expect("one leaf");
        Self {
            covered: Covered {
                identity: [0; 32],
                seq: 0,
                prev: [0; 32],
                kind: Kind::Inception,
                signers_root,
                counts: Counts::ONE,
                commitment,
                device_root: Some(device_root),
                authority_leaf: None,
                made: Made::Alone,
                form_after: FORM,
            },
            signatures: Vec::new(),
            authorities: vec![authority],
            devices: Devices::Whole(Whole { salt, change: Change::Admitted, keys }),
        }
    }

    /// The event's digest, which is its identifier's 32 bytes where it is an inception.
    pub fn digest(&self) -> [u8; 32] {
        self.covered.digest()
    }

    /// The event's bytes: the covered 208, then what is carried beside them. A value that is
    /// not this form is refused, never written.
    pub fn encode(&self) -> Result<Vec<u8>, FormError> {
        self.well_formed()?;
        let mut out = Vec::with_capacity(COVERED_LEN + 3);
        out.extend_from_slice(&self.covered.encode());
        put_count(&mut out, self.signatures.len(), MAX_SIGNATURES)?;
        for s in &self.signatures {
            out.push(s.signer.way());
            put_bytes(&mut out, &s.signer.encode_body()?)?;
            put_bytes(&mut out, &s.signature)?;
        }
        put_count(&mut out, self.authorities.len(), MAX_AUTHORITIES)?;
        for a in &self.authorities {
            out.push(a.kind);
            put_bytes(&mut out, &a.shown)?;
            out.extend_from_slice(&a.kept_digest);
        }
        match &self.devices {
            Devices::RootAlone => out.push(0),
            Devices::Whole(w) => {
                out.push(1);
                out.extend_from_slice(&w.salt);
                out.push(w.change.byte());
                put_count(&mut out, w.keys.len(), MAX_DEVICE_KEYS)?;
                for k in &w.keys {
                    out.push(k.kind);
                    put_bytes(&mut out, &k.bytes)?;
                }
            }
        }
        if out.len() > MAX_EVENT_LEN {
            return Err(FormError::Bounds);
        }
        Ok(out)
    }

    /// An event read from its bytes, refused as bytes unless they are this form. A copy longer
    /// than [`MAX_EVENT_LEN`] is refused before anything in it is read.
    pub fn decode(b: &[u8]) -> Result<Self, FormError> {
        if b.len() > MAX_EVENT_LEN {
            return Err(FormError::Bounds);
        }
        let covered = Covered::decode(b.get(..COVERED_LEN).ok_or(FormError::Short)?)?;
        let mut r = Reader { b, at: COVERED_LEN };
        let n = r.count(MAX_SIGNATURES)?;
        let mut signatures = Vec::with_capacity(n);
        for _ in 0..n {
            let way = r.byte()?;
            let signer = Signer::decode_body(way, r.bytes()?)?;
            signatures.push(Signed { signer, signature: r.bytes()?.to_vec() });
        }
        let n = r.count(MAX_AUTHORITIES)?;
        let mut authorities = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = r.byte()?;
            let shown = r.bytes()?.to_vec();
            authorities.push(Authority { kind, shown, kept_digest: r.value()? });
        }
        let devices = match r.byte()? {
            0 => Devices::RootAlone,
            1 => {
                let salt = r.value()?;
                let change = Change::from_byte(r.byte()?).ok_or(FormError::Change)?;
                let n = r.count(MAX_DEVICE_KEYS)?;
                let mut keys = Vec::with_capacity(n);
                for _ in 0..n {
                    let kind = r.byte()?;
                    keys.push(Key { kind, bytes: r.bytes()?.to_vec() });
                }
                Devices::Whole(Whole { salt, change, keys })
            }
            _ => return Err(FormError::Shape),
        };
        r.done()?;
        let event = Self { covered, signatures, authorities, devices };
        event.well_formed()?;
        Ok(event)
    }

    /// Whether the value is this form: the covered places as the kind fixes them, and every
    /// count, bound, order, shape and change as the form allows the kind. Checks bytes only;
    /// whether the authorities make the commitment, the keys the roots and the signatures check
    /// is `kotton-crypto`'s.
    pub fn well_formed(&self) -> Result<(), FormError> {
        self.covered.well_formed()?;
        let kind = self.covered.kind;
        if self.signatures.len() > MAX_SIGNATURES || self.authorities.len() > MAX_AUTHORITIES {
            return Err(FormError::Bounds);
        }
        for s in &self.signatures {
            let too_long = match &s.signer {
                Signer::Device { path, .. } => path.len() > MAX_SIGNER_PATH,
                Signer::Authority { path, .. } => path.len() > MAX_AUTHORITY_PATH,
                Signer::NotKnown { way, .. } if matches!(*way, WAY_DEVICE | WAY_AUTHORITY) => return Err(FormError::Way),
                Signer::NotKnown { .. } => false,
            };
            if too_long {
                return Err(FormError::Bounds);
            }
        }
        for s in &self.signatures {
            let kept_key = matches!(&s.signer, Signer::Authority { kept: Kept::Key(_), .. });
            if kept_key && !matches!(kind, Kind::RecoveryRotation | Kind::NotKnown(_)) {
                return Err(FormError::Kept);
            }
        }
        let authorities_fit = match kind {
            Kind::NotKnown(_) => true,
            k => k.sets_commitment() != self.authorities.is_empty(),
        };
        if !authorities_fit {
            return Err(FormError::Authorities);
        }
        let leaves: Vec<[u8; 32]> = self.authorities.iter().map(Authority::leaf).collect();
        if leaves.windows(2).any(|w| w[0] >= w[1]) {
            return Err(FormError::Order);
        }
        match &self.devices {
            Devices::RootAlone => Ok(()),
            Devices::Whole(_) if !kind.names_devices() => Err(FormError::Shape),
            Devices::Whole(w) => {
                if w.change == Change::Withdrawn && kind != Kind::Device {
                    return Err(FormError::Change);
                }
                if w.keys.len() > MAX_DEVICE_KEYS {
                    return Err(FormError::Bounds);
                }
                if w.keys.is_empty() || (kind == Kind::Device && w.keys.len() != 1) {
                    return Err(FormError::Keys);
                }
                if w.keys.windows(2).any(|p| p[0] >= p[1]) {
                    return Err(FormError::Order);
                }
                Ok(())
            }
        }
    }

    /// The same event with the root alone beside it.
    pub fn root_alone(&self) -> Self {
        Self { devices: Devices::RootAlone, ..self.clone() }
    }
}

// ── Debug forms: kinds, numbers and lengths, never the bytes of a key, root or digest ──

struct Len(usize);

impl std::fmt::Debug for Len {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0)
    }
}

impl std::fmt::Debug for Identifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identifier").field("form", &self.form).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Covered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Covered")
            .field("seq", &self.seq)
            .field("kind", &self.kind)
            .field("counts", &self.counts)
            .field("device_root", &self.device_root.is_some())
            .field("authority_leaf", &self.authority_leaf.is_some())
            .field("made", &self.made)
            .field("form_after", &self.form_after)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key").field("kind", &self.kind).field("len", &Len(self.bytes.len())).finish()
    }
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("kind", &self.kind)
            .field("shown", &Len(self.shown.len()))
            .field("keeps_no_key", &self.keeps_no_key())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Digest(_) => f.write_str("Digest"),
            Self::Key(k) => f.debug_tuple("Key").field(&Len(k.len())).finish(),
        }
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device { key, path, .. } => {
                f.debug_struct("Device").field("key", key).field("path", &path.len()).finish_non_exhaustive()
            }
            Self::Authority { kind, shown, kept, path } => f
                .debug_struct("Authority")
                .field("kind", kind)
                .field("shown", &Len(shown.len()))
                .field("kept", kept)
                .field("path", &path.len())
                .finish(),
            Self::NotKnown { way, bytes } => {
                f.debug_struct("NotKnown").field("way", way).field("bytes", &Len(bytes.len())).finish()
            }
        }
    }
}

impl std::fmt::Debug for Signed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signed").field("signer", &self.signer).field("signature", &Len(self.signature.len())).finish()
    }
}
