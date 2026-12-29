// SPDX-License-Identifier: AGPL-3.0-or-later
//! The sealed history log, of records and of objects.
//!
//! Each device appends **segments**: immutable, sealed batches of changes. A
//! segment is stored as a chunk in a pack like any other data, so a replica
//! cannot tell a history segment from a photo — that property comes from
//! blinded keys and fixed-size packs rather than from anything here, which is
//! why this rests on them.
//!
//! # Why a log at all
//!
//! Object replication currently compares two listings and moves whatever
//! differs, which cannot express a delete (an absence is indistinguishable from
//! "not yet copied") and cannot tell a concurrent edit from a sequential one.
//! Both need changes to be **facts** rather than states. Once they are, one
//! mechanism yields delete propagation, causal conflict detection, offline
//! catch-up, version history, and point-in-time restore.
//!
//! # Double sealing
//!
//! A segment is sealed **twice**, and the inner seal is the point. The outer
//! seal is the pack's (`K_pack`, CEK-derived, object domain) and is free — it
//! is what packs already do. The inner seal is `K_log`, derived from
//! `master_secret`, so history stays in the db key domain, which is separate
//! from object contents. A device holding only the CEK can therefore
//! *carry* segments without reading them, and a CEK compromise does not yield
//! the user's history.
//!
//! # A segment's name
//!
//! A segment is named by a digest of what it says, taken inside its seal: a
//! [`SegmentName`]. A later segment's `parents`, and a reconcile's "have I
//! this one", use that name. The sealed bytes are not the name: the seal's
//! nonce is random, so the same segment sealed twice, or sealed again under
//! another key, is two chunks and one segment.
//!
//! The name is BLAKE3 over a fixed label and the segment's **body**: the
//! plaintext the seal carries. Which body is fixed so that every device
//! agrees on a name, whichever build it runs:
//!
//! - A segment read from the store is named over the bytes that were opened
//!   ([`Segment::open`]), never over what this build makes of them when it
//!   serializes the parsed segment again. A field this build does not read is
//!   still in those bytes, so a build that does not know a field names the
//!   segment as the build that wrote it does.
//! - Sealing a segment again carries those same bytes
//!   ([`OpenedSegment::seal_again`]), never a re-serialization, so a copy
//!   sealed again keeps its name on every device.
//! - A segment this build makes is named over the bytes that get sealed
//!   ([`Segment::seal`]), from the one serialization.
//!
//! **The body's serialized form is part of the name.** Field order, a field's
//! name, a serde attribute, a field newly emitted: any change to the bytes a
//! version 1 segment serializes to renames every segment written after it, and
//! a device on the earlier build no longer finds a parent the later one names.
//! Such a change takes a new [`Segment::version`] and a new name label, never a
//! silent change under version 1; a test holds the name of a fixed segment to
//! a literal so the change cannot land unseen.
//!
//! The name is written only inside the history-log seal, as an element of
//! [`Segment::parents`]. It is a digest of plaintext, so it is not written
//! where the pack key alone reads it (a manifest, a pack, a log line);
//! [`SegmentName`] is a type of its own so that such a write does not compile.
//!
//! # Encoding
//!
//! Canonical CBOR is the natural format. This uses JSON with `BTreeMap`-ordered
//! structures instead, matching [`Manifest`](crate::manifest::Manifest), which
//! made the same call for the same reason: determinism, so two devices
//! materialising identical state produce identical plaintext, and so one name.
//! No CBOR crate is in the workspace, and adding a serialization dependency
//! under a seal is a supply-chain decision that should not be made in passing.
//! Said here rather than left as drift.

use crate::manifest::{frame_chunk, unframe_chunk, ChunkKind};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use kotton_sys::store::{ObjectStorageError, ObjectStorageResult};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// ChaCha20-Poly1305 nonce length.
const NONCE_LEN: usize = 12;

/// What a segment's name is taken over, ahead of the segment's body, so a
/// name is never the digest of anything else the store hashes. Changes only
/// with [`Segment::version`] (see the module docs).
const NAME_LABEL: &[u8] = b"kotton history segment name v1\n";

/// A segment's name: a digest of what it says (see the module docs).
///
/// Made only in this module, from a segment's body. It does not print: no
/// `Display`, and `Debug` shows no digest. It is not `Serialize` either: it is
/// written only as an element of [`Segment::parents`], inside the seal, so a
/// field of this type anywhere else that is serialized does not compile.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SegmentName(String);

impl fmt::Debug for SegmentName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SegmentName(..)")
    }
}

impl SegmentName {
    /// The name of the segment whose body is `body`.
    fn of_body(body: &[u8]) -> Self {
        let mut said = Vec::with_capacity(NAME_LABEL.len() + body.len());
        said.extend_from_slice(NAME_LABEL);
        said.extend_from_slice(body);
        Self(crate::manifest::blake3_hex(&said))
    }

    /// The digest, for a test to hold or compare.
    #[cfg(test)]
    pub(crate) fn hex(&self) -> &str {
        &self.0
    }

    /// A name for a test that needs one and has no segment.
    #[cfg(test)]
    pub(crate) fn from_hex(hex: &str) -> Self {
        Self(hex.to_owned())
    }
}

/// How [`Segment::parents`] is written in a segment's body: the one place a
/// [`SegmentName`] is serialized.
mod parents_in_body {
    use super::SegmentName;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(parents: &[SegmentName], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(parents.iter().map(|p| p.0.as_str()))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SegmentName>, D::Error> {
        Ok(Vec::<String>::deserialize(d)?.into_iter().map(SegmentName).collect())
    }
}

/// One recorded change.
///
/// Record payloads are **opaque here on purpose**. The log's contract is to
/// carry facts, not to interpret them; only the record layer above knows what a
/// changeset row means. Keeping it opaque is also what keeps this crate from
/// depending on the record schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Entry {
    /// A file was written with this content.
    ObjectWrite {
        /// Canonical logical path (forward slashes, no leading slash).
        path: String,
        /// BLAKE3 digest of the full content, as content identity.
        digest: String,
        /// True (unpadded) size in bytes.
        size: u64,
        /// The version of this path the writer held when it wrote — the causal
        /// predecessor **for this path specifically**. `None` means the writer
        /// believed the path did not exist. Two entries for one path sharing a
        /// parent are concurrent *by construction*, which is what makes
        /// conflict detection a fact rather than a guess about clocks.
        ///
        /// Where the path was empty and a file deleted from it is still kept,
        /// this is that delete's id ([`delete_id`]): the write came after the
        /// delete, whatever the two clocks say.
        parent: Option<String>,
        /// Wall-clock seconds. May order two concurrent writes; may never
        /// decide *whether* they conflict.
        at: u64,
        /// The version this content was **written from** — the content id of
        /// the version the writer had open when it wrote — or `None` for a
        /// fresh file's first write.
        ///
        /// Not [`parent`](Self::ObjectWrite::parent), though for an ordinary
        /// write the two are the same content. `parent` is what this write
        /// *supersedes*, and replay decides conflicts by it; `written_from` is
        /// where the bytes *came from*. They part at a restore: it supersedes
        /// the version that was current and was written from the one it
        /// restores, and folding the second into `parent` would make replay
        /// read the superseded version as a concurrent head. Two writes made
        /// apart from one version share a `written_from`, which is the common
        /// ancestor a later reconcile — a person's, in an app, never the
        /// store's — needs and could not recover if it were not recorded now.
        ///
        /// Causality, not a name: a content id, like `parent`. Absent from the
        /// serialized entry when `None`, so a segment written before this field
        /// existed reads as it always did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        written_from: Option<String>,
        /// The path this file had, where this write is a file **renamed**: the
        /// name it arrived at. The content is the file's own, and the segment
        /// holds beside it the [`ObjectDelete`](Self::ObjectDelete) at the path
        /// it left, whose `renamed_to` names this one. A version the file
        /// retained has a pair of its own.
        ///
        /// The two are read as a rename only as that pair
        /// ([`Segment::renames_in_pairs`]). Absent when `None`, as
        /// `written_from` is. A build that does not
        /// know the two fields reads a write and a delete: the content is at
        /// the new path, and at the old one is a deleted file it keeps.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        renamed_from: Option<String>,
    },
    /// A file was deleted. A delete is an entry, not an absence — which is the
    /// whole reason deletes can propagate and stop resurrecting.
    ObjectDelete {
        /// Canonical logical path.
        path: String,
        /// The content id of the version this deletes, or the id of a delete
        /// ([`delete_id`]) whose file this deletes for good.
        parent: Option<String>,
        /// Wall-clock seconds.
        at: u64,
        /// The path the file is at since, where it was **renamed** and not
        /// deleted: nothing at this path is kept as deleted, and what a device
        /// keeps of the file beside the log goes to that path
        /// ([`ObjectWrite::renamed_from`](Self::ObjectWrite::renamed_from)).
        /// Read as that only beside the write that arrived, in one segment
        /// ([`Segment::renames_in_pairs`]). Not part of the delete's id.
        /// Absent when `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        renamed_to: Option<String>,
    },
    /// An opaque record-layer changeset row.
    Record {
        /// Serialized row, interpreted only by the record layer.
        payload: Vec<u8>,
        /// Wall-clock seconds.
        at: u64,
    },
}

/// What a delete's id is taken over, ahead of the delete itself.
const DELETE_LABEL: &[u8] = b"kotton history delete id v1\n";

/// What a delete's id starts with. A content id is hex, so neither is ever
/// read as the other.
const DELETE_ID_PREFIX: &str = "del-";

/// A delete's id: what a later version of the path names as its `parent` to
/// say it came after this delete, and what a person's put back names.
///
/// Taken from the entry alone, so it is the same on every device and in a
/// snapshot that carries the entry. Each part is hashed behind its length, so
/// two deletes that differ never hash the same bytes.
pub fn delete_id(path: &str, parent: Option<&str>, at: u64) -> String {
    let mut said = DELETE_LABEL.to_vec();
    for part in [Some(path), parent] {
        match part {
            None => said.push(0),
            Some(part) => {
                said.push(1);
                said.extend_from_slice(&(part.len() as u64).to_le_bytes());
                said.extend_from_slice(part.as_bytes());
            }
        }
    }
    said.extend_from_slice(&at.to_le_bytes());
    format!("{DELETE_ID_PREFIX}{}", crate::manifest::blake3_hex(&said))
}

/// Whether a `parent` names a delete rather than contents.
pub fn is_delete_id(id: &str) -> bool {
    id.starts_with(DELETE_ID_PREFIX)
}

impl Entry {
    /// The path this entry concerns, for object entries.
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::ObjectWrite { path, .. } | Self::ObjectDelete { path, .. } => Some(path),
            Self::Record { .. } => None,
        }
    }

    /// Wall-clock seconds recorded on this entry.
    pub fn at(&self) -> u64 {
        match self {
            Self::ObjectWrite { at, .. } | Self::ObjectDelete { at, .. } | Self::Record { at, .. } => *at,
        }
    }
}

/// One device's immutable batch of changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    /// Format version, for forward migration. Currently 1.
    pub version: u32,
    /// The **DID** of the writer.
    ///
    /// A DID rather than a fleet-local device id, and nothing in the current
    /// design needs that generality — every writer today is one of your own
    /// devices. It is here because a shared space requires writers outside your
    /// fleet, and widening the identity field later would re-cut the format of
    /// the mechanism everything else is built on.
    pub writer: String,
    /// Per-writer, monotonic.
    pub seq: u64,
    /// [Names](SegmentName) of the segments this writer had seen when it
    /// wrote.
    ///
    /// Not required for convergence — the underlying reconciliation is
    /// last-write-wins and converges regardless — but it lets a reader detect
    /// that it is *missing* segments rather than silently merging a partial
    /// view.
    #[serde(with = "parents_in_body")]
    pub parents: Vec<SegmentName>,
    /// Whether this segment carries merged base state rather than a batch of
    /// changes.
    ///
    /// It changes what `parents` means, which is why it has to be recorded
    /// rather than inferred. On an ordinary segment a parent that is absent is
    /// **missing** — go and fetch it. On a snapshot the parents are the
    /// segments it *subsumed*, so their absence is the expected outcome of
    /// collection, not a gap. Without this flag every replay after the first
    /// snapshot would report the whole collected history as missing, and the
    /// signal would be worthless exactly when it started mattering.
    #[serde(default)]
    pub snapshot: bool,
    /// The changes, in the order they occurred.
    pub entries: Vec<Entry>,
}

impl Segment {
    /// A new v1 segment.
    pub fn new(writer: impl Into<String>, seq: u64) -> Self {
        Self {
            version: 1,
            writer: writer.into(),
            seq,
            parents: Vec::new(),
            snapshot: false,
            entries: Vec::new(),
        }
    }

    /// This segment with the two fields that tell a rename read only as a
    /// pair: a delete that names the path the file went to, and beside it the
    /// write there, of the contents deleted, that names the path it came from.
    /// The two are made in one commit and lie in one segment. Without the
    /// other, the delete is a delete and the write is a write.
    ///
    /// Every segment read from the store is read so, and one that carries
    /// entries of others is written so.
    pub(crate) fn renames_in_pairs(mut self) -> Self {
        // From, to, and the contents.
        type Told = BTreeSet<(String, String, String)>;
        let (mut left, mut arrived) = (Told::new(), Told::new());
        for entry in &self.entries {
            match entry {
                Entry::ObjectDelete { path, parent: Some(content), renamed_to: Some(to), .. } => {
                    left.insert((path.clone(), to.clone(), content.clone()));
                }
                Entry::ObjectWrite { path, digest, renamed_from: Some(from), .. } => {
                    arrived.insert((from.clone(), path.clone(), digest.clone()));
                }
                _ => {}
            }
        }
        let paired = |from: &str, to: &str, content: &str| {
            let told = (from.to_owned(), to.to_owned(), content.to_owned());
            left.contains(&told) && arrived.contains(&told)
        };
        for entry in &mut self.entries {
            match entry {
                Entry::ObjectDelete { path, parent, renamed_to, .. } => {
                    renamed_to.take_if(|to| !parent.as_ref().is_some_and(|content| paired(path, to, content)));
                }
                Entry::ObjectWrite { path, digest, renamed_from, .. } => {
                    renamed_from.take_if(|from| !paired(from, path, digest));
                }
                Entry::Record { .. } => {}
            }
        }
        self
    }

    /// The body this build serializes this segment to.
    fn body(&self) -> ObjectStorageResult<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| ObjectStorageError::BackendError(format!("segment serialize: {e}")))
    }

    /// The name [`seal`](Self::seal) gives this segment, for a test to hold.
    #[cfg(test)]
    pub(crate) fn name(&self) -> ObjectStorageResult<SegmentName> {
        Ok(SegmentName::of_body(&self.body()?))
    }

    /// Seal a segment this build made under `k_log`, framed as a
    /// [`ChunkKind::HistorySegment`] chunk, with its name: both from the one
    /// body, so the name is over the bytes sealed.
    pub fn seal(&self, k_log: &[u8; 32]) -> ObjectStorageResult<(SegmentName, Vec<u8>)> {
        let body = self.body()?;
        Ok((SegmentName::of_body(&body), seal_body(k_log, &body)?))
    }

    /// Seal under `k_log` and frame as a [`ChunkKind::HistorySegment`] chunk —
    /// the form that goes into a pack. As [`seal`](Self::seal), without the
    /// name.
    pub fn to_chunk(&self, k_log: &[u8; 32]) -> ObjectStorageResult<Vec<u8>> {
        Ok(self.seal(k_log)?.1)
    }

    /// Open a segment chunk as [`from_chunk`](Self::from_chunk) does, keeping
    /// the body that was opened and the segment's name, taken over that body:
    /// the one way a segment read from the store is named.
    pub fn open(k_log: &[u8; 32], framed: &[u8]) -> ObjectStorageResult<OpenedSegment> {
        let body = open_body(k_log, framed)?;
        let segment = parse_body(&body)?;
        Ok(OpenedSegment {
            name: SegmentName::of_body(&body),
            segment,
            body,
        })
    }

    /// [`open`](Self::open), for a caller that will not seal it again.
    pub fn open_named(k_log: &[u8; 32], framed: &[u8]) -> ObjectStorageResult<(SegmentName, Self)> {
        let OpenedSegment { name, segment, .. } = Self::open(k_log, framed)?;
        Ok((name, segment))
    }

    /// Unframe and open a segment chunk, refusing a chunk of another kind.
    pub fn from_chunk(k_log: &[u8; 32], framed: &[u8]) -> ObjectStorageResult<Self> {
        parse_body(&open_body(k_log, framed)?)
    }
}

/// A segment as read from the store: its name, what this build reads of it,
/// and the body that was opened, which the name is taken over.
pub struct OpenedSegment {
    /// The segment's name, over the body that was opened.
    pub name: SegmentName,
    /// What this build reads of it ([`Segment::renames_in_pairs`]). A field it
    /// does not know is not here, and is still in the body.
    pub segment: Segment,
    body: Vec<u8>,
}

impl OpenedSegment {
    /// Seal the segment again under `k_log`: the body that was opened, as it
    /// was, so the copy keeps the segment's name on every device.
    pub fn seal_again(&self, k_log: &[u8; 32]) -> ObjectStorageResult<Vec<u8>> {
        seal_body(k_log, &self.body)
    }
}

/// Seal a segment's body under `k_log` and frame it.
fn seal_body(k_log: &[u8; 32], body: &[u8]) -> ObjectStorageResult<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let cipher = ChaCha20Poly1305::new(k_log.into());
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: body,
                aad: &[],
            },
        )
        .map_err(|_| ObjectStorageError::BackendError("segment seal failed".into()))?;

    let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(&nonce_bytes);
    sealed.extend_from_slice(&ciphertext);
    Ok(frame_chunk(ChunkKind::HistorySegment, &sealed))
}

/// Unframe a segment chunk and open its seal, to the body, refusing a chunk
/// of another kind.
///
/// Refusing on kind matters more than it looks: without it, a caller
/// holding `K_log` could be handed a data chunk and would fail with a
/// decrypt error rather than a type error, which reads as corruption when
/// it is a routing bug.
fn open_body(k_log: &[u8; 32], framed: &[u8]) -> ObjectStorageResult<Vec<u8>> {
    let (kind, sealed) = unframe_chunk(framed)?;
    if kind != ChunkKind::HistorySegment {
        return Err(ObjectStorageError::BackendError(format!(
            "expected a history segment chunk, found {kind:?}"
        )));
    }
    if sealed.len() < NONCE_LEN {
        return Err(ObjectStorageError::BackendError(
            "segment chunk too short to be sealed".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(k_log.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .map_err(|_| {
            ObjectStorageError::BackendError("segment open failed (wrong key or corrupt)".into())
        })
}

/// Read a segment's body, refusing a version this build does not read.
fn parse_body(body: &[u8]) -> ObjectStorageResult<Segment> {
    let segment: Segment = serde_json::from_slice(body)
        .map_err(|e| ObjectStorageError::BackendError(format!("segment parse: {e}")))?;
    if segment.version != 1 {
        return Err(ObjectStorageError::BackendError(format!(
            "unsupported segment version {}",
            segment.version
        )));
    }
    Ok(segment.renames_in_pairs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::chunk_digest;

    const K_LOG: [u8; 32] = [0x7c; 32];
    const OTHER: [u8; 32] = [0x3d; 32];

    fn sample() -> Segment {
        let mut s = Segment::new("did:kel:zAlice", 7);
        s.parents = vec![SegmentName::from_hex("abc123")];
        s.entries = vec![
            Entry::ObjectWrite {
                path: "notes/trip.md".into(),
                digest: "deadbeef".into(),
                size: 42,
                parent: None,
                at: 1_700_000_000,
                written_from: None,
                renamed_from: None,
            },
            Entry::ObjectDelete {
                path: "old/gone.txt".into(),
                parent: Some("cafe".into()),
                at: 1_700_000_001,
                renamed_to: None,
            },
            Entry::Record {
                payload: b"opaque row".to_vec(),
                at: 1_700_000_002,
            },
        ];
        s
    }

    #[test]
    fn a_segment_round_trips_through_its_seal() {
        let framed = sample().to_chunk(&K_LOG).unwrap();
        assert_eq!(Segment::from_chunk(&K_LOG, &framed).unwrap(), sample());
    }

    #[test]
    fn the_wrong_key_cannot_open_a_segment() {
        let framed = sample().to_chunk(&K_LOG).unwrap();
        assert!(Segment::from_chunk(&OTHER, &framed).is_err());
    }

    /// The inner seal is the reason segments are db-domain: a peer holding the
    /// pack key sees a chunk it cannot read.
    #[test]
    fn a_segment_body_is_not_legible_in_the_framed_chunk() {
        let framed = sample().to_chunk(&K_LOG).unwrap();
        for needle in [
            b"notes/trip.md".as_slice(),
            b"did:kel:zAlice".as_slice(),
            b"opaque row".as_slice(),
        ] {
            assert!(
                !framed.windows(needle.len()).any(|w| w == needle),
                "plaintext {:?} survived the seal",
                std::str::from_utf8(needle).unwrap()
            );
        }
    }

    /// Sealed twice under one key, and again under another, a segment is
    /// three chunks and has one name, and the name is none of the chunks'.
    #[test]
    fn a_segment_sealed_twice_has_one_name() {
        let once = sample().to_chunk(&K_LOG).unwrap();
        let twice = sample().to_chunk(&K_LOG).unwrap();
        let elsewhere = sample().to_chunk(&OTHER).unwrap();
        assert_ne!(chunk_digest(&once), chunk_digest(&twice), "the seal is randomised");

        let (name, _) = Segment::open_named(&K_LOG, &once).unwrap();
        assert_eq!(Segment::open_named(&K_LOG, &twice).unwrap().0, name);
        assert_eq!(Segment::open_named(&OTHER, &elsewhere).unwrap().0, name);
        assert_eq!(sample().name().unwrap(), name, "the name is what the segment says");
        for chunk in [&once, &twice, &elsewhere] {
            assert_ne!(chunk_digest(chunk), name.hex(), "a sealed chunk is not the segment's name");
        }

        // A segment this build made is named by `seal` as it is named once
        // read back: over the one body, the bytes sealed.
        let (sealed_as, framed) = sample().seal(&K_LOG).unwrap();
        assert_eq!(sealed_as, name, "named at the seal as it is named when opened");
        assert_eq!(Segment::open(&OTHER, &sample().to_chunk(&OTHER).unwrap()).unwrap().name, name);
        assert_eq!(Segment::open(&K_LOG, &framed).unwrap().name, sealed_as);

        // What it says is what it is named by: a segment that says another
        // thing has another name.
        let mut other = sample();
        other.seq += 1;
        assert_ne!(other.name().unwrap(), name);
    }

    /// A segment's name is held to a literal: the body's serialized form is
    /// part of the name, so a change to it (a field reordered or renamed, a
    /// serde attribute) turns this red rather than renaming every segment in
    /// every store. Such a change takes a new version and a new label (module
    /// docs), and this case is then rewritten for them.
    #[test]
    fn a_segments_name_is_pinned_to_its_bytes() {
        let mut said = sample();
        said.parents = vec![SegmentName::from_hex("abc123"), SegmentName::from_hex("def456")];
        said.entries.push(Entry::ObjectWrite {
            path: "notes/trip.md".into(),
            digest: "beefcafe".into(),
            size: 43,
            parent: Some("deadbeef".into()),
            at: 1_700_000_003,
            written_from: Some("deadbeef".into()),
            renamed_from: None,
        });
        let mut snapshot = Segment::new("did:kel:zAlice", 9);
        snapshot.snapshot = true;
        snapshot.parents = vec![SegmentName::from_hex("abc123")];
        snapshot.entries = vec![Entry::ObjectWrite {
            path: "notes/trip.md".into(),
            digest: "beefcafe".into(),
            size: 43,
            parent: None,
            at: 1_700_000_003,
            written_from: None,
            renamed_from: None,
        }];

        for (segment, body, name) in [
            (&said, PINNED_BODY, PINNED_NAME),
            (&snapshot, PINNED_SNAPSHOT_BODY, PINNED_SNAPSHOT_NAME),
        ] {
            assert_eq!(std::str::from_utf8(&segment.body().unwrap()).unwrap(), body);
            assert_eq!(segment.name().unwrap().hex(), name);
            let opened = Segment::open(&K_LOG, &segment.to_chunk(&K_LOG).unwrap()).unwrap();
            assert_eq!(opened.name.hex(), name);
        }
    }

    const PINNED_BODY: &str = concat!(
        r#"{"version":1,"writer":"did:kel:zAlice","seq":7,"parents":["abc123","def456"],"snapshot":false,"entries":["#,
        r#"{"ObjectWrite":{"path":"notes/trip.md","digest":"deadbeef","size":42,"parent":null,"at":1700000000}},"#,
        r#"{"ObjectDelete":{"path":"old/gone.txt","parent":"cafe","at":1700000001}},"#,
        r#"{"Record":{"payload":[111,112,97,113,117,101,32,114,111,119],"at":1700000002}},"#,
        r#"{"ObjectWrite":{"path":"notes/trip.md","digest":"beefcafe","size":43,"parent":"deadbeef","at":1700000003,"written_from":"deadbeef"}}]}"#,
    );
    /// BLAKE3 of the label and [`PINNED_BODY`], computed apart from this crate.
    const PINNED_NAME: &str = "b328a814382c48bc5e7e7f2beff0a72d667b377067de8da0f0472ddf5c4827b1";
    const PINNED_SNAPSHOT_BODY: &str = concat!(
        r#"{"version":1,"writer":"did:kel:zAlice","seq":9,"parents":["abc123"],"snapshot":true,"entries":["#,
        r#"{"ObjectWrite":{"path":"notes/trip.md","digest":"beefcafe","size":43,"parent":null,"at":1700000003}}]}"#,
    );
    /// BLAKE3 of the label and [`PINNED_SNAPSHOT_BODY`], computed apart from
    /// this crate.
    const PINNED_SNAPSHOT_NAME: &str = "5bd66f47d904bd53fc582630379056b22bc9f17b91aea5d4038e0dc2afca7bee";

    /// A segment is named over the body that was opened, not over what this
    /// build makes of it: a field this build does not read is in that body, so
    /// the name is the one the writing build gave it, and a copy sealed again
    /// carries the field and keeps the name.
    #[test]
    fn a_field_this_build_does_not_read_keeps_one_name_through_open_and_seal_again() {
        let body = br#"{"version":1,"writer":"did:kel:zLater","seq":3,"parents":["abc123"],"snapshot":false,"entries":[{"ObjectWrite":{"path":"a.md","digest":"d1","size":1,"parent":null,"at":10,"later_entry_field":7}}],"later_field":"said by a later build"}"#;
        let written = seal_body(&K_LOG, body).unwrap();

        let opened = Segment::open(&K_LOG, &written).unwrap();
        assert_eq!(opened.name, SegmentName::of_body(body), "named over the body as opened");
        assert_ne!(
            opened.segment.name().unwrap(),
            opened.name,
            "the fixture needs a field this build drops when it serializes again"
        );

        for key in [&K_LOG, &OTHER] {
            let again = opened.seal_again(key).unwrap();
            let reopened = Segment::open(key, &again).unwrap();
            assert_eq!(reopened.name, opened.name, "sealed again, the segment was renamed");
            assert_eq!(reopened.segment, opened.segment);
            assert_eq!(Segment::open_named(key, &again).unwrap().0, opened.name);
        }
    }

    #[test]
    fn a_data_chunk_is_not_mistaken_for_a_segment() {
        let data = frame_chunk(ChunkKind::Data, b"file bytes");
        let err = Segment::from_chunk(&K_LOG, &data).unwrap_err().to_string();
        assert!(err.contains("expected a history segment"), "{err}");
    }

    #[test]
    fn a_truncated_segment_is_refused_not_panicked_on() {
        let framed = sample().to_chunk(&K_LOG).unwrap();
        for cut in [framed.len() - 1, framed.len() / 2, 3] {
            assert!(Segment::from_chunk(&K_LOG, &framed[..cut]).is_err());
        }
    }

    /// Two devices materialising the same segment must produce the same
    /// *plaintext*; the sealed bytes differ because the nonce is random, which
    /// is why a segment is named by what it says rather than by its chunk.
    #[test]
    fn sealing_is_randomised_but_the_body_is_deterministic() {
        let a = sample().to_chunk(&K_LOG).unwrap();
        let b = sample().to_chunk(&K_LOG).unwrap();
        assert_ne!(chunk_digest(&a), chunk_digest(&b));
        assert_eq!(
            Segment::from_chunk(&K_LOG, &a).unwrap(),
            Segment::from_chunk(&K_LOG, &b).unwrap()
        );
    }

    /// A delete's id is part of the log's format: a put back made by one build
    /// names it, and another build works it out again. Changing the literal is
    /// a format change.
    #[test]
    fn a_deletes_id_is_pinned() {
        let id = delete_id("files/notes/trip.md", Some("deadbeef"), 1_700_000_001);
        assert_eq!(id, "del-bb8cb0e6a84aa75eff4106c921e7d579d7d489f7f8c83d572a14fe358111d577");
        assert!(is_delete_id(&id) && !is_delete_id(&crate::manifest::content_id_of_digests([])));
        for other in [
            delete_id("files/notes/trip.md", Some("deadbeef"), 1_700_000_002),
            delete_id("files/notes/trip.md", None, 1_700_000_001),
            delete_id("files/notes/trip.mdd", Some("eadbeef"), 1_700_000_001),
        ] {
            assert_ne!(other, id);
        }
    }
}
