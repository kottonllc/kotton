// SPDX-License-Identifier: AGPL-3.0-or-later
//! Manifest layer — the sealed map from files to pack chunks.
//!
//! Packs are opaque containers ([`crate::pack`]); this layer is what turns them
//! back into files. A [`Manifest`] maps each logical path to the chunks that
//! constitute it, and each chunk to `(pack_id, offset, length)`. Manifests are
//! themselves stored as chunks in packs, indistinguishable from data to a
//! replica.
//!
//! # Chunk framing and scan recovery
//!
//! Every chunk carries a one-byte **kind tag** inside the seal:
//!
//! ```text
//! chunk payload := [ kind: u8 ][ bytes ]
//! ```
//!
//! The tag is what makes the store self-describing: a device that has lost the
//! superblock (or never had one) can open every pack, walk its chunks, and find
//! the manifests by tag — recovering every file with no external index. That is
//! the continuity invariant reaching this layer: the mnemonic and the
//! pack set are sufficient, and nothing else is load-bearing.
//!
//! The tag costs one byte per chunk and is inside the AEAD, so a replica cannot
//! use it to tell a manifest chunk from a photo chunk (the history log depends
//! on exactly this indistinguishability).

use crate::packed::PackId;
use kotton_sys::store::{ObjectStorageError, ObjectStorageResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What a chunk's payload is, recorded inside the seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkKind {
    /// File content bytes.
    Data,
    /// A serialized [`Manifest`].
    Manifest,
    /// A sealed history-log segment, carrying object changes as well as record
    /// ones. The tag byte is the one reserved as `RecordSegment`; only the name
    /// is wider, with the log's scope.
    HistorySegment,
}

impl ChunkKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Manifest => 1,
            Self::HistorySegment => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Data),
            1 => Some(Self::Manifest),
            2 => Some(Self::HistorySegment),
            _ => None,
        }
    }
}

/// Frame a chunk payload with its kind tag.
pub fn frame_chunk(kind: ChunkKind, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(kind.to_byte());
    out.extend_from_slice(bytes);
    out
}

/// Split a framed chunk back into its kind and payload.
///
/// An unknown tag is refused rather than guessed at — a future format that adds
/// tags must bump a version, not rely on old readers misinterpreting new kinds.
pub fn unframe_chunk(framed: &[u8]) -> ObjectStorageResult<(ChunkKind, &[u8])> {
    let (&tag, rest) = framed.split_first().ok_or_else(|| {
        ObjectStorageError::BackendError("chunk too short to carry a kind tag".into())
    })?;
    let kind = ChunkKind::from_byte(tag).ok_or_else(|| {
        ObjectStorageError::BackendError(format!("unknown chunk kind tag {tag}"))
    })?;
    Ok((kind, rest))
}

/// Where a chunk lives across the pack set — what a manifest records per chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackChunkRef {
    /// The pack object's storage key, admitted where it is decoded
    /// ([`PackId`], kotton #273): a manifest or superblock naming anything
    /// outside the reserved grammar does not decode.
    pub pack_id: PackId,
    /// Byte offset of the chunk's length prefix within the pack plaintext.
    pub offset: u32,
    /// Chunk payload length, including the kind tag.
    pub length: u32,
    /// Hex BLAKE3 digest of the framed chunk payload.
    ///
    /// The positional fields say *where* a chunk is; this says *what* it is —
    /// the identity that deduplication, cheap versioning (two versions of a file
    /// share every unchanged chunk), and skip-unchanged sync all key on. Inside
    /// the sealed manifest, so a replica learns nothing from it. Recorded from
    /// day one because retrofitting it is a format migration and recording it is
    /// one field.
    pub digest: String,
}

/// The hex BLAKE3 digest a [`PackChunkRef`] carries for a framed chunk payload.
pub fn chunk_digest(framed: &[u8]) -> String {
    blake3_hex(framed)
}

/// The hex BLAKE3 digest of `data`.
pub(crate) fn blake3_hex(data: &[u8]) -> String {
    hex_encode(blake3_bytes(data))
}

fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    use kotton_sys::crypto::Hasher as _;
    let out = kotton_crypto::Blake3Hasher::new()
        .hash(data)
        .expect("blake3 is infallible");
    out.try_into().expect("blake3 output is 32 bytes")
}

fn hex_encode(bytes: [u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// One file's entry: its true size and the chunks that reconstruct it, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// True (unpadded) file size in bytes.
    pub size: u64,
    /// Last-modified Unix seconds, carried for sync's LWW comparison.
    pub modified: Option<u64>,
    /// The file's chunks, concatenated in order to reconstruct it.
    pub chunks: Vec<PackChunkRef>,
    /// Whether this file **keeps its versions** — the person's switch, on or
    /// off and nothing else.
    ///
    /// A fact about the file, so it lives here beside `size` and `modified` and
    /// never in the file's bytes: the content id is the chunks alone, so turning
    /// it on or off changes no version of the file. Off is the default and is
    /// **not serialized**, so every manifest written before the switch existed —
    /// and every one written since for a file that never had it turned on —
    /// is byte-identical to what it was, which is what keeps manifests
    /// deterministic across devices that never touched the switch.
    ///
    /// On, a write that supersedes this file's content moves the superseded
    /// entry into [`Manifest::versions`] instead of letting its chunks go dead.
    /// Off, nothing is retained and whatever was is released.
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_versions: bool,
}

/// A file deleted from a path and still kept ([`Manifest::deleted`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedEntry {
    /// The entry as it stood, with its versions switch off.
    pub entry: FileEntry,
    /// Unix second of the delete.
    pub at: u64,
}

impl DeletedEntry {
    /// The id of the delete that put this here, from `path`
    /// ([`crate::history::delete_id`]): the same on every device.
    pub fn id(&self, path: &str) -> String {
        crate::history::delete_id(path, Some(&self.entry.content_id()), self.at)
    }
}

/// For `skip_serializing_if`: an off switch is the absence of the field.
fn is_false(b: &bool) -> bool {
    !*b
}

impl FileEntry {
    /// A stable identity for this file's *content*, derived from its chunk
    /// digests.
    ///
    /// The history log needs to name "the version of this path I had" without
    /// re-reading the file — a parent version has to be computable from the
    /// manifest alone, for entries whose bytes may be in a pack this device has
    /// never opened. Chunk digests are content-addressed, so hashing the
    /// ordered list is equivalent to hashing the content and costs nothing.
    ///
    /// Identical content therefore yields an identical id on every device,
    /// which is what makes `parent` comparable across writers.
    pub fn content_id(&self) -> String {
        content_id_of_digests(self.chunks.iter().map(|r| r.digest.as_str()))
    }
}

/// The content id ([`FileEntry::content_id`]) of the chunks whose digests are
/// `digests`, in order: what a file's content id is, computed before or
/// without a pack to place its chunks in.
pub fn content_id_of_digests<'a>(digests: impl IntoIterator<Item = &'a str>) -> String {
    let mut joined = String::new();
    for digest in digests {
        joined.push_str(digest);
        joined.push('\n');
    }
    hex_encode(blake3_bytes(joined.as_bytes()))
}

/// The sealed map from logical paths to pack chunks.
///
/// Serialized as JSON and stored as a `ChunkKind::Manifest` chunk. `BTreeMap`
/// rather than `HashMap` so serialization is deterministic — two devices
/// materialising the same state produce byte-identical manifests, which keeps
/// manifest chunks dedupable and comparisons meaningful.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Format version: 1, or 2 where [`deleted`](Self::deleted) or
    /// [`owed`](Self::owed) is not empty.
    ///
    /// A field added after a release is written under a raised version whenever
    /// it is not empty, and when it is empty is absent from the bytes, which are
    /// then what they were under the version before. A reader that does not know
    /// a field would read past it and drop it at its next commit, so it must
    /// refuse the manifest (`decode`), not read it.
    pub version: u32,
    /// The superblock generation this manifest was written for.
    ///
    /// Redundant while a superblock exists — it names the manifest directly.
    /// It exists for **scan recovery**: with the superblock lost, a scan finds
    /// every manifest ever committed still sitting in a pack, and nothing else
    /// in the format says which of them is current. Manifests written before
    /// this field read as generation 0, which sorts oldest — the correct
    /// degradation, since any manifest written since carries a real one.
    #[serde(default)]
    pub generation: u64,
    /// path → file entry. Paths are canonical object keys (forward slashes, no
    /// leading slash) — the *logical* names, sealed here and nowhere visible.
    pub files: BTreeMap<String, FileEntry>,
    /// The history segments currently in the log, oldest first.
    ///
    /// This is the log's **liveness set**, and it lives here rather than in the
    /// superblock for three reasons. The superblock's sealed plaintext is a
    /// fixed 1024 bytes, which holds only a handful of chunk refs. Compaction
    /// already reads the manifest, so it learns which segments to preserve for
    /// free instead of having to open every pack and classify chunks
    /// structurally. And a recovery scan recovers the manifest, so recovering the
    /// manifest now recovers the log with it.
    ///
    /// A segment chunk not named here is collectable: that is precisely what a
    /// snapshot does — write one segment subsuming a run of others, then shorten
    /// this list. Retention policy is therefore expressed entirely as *what
    /// stays in this vector*.
    #[serde(default)]
    pub log: Vec<PackChunkRef>,
    /// path → the versions that lost a concurrent write and are **retained**.
    ///
    /// Replication never destroys the only copy. `replay()`
    /// already keeps a losing `Version`, but that is metadata — digest, size,
    /// writer. Without the entry here its chunks are referenced by nothing, and
    /// compaction reclaims unreferenced chunks. Retaining the record while
    /// dropping the bytes is still destroying the write; this is what makes the
    /// retention real.
    ///
    /// These entries are live for compaction exactly as `files` is. They leave
    /// when the conflict is resolved, which is the same shape as a delete on a
    /// store: retained by default, released by an explicit act.
    #[serde(default)]
    pub conflicts: BTreeMap<String, Vec<FileEntry>>,
    /// path → superseded entries of a file whose switch is on, **retained**.
    ///
    /// This is a liveness set and not a version list, and the difference is the
    /// whole design. *Which* versions a file has and *when* each was written is
    /// the history log's to say: every one of these was committed as an
    /// `ObjectWrite` entry naming its content id, its size and its moment, and
    /// that entry is what a person reaches a version by. The log carries no
    /// chunk references on purpose, so on its own it names bytes that
    /// compaction would reclaim; an entry here is what keeps them. Nothing here
    /// carries a name, a message or a parent — the log already says the
    /// only things a version is.
    ///
    /// Live for compaction exactly as `files` and `conflicts` are. An entry
    /// leaves when the file's switch is turned off, when the file is deleted, or
    /// when the path is purged — each an explicit act of the person's, never a
    /// duration the platform picked.
    ///
    /// Empty is not serialized, for the reason `FileEntry::keep_versions` is not.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub versions: BTreeMap<String, Vec<FileEntry>>,
    /// pack → the generation of the keys it is sealed under, for each pack a
    /// ref here names that lives in a **retiring tree**: an earlier tree of
    /// the person's, under keys this device reads with and no longer seals
    /// with, opened read-only beneath this one
    /// (`crate::packed::RetiringTree`).
    ///
    /// A chunk in a pack named here is read from the retiring tree of that
    /// generation and verified by its digest as any other chunk is; no write
    /// reuses a chunk placed only in one. The map is inside the seal, as
    /// everything in a manifest is, so a replica learns nothing from it.
    ///
    /// Empty is not serialized, so a manifest with nothing retiring is, byte
    /// for byte, the manifest it was before the map existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retiring: BTreeMap<PackId, u64>,
    /// path → the files deleted from it and still **kept**, oldest first.
    ///
    /// A liveness set, as `versions` is: an entry here is what holds a deleted
    /// file's chunks until it is put back, deleted for good, or expires. It is
    /// not a path: nothing that reads the tree answers from it.
    ///
    /// Changed only by [`set_deleted`](Self::set_deleted), which keeps
    /// `version` to it. Empty is not serialized, and the manifest is then
    /// version 1, byte for byte what it was before the field existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deleted: BTreeMap<String, Vec<DeletedEntry>>,
    /// The packs on this device that hold bytes **owed removal**: chunks of a
    /// file let go of that nothing here names. Compaction rewrites each,
    /// however much of it is live, and a pack leaves when it is gone from the
    /// device (`crate::packed`'s `remove_owed`).
    ///
    /// Changed only by [`set_owed`](Self::set_owed), which keeps `version` to
    /// it. Empty is not serialized, as `deleted` is not.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub owed: BTreeSet<PackId>,
}

impl Manifest {
    /// An empty v1 manifest.
    pub fn new() -> Self {
        Self {
            version: 1,
            generation: 0,
            files: BTreeMap::new(),
            log: Vec::new(),
            conflicts: BTreeMap::new(),
            versions: BTreeMap::new(),
            retiring: BTreeMap::new(),
            deleted: BTreeMap::new(),
            owed: BTreeSet::new(),
        }
    }

    /// The version what is held asks for.
    fn settle_version(&mut self) {
        self.version = if self.deleted.is_empty() && self.owed.is_empty() { 1 } else { 2 };
    }

    /// Owe removal of exactly `owed`.
    pub fn set_owed(&mut self, owed: BTreeSet<PackId>) {
        self.owed = owed;
        self.settle_version();
    }

    /// Every entry that holds its chunks: each file, and each version,
    /// losing version and deleted file still kept.
    pub fn entries(&self) -> impl Iterator<Item = &FileEntry> {
        self.files
            .values()
            .chain(self.conflicts.values().flatten())
            .chain(self.versions.values().flatten())
            .chain(self.deleted_entries())
    }

    /// Of [`entries`](Self::entries), those at `path`.
    pub fn entries_at(&self, path: &str) -> impl Iterator<Item = &FileEntry> {
        self.files
            .get(path)
            .into_iter()
            .chain(self.conflicts.get(path).into_iter().flatten())
            .chain(self.versions.get(path).into_iter().flatten())
            .chain(self.deleted.get(path).into_iter().flatten().map(|d| &d.entry))
    }

    /// Every place a chunk is named: each of [`entries`](Self::entries)', and
    /// the log's.
    pub fn refs_mut(&mut self) -> impl Iterator<Item = &mut PackChunkRef> {
        self.files
            .values_mut()
            .chain(self.conflicts.values_mut().flatten())
            .chain(self.versions.values_mut().flatten())
            .chain(self.deleted.values_mut().flatten().map(|d| &mut d.entry))
            .flat_map(|entry| &mut entry.chunks)
            .chain(&mut self.log)
    }

    /// Keep exactly `kept` of the files deleted from `path`.
    pub fn set_deleted(&mut self, path: &str, mut kept: Vec<DeletedEntry>) {
        if kept.is_empty() {
            self.deleted.remove(path);
        } else {
            kept.sort_by_key(|d| d.at);
            self.deleted.insert(path.to_owned(), kept);
        }
        self.settle_version();
    }

    /// Add `entry`, deleted from `path` at `at`, to what is kept.
    pub fn keep_deleted(&mut self, path: &str, mut entry: FileEntry, at: u64) {
        entry.keep_versions = false;
        let mut kept = self.deleted.remove(path).unwrap_or_default();
        kept.push(DeletedEntry { entry, at });
        self.set_deleted(path, kept);
    }

    /// Take the file the delete `id` left out of what is kept from `path`.
    pub fn take_deleted(&mut self, path: &str, id: &str) -> Option<DeletedEntry> {
        let mut kept = self.deleted.get(path)?.clone();
        let taken = kept.iter().position(|d| d.id(path) == id).map(|i| kept.remove(i))?;
        self.set_deleted(path, kept);
        Some(taken)
    }

    /// The newest file deleted from `path` that is still kept.
    pub fn newest_deleted(&self, path: &str) -> Option<&DeletedEntry> {
        self.deleted.get(path)?.last()
    }

    /// The entry of every file deleted and still kept.
    pub fn deleted_entries(&self) -> impl Iterator<Item = &FileEntry> {
        self.deleted.values().flatten().map(|d| &d.entry)
    }

    /// Whether `r` may be reused by a write: its pack is not one that lives
    /// only in a retiring tree ([`retiring`](Self::retiring)).
    pub fn reusable(&self, r: &PackChunkRef) -> bool {
        !self.retiring.contains_key(&r.pack_id)
    }

    /// Serialize to the framed chunk payload (`ChunkKind::Manifest`).
    pub fn to_chunk(&self) -> ObjectStorageResult<Vec<u8>> {
        let json = serde_json::to_vec(self).map_err(|e| {
            ObjectStorageError::BackendError(format!("manifest serialize: {e}"))
        })?;
        Ok(frame_chunk(ChunkKind::Manifest, &json))
    }

    /// Parse from a framed chunk payload, refusing a non-manifest kind.
    pub fn from_chunk(framed: &[u8]) -> ObjectStorageResult<Self> {
        Self::decode(framed).map_err(Into::into)
    }

    /// [`from_chunk`](Self::from_chunk), saying which of two ways a manifest
    /// fails to decode ([`ManifestDecodeError`]).
    pub fn decode(framed: &[u8]) -> Result<Self, ManifestDecodeError> {
        let (kind, bytes) = unframe_chunk(framed).map_err(ManifestDecodeError::Malformed)?;
        if kind != ChunkKind::Manifest {
            return Err(ManifestDecodeError::Malformed(ObjectStorageError::BackendError(
                format!("expected a manifest chunk, found {kind:?}"),
            )));
        }
        let manifest: Self = match serde_json::from_slice(bytes) {
            Ok(m) => m,
            Err(e) => return Err(refusal_or_malformed(bytes, e)),
        };
        if !matches!(manifest.version, 1 | 2) {
            return Err(ManifestDecodeError::Malformed(ObjectStorageError::BackendError(
                format!("unsupported manifest version {}", manifest.version),
            )));
        }
        if manifest.version == 1 && !(manifest.deleted.is_empty() && manifest.owed.is_empty()) {
            return Err(ManifestDecodeError::Malformed(ObjectStorageError::BackendError(
                "a version 1 manifest names deleted files or packs owed removal, which version 2 added".into(),
            )));
        }
        Ok(manifest)
    }
}

/// Why a manifest did not decode.
///
/// The two are told apart because they ask for different things of a reader
/// (`crate::packed::load_committed`). A refused pack id is a
/// manifest of a version this code reads, well formed in every other way, with a ref a device wrote
/// wrongly: the generation can be passed over and what only it names held. A
/// malformed one, including one of a version this code does not read, may be
/// a newer device's correct write, and passing over it would build past that
/// device: the load fails, as it always did.
#[derive(Debug)]
pub enum ManifestDecodeError {
    /// A manifest of a version this code reads that decodes once its refused pack ids are set
    /// aside; the first refusal (kotton #273).
    PackIdRefused(crate::NotCanonical),
    /// Anything else: not a manifest chunk, not JSON, not this shape, or not
    /// this version.
    Malformed(ObjectStorageError),
}

impl std::fmt::Display for ManifestDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackIdRefused(refused) => write!(f, "manifest parse: {refused}"),
            Self::Malformed(e) => write!(f, "{e}"),
        }
    }
}

impl From<ManifestDecodeError> for ObjectStorageError {
    fn from(e: ManifestDecodeError) -> Self {
        match e {
            ManifestDecodeError::PackIdRefused(_) => ObjectStorageError::BackendError(e.to_string()),
            ManifestDecodeError::Malformed(e) => e,
        }
    }
}

/// Tell a manifest whose only defect is refused pack ids from any other that
/// did not parse (`parse_error`). Only on the failure path: a manifest that
/// parses never reaches it.
///
/// It is a refusal when the JSON is of a version this code reads and, with every refused
/// `pack_id` replaced by an admitted placeholder, it parses. Anything else is
/// malformed, reported with the parse error itself.
///
/// The document is read once more here, as a tree, and that reader must not
/// accept what the derive refuses for any reason but a pack id. A plain
/// `serde_json::Value` does: it keeps the last of two equal keys, where the
/// derive fails on the duplicate, so a ref with a good `pack_id` and then a
/// refused one would read as a refusal (kotton #317). [`StrictValue`] refuses
/// a duplicate key anywhere, so a duplicated document is malformed whichever
/// key it repeats and wherever the derive stopped.
fn refusal_or_malformed(bytes: &[u8], parse_error: serde_json::Error) -> ManifestDecodeError {
    let malformed = || {
        ManifestDecodeError::Malformed(ObjectStorageError::BackendError(format!(
            "manifest parse: {parse_error}"
        )))
    };
    let Ok(StrictValue(mut value)) = serde_json::from_slice::<StrictValue>(bytes) else {
        return malformed();
    };
    let version = value.get("version").and_then(serde_json::Value::as_u64);
    let of_version_2 = value.get("deleted").or(value.get("owed")).is_some();
    if !matches!(version, Some(1 | 2)) || (version == Some(1) && of_version_2) {
        return malformed();
    }
    let mut first_refused = None;
    set_aside_refused_pack_ids(&mut value, &mut first_refused);
    match (first_refused, serde_json::from_value::<Manifest>(value)) {
        (Some(refused), Ok(_)) => ManifestDecodeError::PackIdRefused(refused),
        _ => malformed(),
    }
}

/// A JSON tree read like `serde_json::Value`, except that an object naming
/// the same key twice does not read. The derive refuses a repeated field; the
/// tree [`refusal_or_malformed`] re-checks must not quietly keep one of them.
/// Repeated keys in a map-typed field (a `files` path), which the derive
/// would take, are refused too: that only ever turns a refusal into
/// malformed, which fails the load rather than passing over a generation.
struct StrictValue(serde_json::Value);

impl<'de> serde::Deserialize<'de> for StrictValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StrictValue;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON with no key repeated in an object")
            }
            fn visit_bool<E>(self, v: bool) -> Result<StrictValue, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<StrictValue, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<StrictValue, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<StrictValue, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<StrictValue, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_string<E>(self, v: String) -> Result<StrictValue, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_unit<E>(self) -> Result<StrictValue, E> {
                Ok(StrictValue(serde_json::Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<StrictValue, A::Error> {
                let mut items = Vec::new();
                while let Some(StrictValue(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(StrictValue(items.into()))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<StrictValue, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(serde::de::Error::custom(format_args!(
                            "duplicate key {key:?}"
                        )));
                    }
                    let StrictValue(value) = map.next_value()?;
                    object.insert(key, value);
                }
                Ok(StrictValue(object.into()))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Replace every `pack_id` string in `value` that [`crate::packed::PackId`]
/// refuses with an admitted placeholder, keeping the first refusal.
fn set_aside_refused_pack_ids(
    value: &mut serde_json::Value,
    first_refused: &mut Option<crate::NotCanonical>,
) {
    const PLACEHOLDER: &str = "_pack/00000000000000000000000000000000";
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if key == "pack_id" {
                    if let serde_json::Value::String(id) = child {
                        if let Err(refused) = crate::packed::PackId::parse(id) {
                            first_refused.get_or_insert(refused);
                            *child = serde_json::Value::from(PLACEHOLDER);
                        }
                        continue;
                    }
                }
                set_aside_refused_pack_ids(child, first_refused);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                set_aside_refused_pack_ids(item, first_refused);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{read_chunk, seal_pack};

    const KEY: [u8; 32] = [0x5a; 32];

    fn sample() -> Manifest {
        let mut m = Manifest::new();
        m.files.insert(
            "notes/2026/trip.md".into(),
            FileEntry {
                size: 5,
                modified: Some(1_700_000_000),
                chunks: vec![PackChunkRef {
                    pack_id: PackId::parse(&format!("_pack/c-{}", "7a".repeat(16))).unwrap(),
                    offset: 0,
                    length: 6,
                    digest: chunk_digest(b"\x00hello"),
                }],
                keep_versions: false,
            },
        );
        m
    }

    #[test]
    fn a_manifest_round_trips_through_chunk_framing() {
        let m = sample();
        assert_eq!(Manifest::from_chunk(&m.to_chunk().unwrap()).unwrap(), m);
    }

    /// Deterministic serialization: the same logical state always produces the
    /// same bytes, whichever device writes it.
    #[test]
    fn serialization_is_deterministic() {
        let mut a = Manifest::new();
        let mut b = Manifest::new();
        for key in ["z", "a", "m"] {
            let entry = FileEntry {
                size: 1,
                modified: None,
                chunks: vec![],
                keep_versions: false,
            };
            a.files.insert(key.into(), entry.clone());
        }
        for key in ["m", "z", "a"] {
            let entry = FileEntry {
                size: 1,
                modified: None,
                chunks: vec![],
                keep_versions: false,
            };
            b.files.insert(key.into(), entry.clone());
        }
        assert_eq!(a.to_chunk().unwrap(), b.to_chunk().unwrap());
    }

    /// Scan recovery's mechanism: manifests are recoverable from the pack set alone by
    /// scanning chunk kind tags — no superblock, no index.
    #[test]
    fn a_manifest_is_recoverable_by_scanning_a_pack() {
        let m = sample();
        let manifest_chunk = m.to_chunk().unwrap();
        let data_chunk = frame_chunk(ChunkKind::Data, b"just a photo");
        let chunks: Vec<&[u8]> = vec![&data_chunk, &manifest_chunk];
        let (blob, refs) = seal_pack(&KEY, &chunks).unwrap();

        // A recovering device opens the pack and walks every chunk by tag.
        let mut recovered: Vec<Manifest> = Vec::new();
        for r in &refs {
            let framed = read_chunk(&KEY, &blob, *r).unwrap();
            if let Ok((ChunkKind::Manifest, _)) = unframe_chunk(&framed) {
                recovered.push(Manifest::from_chunk(&framed).unwrap());
            }
        }
        assert_eq!(recovered, vec![m]);
    }

    #[test]
    fn a_data_chunk_is_not_mistaken_for_a_manifest() {
        let framed = frame_chunk(ChunkKind::Data, b"{\"version\":1,\"files\":{}}");
        assert!(
            Manifest::from_chunk(&framed).is_err(),
            "kind tag, not content sniffing, decides what a chunk is"
        );
    }

    #[test]
    fn an_unknown_kind_tag_is_refused() {
        assert!(unframe_chunk(&[9, 1, 2, 3]).is_err());
        assert!(unframe_chunk(&[]).is_err());
    }

    /// **A pack id is admitted where the manifest is decoded** (kotton #273).
    /// A manifest naming a pack outside the reserved grammar
    /// (`crate::packed::PackId`) does not decode, wherever in it the ref sits:
    /// so no key is ever built from that id, on any shelf.
    #[test]
    fn a_manifest_naming_a_pack_outside_the_grammar_does_not_decode() {
        let good = sample();
        let real = good.files["notes/2026/trip.md"].chunks[0].pack_id.to_string();
        let hex = "7a".repeat(16);
        for bad in [
            "_pack/../x".to_string(),
            format!("_pack/c-{}", "zz".repeat(16)),
            String::new(),
            format!("_pack/{}", &hex[..31]),
            format!("_pack/{}", hex.to_uppercase()),
            format!("/_pack/{hex}"),
            format!("_pack/{hex}/x"),
            format!("_pack/i-{}", &hex[..30]),
            format!("_superblock/{hex}"),
        ] {
            let mut in_log = good.clone();
            in_log.log.push(good.files["notes/2026/trip.md"].chunks[0].clone());
            for m in [&good, &in_log] {
                let json = serde_json::to_string(m)
                    .unwrap()
                    .replace(&format!("\"{real}\""), &format!("\"{bad}\""));
                assert!(json.contains(&format!("\"pack_id\":\"{bad}\"")), "{json}");
                let err = Manifest::from_chunk(&frame_chunk(ChunkKind::Manifest, json.as_bytes()))
                    .expect_err(&format!("a manifest naming {bad:?} decoded"));
                assert!(err.to_string().contains(&format!("storage key {bad:?} refused")), "{bad:?}: {err}");
            }
        }
        // The ids the store writes decode as they are.
        for id in [format!("_pack/{hex}"), format!("_pack/c-{hex}")] {
            let json = serde_json::to_string(&good).unwrap().replace(&format!("\"{real}\""), &format!("\"{id}\""));
            let m = Manifest::from_chunk(&frame_chunk(ChunkKind::Manifest, json.as_bytes())).unwrap();
            assert_eq!(m.files["notes/2026/trip.md"].chunks[0].pack_id.as_str(), id);
        }
    }

    /// **Only a refused pack id is a refusal** (kotton #273). The reader
    /// passes over a generation for [`ManifestDecodeError::PackIdRefused`] and
    /// fails on anything else, so that variant must mean exactly "a manifest
    /// of a version this code reads, well formed but for its pack ids". A bad id beside another
    /// defect, or in a manifest of another version, is malformed; so is one
    /// that names a key twice, whichever key and wherever (kotton #317).
    #[test]
    fn only_a_refused_pack_id_is_a_refusal() {
        let good = sample();
        let real = good.files["notes/2026/trip.md"].chunks[0].pack_id.to_string();
        let with_bad_id = serde_json::to_string(&good)
            .unwrap()
            .replace(&format!("\"{real}\""), "\"_pack/../x\"");
        let decode = |json: &str| Manifest::decode(&frame_chunk(ChunkKind::Manifest, json.as_bytes()));

        match decode(&with_bad_id) {
            Err(ManifestDecodeError::PackIdRefused(refused)) => assert_eq!(refused.key, "_pack/../x"),
            other => panic!("a bad id alone was not a refusal: {other:?}"),
        }
        // Two `pack_id` keys in one ref, the last refused (kotton #317). The
        // derive fails on the duplicate; a reader that kept the last value
        // would see only the refused id and call it a refusal.
        let duplicate_pack_id = serde_json::to_string(&good)
            .unwrap()
            .replace(&format!("\"pack_id\":\"{real}\""), &format!("\"pack_id\":\"{real}\",\"pack_id\":\"_pack/../x\""));
        // A refused id, and a duplicate key the derive reaches only after it:
        // the derive's error names the refusal, so its message alone cannot
        // tell this document from a refusal.
        let duplicate_after_bad_id = with_bad_id.replace("\"log\":[]", "\"log\":[],\"log\":[]");
        let derive_error = serde_json::from_str::<Manifest>(&duplicate_after_bad_id).unwrap_err().to_string();
        assert!(derive_error.contains("storage key \"_pack/../x\" refused"), "{derive_error}");
        for (what, json) in [
            ("two pack_id keys in one ref, the second refused", duplicate_pack_id),
            ("a duplicate key after a bad id", duplicate_after_bad_id),
            ("another version", with_bad_id.replace("\"version\":1", "\"version\":3")),
            ("a bad size beside it", with_bad_id.replace("\"size\":", "\"size\":\"x\",\"was\":")),
            ("not JSON", with_bad_id[..with_bad_id.len() / 2].to_string()),
        ] {
            assert!(json != with_bad_id && json != serde_json::to_string(&good).unwrap(), "{what}: the edit did not apply");
            assert!(
                matches!(decode(&json), Err(ManifestDecodeError::Malformed(_))),
                "{what}: {:?}",
                decode(&json)
            );
        }
        let v3 = serde_json::to_string(&good).unwrap().replace("\"version\":1", "\"version\":3");
        match decode(&v3) {
            Err(ManifestDecodeError::Malformed(e)) => assert!(e.to_string().contains("unsupported manifest version 3"), "{e}"),
            other => panic!("a newer version was not malformed: {other:?}"),
        }
        assert!(matches!(
            Manifest::decode(&frame_chunk(ChunkKind::Data, with_bad_id.as_bytes())),
            Err(ManifestDecodeError::Malformed(_))
        ));
    }

    /// **A manifest with nothing retiring is, byte for byte, what it was.**
    /// The sample's bytes are pinned as a manifest encoded them before the
    /// map existed; they decode with nothing retiring and encode back to the
    /// same bytes. A manifest that names a retiring pack carries the map in
    /// the sealed body, and that is the only difference in its bytes.
    #[test]
    fn a_manifest_with_nothing_retiring_is_byte_for_byte_what_it_was() {
        let pack = format!("_pack/c-{}", "7a".repeat(16));
        let pinned = format!(
            concat!(
                r#"{{"version":1,"generation":0,"files":{{"notes/2026/trip.md":{{"size":5,"#,
                r#""modified":1700000000,"chunks":[{{"pack_id":"{pack}","offset":0,"length":6,"#,
                r#""digest":"{digest}"}}]}}}},"log":[],"conflicts":{{}}}}"#,
            ),
            pack = pack,
            digest = chunk_digest(b"\x00hello"),
        );
        let m = sample();
        assert!(m.retiring.is_empty());
        assert_eq!(m.to_chunk().unwrap(), frame_chunk(ChunkKind::Manifest, pinned.as_bytes()));

        let read = Manifest::from_chunk(&frame_chunk(ChunkKind::Manifest, pinned.as_bytes())).unwrap();
        assert!(read.retiring.is_empty(), "a manifest written before the map read as naming a retiring pack");
        assert_eq!(read.to_chunk().unwrap(), frame_chunk(ChunkKind::Manifest, pinned.as_bytes()));

        let mut relocking = sample();
        relocking.retiring.insert(PackId::parse(&pack).unwrap(), 0);
        let json = String::from_utf8(unframe_chunk(&relocking.to_chunk().unwrap()).unwrap().1.to_vec()).unwrap();
        let tail = format!(r#","retiring":{{"{pack}":0}}}}"#);
        assert_eq!(
            format!("{}{tail}", &pinned[..pinned.len() - 1]),
            json,
            "a retiring pack changed more of the bytes than the map"
        );
        assert_eq!(Manifest::from_chunk(&relocking.to_chunk().unwrap()).unwrap(), relocking);
        assert!(!relocking.reusable(&relocking.files["notes/2026/trip.md"].chunks[0]));
        assert!(m.reusable(&m.files["notes/2026/trip.md"].chunks[0]));

        // A version this code does not read is still refused, map or none.
        relocking.version = 3;
        assert!(Manifest::from_chunk(&relocking.to_chunk().unwrap()).is_err());
    }

    #[test]
    fn an_unsupported_version_is_refused() {
        let mut m = sample();
        m.version = 3;
        let framed = m.to_chunk().unwrap();
        assert!(Manifest::from_chunk(&framed).is_err());
    }

    /// **A manifest that keeps a deleted file is version 2**, which a build
    /// that reads only version 1 refuses rather than reads past. With none it
    /// is version 1 and says nothing of the field, and a version 1 that names
    /// deleted files is refused here.
    #[test]
    fn a_manifest_is_version_2_exactly_while_it_keeps_a_deleted_file() {
        let path = "files/notes/trip.md";
        let before = sample().to_chunk().unwrap();
        let mut m = sample();
        let entry = m.files["notes/2026/trip.md"].clone();
        m.keep_deleted(path, entry.clone(), 1_700_000_100);
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.starts_with(r#"{"version":2,"#), "{json}");
        assert_eq!(Manifest::from_chunk(&m.to_chunk().unwrap()).unwrap(), m);

        let as_one = json.replacen(r#""version":2"#, r#""version":1"#, 1);
        assert!(Manifest::from_chunk(&frame_chunk(ChunkKind::Manifest, as_one.as_bytes())).is_err());
        let refused = json.replace("\"_pack/c-", "\"_pack/x-");
        let refused = frame_chunk(ChunkKind::Manifest, refused.as_bytes());
        assert!(matches!(Manifest::decode(&refused), Err(ManifestDecodeError::PackIdRefused(_))));

        let id = m.newest_deleted(path).unwrap().id(path);
        assert_eq!(m.take_deleted(path, &id).unwrap().entry, entry);
        assert_eq!(m.to_chunk().unwrap(), before, "a manifest that keeps nothing deleted is not what it was");
    }

    /// So is one that owes removal of a pack, whose id is read as any other.
    #[test]
    fn a_manifest_is_version_2_exactly_while_it_owes_a_removal() {
        let before = sample().to_chunk().unwrap();
        let mut m = sample();
        let pack = m.files["notes/2026/trip.md"].chunks[0].pack_id.clone();
        m.set_owed(BTreeSet::from([pack.clone()]));
        assert_eq!(Manifest::from_chunk(&m.to_chunk().unwrap()).unwrap(), m);
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.starts_with(r#"{"version":2,"#), "{json}");
        let as_one = json.replacen(r#""version":2"#, r#""version":1"#, 1);
        assert!(Manifest::from_chunk(&frame_chunk(ChunkKind::Manifest, as_one.as_bytes())).is_err());

        m.set_owed(BTreeSet::new());
        assert_eq!(m.to_chunk().unwrap(), before, "a manifest that owes nothing is not what it was");
    }

    /// The digest is content identity: same payload, same digest; one byte off,
    /// different digest — what dedup, versioning, and skip-unchanged sync key on.
    #[test]
    fn chunk_digests_are_content_identity() {
        let a = frame_chunk(ChunkKind::Data, b"same bytes");
        let b = frame_chunk(ChunkKind::Data, b"same bytes");
        let c = frame_chunk(ChunkKind::Data, b"same bytez");
        assert_eq!(chunk_digest(&a), chunk_digest(&b));
        assert_ne!(chunk_digest(&a), chunk_digest(&c));
        assert_eq!(chunk_digest(&a).len(), 64, "hex blake3 is 64 chars");
    }

    /// The tag rides inside the pack seal, so what a replica stores reveals no
    /// kind byte in the clear — the property the history log leans on.
    #[test]
    fn kind_tags_are_sealed_not_visible() {
        let manifest_chunk = sample().to_chunk().unwrap();
        let chunks: Vec<&[u8]> = vec![&manifest_chunk];
        let (blob, _) = seal_pack(&KEY, &chunks).unwrap();
        // The serialized manifest JSON must not appear in the sealed pack.
        assert!(
            !blob
                .windows(b"\"files\"".len())
                .any(|w| w == b"\"files\""),
            "manifest content leaked into the sealed pack"
        );
    }
}
