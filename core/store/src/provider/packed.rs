// SPDX-License-Identifier: AGPL-3.0-or-later
//! Packed object store — loose-then-pack, with pack-aware reads
//! (`docs/design/store.md`).
//!
//! Wraps the blinded store and adds the pack layer on top of it:
//!
//! ```text
//! PackedObjectStorage           put → loose;  get → loose, then packs
//!   └── BlindedObjectStorage        blinded keys, path in the sealed body
//!         └── EncryptedObjectStorage    per-object DEK envelope
//!               └── LocalObjectStorage
//! ```
//!
//! **Writes land loose** — an ordinary blinded object, durable when `put`
//! returns, exactly the store that already ships. **`pack_loose` is the batch
//! pass** that moves loose objects into sealed fixed-size packs: chunk
//! (content-defined), fill packs, seal, write, commit a new manifest +
//! superblock, verify every chunk it now depends on, and only then delete the
//! loose originals (verify before delete). **Reads check loose first** — a rewrite shadows its
//! packed version until the next pass — then fall back to manifest → packs,
//! verifying each chunk's BLAKE3 digest against the sealed manifest before
//! returning a byte, so a relocated or corrupted chunk fails the read rather
//! than serving wrong bytes.
//!
//! # Reserved storage namespace
//!
//! Packs, superblocks, the tombstone set, the held deletes and the floor
//! record live under `_`-prefixed storage keys (`_pack/…`, `_superblock/…`,
//! `_tombstones`, `_held`, `_floor`). Blinded components are
//! base32, an alphabet with no `_`, so collision with a blinded object key is
//! structurally impossible.
//!
//! The reserved names have one grammar (kotton #276, written down here
//! because this is where a reserved name is first held as a value,
//! [`PackId`]):
//!
//! ```text
//! reserved     := pack | superblock | tombstones | held | floor
//! pack         := "_pack/" index-id | "_pack/" content-id
//! index-id     := hex32
//! content-id   := "c-" hex32
//! superblock   := "_superblock/" gen "-" hex16
//! tombstones   := "_tombstones"
//! held         := "_held"
//! floor        := "_floor"
//! gen          := 20 decimal digits, zero-padded
//! hexN         := N characters of 0-9a-f
//! ```
//!
//! A pack id is 128 random bits in lowercase hex (`PackWriter::fresh_id`), a
//! content pack's prefixed `c-`, which no hex id begins with. A superblock's
//! name is its generation, zero-padded so text order is generation order, and
//! 64 random bits (`crate::superblock`).
//!
//! Of these, only a pack id is *named by something the store reads*: a
//! manifest and a superblock name packs, and another device may have written
//! them. So a pack id is the reserved name admitted as a value, [`PackId`],
//! where it is decoded, and where a pass that reads, rewrites or deletes packs
//! lists them. A superblock's name is read from a listing by
//! `crate::superblock`'s loader, and the other three are constants.
//! [`crate::StorageKey`] does not yet hold this grammar for every key
//! (kotton #276).
//!
//! # A refused generation is held
//!
//! The rule, for a manifest naming a pack outside the grammar (kotton #273):
//!
//! - **Its generation is passed over** as a superblock that does not open is.
//!   Reads, listings and commits use the newest generation whose manifest
//!   decodes, and the refusal is a `warn` from `crate::superblock` naming the
//!   superblock's key and the id (`load_committed`). Only that refusal is
//!   passed over: a malformed manifest, or one of a version this code does not
//!   read, fails the load, since it may be a newer device's correct write.
//! - **A commit past it is numbered above it** (kotton #308), so it sorts
//!   below every later commit by generation alone.
//! - **It is held.** While any present generation's manifest is refused,
//!   wherever it sorts, compaction does not run (`held_generation`, which
//!   compaction asks of every present generation) and retirement keeps its
//!   superblock. The data only that manifest names is unreadable, and kept on
//!   the shelf, never deleted.
//! - **It does not count as a fallback.** Retirement keeps two generations
//!   it can count on beside every held one (`retire_superseded`,
//!   kotton #316), so a commit past a held generation keeps the generation it
//!   was built on, and a tear of that commit still leaves a state that
//!   decodes.
//! - **Retirement reads no manifest** (kotton #319). After a commit it
//!   decides from what the store knows of each key *as written* (`Known`):
//!   adoptable for the key each commit wrote and the generation
//!   `load_committed` adopted, held for those it passed over and those
//!   compaction's check found held. Held beats adoptable, and nothing
//!   replaces held. A re-read at commit time would ask a fetching shelf's
//!   drive for an old index pack at the moment of a commit. It opens only
//!   the superblocks it would count (`superblock_opens`), which are local on
//!   every device, so a key torn since this store read it is not counted. A
//!   generation not known is kept, is not counted toward the two, and is
//!   decided by compaction.
//! - **Compaction decides from its own check.** It reads every present
//!   generation, and what it finds adoptable counts toward the two in that
//!   pass's retirement only: a reading of the shelf, never stored, since a
//!   torn or partly delivered twin can complete into a held one after it.
//!   The cost: of what compaction kept, a generation it counted only from
//!   that reading is not known to the commits that follow, so at most that
//!   one superblock is kept until the next compaction.
//!
//! # A superblock that does not open is not a fallback
//!
//! The rule for a generation that is neither held nor adoptable (kotton
//! #368): its superblock is present and does not open (torn by a crash,
//! corrupt or relocated), or the manifest pack it names is not found.
//!
//! - **It does not count toward the two.** Only adoptable generations do. A
//!   commit past a torn generation N that counted it would keep the commit
//!   and N and retire the generation it was built on, so a tear of the
//!   commit would leave nothing that opens.
//! - **"Neither" is a reading of the shelf, never stored.** `Known` holds
//!   only adoptable and held. A commit's load hands the superblocks its walk
//!   could not open to that commit's retirement, and compaction's check hands
//!   what it read as neither to its own, as a value (`ShelfReading`). The
//!   reading overrides what `Known` says of the key for that pass: the key
//!   was adoptable when this store read it, and has been torn, or had its
//!   manifest pack retired, since. Every retirement also opens each
//!   superblock it would count (`superblock_opens`), so a commit on the
//!   cached state, which made no load, counts no torn key either. A commit
//!   keeps a neither generation; compaction retires it once two adoptable
//!   generations sort above it.
//! - **Could not be read is not neither.** A superblock or manifest pack
//!   whose read fails, other than by not being found where the source was
//!   reached, is an error: it ends the load's walk, and refuses compaction's
//!   pass (`crate::fetch`, kotton #410).
//! - **A commit past it is numbered above it**, by #308's rule
//!   (`Committed::base_generation`): a commit built on a load is numbered
//!   above every superblock that load's walk listed, so a torn N and the
//!   commit after it never share N. A commit on the cached state is numbered
//!   above the state it cached, which a tear of that state's own superblock
//!   does not change; a superblock above it that arrived since the state was
//!   cached refuses the commit (`commit_on_base`), and a twin another device
//!   committed at the same generation it does not see.
//! - **Compaction deletes nothing a generation it keeps names** (kotton
//!   #423). After its pass, retirement keeps two adoptable generations: with a
//!   rewrite, the commit it made and the base it rewrote from; with none, the
//!   base and the adoptable generation below it. Every pack one of those
//!   names stays on the shelf, whatever its live fraction, the base's own
//!   manifest pack and the sparse packs a rewrite salvaged out of among them.
//!   So the fallback the commit stands on is whole, and a tear of compaction's
//!   own commit leaves the base, which opens and reads. What only the base
//!   names is reclaimed by a later pass, once a newer commit has taken the
//!   base's place as the fallback: space comes back one commit late, and a
//!   pack dead to every kept generation, crash debris or one only a retired
//!   generation named, goes at once. The check that reads every present
//!   generation's manifest before the pass is what knows each one's packs,
//!   so the rule costs no read. A superblock or a manifest of a version this
//!   code does not read fails that check and refuses the pass
//!   (`held_generation`), so a newer device's generation and the packs it
//!   names are never swept by an older one; the load still passes such a
//!   superblock over as one that does not open, and reads the generation
//!   below it, as before.
//!
//! That is the concession: one bad ref costs the person the data only its
//! generation names, readable again once the generation is repaired, and
//! compaction until then. The rest of the mount reads and writes. The seam is
//! a repair that re-adopts the held generation's other refs, which is not
//! built (see PR 298). Only when no generation decodes is the mount
//! unreadable.
//!
//! A name under `_pack/` outside the grammar is left in place and counted
//! (`CompactSummary::packs_unadmitted`).
//!
//! # Deletes and tombstones
//!
//! Deleting a packed file cannot rewrite bytes (packs are immutable) and must
//! not require a 16 MiB pack write per delete. Instead the path is recorded in
//! a small sealed **tombstone set**; reads treat a tombstoned path as absent,
//! and the next packing pass folds the deletions into the manifest and takes
//! them out of the set. A loose write to a tombstoned path supersedes the
//! tombstone — loose-first reads make the resurrection visible immediately.
//!
//! A packing pass saves the set, less the tombstones its commit applied or
//! superseded, before it removes any loose original, so wherever it stops
//! every write the store acknowledged is still read. It takes out only the
//! tombstones it read: a delete that lands while a pass runs still holds after
//! it (`run_pack_pass`). It removes only the loose originals it packed: a put
//! that lands on a path while a pass is packing it is what the store reads
//! after the pass.
//!
//! That is a delete that keeps nothing, and it is what the daemon's own
//! records are deleted by. **A file deleted from the person's tree is kept**:
//! `delete_kept` commits at once, moving the file's entry from the manifest's
//! `files` to its `deleted`, where it holds its chunks as a kept version does,
//! until it is put back, deleted for good, or thirty days pass
//! (`DELETED_KEPT_SECS`) from when this device first held the delete
//! (`HeldDeletes`). A file not yet packed is packed first, so no such delete
//! removes bytes.
//!
//! **Letting go of one removes its bytes.** The commit that lets go of a file
//! names the packs that hold a chunk of it nothing else does
//! (`Manifest::owed`). Compaction rewrites each without it, however much of the
//! pack is live, and `remove_owed` runs that and one commit more, after which
//! neither generation kept names the file. A reconcile that finds such a chunk
//! on this device's shelf owes its removal the same way.
//!
//! A delete writes the tombstone before it removes the loose copy, so a delete
//! that stops partway leaves the file deleted or whole, never its earlier
//! packed version standing in its place (`delete`).
//!
//! # What is loose is read through one gate
//!
//! The rule: **a loose object, or a pending delete, is read only while this
//! store's own commits have not replaced it.** Once a commit has packed an
//! object, written over it or applied a delete, neither is read again,
//! whatever the shelf holds.
//!
//! - **The store keeps a count**, and each loose object carries, inside its
//!   seal, the count the store was at when it was written, as each pending
//!   delete does. A put costs nothing for it: the count is read from memory.
//! - **The store keeps a floor** ([`Floor`]): the count below which everything
//!   loose has been packed or replaced, for the whole store and for the paths
//!   that differ. What is at or above its path's floor is read, and what is
//!   below it is passed over.
//! - **A packing pass raises the count** above everything it lists, under the
//!   locks it lists under, so what lands while it runs is above what it
//!   packs. Its commit made, and before it removes an original, it raises the
//!   floor to that count. A path it listed and did not settle, because a
//!   streamed write took it, keeps the floor it had: what is there is still
//!   the store's, until a commit names it.
//! - **A streamed write** that lands over a loose copy or a pending delete
//!   raises the count and makes it that path's floor, before it clears either.
//! - **An object below its floor is left** where it is, counted
//!   (`PackSummary::loose_superseded`) and named once in the log. The next
//!   write to its path replaces it.
//!
//! The count and the floor are kept sealed at `_floor` ([`FloorRecord`]), and
//! [`Loose`] is the only reader of what is loose: nothing else decides whether
//! an object or a pending delete is read. It writes each put at the store's
//! count, and saves the set and the record. Some of what writes and removes
//! goes to the shelf directly, and reads nothing by it: a packing pass, a
//! streamed write, a delete, a purge and an opening remove loose objects, and
//! the sealed door removes what it is told to, replaces the set, and lands as
//! it came a loose object that does not open. One that opens, which it finds
//! from the bytes it was handed, it puts through the gate.
//!
//! The record is saved for each commit before its superblock is written, at the
//! one place a superblock is ([`Loose::commit`]). **A record that cannot be
//! opened reads as none does**: the floor is at nothing, so everything on the
//! loose side is read, and the store reads, writes, deletes, packs and commits
//! as any other. The log says so once, and the next commit saves the record
//! whole. Until a pass has raised the floor again, a pass keeps the version it
//! displaces, whatever the file's switch says, and turns the switch on. Where
//! the shelf holds a record and fails to read it, that call is refused (a put,
//! a delete, a commit, a listing of a folder that holds anything loose, a read
//! of what is loose) and the next asks the shelf again. A file the manifest
//! names still reads by its path where nothing is loose there and no pending
//! delete names it.
//!
//! The record is this store's own and crosses in no pass, and neither does the
//! set of pending deletes. Where a pass carries a loose object, which it does
//! only between this device and a directory of the person's, the object is
//! read through the gate of the store it leaves, and is a put on the store it
//! reaches, at that store's count (`get_sealed`, `put_sealed`).
//!
//! # One commit at a time
//!
//! Every commit is built on a generation, and checks as it commits that the
//! generation is still the current one, the highest on the shelf
//! (`commit_on_base`). A store makes its commits one at a time, so of two
//! built on one generation, one lands and the other finds the shelf moved. A
//! packing pass or a streamed write then builds again on the generation now
//! current, keeping what the other commit wrote; every other commit refuses
//! and leaves the state as it was.
//!
//! A streamed write takes its path out of any pass in flight as it begins to
//! commit: the pass names no loose copy there, and applies no tombstone there
//! that it read before. The stream then clears only the tombstone and removes
//! only the loose copy it superseded: a put or a delete that lands on its
//! path while it commits is what the store reads after it (`StreamClaim`).
//!
//! # One pack store per backing
//!
//! The locks, the claims on paths and the caches above are kept once per
//! backing and pack key in a process (`PackState`), and every store the
//! stack builds over a backing keeps them there (`PackedObjectStorage::over`),
//! so the rules hold however many stores a process builds over one backing: a
//! reload builds a person's stores again while work through the stores it
//! replaces may still be in flight. Replication's write of a superblock takes
//! the commit lock, and its replacement of the tombstone set the tombstone
//! lock, as this store's own commits and deletes do (`put_sealed`). Its write
//! of a pack never replaces one this store holds (`land_pack`), and neither
//! does a fetch on open (`crate::landing`).
//!
//! Compaction runs alone beside this store's own writes. Every pass, streamed
//! write and commit of the store that may put a pack on the shelf before the
//! commit naming it holds the sweep lock shared, a streamed write from its
//! beginning until its sink is dropped; compaction takes it alone or refuses,
//! so it never sweeps a pack one of those has yet to name
//! (`run_compaction_pass`). A pack written through the sealed door
//! (`put_sealed`), as replication writes one, takes no sweep lock: keeping
//! it apart from compaction until the superblock naming it lands is the
//! caller's.
//!
//! # A store over a retiring tree
//!
//! While a tree is locked again, a person's store is the standing tree with
//! each retiring tree beneath it. The standing tree's manifest names, in
//! `Manifest::retiring`, the packs its refs place in a retiring tree, each
//! with the generation of the keys it is under; nothing else in the format
//! changes, and a manifest with nothing retiring is the manifest it was.
//!
//! - **A read** of a chunk whose pack is named there opens the pack through
//!   the retiring tree of that generation ([`RetiringTree`], handed to the
//!   store by `with_retiring`) and checks the chunk against the manifest's
//!   digest as every chunk is checked. The tree opens the pack under its own
//!   keys, which the standing store never holds. A pack placed in a tree the
//!   store was not handed is an error, never not found.
//! - **A write reuses no chunk placed only in a retiring pack.** A packing
//!   pass leaves such chunks out of what it reuses, and a restore seals any
//!   such chunk of the version again in this tree, under the same digest.
//! - **The retiring tree takes no write**, a cache fill excepted: it is a
//!   second pack store over its own backing ([`RetiringTree::over`]), so the
//!   rule above, one pack store per backing, holds for each.
//! - **The opening** ([`StandingStore::open`]) makes the standing tree on a
//!   fresh shelf from what the retiring tree holds: its tombstone set, its
//!   loose objects, then the index packs (its log sealed again under the
//!   standing log key, and its manifest with every pack placed in
//!   `retiring`), then the superblock, last. The standing shelf's commit is
//!   the only record that the opening ended: until it lands the retiring
//!   tree is the store and every write is refused, naming the opening.
//! - **Scan recovery** resolves a retiring placement through the tree the
//!   store was given, and adopts no manifest that places a pack in a tree
//!   it was not given.
//!
//! # What this does *not* do
//!
//! Pack-level sync is not built. Until it is, running `pack_loose` on a
//! mount that also syncs object-by-object is **not safe against manifest
//! divergence** — two devices packing independently produce two manifests that
//! object-level LWW cannot merge. Nothing is destroyed (superblock keys never
//! collide across devices, packs are immutable), but one device's packed files
//! can become unreachable-by-name on the other until the manifests are merged.
//! The runtime therefore only triggers packing explicitly, never as part of
//! sync.

use crate::chunker::chunk_boundaries;
use crate::fs_view::kept_when_deleted;
use crate::history::{delete_id, is_delete_id, Entry as HistoryEntry, Segment, SegmentName};
use crate::manifest::{
    chunk_digest, frame_chunk, unframe_chunk, ChunkKind, DeletedEntry, FileEntry, Manifest, ManifestDecodeError,
    PackChunkRef,
};
use crate::pack::{open_pack, read_chunk_from_plaintext, scan_chunks, ChunkRef};
use crate::runtime::user::files::PERSON_TREE_ROOT;
use crate::superblock::{
    commit_superblock, load_adopted_superblock, load_current_superblock, read_superblock,
    read_superblock_checked, superblock_keys, NotOpened, PassedOver, Superblock, WhyNotOpened,
    SUPERBLOCK_PREFIX,
};
use async_trait::async_trait;
use bytes::Bytes;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use kotton_sys::store::{
    Changes, CompactSummary, DeletedFile, FileVersion, ObjectMetadata, ObjectSink, ObjectStorage, ObjectStorageError,
    ObjectStorageResult, PackSummary, ReconcileSummary, RecordSegmentView, ScanRecovery,
    PutBack, SealedObjectAccess, SnapshotSummary, SyncableStore, DELETED_KEPT_SECS,
};
use kotton_sys::store::{children_of, names_after, Backing};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::cmp::Ordering;
use std::ops::Bound;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Storage-key prefix for sealed packs. Reserved: base32 blinded components
/// can never start with `_`.
pub const PACK_PREFIX: &str = "_pack";

/// Storage-key prefix of a **content pack**: a pack that holds file content
/// and nothing else — no history segment, no manifest (kotton #55, pins).
///
/// Every other pack under [`PACK_PREFIX`] is an **index pack**: it may hold a
/// segment of the history log or a manifest, and a device that reads the store
/// must have it to know what the store holds. A content pack it needs only for
/// the files it keeps whole, or a file it opens. The split is what lets a
/// device keep the index of a drive without its content ("a device keeps
/// what its person chose"; on demand, the index is fetched and content when
/// opened).
///
/// What the split shows a holder who cannot open a pack: which of the packs it
/// holds are index packs. A packing pass writes one index pack beside the
/// content packs it fills, so the holder learns how many content packs each
/// pass wrote — which the count of packs and the superblock's commit already
/// told it — and nothing about what is in them. What it costs: a pass that
/// writes content now seals two packs where it sealed one, the index one at
/// the smaller fixed size, [`crate::pack::INDEX_PACK_SIZE`], when it fits.
/// Packs written before the split carry no mark and are read as index packs,
/// so a store written before keeps every byte on every device, as it did.
pub const CONTENT_PACK_PREFIX: &str = "_pack/c-";

/// Whether a pack stored under `key` is `len` bytes long as its class says it
/// must be: a content pack exactly [`crate::pack::PACK_SIZE`], an index pack
/// exactly [`crate::pack::INDEX_PACK_SIZE`] or, when its index did not fit
/// that, [`crate::pack::PACK_SIZE`]. Two sizes a holder can see, each saying
/// nothing of what is inside.
pub fn has_its_fixed_size(key: &str, len: u64) -> bool {
    let (full, index) = (crate::pack::PACK_SIZE as u64, crate::pack::INDEX_PACK_SIZE as u64);
    len == full || (!is_content_pack(key) && len == index)
}

/// Whether the storage key `key` names a content pack ([`CONTENT_PACK_PREFIX`]).
pub fn is_content_pack(key: &str) -> bool {
    kind(key) == ObjectKind::ContentPack
}

/// Whether the storage key `key` names a pack, of content or of the index.
pub(crate) fn is_pack(key: &str) -> bool {
    matches!(kind(key), ObjectKind::ContentPack | ObjectKind::IndexPack)
}

/// What a storage key names, by the namespace rule of the store: the one
/// reading of a key, which every site that sorts keys calls ([`kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// A superblock: a key under [`SUPERBLOCK_PREFIX`]`/`.
    Superblock,
    /// A content pack: a key under [`CONTENT_PACK_PREFIX`].
    ContentPack,
    /// An index pack: any other key under [`PACK_PREFIX`]`/`, packs written
    /// before the split among them.
    IndexPack,
    /// Any other key in the reserved `_` namespace: the tombstone set
    /// ([`TOMBSTONES_KEY`]), the held deletes ([`HELD_KEY`]), the floor record
    /// ([`FLOOR_KEY`]), a directory
    /// entry such as `_pack` itself, or a
    /// name this rule does not know. Never a person's file.
    Reserved,
    /// A blinded object: one file of the person's, loose.
    File,
}

/// The kind of object the storage key `key` names.
///
/// - **The `/` boundary.** A prefix names its directory, not a stem: a key is
///   a pack only under `_pack/`, a superblock only under `_superblock/`. So
///   `_packets` is not a pack, and neither is `_pack` itself (a directory
///   entry a listing returns); both are [`ObjectKind::Reserved`], as is `_`.
/// - **A key is read as it is.** A key from outside the store is admitted
///   before anything reads it, so none carries a leading `/`, a `.` or a
///   `..` for this rule to read past, and no key the store writes carries one
///   either. `/_pack/i-1` is therefore not a pack: it starts with no `_`, and
///   is [`ObjectKind::File`] like any other key outside the reserved
///   namespace. The admissions: a sync pass's listings, on both sides
///   ([`crate::StorageKey`], kotton #265); a pack id a manifest or superblock
///   names, where it is decoded, and the pack listing compaction and scan
///   recovery act on ([`PackId`], kotton #273); a drive move's listing of
///   the vault it leaves (kotton #274); and every key and prefix the sealed
///   view (`kotton_sealed::Sealed`) is handed, which it takes typed
///   (kotton #275, #320), and each directory key a store lists that its
///   walk descends into (kotton #336); and every key the blinding layer's
///   walk lists, before this rule reads it to skip the reserved namespace
///   (`BlindedObjectStorage::collect_leaves`, kotton #357). The doors still
///   relying on `LocalObjectStorage::resolve_key`'s refusal, each tracked in
///   that doc:
///   - the guest re-wrap's raw read (kotton #299);
///   - `kvaultd::meter::Meter::measure` (kotton #352).
/// - **The rest of the `_` namespace** is [`ObjectKind::Reserved`].
///   Blinded components are base32, an alphabet with no `_`, so only a key
///   in the reserved namespace starts with one, and every other key is
///   [`ObjectKind::File`].
pub fn kind(key: &str) -> ObjectKind {
    let under = |prefix: &str| key.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'));
    if under(SUPERBLOCK_PREFIX) {
        ObjectKind::Superblock
    } else if key.starts_with(CONTENT_PACK_PREFIX) {
        ObjectKind::ContentPack
    } else if under(PACK_PREFIX) {
        ObjectKind::IndexPack
    } else if key.starts_with('_') {
        ObjectKind::Reserved
    } else {
        ObjectKind::File
    }
}

/// Storage key of the sealed tombstone set (pending deletes of packed files).
pub const TOMBSTONES_KEY: &str = "_tombstones";

/// Storage key of the sealed record of when this device first held each
/// delete of a person's file. This device's own: no sync pass carries it.
pub const HELD_KEY: &str = "_held";

/// Storage key of the sealed floor record ([`FloorRecord`]). This device's
/// own: no sync pass carries it, and the sealed door does not write it.
pub const FLOOR_KEY: &str = "_floor";

/// How many lowercase hex digits name a pack, after `_pack/` and a content
/// pack's `c-` (the reserved grammar, module doc).
pub const PACK_ID_HEX_LEN: usize = 32;

/// A pack's storage key, admitted: `_pack/<hex32>` for an index pack,
/// `_pack/c-<hex32>` for a content pack (the reserved grammar, module doc),
/// and nothing else (kotton #273).
///
/// A manifest names a pack for every chunk it maps, and a superblock names
/// the pack its manifest is in. Both were written by a device that may not
/// be this one, and every read, every fetch on open ([`crate::fetch`]) and
/// every compaction builds a storage key from the id they name. So the id is
/// admitted where it is decoded: a [`crate::manifest::PackChunkRef`] holds a
/// `PackId`, and deserializing one parses it, so a manifest or superblock
/// that names `_pack/../x`, an id that is not hex, or an empty one does not
/// decode at all. Nothing reads such an id afterwards, because there is none
/// to read.
///
/// Every `PackId` is a [`crate::StorageKey`] and reads as a pack by the
/// namespace rule ([`kind`]); serialized, it is the key as text, as it
/// always was.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackId(crate::StorageKey);

impl PackId {
    /// Admit `id`, or say why it is not a pack id in the reserved grammar.
    pub fn parse(id: &str) -> Result<Self, crate::NotCanonical> {
        let refuse = |why| Err(crate::NotCanonical { key: id.to_string(), why });
        let key = crate::StorageKey::parse(id)?;
        let Some(name) = id.strip_prefix(PACK_PREFIX).and_then(|rest| rest.strip_prefix('/')) else {
            return refuse("it is not under `_pack/`");
        };
        let hex = name.strip_prefix("c-").unwrap_or(name);
        if hex.len() != PACK_ID_HEX_LEN || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return refuse("a pack's name is not 32 lowercase hex digits, or `c-` and 32");
        }
        Ok(Self(key))
    }

    /// The id as text: the pack's storage key.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The id as the path a store is addressed by.
    pub fn as_path(&self) -> &Path {
        self.0.as_path()
    }

    /// The id as an admitted storage key.
    pub fn as_key(&self) -> &crate::StorageKey {
        &self.0
    }

    /// Whether this is a content pack ([`CONTENT_PACK_PREFIX`]).
    pub fn is_content(&self) -> bool {
        self.as_str().starts_with(CONTENT_PACK_PREFIX)
    }
}

impl TryFrom<String> for PackId {
    type Error = crate::NotCanonical;
    fn try_from(id: String) -> Result<Self, Self::Error> {
        Self::parse(&id)
    }
}

impl From<PackId> for String {
    fn from(id: PackId) -> Self {
        id.0.as_str().to_string()
    }
}

impl std::fmt::Display for PackId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<Path> for PackId {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// Lets a set or map of ids be asked by `&str`; the order is the string's.
impl std::borrow::Borrow<str> for PackId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// One loose object as the packer sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LooseEntry {
    /// Logical (unblinded) path, canonical: forward slashes, no leading slash.
    pub path: String,
    /// True content size in bytes.
    pub size: u64,
    /// Last-modified Unix seconds, if the backing store tracks it.
    pub modified: Option<u64>,
    /// The count its store was at when it was written, from inside its seal.
    pub count: u64,
}

impl From<LooseEntry> for ObjectMetadata {
    fn from(entry: LooseEntry) -> Self {
        Self { key: entry.path, is_dir: false, size: entry.size, modified: entry.modified }
    }
}

/// The most a listing may open to name what it lists.
#[derive(Debug, Clone, Copy)]
pub struct Within {
    /// Objects.
    pub count: usize,
    /// The bytes of them all, as they rest.
    pub bytes: u64,
}

/// What one page of a folder may open of what is loose beneath it.
///
/// It is room for what is written between two packing passes, which run on every mount about
/// once an hour: opening this much takes a second or two, where a call an app makes may take
/// thirty.
pub const LOOSE_IN_A_PAGE: Within = Within { count: 4096, bytes: 512 * 1024 * 1024 };

impl Within {
    /// Refuse `count` objects of `bytes` in all where they are more than this.
    pub(crate) fn admits(self, count: usize, bytes: u64) -> ObjectStorageResult<()> {
        if count <= self.count && bytes <= self.bytes {
            return Ok(());
        }
        Err(ObjectStorageError::OverTheLimit(format!(
            "a page is listed with at most {} files, of {} bytes in all, beneath the folder not yet packed",
            self.count, self.bytes
        )))
    }
}

/// The children of one folder as a manifest names them, found by seeking in its order.
struct PackedChildren<'a> {
    files: &'a BTreeMap<String, FileEntry>,
    /// Files the manifest names and the store no longer has.
    deleted: &'a BTreeMap<String, PendingDelete>,
    /// The folder's key and a `/`, or nothing for the root.
    base: String,
    /// Whether a name is a directory that holds something, for each asked about, so that one
    /// whose files are all deleted is passed over once.
    holds: HashMap<String, bool>,
}

impl PackedChildren<'_> {
    /// The first file kept at or after `from`, by its path beneath the folder.
    fn first(&self, from: Bound<String>) -> Option<&str> {
        self.files
            .range((from, Bound::Unbounded))
            .map(|(path, _)| path.as_str())
            .take_while(|path| path.starts_with(&self.base))
            .find(|path| !self.deleted.contains_key(*path))
            .map(|path| &path[self.base.len()..])
    }

    fn is_a_directory(&mut self, name: &str) -> bool {
        if let Some(&known) = self.holds.get(name) {
            return known;
        }
        let within = format!("{}{name}/", self.base);
        let holds = self
            .files
            .range(within.clone()..)
            .take_while(|(path, _)| path.starts_with(&within))
            .any(|(path, _)| !self.deleted.contains_key(path));
        self.holds.insert(name.to_owned(), holds);
        holds
    }

    /// The child whose name comes first after `name`, or first of all.
    ///
    /// Paths are not in the order of the names they begin with: `a.md` is before `a/b`, and
    /// the name `a` is before both. So the first path past `name` gives the first segment it
    /// could be, and a directory whose name that segment begins with is asked for first.
    fn after(&mut self, name: Option<&str>) -> Option<ObjectMetadata> {
        let mut from = Bound::Excluded(format!("{}{}", self.base, name.unwrap_or_default()));
        let segment = loop {
            let path = self.first(from)?;
            let segment = path.split('/').next().unwrap_or(path);
            if name.is_none_or(|name| segment > name) {
                break segment.to_owned();
            }
            // In a directory already passed. `0` is the byte after `/`.
            from = Bound::Included(format!("{}{segment}0", self.base));
        };
        for (at, _) in segment.char_indices().filter(|(at, next)| *at > 0 && *next < '/') {
            let shorter = &segment[..at];
            if name.is_none_or(|name| shorter > name) && self.is_a_directory(shorter) {
                return Some(ObjectMetadata::directory(shorter));
            }
        }
        let path = format!("{}{segment}", self.base);
        Some(match self.files.get(&path).filter(|_| !self.deleted.contains_key(&path)) {
            Some(file) => ObjectMetadata { key: segment, is_dir: false, size: file.size, modified: file.modified },
            None => ObjectMetadata::directory(&segment),
        })
    }
}

/// A store whose loose objects can be enumerated with their logical names —
/// what the packer consumes — each with the count it carries.
///
/// The pack layer reads the shelf by these, and by this store's `get`,
/// `get_range`, `metadata` and `list`, from its gate alone ([`Loose`]).
/// `holds_sealed`, and `open_loose` of bytes already in hand, the sealed door
/// asks too.
///
/// Only a store that can recover logical paths implements this (for a blinding
/// store, the name lives inside each object's seal, so enumeration reads the
/// objects). The reserved `_` storage namespace is excluded by contract.
#[async_trait]
pub trait LooseObjectSource: ObjectStorage + SealedObjectAccess {
    /// Every loose object: logical path, true size, modified time.
    async fn list_loose(&self) -> ObjectStorageResult<Vec<LooseEntry>>;

    /// [`ObjectStorage::list`], refused where what lies beneath `prefix` is more than `most`.
    /// It is measured from the listing, so a refusal opens no object.
    async fn list_within(&self, prefix: &Path, most: Option<Within>) -> ObjectStorageResult<Vec<LooseEntry>>;

    /// The object at `key`, and the count it carries.
    async fn loose_at(&self, key: &Path) -> ObjectStorageResult<(u64, Bytes)>;

    /// Write `data` at `key`, carrying `count`.
    async fn put_at(&self, key: &Path, count: u64, data: &[u8]) -> ObjectStorageResult<()>;

    /// What `blob` holds, as the loose object under the **storage** key
    /// `key`. Nothing is read from the shelf or written to it.
    async fn open_loose(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<(LooseEntry, Bytes)>;

    /// Whether this store's own shelf holds an object under the **storage**
    /// key `key`, the key space `get_sealed` addresses. It reads no object,
    /// and asks no drive for one the shelf lacks.
    async fn holds_sealed(&self, key: &Path) -> ObjectStorageResult<bool>;
}

/// Write the sealed pack `blob` to `shelf` under `key`, unless a pack is held
/// there: how a pack handed to the sealed door (`put_sealed`) lands, on a
/// packed store and on a keyless one. A fetch on open (`crate::fetch`) fills
/// the shelf beneath this door, and only where a read found no pack and none
/// has landed since: it writes under the same lock (`crate::landing`).
///
/// A pack is immutable and uniquely named, so the pack held under a name is
/// the pack of that name and is never written over. Handed the bytes it
/// holds, the write is answered as landed: two devices may send one pack at
/// once, and each has done its work. Handed other bytes, it is refused and
/// the held ones are kept, so no caller is told that bytes rest here which do
/// not.
///
/// `landing` is held from the question to the write, so of two writes under
/// one name the second finds the first's pack. It is let go before the held
/// pack is read to be compared: a pack that is held does not change, and one
/// let go of since may be fetched by that read, which lands it under the same
/// lock. `held` asks `shelf` whether it holds `key`.
pub(crate) async fn land_pack<S: SealedObjectAccess + ?Sized>(
    shelf: &S,
    landing: &crate::landing::Landing,
    held: impl std::future::Future<Output = ObjectStorageResult<bool>>,
    key: &Path,
    blob: &[u8],
) -> ObjectStorageResult<()> {
    if landing.if_absent(shelf, held, key, blob).await? || shelf.get_sealed(key).await?.as_ref() == blob {
        return Ok(());
    }
    Err(ObjectStorageError::AlreadyExists(format!(
        "a pack is held under {} and these are not its bytes; a pack is never replaced, and the one held is kept",
        key.display()
    )))
}

/// Pending deletes of packed files, applied at the next packing pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Tombstones {
    deleted: BTreeMap<String, PendingDelete>,
}

/// One pending delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct PendingDelete {
    /// When it was made (Unix seconds), for a future LWW merge.
    at: u64,
    /// The count the store was at, as a loose object carries it.
    count: u64,
}

/// The pending deletes that `set` holds and `record` has not put behind them.
struct Pending {
    set: Arc<Tombstones>,
    record: Arc<FloorRecord>,
    deletes: Arc<Tombstones>,
}

/// The count below which everything loose has been packed or replaced by a
/// commit of this store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Floor {
    /// For every path not in `paths`.
    all: u64,
    /// For a path whose floor is its own: above `all`, where a streamed write
    /// has committed on it since; below it, where a packing pass listed what
    /// is there and did not settle it.
    paths: BTreeMap<String, u64>,
}

impl Floor {
    fn of(&self, path: &str) -> u64 {
        self.paths.get(path).copied().unwrap_or(self.all)
    }
}

/// The floor and the count, as they rest at [`FLOOR_KEY`].
///
/// `was` and `will` are the floor on either side of the commit `generation`.
/// The record is saved for each commit before its superblock is written, and
/// the floor a commit leaves is saved once it has landed, so the two are one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct FloorRecord {
    /// Where the store's count is: what the next loose object carries.
    count: u64,
    /// The generation of the last commit of this store to reach its
    /// superblock's write, or 0.
    generation: u64,
    was: Floor,
    will: Floor,
    /// Whether this record stands in for one that could not be opened, and no
    /// packing pass has raised the floor since: what is loose may be older than
    /// what is packed at its path. Kept in the record, so that it outlasts a
    /// commit and a restart before that pass.
    #[serde(default)]
    unopened: bool,
}

impl FloorRecord {
    /// Whether what is loose at `path`, written at `count`, is read.
    fn reads(&self, path: &str, count: u64) -> bool {
        count >= self.was.of(path)
    }

    /// The count above both this store's and `seen`.
    fn above(&self, seen: u64) -> ObjectStorageResult<u64> {
        self.count.max(seen).checked_add(1).ok_or_else(|| {
            ObjectStorageError::BackendError("this store's count is at its end, so nothing loose is ordered".into())
        })
    }
}

/// When this device first held each delete of a person's file, by its own
/// clock: what the term is counted from, so no other device's clock is.
///
/// Beside the manifest and not in it, because a sync pass brings another
/// device's manifests, and one of those can be the state this store builds on.
/// A delete let go of stays here: the log can bring it again, and it is not
/// then held for another term.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct HeldDeletes {
    /// A delete's id → the Unix second this device first held it.
    since: BTreeMap<String, u64>,
    /// The deletes whose files this device has let go of at their term.
    expired: BTreeSet<String>,
}

impl HeldDeletes {
    /// Whether the delete `id` is within `term` at `now`. One not yet recorded
    /// is first held now.
    fn within(&self, id: &str, term: u64, now: u64) -> bool {
        self.since.get(id).is_none_or(|since| since.saturating_add(term) > now)
    }

    /// `manifest` without the deleted files past their term here at `now`, or
    /// `None` where it keeps none. A device still inside its own term names
    /// them in the manifests it sends.
    fn without_expired(&self, manifest: &Manifest, now: u64) -> Option<Manifest> {
        let mut left = manifest.clone();
        for (path, kept) in &manifest.deleted {
            for id in kept.iter().map(|d| d.id(path)).filter(|id| !self.within(id, DELETED_KEPT_SECS, now)) {
                left.take_deleted(path, &id);
            }
        }
        (left != *manifest).then_some(left)
    }
}

/// What the packing passes and the streamed writes in flight hold, shared by
/// the store, its passes and its sinks.
///
/// A path in `names` or `decides` says that some pass holds it, not which: the
/// rules built on it rest on one pass at a time on a store
/// (`PackState::pass_lock`).
#[derive(Default)]
struct InFlight {
    /// The loose paths a pass may name in the manifest it commits. A streamed
    /// write committing on one takes it out: the stream names it now.
    names: BTreeSet<String>,
    /// The paths a pass decides: the loose paths it names and the tombstoned
    /// paths it applies. A put, a delete or a streamed write committing on one
    /// takes it out.
    decides: BTreeSet<String>,
    /// The paths streamed writes are committing, each with the claims held
    /// on it ([`StreamClaim`]). A put or a delete on one takes it out, every
    /// claim with it; a second stream to a path takes nothing from the first.
    streaming: BTreeMap<String, BTreeSet<u64>>,
    /// The next claim's number.
    next_claim: u64,
}

/// What a put or a delete took a path out of ([`InFlight`]).
struct TakenOut {
    /// A pass in flight names the path in the manifest it is about to commit.
    named_by_a_pass: bool,
    /// A streamed write was committing on the path.
    streaming: bool,
}

/// The path a streamed write, or a put back, commits on, held from the start of
/// its commit to its end. Taking it takes the path out of any pass in flight, whose commit
/// would otherwise name or delete the path over the stream's. While the
/// stream decides the path, it may clear the tombstone there and remove the
/// loose copy there, which it supersedes; once a put or a delete lands on the
/// path, it does neither, so what landed is what the store reads after the
/// stream commits.
struct StreamClaim {
    shared: Arc<Mutex<InFlight>>,
    path: String,
    claim: u64,
}

impl StreamClaim {
    fn take(shared: Arc<Mutex<InFlight>>, path: String) -> Self {
        let claim = {
            let mut in_flight = shared.lock().unwrap();
            in_flight.names.remove(&path);
            in_flight.decides.remove(&path);
            in_flight.next_claim += 1;
            let claim = in_flight.next_claim;
            in_flight.streaming.entry(path.clone()).or_default().insert(claim);
            claim
        };
        Self { shared, path, claim }
    }

    /// Whether this stream still decides its path: no put or delete has
    /// landed on it since the stream began to commit. Another stream to the
    /// path does not change this: each that lands clears what it superseded.
    fn decides(&self) -> bool {
        self.shared
            .lock()
            .unwrap()
            .streaming
            .get(&self.path)
            .is_some_and(|claims| claims.contains(&self.claim))
    }
}

impl Drop for StreamClaim {
    fn drop(&mut self) {
        let mut in_flight = self.shared.lock().unwrap();
        if let Some(claims) = in_flight.streaming.get_mut(&self.path) {
            claims.remove(&self.claim);
            if claims.is_empty() {
                in_flight.streaming.remove(&self.path);
            }
        }
    }
}

/// The paths one packing pass names and decides ([`InFlight`]). While the
/// pass decides a path, it may take out the tombstone it read there and remove
/// the loose original it packed; once a put or a delete lands on the path, it
/// does neither, so what landed is what the store reads after the pass.
/// Dropping it takes the rest out, whether the pass finished or stopped.
struct PackingPaths {
    shared: Arc<Mutex<InFlight>>,
    names: BTreeSet<String>,
    decides: BTreeSet<String>,
}

impl PackingPaths {
    fn new(shared: Arc<Mutex<InFlight>>) -> Self {
        Self { shared, names: BTreeSet::new(), decides: BTreeSet::new() }
    }

    /// Register the loose paths this pass packs and the tombstoned paths it
    /// applies, less any a streamed write is committing on: the stream names
    /// those.
    fn register(&mut self, loose: &[String], tombstoned: impl Iterator<Item = String>) {
        let mut shared = self.shared.lock().unwrap();
        for path in loose {
            if !shared.streaming.contains_key(path) && shared.names.insert(path.clone()) {
                self.names.insert(path.clone());
            }
        }
        for path in loose.iter().cloned().chain(tombstoned) {
            if !shared.streaming.contains_key(&path) && shared.decides.insert(path.clone()) {
                self.decides.insert(path);
            }
        }
    }

    /// Whether this pass may still name the loose path `path` in the manifest
    /// it commits: no streamed write has committed on it since the pass
    /// registered it.
    fn names(&self, path: &str) -> bool {
        self.names.contains(path) && self.shared.lock().unwrap().names.contains(path)
    }

    /// Whether this pass still decides `path`: no put, delete or streamed
    /// write has landed on it since the pass registered it.
    fn decides(&self, path: &str) -> bool {
        self.decides.contains(path) && self.shared.lock().unwrap().decides.contains(path)
    }
}

impl Drop for PackingPaths {
    fn drop(&mut self) {
        let mut shared = self.shared.lock().unwrap();
        for path in &self.names {
            shared.names.remove(path);
        }
        for path in &self.decides {
            shared.decides.remove(path);
        }
    }
}

/// ChaCha20-Poly1305 nonce length for the tombstone seal.
const NONCE_LEN: usize = 12;

/// Manifest cache: distinguishes "to be loaded" from "loaded, store has no
/// superblock yet".
enum CacheState {
    /// Nothing is held: nothing was read yet, or a superblock another device
    /// wrote has landed since. Each time is told apart by its own mark, so that
    /// a load begun before one landed is not taken for a load after it
    /// (`PackedObjectStorage::manifest`).
    Unloaded(Arc<()>),
    Loaded(Option<(u64, Arc<Manifest>)>),
}

impl Default for CacheState {
    fn default() -> Self {
        Self::Unloaded(Arc::new(()))
    }
}

/// Record `state`, which a commit of the store made, in `cache`, where that
/// holds an earlier generation. A commit that finishes after a later one of the
/// store has recorded its own never takes the cache back to an earlier one, so
/// the cache holds the latest commit whatever order their tails run in. Where
/// nothing is held, what landed since the commit may be what the store is at:
/// the next read loads it, and a load begun before this is not kept.
fn cache_state(cache: &Mutex<CacheState>, state: Option<(u64, Arc<Manifest>)>) {
    let generation = |state: &Option<(u64, Arc<Manifest>)>| state.as_ref().map(|(generation, _)| *generation);
    let mut cached = cache.lock().unwrap();
    match &*cached {
        CacheState::Unloaded(_) => *cached = CacheState::default(),
        CacheState::Loaded(held) if generation(held) < generation(&state) => *cached = CacheState::Loaded(state),
        CacheState::Loaded(_) => {}
    }
}

/// What a store needs in order to append history: who it writes as, and the
/// db-domain key the segment body is sealed under.
struct LogWriter {
    writer_did: String,
    k_log: [u8; 32],
}

/// The packed store. See the module docs for the layering and semantics.
pub struct PackedObjectStorage<S: LooseObjectSource + 'static> {
    /// Shared rather than owned, because a streaming write outlives the call
    /// that began it: [`begin_stream`] hands back a sink the caller holds
    /// across many `push`es, and that sink writes packs through this same
    /// store. An `Arc` is what lets the sink be `'static` without the store
    /// being copied or the layering being rearranged.
    ///
    /// [`begin_stream`]: ObjectStorage::begin_stream
    inner: Arc<S>,
    k_pack: [u8; 32],
    /// `None` on a store that appends no history — see
    /// [`PackedObjectStorage::with_log`].
    log: Option<Arc<LogWriter>>,
    /// Shared with any live sink, for the same reason `inner` is: the sink
    /// commits a generation, and the store's next read must see it.
    manifest_cache: Arc<Mutex<CacheState>>,
    /// What is loose, read and written through its one gate.
    loose: Loose<S>,
    /// Held by every change to the tombstone set and to the floor record — a
    /// delete, a packing pass reading the set and saving what is left of it, a
    /// streaming write clearing its path — so none of them saves over what
    /// another wrote. Shared with any live sink, which does both too.
    tombstone_lock: Arc<tokio::sync::Mutex<()>>,
    /// The paths the packing passes in flight name and decide ([`InFlight`]).
    /// A put or a delete on a path a pass decides takes it out, so the pass
    /// leaves what landed standing; a delete of a loose path a pass names
    /// tombstones it, as it would a packed file, because by the time the pass
    /// commits it is one.
    packing: Arc<Mutex<InFlight>>,
    /// Held shared by every put, and alone by a packing pass while it lists
    /// what it packs and while it removes each loose original, so a put and
    /// the removal of the original it replaces never cross. A put waits for
    /// one listing or one removal, never for a pass.
    loose_lock: Arc<tokio::sync::RwLock<()>>,
    /// Held by every commit of this store from the check that its base is
    /// still the current generation to the superblock's write
    /// ([`commit_on_base`]), so two commits never both build on one
    /// generation. Shared with any live sink, which commits too.
    commit_lock: Arc<tokio::sync::Mutex<()>>,
    /// What this store's passes have learned of the superblock generations
    /// on its shelf, which retirement decides from ([`Known`]). Shared with
    /// any live sink, which commits and retires too.
    known: Arc<Known>,
    /// Held shared by every write that may put a pack on the shelf before
    /// the commit that names it, from its first pack to its commit, and
    /// alone by compaction, which sweeps every pack no committed manifest
    /// names. So compaction never runs beside a pass, a streamed write or a
    /// commit of this backing: it takes the lock only when no write holds it,
    /// and refuses otherwise (`run_compaction_pass`). Shared with any live
    /// sink, which holds it from `begin_stream` until it is dropped.
    sweep_lock: Arc<tokio::sync::RwLock<()>>,
    /// Where every field above that is shared comes from: one per backing
    /// and pack key in this process ([`PackState`]). Held so that a store
    /// built later over the same backing finds the same one.
    state: Arc<PackState>,
    /// The retiring trees beneath this one, by the generation of the keys
    /// each is under ([`with_retiring`](Self::with_retiring)): where a chunk
    /// whose pack the manifest places in `Manifest::retiring` is read from.
    /// Empty on every store that is not locking its tree again.
    retiring: BTreeMap<u64, Arc<dyn OpenRetiring>>,
}

/// The state the pack layer's rules are kept in: its locks, its claims on
/// paths and its caches.
///
/// The rules hold only while every writer of a backing keeps them in one
/// place, so a process keeps one of these per backing and pack key
/// ([`PackedObjectStorage::over`]), however many stores it builds over that
/// backing: a reload that builds a user's stores again while work on the
/// stores it replaces is still in flight, for one. A store built over another
/// pack key is handed state of its own: its caches would hold what does not
/// open under this one's key. One backing written under two pack keys at once
/// is not a state these rules hold for, whatever they share.
#[derive(Default)]
struct PackState {
    manifest_cache: Arc<Mutex<CacheState>>,
    /// The tombstone set as it rests, whatever the floor says of it.
    tombstone_cache: Mutex<Option<Arc<Tombstones>>>,
    /// The tombstone set less what is below its floor.
    pending: Mutex<Option<Pending>>,
    /// The floor record. Filled once from the shelf and, from then on, only by
    /// what is saved there.
    floor: Mutex<Option<Arc<FloorRecord>>>,
    /// The objects below their floor the log has named, each once.
    superseded: Mutex<BTreeSet<String>>,
    tombstone_lock: Arc<tokio::sync::Mutex<()>>,
    packing: Arc<Mutex<InFlight>>,
    loose_lock: Arc<tokio::sync::RwLock<()>>,
    commit_lock: Arc<tokio::sync::Mutex<()>>,
    known: Arc<Known>,
    sweep_lock: Arc<tokio::sync::RwLock<()>>,
    /// Held by a packing pass for its whole length.
    pass_lock: tokio::sync::Mutex<()>,
    /// Held across each read and rewrite of the held deletes ([`HeldDeletes`]).
    held_lock: tokio::sync::Mutex<()>,
    /// The newest entry of each path this device has seen ([`stamp`]).
    stamps: tokio::sync::Mutex<Stamps>,
    /// Held by a pack arriving through the sealed door while it lands
    /// ([`land_pack`]): the backing's one, whatever the pack key, which a
    /// fetch on open into the same shelf takes too (`crate::landing`).
    landing: Arc<crate::landing::Landing>,
    /// The changes made to the person's files, for whoever runs a pass.
    changes: Changes,
    /// A digest of the pack key the state was made for, so a store over the
    /// same backing under another key is not handed it. A digest, so the map
    /// of every backing's state holds no key.
    key_digest: [u8; 32],
}

/// The [`PackState`] of every backing a store of this process is built over
/// ([`PackedObjectStorage::over`]). Weak, so a state no store or sink holds
/// any longer is dropped, its caches with it, at once: a person who logs out
/// leaves no manifest behind. The entry naming its backing is swept when the
/// next store is built over any backing.
static STATES: std::sync::LazyLock<Mutex<HashMap<Backing, Vec<std::sync::Weak<PackState>>>>> =
    std::sync::LazyLock::new(Mutex::default);

impl PackState {
    /// Count a change that was made at `paths`, where one is the person's.
    fn changed<'p>(&self, mut paths: impl Iterator<Item = &'p str>) {
        let is_theirs = |path: &str| path.strip_prefix(PERSON_TREE_ROOT).is_some_and(|rest| rest.starts_with('/'));
        if paths.any(is_theirs) {
            self.changes.one_more();
        }
    }

    /// The state of `backing` under `k_pack`: the one a live store over it
    /// keeps, or a new one, which the next store over it is handed.
    fn of(backing: &Backing, k_pack: [u8; 32]) -> Arc<Self> {
        let key_digest = Self::key_digest(&k_pack);
        let mut states = STATES.lock().unwrap();
        states.retain(|_, held| {
            held.retain(|state| state.strong_count() > 0);
            !held.is_empty()
        });
        let held = states.entry(backing.clone()).or_default();
        if let Some(state) = held.iter().filter_map(std::sync::Weak::upgrade).find(|state| state.key_digest == key_digest) {
            return state;
        }
        let state = Arc::new(PackState { key_digest, landing: crate::landing::Landing::of(backing), ..PackState::default() });
        held.push(Arc::downgrade(&state));
        state
    }

    /// State no other store is handed, for a store that is its backing's
    /// only writer ([`PackedObjectStorage::new`]).
    fn own(k_pack: &[u8; 32]) -> Arc<Self> {
        Arc::new(PackState { key_digest: Self::key_digest(k_pack), ..PackState::default() })
    }

    /// What tells one pack key's state from another's: SHA-256 over a label
    /// and the key.
    fn key_digest(k_pack: &[u8; 32]) -> [u8; 32] {
        use sha2::Digest as _;
        let mut digest = sha2::Sha256::new();
        digest.update(b"kotton pack state key digest v1");
        digest.update(k_pack);
        digest.finalize().into()
    }
}

impl<S: LooseObjectSource + 'static> PackedObjectStorage<S> {
    /// Wrap `inner`, sealing packs under `k_pack`
    /// (`kotton_crypto::derive_pack_key`).
    ///
    /// The store appends no history in this form. See [`with_log`].
    ///
    /// [`with_log`]: Self::with_log
    ///
    /// The store keeps its rules in state of its own, so it must be the only
    /// writer of `inner`'s backing in this process. A store over a backing
    /// another store may be built over is made with [`over`].
    ///
    /// [`over`]: Self::over
    pub fn new(inner: S, k_pack: [u8; 32]) -> Self {
        Self::with_state(Arc::new(inner), k_pack, PackState::own(&k_pack))
    }

    /// Wrap `inner`, which rests on `backing`, sealing packs under `k_pack`,
    /// keeping the rules in the state every store of this process over
    /// `backing` under `k_pack` keeps them in ([`PackState`]).
    ///
    /// Two stores built this way over one backing are one pack store: a
    /// delete through one waits for a pass through the other, a commit
    /// through one is the next read's through the other, and a stream
    /// through one is out of the other's passes.
    pub fn over(inner: S, k_pack: [u8; 32], backing: &Backing) -> Self {
        Self::with_state(Arc::new(inner), k_pack, PackState::of(backing, k_pack))
    }

    /// This store again, for a sink to hold: the same backing, keys, log and
    /// state.
    fn again(&self) -> Self {
        Self {
            log: self.log.clone(),
            retiring: self.retiring.clone(),
            ..Self::with_state(Arc::clone(&self.inner), self.k_pack, Arc::clone(&self.state))
        }
    }

    fn with_state(inner: Arc<S>, k_pack: [u8; 32], state: Arc<PackState>) -> Self {
        Self {
            loose: Loose { shelf: Arc::clone(&inner), k_pack, state: Arc::clone(&state) },
            inner,
            k_pack,
            log: None,
            manifest_cache: Arc::clone(&state.manifest_cache),
            tombstone_lock: Arc::clone(&state.tombstone_lock),
            packing: Arc::clone(&state.packing),
            loose_lock: Arc::clone(&state.loose_lock),
            commit_lock: Arc::clone(&state.commit_lock),
            known: Arc::clone(&state.known),
            sweep_lock: Arc::clone(&state.sweep_lock),
            state,
            retiring: BTreeMap::new(),
        }
    }

    /// Read the packs the manifest places in a retiring tree of keys
    /// `generation` (`Manifest::retiring`) from `tree`.
    ///
    /// `tree` is a pack store of its own, over its own backing, under the
    /// keys of that generation ([`RetiringTree`]): this store asks it for a
    /// pack's plaintext and never holds its keys. A chunk read from it is
    /// verified against this store's manifest as every chunk is.
    pub fn with_retiring<R: LooseObjectSource + 'static>(
        mut self,
        generation: u64,
        tree: Arc<RetiringTree<R>>,
    ) -> Self {
        self.retiring.insert(generation, tree);
        self
    }

    /// The sweep lock, held shared: by a write that may put a pack on the
    /// shelf before the commit that names it.
    async fn writing(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.sweep_lock.read().await
    }

    /// Append history segments for every packing pass, attributed to
    /// `writer_did` and sealed under `k_log`
    /// (`kotton_crypto::derive_history_log_key`).
    ///
    /// Logging is opt-in at the **store** rather than implied by the format,
    /// because not every store can log. `K_log` derives from `master_secret`,
    /// and a blind storage node holds none — it carries segments without being able
    /// to write or read them, which is the whole point of the inner seal. A
    /// store that cannot log must still be constructible, so this is a separate
    /// step rather than an argument to [`new`].
    ///
    /// [`new`]: Self::new
    pub fn with_log(mut self, writer_did: impl Into<String>, k_log: [u8; 32]) -> Self {
        self.log = Some(Arc::new(LogWriter {
            writer_did: writer_did.into(),
            k_log,
        }));
        self
    }

    /// Canonical manifest key for a caller path: forward slashes, no leading
    /// slash — the same form the blinded layer embeds.
    fn canon(key: &Path) -> String {
        let unix = key.to_string_lossy().replace('\\', "/");
        unix.trim_start_matches('/').to_string()
    }

    /// The packs this store's shelf lists, each name admitted as a [`PackId`]
    /// (kotton #273), for a pass that reads, rewrites or deletes what it
    /// lists: compaction and scan recovery.
    ///
    /// A shelf lists what is on it, and a bucket or a directory may hold a
    /// name the store never wrote. One outside the reserved grammar is named
    /// in the log and left where it is: never read, rewritten or deleted,
    /// since nothing the store wrote is under that name. How many were left
    /// is the second value, which compaction reports
    /// (`CompactSummary::packs_unadmitted`): a name a peer's sync can plant
    /// (`StorageKey` admits `_pack/zz`) is never swept, so it is counted
    /// where the pass that would have swept it reports.
    async fn listed_packs(&self, pass: &str) -> ObjectStorageResult<(BTreeSet<PackId>, usize)> {
        let mut packs = BTreeSet::new();
        let mut unadmitted = 0usize;
        for m in self.inner.list_sealed(Path::new(PACK_PREFIX)).await? {
            if m.is_dir {
                continue;
            }
            match PackId::parse(&m.key) {
                Ok(id) => {
                    packs.insert(id);
                }
                Err(refused) => {
                    tracing::warn!(pass, "{refused}; left as it is");
                    unadmitted += 1;
                }
            }
        }
        Ok((packs, unadmitted))
    }

    // ── manifest state ──────────────────────────────────────────────────────

    /// Read the committed manifest ([`load_committed`]), straight from disk.
    async fn load_state_from_disk(&self) -> ObjectStorageResult<Option<(u64, Manifest)>> {
        Ok(load_committed(&*self.inner, &self.k_pack, &self.known)
            .await?
            .map(|c| (c.base_generation(), c.manifest)))
    }

    /// The current manifest, cached after first load. One loaded while another
    /// device's superblock landed may be the state before it, and is loaded
    /// again: held, it would hide what landed from every read after.
    async fn manifest(&self) -> ObjectStorageResult<Option<(u64, Arc<Manifest>)>> {
        loop {
            let asked = match &*self.manifest_cache.lock().unwrap() {
                CacheState::Loaded(state) => return Ok(state.clone()),
                CacheState::Unloaded(since) => Arc::clone(since),
            };
            let state = self.load_state_from_disk().await?.map(|(gen, m)| (gen, Arc::new(m)));
            let mut cached = self.manifest_cache.lock().unwrap();
            if matches!(&*cached, CacheState::Unloaded(since) if Arc::ptr_eq(since, &asked)) {
                *cached = CacheState::Loaded(state.clone());
                return Ok(state);
            }
        }
    }

    fn invalidate_manifest_cache(&self) {
        *self.manifest_cache.lock().unwrap() = CacheState::default();
    }

    /// Read one chunk by its manifest ref, verifying its digest.
    ///
    /// The digest check is what binds a chunk to its logical position: refs
    /// live in the sealed manifest, so a replica that relocates or swaps pack
    /// bytes cannot make this return the wrong chunk — the read fails instead.
    async fn read_framed_chunk(&self, r: &PackChunkRef) -> ObjectStorageResult<Vec<u8>> {
        let blob = self.inner.get_sealed(r.pack_id.as_path()).await?;
        let plaintext = open_pack(&self.k_pack, &blob)?;
        Self::framed_from_plaintext(&plaintext, r)
    }

    fn framed_from_plaintext(
        plaintext: &[u8],
        r: &PackChunkRef,
    ) -> ObjectStorageResult<Vec<u8>> {
        framed_from_plaintext(plaintext, r)
    }

    /// The plaintext of `pack`, from where `manifest` places it: this shelf,
    /// or the retiring tree its generation names (`Manifest::retiring`).
    /// What is read either way is checked by the caller against the
    /// manifest's digests ([`framed_from_plaintext`]).
    async fn open_placed(&self, manifest: &Manifest, pack: &PackId) -> ObjectStorageResult<Vec<u8>> {
        let Some(generation) = manifest.retiring.get(pack) else {
            let blob = self.inner.get_sealed(pack.as_path()).await?;
            return open_pack(&self.k_pack, &blob);
        };
        match self.retiring.get(generation) {
            Some(tree) => tree.open(pack).await,
            None => Err(ObjectStorageError::BackendError(format!(
                "{pack} is in the retiring tree of keys {generation}, which this store was not given"
            ))),
        }
    }

    /// Reassemble **part** of a packed file: `[offset, offset + length)`.
    ///
    /// This is the read half of the same defect the streaming sink answers on
    /// the write half. A caller fetching a large object in ranges — the IPC
    /// client does, because a whole object exceeds the frame cap — used to make
    /// the daemon read and decrypt the *whole* object once per range, so
    /// serving one object cost time quadratic in its size. At note sizes that
    /// is invisible; at model sizes it never finishes.
    ///
    /// A chunk is only read when the range touches it, so the work is
    /// proportional to what was asked for. The chunk lengths come from the
    /// sealed manifest, so skipping is not a guess about the plaintext: the
    /// running offset is exact, and every chunk that *is* read still has its
    /// digest checked before a byte of it is returned. Skipping a chunk is
    /// therefore not skipping a verification — it is declining to read bytes
    /// nobody asked for.
    ///
    /// Packs are opened lazily and the most recent kept, as in
    /// [`read_packed_file`](Self::read_packed_file).
    async fn read_packed_range(
        &self,
        manifest: &Manifest,
        entry: &FileEntry,
        offset: u64,
        length: u64,
    ) -> ObjectStorageResult<Bytes> {
        let end = offset.saturating_add(length).min(entry.size);
        if offset >= end {
            return Ok(Bytes::new());
        }
        let mut out: Vec<u8> = Vec::with_capacity((end - offset) as usize);
        let mut open: Option<(PackId, Vec<u8>)> = None;
        let mut pos: u64 = 0;
        for r in &entry.chunks {
            // A chunk's framed length carries the one-byte kind tag, so the
            // plaintext it contributes is one byte shorter. A zero-length
            // framed chunk cannot exist — the tag is always there — and is
            // refused rather than quietly treated as empty.
            let framed_len = r.length as u64;
            if framed_len == 0 {
                return Err(ObjectStorageError::BackendError(format!(
                    "manifest records a zero-length chunk in {} — corrupt entry",
                    r.pack_id
                )));
            }
            let plain_len = framed_len - 1;
            let chunk_end = pos + plain_len;
            if chunk_end <= offset {
                pos = chunk_end;
                continue;
            }
            if pos >= end {
                break;
            }

            if open.as_ref().map(|(id, _)| id.as_str()) != Some(r.pack_id.as_str()) {
                open = Some((r.pack_id.clone(), self.open_placed(manifest, &r.pack_id).await?));
            }
            let (_, plaintext) = open.as_ref().unwrap();
            let framed = framed_from_plaintext(plaintext, r)?;
            let (kind, payload) = unframe_chunk(&framed)?;
            if kind != ChunkKind::Data {
                return Err(ObjectStorageError::BackendError(format!(
                    "expected a data chunk in {}, found {kind:?}",
                    r.pack_id
                )));
            }
            if payload.len() as u64 != plain_len {
                return Err(ObjectStorageError::BackendError(format!(
                    "chunk in {} holds {} bytes where the manifest says {plain_len} — refusing \
                     to serve a range positioned by a length that is not true",
                    r.pack_id,
                    payload.len()
                )));
            }
            let from = offset.saturating_sub(pos).min(plain_len) as usize;
            let to = (end - pos).min(plain_len) as usize;
            out.extend_from_slice(&payload[from..to]);
            pos = chunk_end;
        }
        if out.len() as u64 != end - offset {
            return Err(ObjectStorageError::BackendError(format!(
                "range [{offset}, {end}) assembled {} bytes — the chunk lengths in the manifest \
                 do not add up to the size it records",
                out.len()
            )));
        }
        Ok(Bytes::from(out))
    }

    /// Reassemble a packed file from its manifest entry.
    ///
    /// Packs are opened lazily and the most recent kept, so a file whose
    /// chunks were written sequentially costs one 16 MiB open per pack it
    /// spans, not per chunk.
    async fn read_packed_file(&self, manifest: &Manifest, entry: &FileEntry) -> ObjectStorageResult<Bytes> {
        let mut out: Vec<u8> = Vec::with_capacity(entry.size as usize);
        let mut open: Option<(PackId, Vec<u8>)> = None;
        for r in &entry.chunks {
            if open.as_ref().map(|(id, _)| id.as_str()) != Some(r.pack_id.as_str()) {
                open = Some((r.pack_id.clone(), self.open_placed(manifest, &r.pack_id).await?));
            }
            let (_, plaintext) = open.as_ref().unwrap();
            let framed = Self::framed_from_plaintext(plaintext, r)?;
            let (kind, payload) = unframe_chunk(&framed)?;
            if kind != ChunkKind::Data {
                return Err(ObjectStorageError::BackendError(format!(
                    "expected a data chunk in {}, found {kind:?}",
                    r.pack_id
                )));
            }
            out.extend_from_slice(payload);
        }
        if out.len() as u64 != entry.size {
            return Err(ObjectStorageError::BackendError(format!(
                "reassembled {} bytes, manifest says {} — refusing to serve a corrupt file",
                out.len(),
                entry.size
            )));
        }
        Ok(Bytes::from(out))
    }

    // ── tombstones ──────────────────────────────────────────────────────────

    /// The pending deletes, through the gate ([`Loose::pending`]).
    async fn load_tombstones(&self) -> ObjectStorageResult<Arc<Tombstones>> {
        self.loose.pending().await
    }

    /// Take `canon` out of the hands of any packing pass or streamed write in
    /// flight; what held it.
    fn take_out_of_flight(&self, canon: &str) -> TakenOut {
        let mut in_flight = self.packing.lock().unwrap();
        in_flight.decides.remove(canon);
        TakenOut {
            named_by_a_pass: in_flight.names.contains(canon),
            streaming: in_flight.streaming.remove(canon).is_some(),
        }
    }

    /// Whether `canon` is about to be packed: a streamed write is committing
    /// on it, or a packing pass in flight names it and its loose copy is still
    /// there to be packed. Either way, neither decides it any more.
    async fn being_packed(&self, canon: &str) -> ObjectStorageResult<bool> {
        let taken = self.take_out_of_flight(canon);
        if taken.streaming {
            return Ok(true);
        }
        if !taken.named_by_a_pass {
            return Ok(false);
        }
        self.loose.is_at(canon).await
    }

    // ── the packing pass ────────────────────────────────────────────────────

    /// Run one packing pass. See the module docs; the ordering here **is** the
    /// safety argument:
    ///
    /// 1. chunk + write packs (loose untouched)
    /// 2. verify every chunk the new manifest depends on for this pass's files
    /// 3. commit the superblock
    /// 4. save the floor at the count the pass raised, then the tombstone set
    ///    less what that is past
    /// 5. only then delete the loose originals it packed, and no object a put
    ///    or a delete has landed on since the pass listed it
    ///
    /// A pass that stops anywhere leaves a store that opens and reads every
    /// write it acknowledged: before step 3 the previous superblock (or none)
    /// is current and loose objects and tombstones still serve; between 3 and
    /// 4 the loose copies and the tombstones a loose write superseded are both
    /// still there, and loose-first reads serve the loose copy; from the floor
    /// on neither is read, and the committed manifest names every file whose
    /// loose original goes. A re-run deduplicates against the committed
    /// manifest and converges.
    ///
    /// The pass raises the count above everything it lists, and saves it
    /// there, before the locks it lists under go: a put or a delete that lands
    /// while it runs carries that count, and the floor it leaves is not past
    /// it.
    ///
    /// A delete may land while a pass runs. The pass reads the tombstone set
    /// and the loose listing together, and the floor it leaves is past only
    /// what it read, so a delete during the pass still holds after it; a
    /// delete of a path the pass is packing tombstones it, since by the commit
    /// that path is packed.
    ///
    /// A streamed write may commit while a pass runs. The pass commits only on
    /// the generation it built on, and builds again on the current one when a
    /// stream's commit has moved it; each build names no path a stream has
    /// taken since the listing, and applies no tombstone there. Such a path
    /// keeps its own floor: the stream may yet fail, and what is there is then
    /// what the store reads.
    async fn run_pack_pass(&self) -> ObjectStorageResult<PackSummary> {
        // One pass at a time on a store: a delete that packs first is not
        // under the mount's lock, which keeps the other callers apart.
        let _one_pass = self.state.pass_lock.lock().await;
        // The set this pass applies and the loose objects it packs are read
        // under the tombstone lock, and the paths it is about to name are
        // registered before the lock goes: a delete either lands before and is
        // read here, or after and finds its path registered.
        let mut packing = PackingPaths::new(Arc::clone(&self.packing));
        let (tombs, loose, loose_superseded, count, unopened) = {
            let _held = self.tombstone_lock.lock().await;
            let _listing = self.loose_lock.write().await;
            let tombs = self.load_tombstones().await?;
            let (mut loose, superseded) = self.loose.listed().await?;
            loose.sort_by(|a, b| a.path.cmp(&b.path));
            let listed: Vec<String> = loose.iter().map(|e| e.path.clone()).collect();
            packing.register(&listed, tombs.deleted.keys().cloned());
            let counts = loose.iter().map(|e| e.count).chain(tombs.deleted.values().map(|d| d.count));
            let count = match counts.max() {
                Some(highest) => self.loose.raise_above(highest).await?,
                None => 0,
            };
            (tombs, loose, superseded.len(), count, self.loose.record().await?.unopened)
        };
        // One superblock load, since the pass needs both halves of the root
        // pointer: the manifest to build on, and the log head to chain to.
        let (base_gen, reading, base_manifest) = match load_committed(&*self.inner, &self.k_pack, &self.known).await? {
            Some(c) => (c.base_generation(), c.reading(), c.manifest),
            None => (0, ShelfReading::default(), Manifest::new()),
        };

        if loose.is_empty() && tombs.deleted.is_empty() {
            return Ok(PackSummary {
                generation: (base_gen > 0).then_some(base_gen),
                loose_superseded,
                ..Default::default()
            });
        }

        // Dedup index: every chunk the fleet already stores, by content
        // digest. Packs are immutable and never retired by this pass, so a
        // reused ref stays valid. A chunk placed only in a retiring pack is
        // not reused: the tree it is in is retired whole once the standing
        // one holds what it held, and a write that named it would stand on
        // that tree.
        let mut chunk_index: HashMap<String, PackChunkRef> = HashMap::new();
        for entry in base_manifest.files.values() {
            for r in entry.chunks.iter().filter(|r| base_manifest.reusable(r)) {
                chunk_index
                    .entry(r.digest.clone())
                    .or_insert_with(|| r.clone());
            }
        }

        // Chunk every loose file, filling packs as chunks accumulate so
        // memory stays bounded by one pack plus one file. Content packs: the
        // index goes in a pack of its own at the commit. (Compaction holds
        // more: a content writer and an index writer, each up to a pack open,
        // beside the pack it is salvaging — about three packs, where one
        // writer made it about two.)
        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let mut packed: BTreeMap<String, FileEntry> = BTreeMap::new();
        for entry in &loose {
            // Taken by a streamed write since it was listed: the stream
            // names it.
            if !packing.names(&entry.path) {
                continue;
            }
            // Deleted since it was listed: not this pass's to pack.
            let Some(data) = self.loose.get(Path::new(&entry.path)).await? else {
                continue;
            };
            let mut chunks = Vec::new();
            for (off, len) in chunk_boundaries(&data) {
                let framed = frame_chunk(ChunkKind::Data, &data[off..off + len]);
                let digest = chunk_digest(&framed);
                let r = match chunk_index.get(&digest) {
                    Some(existing) => existing.clone(),
                    None => {
                        let r = writer.push(framed, &digest).await?;
                        chunk_index.insert(digest, r.clone());
                        r
                    }
                };
                chunks.push(r);
            }
            packed.insert(
                entry.path.clone(),
                FileEntry {
                    size: data.len() as u64,
                    modified: entry.modified.or_else(now_secs),
                    chunks,
                    keep_versions: false,
                },
            );
        }

        // Build the new state on the base and commit it. A commit that lands
        // in between — a streamed write's — moves the current generation past
        // the base, and this one is not made over it: the pass builds again on
        // the generation now current, so the new state keeps what that commit
        // wrote. Each build names only the paths the pass still names, and
        // applies only the tombstones it still decides.
        let (mut base_gen, mut reading, mut base_manifest) = (base_gen, reading, base_manifest);
        let mut builds = 0;
        let (generation, packs_written, committed_key, new_manifest, planned, settled) = loop {
            let mut new_manifest = base_manifest.clone();
            let mut planned: Vec<String> = Vec::with_capacity(packed.len());
            for (path, entry) in &packed {
                if packing.names(path) {
                    new_manifest.files.insert(path.clone(), entry.clone());
                    planned.push(path.clone());
                }
            }

            // Apply pending deletes — except where a loose write this pass
            // packed has superseded the tombstone (delete-then-recreate), and
            // where a put, a delete or a streamed write has landed on the
            // path since the pass read the set: what landed is newer.
            let packed_now: BTreeSet<&str> = planned.iter().map(String::as_str).collect();
            let mut deleted_paths: Vec<Deletes> = Vec::new();
            // What this commit settles: every path it names, and every
            // delete it applies.
            let mut settled: BTreeSet<String> = planned.iter().cloned().collect();
            for (path, delete) in &tombs.deleted {
                if packing.decides(path) && !packed_now.contains(path.as_str()) {
                    settled.insert(path.clone());
                    if new_manifest.files.remove(path).is_some() {
                        deleted_paths.push(Deletes { path: path.clone(), at: delete.at, for_good: None });
                    }
                }
            }
            // What this pass superseded, kept where the file keeps its versions
            // and released where it does not — including a file this pass
            // deleted.
            if unopened {
                // No floor says that what this pass packs is the newer, so what
                // it displaces is kept as a version, the file's switch on.
                let mut keeping = base_manifest.clone();
                for path in &planned {
                    if let Some(before) = keeping.files.get_mut(path) {
                        before.keep_versions |= before.content_id() != packed[path].content_id();
                    }
                }
                keep_what_was_superseded(&keeping, &mut new_manifest);
            } else {
                keep_what_was_superseded(&base_manifest, &mut new_manifest);
            }

            // The tail — segment, manifest, packs, verification, superblock —
            // is `commit_new_state`, shared with the streaming ingest so the
            // two cannot drift on the ordering that keeps a crash lossless.
            let intact = "loose originals left in place";
            match commit_new_state(
                &self.loose,
                self.log.as_deref(),
                &mut writer,
                &base_manifest,
                &mut new_manifest,
                base_gen,
                &planned,
                &mut deleted_paths,
                &mut [],
                &mut BTreeMap::new(),
                intact,
                None,
            )
            .await?
            {
                Ok((generation, packs_written, key)) => {
                    break (generation, packs_written, key, new_manifest, planned, settled)
                }
                Err(moved) => {
                    builds += 1;
                    if builds >= BUILDS_ON_A_MOVED_BASE {
                        return Err(moved.refused("packing pass", intact));
                    }
                    (base_gen, reading, base_manifest) =
                        match load_committed(&*self.inner, &self.k_pack, &self.known).await? {
                            Some(c) => (c.base_generation(), c.reading(), c.manifest),
                            None => (0, ShelfReading::default(), Manifest::new()),
                        };
                }
            }
        };

        // The commit is durable. Record it before anything is retired: every
        // object and every tombstone this pass read was packed or applied by
        // the commit, or superseded by a loose write the commit now names,
        // except on a path the commit did not settle. So the floor goes past
        // all but those, and then the set keeps only what it is not past.
        {
            let _held = self.tombstone_lock.lock().await;
            cache_state(&self.manifest_cache, Some((generation, Arc::new(new_manifest))));
            let unsettled =
                loose.iter().map(|e| &e.path).chain(tombs.deleted.keys()).filter(|path| !settled.contains(*path));
            self.loose.floor_after_a_pass(count, unsettled).await?;
            self.loose.clear_pending().await?;
        }

        // Now — and only now — retire the loose side: each original this pass
        // packed, and nothing a put, a delete or a streamed write has landed
        // on since. A put cannot land between the check and the removal.
        let mut loose_deleted = 0usize;
        for path in &planned {
            let _removing = self.loose_lock.write().await;
            if !packing.decides(path) {
                continue;
            }
            match self.inner.delete(Path::new(path)).await {
                Ok(()) => loose_deleted += 1,
                Err(ObjectStorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        drop(packing);
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }

        Ok(PackSummary {
            files_packed: planned.len(),
            packs_written,
            loose_deleted,
            loose_superseded,
            generation: Some(generation),
        })
    }

    // ── the compaction pass ─────────────────────────────────────────────────

    /// Run one compaction pass. As with the packing pass, the ordering **is**
    /// the safety argument — and here it is four steps, not three:
    ///
    /// 1. rewrite live chunks out of the packs being reclaimed, into fresh ones
    /// 2. read the fresh packs back; confirm each opens and holds what is claimed
    /// 3. commit a superblock naming them
    /// 4. only then retire the old packs
    ///
    /// A crash anywhere loses nothing. Before step 3 the previous superblock is
    /// still current and still points at the originals, which are untouched —
    /// the freshly written packs are merely unreferenced, and the next pass
    /// sweeps them. Between 3 and 4 both copies exist and every read resolves
    /// through the committed manifest. Re-running converges either way.
    /// (A crash of this process. What a loss of power leaves is the shelf's:
    /// this crate's README, "When a pass is cut off".)
    ///
    /// This is the **only** operation in the pack layer that deletes user data.
    /// A liveness miscalculation loses it permanently, and git, restic and borg
    /// have each shipped a GC bug of exactly this shape — which is why the
    /// read-back is unconditional and why the manifest is re-checked against the
    /// retirement set before anything is unlinked.
    ///
    /// **Runs alone beside this store's own writes.** A pack that no committed
    /// manifest references is treated as reclaimable, so a packing pass, a
    /// streamed write or a commit running beside it, whose packs are written
    /// but not yet committed, would look exactly like crash debris. So the
    /// pass holds the sweep lock alone for its whole length, which every pass,
    /// stream and commit of the store holds shared, in every store of this
    /// process over the backing ([`PackState`]). A pack written through the
    /// sealed door (`put_sealed`) takes no sweep lock: keeping it apart from
    /// compaction is the caller's. It takes the lock only if no write holds it, and
    /// otherwise refuses, having read and swept nothing: compaction is never
    /// urgent, and a pass that waited would hold back every write that came
    /// after it, a stream's among them, until the writes before it finished.
    ///
    /// **Reconciles first where the shelf holds a segment its base was not
    /// made from** ([`Self::unread_segments`]), so what it counts as live
    /// includes what every log entry here names. The cost of knowing is that
    /// each pass of a store that logs reads and opens every index pack on its
    /// shelf once, and no content pack; a reconcile works from that same read.
    async fn run_compaction_pass(&self) -> ObjectStorageResult<CompactSummary> {
        let Ok(_alone) = self.sweep_lock.try_write() else {
            return Err(ObjectStorageError::WriteInProgress(
                "compaction not run: a write on this backing has packs on the shelf no commit names yet; \
                 nothing was swept, and the next pass runs once it has committed"
                    .into(),
            ));
        };
        let Some(mut committed) = load_committed(&*self.inner, &self.k_pack, &self.known).await? else {
            // Nothing committed means no manifest, so no pack can be *proven*
            // dead. A store that has only ever written loose objects compacts
            // to a no-op rather than sweeping packs it cannot account for.
            return Ok(CompactSummary::default());
        };
        // A sync pass cut off between landing another device's superblock and
        // its reconcile leaves this store on a state that does not name what
        // this device wrote. That is read in before anything is deleted for
        // not being named, and a reconcile that fails ends the pass here. It
        // takes the commit lock and never the sweep lock, which is held.
        if let Some(scan) = self.unread_segments(&committed.manifest).await? {
            let base = (committed.base_generation(), committed.reading(), committed.manifest);
            self.reconcile_scanned(base, scan, now_secs().unwrap_or(0)).await?;
            let Some(reconciled) = load_committed(&*self.inner, &self.k_pack, &self.known).await? else {
                return Ok(CompactSummary::default());
            };
            committed = reconciled;
        }
        // Compaction deletes what the manifest it reads does not name. A
        // present generation whose manifest was refused names packs no
        // readable manifest may name, so while one is present, wherever it
        // sorts, this pass deletes nothing (the rule in the module doc).
        //
        // This is the full check, and it is compaction's alone: every present
        // generation's manifest is read, timed to this pass, before anything
        // is deleted. A held finding is what the key is as written, and is
        // kept ([`Known`]); adoptable and neither are a reading of the shelf
        // now, which this pass's retirement decides from and which goes no
        // further (`retire_superseded`). A read that fails otherwise
        // refuses the pass.
        let mut reading = ShelfReading { check: true, ..ShelfReading::default() };
        // What each adoptable generation names, newest first, for the rule
        // below: this pass deletes nothing a generation it keeps names.
        let mut adoptable_named: Vec<(u64, BTreeSet<PackId>)> = Vec::new();
        for (generation, key) in superblock_keys(&*self.inner).await? {
            match held_generation(&*self.inner, &self.k_pack, &key).await? {
                Checked::Held(why) => {
                    self.known.learn(&key, Standing::Held(why.clone()));
                    return Err(ObjectStorageError::BackendError(format!(
                        "compaction not run: generation {generation} ({key}) is held, its manifest \
                         refused ({why}); the packs only it names are kept, and compaction stays off \
                         until it is repaired"
                    )));
                }
                Checked::Adoptable(named) => {
                    reading.adoptable.insert(key);
                    adoptable_named.push((generation, named));
                }
                Checked::Neither => {
                    reading.neither.insert(key);
                }
            }
        }
        // Numbered above every superblock the load walked past, torn ones
        // among them (kotton #368), as a pack pass is.
        let base_gen = committed.base_generation();
        let Committed {
            superblock: sb,
            manifest: base_manifest,
            ..
        } = committed;

        // Live = every chunk the current files depend on, deduplicated by
        // digest. The manifest's own chunk is deliberately absent: this pass
        // writes a fresh manifest, so the old chunk is dead by construction.
        //
        // One that is in two packs is live in the one on this device, where
        // only one is: what is salvaged, and what a ref is moved to, is read
        // from here.
        let (on_disk, packs_unadmitted) = self.listed_packs("compaction").await?;
        let mut live: BTreeMap<String, PackChunkRef> = BTreeMap::new();
        let mut name = |r: &PackChunkRef| {
            let held = live.entry(r.digest.clone()).or_insert_with(|| r.clone());
            if !on_disk.contains(&held.pack_id) && on_disk.contains(&r.pack_id) {
                *held = r.clone();
            }
        };
        for entry in base_manifest.files.values() {
            for r in &entry.chunks {
                name(r);
            }
        }

        // Retained losing versions are live too. Without this the chunks a
        // conflict preserved are unreferenced, and this pass is what would
        // destroy the write the merge deliberately kept.
        for entries in base_manifest.conflicts.values() {
            for entry in entries {
                for r in &entry.chunks {
                    name(r);
                }
            }
        }

        // Kept versions are live too, for the same reason and in the same way:
        // a file that keeps its versions has asked for exactly these chunks to
        // outlive the write that superseded them. This is the line that makes
        // the switch mean something, and turning the switch off is what removes
        // them from this set — after which the pass reclaims them like any
        // other dead chunk.
        for entries in base_manifest.versions.values() {
            for entry in entries {
                for r in &entry.chunks {
                    name(r);
                }
            }
        }

        // And the files deleted and still kept: what holds them until they are
        // put back, deleted for good, or expire is that they are named here.
        for r in base_manifest.deleted_entries().flat_map(|entry| &entry.chunks) {
            name(r);
        }

        // Packs are fixed-size, so capacity is the denominator for every live
        // fraction and no pack has to be opened to be measured.
        let capacity = crate::pack::max_payload();

        // History segments are live too, and the manifest names them: `log` is
        // the liveness set. A segment chunk *not* listed there is collectable —
        // which is exactly how a snapshot retires the segments it subsumes,
        // by writing a shorter list.
        for r in &base_manifest.log {
            name(r);
        }

        let mut live_bytes: HashMap<PackId, usize> = HashMap::new();
        for r in live.values() {
            *live_bytes.entry(r.pack_id.clone()).or_default() +=
                CHUNK_LEN_BYTES + r.length as usize;
        }

        // Two populations, handled differently.
        //
        // *Dead* — no live chunk points into it at all: wholly superseded, or
        // debris from a pass that wrote packs and crashed before committing.
        // Nothing references these, so they need no manifest rewrite and no
        // commit; they are simply unlinked.
        //
        // A pack with no live byte is dead *to the base*. Whether this pass
        // may delete it is decided below, against every generation the pass
        // keeps: the pack holding the base's own manifest chunk is the first
        // case, with no live data bytes and the store's root pointer.
        let unreferenced: BTreeSet<PackId> = on_disk
            .iter()
            .filter(|id| live_bytes.get(*id).copied().unwrap_or(0) == 0)
            .cloned()
            .collect();

        // *Sparse* — partly live, below the threshold. These need the full
        // four-step dance because their live chunks must survive.
        let sparse: BTreeSet<PackId> = on_disk
            .iter()
            .filter(|id| {
                let b = live_bytes.get(*id).copied().unwrap_or(0);
                b > 0 && (b as f64) / (capacity as f64) < COMPACT_LIVE_FRACTION
            })
            .cloned()
            .collect();

        // Convergence guard, and the real economics of this operation: **a pack
        // occupies `PACK_SIZE` on disk however little of it is live**, because
        // the padding is inside the AEAD. So rewriting one sparse pack
        // into one fresh pack reclaims exactly nothing — compaction pays only
        // when it ends with *fewer packs than it started with*. Without this
        // guard a store of small, fully-live files would also rewrite itself
        // into an identical shape on every pass, forever, since a sparsely
        // filled pack reads as "mostly dead" by capacity even when every byte
        // in it is live.
        //
        // The replacement count is the packs needed to hold the salvage; the
        // manifest rides along in the last of them when it fits, which is the
        // normal case (a manifest is small against 16 MiB).
        let salvage_bytes: usize = sparse.iter().filter_map(|id| live_bytes.get(id)).sum();
        let replacement_packs = salvage_bytes.div_ceil(capacity).max(1);
        // A pack owed removal is rewritten whatever that reclaims: it holds a
        // chunk of a file let go of (`Manifest::owed`).
        let named = packs_named(&base_manifest);
        let mut to_retire: BTreeSet<PackId> =
            base_manifest.owed.iter().filter(|p| on_disk.contains(*p) && named.contains(*p)).cloned().collect();
        if replacement_packs < sparse.len() {
            to_retire.extend(sparse);
        }
        let rewrite = !to_retire.is_empty();

        // **This pass deletes nothing that a generation it keeps names**
        // (kotton #423, the rule in the module doc). After it, retirement
        // keeps two adoptable generations: with a rewrite, the commit this
        // pass makes and the base, whose packs are then the fallback's; with
        // none, the base and the adoptable generation below it. Every pack one
        // of those names stays, whatever its live fraction: the base's own
        // manifest pack, every sparse pack the rewrite salvages out of, and a
        // pack only the fallback still names. What only the base names is
        // reclaimed by a later pass, once a newer commit has taken its place
        // as the fallback. The check above read each of these manifests, so
        // no new read decides it. A twin at a kept generation's number,
        // committed by another device, has its packs kept by this pass too;
        // retirement counts superblocks, so the twin itself may go, and what
        // only it named goes at the pass after.
        let kept_after = if rewrite { 1 } else { 2 };
        let mut kept_generations: Vec<u64> = Vec::new();
        for (generation, _) in &adoptable_named {
            if kept_generations.contains(generation) {
                continue;
            }
            if kept_generations.len() == kept_after {
                break;
            }
            kept_generations.push(*generation);
        }
        let protected: BTreeSet<PackId> = adoptable_named
            .iter()
            .filter(|(generation, _)| kept_generations.contains(generation))
            .flat_map(|(_, named)| named.iter().cloned())
            .collect();
        let dead: BTreeSet<PackId> = unreferenced.difference(&protected).cloned().collect();

        // Sweeping needs no commit — this is the crash-debris path. With no
        // rewrite it happens now; with one it waits until the rewrite has
        // committed, so a pass that fails retires nothing at all.
        let mut packs_retired = 0usize;
        if !rewrite {
            for pack_id in &dead {
                self.inner.delete_sealed(pack_id.as_path()).await?;
                packs_retired += 1;
            }
        }

        if !rewrite {
            return Ok(CompactSummary {
                packs_retired,
                packs_unadmitted,
                generation: Some(sb.generation),
                ..Default::default()
            });
        }

        // 1. Salvage. Chunks are read in offset order so each doomed pack is
        //    opened once. File content goes to content packs and everything
        //    else — segments — to index packs, so a compacted store keeps the
        //    split a device keeps the index by ([`CONTENT_PACK_PREFIX`]).
        let mut writer = PackWriter::new(Arc::clone(&self.inner), self.k_pack);
        let mut content = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let mut moved: HashMap<String, PackChunkRef> = HashMap::new();
        let mut packs_rewritten = 0usize;
        for pack_id in &to_retire {
            let mut refs: Vec<&PackChunkRef> =
                live.values().filter(|r| &r.pack_id == pack_id).collect();
            if refs.is_empty() {
                continue;
            }
            refs.sort_by_key(|r| r.offset);
            let blob = self.inner.get_sealed(pack_id.as_path()).await?;
            let plaintext = open_pack(&self.k_pack, &blob)?;
            for r in refs {
                let framed = Self::framed_from_plaintext(&plaintext, r)?;
                let is_data = matches!(unframe_chunk(&framed), Ok((ChunkKind::Data, _)));
                let new_ref = if is_data {
                    content.push(framed, &r.digest).await?
                } else {
                    writer.push(framed, &r.digest).await?
                };
                moved.insert(r.digest.clone(), new_ref);
            }
            packs_rewritten += 1;
        }

        // Repoint: a chunk that moved takes its new ref wherever it is named
        // ([`Manifest::refs_mut`]), a segment's in the log as a file's, and
        // anything else keeps the ref it had, because its pack survives this
        // pass. A chunk named in two packs is salvaged from one; where it was
        // the other that is rewritten, its refs there take the place that
        // stays.
        let mut new_manifest = base_manifest.clone();
        for r in new_manifest.refs_mut() {
            let stays = || live.get(&r.digest).filter(|_| to_retire.contains(&r.pack_id));
            if let Some(new_ref) = moved.get(&r.digest).or_else(stays) {
                *r = new_ref.clone();
            }
        }

        // Same reason as the packing pass: the generation is stamped inside the
        // manifest before it is sealed, so a recovery scan can order it.
        let generation = base_gen + 1;
        new_manifest.generation = generation;

        let manifest_framed = new_manifest.to_chunk()?;
        let manifest_digest = chunk_digest(&manifest_framed);
        let manifest_ref = writer.push(manifest_framed, &manifest_digest).await?;
        content.flush().await?;
        writer.flush().await?;
        let packs_written = writer.written.len() + content.written.len();


        // The liveness check against the failure mode that matters here.
        // If any surviving reference still points into a doomed pack, the
        // salvage was incomplete and the pass must not proceed.
        for entry in new_manifest.files.values() {
            for r in &entry.chunks {
                if to_retire.contains(&r.pack_id) {
                    return Err(ObjectStorageError::BackendError(format!(
                        "compaction refused: a file still references pack {} slated for \
                         retirement; no pack retired",
                        r.pack_id
                    )));
                }
            }
        }
        for r in &new_manifest.log {
            if to_retire.contains(&r.pack_id) {
                return Err(ObjectStorageError::BackendError(format!(
                    "compaction refused: a history segment still points into pack {} slated \
                     for retirement; no pack retired",
                    r.pack_id
                )));
            }
        }
        for entries in new_manifest.versions.values() {
            for r in entries.iter().flat_map(|e| &e.chunks) {
                if to_retire.contains(&r.pack_id) {
                    return Err(ObjectStorageError::BackendError(format!(
                        "compaction refused: a kept version of a file still references pack \
                         {} slated for retirement; no pack retired",
                        r.pack_id
                    )));
                }
            }
        }

        for kept in new_manifest.deleted.values() {
            for r in kept.iter().flat_map(|d| &d.entry.chunks) {
                if to_retire.contains(&r.pack_id) {
                    return Err(ObjectStorageError::BackendError(format!(
                        "compaction refused: a deleted file still kept references \
                         pack {} slated for retirement; no pack retired",
                        r.pack_id
                    )));
                }
            }
        }

        // 2. Verify — read the fresh packs back before anything is unlinked.
        let mut by_pack: BTreeMap<PackId, Vec<PackChunkRef>> = BTreeMap::new();
        for r in moved.values() {
            by_pack.entry(r.pack_id.clone()).or_default().push(r.clone());
        }
        by_pack
            .entry(manifest_ref.pack_id.clone())
            .or_default()
            .push(manifest_ref.clone());
        for (pack_id, refs) in &by_pack {
            let blob = self.inner.get_sealed(pack_id.as_path()).await?;
            let plaintext = open_pack(&self.k_pack, &blob)?;
            for r in refs {
                Self::framed_from_plaintext(&plaintext, r).map_err(|e| {
                    ObjectStorageError::BackendError(format!(
                        "compaction read-back failed, no pack retired: {e}"
                    ))
                })?;
            }
        }
        let readback = Manifest::from_chunk(&self.read_framed_chunk(&manifest_ref).await?)?;
        if readback != new_manifest {
            return Err(ObjectStorageError::BackendError(
                "compaction manifest read-back mismatch, no pack retired".into(),
            ));
        }

        // 3. Commit.
        let committed_key = commit_on_base(&self.loose, base_gen, manifest_ref)
            .await?
            .map_err(|moved| moved.refused("compaction", "no pack retired"))?;
        // The state is this one from the superblock's write on, whatever
        // becomes of the deletes below: one that fails ends the pass, and
        // what it left the next pass sweeps.
        cache_state(&self.manifest_cache, Some((generation, Arc::new(new_manifest))));

        // 4. Committed; now — and only now — reclaim: what is dead to the base
        //    and named by no generation this pass keeps. The packs salvaged
        //    out of, and the pack that held the base's manifest, are the
        //    base's, and the base is the fallback the commit just made stands
        //    on, so they stay until a later pass finds the base no longer
        //    kept (kotton #423). Nothing the commit names is in either set:
        //    the check above refused the pass otherwise.
        for pack_id in to_retire.iter().chain(&dead).filter(|p| !protected.contains(*p)) {
            self.inner.delete_sealed(pack_id.as_path()).await?;
            packs_retired += 1;
        }
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }

        Ok(CompactSummary {
            packs_rewritten,
            packs_written,
            packs_retired,
            chunks_kept: moved.len(),
            packs_unadmitted,
            generation: Some(generation),
        })
    }
}

/// Live fraction below which a pack is worth rewriting. A starting value:
/// append-mostly corpora (photos) rarely trip it, churny ones do so
/// regularly.
const COMPACT_LIVE_FRACTION: f64 = 0.5;

/// What a scan of the pack set found that the store can read
/// ([`PackedObjectStorage::scan_log_and_manifests`]).
struct ScannedLog {
    /// Each segment once, with the ref placing the first copy met and its
    /// [name](SegmentName).
    segments: Vec<(PackChunkRef, SegmentName, Segment)>,
    /// Every segment chunk opened, each copy included, by its digest, to the
    /// name of the segment it holds.
    chunk_names: BTreeMap<String, SegmentName>,
    /// Every manifest that opened.
    manifests: Vec<Manifest>,
}

/// Default full-detail window: recent history stays segment-by-segment.
/// Apple's Time Machine keeps hourly backups for 24 hours before thinning, and
/// the same shape applies here — the last day is where a user actually reaches
/// for "undo".
pub const DEFAULT_KEEP_FULL_SECS: u64 = 24 * 60 * 60;

impl<S: LooseObjectSource + 'static> PackedObjectStorage<S> {
    // ── snapshotting ────────────────────────────────────────────────────────

    /// Collapse the log. See [`ObjectStorage::snapshot`] for the contract.
    ///
    /// The snapshot is written as an ordinary segment and appended like any
    /// other, then the live set is rewritten to `[snapshot] + retained tail`.
    /// Nothing is unlinked here: the subsumed segments simply stop being named
    /// by the manifest, which is what makes them collectable, and compaction
    /// reclaims their bytes on its own schedule. Separating "no longer live"
    /// from "bytes reclaimed" is the same discipline as verify-before-delete — the pass that
    /// decides something is dead is never the pass that deletes it.
    /// `record_rows` decides what happens to the record-changeset entries
    /// (`Entry::Record`) in the segments this pass subsumes:
    /// - `Some(rows)` — a **bounding** snapshot: drop the subsumed record entries
    ///   and emit `rows` (the caller's current merged record state) as the new
    ///   base, so record history stays bounded alongside objects.
    /// - `None` — **preserve**: carry every subsumed record entry forward
    ///   verbatim. This is the `purge` path — it erases one object path, and must
    ///   not discard the unrelated record history stored in the same log.
    async fn run_snapshot_pass(
        &self,
        keep_full_secs: u64,
        exclude: Option<&str>,
        record_rows: Option<&[Vec<u8>]>,
    ) -> ObjectStorageResult<Option<SnapshotSummary>> {
        let Some(log) = &self.log else {
            return Ok(None);
        };
        let Some(committed) = load_committed(&*self.inner, &self.k_pack, &self.known).await? else {
            return Ok(None);
        };
        let base_gen = committed.base_generation();
        let reading = committed.reading();
        let mut manifest = committed.manifest;
        if manifest.log.is_empty() {
            return Ok(None);
        }

        // Read the log, keeping each segment beside the ref that places it, so
        // the retained tail can be rebuilt as it stands, and its name, which is
        // what the snapshot's parents say.
        let mut segments: Vec<(PackChunkRef, Segment)> = Vec::with_capacity(manifest.log.len());
        let mut names: Vec<SegmentName> = Vec::with_capacity(manifest.log.len());
        for r in &manifest.log {
            let framed = self.read_framed_chunk(r).await?;
            let (name, segment) = Segment::open_named(&log.k_log, &framed)?;
            names.push(name);
            segments.push((r.clone(), segment));
        }

        // A segment's time is the newest thing in it. Derived rather than
        // stamped on the segment, so the format needs no extra field to
        // support a retention policy that may yet change.
        let seg_at = |s: &Segment| s.entries.iter().map(|e| e.at()).max().unwrap_or(0);
        // Zero means "retain nothing", stated rather than derived: a horizon of
        // `now` would otherwise keep or drop a segment depending on whether its
        // timestamp landed in this second.
        let retained: Vec<(PackChunkRef, Segment)> = if keep_full_secs == 0 {
            Vec::new()
        } else {
            let horizon = now_secs().unwrap_or(0).saturating_sub(keep_full_secs);
            segments
                .iter()
                .filter(|(_, s)| seg_at(s) >= horizon)
                .cloned()
                .collect()
        };
        if retained.len() == segments.len() && exclude.is_none() {
            // Everything is inside the window; collapsing would discard
            // granularity and gain nothing.
            return Ok(Some(SnapshotSummary {
                segments_retained: retained.len(),
                generation: base_gen,
                ..Default::default()
            }));
        }

        // Replay everything, then express the result as a segment. Only live
        // paths are recorded; see the trait docs for why omitting old deletions
        // is safe.
        let state = crate::replay::replay(
            &names
                .iter()
                .cloned()
                .zip(segments.iter().map(|(_, s)| s.clone()))
                .collect::<Vec<_>>(),
        );
        let generation = base_gen + 1;
        let mut snapshot = Segment::new(log.writer_did.clone(), generation);
        snapshot.snapshot = true;
        snapshot.parents = names;
        // A file that keeps its versions is **carried, not collapsed**. Its
        // versions are named by the log's own entries — no second model — so a
        // snapshot that re-expressed its history as one live-state entry would
        // unname every version it keeps while its bytes stayed kept. Its
        // entries are carried forward verbatim below instead, and the union of
        // entries for that path is then exactly what it was before this pass:
        // replay is a function of that set, so it reaches the same answer.
        let mut kept: BTreeSet<String> = manifest
            .files
            .iter()
            .filter(|(p, e)| e.keep_versions && exclude != Some(p.as_str()))
            .map(|(p, _)| p.clone())
            .collect();
        // So is a path a file was deleted from within the term: the delete is
        // what a device that was away reads to delete it too, and what a put
        // back names. After the term, counted from when this device first held
        // the delete, it is carried only for one of the reasons below.
        let now = now_secs().unwrap_or(0);
        let deletes = deletes_in(segments.iter().map(|(_, s)| s));
        let held = self.first_held(deletes.iter().map(|d| (d.id.clone(), now))).await?;
        let carried = deletes
            .iter()
            .filter(|d| exclude != Some(d.path) && (exclude.is_none() || d.renamed_to != exclude))
            .filter(|d| held.within(&d.id, DELETED_KEPT_SECS, now));
        kept.extend(carried.map(|d| d.path.to_owned()));
        // And a path with a conflict not settled yet: one entry for what is
        // shown there would leave what is held named by nothing.
        kept.extend(manifest.conflicts.keys().filter(|p| exclude != Some(p.as_str())).cloned());
        // And one with a conflict settled: what was released is held by no
        // device because an entry names it, and a drive keeps the released
        // write for good.
        let settled = chosen_again(segments.iter().map(|(_, s)| s));
        kept.extend(settled.into_iter().filter(|p| exclude != Some(*p)).map(str::to_owned));
        // The two paths of a rename are carried together: what was written at
        // the first names the versions kept at the second, and a delete that
        // says where the file went is read beside the write that arrived.
        let renames: Vec<(&str, &str)> =
            segments.iter().flat_map(|(_, s)| renames_in(s)).filter(|(from, to)| exclude != Some(from) && exclude != Some(to)).collect();
        let mut carried_with: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (from, to) in renames {
            carried_with.entry(from).or_default().push(to);
            carried_with.entry(to).or_default().push(from);
        }
        let mut next: Vec<String> = kept.iter().cloned().collect();
        while let Some(path) = next.pop() {
            for other in carried_with.get(path.as_str()).into_iter().flatten() {
                if kept.insert((*other).to_owned()) {
                    next.push((*other).to_owned());
                }
            }
        }
        for (path, v) in state.live() {
            if exclude == Some(path) || kept.contains(path) {
                continue;
            }
            snapshot.entries.push(HistoryEntry::ObjectWrite {
                path: path.to_string(),
                digest: v.digest.clone().unwrap_or_default(),
                size: v.size,
                // The snapshot *is* the base state, so its entries claim no
                // predecessor: nothing before it survives to be a parent. A
                // write that came after a delete says so still: the delete
                // may be in a segment a drive kept, and it did not delete
                // this.
                parent: v.parent.clone().filter(|p| is_delete_id(p)),
                at: v.at,
                // Nor where it came from, for the same reason. A file whose
                // written-from matters to a person keeps its versions, and its
                // entries are carried below rather than collapsed here.
                written_from: None,
                // Nor the name it had: the path is the one the file has.
                renamed_from: None,
            });
        }
        let files_captured = snapshot.entries.len()
            + kept
                .iter()
                .filter(|p| state.current.get(*p).is_some_and(|v| !v.is_delete()))
                .count();

        // Fold the record log into the same snapshot segment. The
        // subsumed segments' `Entry::Record` payloads would otherwise vanish when
        // they drop out of `manifest.log`, so either re-express them as the
        // caller's current merged state (bounding) or carry them verbatim
        // (preserving) — see this fn's docs and the trait's `snapshot`/`purge`.
        let subsumed = |segments: &[(PackChunkRef, Segment)]| -> Vec<Segment> {
            let retained_digests: std::collections::HashSet<&str> =
                retained.iter().map(|(r, _)| r.digest.as_str()).collect();
            segments
                .iter()
                .filter(|(r, _)| !retained_digests.contains(r.digest.as_str()))
                .map(|(_, s)| s.clone())
                .collect()
        };
        // Oldest first, by the moment replay orders them by: an entry's place
        // in its segment is part of that, and the order of the log is only the
        // order a scan met its segments in once the store has reconciled.
        let mut carried: Vec<((u64, String, u64, usize), HistoryEntry)> = Vec::new();
        for seg in subsumed(&segments) {
            for (place, entry) in seg.entries.into_iter().enumerate() {
                if entry.path().is_some_and(|p| kept.contains(p)) {
                    carried.push(((entry.at(), seg.writer.clone(), seg.seq, place), entry));
                }
            }
        }
        // A purge takes the write of a rename to the path it purges, and the
        // delete the file left behind stays: it lets go of the file for good,
        // so nothing the purge erased is kept as deleted at the earlier name.
        if exclude.is_some() {
            let let_go: Vec<_> = carried
                .iter()
                .filter_map(|((at, writer, seq, place), entry)| match entry {
                    HistoryEntry::ObjectDelete { path, parent, renamed_to, .. } if renamed_to.as_deref() == exclude => Some((
                        (*at, writer.clone(), *seq, *place),
                        HistoryEntry::ObjectDelete {
                            path: path.clone(),
                            parent: Some(delete_id(path, parent.as_deref(), *at)),
                            at: *at,
                            renamed_to: None,
                        },
                    )),
                    _ => None,
                })
                .collect();
            carried.extend(let_go);
        }
        carried.sort_by(|a, b| a.0.cmp(&b.0));
        snapshot.entries.extend(carried.into_iter().map(|(_, entry)| entry));
        let records_captured = match record_rows {
            Some(rows) => {
                // Bounding: the caller's current merged state replaces the
                // subsumed record entries. Stamped `now`, as a fresh append is.
                let at = now_secs().unwrap_or(0);
                for payload in rows {
                    snapshot.entries.push(HistoryEntry::Record {
                        payload: payload.clone(),
                        at,
                    });
                }
                rows.len()
            }
            None => {
                // Preserve: re-emit each subsumed segment's record entries as they
                // stood, timestamp included — nothing about the records changes.
                let mut carried = 0;
                for seg in subsumed(&segments) {
                    for entry in seg.entries {
                        if matches!(entry, HistoryEntry::Record { .. }) {
                            snapshot.entries.push(entry);
                            carried += 1;
                        }
                    }
                }
                carried
            }
        };

        let snapshot = snapshot.renames_in_pairs();

        let mut writer = PackWriter::new(Arc::clone(&self.inner), self.k_pack);
        let framed = snapshot.to_chunk(&log.k_log)?;
        let digest = chunk_digest(&framed);
        let snapshot_ref = writer.push(framed, &digest).await?;

        if let Some(path) = exclude {
            manifest.files.remove(path);
            // A purge erases a path's entire history, and a kept version, or a
            // kept deleted file, is history with its bytes still attached.
            manifest.versions.remove(path);
            manifest.set_deleted(path, Vec::new());
        }
        manifest.generation = generation;
        manifest.log = std::iter::once(snapshot_ref.clone())
            .chain(retained.iter().map(|(r, _)| r.clone()))
            .collect();

        let manifest_framed = manifest.to_chunk()?;
        let manifest_digest = chunk_digest(&manifest_framed);
        let manifest_ref = writer.push(manifest_framed, &manifest_digest).await?;
        writer.flush().await?;

        // Verify before committing, on the same principle as every other pass:
        // a snapshot that does not read back would strand the history it claims
        // to have subsumed.
        let readback = Segment::from_chunk(&log.k_log, &self.read_framed_chunk(&snapshot_ref).await?)?;
        if readback != snapshot {
            return Err(ObjectStorageError::BackendError(
                "snapshot read-back mismatch, log left unchanged".into(),
            ));
        }
        let manifest_readback =
            Manifest::from_chunk(&self.read_framed_chunk(&manifest_ref).await?)?;
        if manifest_readback != manifest {
            return Err(ObjectStorageError::BackendError(
                "snapshot manifest read-back mismatch, log left unchanged".into(),
            ));
        }

        let committed_key = commit_on_base(&self.loose, base_gen, manifest_ref)
            .await?
            .map_err(|moved| moved.refused("snapshot", "log left unchanged"))?;
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        cache_state(&self.manifest_cache, Some((generation, Arc::new(manifest))));

        Ok(Some(SnapshotSummary {
            segments_subsumed: segments.len() - retained.len(),
            segments_retained: retained.len(),
            files_captured,
            records_captured,
            generation,
        }))
    }

    // ── log-driven reconciliation ───────────────────────────────────────────

    /// Everything the pack set holds that this store can read: segments, each
    /// with the ref placing it and its [name](SegmentName), and manifests.
    ///
    /// Both are found the same way — by kind tag inside the pack seal — because
    /// a peer's replication delivers packs, not an index. Nothing tells us which
    /// chunks arrived; we look.
    ///
    /// **A segment is one segment however many packs hold it.** Compaction
    /// salvages a live segment into a fresh pack and leaves the pack it came
    /// from until the generation naming it is no longer kept (kotton #423), so
    /// a pack set routinely holds the same chunk twice, and a peer's shipment
    /// carries both; and a segment sealed again is another chunk saying the
    /// same thing. A segment is known by its name, so every copy after the
    /// first is the first: replaying it again would show every write as its
    /// own concurrent twin (kotton #311).
    ///
    /// `chunk_names` maps every segment chunk the scan opened, each copy
    /// included, to the name of the segment it holds, so a manifest's log,
    /// which places segments by chunk, can be read as names.
    async fn scan_log_and_manifests(&self, k_log: &[u8; 32]) -> ObjectStorageResult<ScannedLog> {
        let mut segments: Vec<(PackChunkRef, SegmentName, Segment)> = Vec::new();
        let mut chunk_names: BTreeMap<String, SegmentName> = BTreeMap::new();
        let mut seen: BTreeSet<SegmentName> = BTreeSet::new();
        let mut manifests = Vec::new();
        for pack_id in self.listed_packs("scan").await?.0 {
            // A content pack holds neither a segment nor a manifest
            // (`CONTENT_PACK_PREFIX`), so it is not opened to look.
            if pack_id.is_content() {
                continue;
            }
            let Ok(blob) = self.inner.get_sealed(pack_id.as_path()).await else {
                continue;
            };
            let Ok(plaintext) = open_pack(&self.k_pack, &blob) else {
                continue;
            };
            for (cref, framed) in scan_chunks(&plaintext) {
                match unframe_chunk(framed) {
                    Ok((ChunkKind::HistorySegment, _)) => {
                        let digest = chunk_digest(framed);
                        if chunk_names.contains_key(&digest) {
                            continue;
                        }
                        if let Ok((name, seg)) = Segment::open_named(k_log, framed) {
                            chunk_names.insert(digest.clone(), name.clone());
                            if !seen.insert(name.clone()) {
                                continue;
                            }
                            segments.push((
                                PackChunkRef {
                                    pack_id: pack_id.clone(),
                                    offset: cref.offset,
                                    length: cref.length,
                                    digest,
                                },
                                name,
                                seg,
                            ));
                        }
                    }
                    Ok((ChunkKind::Manifest, _)) => {
                        if let Ok(man) = Manifest::from_chunk(framed) {
                            manifests.push(man);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(ScannedLog { segments, chunk_names, manifests })
    }

    /// The scan of the shelf, where it holds a history segment `base` was not
    /// made from: neither in its log nor subsumed by a snapshot there.
    ///
    /// Refused where there is one and a segment `base` names could not be
    /// read: a reconcile would leave that one out of the log, and compaction
    /// would then delete by a state that lacks what it says.
    async fn unread_segments(&self, base: &Manifest) -> ObjectStorageResult<Option<ScannedLog>> {
        let Some(log) = &self.log else {
            return Ok(None);
        };
        let scan = self.scan_log_and_manifests(&log.k_log).await?;
        let by_name: BTreeMap<&SegmentName, &Segment> = scan.segments.iter().map(|(_, name, s)| (name, s)).collect();
        let mut covered: BTreeSet<&SegmentName> = BTreeSet::new();
        let mut next: Vec<&SegmentName> = base.log.iter().filter_map(|r| scan.chunk_names.get(&r.digest)).collect();
        while let Some(name) = next.pop() {
            if covered.insert(name) {
                next.extend(by_name.get(name).filter(|s| s.snapshot).into_iter().flat_map(|s| &s.parents));
            }
        }
        if by_name.keys().all(|name| covered.contains(name)) {
            return Ok(None);
        }
        if let Some(r) = base.log.iter().find(|r| !scan.chunk_names.contains_key(&r.digest)) {
            return Err(ObjectStorageError::BackendError(format!(
                "compaction not run: the log has segments to reconcile, and one it names in pack {} \
                 could not be read; nothing was swept",
                r.pack_id
            )));
        }
        Ok(Some(scan))
    }

    /// Reconcile from the log. See [`ObjectStorage::reconcile`].
    ///
    /// The state this store builds on can be another device's, whose manifests
    /// a sync pass brings. What is this device's own to say is settled at `now`
    /// even where the log brings nothing: which deleted files it still keeps,
    /// by its own term, and which packs on its shelf hold bytes it let go of.
    async fn run_reconcile(&self, now: u64) -> ObjectStorageResult<Option<ReconcileSummary>> {
        let Some(log) = &self.log else {
            return Ok(None);
        };
        // No superblock is not a reason to refuse: a device that has just
        // joined the fleet has no history of its own and everything to adopt
        // from the packs a peer shipped it. Starting from an empty base is what
        // makes bootstrap and steady-state the same code path.
        let base = self.base().await?;
        let scan = self.scan_log_and_manifests(&log.k_log).await?;
        self.reconcile_scanned(base, scan, now).await.map(Some)
    }

    /// [`Self::run_reconcile`] on `base`, from a `scan` of the shelf made
    /// after `base` was read.
    async fn reconcile_scanned(
        &self,
        (base_gen, reading, base): (u64, ShelfReading, Manifest),
        scan: ScannedLog,
        now: u64,
    ) -> ObjectStorageResult<ReconcileSummary> {
        let ScannedLog { segments, chunk_names, mut manifests } = scan;
        // What this store already has is known by name, not by the chunk its
        // manifest places it in: a copy sealed again is not a segment to adopt.
        let known: BTreeSet<&SegmentName> =
            base.log.iter().filter_map(|r| chunk_names.get(&r.digest)).collect();
        let adopted = segments
            .iter()
            .filter(|(_, name, _)| !known.contains(name))
            .count();
        let as_it_was = ReconcileSummary { generation: (base_gen > 0).then_some(base_gen), ..Default::default() };
        if segments.is_empty() {
            return Ok(as_it_was);
        }

        // The union is the merge. Nothing is discarded and nothing loses, which
        // is why this converges where per-file LWW did not.
        let state = crate::replay::replay(
            &segments
                .iter()
                .map(|(_, name, seg)| (name.clone(), seg.clone()))
                .collect::<Vec<_>>(),
        );

        let deletes = deletes_in(segments.iter().map(|(_, _, segment)| segment));
        let held = self.first_held(deletes.iter().map(|d| (d.id.clone(), now))).await?;
        let (here, _) = self.listed_packs("reconcile").await?;

        // Where the bytes are: any manifest in the pack set that describes this
        // content will do, because a content id is content-addressed and a peer
        // materialising the same bytes produces the same entry. One whose packs
        // are all here is taken before any other, then this store's own state's
        // and the newest generation's: an older one can name a pack no device
        // holds any longer.
        manifests.sort_by_key(|m| std::cmp::Reverse(m.generation));
        let is_here = |entry: &FileEntry| entry.chunks.iter().all(|r| here.contains(&r.pack_id));
        let mut by_content: HashMap<String, &FileEntry> = HashMap::new();
        for entry in std::iter::once(&base).chain(&manifests).flat_map(Manifest::entries) {
            let placed = by_content.entry(entry.content_id()).or_insert(entry);
            if !is_here(placed) && is_here(entry) {
                *placed = entry;
            }
        }

        let mut files: BTreeMap<String, FileEntry> = BTreeMap::new();
        let mut pending = 0usize;
        for (path, v) in state.live() {
            let Some(digest) = v.digest.as_deref() else {
                continue;
            };
            match by_content.get(digest) {
                Some(entry) => {
                    files.insert(path.to_string(), (*entry).clone());
                }
                // The log knows this path is current, but the pack carrying its
                // chunks has not arrived. Leaving it out is honest; inventing an
                // entry would produce a name that fails on read.
                None => pending += 1,
            }
        }

        // Keep the losing versions' chunks referenced, or compaction will
        // reclaim them and the retained `Version` will name bytes that are gone.
        // A loser whose pack has not arrived is skipped rather than invented —
        // the same honesty `pending` applies to current versions above.
        let mut retained: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        let mut conflicts = 0usize;
        for (path, losers) in &state.conflicts {
            let mut entries = Vec::new();
            // Contents that are shown, or held already, are not held again: a
            // snapshot's copy of a write beside the write, or a loser a person
            // chose to keep, which is written again.
            let mut seen: BTreeSet<&str> = state.current.get(path).and_then(|v| v.digest.as_deref()).into_iter().collect();
            let shown = seen.len();
            for v in losers {
                let Some(digest) = v.digest.as_deref().filter(|digest| seen.insert(*digest)) else {
                    continue;
                };
                if let Some(entry) = by_content.get(digest) {
                    entries.push((*entry).clone());
                }
            }
            conflicts += usize::from(seen.len() > shown);
            if !entries.is_empty() {
                retained.insert(path.clone(), entries);
            }
        }

        let paths_changed = files
            .iter()
            .filter(|(p, e)| base.files.get(*p).map(|old| old.content_id()) != Some(e.content_id()))
            .count()
            + base.files.keys().filter(|p| !files.contains_key(*p)).count();

        let generation = base_gen + 1;
        let mut manifest = base.clone();
        let mut changed = adopted > 0;
        if adopted > 0 {
            // The switch is this device's fact about its file, and the log does
            // not carry it — so a replay rebuilds `files` without it, and it is
            // carried from the manifest this device already had. What a peer's
            // write superseded is kept the same way any write's is.
            // A file renamed since is read as if it had been here where it is
            // now, so its switch and what it kept go with it.
            manifest.files = files;
            keep_what_was_superseded(&where_files_went(&base, &state), &mut manifest);
            manifest.deleted.clear();
            manifest.conflicts = retained;
            manifest.log = segments.iter().map(|(r, _, _)| r.clone()).collect();
        }

        // The files deleted within the term and not since put back or let go,
        // wherever they were deleted. A path no person's file is at is not
        // kept: the log says a record of the daemon's was deleted in the same
        // words, and only its path tells the two apart.
        for (path, deletes) in state.deleted.iter().filter(|(path, _)| kept_when_deleted(path)) {
            for v in deletes.iter().filter(|v| held.within(&v.id, DELETED_KEPT_SECS, now)) {
                let entry = v.parent.as_deref().and_then(|content| by_content.get(content));
                let is_kept = manifest.deleted.get(path).into_iter().flatten().any(|d| d.id(path) == v.id);
                if let Some(entry) = entry.filter(|_| !is_kept) {
                    manifest.keep_deleted(path, (*entry).clone(), v.at);
                    changed = true;
                }
            }
        }

        // What of a deleted file is on this shelf and held by nothing: owed
        // removal here, whichever device let go of it and whatever brought it.
        // Its place is what any manifest says it was. A file past its term here
        // holds nothing, though another device's manifest still names it.
        let left = held.without_expired(&manifest, now);
        let holding = left.as_ref().unwrap_or(&manifest);
        let live = digests(holding.entries());
        let mut contents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for d in &deletes {
            // A file that is at another name since was not let go of.
            if d.renamed_to.is_none() || state.went_to(d.path).is_none() {
                contents.entry(d.path).or_default().extend(d.parent);
            }
        }
        // The log says which paths are deleted. One it has a file at whose place
        // is not known here yet is in no manifest, and is not one of them.
        let live_paths: BTreeSet<&str> = state.live().map(|(path, _)| path).collect();
        let mut let_go: BTreeSet<PackId> = BTreeSet::new();
        for m in std::iter::once(&base).chain(&manifests) {
            for (path, deleted) in &contents {
                let is_deleted = !live_paths.contains(path);
                let nothing_held = is_deleted && !holding.deleted.contains_key(*path);
                let versions = m.versions.get(*path).filter(|_| is_deleted).into_iter().flatten();
                let gone = m
                    .entries_at(path)
                    .filter(|entry| nothing_held || deleted.contains(entry.content_id().as_str()))
                    .chain(versions)
                    .flat_map(|entry| &entry.chunks)
                    .filter(|r| !live.contains(r.digest.as_str()));
                let_go.extend(gone.map(|r| r.pack_id.clone()));
            }
        }
        let owed: BTreeSet<PackId> = let_go.intersection(&here).cloned().collect();
        drop(live);
        if let Some(left) = left.filter(|_| !owed.is_empty()) {
            manifest = left;
            changed = true;
        }
        changed |= !owed.is_subset(&base.owed);
        manifest.set_owed(base.owed.intersection(&here).chain(&owed).cloned().collect());

        // A pack this device let go of can be named still, for what else was in
        // it, by a device that has not rewritten its own. Where that is here in
        // another pack, it is read from there, and the pack is not asked for.
        let mut places: HashMap<&str, &PackChunkRef> = HashMap::new();
        for r in manifests.iter().flat_map(Manifest::entries).flat_map(|entry| &entry.chunks) {
            if here.contains(&r.pack_id) && !let_go.contains(&r.pack_id) {
                places.entry(&r.digest).or_insert(r);
            }
        }
        for r in manifest.refs_mut().filter(|r| let_go.contains(&r.pack_id) && !here.contains(&r.pack_id)) {
            if let Some(place) = places.get(r.digest.as_str()) {
                *r = (*place).clone();
                changed = true;
            }
        }
        if !changed {
            return Ok(as_it_was);
        }
        manifest.generation = generation;

        let mut writer = PackWriter::new(Arc::clone(&self.inner), self.k_pack);
        let manifest_framed = manifest.to_chunk()?;
        let manifest_digest = chunk_digest(&manifest_framed);
        let manifest_ref = writer.push(manifest_framed, &manifest_digest).await?;
        writer.flush().await?;

        let readback = Manifest::from_chunk(&self.read_framed_chunk(&manifest_ref).await?)?;
        if readback != manifest {
            return Err(ObjectStorageError::BackendError(
                "reconcile manifest read-back mismatch, state left unchanged".into(),
            ));
        }

        let committed_key = commit_on_base(&self.loose, base_gen, manifest_ref)
            .await?
            .map_err(|moved| moved.refused("reconcile", "state left unchanged"))?;
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        cache_state(&self.manifest_cache, Some((generation, Arc::new(manifest))));

        Ok(ReconcileSummary {
            segments_adopted: adopted,
            paths_changed,
            paths_pending_content: pending,
            conflicts,
            generation: Some(generation),
        })
    }

    // ── the record log seam ─────────────────────────────────────────────────

    /// Append record rows as one sealed segment. See
    /// [`ObjectStorage::append_record_segment`].
    ///
    /// A record-only commit: the manifest's file set is untouched and only its
    /// log grows. It mirrors the object producer inside the packing pass —
    /// same segment shape, same `seq = generation`, same seal — but is driven
    /// from above, because the object store cannot see a record write.
    async fn run_append_record_segment(
        &self,
        rows: &[Vec<u8>],
    ) -> ObjectStorageResult<Option<u64>> {
        let Some(log) = &self.log else {
            return Ok(None);
        };
        if rows.is_empty() {
            return Ok(None);
        }

        // An empty store is a valid base: a device can log records before it
        // has ever packed an object (bootstrap and steady state share a path).
        let (base_gen, reading, mut manifest) =
            match load_committed(&*self.inner, &self.k_pack, &self.known).await? {
                Some(c) => (c.base_generation(), c.reading(), c.manifest),
                None => (0, ShelfReading::default(), Manifest::new()),
            };
        let generation = base_gen + 1;

        let mut segment = Segment::new(log.writer_did.clone(), generation);
        segment.parents = match manifest.log.last() {
            Some(r) => vec![Segment::open_named(&log.k_log, &self.read_framed_chunk(r).await?)?.0],
            None => Vec::new(),
        };
        let at = now_secs().unwrap_or(0);
        for payload in rows {
            segment.entries.push(HistoryEntry::Record {
                payload: payload.clone(),
                at,
            });
        }

        let mut writer = PackWriter::new(Arc::clone(&self.inner), self.k_pack);
        let framed = segment.to_chunk(&log.k_log)?;
        let digest = chunk_digest(&framed);
        let segment_ref = writer.push(framed, &digest).await?;
        manifest.log.push(segment_ref.clone());
        manifest.generation = generation;

        let manifest_framed = manifest.to_chunk()?;
        let manifest_digest = chunk_digest(&manifest_framed);
        let manifest_ref = writer.push(manifest_framed, &manifest_digest).await?;
        writer.flush().await?;

        // Verify both the segment and the manifest reopen before committing:
        // this is user history, and a superblock must never name a segment that
        // will not read back.
        Segment::from_chunk(&log.k_log, &self.read_framed_chunk(&segment_ref).await?)?;
        let readback = Manifest::from_chunk(&self.read_framed_chunk(&manifest_ref).await?)?;
        if readback != manifest {
            return Err(ObjectStorageError::BackendError(
                "record segment manifest read-back mismatch, state left unchanged".into(),
            ));
        }

        let committed_key = commit_on_base(&self.loose, base_gen, manifest_ref)
            .await?
            .map_err(|moved| moved.refused("record segment", "state left unchanged"))?;
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        cache_state(&self.manifest_cache, Some((generation, Arc::new(manifest))));

        Ok(Some(generation))
    }

    /// Every record-carrying segment in the pack set, in `(writer, seq)` order.
    /// See [`ObjectStorage::scan_record_segments`].
    async fn run_scan_record_segments(&self) -> ObjectStorageResult<Vec<RecordSegmentView>> {
        let Some(log) = &self.log else {
            return Ok(Vec::new());
        };
        let ScannedLog { segments, .. } = self.scan_log_and_manifests(&log.k_log).await?;
        let mut out = Vec::new();
        for (_r, _name, seg) in segments {
            let rows: Vec<Vec<u8>> = seg
                .entries
                .iter()
                .filter_map(|e| match e {
                    HistoryEntry::Record { payload, .. } => Some(payload.clone()),
                    _ => None,
                })
                .collect();
            if !rows.is_empty() {
                out.push(RecordSegmentView {
                    writer: seg.writer,
                    seq: seg.seq,
                    rows,
                });
            }
        }
        // Deterministic order so the record layer's per-writer high-water logic
        // sees each writer's segments in the sequence they were written.
        out.sort_by(|a, b| a.writer.cmp(&b.writer).then(a.seq.cmp(&b.seq)));
        Ok(out)
    }

    // ── scan recovery ───────────────────────────────────────────────────────

    /// Rebuild the superblock by scanning packs. See
    /// [`ObjectStorage::recover_by_scan`] for what this is for.
    ///
    /// The scan is deliberately forgiving about damage and strict about what it
    /// adopts. A pack that will not open is skipped rather than fatal — losing
    /// one pack must not cost the whole store — and candidates are tried newest
    /// generation first, so a corrupt newest manifest falls back to the last
    /// intact one rather than failing recovery outright. What it will not do is
    /// commit a manifest whose chunks are not all present and intact: adopting
    /// one would produce a store that opens and then fails on read, which is
    /// worse than reporting that nothing could be recovered.
    ///
    /// It commits only over a shelf that lists no superblock: it declines
    /// when one loads at its start, and again when one is listed by the time
    /// it commits, a commit having landed during the scan.
    async fn run_scan_recovery(&self) -> ObjectStorageResult<Option<ScanRecovery>> {
        if load_current_superblock(&*self.inner, &self.k_pack)
            .await?
            .is_some()
        {
            // A working root pointer is authoritative; scanning could only
            // disagree with it.
            return Ok(None);
        }

        let (pack_ids, _) = self.listed_packs("scan recovery").await?;

        let mut packs_scanned = 0usize;
        let mut candidates: Vec<(Manifest, PackChunkRef)> = Vec::new();
        for pack_id in &pack_ids {
            let Ok(blob) = self.inner.get_sealed(pack_id.as_path()).await else {
                continue;
            };
            let Ok(plaintext) = open_pack(&self.k_pack, &blob) else {
                tracing::warn!(pack = %pack_id, "scan recovery: pack will not open, skipping");
                continue;
            };
            packs_scanned += 1;
            for (cref, framed) in scan_chunks(&plaintext) {
                if !matches!(unframe_chunk(framed), Ok((ChunkKind::Manifest, _))) {
                    continue;
                }
                let Ok(manifest) = Manifest::from_chunk(framed) else {
                    continue;
                };
                candidates.push((
                    manifest,
                    PackChunkRef {
                        pack_id: pack_id.clone(),
                        offset: cref.offset,
                        length: cref.length,
                        digest: chunk_digest(framed),
                    },
                ));
            }
        }

        let manifests_found = candidates.len();
        if candidates.is_empty() {
            return Ok(Some(ScanRecovery {
                packs_scanned,
                ..Default::default()
            }));
        }
        // Newest first. Ties break on the manifest chunk's digest so the choice
        // is deterministic across devices scanning the same pack set.
        candidates.sort_by(|a, b| {
            b.0.generation
                .cmp(&a.0.generation)
                .then_with(|| a.1.digest.cmp(&b.1.digest))
        });

        for (manifest, manifest_ref) in candidates {
            if !self.manifest_fully_resolves(&manifest).await {
                tracing::warn!(
                    generation = manifest.generation,
                    "scan recovery: manifest references missing or damaged chunks, trying older"
                );
                continue;
            }
            // Commit above whatever generation the adopted manifest claims, so
            // a later pass never reuses a generation this store has already
            // seen. Superblock keys carry a random suffix, so this cannot
            // collide with a peer's commit at the same number.
            let generation = manifest.generation.max(1);
            // Recovery commits over a shelf that lists no superblock, the one
            // its first check found. The scan is long, and a commit may have
            // landed since: checked again under the commit lock, a shelf that
            // now lists one is declined as at the start, its root pointer
            // authoritative.
            let _one_commit = self.commit_lock.lock().await;
            if !superblock_keys(&*self.inner).await?.is_empty() {
                return Ok(None);
            }
            self.loose.commit(None, generation, manifest_ref).await?;
            let files_recovered = manifest.files.len();
            // What recovery commits is the state, whatever was cached before
            // the shelf lost its superblocks.
            *self.manifest_cache.lock().unwrap() =
                CacheState::Loaded(Some((generation, Arc::new(manifest))));
            return Ok(Some(ScanRecovery {
                packs_scanned,
                manifests_found,
                generation,
                files_recovered,
            }));
        }

        // Manifests were found and none was whole.
        Ok(Some(ScanRecovery {
            packs_scanned,
            manifests_found,
            ..Default::default()
        }))
    }

    /// Whether every chunk this manifest depends on opens and matches its
    /// recorded digest — the gate on adopting it.
    ///
    /// A chunk is opened from where the manifest places it
    /// ([`open_placed`](Self::open_placed)): a pack it lists in `retiring` is
    /// opened through the retiring tree of that generation this store was
    /// given, so a standing tree's manifest resolves as it reads. A manifest
    /// that places a pack in a tree the store was not given does not resolve,
    /// and is not adopted.
    async fn manifest_fully_resolves(&self, manifest: &Manifest) -> bool {
        let mut by_pack: BTreeMap<PackId, Vec<PackChunkRef>> = BTreeMap::new();
        for entry in manifest.files.values() {
            for r in &entry.chunks {
                by_pack.entry(r.pack_id.clone()).or_default().push(r.clone());
            }
        }
        for (pack_id, refs) in &by_pack {
            let Ok(plaintext) = self.open_placed(manifest, pack_id).await else {
                return false;
            };
            for r in refs {
                if Self::framed_from_plaintext(&plaintext, r).is_err() {
                    return false;
                }
            }
        }
        true
    }
}

// ── the tombstone set, reachable without a store handle ─────────────────────
//
// Free functions rather than methods because a live streaming sink has to clear
// a tombstone when it commits, and a sink is not a method of the store. The
// cache is passed in so both routes keep the same one warm — a sink that wrote
// the set and left the store's copy stale would make a deleted-then-rewritten
// path read as absent until something else invalidated it.

/// Seal `state`, kept at `key`: working state of this device's own, the
/// tombstone set or the held deletes.
///
/// Sealed under `K_pack` with the storage key as AAD, like the superblock.
/// Not padded: this object is device-local working state that pack-level
/// sync will keep off the wire; until then its size discloses at most a
/// count of deletes to a peer that already holds the ciphertext.
fn seal_local<T: Serialize>(k_pack: &[u8; 32], key: &str, state: &T) -> ObjectStorageResult<Vec<u8>> {
    let body = serde_json::to_vec(state)
        .map_err(|e| ObjectStorageError::BackendError(format!("{key} serialize: {e}")))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(k_pack.into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &body, aad: key.as_bytes() })
        .map_err(|_| ObjectStorageError::BackendError(format!("{key} seal failed")))?;
    let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// What [`seal_local`] sealed at `key`; the default where nothing is there.
async fn load_local<S: SealedObjectAccess + ?Sized, T: Default + serde::de::DeserializeOwned>(
    store: &S,
    k_pack: &[u8; 32],
    key: &str,
) -> ObjectStorageResult<T> {
    match store.get_sealed(Path::new(key)).await {
        Ok(blob) => open_local(k_pack, key, &blob),
        Err(ObjectStorageError::NotFound(_)) => Ok(T::default()),
        Err(e) => Err(e),
    }
}

fn open_local<T: serde::de::DeserializeOwned>(k_pack: &[u8; 32], key: &str, blob: &[u8]) -> ObjectStorageResult<T> {
    if blob.len() < NONCE_LEN {
        return Err(ObjectStorageError::BackendError(format!("{key} blob too short")));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(k_pack.into());
    let body = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ciphertext, aad: key.as_bytes() })
        .map_err(|_| ObjectStorageError::BackendError(format!("{key} open failed (corrupt?)")))?;
    serde_json::from_slice(&body).map_err(|e| ObjectStorageError::BackendError(format!("{key} parse: {e}")))
}

/// Record that this device holds each delete of `ids` since the second beside
/// it, where it did not hold it before, and return all it holds.
async fn first_held<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    state: &PackState,
    ids: impl Iterator<Item = (String, u64)>,
) -> ObjectStorageResult<HeldDeletes> {
    let _one_at_a_time = state.held_lock.lock().await;
    let mut held: HeldDeletes = load_local(store, k_pack, HELD_KEY).await?;
    let before = held.since.len();
    for (id, since) in ids {
        held.since.entry(id).or_insert(since);
    }
    if held.since.len() != before {
        store.put_sealed(Path::new(HELD_KEY), &seal_local(k_pack, HELD_KEY, &held)?).await?;
    }
    Ok(held)
}

/// [`first_held`] of the deletes a commit made on `base`, since the clock's
/// second where one is stamped after it ([`stamp`]). The commit stands
/// whatever comes of this: a delete not recorded here is held from the next
/// pass that records it.
async fn hold_committed<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    state: &PackState,
    base: &Manifest,
    deleted: &[Deletes],
) {
    let now = now_secs().unwrap_or(0);
    let ids: Vec<(String, u64)> =
        deleted.iter().filter(|d| kept_when_deleted(&d.path)).map(|d| (d.id(base), d.at.min(now))).collect();
    if ids.is_empty() {
        return;
    }
    if let Err(e) = first_held(store, k_pack, state, ids.into_iter()).await {
        tracing::warn!(error = %e, "when a delete was made was not recorded; its term runs from the next pass that records it");
    }
}

/// **The gate over the loose side.** Every read of a loose object or of the
/// tombstone set is one of these: what is below its floor is passed over here,
/// once, and no caller asks the floor itself. So is every put, and every save
/// of the floor record. What removes a loose object, and what the sealed door
/// lands as it came, goes to the shelf directly (the module docs, "What is
/// loose is read through one gate").
///
/// What changes the set or the record is called with the store's
/// `tombstone_lock` held, and what raises the count with its `loose_lock` held
/// alone besides, so no put is under way.
struct Loose<S: LooseObjectSource + 'static> {
    shelf: Arc<S>,
    k_pack: [u8; 32],
    state: Arc<PackState>,
}

impl<S: LooseObjectSource + 'static> Loose<S> {
    /// The floor record, from the shelf the first time it is asked for. One
    /// that does not open is read as none, which the log says once; one the
    /// shelf fails to read is an error, and is asked for again.
    async fn record(&self) -> ObjectStorageResult<Arc<FloorRecord>> {
        if let Some(record) = &*self.state.floor.lock().unwrap() {
            return Ok(Arc::clone(record));
        }
        let opened = match self.shelf.get_sealed(Path::new(FLOOR_KEY)).await {
            Ok(blob) => open_local(&self.k_pack, FLOOR_KEY, &blob),
            Err(ObjectStorageError::NotFound(_)) => Ok(FloorRecord::default()),
            Err(e) => {
                return Err(ObjectStorageError::BackendError(format!(
                    "this store cannot say which of what is not yet packed is current, so none of it is read, \
                     nothing is written, and nothing was deleted ({e})"
                )))
            }
        };
        let mut floor = self.state.floor.lock().unwrap();
        // One saved while this was read is the newer.
        if let Some(record) = &*floor {
            return Ok(Arc::clone(record));
        }
        let record = opened.unwrap_or_else(|e| {
            tracing::warn!(
                error = %e,
                "the record of what this store has packed cannot be opened; everything not yet packed is read, \
                 nothing was deleted, and the next commit saves the record again"
            );
            FloorRecord { unopened: true, ..FloorRecord::default() }
        });
        Ok(Arc::clone(floor.insert(Arc::new(record))))
    }

    async fn save_record(&self, record: FloorRecord) -> ObjectStorageResult<()> {
        let blob = seal_local(&self.k_pack, FLOOR_KEY, &record)?;
        if let Err(e) = self.shelf.put_sealed(Path::new(FLOOR_KEY), &blob).await {
            // The shelf may hold it all the same, and is then read by the next
            // start. What is written until then carries its count, and so is
            // read there.
            let held = self.record().await?;
            let count = held.count.max(record.count);
            *self.state.floor.lock().unwrap() = Some(Arc::new(FloorRecord { count, ..(*held).clone() }));
            return Err(e);
        }
        *self.state.floor.lock().unwrap() = Some(Arc::new(record));
        Ok(())
    }

    /// **The one place this store writes a superblock**: point it at
    /// `manifest` as `generation`, the floor record saved for that generation
    /// first, its floors as they are. A record that cannot be read or is not
    /// saved refuses the commit, with nothing committed. The key it wrote.
    ///
    /// Called with the commit lock held. `held` is the tombstone lock, where
    /// the caller holds it; it is taken here for the save where it does not.
    async fn commit(
        &self,
        held: Option<&tokio::sync::MutexGuard<'_, ()>>,
        generation: u64,
        manifest: PackChunkRef,
    ) -> ObjectStorageResult<String> {
        {
            let _held = match held {
                Some(_) => None,
                None => Some(self.state.tombstone_lock.lock().await),
            };
            let record = self.record().await?;
            self.save_record(FloorRecord { generation, ..(*record).clone() }).await?;
        }
        commit_superblock(&*self.shelf, &self.k_pack, &Superblock { version: 1, generation, manifest }).await
    }

    /// The size of what is on the shelf at `key`, read or not. It opens
    /// nothing.
    async fn size_at_rest(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        match self.shelf.metadata(key).await {
            Ok(meta) => Ok((!meta.is_dir).then_some(meta.size)),
            Err(ObjectStorageError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// What is on the shelf at `key`, read or not, and the count it carries.
    async fn at_rest(&self, key: &Path) -> ObjectStorageResult<Option<(u64, Bytes)>> {
        match self.shelf.loose_at(key).await {
            Ok(found) => Ok(Some(found)),
            Err(ObjectStorageError::NotFound(_)) => Ok(None),
            // A directory a shelf keeps other objects in is no object.
            Err(_) if self.shelf.metadata(key).await.is_ok_and(|meta| meta.is_dir) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The object at `key`, or `None` where nothing is there to be read.
    async fn get(&self, key: &Path) -> ObjectStorageResult<Option<Bytes>> {
        let Some((count, data)) = self.at_rest(key).await? else {
            return Ok(None);
        };
        let path = PackedObjectStorage::<S>::canon(key);
        Ok(self.record().await?.reads(&path, count).then_some(data))
    }

    async fn metadata(&self, key: &Path) -> ObjectStorageResult<Option<ObjectMetadata>> {
        // Asked first, so that where nothing is, nothing is opened.
        let meta = match self.shelf.metadata(key).await {
            Ok(meta) if meta.is_dir => return Ok(None),
            Ok(meta) => meta,
            Err(ObjectStorageError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let data = self.get(key).await?;
        Ok(data.map(|data| ObjectMetadata { size: data.len() as u64, ..meta }))
    }

    async fn is_at(&self, path: &str) -> ObjectStorageResult<bool> {
        Ok(self.metadata(Path::new(path)).await?.is_some())
    }

    /// What is beneath `prefix`, refused where the shelf holds more than
    /// `most` there.
    async fn list(&self, prefix: &Path, most: Option<Within>) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        let listed = self.shelf.list_within(prefix, most).await?;
        if listed.is_empty() {
            return Ok(Vec::new());
        }
        let record = self.record().await?;
        Ok(listed.into_iter().filter(|e| record.reads(&e.path, e.count)).map(ObjectMetadata::from).collect())
    }

    /// Whether anything read is loose at `path` or beneath it.
    async fn is_within(&self, path: &str) -> ObjectStorageResult<bool> {
        let beneath = format!("{path}/");
        Ok(self.is_at(path).await? || self.list(Path::new(path), None).await?.iter().any(|m| m.key.starts_with(&beneath)))
    }

    /// Whether a delete is pending at `path` or beneath it.
    async fn is_deleted_within(&self, path: &str) -> ObjectStorageResult<bool> {
        Ok(any_within(&self.pending().await?.deleted, path))
    }

    /// Whether anything at `path` or beneath it is not in the index yet: loose,
    /// deleted, or a streamed write being committed.
    async fn moves_within(&self, path: &str) -> ObjectStorageResult<bool> {
        let streaming = any_within(&self.state.packing.lock().unwrap().streaming, path);
        Ok(streaming || self.is_deleted_within(path).await? || self.is_within(path).await?)
    }

    /// Every loose object that is read, and every one that is not, each of
    /// which the log names the first time it is seen.
    async fn listed(&self) -> ObjectStorageResult<(Vec<LooseEntry>, Vec<LooseEntry>)> {
        let record = self.record().await?;
        let (read, superseded): (Vec<_>, Vec<_>) =
            self.shelf.list_loose().await?.into_iter().partition(|e| record.reads(&e.path, e.count));
        let mut named = self.state.superseded.lock().unwrap();
        for entry in &superseded {
            if named.insert(entry.path.clone()) {
                tracing::warn!(
                    path = %entry.path,
                    "a loose object this store has already packed or replaced is on its shelf; it is not read, and \
                     is left there until the next write to its path"
                );
            }
        }
        Ok((read, superseded))
    }

    /// Write `data` at `key`, at the store's count.
    async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        let count = self.record().await?.count;
        self.shelf.put_at(key, count, data).await?;
        self.state.changed(key.to_str().into_iter());
        Ok(())
    }

    /// Whether the sealed object `blob`, under the storage key `key`, is one
    /// this store reads. One that does not open is nothing the gate can read,
    /// and is not kept from a caller who asks for it sealed.
    async fn reads_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<bool> {
        Ok(match self.shelf.open_loose(key, blob).await {
            Ok((entry, _)) => self.record().await?.reads(&entry.path, entry.count),
            Err(_) => true,
        })
    }

    /// The tombstone set as it rests.
    async fn set(&self) -> ObjectStorageResult<Arc<Tombstones>> {
        if let Some(set) = &*self.state.tombstone_cache.lock().unwrap() {
            return Ok(Arc::clone(set));
        }
        let loaded: Arc<Tombstones> = Arc::new(load_local(&*self.shelf, &self.k_pack, TOMBSTONES_KEY).await?);
        *self.state.tombstone_cache.lock().unwrap() = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    /// The pending deletes: the tombstone set less what is below its floor.
    async fn pending(&self) -> ObjectStorageResult<Arc<Tombstones>> {
        let set = self.set().await?;
        if set.deleted.is_empty() {
            return Ok(set);
        }
        let record = self.record().await?;
        if let Some(made) = &*self.state.pending.lock().unwrap() {
            if Arc::ptr_eq(&made.set, &set) && Arc::ptr_eq(&made.record, &record) {
                return Ok(Arc::clone(&made.deletes));
            }
        }
        let mut deletes = (*set).clone();
        deletes.deleted.retain(|path, delete| record.reads(path, delete.count));
        let deletes = Arc::new(deletes);
        *self.state.pending.lock().unwrap() = Some(Pending { set, record, deletes: Arc::clone(&deletes) });
        Ok(deletes)
    }

    /// Whether a pending delete names `path`. The floor record is asked only
    /// where the set does.
    async fn is_pending(&self, path: &str) -> ObjectStorageResult<bool> {
        Ok(self.set().await?.deleted.contains_key(path) && self.pending().await?.deleted.contains_key(path))
    }

    /// Persist the tombstone set; an empty set is deleted, not written.
    async fn save_set(&self, set: Tombstones) -> ObjectStorageResult<()> {
        if set.deleted.is_empty() {
            match self.shelf.delete_sealed(Path::new(TOMBSTONES_KEY)).await {
                Ok(()) | Err(ObjectStorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        } else {
            let blob = seal_local(&self.k_pack, TOMBSTONES_KEY, &set)?;
            self.shelf.put_sealed(Path::new(TOMBSTONES_KEY), &blob).await?;
        }
        *self.state.tombstone_cache.lock().unwrap() = Some(Arc::new(set));
        Ok(())
    }

    /// Hold a delete of `path`, made at `at`, at the store's count.
    async fn delete_pending(&self, path: &str, at: u64) -> ObjectStorageResult<()> {
        let mut set = (*self.pending().await?).clone();
        set.deleted.insert(path.to_owned(), PendingDelete { at, count: self.record().await?.count });
        self.save_set(set).await?;
        self.state.changed(std::iter::once(path));
        Ok(())
    }

    /// Make `deletes`, each a path and when it was made, the pending deletes,
    /// at the store's count.
    async fn carry_pending(&self, deletes: Tombstones) -> ObjectStorageResult<()> {
        let count = self.record().await?.count;
        let deleted = deletes.deleted.into_iter().map(|(path, d)| (path, PendingDelete { count, ..d })).collect();
        self.save_set(Tombstones { deleted }).await
    }

    /// Take out of the set what is below its floor.
    async fn clear_pending(&self) -> ObjectStorageResult<()> {
        let (set, pending) = (self.set().await?, self.pending().await?);
        if set.deleted.len() != pending.deleted.len() {
            self.save_set((*pending).clone()).await?;
        }
        Ok(())
    }

    /// Raise the store's count above `highest`, and save it before anything is
    /// written at it. The count.
    async fn raise_above(&self, highest: u64) -> ObjectStorageResult<u64> {
        let record = self.record().await?;
        let count = record.above(highest)?;
        self.save_record(FloorRecord { count, ..(*record).clone() }).await?;
        Ok(count)
    }

    /// The floor after a packing pass that raised the count to `count` and
    /// committed: that count, except that a path of `unsettled` keeps the
    /// floor it has, and one a streamed write has raised past it since keeps
    /// that. The generation stays, since the commit saved it, or a later one
    /// has since. With nothing unsettled, the record stands in for no other.
    async fn floor_after_a_pass(
        &self,
        count: u64,
        unsettled: impl Iterator<Item = &String>,
    ) -> ObjectStorageResult<()> {
        let record = self.record().await?;
        let unsettled: Vec<_> = unsettled.map(|path| (path.clone(), record.was.of(path))).collect();
        let unopened = record.unopened && !unsettled.is_empty();
        let mut paths: BTreeMap<String, u64> =
            record.was.paths.iter().filter(|(_, own)| **own > count).map(|(path, own)| (path.clone(), *own)).collect();
        paths.extend(unsettled);
        let floor = Floor { all: count, paths };
        self.save_record(FloorRecord { was: floor.clone(), will: floor, unopened, ..(*record).clone() }).await
    }

    /// The floor after a streamed write that committed on `path`: a count above the loose copy and the pending delete it supersedes,
    /// where it supersedes either.
    async fn floor_after_a_stream(&self, path: &str) -> ObjectStorageResult<()> {
        let record = self.record().await?;
        let copy = self.at_rest(Path::new(path)).await?.map(|(count, _)| count);
        let delete = self.pending().await?.deleted.get(path).map(|delete| delete.count);
        let Some(highest) = copy.max(delete).filter(|count| record.reads(path, *count)) else {
            return Ok(());
        };
        let count = record.above(highest)?;
        let mut floor = record.was.clone();
        floor.paths.insert(path.to_owned(), count);
        self.save_record(FloorRecord { count, was: floor.clone(), will: floor, ..(*record).clone() }).await
    }
}

/// One framed chunk out of an opened pack's plaintext, checked against the
/// digest the sealed manifest records for it.
///
/// The digest check is what binds a chunk to its logical position: refs live in
/// the sealed manifest, so a replica that relocates or swaps pack bytes cannot
/// make this return the wrong chunk — the read fails instead.
///
/// A free function because both the store's methods and a live streaming sink
/// need it, and the sink is not a method of the store.
fn framed_from_plaintext(plaintext: &[u8], r: &PackChunkRef) -> ObjectStorageResult<Vec<u8>> {
    let framed = read_chunk_from_plaintext(
        plaintext,
        ChunkRef {
            offset: r.offset,
            length: r.length,
        },
    )?;
    if chunk_digest(&framed) != r.digest {
        return Err(ObjectStorageError::BackendError(format!(
            "chunk digest mismatch in {} at offset {} — corrupt or mis-addressed pack",
            r.pack_id, r.offset
        )));
    }
    Ok(framed)
}

/// Read one chunk by its manifest ref, opening the pack that holds it.
/// The committed state a store reads and builds on: the newest generation
/// whose superblock opens **and whose manifest decodes**.
///
/// A manifest that does not decode — one naming a pack outside the reserved
/// grammar ([`PackId`], kotton #273) — is sealed under the person's own key,
/// so a device of theirs wrote it, wrongly. Its generation is passed over as a
/// superblock that does not open is, and reported on the same channel, a
/// `warn` from `crate::superblock` naming the superblock's key and the
/// refusal: one bad ref costs the generation it is in, not the mount.
///
/// Only that refusal is passed over ([`ManifestDecodeError::PackIdRefused`]).
/// A manifest that is malformed, or of a version this code does not read,
/// fails the load as it always did: it may be a newer device's correct write,
/// and building past it would roll that device back. A manifest whose pack
/// cannot be *read* fails the load too; that says nothing about the
/// generation.
struct Committed {
    superblock: Superblock,
    manifest: Manifest,
    /// The newer generations passed over, newest first (`Adopted::passed_over`).
    passed_over: Vec<PassedOver>,
    /// The newer superblocks the load's walk found present and not opening,
    /// newest first (`Adopted::not_opened`): this walk's reading, handed to
    /// the pass that made it and kept nowhere else.
    not_opened: Vec<NotOpened>,
}

impl Committed {
    /// The generation a commit built on this state follows: the highest of the
    /// one adopted, those passed over above it (kotton #308), and the
    /// superblocks above it that do not open (kotton #368). Every superblock
    /// above the adopted one is one of these, since a superblock that could
    /// not be read ends the walk, so a commit is numbered above every
    /// superblock on the shelf, and sorts above each by generation, not by
    /// the key tie-break.
    fn base_generation(&self) -> u64 {
        self.passed_over
            .iter()
            .map(|p| p.generation)
            .chain(self.not_opened.iter().map(|n| n.generation))
            .fold(self.superblock.generation, u64::max)
    }

    /// What this load's walk read of the shelf, for the retirement of the
    /// commit built on it: the superblocks it found not opening are neither.
    fn reading(&self) -> ShelfReading {
        ShelfReading {
            neither: self.not_opened.iter().map(|n| n.key.clone()).collect(),
            ..ShelfReading::default()
        }
    }
}

/// Load the committed state, and record in `known` what the load learned of
/// the generations it walked: the one adopted decodes, and each one passed
/// over is held. Retirement decides from that, and reads no manifest again
/// ([`retire_superseded`]).
async fn load_committed<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    known: &Known,
) -> ObjectStorageResult<Option<Committed>> {
    let adopted = load_adopted_superblock(store, k_pack, |sb| async move {
        let framed = read_framed_chunk_from(store, k_pack, &sb.manifest).await?;
        match Manifest::decode(&framed) {
            Ok(manifest) => Ok(Ok(manifest)),
            Err(refused @ ManifestDecodeError::PackIdRefused(_)) => Ok(Err(refused.into())),
            Err(ManifestDecodeError::Malformed(e)) => Err(e),
        }
    })
    .await?;
    Ok(adopted.map(|a| {
        known.learn(&a.key, Standing::Adoptable);
        for p in &a.passed_over {
            known.learn(&p.key, Standing::Held(p.why.clone()));
        }
        Committed {
            superblock: a.superblock,
            manifest: a.state,
            passed_over: a.passed_over,
            not_opened: a.not_opened,
        }
    }))
}

/// What compaction's check found of one present generation
/// ([`held_generation`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Checked {
    /// Its superblock opens and its manifest is refused for a pack id.
    /// Carries the refusal.
    Held(String),
    /// Its superblock opens and its manifest decodes. Carries every pack
    /// the generation names ([`packs_named`], and the one its manifest is
    /// in), so that compaction leaves
    /// whole each generation it keeps as one of the two adoptable ones
    /// (kotton #423).
    Adoptable(BTreeSet<PackId>),
    /// Its superblock is present and does not open, or the manifest pack it
    /// names is not found. It holds nothing and is no fallback, now; a
    /// reading of the shelf, kept by no one ([`ShelfReading`]).
    Neither,
}

/// Every pack `manifest` names: the packs its files, its retained losing
/// versions, its kept versions, its kept deleted files and its history
/// segments point into. Delete any one of these, or the pack the manifest
/// itself is in, and its generation names what is gone: it no longer opens as
/// a fallback, or opens on a file it cannot read.
fn packs_named(manifest: &Manifest) -> BTreeSet<PackId> {
    manifest.entries().flat_map(|e| &e.chunks).chain(&manifest.log).map(|r| r.pack_id.clone()).collect()
}

/// Whether the generation whose superblock is `key` is **held**, adoptable,
/// or neither (kotton #368). Held: its superblock opens and its manifest is
/// refused for a pack id ([`ManifestDecodeError::PackIdRefused`]).
///
/// A held generation's manifest may be the only one naming some packs, and
/// none of them can be read through it. So while it is present nothing that
/// deletes may run on the strength of the manifests that *do* decode:
/// compaction refuses, and retirement ([`retire_superseded`]) keeps its
/// superblock. A superblock that does not open, or whose manifest pack is
/// gone (a superseded generation whose manifest compaction already retired),
/// holds nothing, and is neither: not held, and no fallback either. A read
/// that fails otherwise, or a superblock or manifest of a version this code
/// does not read, or a manifest that is malformed, is an error, not an
/// answer, and refuses the pass: such a write may be a newer device's correct
/// one, whose packs compaction must not delete (kotton #423).
///
/// Gone means not found: on a fetching shelf, a pack no drive it reached
/// holds. A fetch that failed, the drive unreachable or erroring, is a
/// backend error (`crate::fetch`, kotton #410), and it comes back as one:
/// the generation is kept, undecided, and compaction refuses the pass rather
/// than retire on the word of a drive it could not reach.
///
/// Only compaction asks this, of every present generation, before it
/// deletes anything. Retirement after a commit does not: it reads no
/// manifest, and decides from what is [`Known`], what its own pass read
/// ([`ShelfReading`]), and whether each superblock it would count opens
/// ([`superblock_opens`]).
async fn held_generation<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    key: &str,
) -> ObjectStorageResult<Checked> {
    let sb = match read_superblock_checked(store, k_pack, key).await? {
        Ok(sb) => sb,
        Err(WhyNotOpened::Unopenable(_)) => return Ok(Checked::Neither),
        // A newer device's write. Its state and the packs it names are not
        // this device's to judge, so nothing that deletes runs beside it.
        Err(WhyNotOpened::UnsupportedVersion(version)) => {
            return Err(ObjectStorageError::BackendError(format!(
                "compaction not run: generation {key} is of superblock version {version}, which this \
                 device does not read; a newer device wrote it, and the packs it names are kept"
            )))
        }
    };
    let framed = match read_framed_chunk_from(store, k_pack, &sb.manifest).await {
        Ok(framed) => framed,
        Err(ObjectStorageError::NotFound(_)) => return Ok(Checked::Neither),
        Err(e) => return Err(e),
    };
    match Manifest::decode(&framed) {
        Ok(manifest) => {
            let mut named = packs_named(&manifest);
            named.insert(sb.manifest.pack_id);
            Ok(Checked::Adoptable(named))
        }
        Err(refused @ ManifestDecodeError::PackIdRefused(_)) => Ok(Checked::Held(refused.to_string())),
        Err(ManifestDecodeError::Malformed(e)) => Err(e),
    }
}

/// What one superblock generation is **as written**, learned from what this
/// store's own passes already did: never by a read made to find out, and
/// never a reading of the shelf.
///
/// Both are properties of the key as this store read it. A superblock key
/// carries a random nonce bound as its seal's AAD, so only the superblock
/// sealed for that key opens under it; the manifest it names is read only
/// when its digest matches the one the superblock holds. So a manifest that
/// decoded under a key is that manifest whenever it is read, and one refused
/// for a pack id is refused whenever it is read: a repair is a new manifest,
/// and so a new generation under a new key.
///
/// What a pass finds of the shelf at one moment (a superblock that does not
/// open, a manifest pack not found) is not one of these, and is never
/// stored: a torn or partly delivered twin can complete afterwards. That
/// reading, *neither*, decides the pass that made it ([`ShelfReading`],
/// [`superblock_opens`]), and overrides adoptable there.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Standing {
    /// Its manifest decoded when this store read it: this store committed
    /// it, or adopted it in [`load_committed`]. The manifest is immutable,
    /// but compaction may retire the pack it is in, and a superblock can be
    /// torn at rest; after either the key is *neither* (kotton #368). That is
    /// learned by the pass that retires, never from this record: from its own
    /// reading ([`ShelfReading`]), and on every path from opening the
    /// superblocks it would count ([`superblock_opens`]). A manifest pack
    /// retired since is seen by compaction's check alone, and compaction
    /// retires no manifest pack a generation it keeps names (kotton #423).
    Adoptable,
    /// Its manifest was refused for a pack id ([`held_generation`]): passed
    /// over in [`load_committed`], or found so by compaction's check. Carries
    /// the refusal.
    Held(String),
}

/// What this store knows of the superblock generations on its shelf, by key
/// ([`Standing`]), so that retirement after a commit can decide without
/// reading.
///
/// It is fed by what the passes already do: a commit learns the key it wrote
/// (adoptable), [`load_committed`] the generation it adopted (adoptable) and
/// those it passed over (held), and compaction's check the generations it
/// finds held. It holds only what a key is as written, as this store read
/// it. What a pass reads of the shelf, a generation compaction's check finds
/// adoptable or *neither*, or a superblock a load's walk could not open
/// (kotton #368), is never stored here: it decides that pass's retirement
/// alone ([`ShelfReading`], [`retire_superseded`]).
/// It is held in memory, for the life of the store, and dropped for keys no
/// longer on the shelf.
#[derive(Default)]
struct Known(Mutex<BTreeMap<String, Standing>>);

impl Known {
    /// Record `standing` for `key`. **Held beats adoptable, and nothing
    /// replaces held.** Neither can turn into the other for one key (see
    /// [`Standing`]), so this only decides which answer is trusted should
    /// they ever disagree: the one that keeps the superblock.
    fn learn(&self, key: &str, standing: Standing) {
        let mut known = self.0.lock().unwrap();
        match standing {
            Standing::Held(_) => {
                known.insert(key.to_owned(), standing);
            }
            Standing::Adoptable => {
                known.entry(key.to_owned()).or_insert(standing);
            }
        }
    }

    fn standing(&self, key: &str) -> Option<Standing> {
        self.0.lock().unwrap().get(key).cloned()
    }

    /// Forget every key not in `present`.
    fn keep_only(&self, present: &BTreeSet<&str>) {
        self.0.lock().unwrap().retain(|k, _| present.contains(k.as_str()));
    }
}

/// What one pass read of the shelf, for that pass's own retirement: a value,
/// handed from the read to the retirement and kept nowhere (kotton #319,
/// #368).
///
/// - A commit's load hands what its walk found: the superblocks above its
///   base that are present and do not open are `neither`
///   ([`Committed::reading`]).
/// - Compaction hands its full check of every present generation
///   ([`held_generation`]), read before it deletes anything: `adoptable`
///   and `neither`, with `check` set.
///
/// - A commit built on the cached state made no load, and hands
///   [`ShelfReading::of_cached_state`]: nothing read beyond what retirement
///   itself reads.
///
/// Whatever the pass hands, retirement opens every superblock it would count
/// ([`superblock_opens`]), so no path counts a key that no longer opens,
/// whatever [`Known`] says of it. A superblock that could not be read is in
/// neither set: the read's error ends the walk, refuses compaction's pass,
/// or fails the retirement.
#[derive(Debug, Default)]
struct ShelfReading {
    /// Keys this pass read as adoptable. Only compaction's check fills it.
    adoptable: BTreeSet<String>,
    /// Keys this pass read as neither held nor adoptable: a superblock that
    /// does not open, or one whose manifest pack is not found.
    neither: BTreeSet<String>,
    /// Whether this is compaction's check, which read every present
    /// generation. Only then is a generation read as neither retired, and
    /// only past the two kept.
    check: bool,
}

impl ShelfReading {
    /// The reading of a commit built on the cached state, which made no load
    /// of its own: it read no superblock and no manifest. Retirement still
    /// opens every superblock it would count ([`superblock_opens`]), so a key
    /// torn since the state was cached is not counted (kotton #368).
    fn of_cached_state() -> Self {
        Self::default()
    }
}

/// Whether the superblock under `key` opens now: `Some(true)` if it does,
/// `Some(false)` if it is present and does not open (torn, corrupt or
/// relocated), `None` if it has gone from the shelf since the listing.
///
/// **The one rule for which superblocks retirement may count** (kotton
/// #368): a generation counts toward the two only if its superblock opens
/// when the retirement runs, whatever [`Known`] says of the key and whichever
/// pass is retiring. It reads the superblock only, never the manifest it
/// names. Superblocks are kept whole on every device, and a fetching shelf
/// fetches only packs (`crate::fetch`), so this asks no drive, and a commit
/// still makes no request a drive could join to its timing (kotton #319). A
/// read that fails otherwise is an error, never a "does not open".
async fn superblock_opens<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    key: &str,
) -> ObjectStorageResult<Option<bool>> {
    match read_superblock(store, k_pack, key).await {
        Ok(sb) => Ok(Some(sb.is_some())),
        Err(ObjectStorageError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Retire the superblocks a commit superseded, keeping **two adoptable
/// generations, beside every held one, every one this pass read as neither,
/// and every one not known**, and **reading no manifest** to decide (kotton
/// #319). Every path that commits retires through here, with its own pass's
/// `reading`; there is no entry point without one.
///
/// `committed` is the key the commit just wrote; with it, retirement decides
/// from what the store already knows of each key as written ([`Known`]): the
/// commit's own generation, the base it loaded and the generations passed
/// over above that base ([`load_committed`]), what earlier commits of this
/// store learned the same way, and the held generations compaction's check
/// found. `reading` is what this pass itself read of the shelf
/// ([`ShelfReading`]). No manifest is read at commit time; only the
/// superblocks retirement would count are opened ([`superblock_opens`]),
/// which asks no drive. A manifest re-read
/// here would, on a fetching shelf, ask the drive for an old index pack this
/// device no longer holds, a request timed to a commit, which the drive could
/// join to the device's reads.
///
/// The walk is newest first, and each generation is one of:
///
/// - **Held**: never retired, since its superblock is what holds the packs
///   only it names, and never counted toward the two, since it is not
///   adoptable. A commit past it (kotton #316) that kept only the two newest
///   superblocks would keep the held one and the commit, and retire the
///   generation the commit was built on, so a tear of the commit would leave
///   nothing that decodes.
/// - **Neither** (kotton #368), read so by this pass: not counted, even where
///   [`Known`] says adoptable, since the pass's reading is newer than what
///   the store learned of the key. A commit past a torn generation N that
///   counted it would keep the commit and N and retire the generation it was
///   built on, so a tear of the commit would leave nothing that opens. A
///   commit keeps it; compaction, whose check read every present
///   generation, retires it once two adoptable generations sort above it.
/// - **Adoptable**, known so or read so by compaction's check: the first two
///   whose superblock opens now ([`superblock_opens`]) are kept and counted,
///   and every one past them is retired. One that is present and does not
///   open is neither, kept and not counted: [`Known`] said adoptable of the
///   key when this store read it, and a superblock can be torn at rest since,
///   which a commit built on the cached state has not otherwise read.
/// - **Not known**: kept, and not counted. Only a generation known to be
///   adoptable is a fallback a commit can count on; one it has not
///   classified may be held, and is kept for compaction, whose check reads
///   every present generation, to decide. Counting it would let an
///   unclassified generation (a twin that arrived after the load, say) stand
///   in for the base the commit was built on, which is the gap kotton #316
///   closed for held generations. What it costs: a generation this store
///   never committed, loaded or found held (the one below the base on the
///   first commit after the store is built, a twin from another device, or
///   one compaction counted from its reading but nothing showed adoptable)
///   stays on the shelf until compaction runs, and compaction does not run
///   while a held generation is present.
///
/// Compaction's reading decides that pass's retirement and no later one: a
/// generation it read as adoptable or neither is not known to the commits
/// that follow. Of what compaction kept, that is at most the one superblock,
/// the second of the two, counted from its reading alone, and any it read as
/// neither, which stay until the next compaction decides them. The base
/// compaction keeps as the second of the two is whole: compaction deletes no
/// pack a generation it keeps names (kotton #423). Returns how many were
/// deleted.
async fn retire_superseded<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    known: &Known,
    committed: &str,
    reading: &ShelfReading,
) -> ObjectStorageResult<usize> {
    const ADOPTABLE_KEPT: usize = 2;
    known.learn(committed, Standing::Adoptable);
    let keys = superblock_keys(store).await?;
    known.keep_only(&keys.iter().map(|(_, k)| k.as_str()).collect());
    if keys.len() <= ADOPTABLE_KEPT {
        return Ok(0);
    }
    let mut kept = 0usize;
    let mut retired = 0usize;
    for (_, key) in keys {
        let standing = known.standing(&key);
        if let Some(Standing::Held(why)) = &standing {
            tracing::warn!(%key, error = %why, "keeping a superblock generation whose manifest was refused");
            continue;
        }
        if reading.neither.contains(&key) {
            if reading.check && kept >= ADOPTABLE_KEPT {
                store.delete_sealed(Path::new(&key)).await?;
                retired += 1;
            } else {
                tracing::debug!(%key, "keeping a superblock generation that does not open or names no manifest; it does not count toward the two");
            }
            continue;
        }
        if standing != Some(Standing::Adoptable) && !reading.adoptable.contains(&key) {
            tracing::debug!(%key, "keeping a superblock generation this store has not classified; compaction decides it");
            continue;
        }
        if kept < ADOPTABLE_KEPT {
            match superblock_opens(store, k_pack, &key).await? {
                Some(true) => kept += 1,
                Some(false) => {
                    tracing::debug!(%key, "keeping a superblock generation that no longer opens; it does not count toward the two");
                }
                None => {}
            }
            continue;
        }
        store.delete_sealed(Path::new(&key)).await?;
        retired += 1;
    }
    Ok(retired)
}

async fn read_framed_chunk_from<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    r: &PackChunkRef,
) -> ObjectStorageResult<Vec<u8>> {
    let blob = store.get_sealed(r.pack_id.as_path()).await?;
    let plaintext = open_pack(k_pack, &blob)?;
    framed_from_plaintext(&plaintext, r)
}

/// Seal the history segment and the manifest, write out the packs, verify
/// everything the new state depends on, and commit the superblock.
///
/// This is the tail of every write that moves the store's root pointer, held in
/// one place because the ordering **is** the safety argument and
/// two copies of a safety argument are one copy and one liability. The batch
/// packing pass and the streaming ingest reach it by different routes and leave
/// through the same door: no name resolves to the new state until every chunk
/// it depends on has been read back out of a sealed pack and matched against
/// its digest, and the manifest has been parsed back into exactly what was
/// committed.
///
/// `written` names the paths this change writes and `deleted` the deletes it
/// makes, each stamped here ([`stamp`]) — together they are the history
/// segment's contents and the set verified before anything is deleted. `renamed`
/// is the files it renames, each logged as a write and a delete that name each
/// other ([`Renamed`]); no chunk of theirs is verified but one sealed again,
/// since nothing they held is retired. `intact` says what a failure leaves untouched, because the caller
/// knows what it has not yet retired and this does not.
///
/// Returns the committed generation, how many packs were written, and the
/// superblock key it wrote, which retirement is handed ([`retire_superseded`]);
/// or [`Superseded`], with nothing committed, when `base_gen` is no longer the
/// current generation by the time the commit is made ([`commit_on_base`]).
#[allow(clippy::too_many_arguments)]
async fn commit_new_state<S: LooseObjectSource + 'static>(
    loose: &Loose<S>,
    log: Option<&LogWriter>,
    writer: &mut PackWriter<S>,
    base_manifest: &Manifest,
    new_manifest: &mut Manifest,
    base_gen: u64,
    written: &[String],
    deleted: &mut [Deletes],
    renamed: &mut [Renamed],
    made_from: &mut BTreeMap<String, MadeFrom>,
    intact: &str,
    only_where: Option<OnlyWhere<'_>>,
) -> ObjectStorageResult<Result<(u64, usize, String), Superseded>> {
    let (store, k_pack, state) = (&*loose.shelf, &loose.k_pack, &*loose.state);
    // Stamped before serialization so the sealed manifest carries the
    // generation it is about to be committed at — the only thing a recovery scan
    // can order manifests by once the superblock is gone.
    let generation = base_gen + 1;
    new_manifest.generation = generation;
    let stamps = stamp(store, k_pack, log, state, base_manifest, new_manifest, written, deleted, renamed, made_from).await;

    // The content this change wrote is sealed in its own packs, and the index
    // — the segment and the manifest — in packs of its own
    // ([`CONTENT_PACK_PREFIX`]), so a device can keep the index without the
    // content. `writer` may hold content chunks; the index writer holds none.
    // The head segment's name, read before anything is written, so a head
    // that cannot be read refuses the write with nothing left behind. A
    // segment does not claim a parent it did not read, nor go on as though it
    // were the first: the parent is named by what it says, so it is found
    // however many times, and under whichever key, it is sealed again.
    let parents = match (log, base_manifest.log.last()) {
        (Some(log), Some(r)) => {
            let framed = read_framed_chunk_from(store, k_pack, r).await?;
            vec![Segment::open_named(&log.k_log, &framed)?.0]
        }
        _ => Vec::new(),
    };

    writer.flush().await?;
    let mut index = PackWriter::new(Arc::clone(&writer.store), *k_pack);

    // The history segment for this change, appended before the
    // manifest so both land in the same pack when they fit.
    //
    // Deriving the segment from the change rather than from intercepting each
    // `put` is deliberate: the caller already knows exactly what changed and
    // what the previous state was, so the log costs no change to the ordinary
    // write path, which stays a plain durable object write.
    let mut segment_refs = Vec::new();
    match log {
        None => {}
        Some(log) => {
            // `seq` is the generation this segment is committed at.
            // Monotonic per writer, since a writer's own generations only
            // increase, and unique across writers because `(writer, seq)`
            // differs on the writer. Gaps are fine — the log asks for
            // monotonic, not gapless.
            let mut segment = Segment::new(log.writer_did.clone(), generation);
            segment.parents = parents;

            for (path, at) in written.iter().zip(stamps) {
                let entry = &new_manifest.files[path];
                // A write that says where it came from is recorded as saying
                // so — a restore and a put back do. Any other write was made
                // from the version this store held when it landed, which is
                // the one any writer reading the file would have opened.
                let MadeFrom { parent, written_from } = match made_from.get(path) {
                    Some(made_from) => made_from.clone(),
                    None => MadeFrom::held(base_manifest, path),
                };
                // The contents it was made from again: nothing changed, and an
                // entry that named its own contents would supersede the write
                // of them that is there.
                let digest = entry.content_id();
                if parent.as_ref() == Some(&digest) {
                    continue;
                }
                segment.entries.push(HistoryEntry::ObjectWrite {
                    path: path.clone(),
                    digest,
                    size: entry.size,
                    written_from,
                    renamed_from: None,
                    parent,
                    at,
                });
            }
            for d in deleted {
                segment.entries.push(HistoryEntry::ObjectDelete {
                    path: d.path.clone(),
                    parent: d.parent(base_manifest),
                    at: d.at,
                    renamed_to: None,
                });
            }

            // A folder's renames can be more than one chunk holds, so they are
            // in as many segments as they need, all named by the one manifest.
            // The two entries of one version are in one segment.
            let mut bytes = 0;
            for pair in renamed.iter().flat_map(Renamed::entries) {
                let said = serde_json::to_vec(&pair)
                    .map_err(|e| ObjectStorageError::BackendError(format!("segment serialize: {e}")))?
                    .len();
                if bytes + said > RENAMES_IN_A_SEGMENT && bytes > 0 {
                    let (name, framed) = segment.seal(&log.k_log)?;
                    let digest = chunk_digest(&framed);
                    segment_refs.push(index.push(framed, &digest).await?);
                    segment = Segment::new(log.writer_did.clone(), generation);
                    segment.parents = vec![name];
                    bytes = 0;
                }
                bytes += said;
                segment.entries.extend(pair);
            }

            if !segment.entries.is_empty() {
                let framed = segment.to_chunk(&log.k_log)?;
                let digest = chunk_digest(&framed);
                segment_refs.push(index.push(framed, &digest).await?);
            }
            new_manifest.log.extend(segment_refs.iter().cloned());
        }
    }

    // The manifest itself is the final chunk. Its refs to chunks in the
    // still-open pack are already fixed — offsets are assigned at push —
    // so there is no circularity in it landing in that same pack.
    let manifest_framed = new_manifest.to_chunk()?;
    let manifest_digest = chunk_digest(&manifest_framed);
    let manifest_ref = index.push(manifest_framed, &manifest_digest).await?;
    index.flush().await?;
    let packs_written = writer.written.len() + index.written.len();

    // Verify every chunk this change's files now depend on — including
    // reused ones, because retiring what they replace stakes those files on
    // them — plus the manifest chunk, before anything is deleted.
    let mut to_verify: BTreeMap<PackId, Vec<PackChunkRef>> = BTreeMap::new();
    for path in written {
        for r in &new_manifest.files[path].chunks {
            to_verify.entry(r.pack_id.clone()).or_default().push(r.clone());
        }
    }
    for r in renamed.iter() {
        let held = base_manifest.files.get(&r.from).map(|entry| &entry.chunks);
        for r in new_manifest.files[&r.to].chunks.iter().filter(|r| !held.is_some_and(|held| held.contains(r))) {
            to_verify.entry(r.pack_id.clone()).or_default().push(r.clone());
        }
    }
    to_verify
        .entry(manifest_ref.pack_id.clone())
        .or_default()
        .push(manifest_ref.clone());
    // The segment is user history; it is verified before anything is retired,
    // exactly like the chunks the manifest depends on.
    for r in &segment_refs {
        to_verify.entry(r.pack_id.clone()).or_default().push(r.clone());
    }
    for (pack_id, refs) in &to_verify {
        let blob = store.get_sealed(pack_id.as_path()).await?;
        let plaintext = open_pack(k_pack, &blob)?;
        for r in refs {
            framed_from_plaintext(&plaintext, r).map_err(|e| {
                ObjectStorageError::BackendError(format!(
                    "pack verification failed, {intact}: {e}"
                ))
            })?;
        }
    }
    // The manifest chunk must parse back to exactly what was committed.
    let readback =
        Manifest::from_chunk(&read_framed_chunk_from(store, k_pack, &manifest_ref).await?)?;
    if &readback != new_manifest {
        return Err(ObjectStorageError::BackendError(format!(
            "manifest read-back mismatch, {intact}"
        )));
    }

    Ok(commit_only_where(loose, base_gen, manifest_ref, only_where)
        .await?
        .map(|key| (generation, packs_written, key)))
}

/// A delete a commit logs.
struct Deletes {
    path: String,
    at: u64,
    /// The id of the delete whose file this lets go for good, or `None` for a
    /// delete of the file the base held at the path.
    for_good: Option<String>,
}

impl Deletes {
    /// What the log's entry names as the version this deletes.
    fn parent(&self, base: &Manifest) -> Option<String> {
        self.for_good.clone().or_else(|| base.files.get(&self.path).map(FileEntry::content_id))
    }

    /// The delete's own id.
    fn id(&self, base: &Manifest) -> String {
        delete_id(&self.path, self.parent(base).as_deref(), self.at)
    }
}

/// How many bytes of a commit's renames one history segment holds, as they
/// serialize. A chunk is no larger than a pack ([`PackWriter::push`]).
const RENAMES_IN_A_SEGMENT: usize = 4 * 1024 * 1024;

/// A file a commit renames, for the log: each version of it goes, a delete at
/// `from` and a write at `to` for each, so that none is left at the old path
/// to be shown there.
struct Renamed {
    from: String,
    to: String,
    /// The newest delete kept from `to`, which the file is written after.
    after: Option<String>,
    /// The versions it retained, and last the one it shows.
    versions: Vec<RenamedVersion>,
}

struct RenamedVersion {
    content: String,
    size: u64,
    left: u64,
    arrived: u64,
}

impl Renamed {
    /// What the log says of each version ([`HistoryEntry::ObjectWrite`]'s
    /// `renamed_from`).
    fn entries(&self) -> impl Iterator<Item = [HistoryEntry; 2]> + '_ {
        self.versions.iter().map(|v| {
            [
                HistoryEntry::ObjectDelete {
                    path: self.from.clone(),
                    parent: Some(v.content.clone()),
                    at: v.left,
                    renamed_to: Some(self.to.clone()),
                },
                HistoryEntry::ObjectWrite {
                    path: self.to.clone(),
                    digest: v.content.clone(),
                    size: v.size,
                    parent: self.after.clone(),
                    at: v.arrived,
                    written_from: None,
                    renamed_from: Some(self.from.clone()),
                },
            ]
        })
    }
}

/// What a write a commit logs came after, and where its content came from
/// ([`HistoryEntry::ObjectWrite`]).
#[derive(Clone)]
struct MadeFrom {
    parent: Option<String>,
    written_from: Option<String>,
}

impl MadeFrom {
    /// A write made on what `base` holds at `path`: the file there, or, where
    /// there is none, the newest delete of one still kept, by its id. Nothing
    /// was open there, so such a write was written from nothing.
    fn held(base: &Manifest, path: &str) -> Self {
        match base.files.get(path).map(FileEntry::content_id) {
            Some(held) => Self { parent: Some(held.clone()), written_from: Some(held) },
            None => Self { parent: base.newest_deleted(path).map(|d| d.id(path)), written_from: None },
        }
    }
}

/// The newest second any entry this device has seen is stamped with, by path,
/// and the segments it was read out of, by digest.
#[derive(Default)]
struct Stamps {
    newest: BTreeMap<String, u64>,
    read: BTreeSet<String>,
}

impl Stamps {
    /// Read the segments `log` names that were not read before. One that
    /// cannot be read is passed over: it withholds no write.
    async fn read<S: SealedObjectAccess + ?Sized>(
        &mut self,
        store: &S,
        k_pack: &[u8; 32],
        k_log: &[u8; 32],
        log: &[PackChunkRef],
    ) {
        for r in log {
            if self.read.contains(&r.digest) {
                continue;
            }
            let segment = read_framed_chunk_from(store, k_pack, r).await.and_then(|framed| Segment::open_named(k_log, &framed));
            let segment = match segment {
                Ok((_, segment)) => segment,
                Err(e) => {
                    tracing::warn!(error = %e, "a history segment was not read; a write here may be stamped before one in it");
                    continue;
                }
            };
            for entry in &segment.entries {
                if let Some(path) = entry.path() {
                    let newest = self.newest.entry(path.to_owned()).or_default();
                    *newest = entry.at().max(*newest);
                }
            }
            self.read.insert(r.digest.clone());
        }
    }
}

/// Stamp every entry a commit on `base` makes: by the clock, and at least one
/// second after the newest entry this device has seen at its path. A delete is
/// stamped before a write of the same commit, which can be what replaced the
/// file. Returns the second of each of `written`.
///
/// So an entry made with another in view is later than it, whatever the two
/// clocks say, and no two share a delete's id. An entry names what it was made
/// from by its contents, which can be written more than once, and it is the
/// stamps that say which of those writes it saw. A path a clock far ahead has
/// stamped carries that stamp forward: what is written there after counts on
/// from it, until the clocks pass it. No other path does.
#[allow(clippy::too_many_arguments)]
async fn stamp<S: SealedObjectAccess + ?Sized>(
    store: &S,
    k_pack: &[u8; 32],
    log: Option<&LogWriter>,
    state: &PackState,
    base: &Manifest,
    next: &mut Manifest,
    written: &[String],
    deleted: &mut [Deletes],
    renamed: &mut [Renamed],
    made_from: &mut BTreeMap<String, MadeFrom>,
) -> Vec<u64> {
    if written.is_empty() && deleted.is_empty() && renamed.is_empty() {
        return Vec::new();
    }
    let mut seen = state.stamps.lock().await;
    if let Some(log) = log {
        seen.read(store, k_pack, &log.k_log, &base.log).await;
    }
    let mut made: BTreeMap<String, u64> = BTreeMap::new();
    let mut after = |path: &str, clock: u64| {
        let kept = base.newest_deleted(path).map(|d| d.at);
        let newest = made.get(path).copied().max(seen.newest.get(path).copied()).max(kept);
        let at = newest.map_or(clock, |newest| clock.max(newest.saturating_add(1)));
        made.insert(path.to_owned(), at);
        at
    };
    for d in deleted {
        let was = d.id(base);
        let at = after(&d.path, d.at);
        if at == d.at {
            continue;
        }
        d.at = at;
        if d.for_good.is_none() {
            if let Some(kept) = next.take_deleted(&d.path, &was) {
                next.keep_deleted(&d.path, kept.entry, at);
            }
        }
        for from in made_from.values_mut().filter(|from| from.parent.as_ref() == Some(&was)) {
            from.parent = Some(d.id(base));
        }
    }
    // In order, so the version a renamed file shows is its newest there.
    for r in renamed {
        for v in &mut r.versions {
            v.left = after(&r.from, v.left);
            v.arrived = after(&r.to, v.arrived);
        }
    }
    written.iter().map(|path| after(path, next.files[path].modified.or_else(now_secs).unwrap_or(0))).collect()
}

/// A delete of a person's file, as the log has it.
struct LoggedDelete<'a> {
    id: String,
    path: &'a str,
    /// The contents it deleted, or the delete it lets go for good.
    parent: Option<&'a str>,
    /// Where the file went, if it was renamed.
    renamed_to: Option<&'a str>,
}

/// Every delete of a person's file in `segments`, and every rename of one or
/// of a folder's own entry.
fn deletes_in<'a>(segments: impl Iterator<Item = &'a Segment>) -> Vec<LoggedDelete<'a>> {
    segments
        .flat_map(|segment| &segment.entries)
        .filter_map(|entry| match entry {
            HistoryEntry::ObjectDelete { path, parent, at, renamed_to } if kept_when_deleted(path) || renamed_to.is_some() => {
                Some(LoggedDelete {
                    id: delete_id(path, parent.as_deref(), *at),
                    path,
                    parent: parent.as_deref(),
                    renamed_to: renamed_to.as_deref(),
                })
            }
            _ => None,
        })
        .collect()
}

/// The path each file `segment` renames was at, and the one it went to.
fn renames_in(segment: &Segment) -> impl Iterator<Item = (&str, &str)> {
    segment.entries.iter().filter_map(|entry| match entry {
        HistoryEntry::ObjectWrite { path, renamed_from: Some(from), .. } => Some((from.as_str(), path.as_str())),
        _ => None,
    })
}

/// The paths where `segments` write contents the path held already over other
/// contents: a write that is not of a put back and says it was written from
/// the contents it has. Settling a conflict writes so
/// ([`PackedObjectStorage::resolve_conflict`]), and so does restoring a kept
/// version. An edit does not, one back to what the file held before included.
fn chosen_again<'a>(segments: impl Iterator<Item = &'a Segment>) -> BTreeSet<&'a str> {
    segments
        .flat_map(|segment| &segment.entries)
        .filter_map(|entry| match entry {
            HistoryEntry::ObjectWrite { path, digest, parent: Some(parent), written_from: Some(from), .. }
                if from == digest && !is_delete_id(parent) =>
            {
                Some(path.as_str())
            }
            _ => None,
        })
        .collect()
}

/// The digest of every chunk `entries` hold.
fn digests<'a>(entries: impl Iterator<Item = &'a FileEntry>) -> BTreeSet<&'a str> {
    entries.flat_map(|entry| &entry.chunks).map(|r| r.digest.as_str()).collect()
}

/// Owe removal of every chunk `base` held at `paths` that `next` names
/// nowhere, by the pack it is in ([`Manifest::owed`]).
fn owe<'a>(base: &Manifest, next: &mut Manifest, paths: impl Iterator<Item = &'a String>) {
    let named = digests(next.entries());
    let gone = paths
        .filter(|path| kept_when_deleted(path))
        .flat_map(|path| base.entries_at(path))
        .flat_map(|entry| &entry.chunks)
        .filter(|r| !named.contains(r.digest.as_str()))
        .map(|r| r.pack_id.clone());
    let owed = next.owed.iter().cloned().chain(gone).collect();
    next.set_owed(owed);
}

/// A commit not made because the generation it built on is no longer the
/// current one: another commit landed on the shelf after this one read its
/// base, and a manifest built on the older generation would drop what that
/// commit wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Superseded {
    built_on: u64,
    current: u64,
    /// The generation is current, and what is not packed yet has moved instead
    /// ([`OnlyWhere::Settled`]).
    by_what_is_loose: bool,
}

impl Superseded {
    /// The refusal a commit that does not build again returns.
    fn refused(self, what: &str, intact: &str) -> ObjectStorageError {
        if self.by_what_is_loose {
            return ObjectStorageError::BackendError(format!("{what} not committed: it is being written, {intact}"));
        }
        ObjectStorageError::BackendError(format!(
            "{what} not committed: built on generation {} while generation {} is current, {intact}",
            self.built_on, self.current
        ))
    }
}

/// How many times a packing pass or a streamed write builds again on the
/// current generation before it refuses. Each new build follows another
/// commit landing while this one was made, so a store this busy refuses
/// rather than builds without end.
const BUILDS_ON_A_MOVED_BASE: usize = 8;

/// Point the superblock at `manifest` as the generation after `base_gen`, if
/// `base_gen` is still the current generation: the highest on the shelf, or 0
/// when the shelf holds none, which is the generation a load of the shelf
/// builds on (`Committed::base_generation`). Otherwise commit nothing and
/// return [`Superseded`].
///
/// One commit at a time on a store: its commit lock is held from the check to
/// the superblock's write, so no other commit of this store lands between
/// them.
async fn commit_on_base<S: LooseObjectSource + 'static>(
    loose: &Loose<S>,
    base_gen: u64,
    manifest: PackChunkRef,
) -> ObjectStorageResult<Result<String, Superseded>> {
    commit_only_where(loose, base_gen, manifest, None).await
}

/// What a streamed write may land on.
#[derive(PartialEq)]
enum LandsOn {
    /// Whatever is at its path ([`ObjectSink::commit`]).
    Anything,
    /// Nothing ([`ObjectSink::commit_new`]).
    Nothing,
    /// The content of this id ([`ObjectSink::commit_over`]).
    Content(String),
}

impl LandsOn {
    /// What a write to `path` is answered where it may not land.
    fn refused(&self, path: &str) -> ObjectStorageError {
        match self {
            Self::Content(_) => ObjectStorageError::NotTheContent(path.to_owned()),
            Self::Anything | Self::Nothing => ObjectStorageError::AlreadyExists(path.to_owned()),
        }
    }
}

/// What a commit that lands only on nothing, or on one content ([`LandsOn`]),
/// is held to: the locks every delete and every put hold, taken in that order
/// after the commit lock, and the claim on the path, which a put or a delete
/// landing there takes away.
///
/// A rename is held to the same locks, and to nothing being loose, being
/// deleted or being streamed at the two paths or beneath them, so what the
/// index says of both is all there is.
#[derive(Clone, Copy)]
enum OnlyWhere<'a> {
    Claimed { claim: &'a StreamClaim, lands_on: &'a LandsOn },
    Settled { from: &'a str, to: &'a str },
}

/// [`commit_on_base`], and with `only_where`, its refusal and nothing
/// committed once anything has landed on its path. No put and no delete lands
/// between that check and the superblock's write.
async fn commit_only_where<S: LooseObjectSource + 'static>(
    loose: &Loose<S>,
    base_gen: u64,
    manifest: PackChunkRef,
    only_where: Option<OnlyWhere<'_>>,
) -> ObjectStorageResult<Result<String, Superseded>> {
    let _one_commit = loose.state.commit_lock.lock().await;
    let nothing_lands = match only_where {
        Some(only_where) => {
            let held = (loose.state.tombstone_lock.lock().await, loose.state.loose_lock.write().await);
            match only_where {
                OnlyWhere::Claimed { claim, lands_on } if !claim.decides() => {
                    return Err(lands_on.refused(&claim.path));
                }
                OnlyWhere::Settled { from, to } if loose.moves_within(from).await? || loose.moves_within(to).await? => {
                    return Ok(Err(Superseded { built_on: base_gen, current: base_gen, by_what_is_loose: true }));
                }
                _ => {}
            }
            Some(held)
        }
        None => None,
    };
    let current = superblock_keys(&*loose.shelf)
        .await?
        .first()
        .map_or(0, |(generation, _)| *generation);
    if current != base_gen {
        return Ok(Err(Superseded {
            built_on: base_gen,
            current,
            by_what_is_loose: false,
        }));
    }
    let held = nothing_lands.as_ref().map(|(no_delete_lands, _)| no_delete_lands);
    loose.commit(held, base_gen + 1, manifest).await.map(Ok)
}

/// Whether anything but a loose copy has `path`, by `manifest`, which the
/// caller read before it asks: a file shown there, a conflict held there, or a
/// streamed write committing there beyond the caller's `own` claims.
///
/// The claims are looked at before the tombstones: a stream clears the
/// tombstone at its path before it lets its claim go, so a tombstone read here
/// is of a delete, and not of a file a stream has just replaced.
async fn is_taken<S: LooseObjectSource>(
    loose: &Loose<S>,
    packing: &Mutex<InFlight>,
    manifest: &Manifest,
    path: &str,
    own: usize,
) -> ObjectStorageResult<bool> {
    let claims = packing.lock().unwrap().streaming.get(path).map_or(0, BTreeSet::len);
    if claims > own || manifest.conflicts.contains_key(path) {
        return Ok(true);
    }
    Ok(manifest.files.contains_key(path)
        && !loose.pending().await?.deleted.contains_key(path))
}

/// One object being written as a stream, sealed into packs as it arrives.
///
/// # Why this is the pack layer's job and not a new format
///
/// A loose object is a single AEAD envelope: one nonce, one tag over the whole
/// plaintext. Nothing can be sealed until the last byte has arrived, and
/// nothing can be opened until the whole thing is read — which is the same
/// fact seen from the write side and the read side, and it is why
/// `MAX_SEALED_OBJECT_BYTES` was a bound on memory rather than on anything a
/// user would recognise.
///
/// The pack layer already stores an object as **independently-sealed pieces
/// with a sealed index**, because content-defined chunking needed that for
/// dedup and edit locality. A streaming ingest is that same machinery fed a
/// piece at a time instead of a file at a time: the bytes at rest are
/// byte-for-byte what a packing pass over the same object would have produced,
/// so nothing about the format on disk changes and nothing needs migrating.
/// What changes is *when* the packing happens for an object too large to hold.
///
/// # What bounds memory
///
/// One chunk being framed (at most `MAX_CHUNK`, 1 MiB), the chunker's buffer
/// (under `MAX_CHUNK`), and the open pack (at most `PACK_SIZE`, 16 MiB). None
/// of these is a function of the object's size.
struct PackStreamSink<S: LooseObjectSource + 'static> {
    store: Arc<S>,
    k_pack: [u8; 32],
    log: Option<Arc<LogWriter>>,
    manifest_cache: Arc<Mutex<CacheState>>,
    tombstone_lock: Arc<tokio::sync::Mutex<()>>,
    /// The store's, so the loose copy this write supersedes is removed only
    /// while no put on its path can land.
    loose_lock: Arc<tokio::sync::RwLock<()>>,
    /// The store's, where this write claims its path when it commits
    /// ([`StreamClaim`]).
    packing: Arc<Mutex<InFlight>>,
    known: Arc<Known>,
    /// The store's sweep lock, held shared from `begin_stream` until the sink
    /// is dropped: the packs it writes are named by no commit until it
    /// commits, and compaction does not run while they are on the shelf
    /// unnamed.
    _writing: tokio::sync::OwnedRwLockReadGuard<()>,
    /// The store's state, kept while the sink lives, so a store built over
    /// the same backing meanwhile is handed the locks this sink holds.
    _state: Arc<PackState>,
    /// Canonical path this object commits to.
    path: String,
    chunker: crate::chunker::StreamChunker,
    /// `None` once committed, so a second commit is refused rather than
    /// silently committing an empty second generation. A commit that failed or
    /// was refused has given it up too: asked again it answers "committed
    /// twice", and the caller streams the object again.
    writer: Option<PackWriter<S>>,
    /// The object's chunks in order, as they are placed.
    chunks: Vec<PackChunkRef>,
    /// Chunks already placed **by this stream**, for self-dedup.
    ///
    /// Deliberately not seeded from the current manifest. Reusing a ref from an
    /// existing manifest is what the batch pass does, which is short. A stream
    /// carrying gigabytes is open long, and a ref it reused would be safe only
    /// for as long as nothing retires the pack it names; compaction in this
    /// process does not run while the sink lives (the sweep lock), but the
    /// stream does not lean on that: re-sealing bytes this stream has already
    /// seen costs disk and cannot dangle.
    seen: HashMap<String, PackChunkRef>,
    /// True size of everything pushed so far.
    size: u64,
    /// The file this write replaces is kept as a deleted file is
    /// ([`PackedObjectStorage::replace_kept`]).
    keeps_replaced: bool,
    /// What may be at its path when it commits.
    lands_on: LandsOn,
    /// The store it writes to, for the packing pass that settles its path
    /// before it replaces what is there
    /// ([`claim_settled`](PackedObjectStorage::claim_settled)).
    of: PackedObjectStorage<S>,
}

impl<S: LooseObjectSource + 'static> PackStreamSink<S> {
    /// Place one content-defined chunk into the open pack.
    async fn place(&mut self, chunk: &[u8]) -> ObjectStorageResult<()> {
        let framed = frame_chunk(ChunkKind::Data, chunk);
        let digest = chunk_digest(&framed);
        let r = match self.seen.get(&digest) {
            Some(existing) => existing.clone(),
            None => {
                let writer = self.writer.as_mut().ok_or_else(|| {
                    ObjectStorageError::BackendError(
                        "streaming write used after it was committed".into(),
                    )
                })?;
                let r = writer.push(framed, &digest).await?;
                self.seen.insert(digest, r.clone());
                r
            }
        };
        self.chunks.push(r);
        Ok(())
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> ObjectSink for PackStreamSink<S> {
    async fn push(&mut self, bytes: &[u8]) -> ObjectStorageResult<()> {
        self.size += bytes.len() as u64;
        for chunk in self.chunker.push(bytes) {
            self.place(&chunk).await?;
        }
        Ok(())
    }

    async fn commit(&mut self) -> ObjectStorageResult<()> {
        // The path is this write's from here: a pass in flight no longer
        // names it or applies a tombstone to it, and a put or a delete that
        // lands on it from now on is what the store reads after this commit.
        let claim = StreamClaim::take(Arc::clone(&self.packing), self.path.clone());
        self.commit_claimed(claim).await.map(drop)
    }

    async fn commit_new(&mut self) -> ObjectStorageResult<()> {
        self.lands_on = LandsOn::Nothing;
        let claim = {
            let _no_put_lands = self.loose_lock.write().await;
            if self.of.loose.is_at(&self.path).await? {
                return Err(ObjectStorageError::AlreadyExists(self.path.clone()));
            }
            StreamClaim::take(Arc::clone(&self.packing), self.path.clone())
        };
        self.commit_claimed(claim).await.map(drop)
    }

    async fn commit_over(&mut self, expect: &str, keep_replaced: bool) -> ObjectStorageResult<String> {
        self.lands_on = LandsOn::Content(expect.to_owned());
        self.keeps_replaced = keep_replaced;
        let claim = self.of.claim_settled(&self.path).await?;
        self.commit_claimed(claim).await
    }
}

impl<S: LooseObjectSource + 'static> PackStreamSink<S> {
    /// [`commit`](ObjectSink::commit), the path claimed. The content id of what
    /// it wrote.
    ///
    /// Refused before anything more is written where the floor record cannot be
    /// read, as a put is: the floor it leaves at its path is read from it.
    async fn commit_claimed(&mut self, claim: StreamClaim) -> ObjectStorageResult<String> {
        self.of.loose.record().await?;
        let mut chunker = std::mem::take(&mut self.chunker);
        for chunk in chunker.finish() {
            self.place(&chunk).await?;
        }
        let mut writer = self.writer.take().ok_or_else(|| {
            ObjectStorageError::BackendError("streaming write committed twice".into())
        })?;
        let entry = FileEntry {
            size: self.size,
            modified: now_secs(),
            chunks: std::mem::take(&mut self.chunks),
            keep_versions: false,
        };
        let content = entry.content_id();
        let written = [self.path.clone()];
        let intact = "the object's previous version is untouched";

        // The base is re-read here rather than remembered from `begin_stream`,
        // because a stream carrying gigabytes is open long enough for the store
        // to have moved underneath it. Building on the generation that is
        // current *now* is what makes a concurrent small write survive this
        // one, instead of being erased by a manifest assembled minutes ago;
        // and a commit that lands while this one is made moves the base again,
        // so this one builds again on that.
        let mut builds = 0;
        let (generation, reading, new_manifest, committed_key) = loop {
            let (base_gen, reading, base_manifest) =
                match load_committed(&*self.store, &self.k_pack, &self.known).await? {
                    Some(c) => (c.base_generation(), c.reading(), c.manifest),
                    None => (0, ShelfReading::default(), Manifest::new()),
                };
            match &self.lands_on {
                LandsOn::Anything => {}
                LandsOn::Nothing => {
                    // Its own claim is on the path.
                    if is_taken(&self.of.loose, &self.packing, &base_manifest, &self.path, 1).await?
                    {
                        return Err(self.lands_on.refused(&self.path));
                    }
                }
                LandsOn::Content(expect) => {
                    let tombs = self.of.loose.pending().await?;
                    let shown = base_manifest
                        .files
                        .get(&self.path)
                        .filter(|_| !base_manifest.conflicts.contains_key(&self.path) && !tombs.deleted.contains_key(&self.path))
                        .map(FileEntry::content_id);
                    // While it decides the path nothing has landed there since
                    // it was claimed, so what the manifest shows is what is
                    // there.
                    if shown.as_ref() == Some(&content) && claim.decides() {
                        return Ok(content);
                    }
                    if shown.as_ref() != Some(expect) {
                        return Err(self.lands_on.refused(&self.path));
                    }
                }
            }
            let mut new_manifest = base_manifest.clone();
            // What a replacing write replaces is deleted in the same commit,
            // and the write names that delete. The same contents again replace
            // nothing.
            let mut deleted: Vec<Deletes> = Vec::new();
            let mut made_from = BTreeMap::new();
            if let Some(replaced) = base_manifest
                .files
                .get(&self.path)
                .filter(|held| self.keeps_replaced && held.content_id() != content)
            {
                let replaced_id = replaced.content_id();
                let at = now_secs().unwrap_or(0);
                new_manifest.keep_deleted(&self.path, replaced.clone(), at);
                made_from.insert(
                    self.path.clone(),
                    MadeFrom { parent: Some(delete_id(&self.path, Some(&replaced_id), at)), written_from: None },
                );
                deleted.push(Deletes { path: self.path.clone(), at, for_good: None });
            }
            new_manifest.files.insert(self.path.clone(), entry.clone());
            // A streamed write supersedes like any other: the file's switch
            // decides whether what it replaced is kept.
            keep_what_was_superseded(&base_manifest, &mut new_manifest);
            if !deleted.is_empty() {
                // The replaced file was deleted, and its switch and versions
                // go with it, as they do in `delete_kept`.
                new_manifest.versions.remove(&self.path);
                new_manifest.files.insert(self.path.clone(), entry.clone());
                owe(&base_manifest, &mut new_manifest, std::iter::once(&self.path));
            }

            match commit_new_state(
                &self.of.loose,
                self.log.as_deref(),
                &mut writer,
                &base_manifest,
                &mut new_manifest,
                base_gen,
                &written,
                &mut deleted,
                &mut [],
                &mut made_from,
                intact,
                (self.lands_on != LandsOn::Anything).then_some(OnlyWhere::Claimed { claim: &claim, lands_on: &self.lands_on }),
            )
            .await?
            {
                Ok((generation, _, key)) => {
                    hold_committed(&*self.store, &self.k_pack, &self._state, &base_manifest, &deleted).await;
                    break (generation, reading, new_manifest, key);
                }
                Err(moved) => {
                    builds += 1;
                    if builds >= BUILDS_ON_A_MOVED_BASE {
                        return Err(moved.refused("streaming write", intact));
                    }
                }
            }
        };

        cache_state(&self.manifest_cache, Some((generation, Arc::new(new_manifest))));
        self.of.loose.state.changed(std::iter::once(self.path.as_str()));

        // Only now is the new content the answer at this path, so only now are
        // the two things that would still shadow it removed. Both run after the
        // commit, so the window between them serves the *old* version rather
        // than a mixture: a reader sees the previous bytes and then the new
        // ones, never neither.
        //
        // A tombstone would make the freshly packed file read as absent — reads
        // consult the tombstone set before the manifest — and a loose copy at
        // the same path would win over it outright, because a loose object is
        // normally the newer one. Here it is the older one, unless a put or a
        // delete has landed on the path since this commit began: then what
        // landed is the newer, and both stay.
        //
        // The path's floor goes past both first, so neither is read again
        // however far the rest of this goes. No put lands while it does: one
        // that lands after carries the count the floor is at.
        {
            let _held = self.tombstone_lock.lock().await;
            let superseded = {
                let _no_put_lands = self.loose_lock.write().await;
                let decides = claim.decides();
                if decides {
                    self.of.loose.floor_after_a_stream(&self.path).await?;
                }
                decides
            };
            if superseded {
                self.of.loose.clear_pending().await?;
            }
        }
        {
            let _removing = self.loose_lock.write().await;
            if claim.decides() {
                match self.store.delete(Path::new(&self.path)).await {
                    Ok(()) | Err(ObjectStorageError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        drop(claim);

        if let Err(e) = retire_superseded(&*self.store, &self.k_pack, &self.known, &committed_key, &reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        Ok(content)
    }
}

/// Fills packs and writes them out as they fill.
///
/// Owns its store handle rather than borrowing one, so a writer can outlive the
/// call that made it — which is what a streaming ingest needs and what a
/// batch pass does not care about either way.
struct PackWriter<S: SealedObjectAccess + ?Sized> {
    store: Arc<S>,
    k_pack: [u8; 32],
    /// Whether every pack this writer seals holds file content and nothing
    /// else — named under [`CONTENT_PACK_PREFIX`] — or may hold the index
    /// (a history segment, a manifest), named as every pack was before.
    content: bool,
    pack_id: PackId,
    group: Vec<Vec<u8>>,
    /// Σ (4-byte length prefix + framed chunk) for the open pack.
    payload: usize,
    written: Vec<PackId>,
}

/// Per-chunk length prefix width inside a pack (mirrors `pack.rs`).
const CHUNK_LEN_BYTES: usize = 4;

impl<S: SealedObjectAccess + ?Sized> PackWriter<S> {
    /// A writer of index packs: what it seals may hold a history segment or a
    /// manifest, and every device that reads the store fetches it.
    fn new(store: Arc<S>, k_pack: [u8; 32]) -> Self {
        Self {
            store,
            k_pack,
            content: false,
            pack_id: Self::fresh_id(false),
            group: Vec::new(),
            payload: 0,
            written: Vec::new(),
        }
    }

    /// A writer of content packs: file content and nothing else, which a
    /// device fetches only for what it keeps whole, or when a file is opened
    /// ([`is_content_pack`]).
    fn content(store: Arc<S>, k_pack: [u8; 32]) -> Self {
        Self { content: true, pack_id: Self::fresh_id(true), ..Self::new(store, k_pack) }
    }

    /// Random 128-bit pack id. Random rather than sequential so two devices
    /// packing independently can never write the same pack key (packs are
    /// immutable; a key collision would pit two contents against each other).
    /// A content pack's id carries [`CONTENT_PACK_PREFIX`]'s `c-`, which no
    /// index pack's hex id can begin with.
    fn fresh_id(content: bool) -> PackId {
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        use std::fmt::Write as _;
        let mut s = String::with_capacity(PACK_PREFIX.len() + 2 + 2 * id.len());
        s.push_str(PACK_PREFIX);
        s.push('/');
        if content {
            s.push_str("c-");
        }
        for b in id {
            let _ = write!(s, "{b:02x}");
        }
        PackId::parse(&s).expect("a fresh pack id is in the reserved grammar by construction")
    }

    /// Append a framed chunk, sealing the open pack first if it would not
    /// fit. Returns the chunk's final ref — offsets are assigned at push and
    /// never change, which is what lets the manifest reference chunks in the
    /// pack it will itself land in.
    async fn push(&mut self, framed: Vec<u8>, digest: &str) -> ObjectStorageResult<PackChunkRef> {
        let need = CHUNK_LEN_BYTES + framed.len();
        if need > crate::pack::max_payload() {
            return Err(ObjectStorageError::BackendError(format!(
                "a single chunk of {} bytes exceeds pack capacity — for a manifest \
                 chunk this means the store has outgrown the single-chunk manifest \
                 (a known RFC-0045 limit; the manifest needs splitting before this \
                 store can pack)",
                framed.len()
            )));
        }
        if self.payload + need > crate::pack::max_payload() {
            self.flush().await?;
        }
        let r = PackChunkRef {
            pack_id: self.pack_id.clone(),
            offset: self.payload as u32,
            length: framed.len() as u32,
            digest: digest.to_string(),
        };
        self.payload += need;
        self.group.push(framed);
        Ok(r)
    }

    /// Seal and write the open pack, if it holds anything.
    async fn flush(&mut self) -> ObjectStorageResult<()> {
        if self.group.is_empty() {
            return Ok(());
        }
        let chunks: Vec<&[u8]> = self.group.iter().map(|c| c.as_slice()).collect();
        // An index pack whose index fits the smaller size is sealed at it
        // (`crate::pack::INDEX_PACK_SIZE`); content, and an index that does
        // not fit, at the full size.
        let size = if !self.content && self.payload <= crate::pack::max_payload_of(crate::pack::INDEX_PACK_SIZE) {
            crate::pack::INDEX_PACK_SIZE
        } else {
            crate::pack::PACK_SIZE
        };
        let (blob, refs) = crate::pack::seal_pack_sized(&self.k_pack, &chunks, size)?;

        // The refs handed out by `push` must be exactly what the sealer
        // produced — a divergence would mean every ref in the manifest is a
        // lie, so it is checked for real, not debug-asserted.
        let mut expect = 0u32;
        for (r, chunk) in refs.iter().zip(&self.group) {
            if r.offset != expect || r.length as usize != chunk.len() {
                return Err(ObjectStorageError::BackendError(
                    "pack layout diverged from planned chunk refs".into(),
                ));
            }
            expect += (CHUNK_LEN_BYTES + chunk.len()) as u32;
        }

        self.store.put_sealed(self.pack_id.as_path(), &blob).await?;
        self.written
            .push(std::mem::replace(&mut self.pack_id, Self::fresh_id(self.content)));
        self.group.clear();
        self.payload = 0;
        Ok(())
    }
}

/// `canon`'s versions among `readable`, read from the log's write entries,
/// newest first. See [`PackedObjectStorage::versions`].
///
/// One content written twice — a restore, or a write that happened to
/// reproduce an old version — is one version, reached by the latest moment it
/// was written.
///
/// **Newest is the log's order, not only the clock's.** `at` is whole
/// seconds, so two writes inside one second carry the same `at`. Among those,
/// a version that descends from another — the other is reached by following
/// `parent` back from it, which is the order the log records for one path —
/// is the newer.
///
/// The sort key is `at`, newest first; then, among versions sharing that
/// second, how many of the other listed versions of that second each one
/// descends from, more first; then the content id, ascending, so the order is
/// the same on every device. Two versions with no descent between them (two
/// devices writing concurrently, or a restore that makes each the other's
/// ancestor) can still be told apart by that count when a third listed
/// version of the same second is an ancestor of one only, and so can change
/// places when that third version leaves the kept set. A delete and a
/// re-create inside one second, the delete logged first, start a new chain:
/// the re-create names no parent, so it descends from nothing written before
/// the delete.
fn versions_in_log(
    canon: &str,
    readable: &BTreeMap<String, FileEntry>,
    segments: Vec<Segment>,
) -> Vec<FileVersion> {
    let mut by_content: BTreeMap<String, FileVersion> = BTreeMap::new();
    // Every write of this path, each version's content to the contents it was
    // written over: what is held here is the log's order for the path.
    let mut parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // A file renamed kept its versions, and each was written at a name it had.
    let mut names = BTreeSet::from([canon.to_owned()]);
    let mut next = vec![canon.to_owned()];
    while let Some(name) = next.pop() {
        for (from, _) in segments.iter().flat_map(renames_in).filter(|(_, to)| *to == name) {
            if names.insert(from.to_owned()) {
                next.push(from.to_owned());
            }
        }
    }
    for segment in segments {
        for entry in segment.entries {
            let HistoryEntry::ObjectWrite {
                path,
                digest,
                size,
                at,
                written_from,
                parent,
                renamed_from,
            } = entry
            else {
                continue;
            };
            // A rename writes no version: its content was written at the
            // earlier name.
            if !names.contains(&path) || renamed_from.is_some() {
                continue;
            }
            if let Some(parent) = parent {
                parents.entry(digest.clone()).or_default().insert(parent);
            }
            if !readable.contains_key(&digest) {
                continue;
            }
            let v = by_content.entry(digest.clone()).or_insert(FileVersion {
                content_id: digest,
                size,
                at,
                written_from: written_from.clone(),
            });
            if at > v.at {
                v.at = at;
                v.written_from = written_from;
            }
        }
    }
    let mut out: Vec<FileVersion> = by_content.into_values().collect();

    // How many of the versions sharing its second each version descends from.
    // A count rather than a pairwise comparison, so the sort is by a key and
    // its order is total whatever the graph holds.
    let mut descends: HashMap<String, usize> = HashMap::new();
    for v in &out {
        let tied: BTreeSet<&str> = out
            .iter()
            .filter(|o| o.at == v.at && o.content_id != v.content_id)
            .map(|o| o.content_id.as_str())
            .collect();
        if tied.is_empty() {
            continue;
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut next: Vec<&str> = vec![v.content_id.as_str()];
        while let Some(at) = next.pop() {
            for p in parents.get(at).into_iter().flatten() {
                if seen.insert(p.as_str()) {
                    next.push(p.as_str());
                }
            }
        }
        let count = tied.iter().filter(|t| seen.contains(*t)).count();
        descends.insert(v.content_id.clone(), count);
    }
    out.sort_by(|a, b| {
        let rank = |v: &FileVersion| descends.get(&v.content_id).copied().unwrap_or(0);
        b.at
            .cmp(&a.at)
            .then_with(|| rank(b).cmp(&rank(a)))
            .then_with(|| a.content_id.cmp(&b.content_id))
    });
    out
}

/// Current Unix time in seconds, for tombstones and manifest entries whose
/// backing store tracks no timestamp.
fn now_secs() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Recovering the only copy: the versions a concurrent write retained, and their bytes.
///
/// `replay()` keeps a losing `Version` and `reconcile` keeps its chunks, but a
/// retained version nobody can read is retained in name only. These are the two
/// calls that make the retention mean something to a user.
impl<S: LooseObjectSource + 'static> PackedObjectStorage<S> {
    /// Paths that have retained losing versions, with each version's content id.
    ///
    /// The content id is the handle for [`Self::read_retained`]; it is a digest
    /// rather than an index so it stays valid as other conflicts resolve.
    pub async fn retained_conflicts(&self) -> ObjectStorageResult<BTreeMap<String, Vec<String>>> {
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(BTreeMap::new());
        };
        Ok(manifest
            .conflicts
            .iter()
            .map(|(path, entries)| {
                (
                    path.clone(),
                    entries.iter().map(|e| e.content_id().to_string()).collect(),
                )
            })
            .collect())
    }

    /// Settle a conflict on `key`: promote a retained version if asked, then
    /// release what was being retained.
    ///
    /// Promotion is an ordinary write, as a restore is. The resolution then
    /// enters the history as a write whose parent is the version it replaced,
    /// so it replays on another device as a decision rather than a reversal —
    /// and it needs no merge-state format of its own. It says it was written
    /// from the version promoted, which is how a snapshot knows to carry it
    /// ([`chosen_again`]).
    ///
    /// So is each release: the contents shown are logged as written again, out
    /// of the version released, so that no device holds it after. Where no
    /// file is shown, the version is deleted as a file there would be, and
    /// kept as one. Each version is released by its own commit, so a failure
    /// leaves the rest retained.
    pub async fn resolve_conflict(&self, key: &Path, keep: Option<&str>) -> ObjectStorageResult<()> {
        let _writing = self.writing().await;
        let canon = Self::canon(key);
        // Release after the promotion, so a failure leaves the retained
        // version exactly where it was rather than dropping it half-resolved.
        self.settle([&canon]).await?;
        let intact = "what was not released is still retained";
        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        if let Some(content_id) = keep {
            let not_found = || ObjectStorageError::NotFound(canon.clone());
            let (generation, base) = self.manifest().await?.ok_or_else(not_found)?;
            let mut retained = base.conflicts.get(&canon).into_iter().flatten();
            let promoted = retained.find(|e| e.content_id() == content_id).ok_or_else(not_found)?;
            let chunks = self.reused(&base, promoted, &mut writer).await?;
            let mut next = (*base).clone();
            next.files.insert(canon.clone(), FileEntry { modified: now_secs(), chunks, ..promoted.clone() });
            keep_what_was_superseded(&base, &mut next);
            let from = MadeFrom { written_from: Some(content_id.to_owned()), ..MadeFrom::held(&base, &canon) };
            let change = Change {
                next,
                written: vec![canon.clone()],
                made_from: BTreeMap::from([(canon.clone(), from)]),
                ..Change::default()
            };
            self.commit_choice(&mut writer, (generation, &base), change, intact).await?;
        }
        while let Some((generation, base)) = self.manifest().await? {
            let Some(retained) = base.conflicts.get(&canon) else {
                return Ok(());
            };
            // None too where a file is shown whose place has not arrived here:
            // what is released is then deleted, and in the list of deleted
            // files, rather than named by contents this store does not hold.
            let shown = base.files.get(&canon).map(FileEntry::content_id);
            let released = retained.iter().find(|e| Some(e.content_id()) != shown);
            let mut made_on = (*base).clone();
            let mut next = made_on.clone();
            let mut left = retained.clone();
            left.retain(|e| Some(e.content_id()) != shown && Some(e.content_id()) != released.map(FileEntry::content_id));
            next.conflicts.remove(&canon);
            if !left.is_empty() {
                next.conflicts.insert(canon.clone(), left);
            }
            let mut change = Change { next, ..Change::default() };
            match released {
                Some(released) if shown.is_some() => {
                    change.written.push(canon.clone());
                    let from = MadeFrom { parent: Some(released.content_id()), written_from: shown };
                    change.made_from.insert(canon.clone(), from);
                }
                Some(released) => {
                    let at = now_secs().unwrap_or(0);
                    if kept_when_deleted(&canon) {
                        change.next.keep_deleted(&canon, released.clone(), at);
                    }
                    change.deleted.push(Deletes { path: canon.clone(), at, for_good: None });
                    made_on.files.insert(canon.clone(), released.clone());
                }
                None => {}
            }
            self.commit_choice(&mut writer, (generation, &made_on), change, intact).await?;
        }
        Ok(())
    }

    /// Commit one step of settling a conflict, built on the cached generation.
    /// Where another writer to the shelf has moved past it the step is
    /// refused, and the cache dropped, so that asking again builds on what is
    /// current.
    async fn commit_choice(
        &self,
        writer: &mut PackWriter<S>,
        (generation, base): (u64, &Manifest),
        change: Change,
        intact: &str,
    ) -> ObjectStorageResult<()> {
        let on = (generation, &ShelfReading::of_cached_state(), base);
        if let Err(moved) = self.commit_change(writer, on, change, intact).await? {
            *self.manifest_cache.lock().unwrap() = CacheState::default();
            return Err(moved.refused("conflict resolution", intact));
        }
        Ok(())
    }

    /// Commit a manifest that changes no file's bytes — a switch turned on or
    /// off — as the next generation after `base_gen`.
    ///
    /// Same commit sequence every other pass uses: seal, read back, then point
    /// the superblock at it. A change that did not read back could release a
    /// retained version into a manifest nobody can load.
    async fn commit_manifest(
        &self,
        mut manifest: Manifest,
        base_gen: u64,
        what: &str,
    ) -> ObjectStorageResult<()> {
        let generation = base_gen + 1;
        manifest.generation = generation;
        let mut writer = PackWriter::new(Arc::clone(&self.inner), self.k_pack);
        let framed = manifest.to_chunk()?;
        let digest = chunk_digest(&framed);
        let manifest_ref = writer.push(framed, &digest).await?;
        writer.flush().await?;

        let readback = Manifest::from_chunk(&self.read_framed_chunk(&manifest_ref).await?)?;
        if readback != manifest {
            return Err(ObjectStorageError::BackendError(format!(
                "{what} manifest read-back mismatch, state left unchanged"
            )));
        }

        // Built on the cached generation: one another writer to the shelf
        // has moved past is refused, and the cache dropped so the next ask
        // builds on what is current.
        let committed_key = match commit_on_base(&self.loose, base_gen, manifest_ref).await? {
            Ok(key) => key,
            Err(moved) => {
                *self.manifest_cache.lock().unwrap() = CacheState::default();
                return Err(moved.refused(what, "state left unchanged"));
            }
        };
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &ShelfReading::of_cached_state()).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        cache_state(&self.manifest_cache, Some((generation, Arc::new(manifest))));
        Ok(())
    }

    /// The bytes of one retained losing version of `key`.
    pub async fn read_retained(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        let canon = Self::canon(key);
        let Some((_, manifest)) = self.manifest().await? else {
            return Err(ObjectStorageError::NotFound(canon));
        };
        let entry = manifest
            .conflicts
            .get(&canon)
            .and_then(|entries| entries.iter().find(|e| e.content_id() == content_id))
            .ok_or_else(|| ObjectStorageError::NotFound(canon.clone()))?;
        self.read_packed_file(&manifest, entry).await
    }
}

/// What a write superseded, kept where the file keeps its versions and released
/// where it does not: a file keeps its versions when the person asks.
///
/// `next` is the state a pass is about to commit and `base` the state it built
/// on; `next.files` is already what the pass decided. This settles the two
/// things that follow from it and nothing else: each file's switch, carried from
/// `base` because the switch is the file's and a write does not change it, and
/// `next.versions`, rebuilt from `base.versions` plus whatever a kept file's
/// write superseded.
///
/// One function for every pass that moves `files` — the packing pass, the
/// streaming ingest and reconciliation — because *what a superseding write
/// keeps* is one rule, and three copies of it are how a kept version would
/// quietly go dead on only one of the three paths.
///
/// A path that is no longer in `next.files` is released: the switch is a fact
/// about the file, and a deleted file has none. Its bytes stay until compaction,
/// like any other dead chunk.
fn keep_what_was_superseded(base: &Manifest, next: &mut Manifest) {
    let mut versions: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
    let mut put_back = Vec::new();
    for (path, entry) in next.files.iter_mut() {
        // Entries rebuilt from elsewhere — reconciliation takes them from any
        // manifest holding the same content — carry whatever switch that
        // manifest's path had. The switch is this path's, so it is set here and
        // only here.
        entry.keep_versions = false;
        let Some(before) = base.files.get(path) else {
            put_back.push(path.clone());
            continue;
        };
        if !before.keep_versions {
            continue;
        }
        entry.keep_versions = true;
        let now = entry.content_id();
        let was = before.content_id();
        let mut kept = base.versions.get(path).cloned().unwrap_or_default();
        // The current content is not a version of itself — a restore makes an
        // old version current again, and it leaves this set until something
        // supersedes it once more.
        kept.retain(|e| e.content_id() != now);
        if was != now && !kept.iter().any(|e| e.content_id() == was) {
            let mut superseded = before.clone();
            superseded.keep_versions = false;
            kept.push(superseded);
        }
        if !kept.is_empty() {
            versions.insert(path.clone(), kept);
        }
    }
    next.versions = versions;
    for path in put_back {
        put_back_by_writing(base, next, &path);
    }
}

/// `base` with each file that `state` says was renamed at the path it is at
/// since, its switch and its kept versions with it: what this device keeps of
/// a file and the log does not carry ([`FileEntry::keep_versions`]).
///
/// Where `base` holds another file at that path already, what the renamed one
/// kept is kept there too, so none of it is let go of.
fn where_files_went(base: &Manifest, state: &crate::replay::ReplayState) -> Manifest {
    let mut went = base.clone();
    for (path, entry) in base.files.iter().filter(|(_, entry)| entry.keep_versions) {
        let Some(to) = state.went_to(path) else {
            continue;
        };
        went.files.remove(path);
        let mut kept = went.versions.remove(path).unwrap_or_default();
        match went.files.get_mut(to) {
            None => {
                went.files.insert(to.to_owned(), entry.clone());
            }
            Some(there) => {
                there.keep_versions = true;
                kept.push(FileEntry { keep_versions: false, ..entry.clone() });
            }
        }
        let there = went.versions.entry(to.to_owned()).or_default();
        for version in kept {
            if !there.iter().any(|e| e.content_id() == version.content_id()) {
                there.push(version);
            }
        }
    }
    went
}

/// A write at `path`, where `base` held no file, of the contents of the newest
/// file deleted from it is that file put back: it names the delete
/// ([`MadeFrom::held`]), and the file is at its path, so it is no longer kept
/// as deleted. Replay reads the log the same way.
fn put_back_by_writing(base: &Manifest, next: &mut Manifest, path: &str) {
    let written = next.files.get(path).map(FileEntry::content_id);
    if let Some(newest) = base.newest_deleted(path) {
        if written == Some(newest.entry.content_id()) {
            next.take_deleted(path, &newest.id(path));
        }
    }
}

/// What `paths` holds at `path`, and beneath it.
fn within<'a, V>(paths: &'a BTreeMap<String, V>, path: &str) -> impl Iterator<Item = (&'a String, &'a V)> {
    let beneath = format!("{path}/");
    let inside = paths.range(beneath.clone()..).take_while(move |(at, _)| at.starts_with(&beneath));
    paths.get_key_value(path).into_iter().chain(inside)
}

fn any_within<V>(paths: &BTreeMap<String, V>, path: &str) -> bool {
    within(paths, path).next().is_some()
}

/// Every folder `path` is in, nearest first.
fn folders_above(path: &str) -> Vec<String> {
    path.match_indices('/').rev().map(|(at, _)| path[..at].to_owned()).collect()
}

/// The content id `bytes` would have once packed — the same value
/// [`FileEntry::content_id`] reports for them, computed without packing.
///
/// For a loose write, whose content has no manifest entry yet: the versions a
/// file lists leave out the one it currently holds, and while a write is loose
/// the only way to know which that is, is to ask the bytes.
fn content_id_of(bytes: &[u8]) -> String {
    let digests: Vec<String> = chunk_boundaries(bytes)
        .into_iter()
        .map(|(off, len)| chunk_digest(&frame_chunk(ChunkKind::Data, &bytes[off..off + len])))
        .collect();
    crate::manifest::content_id_of_digests(digests.iter().map(String::as_str))
}

/// A file's versions.
///
/// **The log names them; the manifest keeps them.** A version is an
/// `ObjectWrite` entry the history log already holds — its content id, its size
/// and its moment — and it is listed only while `Manifest::versions` (or the
/// file's own entry, see [`versions`](Self::versions)) still holds the chunks to
/// read it back. There is no second model: nothing here stores a version,
/// names one, or orders one by anything but time.
impl<S: LooseObjectSource + 'static> PackedObjectStorage<S> {
    /// Turn `key`'s switch on or off. See [`SealedObjectAccess::set_keep_versions`].
    ///
    /// A file written but not yet packed has no entry in the tree, so there is
    /// nothing for the switch to sit beside; it is packed first, which is the
    /// pass maintenance would have run on it anyway. Off releases what was kept
    /// in the same commit that turns the switch off, and compaction reclaims it.
    pub async fn set_keep_versions(&self, key: &Path, on: bool) -> ObjectStorageResult<()> {
        let _writing = self.writing().await;
        let canon = Self::canon(key);
        if self.log.is_none() {
            return Err(ObjectStorageError::BackendError(format!(
                "{canon}: this store keeps no history, so it has nothing to name a version by"
            )));
        }
        if self.load_tombstones().await?.deleted.contains_key(&canon) {
            return Err(ObjectStorageError::NotFound(canon));
        }
        let in_tree = |m: &Option<(u64, Arc<Manifest>)>| {
            m.as_ref().is_some_and(|(_, m)| m.files.contains_key(&canon))
        };
        let mut state = self.manifest().await?;
        if !in_tree(&state) {
            if !self.loose.is_at(&canon).await? {
                return Err(ObjectStorageError::NotFound(canon));
            }
            self.run_pack_pass().await?;
            state = self.manifest().await?;
        }
        let Some((generation, manifest)) = state else {
            return Err(ObjectStorageError::NotFound(canon));
        };
        let mut manifest = (*manifest).clone();
        let entry = manifest
            .files
            .get_mut(&canon)
            .ok_or_else(|| ObjectStorageError::NotFound(canon.clone()))?;
        if entry.keep_versions == on {
            return Ok(());
        }
        entry.keep_versions = on;
        if !on {
            manifest.versions.remove(&canon);
        }
        self.commit_manifest(manifest, generation, "keep-versions switch").await
    }

    /// Whether `key` keeps its versions.
    pub async fn keeps_versions(&self, key: &Path) -> ObjectStorageResult<bool> {
        let canon = Self::canon(key);
        if self.load_tombstones().await?.deleted.contains_key(&canon) {
            return Ok(false);
        }
        Ok(self
            .manifest()
            .await?
            .and_then(|(_, m)| m.files.get(&canon).map(|e| e.keep_versions))
            .unwrap_or(false))
    }

    /// Every entry that can be read back as a prior version of `canon`, by
    /// content id, and the content id of what the file holds now.
    ///
    /// Two sources. The kept set is the obvious one. The other is the file's
    /// own packed entry **while a newer write is still loose**: that entry is
    /// already *before this write*, the log already names it, and the pass that
    /// will move it into the kept set has simply not run yet. Leaving it out
    /// would make the version a person most wants — the one before the edit
    /// they just regretted — the one they cannot reach until maintenance runs.
    async fn readable_versions(
        &self,
        key: &Path,
    ) -> ObjectStorageResult<(BTreeMap<String, FileEntry>, Option<String>)> {
        let canon = Self::canon(key);
        let mut readable = BTreeMap::new();
        if self.load_tombstones().await?.deleted.contains_key(&canon) {
            return Ok((readable, None));
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok((readable, None));
        };
        let Some(entry) = manifest.files.get(&canon) else {
            return Ok((readable, None));
        };
        if !entry.keep_versions {
            return Ok((readable, Some(entry.content_id())));
        }
        for kept in manifest.versions.get(&canon).into_iter().flatten() {
            readable.insert(kept.content_id(), kept.clone());
        }
        let current = match self.loose.get(key).await? {
            Some(loose) => {
                readable.insert(entry.content_id(), entry.clone());
                content_id_of(&loose)
            }
            None => entry.content_id(),
        };
        readable.remove(&current);
        Ok((readable, Some(current)))
    }

    /// `key`'s prior versions, newest first. See [`SealedObjectAccess::versions`].
    pub async fn versions(&self, key: &Path) -> ObjectStorageResult<Vec<FileVersion>> {
        let Some(log) = &self.log else {
            return Ok(Vec::new());
        };
        let canon = Self::canon(key);
        let (readable, _) = self.readable_versions(key).await?;
        if readable.is_empty() {
            return Ok(Vec::new());
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(Vec::new());
        };
        // The log is read, not a list kept beside it: each version is the entry
        // that wrote it. One content written twice — a restore, or a write
        // that happened to reproduce an old version — is one version, reached
        // by the latest moment it was written.
        //
        // Grouped by pack so each is opened once: segments from a run of passes
        // share packs once compaction has merged them, and opening a 16 MiB pack
        // per segment would make listing a file's versions cost the log's length
        // in whole-pack decryptions.
        let mut by_pack: BTreeMap<&PackId, Vec<&PackChunkRef>> = BTreeMap::new();
        for r in &manifest.log {
            by_pack.entry(&r.pack_id).or_default().push(r);
        }
        let mut segments: Vec<Segment> = Vec::with_capacity(manifest.log.len());
        for (pack_id, refs) in by_pack {
            let blob = self.inner.get_sealed(pack_id.as_path()).await?;
            let plaintext = open_pack(&self.k_pack, &blob)?;
            for r in refs {
                segments.push(Segment::from_chunk(
                    &log.k_log,
                    &framed_from_plaintext(&plaintext, r)?,
                )?);
            }
        }
        Ok(versions_in_log(&canon, &readable, segments))
    }

    /// The generation at which `key`'s current version entered the log. See
    /// [`SealedObjectAccess::logged`].
    ///
    /// **Loose first, and loose is `None`.** A write lands loose and a loose
    /// object shadows its packed version, so while one is present the current
    /// version is that write — durable, and in no segment. Only once a packing
    /// pass has committed it is the manifest's entry current, and only then is
    /// the log read: newest segment first, stopping at the first that records
    /// this content at this path, so the common case — a write the last pass
    /// committed — opens one chunk rather than the log's length of them.
    pub async fn logged(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        let Some(log) = &self.log else {
            return Ok(None);
        };
        let canon = Self::canon(key);
        if self.load_tombstones().await?.deleted.contains_key(&canon) {
            return Ok(None);
        }
        if self.loose.is_at(&canon).await? {
            return Ok(None);
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(None);
        };
        let Some(entry) = manifest.files.get(&canon) else {
            return Ok(None);
        };
        let current = entry.content_id();
        for r in manifest.log.iter().rev() {
            let segment = Segment::from_chunk(&log.k_log, &self.read_framed_chunk(r).await?)?;
            let records_it = segment.entries.iter().any(|e| {
                matches!(e, HistoryEntry::ObjectWrite { path, digest, .. }
                    if *path == canon && *digest == current)
            });
            if records_it {
                return Ok(Some(segment.seq));
            }
        }
        Ok(None)
    }

    /// The bytes of one prior version of `key`. See [`SealedObjectAccess::read_version`].
    pub async fn read_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        let (readable, _) = self.readable_versions(key).await?;
        let entry = readable
            .get(content_id)
            .ok_or_else(|| ObjectStorageError::NotFound(Self::canon(key)))?;
        let Some((_, manifest)) = self.manifest().await? else {
            return Err(ObjectStorageError::NotFound(Self::canon(key)));
        };
        self.read_packed_file(&manifest, entry).await
    }

    /// Restore a prior version of `key`. See [`SealedObjectAccess::restore_version`].
    ///
    /// **A new write, committed now, that reuses the version's chunks.** It
    /// appends one `ObjectWrite` naming the version it supersedes as its parent
    /// and the version it restores as where it was written from, and the
    /// superseded version is kept like any other. No chunk is re-sealed: the
    /// restored content is the kept entry's chunks, so a restore costs a
    /// segment and a manifest, never a second copy of the bytes.
    ///
    /// An edit still loose is packed first. Otherwise the restore would
    /// overwrite it before any pass had made it a version — the one write a
    /// person restoring after a bad edit might yet want to look at again.
    pub async fn restore_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<()> {
        let _writing = self.writing().await;
        let canon = Self::canon(key);
        if self.loose.is_at(&canon).await? {
            self.run_pack_pass().await?;
        }
        let not_found = || ObjectStorageError::NotFound(canon.clone());
        let (base_gen, base) = self.manifest().await?.ok_or_else(not_found)?;
        let current = base.files.get(&canon).ok_or_else(not_found)?;
        if !current.keep_versions {
            return Err(not_found());
        }
        let kept = base
            .versions
            .get(&canon)
            .and_then(|kept| kept.iter().find(|e| e.content_id() == content_id))
            .ok_or_else(not_found)?;

        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let chunks = self.reused(&base, kept, &mut writer).await?;
        let mut next = (*base).clone();
        next.files.insert(
            canon.clone(),
            FileEntry {
                size: kept.size,
                modified: now_secs(),
                chunks,
                keep_versions: true,
            },
        );
        keep_what_was_superseded(&base, &mut next);
        let intact = "the current version is untouched";
        let committed = commit_new_state(
            &self.loose,
            self.log.as_deref(),
            &mut writer,
            &base,
            &mut next,
            base_gen,
            std::slice::from_ref(&canon),
            &mut [],
            &mut [],
            &mut BTreeMap::from([(
                canon.clone(),
                MadeFrom { parent: Some(current.content_id()), written_from: Some(content_id.to_owned()) },
            )]),
            intact,
            None,
        )
        .await?;
        // Built on the cached generation: one another writer to the shelf has
        // moved past is refused, and the cache dropped so that asking again
        // builds on what is current.
        let (generation, _, committed_key) = match committed {
            Ok(committed) => committed,
            Err(moved) => {
                *self.manifest_cache.lock().unwrap() = CacheState::default();
                return Err(moved.refused("restore", intact));
            }
        };
        cache_state(&self.manifest_cache, Some((generation, Arc::new(next))));
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &committed_key, &ShelfReading::of_cached_state()).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        Ok(())
    }

    /// The chunks of `kept`, an entry `base` holds, for a write of the same
    /// content. A chunk placed only in a retiring pack is not reused: it is
    /// read from its tree, verified, and sealed again into `writer`, under the
    /// same digest, so the content id is the entry's.
    async fn reused(
        &self,
        base: &Manifest,
        kept: &FileEntry,
        writer: &mut PackWriter<S>,
    ) -> ObjectStorageResult<Vec<PackChunkRef>> {
        let mut chunks = Vec::with_capacity(kept.chunks.len());
        for r in &kept.chunks {
            if base.reusable(r) {
                chunks.push(r.clone());
                continue;
            }
            let plaintext = self.open_placed(base, &r.pack_id).await?;
            let framed = framed_from_plaintext(&plaintext, r)?;
            chunks.push(writer.push(framed, &r.digest).await?);
        }
        Ok(chunks)
    }

    /// Distinct chunks the kept versions hold that nothing else live does, by
    /// digest, with their content length — the bytes the switch is costing.
    fn cost_of<'a>(
        manifest: &Manifest,
        kept: impl Iterator<Item = &'a FileEntry>,
    ) -> u64 {
        let mut elsewhere: BTreeSet<&str> = BTreeSet::new();
        for r in manifest
            .files
            .values()
            .chain(manifest.conflicts.values().flatten())
            .chain(manifest.deleted_entries())
            .flat_map(|e| &e.chunks)
        {
            elsewhere.insert(r.digest.as_str());
        }
        let mut counted: BTreeMap<String, u64> = BTreeMap::new();
        for r in kept.flat_map(|e| &e.chunks) {
            if !elsewhere.contains(r.digest.as_str()) {
                // The framed length carries the one-byte kind tag; what the
                // person stored is the rest.
                counted.insert(r.digest.clone(), u64::from(r.length.saturating_sub(1)));
            }
        }
        counted.values().sum()
    }

    /// What `key`'s kept versions cost. See [`SealedObjectAccess::versions_cost`].
    pub async fn versions_cost(&self, key: &Path) -> ObjectStorageResult<u64> {
        let canon = Self::canon(key);
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(0);
        };
        Ok(Self::cost_of(
            &manifest,
            manifest.versions.get(&canon).into_iter().flatten(),
        ))
    }

    /// What every kept version in the store costs together.
    pub async fn versions_cost_total(&self) -> ObjectStorageResult<u64> {
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(0);
        };
        Ok(Self::cost_of(&manifest, manifest.versions.values().flatten()))
    }
}

/// A commit of [`PackedObjectStorage`]'s own making: the state it builds, and
/// what the log says of it. One that writes, deletes and renames nothing is not
/// logged.
#[derive(Default)]
struct Change {
    next: Manifest,
    written: Vec<String>,
    deleted: Vec<Deletes>,
    renamed: Vec<Renamed>,
    made_from: BTreeMap<String, MadeFrom>,
}

/// Deleted files.
///
/// **A file deleted from the person's tree is kept** ([`Manifest::deleted`])
/// until it is put back, deleted for good, or expires. Each verb here is one
/// commit however many files it names, built again on the current generation
/// where another commit lands first, and each delete and put back is in the
/// log, so a device that reconciles keeps, and lets go of, the same files.
impl<S: LooseObjectSource + 'static> PackedObjectStorage<S> {
    /// The state a verb here builds on, read from the shelf.
    async fn base(&self) -> ObjectStorageResult<(u64, ShelfReading, Manifest)> {
        Ok(match load_committed(&*self.inner, &self.k_pack, &self.known).await? {
            Some(c) => (c.base_generation(), c.reading(), c.manifest),
            None => (0, ShelfReading::default(), Manifest::new()),
        })
    }

    /// Commit `change`, built on `base`, unless the shelf has moved past it.
    async fn commit_change(
        &self,
        writer: &mut PackWriter<S>,
        (base_gen, reading, base): (u64, &ShelfReading, &Manifest),
        change: Change,
        intact: &str,
    ) -> ObjectStorageResult<Result<(), Superseded>> {
        self.commit_change_where(writer, (base_gen, reading, base), change, intact, None).await
    }

    /// [`commit_change`](Self::commit_change), held to `only_where`.
    async fn commit_change_where(
        &self,
        writer: &mut PackWriter<S>,
        (base_gen, reading, base): (u64, &ShelfReading, &Manifest),
        change: Change,
        intact: &str,
        only_where: Option<OnlyWhere<'_>>,
    ) -> ObjectStorageResult<Result<(), Superseded>> {
        let Change { mut next, written, mut deleted, mut renamed, mut made_from } = change;
        let logged = !written.is_empty() || !deleted.is_empty() || !renamed.is_empty();
        let committed = commit_new_state(
            &self.loose,
            self.log.as_deref().filter(|_| logged),
            writer,
            base,
            &mut next,
            base_gen,
            &written,
            &mut deleted,
            &mut renamed,
            &mut made_from,
            intact,
            only_where,
        )
        .await?;
        let (generation, _, key) = match committed {
            Ok(committed) => committed,
            Err(moved) => return Ok(Err(moved)),
        };
        hold_committed(&*self.inner, &self.k_pack, &self.state, base, &deleted).await;
        cache_state(&self.manifest_cache, Some((generation, Arc::new(next))));
        if logged {
            let gone = deleted.iter().map(|delete| delete.path.as_str());
            self.state.changed(written.iter().map(String::as_str).chain(gone).chain(renamed.iter().map(|moved| moved.to.as_str())));
        }
        if let Err(e) = retire_superseded(&*self.inner, &self.k_pack, &self.known, &key, reading).await {
            tracing::warn!(error = %e, "old superblock retirement failed; harmless, retried next pass");
        }
        Ok(Ok(()))
    }

    /// Whether a folder is at `path`: anything beneath it, its own entry among
    /// them.
    async fn is_folder(&self, path: &str) -> ObjectStorageResult<bool> {
        let beneath = format!("{path}/");
        Ok(self.list(Path::new(path)).await?.iter().any(|m| m.key.starts_with(&beneath)))
    }

    /// Run a packing pass if any of `paths` has a loose copy or a tombstone
    /// the manifest does not yet say, so what follows reads one state.
    async fn settle(&self, paths: impl IntoIterator<Item = &String>) -> ObjectStorageResult<()> {
        let tombs = self.load_tombstones().await?;
        for path in paths {
            if tombs.deleted.contains_key(path) || self.loose.is_at(path).await? {
                self.run_pack_pass().await?;
                break;
            }
        }
        Ok(())
    }

    /// Delete the files at `keys` and keep them. See
    /// [`SealedObjectAccess::delete_kept`].
    ///
    /// A file with a loose copy is packed first, so no delete removes bytes. A
    /// put that lands on a path while this runs is packed by that pass, or
    /// stands after the delete.
    pub async fn delete_kept(&self, keys: &[&Path]) -> ObjectStorageResult<()> {
        self.delete_kept_at(keys, None).await
    }

    /// [`delete_kept`](Self::delete_kept), stamped `at`, or by the clock.
    async fn delete_kept_at(&self, keys: &[&Path], at: Option<u64>) -> ObjectStorageResult<()> {
        let _writing = self.writing().await;
        let paths: BTreeSet<String> = keys.iter().map(|key| Self::canon(key)).collect();
        self.settle(&paths).await?;
        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let intact = "nothing was deleted";
        let mut builds = 0;
        loop {
            let (base_gen, reading, base) = self.base().await?;
            let tombs = self.load_tombstones().await?;
            let mut next = base.clone();
            let mut deleted = Vec::new();
            let now = at.or_else(now_secs).unwrap_or(0);
            for path in paths.iter().filter(|path| !tombs.deleted.contains_key(*path)) {
                let Some(entry) = next.files.remove(path) else {
                    continue;
                };
                if kept_when_deleted(path) {
                    next.keep_deleted(path, entry, now);
                }
                deleted.push(Deletes { path: path.clone(), at: now, for_good: None });
            }
            if deleted.is_empty() {
                return Err(ObjectStorageError::NotFound(paths.into_iter().next().unwrap_or_default()));
            }
            keep_what_was_superseded(&base, &mut next);
            owe(&base, &mut next, paths.iter());
            let change = Change { next, deleted, ..Change::default() };
            match self.commit_change(&mut writer, (base_gen, &reading, &base), change, intact).await? {
                Ok(()) => return Ok(()),
                Err(moved) => {
                    builds += 1;
                    if builds >= BUILDS_ON_A_MOVED_BASE {
                        return Err(moved.refused("delete", intact));
                    }
                }
            }
        }
    }

    /// Write `data` at `key` and keep the file it replaces as a deleted one.
    /// See [`SealedObjectAccess::replace_kept`].
    ///
    /// The write is a streamed one ([`PackStreamSink`]). It takes its path
    /// settled ([`claim_settled`](Self::claim_settled)), so a copy written
    /// before it is packed and kept, and a put after it stands over it.
    pub async fn replace_kept(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        let path = Self::canon(key);
        let mut sink = PackStreamSink { keeps_replaced: true, ..self.sink(key).await };
        sink.push(data).await?;
        let claim = self.claim_settled(&path).await?;
        sink.commit_claimed(claim).await.map(drop)
    }

    /// Claim `path` for a streamed write that replaces what is there, while no
    /// loose copy is there and no put or delete is under way: a copy written
    /// before is packed first, and the manifest and the tombstones say what is
    /// there for as long as the claim decides the path.
    async fn claim_settled(&self, path: &String) -> ObjectStorageResult<StreamClaim> {
        for _ in 0..BUILDS_ON_A_MOVED_BASE {
            self.settle([path]).await?;
            let _no_delete_lands = self.tombstone_lock.lock().await;
            let _no_put_lands = self.loose_lock.write().await;
            if !self.loose.is_at(path).await? {
                return Ok(StreamClaim::take(Arc::clone(&self.packing), path.clone()));
            }
        }
        Err(ObjectStorageError::BackendError(format!(
            "{path} was not replaced: it is being written; its content is untouched"
        )))
    }

    /// Write `data` at `key` only where nothing is. See
    /// [`SealedObjectAccess::put_new`].
    ///
    /// A put, made while no commit, no delete and no other put lands.
    pub async fn put_new(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        let path = Self::canon(key);
        let _no_commit_lands = self.commit_lock.lock().await;
        let _no_delete_lands = self.tombstone_lock.lock().await;
        let _no_put_lands = self.loose_lock.write().await;
        // The cache is written after a commit lets the lock go, so it may be
        // one behind the shelf.
        let current = superblock_keys(&*self.inner).await?.first().map_or(0, |(generation, _)| *generation);
        let manifest = match self.manifest().await? {
            Some((generation, manifest)) if generation == current => manifest,
            _ => Arc::new(self.base().await?.2),
        };
        if self.loose.is_at(&path).await?
            || is_taken(&self.loose, &self.packing, &manifest, &path, 0).await?
        {
            return Err(ObjectStorageError::AlreadyExists(path));
        }
        self.take_out_of_flight(&path);
        self.loose.put(key, data).await
    }

    /// The content id of what is at `key`. See
    /// [`SealedObjectAccess::content_id`].
    pub async fn content_id(&self, key: &Path) -> ObjectStorageResult<Option<String>> {
        if let Some(loose) = self.loose.get(key).await? {
            return Ok(Some(content_id_of(&loose)));
        }
        let path = Self::canon(key);
        if self.load_tombstones().await?.deleted.contains_key(&path) {
            return Ok(None);
        }
        Ok(self.manifest().await?.and_then(|(_, m)| m.files.get(&path).map(FileEntry::content_id)))
    }

    /// Whether a loose copy at `path` has the contents of `newest`, the newest
    /// file deleted from it: that file put back, which the pass that packs the
    /// copy commits ([`put_back_by_writing`]).
    async fn is_put_back_loose(&self, path: &str, newest: &FileEntry) -> ObjectStorageResult<bool> {
        let loose = self.loose.get(Path::new(path)).await?;
        Ok(loose.is_some_and(|loose| loose.len() as u64 == newest.size && content_id_of(&loose) == newest.content_id()))
    }

    /// The files deleted and still kept, newest first. See
    /// [`SealedObjectAccess::deleted`]. One put back by a write no pass has
    /// packed is at its path, and is not among them; where another file is
    /// packed at the path, a write there puts nothing back, as in the pass.
    pub async fn deleted(&self) -> ObjectStorageResult<Vec<DeletedFile>> {
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(Vec::new());
        };
        let now = now_secs().unwrap_or(0);
        let held = self.held().await?;
        let mut listed: Vec<(&String, &DeletedEntry)> = Vec::new();
        for (path, kept) in &manifest.deleted {
            let back = match kept.last() {
                Some(newest) if !manifest.files.contains_key(path) => {
                    self.is_put_back_loose(path, &newest.entry).await?
                }
                _ => false,
            };
            listed.extend(kept[..kept.len() - usize::from(back)].iter().map(|d| (path, d)));
        }
        let mut out: Vec<DeletedFile> = listed
            .into_iter()
            .map(|(path, d)| {
                let id = d.id(path);
                let since = held.since.get(&id).copied().unwrap_or(now);
                let expires = since.saturating_add(DELETED_KEPT_SECS);
                DeletedFile { id, path: path.clone(), size: d.entry.size, at: d.at, expires }
            })
            .filter(|d| d.expires > now)
            .collect();
        out.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.path.cmp(&b.path)).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Put deleted files back. See [`SealedObjectAccess::put_back`].
    ///
    /// A new write of the kept entry's chunks, as a restore is, that names the
    /// delete it undoes.
    pub async fn put_back(&self, back: &[PutBack]) -> ObjectStorageResult<Vec<String>> {
        self.put_back_at(back, now_secs().unwrap_or(0)).await
    }

    async fn put_back_at(&self, back: &[PutBack], now: u64) -> ObjectStorageResult<Vec<String>> {
        let _writing = self.writing().await;
        // A file asked for twice goes where it was first asked for.
        let mut asked: BTreeMap<&str, Option<String>> = BTreeMap::new();
        for b in back {
            asked.entry(&b.id).or_insert_with(|| b.to.as_deref().map(Self::canon));
        }
        // Where each file goes, of those kept.
        let places = |manifest: &Manifest| -> ObjectStorageResult<BTreeMap<String, (String, String)>> {
            let mut places = BTreeMap::new();
            for (path, d) in manifest.deleted.iter().flat_map(|(path, kept)| kept.iter().map(move |d| (path, d))) {
                let id = d.id(path);
                let Some(to) = asked.get(id.as_str()) else {
                    continue;
                };
                let to = to.clone().unwrap_or_else(|| path.clone());
                if Path::new(&to).parent() != Path::new(path).parent() || !kept_when_deleted(&to) {
                    return Err(ObjectStorageError::InvalidKey(format!(
                        "{to} is not in the folder {path} was deleted from; nothing was put back"
                    )));
                }
                places.insert(id, (path.clone(), to));
            }
            Ok(places)
        };
        let targets: Vec<String> = places(&self.base().await?.2)?.into_values().map(|(_, to)| to).collect();
        let mut settled: BTreeSet<String> = targets.iter().cloned().collect();
        settled.extend(targets.iter().flat_map(|to| folders_above(to)));
        self.settle(&settled).await?;

        // No put lands during the look at each place. One that lands after it
        // is a write made after, and stands over the file put back.
        let mut taken: BTreeSet<&String> = BTreeSet::new();
        let mut claims = Vec::new();
        {
            let _no_put_lands = self.loose_lock.write().await;
            for path in &targets {
                if self.loose.is_at(path).await? || self.is_folder(path).await? {
                    taken.insert(path);
                } else {
                    claims.push(StreamClaim::take(Arc::clone(&self.packing), path.clone()));
                }
            }
        }
        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let intact = "nothing was put back";
        let mut builds = 0;
        loop {
            let (base_gen, reading, base) = self.base().await?;
            let tombs = self.load_tombstones().await?;
            let places = places(&base)?;
            let mut change =
                Change { next: base.clone(), ..Change::default() };
            let mut left = Vec::new();
            let mut seen = BTreeSet::new();
            for id in back.iter().map(|b| b.id.clone()).filter(|id| seen.insert(id.clone())) {
                let Some((path, to)) = places.get(&id) else {
                    left.push(id);
                    continue;
                };
                // What the others of this call put back is in `next`, and is
                // there as much as what the base held.
                let beneath = format!("{to}/");
                let files = &change.next.files;
                let is_folder = files
                    .range(beneath.clone()..)
                    .take_while(|(path, _)| path.starts_with(&beneath))
                    .any(|(path, _)| !tombs.deleted.contains_key(path));
                let in_a_file = folders_above(to).iter().any(|folder| files.contains_key(folder));
                let is_taken = files.contains_key(to) || tombs.deleted.contains_key(to) || taken.contains(to);
                if is_taken || is_folder || in_a_file {
                    left.push(id);
                    continue;
                }
                let Some(kept) = change.next.take_deleted(path, &id) else {
                    left.push(id);
                    continue;
                };
                let chunks = self.reused(&base, &kept.entry, &mut writer).await?;
                let entry = FileEntry { modified: Some(now), chunks, ..kept.entry };
                let written_from = Some(entry.content_id());
                change.next.files.insert(to.clone(), entry);
                let parent = if to == path {
                    Some(id)
                } else {
                    // The file is at another path, so at its own the delete is
                    // done with, for good.
                    change.deleted.push(Deletes { path: path.clone(), at: now, for_good: Some(id) });
                    put_back_by_writing(&base, &mut change.next, to);
                    MadeFrom::held(&base, to).parent
                };
                change.made_from.insert(to.clone(), MadeFrom { parent, written_from });
                change.written.push(to.clone());
            }
            if change.written.is_empty() {
                return Ok(left);
            }
            match self.commit_change(&mut writer, (base_gen, &reading, &base), change, intact).await? {
                Ok(()) => return Ok(left),
                Err(moved) => {
                    builds += 1;
                    if builds >= BUILDS_ON_A_MOVED_BASE {
                        return Err(moved.refused("put back", intact));
                    }
                }
            }
        }
    }

    /// Rename the file or folder at `from` to `to`. See
    /// [`SealedObjectAccess::rename`].
    ///
    /// Each entry leaves one path and arrives at another over the chunks it
    /// has: no content is read, and none is written but a chunk placed only in
    /// a retiring pack ([`reused`](Self::reused)). What is loose there is
    /// packed first, so the newest edit is what goes. The commit is made only
    /// where nothing at either path is loose or on its way
    /// ([`OnlyWhere::Settled`]), so nothing is left behind to be read at the
    /// old path and nothing is written over at the new one.
    pub async fn rename(&self, from: &Path, to: &Path, longest: usize) -> ObjectStorageResult<()> {
        let _writing = self.writing().await;
        let (from, to) = (Self::canon(from), Self::canon(to));
        if Path::new(&from).parent() != Path::new(&to).parent() || !kept_when_deleted(&from) || !kept_when_deleted(&to) {
            return Err(ObjectStorageError::InvalidKey(format!(
                "{to} is not another name in the folder {from} is in; nothing was renamed"
            )));
        }
        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let intact = "nothing was renamed";
        let mut builds = 0;
        loop {
            let (base_gen, reading, base) = self.base().await?;
            if self.loose.is_within(&from).await? || self.loose.is_deleted_within(&from).await? {
                self.run_pack_pass().await?;
                builds += 1;
                if builds >= BUILDS_ON_A_MOVED_BASE {
                    let moved = Superseded { built_on: base_gen, current: base_gen, by_what_is_loose: true };
                    return Err(moved.refused("rename", intact));
                }
                continue;
            }
            if !any_within(&base.files, &from) {
                return Err(ObjectStorageError::NotFound(from));
            }
            if any_within(&base.files, &to) || any_within(&base.conflicts, &to) || self.loose.moves_within(&to).await? {
                return Err(ObjectStorageError::AlreadyExists(to));
            }
            let change = self.renaming(&base, (&from, &to, longest), &mut writer).await?;
            let settled = Some(OnlyWhere::Settled { from: &from, to: &to });
            match self.commit_change_where(&mut writer, (base_gen, &reading, &base), change, intact, settled).await? {
                Ok(()) => return Ok(()),
                Err(moved) => {
                    builds += 1;
                    if builds >= BUILDS_ON_A_MOVED_BASE {
                        return Err(moved.refused("rename", intact));
                    }
                }
            }
        }
    }

    /// `base` with every file at `from` and beneath it at `to`, each with its
    /// switch, its kept versions and the versions it retained. What was
    /// deleted from there stays where it was deleted from. Refused, before
    /// anything is written, where a path would be over `longest` bytes there.
    async fn renaming(
        &self,
        base: &Manifest,
        (from, to, longest): (&str, &str, usize),
        writer: &mut PackWriter<S>,
    ) -> ObjectStorageResult<Change> {
        let over = |path: &String| {
            // A folder's own entry is at a name no path has.
            let path = path.strip_suffix(&format!("/{}", crate::fs_view::FOLDER_ENTRY)).unwrap_or(path);
            path.len() - from.len() + to.len() > longest
        };
        if within(&base.files, from).any(|(path, _)| over(path)) {
            return Err(ObjectStorageError::OverTheLimit(format!(
                "a path in {to} would be longer than {longest} bytes; nothing was renamed"
            )));
        }
        let now = now_secs().unwrap_or(0);
        let mut next = base.clone();
        let mut renamed = Vec::new();
        for (path, entry) in within(&base.files, from) {
            let arrives = format!("{to}{}", &path[from.len()..]);
            let shown = entry.content_id();
            let after = base.newest_deleted(&arrives);
            let version = |e: &FileEntry| RenamedVersion { content: e.content_id(), size: e.size, left: now, arrived: now };
            let mut versions: Vec<RenamedVersion> =
                base.conflicts.get(path).into_iter().flatten().filter(|e| e.content_id() != shown).map(version).collect();
            versions.push(version(entry));

            next.files.remove(path);
            let chunks = self.reused(base, entry, writer).await?;
            next.files.insert(arrives.clone(), FileEntry { chunks, ..entry.clone() });
            if let Some(kept) = next.versions.remove(path) {
                next.versions.insert(arrives.clone(), kept);
            }
            if let Some(retained) = next.conflicts.remove(path) {
                next.conflicts.insert(arrives.clone(), retained);
            }
            // As a write there of what was deleted from there puts it back
            // ([`put_back_by_writing`]).
            if let Some(newest) = after.filter(|d| versions.iter().any(|v| v.content == d.entry.content_id())) {
                next.take_deleted(&arrives, &newest.id(&arrives));
            }
            let after = after.map(|d| d.id(&arrives));
            renamed.push(Renamed { from: path.clone(), to: arrives, after, versions });
        }
        Ok(Change { next, renamed, ..Change::default() })
    }

    /// Let go of deleted files. See [`SealedObjectAccess::delete_for_good`].
    pub async fn delete_for_good(&self, ids: &[String]) -> ObjectStorageResult<()> {
        self.delete_for_good_at(ids, now_secs().unwrap_or(0)).await
    }

    async fn delete_for_good_at(&self, ids: &[String], now: u64) -> ObjectStorageResult<()> {
        let ids: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        self.let_go("delete for good", Some(now), |_, id| ids.contains(id)).await.map(|_| ())
    }

    /// The deletes this device holds, and since when.
    async fn held(&self) -> ObjectStorageResult<HeldDeletes> {
        load_local(&*self.inner, &self.k_pack, HELD_KEY).await
    }

    async fn save_held(&self, held: &HeldDeletes) -> ObjectStorageResult<()> {
        self.inner.put_sealed(Path::new(HELD_KEY), &seal_local(&self.k_pack, HELD_KEY, held)?).await
    }

    /// [`first_held`], for this store.
    async fn first_held(&self, ids: impl Iterator<Item = (String, u64)>) -> ObjectStorageResult<HeldDeletes> {
        first_held(&*self.inner, &self.k_pack, &self.state, ids).await
    }

    /// Let go of the files whose deletes this device has held for `term`
    /// seconds or more at `now`. See [`SealedObjectAccess::expire_deleted`].
    ///
    /// Each once, and again only while a pack here holds its bytes: a device
    /// still inside its own term names the file in the manifests it sends, and
    /// two that each undid the other's change would never stop.
    pub async fn expire_deleted(&self, term: u64, now: u64) -> ObjectStorageResult<usize> {
        let Some((_, manifest)) = self.manifest().await?.filter(|(_, m)| !m.deleted.is_empty()) else {
            return Ok(0);
        };
        let ids: Vec<(String, u64)> =
            manifest.deleted.iter().flat_map(|(path, kept)| kept.iter().map(|d| (d.id(path), now))).collect();
        let held = self.first_held(ids.into_iter()).await?;
        let (here, _) = self.listed_packs("expiry of deleted files").await?;
        let goes = |d: &DeletedEntry, id: &str| {
            !held.within(id, term, now)
                && (!held.expired.contains(id) || d.entry.chunks.iter().any(|r| here.contains(&r.pack_id)))
        };
        let gone = self.let_go("expiry of deleted files", None, goes).await?;
        if !gone.is_empty() {
            let _one_at_a_time = self.state.held_lock.lock().await;
            let mut held = self.held().await?;
            held.expired.extend(gone.iter().cloned());
            self.save_held(&held).await?;
        }
        Ok(gone.len())
    }

    /// Remove from this device the bytes owed removal ([`Manifest::owed`]),
    /// and say how many of the packs that held them are gone. See
    /// [`SealedObjectAccess::remove_owed`].
    ///
    /// Compaction rewrites each pack without them and commits; one commit more
    /// is made of the same state, and compaction then sweeps the packs, since
    /// neither of the two generations kept names them, or the file. Stopped
    /// before that commit, what is owed is still written and this begins
    /// again; stopped after it, what is left is a pack nothing names, which
    /// the next compaction sweeps.
    pub async fn remove_owed(&self) -> ObjectStorageResult<usize> {
        let Some((_, manifest)) = self.manifest().await?.filter(|(_, m)| !m.owed.is_empty()) else {
            return Ok(0);
        };
        self.run_compaction_pass().await?;
        {
            let _writing = self.writing().await;
            let (base_gen, reading, base) = self.base().await?;
            let (here, _) = self.listed_packs("removal").await?;
            let named = packs_named(&base);
            let mut next = base.clone();
            next.set_owed(base.owed.iter().filter(|p| here.contains(*p) && named.contains(*p)).cloned().collect());
            let change = Change { next, ..Change::default() };
            let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
            let intact = "what is owed removal still is";
            self.commit_change(&mut writer, (base_gen, &reading, &base), change, intact)
                .await?
                .map_err(|moved| moved.refused("removal", intact))?;
        }
        self.run_compaction_pass().await?;
        let (here, _) = self.listed_packs("removal").await?;
        Ok(manifest.owed.iter().filter(|p| !here.contains(*p)).count())
    }

    /// Take each kept deleted file `goes` picks out of the manifest, owe
    /// removal of its bytes, and log it as deleted for good at `logged_at`, or
    /// not at all. The ids of those that went.
    async fn let_go(
        &self,
        what: &str,
        logged_at: Option<u64>,
        goes: impl Fn(&DeletedEntry, &str) -> bool,
    ) -> ObjectStorageResult<Vec<String>> {
        let _writing = self.writing().await;
        let mut writer = PackWriter::content(Arc::clone(&self.inner), self.k_pack);
        let intact = "every deleted file is still kept";
        let mut builds = 0;
        loop {
            let (base_gen, reading, base) = self.base().await?;
            let mut next = base.clone();
            let mut gone: Vec<(String, String)> = Vec::new();
            for (path, kept) in &base.deleted {
                for (d, id) in kept.iter().map(|d| (d, d.id(path))) {
                    if goes(d, &id) {
                        next.take_deleted(path, &id);
                        gone.push((path.clone(), id));
                    }
                }
            }
            if gone.is_empty() {
                return Ok(Vec::new());
            }
            owe(&base, &mut next, gone.iter().map(|(path, _)| path));
            let ids = gone.iter().map(|(_, id)| id.clone()).collect();
            let deleted = gone
                .into_iter()
                .filter_map(|(path, id)| Some(Deletes { path, at: logged_at?, for_good: Some(id) }))
                .collect();
            let change = Change { next, deleted, ..Change::default() };
            match self.commit_change(&mut writer, (base_gen, &reading, &base), change, intact).await? {
                Ok(()) => return Ok(ids),
                Err(moved) => {
                    builds += 1;
                    if builds >= BUILDS_ON_A_MOVED_BASE {
                        return Err(moved.refused(what, intact));
                    }
                }
            }
        }
    }

    /// A streamed write to `key`, begun.
    async fn sink(&self, key: &Path) -> PackStreamSink<S> {
        PackStreamSink {
            store: Arc::clone(&self.inner),
            k_pack: self.k_pack,
            log: self.log.clone(),
            manifest_cache: Arc::clone(&self.manifest_cache),
            tombstone_lock: Arc::clone(&self.tombstone_lock),
            loose_lock: Arc::clone(&self.loose_lock),
            packing: Arc::clone(&self.packing),
            known: Arc::clone(&self.known),
            _writing: Arc::clone(&self.sweep_lock).read_owned().await,
            _state: Arc::clone(&self.state),
            path: Self::canon(key),
            chunker: crate::chunker::StreamChunker::new(),
            writer: Some(PackWriter::content(Arc::clone(&self.inner), self.k_pack)),
            chunks: Vec::new(),
            seen: HashMap::new(),
            size: 0,
            keeps_replaced: false,
            lands_on: LandsOn::Anything,
            of: self.again(),
        }
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> ObjectStorage for PackedObjectStorage<S> {
    /// Loose first — a rewrite shadows its packed version — then the manifest.
    async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        if let Some(data) = self.loose.get(key).await? {
            return Ok(data);
        }
        let canon = Self::canon(key);
        let not_found = || ObjectStorageError::NotFound(canon.clone());

        if self.loose.is_pending(&canon).await? {
            return Err(not_found());
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Err(not_found());
        };
        let entry = manifest.files.get(&canon).ok_or_else(not_found)?;
        self.read_packed_file(&manifest, entry).await
    }

    /// Loose first, then the manifest — and only the chunks the range touches.
    ///
    /// The loose side has no interior to read into: a loose object is one AEAD
    /// envelope, so serving a range of it means opening all of it. That is the
    /// inherited default and it is right for what is loose, because what is
    /// loose is what arrived small enough to hold. Anything large enough for
    /// the difference to matter came in through [`begin_stream`] and is packed.
    ///
    /// [`begin_stream`]: ObjectStorage::begin_stream
    async fn get_range(
        &self,
        key: &Path,
        offset: u64,
        length: u64,
    ) -> ObjectStorageResult<(Bytes, u64)> {
        if let Some(data) = self.loose.get(key).await? {
            let total = data.len() as u64;
            let start = offset.min(total) as usize;
            let end = offset.saturating_add(length).min(total) as usize;
            return Ok((data.slice(start..end), total));
        }
        let canon = Self::canon(key);
        let not_found = || ObjectStorageError::NotFound(canon.clone());

        if self.loose.is_pending(&canon).await? {
            return Err(not_found());
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Err(not_found());
        };
        let entry = manifest.files.get(&canon).ok_or_else(not_found)?;
        let bytes = self.read_packed_range(&manifest, entry, offset, length).await?;
        Ok((bytes, entry.size))
    }

    /// A loose object is one envelope, opened whole; a packed one is read by its chunks. One
    /// below its floor is opened too, to be passed over, so its size is the answer as well.
    async fn opened_whole(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        self.loose.size_at_rest(key).await
    }

    /// A page out of the manifest, whose names are in order, with what is loose beneath `dir`
    /// merged in: a loose entry wins over a packed one, as in [`list`](ObjectStorage::list).
    ///
    /// The manifest is held in memory and sought in, so what is packed costs what was asked.
    /// The name of what is loose is inside its seal, so all of it beneath `dir` is opened for
    /// each page, up to [`LOOSE_IN_A_PAGE`]. Past that the page is refused.
    async fn list_page(
        &self,
        dir: &Path,
        after: Option<&str>,
        limit: usize,
    ) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        let canon = Self::canon(dir);
        let loose = children_of(&canon, self.loose.list(dir, Some(LOOSE_IN_A_PAGE)).await?);
        let manifest = self.manifest().await?;
        let tombs = self.load_tombstones().await?;
        let mut packed = manifest.as_ref().map(|(_, manifest)| PackedChildren {
            files: &manifest.files,
            deleted: &tombs.deleted,
            base: if canon.is_empty() { canon } else { format!("{canon}/") },
            holds: HashMap::new(),
        });
        let mut page: Vec<ObjectMetadata> = Vec::new();
        while page.len() < limit {
            let at = page.last().map(|last| last.key.as_str()).or(after);
            let loose = names_after(&loose, at).next().cloned();
            let packed = packed.as_mut().and_then(|packed| packed.after(at));
            page.push(match (loose, packed) {
                (None, None) => break,
                (Some(only), None) | (None, Some(only)) => only,
                (Some(loose), Some(packed)) => match loose.key.cmp(&packed.key) {
                    Ordering::Less => loose,
                    Ordering::Greater => packed,
                    // The file, where one of them is.
                    Ordering::Equal if loose.is_dir => packed,
                    Ordering::Equal => loose,
                },
            });
        }
        Ok(page)
    }

    /// Writes always land loose (the loose-then-pack model).
    ///
    /// A put on a path a packing pass in flight decides takes it out of the
    /// pass's hands: the pass removes no loose original a put has landed on
    /// since it listed it, so the put is what the store reads after the pass.
    /// So does a put on a path a streamed write is committing on: the stream
    /// leaves the put's loose copy standing ([`StreamClaim`]). The put waits
    /// only for the pass's listing or one removal, never for the pass
    /// (`loose_lock`).
    async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        let _put = self.loose_lock.read().await;
        self.take_out_of_flight(&Self::canon(key));
        self.loose.put(key, data).await
    }

    /// A streaming write goes **straight into packs**, skipping the loose stage.
    ///
    /// Loose-then-pack exists so that an ordinary write is one durable object
    /// write and nothing more, with the chunking paid later in a batch. It is
    /// the right trade for a note. It is not available for an object that
    /// cannot be held in memory, because the loose stage *is* holding it in
    /// memory — so for those the packing is not deferred, it is the write.
    ///
    /// Nothing about the result differs from what a packing pass would have
    /// produced: the same content-defined chunks, in the same pack format,
    /// named by the same manifest.
    async fn begin_stream(&self, key: &Path) -> ObjectStorageResult<Option<Box<dyn ObjectSink>>> {
        Ok(Some(Box::new(self.sink(key).await)))
    }

    /// Tombstones the packed entry, then removes the loose copy.
    ///
    /// The order is what makes the delete one step to a reader. A file that is
    /// both packed and loose has two writes to undo, and between them only one
    /// order leaves an answer the person gave: with the tombstone written first,
    /// a delete stopped before the loose copy goes leaves the file whole — the
    /// loose copy is still the newer write and still wins, exactly as a write
    /// after a delete does — and the delete, asked again, finishes. Removing the
    /// loose copy first would leave the earlier packed version standing in the
    /// file's place, an answer nobody wrote last.
    ///
    /// A path a packing pass in flight is packing, or a streamed write is
    /// committing on, counts as packed: the pass or the stream is about to
    /// name it, and the tombstone is what keeps it deleted once it has; the
    /// stream leaves the tombstone standing ([`StreamClaim`]). A pass in flight leaves standing the tombstone of any path a
    /// delete lands on, including one it read. The whole delete holds the tombstone lock, so a pass reading or
    /// saving the set does so before it or after it, never in between.
    async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
        let _held = self.tombstone_lock.lock().await;
        let canon = Self::canon(key);
        let already_tombstoned = self.load_tombstones().await?.deleted.contains_key(&canon);
        let being_packed = self.being_packed(&canon).await?;
        // One that stands already is made again where a pass or a stream is
        // about to name the path: the floor either leaves is past the one that
        // stands, and not past one made now.
        let packed = being_packed
            || !already_tombstoned
                && match self.manifest().await? {
                    Some((_, m)) => m.files.contains_key(&canon),
                    None => false,
                };

        if packed {
            self.loose.delete_pending(&canon, now_secs().unwrap_or(0)).await?;
        }

        let loose_existed = self.loose.is_at(&canon).await?
            && match self.inner.delete(key).await {
                Ok(()) => true,
                Err(ObjectStorageError::NotFound(_)) => false,
                Err(e) => return Err(e),
            };

        if !loose_existed && !packed && !already_tombstoned {
            return Err(ObjectStorageError::NotFound(canon));
        }
        Ok(())
    }

    /// Merges the loose listing with the manifest's files under `prefix`.
    ///
    /// The manifest side is flat (every packed file under the prefix), which
    /// matches what the flat backends already return; a loose entry wins over
    /// a packed one at the same path, because the loose copy is newer.
    async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        let mut out = self.loose.list(prefix, None).await?;
        let seen: BTreeSet<String> = out.iter().map(|m| m.key.clone()).collect();

        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(out);
        };
        let tombs = self.load_tombstones().await?;

        let canon = Self::canon(prefix);
        let base = if canon.is_empty() {
            String::new()
        } else {
            format!("{canon}/")
        };
        for (path, entry) in manifest.files.iter() {
            let in_scope = path == &canon || path.starts_with(&base);
            if !in_scope || seen.contains(path) || tombs.deleted.contains_key(path) {
                continue;
            }
            out.push(ObjectMetadata {
                key: path.clone(),
                is_dir: false,
                size: entry.size,
                modified: entry.modified,
            });
        }
        Ok(out)
    }

    async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
        if let Some(meta) = self.loose.metadata(key).await? {
            return Ok(meta);
        }
        let canon = Self::canon(key);
        if self.loose.is_pending(&canon).await? {
            return Err(ObjectStorageError::NotFound(canon));
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Err(ObjectStorageError::NotFound(canon));
        };
        let entry = manifest
            .files
            .get(&canon)
            .ok_or(ObjectStorageError::NotFound(canon.clone()))?;
        Ok(ObjectMetadata {
            key: canon,
            is_dir: false,
            size: entry.size,
            modified: entry.modified,
        })
    }

    fn backend_name(&self) -> &str {
        self.inner.backend_name()
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> SealedObjectAccess for PackedObjectStorage<S> {
    /// Pass-through, but for a loose object, which is read through the gate as
    /// every other read of one is: one below its floor is not found.
    async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        let blob = self.inner.get_sealed(key).await?;
        if kind(&key.to_string_lossy()) == ObjectKind::File && !self.loose.reads_sealed(key, &blob).await? {
            return Err(ObjectStorageError::NotFound(key.to_string_lossy().into_owned()));
        }
        Ok(blob)
    }

    /// Pass-through, invalidating the local caches when replication rewrites
    /// the state they mirror (a peer pushing a newer superblock or tombstone
    /// set must be visible to the next read).
    ///
    /// A superblock is written under the commit lock and a tombstone set under
    /// the tombstone lock, the locks this store's own commits and deletes
    /// write them under. So a replaced set never lands between a delete's
    /// read of the set and its save, where the save would write over it, or
    /// between a pass's read and the save of what is left, and a superblock
    /// never lands between a commit's check that its base is current and its
    /// write.
    ///
    /// A pack this store holds is never replaced ([`land_pack`]).
    ///
    /// A loose object is a put of what it holds: the count inside its seal is
    /// of the store that wrote it, and says nothing here. One that does not
    /// open under this store's keys lands as it came, and nothing reads it.
    ///
    /// The floor record is this store's own, and is refused.
    async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
        let key_str = key.to_string_lossy();
        if kind(&key_str) == ObjectKind::Superblock {
            let _one_commit = self.commit_lock.lock().await;
            self.inner.put_sealed(key, blob).await?;
            self.invalidate_manifest_cache();
        } else if key_str == TOMBSTONES_KEY {
            let _held = self.tombstone_lock.lock().await;
            self.inner.put_sealed(key, blob).await?;
            *self.state.tombstone_cache.lock().unwrap() = None;
        } else if is_pack(&key_str) {
            land_pack(&*self.inner, &self.state.landing, self.inner.holds_sealed(key), key, blob).await?;
        } else if key_str == FLOOR_KEY {
            return Err(ObjectStorageError::PermissionDenied(format!("{FLOOR_KEY} is the store's own to write")));
        } else if let (ObjectKind::File, Ok((entry, data))) = (kind(&key_str), self.inner.open_loose(key, blob).await) {
            self.put(Path::new(&entry.path), &data).await?;
        } else {
            self.inner.put_sealed(key, blob).await?;
        }
        Ok(())
    }

    /// Storage-key-space delete, bypassing this layer's tombstone logic — the
    /// default would route through logical `delete` and tombstone a stored key
    /// as if it were a path.
    async fn delete_sealed(&self, key: &Path) -> ObjectStorageResult<()> {
        self.inner.delete_sealed(key).await
    }

    async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.inner.list_sealed(prefix).await
    }

    async fn migrate_blinding(&self) -> ObjectStorageResult<usize> {
        self.inner.migrate_blinding().await
    }

    async fn pack_loose(&self) -> ObjectStorageResult<Option<PackSummary>> {
        let _writing = self.writing().await;
        self.run_pack_pass().await.map(Some)
    }

    async fn compact(&self) -> ObjectStorageResult<Option<CompactSummary>> {
        self.run_compaction_pass().await.map(Some)
    }

    async fn recover_by_scan(&self) -> ObjectStorageResult<Option<ScanRecovery>> {
        let _writing = self.writing().await;
        self.run_scan_recovery().await
    }

    async fn snapshot(
        &self,
        keep_full_secs: u64,
        record_rows: &[Vec<u8>],
    ) -> ObjectStorageResult<Option<SnapshotSummary>> {
        let _writing = self.writing().await;
        self.run_snapshot_pass(keep_full_secs, None, Some(record_rows))
            .await
    }

    async fn reconcile(&self) -> ObjectStorageResult<Option<ReconcileSummary>> {
        let _writing = self.writing().await;
        self.run_reconcile(now_secs().unwrap_or(0)).await
    }

    /// Every pack the current files (and the losers a conflict retained) that
    /// `kept` keeps have their content in, read from the manifest alone — no
    /// pack is opened, so a pack this store does not hold is named as surely
    /// as one it does.
    async fn packs_holding(
        &self,
        kept: &(dyn for<'p> Fn(&'p str) -> bool + Send + Sync),
    ) -> ObjectStorageResult<Option<BTreeMap<crate::StorageKey, Vec<String>>>> {
        let mut packs: BTreeMap<crate::StorageKey, Vec<String>> = BTreeMap::new();
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(Some(packs));
        };
        let current = manifest.files.iter();
        let retained = manifest.conflicts.iter().flat_map(|(path, entries)| entries.iter().map(move |e| (path, e)));
        let named: Vec<(&String, &FileEntry)> = current.chain(retained).collect();
        for (path, entry) in named {
            if !kept(path) {
                continue;
            }
            for r in &entry.chunks {
                let paths = packs.entry(r.pack_id.as_key().clone()).or_default();
                if paths.last() != Some(path) {
                    paths.push(path.clone());
                }
            }
        }
        Ok(Some(packs))
    }

    async fn retained_conflicts(&self) -> ObjectStorageResult<BTreeMap<String, Vec<String>>> {
        PackedObjectStorage::retained_conflicts(self).await
    }

    async fn read_retained(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        PackedObjectStorage::read_retained(self, key, content_id).await
    }

    async fn resolve_conflict(&self, key: &Path, keep: Option<&str>) -> ObjectStorageResult<()> {
        PackedObjectStorage::resolve_conflict(self, key, keep).await
    }

    async fn set_keep_versions(&self, key: &Path, on: bool) -> ObjectStorageResult<()> {
        PackedObjectStorage::set_keep_versions(self, key, on).await
    }

    async fn keeps_versions(&self, key: &Path) -> ObjectStorageResult<bool> {
        PackedObjectStorage::keeps_versions(self, key).await
    }

    async fn versions(&self, key: &Path) -> ObjectStorageResult<Vec<FileVersion>> {
        PackedObjectStorage::versions(self, key).await
    }

    async fn logged(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        PackedObjectStorage::logged(self, key).await
    }

    async fn read_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        PackedObjectStorage::read_version(self, key, content_id).await
    }

    async fn restore_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<()> {
        PackedObjectStorage::restore_version(self, key, content_id).await
    }

    async fn delete_kept(&self, keys: &[&Path]) -> ObjectStorageResult<()> {
        PackedObjectStorage::delete_kept(self, keys).await
    }

    async fn replace_kept(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        PackedObjectStorage::replace_kept(self, key, data).await
    }

    async fn put_new(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        PackedObjectStorage::put_new(self, key, data).await
    }

    async fn content_id(&self, key: &Path) -> ObjectStorageResult<Option<String>> {
        PackedObjectStorage::content_id(self, key).await
    }

    async fn deleted(&self) -> ObjectStorageResult<Vec<DeletedFile>> {
        PackedObjectStorage::deleted(self).await
    }

    async fn put_back(&self, back: &[PutBack]) -> ObjectStorageResult<Vec<String>> {
        PackedObjectStorage::put_back(self, back).await
    }

    async fn rename(&self, from: &Path, to: &Path, longest: usize) -> ObjectStorageResult<()> {
        PackedObjectStorage::rename(self, from, to, longest).await
    }

    async fn delete_for_good(&self, ids: &[String]) -> ObjectStorageResult<()> {
        PackedObjectStorage::delete_for_good(self, ids).await
    }

    async fn expire_deleted(&self, term: u64, now: u64) -> ObjectStorageResult<usize> {
        PackedObjectStorage::expire_deleted(self, term, now).await
    }

    async fn remove_owed(&self) -> ObjectStorageResult<usize> {
        PackedObjectStorage::remove_owed(self).await
    }

    /// Read from the manifest alone. `None` without a log: nothing then
    /// gathers what another device's manifest names into this one's.
    async fn packs_named(&self) -> ObjectStorageResult<Option<BTreeSet<crate::StorageKey>>> {
        if self.log.is_none() {
            return Ok(None);
        }
        let Some((_, manifest)) = self.manifest().await? else {
            return Ok(Some(BTreeSet::new()));
        };
        let left = self.held().await?.without_expired(&manifest, now_secs().unwrap_or(0));
        Ok(Some(packs_named(left.as_ref().unwrap_or(&manifest)).iter().map(|p| p.as_key().clone()).collect()))
    }

    fn changes(&self) -> Option<&Changes> {
        Some(&self.state.changes)
    }

    async fn versions_cost(&self, key: &Path) -> ObjectStorageResult<u64> {
        PackedObjectStorage::versions_cost(self, key).await
    }

    async fn versions_cost_total(&self) -> ObjectStorageResult<u64> {
        PackedObjectStorage::versions_cost_total(self).await
    }

    async fn append_record_segment(&self, rows: &[Vec<u8>]) -> ObjectStorageResult<Option<u64>> {
        let _writing = self.writing().await;
        self.run_append_record_segment(rows).await
    }

    async fn scan_record_segments(&self) -> ObjectStorageResult<Vec<RecordSegmentView>> {
        self.run_scan_record_segments().await
    }

    async fn purge(&self, path: &Path) -> ObjectStorageResult<Option<SnapshotSummary>> {
        let _writing = self.writing().await;
        let canon = Self::canon(path);
        // The loose copy first. A path written but not yet packed has no history
        // to erase, so a purge that only rewrote the log left the bytes sitting
        // in the loose store — erasing the record of a file that was still
        // readable, which is the opposite of what this verb promises. Absent is
        // fine: it means the only copy was already packed.
        match self.inner.delete(path).await {
            Ok(()) => {}
            Err(ObjectStorageError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        // `None`: purge erases one object path; the record entries in the log it
        // subsumes belong to a different domain and are carried forward verbatim.
        self.run_snapshot_pass(0, Some(&canon), None).await
    }
}

// ── a retiring tree ─────────────────────────────────────────────────────────

/// What a store reading through a retiring tree asks of it
/// ([`PackedObjectStorage::with_retiring`]): a pack's plaintext, opened under
/// the tree's own pack key, which stays with the tree.
///
/// It is also what the opening reads of the tree it is made from
/// ([`StandingStore::open`]), and, until the opening commits, the store
/// ([`StandingStore`]), so it is a whole store besides.
#[async_trait]
trait OpenRetiring: SyncableStore {
    async fn open(&self, pack: &PackId) -> ObjectStorageResult<Vec<u8>>;

    /// What the opening carries out of the tree, read from its shelf as it
    /// is now: its manifest, its log's segments opened under the tree's own
    /// log key, its tombstone set and the paths of its loose objects.
    /// Refused where a segment does not open, so the opening writes nothing.
    async fn carried(&self) -> ObjectStorageResult<Carried>;

    /// The bytes of the loose object at `path`, for the opening to put.
    async fn loose(&self, path: &str) -> ObjectStorageResult<Bytes>;
}

/// A **retiring tree**: an earlier sealed tree of the person's, under keys a
/// device reads with and no longer seals with, opened beneath the standing
/// tree while that tree is locked again.
///
/// It is a pack store of its own, over **its own backing**, built only as the
/// stack builds one ([`over`](Self::over)), so one pack store per backing
/// holds for it as for the standing tree: a retiring tree and any other store
/// of this process over its backing under its keys keep their rules in one
/// place. The standing tree and it are two stores over two backings.
///
/// **It takes no write.** Every verb that would change what the tree holds is
/// refused here, before it reaches the store beneath: a put, a delete, a
/// streamed write, a sealed write or delete, and every pass that commits.
/// What it does take is a cache fill: a read fills the store's manifest
/// cache, and a read of a pack its shelf does not hold, beneath a shelf that
/// fetches on a miss (`crate::fetch`), keeps the pack it fetched. A tree is
/// retired whole, once, after the standing tree holds everything it held, and
/// a tree that was written while it was read from is not the tree that was
/// read back.
pub struct RetiringTree<S: LooseObjectSource + 'static> {
    store: PackedObjectStorage<S>,
}

/// What the opening carries out of a retiring tree ([`OpenRetiring::carried`]).
struct Carried {
    /// The tree's committed manifest; `None` for a tree that never packed.
    manifest: Option<Manifest>,
    /// Each segment of the manifest's log, in its order, as opened.
    segments: Vec<crate::history::OpenedSegment>,
    tombstones: Tombstones,
    held: HeldDeletes,
    /// The paths of the tree's loose objects.
    loose: Vec<String>,
}

impl<S: LooseObjectSource + 'static> RetiringTree<S> {
    /// The retiring tree over `inner`, which rests on `backing`, its packs
    /// sealed under `k_pack`: the pack key of the tree's own keys. Its rules
    /// are kept with every store of this process over `backing` under
    /// `k_pack` ([`PackedObjectStorage::over`]).
    pub fn over(inner: S, k_pack: [u8; 32], backing: &Backing) -> Self {
        Self { store: PackedObjectStorage::over(inner, k_pack, backing) }
    }

    /// Open the tree's history under `k_log`, the log key of the tree's own
    /// keys: its versions and its log read as they did, and the opening
    /// carries its segments. The tree writes no segment, so it writes as no
    /// one.
    pub(crate) fn with_log(self, k_log: [u8; 32]) -> Self {
        Self { store: self.store.with_log(String::new(), k_log) }
    }

    fn refused(what: &str, key: Option<&Path>) -> ObjectStorageError {
        ObjectStorageError::PermissionDenied(match key {
            Some(key) => format!("{what} {}: a retiring tree takes no write", key.to_string_lossy()),
            None => format!("{what}: a retiring tree takes no write"),
        })
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> OpenRetiring for RetiringTree<S> {
    async fn open(&self, pack: &PackId) -> ObjectStorageResult<Vec<u8>> {
        let blob = self.store.inner.get_sealed(pack.as_path()).await?;
        open_pack(&self.store.k_pack, &blob)
    }

    async fn carried(&self) -> ObjectStorageResult<Carried> {
        let store = &self.store;
        // From the shelf, not the cache: the opening carries the tree as it
        // is now.
        let manifest = store.load_state_from_disk().await?.map(|(_, m)| m);
        let mut segments = Vec::new();
        if let Some(m) = &manifest {
            if !m.log.is_empty() {
                let Some(log) = &store.log else {
                    return Err(ObjectStorageError::BackendError(
                        "the opening cannot open the retiring tree's history: the tree was given no log key; nothing was written"
                            .into(),
                    ));
                };
                for r in &m.log {
                    let framed = framed_from_plaintext(&self.open(&r.pack_id).await?, r)?;
                    let opened = crate::history::Segment::open(&log.k_log, &framed).map_err(|e| {
                        ObjectStorageError::BackendError(format!(
                            "the opening cannot open the retiring tree's history ({e}); nothing was written"
                        ))
                    })?;
                    segments.push(opened);
                }
            }
        }
        *store.state.tombstone_cache.lock().unwrap() = None;
        let tombstones = (*store.load_tombstones().await?).clone();
        let held = store.held().await?;
        let loose = store.loose.listed().await?.0.into_iter().map(|e| e.path).collect();
        Ok(Carried { manifest, segments, tombstones, held, loose })
    }

    async fn loose(&self, path: &str) -> ObjectStorageResult<Bytes> {
        self.store.loose.get(Path::new(path)).await?.ok_or_else(|| ObjectStorageError::NotFound(path.to_owned()))
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> ObjectStorage for RetiringTree<S> {
    async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        self.store.get(key).await
    }
    async fn get_range(&self, key: &Path, offset: u64, length: u64) -> ObjectStorageResult<(Bytes, u64)> {
        self.store.get_range(key, offset, length).await
    }
    async fn opened_whole(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        self.store.opened_whole(key).await
    }
    async fn list_page(&self, dir: &Path, after: Option<&str>, limit: usize) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.store.list_page(dir, after, limit).await
    }
    async fn put(&self, key: &Path, _data: &[u8]) -> ObjectStorageResult<()> {
        Err(Self::refused("put", Some(key)))
    }
    async fn begin_stream(&self, key: &Path) -> ObjectStorageResult<Option<Box<dyn ObjectSink>>> {
        Err(Self::refused("streamed write", Some(key)))
    }
    async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
        Err(Self::refused("delete", Some(key)))
    }
    async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.store.list(prefix).await
    }
    async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
        self.store.metadata(key).await
    }
    fn backend_name(&self) -> &str {
        self.store.backend_name()
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> SealedObjectAccess for RetiringTree<S> {
    async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        self.store.get_sealed(key).await
    }
    async fn put_sealed(&self, key: &Path, _blob: &[u8]) -> ObjectStorageResult<()> {
        Err(Self::refused("sealed write", Some(key)))
    }
    async fn delete_sealed(&self, key: &Path) -> ObjectStorageResult<()> {
        Err(Self::refused("sealed delete", Some(key)))
    }
    async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.store.list_sealed(prefix).await
    }
    async fn migrate_blinding(&self) -> ObjectStorageResult<usize> {
        Err(Self::refused("migrating its keys", None))
    }
    async fn pack_loose(&self) -> ObjectStorageResult<Option<PackSummary>> {
        Err(Self::refused("a packing pass", None))
    }
    async fn compact(&self) -> ObjectStorageResult<Option<CompactSummary>> {
        Err(Self::refused("compaction", None))
    }
    async fn recover_by_scan(&self) -> ObjectStorageResult<Option<ScanRecovery>> {
        Err(Self::refused("scan recovery", None))
    }
    async fn snapshot(&self, _keep_full_secs: u64, _record_rows: &[Vec<u8>]) -> ObjectStorageResult<Option<SnapshotSummary>> {
        Err(Self::refused("a snapshot", None))
    }
    async fn purge(&self, path: &Path) -> ObjectStorageResult<Option<SnapshotSummary>> {
        Err(Self::refused("purge", Some(path)))
    }
    async fn reconcile(&self) -> ObjectStorageResult<Option<ReconcileSummary>> {
        Err(Self::refused("a reconcile", None))
    }
    async fn packs_holding(
        &self,
        kept: &(dyn for<'p> Fn(&'p str) -> bool + Send + Sync),
    ) -> ObjectStorageResult<Option<BTreeMap<crate::StorageKey, Vec<String>>>> {
        self.store.packs_holding(kept).await
    }
    async fn retained_conflicts(&self) -> ObjectStorageResult<BTreeMap<String, Vec<String>>> {
        self.store.retained_conflicts().await
    }
    async fn read_retained(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        self.store.read_retained(key, content_id).await
    }
    async fn resolve_conflict(&self, key: &Path, _keep: Option<&str>) -> ObjectStorageResult<()> {
        Err(Self::refused("resolving a conflict on", Some(key)))
    }
    async fn set_keep_versions(&self, key: &Path, _on: bool) -> ObjectStorageResult<()> {
        Err(Self::refused("the keep-versions switch on", Some(key)))
    }
    async fn keeps_versions(&self, key: &Path) -> ObjectStorageResult<bool> {
        self.store.keeps_versions(key).await
    }
    async fn versions(&self, key: &Path) -> ObjectStorageResult<Vec<FileVersion>> {
        self.store.versions(key).await
    }
    async fn logged(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        self.store.logged(key).await
    }
    async fn read_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        self.store.read_version(key, content_id).await
    }
    async fn restore_version(&self, key: &Path, _content_id: &str) -> ObjectStorageResult<()> {
        Err(Self::refused("restore", Some(key)))
    }
    async fn delete_kept(&self, keys: &[&Path]) -> ObjectStorageResult<()> {
        Err(Self::refused("a delete", keys.first().copied()))
    }
    async fn replace_kept(&self, key: &Path, _data: &[u8]) -> ObjectStorageResult<()> {
        Err(Self::refused("replace", Some(key)))
    }
    async fn put_new(&self, key: &Path, _data: &[u8]) -> ObjectStorageResult<()> {
        Err(Self::refused("put", Some(key)))
    }
    async fn content_id(&self, key: &Path) -> ObjectStorageResult<Option<String>> {
        self.store.content_id(key).await
    }
    async fn deleted(&self) -> ObjectStorageResult<Vec<DeletedFile>> {
        self.store.deleted().await
    }
    async fn put_back(&self, _back: &[PutBack]) -> ObjectStorageResult<Vec<String>> {
        Err(Self::refused("a put back", None))
    }
    async fn rename(&self, from: &Path, _to: &Path, _longest: usize) -> ObjectStorageResult<()> {
        Err(Self::refused("renaming", Some(from)))
    }
    async fn delete_for_good(&self, _ids: &[String]) -> ObjectStorageResult<()> {
        Err(Self::refused("a delete for good", None))
    }
    async fn expire_deleted(&self, _term: u64, _now: u64) -> ObjectStorageResult<usize> {
        Err(Self::refused("expiry of deleted files", None))
    }
    async fn remove_owed(&self) -> ObjectStorageResult<usize> {
        Err(Self::refused("removal", None))
    }
    async fn packs_named(&self) -> ObjectStorageResult<Option<BTreeSet<crate::StorageKey>>> {
        self.store.packs_named().await
    }
    async fn versions_cost(&self, key: &Path) -> ObjectStorageResult<u64> {
        self.store.versions_cost(key).await
    }
    async fn versions_cost_total(&self) -> ObjectStorageResult<u64> {
        self.store.versions_cost_total().await
    }
    async fn append_record_segment(&self, _rows: &[Vec<u8>]) -> ObjectStorageResult<Option<u64>> {
        Err(Self::refused("a record segment", None))
    }
    async fn scan_record_segments(&self) -> ObjectStorageResult<Vec<RecordSegmentView>> {
        self.store.scan_record_segments().await
    }
}

// ── a standing store, and its opening ───────────────────────────────────────

/// The phrase every write refused while the opening runs carries.
const OPENING_REFUSAL: &str = "the store is opening over its retiring tree and takes no write until the opening commits";

/// A person's store on a device that has taken an order: the **standing
/// tree**, on a fresh shelf under the standing keys, with each retiring tree
/// beneath it, built only by `stack::build_standing_store`.
///
/// **The standing shelf's commit is the only record that the opening ended.**
/// A standing shelf that holds a commit is the store: every verb is the
/// standing tree's, and [`open`](Self::open) writes nothing. One that holds
/// none is not: the retiring tree the opening is made from (the one of the
/// highest key generation it was given) is the store, reads as it did, and
/// refuses every write, naming the opening. Nothing here writes to a retiring
/// tree.
pub struct StandingStore<S: LooseObjectSource + 'static> {
    store: PackedObjectStorage<S>,
}

impl<S: LooseObjectSource + 'static> StandingStore<S> {
    /// The standing store over `store`, which is handed its retiring trees
    /// (`with_retiring`) and, where it keeps history, its log.
    pub(crate) fn new(store: PackedObjectStorage<S>) -> Self {
        Self { store }
    }

    /// The tree the opening is made from: the retiring tree of the highest
    /// key generation the store was given.
    fn from(&self) -> Option<(u64, &Arc<dyn OpenRetiring>)> {
        self.store.retiring.iter().next_back().map(|(generation, tree)| (*generation, tree))
    }

    /// The retiring tree while it is the store, the opening not having
    /// committed; `None` once the standing tree is.
    async fn opening(&self) -> ObjectStorageResult<Option<&Arc<dyn OpenRetiring>>> {
        let Some((_, tree)) = self.from() else {
            return Ok(None);
        };
        Ok(match self.store.manifest().await? {
            Some(_) => None,
            None => Some(tree),
        })
    }

    fn refused(what: &str, key: Option<&Path>) -> ObjectStorageError {
        ObjectStorageError::PermissionDenied(match key {
            Some(key) => format!("{what} {}: {OPENING_REFUSAL}", key.to_string_lossy()),
            None => format!("{what}: {OPENING_REFUSAL}"),
        })
    }

    /// **The opening**: make the standing tree from what the retiring tree
    /// holds now. `true` if this call committed it; `false` if the standing
    /// shelf already held a commit, in which case it wrote nothing, or there
    /// is no retiring tree to open from.
    ///
    /// Everything it carries is read first, so a tree whose segments do not
    /// open under its log key is refused before any write. Then, all on the
    /// standing shelf and in this order:
    ///
    /// 1. the tree's tombstone set and its held deletes, sealed again under the
    ///    standing pack key, each deletion keeping its time and taking the
    ///    standing tree's count, as each loose object does. Carried as the set, not as
    ///    deletes: a delete tombstones only a path the manifest already
    ///    names, and stamps it now;
    /// 2. each of the tree's loose objects, as a put, so it reads afterwards
    ///    with the opening's time; and any loose object an earlier run left
    ///    that the tree no longer holds is removed;
    /// 3. the index packs: each segment of the tree's log sealed again under
    ///    the standing log key, keeping its name, and the opening manifest,
    ///    which is the tree's with every pack its refs name listed in
    ///    `retiring` under the tree's generation;
    /// 4. the superblock, last.
    ///
    /// Stopped before the superblock, the standing shelf holds no commit and
    /// the retiring tree is still the store; asked again, the opening begins
    /// again from the tree as it is then. It holds the commit lock from its
    /// check of the shelf to the superblock, so a second opening asked at
    /// once waits, then finds the commit and writes nothing.
    pub async fn open(&self) -> ObjectStorageResult<bool> {
        let Some((generation, tree)) = self.from() else {
            return Ok(false);
        };
        let store = &self.store;
        let _writing = store.writing().await;
        let _one_commit = store.commit_lock.lock().await;
        if let Some((base, manifest)) = store.load_state_from_disk().await? {
            cache_state(&store.manifest_cache, Some((base, Arc::new(manifest))));
            return Ok(false);
        }

        let Carried { manifest, segments, tombstones, held, loose } = tree.carried().await?;
        if !segments.is_empty() && store.log.is_none() {
            return Err(ObjectStorageError::BackendError(
                "the opening cannot seal the retiring tree's history again: the standing store keeps no log; nothing was written"
                    .into(),
            ));
        }

        // 1. The tombstone set, as the tree holds it now.
        {
            let _held = store.tombstone_lock.lock().await;
            store.loose.carry_pending(tombstones).await?;
        }
        if held != HeldDeletes::default() {
            store.save_held(&held).await?;
        }

        // 2. The loose objects, as the tree holds them now.
        let carried: BTreeSet<&str> = loose.iter().map(String::as_str).collect();
        let (read, superseded) = store.loose.listed().await?;
        for left in read.into_iter().chain(superseded) {
            if !carried.contains(left.path.as_str()) {
                match store.inner.delete(Path::new(&left.path)).await {
                    Ok(()) | Err(ObjectStorageError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        for path in &loose {
            let bytes = tree.loose(path).await?;
            store.loose.put(Path::new(path), &bytes).await?;
        }

        // 3. The index packs: the log sealed again, then the manifest.
        let mut opening = manifest.unwrap_or_else(Manifest::new);
        let mut writer = PackWriter::new(Arc::clone(&store.inner), store.k_pack);
        let mut log = Vec::with_capacity(segments.len());
        if let Some(writer_log) = &store.log {
            for segment in &segments {
                let framed = segment.seal_again(&writer_log.k_log)?;
                let digest = chunk_digest(&framed);
                log.push(writer.push(framed, &digest).await?);
            }
        }
        opening.log = log;
        let named: Vec<PackId> = opening
            .files
            .values()
            .chain(opening.conflicts.values().flatten())
            .chain(opening.versions.values().flatten())
            .chain(opening.deleted_entries())
            .flat_map(|entry| entry.chunks.iter().map(|r| r.pack_id.clone()))
            .collect();
        for pack in named {
            opening.retiring.entry(pack).or_insert(generation);
        }
        let above = superblock_keys(&*store.inner).await?.first().map_or(0, |(listed, _)| *listed);
        opening.generation = above.max(opening.generation) + 1;
        let framed = opening.to_chunk()?;
        let digest = chunk_digest(&framed);
        let manifest_ref = writer.push(framed, &digest).await?;
        writer.flush().await?;
        if let Some(writer_log) = &store.log {
            for (r, segment) in opening.log.iter().zip(&segments) {
                let (name, _) = Segment::open_named(&writer_log.k_log, &store.read_framed_chunk(r).await?)?;
                if name != segment.name {
                    return Err(ObjectStorageError::BackendError(
                        "opening segment read-back mismatch, the retiring tree is still the store".into(),
                    ));
                }
            }
        }
        if Manifest::from_chunk(&store.read_framed_chunk(&manifest_ref).await?)? != opening {
            return Err(ObjectStorageError::BackendError(
                "opening manifest read-back mismatch, the retiring tree is still the store".into(),
            ));
        }

        // 4. The superblock: from here the standing tree is the store.
        let generation = opening.generation;
        store.loose.commit(None, generation, manifest_ref).await?;
        cache_state(&store.manifest_cache, Some((generation, Arc::new(opening))));
        Ok(true)
    }
}

#[async_trait]
impl<S: LooseObjectSource + 'static> ObjectStorage for StandingStore<S> {
    async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        match self.opening().await? {
            Some(tree) => tree.get(key).await,
            None => self.store.get(key).await,
        }
    }
    async fn get_range(&self, key: &Path, offset: u64, length: u64) -> ObjectStorageResult<(Bytes, u64)> {
        match self.opening().await? {
            Some(tree) => tree.get_range(key, offset, length).await,
            None => self.store.get_range(key, offset, length).await,
        }
    }
    async fn opened_whole(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        match self.opening().await? {
            Some(tree) => tree.opened_whole(key).await,
            None => self.store.opened_whole(key).await,
        }
    }
    async fn list_page(&self, dir: &Path, after: Option<&str>, limit: usize) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        match self.opening().await? {
            Some(tree) => tree.list_page(dir, after, limit).await,
            None => self.store.list_page(dir, after, limit).await,
        }
    }
    async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        match self.opening().await? {
            Some(_) => Err(Self::refused("put", Some(key))),
            None => self.store.put(key, data).await,
        }
    }
    async fn begin_stream(&self, key: &Path) -> ObjectStorageResult<Option<Box<dyn ObjectSink>>> {
        match self.opening().await? {
            Some(_) => Err(Self::refused("streamed write", Some(key))),
            None => self.store.begin_stream(key).await,
        }
    }
    async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
        match self.opening().await? {
            Some(_) => Err(Self::refused("delete", Some(key))),
            None => self.store.delete(key).await,
        }
    }
    async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        match self.opening().await? {
            Some(tree) => tree.list(prefix).await,
            None => self.store.list(prefix).await,
        }
    }
    async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
        match self.opening().await? {
            Some(tree) => tree.metadata(key).await,
            None => self.store.metadata(key).await,
        }
    }
    fn backend_name(&self) -> &str {
        self.store.backend_name()
    }
}

/// A verb that reads: the retiring tree's while it is the store, the
/// standing tree's after.
macro_rules! standing_read {
    ($self:ident, $verb:ident ( $($arg:expr),* )) => {
        match $self.opening().await? {
            Some(tree) => tree.$verb($($arg),*).await,
            None => $self.store.$verb($($arg),*).await,
        }
    };
}

/// A verb that writes: refused while the opening runs, naming it; the
/// standing tree's after.
macro_rules! standing_write {
    ($self:ident, $what:expr, $key:expr, $verb:ident ( $($arg:expr),* )) => {
        match $self.opening().await? {
            Some(_) => Err(Self::refused($what, $key)),
            None => SealedObjectAccess::$verb(&$self.store, $($arg),*).await,
        }
    };
}

#[async_trait]
impl<S: LooseObjectSource + 'static> SealedObjectAccess for StandingStore<S> {
    async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        standing_read!(self, get_sealed(key))
    }
    async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
        standing_write!(self, "sealed write", Some(key), put_sealed(key, blob))
    }
    async fn delete_sealed(&self, key: &Path) -> ObjectStorageResult<()> {
        standing_write!(self, "sealed delete", Some(key), delete_sealed(key))
    }
    async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        standing_read!(self, list_sealed(prefix))
    }
    async fn migrate_blinding(&self) -> ObjectStorageResult<usize> {
        standing_write!(self, "migrating its keys", None, migrate_blinding())
    }
    async fn pack_loose(&self) -> ObjectStorageResult<Option<PackSummary>> {
        standing_write!(self, "a packing pass", None, pack_loose())
    }
    async fn compact(&self) -> ObjectStorageResult<Option<CompactSummary>> {
        standing_write!(self, "compaction", None, compact())
    }
    async fn recover_by_scan(&self) -> ObjectStorageResult<Option<ScanRecovery>> {
        standing_write!(self, "scan recovery", None, recover_by_scan())
    }
    async fn snapshot(&self, keep_full_secs: u64, record_rows: &[Vec<u8>]) -> ObjectStorageResult<Option<SnapshotSummary>> {
        standing_write!(self, "a snapshot", None, snapshot(keep_full_secs, record_rows))
    }
    async fn purge(&self, path: &Path) -> ObjectStorageResult<Option<SnapshotSummary>> {
        standing_write!(self, "purge", Some(path), purge(path))
    }
    async fn reconcile(&self) -> ObjectStorageResult<Option<ReconcileSummary>> {
        standing_write!(self, "a reconcile", None, reconcile())
    }
    async fn packs_holding(
        &self,
        kept: &(dyn for<'p> Fn(&'p str) -> bool + Send + Sync),
    ) -> ObjectStorageResult<Option<BTreeMap<crate::StorageKey, Vec<String>>>> {
        standing_read!(self, packs_holding(kept))
    }
    async fn retained_conflicts(&self) -> ObjectStorageResult<BTreeMap<String, Vec<String>>> {
        standing_read!(self, retained_conflicts())
    }
    async fn read_retained(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        standing_read!(self, read_retained(key, content_id))
    }
    async fn resolve_conflict(&self, key: &Path, keep: Option<&str>) -> ObjectStorageResult<()> {
        standing_write!(self, "resolving a conflict on", Some(key), resolve_conflict(key, keep))
    }
    async fn set_keep_versions(&self, key: &Path, on: bool) -> ObjectStorageResult<()> {
        standing_write!(self, "the keep-versions switch on", Some(key), set_keep_versions(key, on))
    }
    async fn keeps_versions(&self, key: &Path) -> ObjectStorageResult<bool> {
        standing_read!(self, keeps_versions(key))
    }
    async fn versions(&self, key: &Path) -> ObjectStorageResult<Vec<FileVersion>> {
        standing_read!(self, versions(key))
    }
    async fn logged(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        standing_read!(self, logged(key))
    }
    async fn read_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<Bytes> {
        standing_read!(self, read_version(key, content_id))
    }
    async fn restore_version(&self, key: &Path, content_id: &str) -> ObjectStorageResult<()> {
        standing_write!(self, "restore", Some(key), restore_version(key, content_id))
    }
    async fn delete_kept(&self, keys: &[&Path]) -> ObjectStorageResult<()> {
        standing_write!(self, "a delete", keys.first().copied(), delete_kept(keys))
    }
    async fn replace_kept(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        standing_write!(self, "replace", Some(key), replace_kept(key, data))
    }
    async fn put_new(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        standing_write!(self, "put", Some(key), put_new(key, data))
    }
    async fn content_id(&self, key: &Path) -> ObjectStorageResult<Option<String>> {
        standing_read!(self, content_id(key))
    }
    async fn deleted(&self) -> ObjectStorageResult<Vec<DeletedFile>> {
        standing_read!(self, deleted())
    }
    async fn put_back(&self, back: &[PutBack]) -> ObjectStorageResult<Vec<String>> {
        standing_write!(self, "a put back", None, put_back(back))
    }
    async fn rename(&self, from: &Path, to: &Path, longest: usize) -> ObjectStorageResult<()> {
        standing_write!(self, "renaming", Some(from), rename(from, to, longest))
    }
    async fn delete_for_good(&self, ids: &[String]) -> ObjectStorageResult<()> {
        standing_write!(self, "a delete for good", None, delete_for_good(ids))
    }
    async fn expire_deleted(&self, term: u64, now: u64) -> ObjectStorageResult<usize> {
        standing_write!(self, "expiry of deleted files", None, expire_deleted(term, now))
    }
    async fn remove_owed(&self) -> ObjectStorageResult<usize> {
        standing_write!(self, "removal", None, remove_owed())
    }
    async fn packs_named(&self) -> ObjectStorageResult<Option<BTreeSet<crate::StorageKey>>> {
        standing_read!(self, packs_named())
    }
    fn changes(&self) -> Option<&Changes> {
        self.store.changes()
    }
    async fn versions_cost(&self, key: &Path) -> ObjectStorageResult<u64> {
        standing_read!(self, versions_cost(key))
    }
    async fn versions_cost_total(&self) -> ObjectStorageResult<u64> {
        standing_read!(self, versions_cost_total())
    }
    async fn append_record_segment(&self, rows: &[Vec<u8>]) -> ObjectStorageResult<Option<u64>> {
        standing_write!(self, "a record segment", None, append_record_segment(rows))
    }
    async fn scan_record_segments(&self) -> ObjectStorageResult<Vec<RecordSegmentView>> {
        standing_read!(self, scan_record_segments())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::PACK_SIZE;
    use crate::power::{Cut, PowerFs};
    use crate::stopping::{Stop, StoppingFs, StoppingStore};
    use crate::{BlindedObjectStorage, EncryptedObjectStorage, MemoryObjectStorage};
    use kotton_crypto::path_blind::derive_path_blind_key;
    use kotton_crypto::derive_pack_key;

    const CEK: [u8; 32] = [0x42; 32];

    /// The namespace rule's boundary cases, read once (`kind`).
    #[test]
    fn kind_reads_each_key_by_the_one_namespace_rule() {
        let blinded = kotton_crypto::path_blind::blind_object_key(
            &derive_path_blind_key(&CEK),
            "files/notes/a.txt",
        );
        assert!(!blinded.starts_with('_') && blinded.contains('/'), "a blinded key: {blinded}");
        for (key, want) in [
            ("_superblock/7", ObjectKind::Superblock),
            ("_pack/c-1", ObjectKind::ContentPack),
            ("_pack/i-1", ObjectKind::IndexPack),
            // A pack written before the split carries no mark.
            ("_pack/0123", ObjectKind::IndexPack),
            // Nothing is read past: a leading `/` is refused where a key
            // enters (`crate::StorageKey`), so here it is just not a `_`.
            ("/_pack/i-1", ObjectKind::File),
            ("/_pack/c-1", ObjectKind::File),
            ("/_superblock/7", ObjectKind::File),
            // The `/` boundary: a prefix names its directory, not a stem.
            ("_packets", ObjectKind::Reserved),
            ("_superblocks/7", ObjectKind::Reserved),
            ("_pack", ObjectKind::Reserved),
            ("_superblock", ObjectKind::Reserved),
            ("_", ObjectKind::Reserved),
            (TOMBSTONES_KEY, ObjectKind::Reserved),
            (FLOOR_KEY, ObjectKind::Reserved),
            (blinded.as_str(), ObjectKind::File),
        ] {
            assert_eq!(kind(key), want, "{key}");
        }
        assert!(is_content_pack("_pack/c-1") && !is_content_pack("_pack/i-1"));
    }

    /// The reserved grammar for a pack id, held by [`PackId::parse`]: the two
    /// forms the store writes are admitted, and every other spelling is
    /// refused with its reason. Every admitted id reads as a pack by the
    /// namespace rule.
    #[test]
    fn a_pack_id_is_admitted_only_in_the_reserved_grammar() {
        let hex = "0123456789abcdef".repeat(2);
        for (id, content) in [(format!("_pack/{hex}"), false), (format!("_pack/c-{hex}"), true)] {
            let admitted = PackId::parse(&id).unwrap();
            assert_eq!((admitted.as_str(), admitted.is_content()), (id.as_str(), content));
            assert_eq!(kind(admitted.as_str()), if content { ObjectKind::ContentPack } else { ObjectKind::IndexPack });
        }
        let fresh = [PackWriter::<MemoryObjectStorage>::fresh_id(false), PackWriter::<MemoryObjectStorage>::fresh_id(true)];
        assert_eq!(fresh.map(|id| id.is_content()), [false, true]);
        let name = "a pack's name is not 32 lowercase hex digits, or `c-` and 32";
        for (id, why) in [
            (String::new(), "it is empty"),
            ("_pack/../x".to_string(), "a component is `.` or `..`"),
            (format!("/_pack/{hex}"), "it starts with `/`"),
            (format!("_pack//{hex}"), "a component is empty"),
            (format!("_superblock/{hex}"), "it is not under `_pack/`"),
            (format!("_packs/{hex}"), "it is not under `_pack/`"),
            ("_pack/i-1".to_string(), name),
            ("_pack/c-1".to_string(), name),
            (format!("_pack/{}", &hex[1..]), name),
            (format!("_pack/{hex}0"), name),
            (format!("_pack/{}", hex.to_uppercase()), name),
            (format!("_pack/C-{hex}"), name),
            (format!("_pack/c-c-{}", &hex[2..]), name),
            (format!("_pack/{hex}/x"), name),
            (format!("_pack/c-{}", "zz".repeat(16)), name),
        ] {
            assert_eq!(PackId::parse(&id), Err(crate::NotCanonical { key: id.clone(), why }), "{id:?}");
        }
    }

    type TestStore =
        PackedObjectStorage<BlindedObjectStorage<EncryptedObjectStorage<MemoryObjectStorage>>>;

    /// The real composition over a shared memory backing, so tests can inspect
    /// exactly what a replica would store.
    fn store_with_backing() -> (TestStore, MemoryObjectStorage) {
        let backing = MemoryObjectStorage::new();
        let enc = EncryptedObjectStorage::new(backing.clone(), CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        (
            PackedObjectStorage::new(blinded, derive_pack_key(&CEK)),
            backing,
        )
    }

    fn store() -> TestStore {
        store_with_backing().0
    }

    /// Deterministic pseudo-random content — enough entropy for the chunker to
    /// find natural boundaries.
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed;
        while out.len() < len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    // ── wrapper transparency (before any pack pass) ─────────────────────────

    #[tokio::test]
    async fn loose_operations_pass_through_unchanged() {
        let s = store();
        let key = Path::new("notes/a.md");
        s.put(key, b"hello").await.unwrap();
        assert_eq!(s.get(key).await.unwrap().as_ref(), b"hello");
        assert_eq!(s.metadata(key).await.unwrap().size, 5);
        assert_eq!(s.list(Path::new("notes")).await.unwrap().len(), 1);
        s.delete(key).await.unwrap();
        assert!(matches!(
            s.get(key).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    // ── a page of a folder ──────────────────────────────────────────────────

    /// **A page is the listing's own fold, cut**, whatever is packed, deleted since or written
    /// since. The names hold every byte that sorts before `/`, where the order of paths is not
    /// the order of names.
    #[tokio::test]
    async fn the_pages_of_a_folder_are_its_listing_whatever_is_packed() {
        let s = store();
        let segments = ["a", "a-b", "a.md", "a b", "a!", "a0", "ab", "é", "b", "b-1", "."];
        let mut state = 7u64;
        let mut pick = |of: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as usize % of
        };
        for round in 0..4 {
            for _ in 0..40 {
                let depth = 1 + pick(3);
                let path: Vec<&str> = (0..depth).map(|_| segments[pick(segments.len() - 1)]).collect();
                let path = format!("top/{}", path.join("/"));
                if pick(3) == 0 {
                    let _ = s.delete(Path::new(&path)).await;
                } else {
                    s.put(Path::new(&path), &[round]).await.unwrap();
                }
            }
            s.put(Path::new("topmost/x"), b"beside it").await.unwrap();
            for packed in [false, true] {
                if packed {
                    s.pack_loose().await.unwrap();
                    let _ = s.delete(Path::new("top/a/a")).await;
                }
                for dir in ["top", "top/a", "", "top/none"] {
                    let whole = children_of(dir, s.list(Path::new(dir)).await.unwrap());
                    let whole: Vec<_> = whole.values().map(|m| (m.key.clone(), m.is_dir, m.size)).collect();
                    for limit in [1, 3, 100] {
                        let mut paged = Vec::new();
                        loop {
                            let after = paged.last().map(|(name, _, _): &(String, bool, u64)| name.clone());
                            let page = s.list_page(Path::new(dir), after.as_deref(), limit).await.unwrap();
                            let last = page.len() < limit;
                            paged.extend(page.into_iter().map(|m| (m.key, m.is_dir, m.size)));
                            if last {
                                break;
                            }
                        }
                        assert_eq!(paged, whole, "{dir:?} in pages of {limit}, packed: {packed}");
                    }
                }
            }
        }
    }

    /// **A page past what it may open is refused with nothing opened**, by the count and by the
    /// bytes, and is answered once the folder is packed.
    #[tokio::test]
    async fn a_page_over_what_it_may_open_is_refused_until_it_is_packed() {
        let s = store();
        for name in ["a", "b", "deep/c"] {
            s.put(Path::new(&format!("top/{name}")), &[1; 100]).await.unwrap();
        }
        let all = Within { count: 3, bytes: 3 * 1024 };
        assert_eq!(s.inner.list_within(Path::new("top"), Some(all)).await.unwrap().len(), 3);
        for less in [Within { count: 2, ..all }, Within { bytes: 300, ..all }] {
            let why = s.inner.list_within(Path::new("top"), Some(less)).await.unwrap_err().to_string();
            assert!(why.contains("over the limit: ") && why.contains(&less.bytes.to_string()), "{why}");
        }

        let folder = Path::new("many");
        for n in 0..=LOOSE_IN_A_PAGE.count {
            s.put(&folder.join(n.to_string()), b"").await.unwrap();
        }
        s.list_page(folder, None, 1).await.expect_err("one file over");
        s.list_page(Path::new("top"), None, 1).await.expect("the count is the folder's own");
        s.pack_loose().await.unwrap();
        assert_eq!(s.list_page(folder, None, 1).await.unwrap()[0].key, "0");
    }

    /// A loose file is opened whole for a range of it, and a packed one is not.
    #[tokio::test]
    async fn only_a_loose_file_is_opened_whole_for_a_range() {
        let s = store();
        let key = Path::new("notes/a.md");
        assert_eq!(s.opened_whole(key).await.unwrap(), None, "there is nothing to open");
        s.put(key, b"hello").await.unwrap();
        assert_eq!(s.opened_whole(key).await.unwrap(), Some(5));
        s.pack_loose().await.unwrap();
        assert_eq!(s.opened_whole(key).await.unwrap(), None);
        assert_eq!(s.get_range(key, 1, 3).await.unwrap(), (Bytes::from_static(b"ell"), 5));
    }

    // ── the pack pass ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_pack_pass_round_trips_files_of_all_shapes() {
        let s = store();
        let big = noise(3 * 1024 * 1024, 7); // multi-chunk
        s.put(Path::new("photos/big.jpg"), &big).await.unwrap();
        s.put(Path::new("notes/tiny.md"), b"a note").await.unwrap();
        s.put(Path::new("notes/empty.md"), b"").await.unwrap();

        let summary = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(summary.files_packed, 3);
        assert_eq!(summary.loose_deleted, 3);
        assert_eq!(summary.generation, Some(1));
        assert!(summary.packs_written >= 1);

        // Loose side is empty; everything still reads.
        assert!(s.inner.list_loose().await.unwrap().is_empty());
        assert_eq!(s.get(Path::new("photos/big.jpg")).await.unwrap(), big);
        assert_eq!(
            s.get(Path::new("notes/tiny.md")).await.unwrap().as_ref(),
            b"a note"
        );
        assert_eq!(
            s.get(Path::new("notes/empty.md")).await.unwrap().as_ref(),
            b""
        );
    }

    /// After packing, a replica sees only fixed-size packs and
    /// constant-size superblocks — nothing tracks file count, size, or shape.
    #[tokio::test]
    async fn the_replica_view_is_uniform() {
        let (s, backing) = store_with_backing();
        s.put(Path::new("a/huge.bin"), &noise(2 * 1024 * 1024, 1))
            .await
            .unwrap();
        s.put(Path::new("b/one-byte.txt"), b"x").await.unwrap();
        s.pack_loose().await.unwrap();

        let mut superblock_sizes = Vec::new();
        for m in backing.list(Path::new("")).await.unwrap() {
            if matches!(kind(&m.key), ObjectKind::ContentPack | ObjectKind::IndexPack) {
                assert!(has_its_fixed_size(&m.key, m.size), "pack {} is {} bytes, not its class's fixed size", m.key, m.size);
            } else if kind(&m.key) == ObjectKind::Superblock {
                superblock_sizes.push(m.size);
            } else if m.key != FLOOR_KEY {
                // The floor record is this store's own, and no pass offers it.
                panic!("unexpected replica-visible object after packing: {}", m.key);
            }
        }
        superblock_sizes.dedup();
        assert_eq!(superblock_sizes.len(), 1, "superblock sizes must be constant");
    }

    #[tokio::test]
    async fn a_packed_store_reopens_cold() {
        let (s, backing) = store_with_backing();
        let content = noise(300 * 1024, 3);
        s.put(Path::new("docs/report.pdf"), &content).await.unwrap();
        s.pack_loose().await.unwrap();

        // A fresh instance over the same backing — cold caches, superblock load.
        let enc = EncryptedObjectStorage::new(backing, CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        let reopened = PackedObjectStorage::new(blinded, derive_pack_key(&CEK));
        assert_eq!(
            reopened.get(Path::new("docs/report.pdf")).await.unwrap(),
            content
        );
        assert_eq!(
            reopened
                .metadata(Path::new("docs/report.pdf"))
                .await
                .unwrap()
                .size,
            content.len() as u64
        );
    }

    #[tokio::test]
    async fn a_rewrite_shadows_its_packed_version_and_repacks() {
        let s = store();
        let key = Path::new("notes/plan.md");
        s.put(key, b"v1").await.unwrap();
        s.pack_loose().await.unwrap();

        s.put(key, b"v2 - rewritten").await.unwrap();
        assert_eq!(s.get(key).await.unwrap().as_ref(), b"v2 - rewritten");

        let summary = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(summary.generation, Some(2));
        assert_eq!(s.get(key).await.unwrap().as_ref(), b"v2 - rewritten");
    }

    /// Dedup: identical content already in packs is referenced, not re-stored.
    /// The second pass writes only the pack carrying the new manifest.
    #[tokio::test]
    async fn unchanged_chunks_are_reused_across_passes() {
        let s = store();
        let content = noise(2 * 1024 * 1024, 9);
        s.put(Path::new("a/original.bin"), &content).await.unwrap();
        s.pack_loose().await.unwrap();

        s.put(Path::new("b/copy.bin"), &content).await.unwrap();
        let summary = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(
            summary.packs_written, 1,
            "identical content must dedup to just the manifest-bearing pack"
        );

        let (_, manifest) = s.manifest().await.unwrap().unwrap();
        assert_eq!(
            manifest.files["a/original.bin"].chunks, manifest.files["b/copy.bin"].chunks,
            "both files must reference the same chunks"
        );
        assert_eq!(s.get(Path::new("b/copy.bin")).await.unwrap(), content);
    }

    // ── deletes ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn deleting_a_packed_file_tombstones_then_applies() {
        let s = store();
        s.put(Path::new("old/gone.txt"), b"bye").await.unwrap();
        s.put(Path::new("keep/stay.txt"), b"hi").await.unwrap();
        s.pack_loose().await.unwrap();

        s.delete(Path::new("old/gone.txt")).await.unwrap();
        assert!(matches!(
            s.get(Path::new("old/gone.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
        assert!(matches!(
            s.metadata(Path::new("old/gone.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
        let listed: Vec<String> = s
            .list(Path::new(""))
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert!(!listed.contains(&"old/gone.txt".to_string()));

        // The next pass folds the delete into the manifest and clears the set.
        s.pack_loose().await.unwrap();
        assert!(matches!(
            s.get(Path::new("old/gone.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
        assert_eq!(s.get(Path::new("keep/stay.txt")).await.unwrap().as_ref(), b"hi");
        let (_, manifest) = s.manifest().await.unwrap().unwrap();
        assert!(!manifest.files.contains_key("old/gone.txt"));
        assert!(s.load_tombstones().await.unwrap().deleted.is_empty());
    }

    #[tokio::test]
    async fn delete_then_rewrite_resurrects() {
        let s = store();
        let key = Path::new("notes/phoenix.md");
        s.put(key, b"first life").await.unwrap();
        s.pack_loose().await.unwrap();

        s.delete(key).await.unwrap();
        s.put(key, b"second life").await.unwrap();
        assert_eq!(s.get(key).await.unwrap().as_ref(), b"second life");

        // The pass must keep the resurrected file, not apply the stale tombstone.
        s.pack_loose().await.unwrap();
        assert_eq!(s.get(key).await.unwrap().as_ref(), b"second life");
    }

    #[tokio::test]
    async fn deleting_a_missing_file_is_not_found() {
        let s = store();
        assert!(matches!(
            s.delete(Path::new("never/existed")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    type StoppingStack =
        PackedObjectStorage<BlindedObjectStorage<EncryptedObjectStorage<StoppingStore>>>;

    /// The real composition over a backing a test can stop partway through a
    /// call ([`crate::stopping`]).
    fn stopping_store() -> (StoppingStack, Stop) {
        let backing = StoppingStore::default();
        let stop = backing.stop.clone();
        (stopping_over(backing), stop)
    }

    /// The same composition over `backing`, as a start opens it.
    fn stopping_over(backing: StoppingStore) -> StoppingStack {
        let enc = EncryptedObjectStorage::new(backing, CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        PackedObjectStorage::new(blinded, derive_pack_key(&CEK))
    }

    /// A fresh store holding everything `from` offers for replication, which
    /// its floor record is not.
    async fn replica_of<S: SealedObjectAccess + ?Sized>(from: &S) -> TestStore {
        let to = store();
        for m in from.list_sealed(Path::new("")).await.unwrap() {
            if m.is_dir || m.key == FLOOR_KEY {
                continue;
            }
            let blob = from.get_sealed(Path::new(&m.key)).await.unwrap();
            to.put_sealed(Path::new(&m.key), &blob).await.unwrap();
        }
        to
    }

    /// A device at its own state, whose backing can be held, and another that
    /// has all of that and a packed file `theirs.md` of its own since.
    async fn behind_another_device() -> (StoppingStack, Stop, TestStore) {
        let (s, stop) = stopping_store();
        let s = s.with_log("did:kel:zA", K_LOG);
        for n in 0..3 {
            s.put(Path::new("mine.md"), &[n]).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        let other = replica_of(&s).await;
        for n in 0..3 {
            other.put(Path::new("theirs.md"), &[n]).await.unwrap();
            other.pack_loose().await.unwrap();
        }
        (s, stop, other)
    }

    /// Give `to` every pack and superblock of `from`'s, as a pass does.
    async fn lands_on(from: &TestStore, to: &StoppingStack) {
        for prefix in [PACK_PREFIX, SUPERBLOCK_PREFIX] {
            for m in from.list_sealed(Path::new(prefix)).await.unwrap() {
                let blob = from.get_sealed(Path::new(&m.key)).await.unwrap();
                to.put_sealed(Path::new(&m.key), &blob).await.unwrap();
            }
        }
    }

    /// **What another device wrote is read once it has landed, whatever this
    /// one was reading as it did.** A first read has listed the superblocks and
    /// waits on the one that was the latest; the other device's land; the read
    /// goes on. Every read after answers what landed.
    #[tokio::test]
    async fn a_read_under_way_as_a_superblock_lands_hides_nothing_from_the_next() {
        let (s, stop, other) = behind_another_device().await;
        // Nothing is held, as at a start, or once another superblock landed.
        s.invalidate_manifest_cache();
        stop.hold_read_after(0);
        let (before, ()) = tokio::join!(s.metadata(Path::new("mine.md")), async {
            stop.held().await;
            lands_on(&other, &s).await;
            stop.release();
        });
        before.unwrap();
        assert_eq!(s.get(Path::new("theirs.md")).await.unwrap().as_ref(), [2]);
    }

    /// The same where what is under way is a commit: one that has written its
    /// superblock, and is held as it retires an older one, does not take the
    /// store back to its own state once another device's has landed.
    #[tokio::test]
    async fn a_commit_under_way_as_a_superblock_lands_hides_nothing_from_the_next_read() {
        let (s, stop, other) = behind_another_device().await;
        s.metadata(Path::new("mine.md")).await.unwrap();
        // Its pack, the floor record and its superblock go through, and what it
        // retires waits.
        stop.hold_after(3);
        let (kept, ()) = tokio::join!(s.set_keep_versions(Path::new("mine.md"), true), async {
            stop.held().await;
            lands_on(&other, &s).await;
            stop.release();
        });
        kept.unwrap();
        assert_eq!(s.get(Path::new("theirs.md")).await.unwrap().as_ref(), [2]);
    }

    /// The same where what commits while a read is under way is this device.
    #[tokio::test]
    async fn a_read_under_way_as_this_store_commits_hides_nothing_from_the_next() {
        let (s, stop, _) = behind_another_device().await;
        s.put(Path::new("new.md"), b"new").await.unwrap();
        s.invalidate_manifest_cache();
        stop.hold_read_after(0);
        let (before, ()) = tokio::join!(s.metadata(Path::new("mine.md")), async {
            stop.held().await;
            s.pack_loose().await.unwrap();
            stop.release();
        });
        before.unwrap();
        assert_eq!(s.get(Path::new("new.md")).await.unwrap().as_ref(), b"new");
    }

    /// What a reader of `key` is answered: its bytes, its size as stat'd, and
    /// its size as listed; `None` where it is absent.
    async fn as_read(s: &dyn ObjectStorage, key: &str) -> (Option<Vec<u8>>, Option<u64>, Option<u64>) {
        let bytes = match s.get(Path::new(key)).await {
            Ok(b) => Some(b.to_vec()),
            Err(ObjectStorageError::NotFound(_)) => None,
            Err(e) => panic!("reading {key}: {e}"),
        };
        let size = match s.metadata(Path::new(key)).await {
            Ok(m) => Some(m.size),
            Err(ObjectStorageError::NotFound(_)) => None,
            Err(e) => panic!("stat'ing {key}: {e}"),
        };
        let listed = s
            .list(Path::new(""))
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.key == key)
            .map(|m| m.size);
        (bytes, size, listed)
    }

    /// A delete stopped between its two writes — the tombstone, then the loose
    /// copy — leaves the file whole: its latest write is what the store, its
    /// listing and everything it offers for replication answer, never the
    /// earlier packed version. Asked again, the delete finishes, and the file
    /// is deleted wherever it is read, listed or replicated.
    #[tokio::test]
    async fn a_delete_stopped_between_its_two_writes_leaves_the_file_deleted_or_whole() {
        let (s, stop) = stopping_store();
        let key = "notes/plan.md";
        let latest: &[u8] = b"v2, the latest write";
        s.put(Path::new(key), b"v1, packed").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new(key), latest).await.unwrap();

        stop.after(1);
        let stopped = s.delete(Path::new(key)).await;
        stop.resume();

        let whole = (Some(latest.to_vec()), Some(latest.len() as u64), Some(latest.len() as u64));
        assert_eq!(as_read(&s, key).await, whole, "the store, after a delete stopped partway");
        assert_eq!(
            as_read(&replica_of(&s).await, key).await,
            whole,
            "a replica of what the store offers, after a delete stopped partway"
        );
        assert!(stopped.is_err(), "the delete was not stopped: {stopped:?}");

        s.delete(Path::new(key)).await.unwrap();
        let deleted = (None, None, None);
        assert_eq!(as_read(&s, key).await, deleted, "the store, once the delete finished");
        let offered: Vec<String> = s
            .list_sealed(Path::new(""))
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .filter(|k| kind(k) == ObjectKind::File)
            .collect();
        assert!(offered.is_empty(), "a file is offered for replication after its delete: {offered:?}");
        assert_eq!(
            as_read(&replica_of(&s).await, key).await,
            deleted,
            "a replica of what the store offers, once the delete finished"
        );

        s.pack_loose().await.unwrap();
        assert_eq!(as_read(&s, key).await, deleted, "the store, after the next pack pass");
    }

    /// What the store holds before a packing pass that has a tombstone to
    /// apply and one a loose write superseded: each path with what a reader is
    /// owed, `None` where it is deleted.
    async fn before_a_pass(s: &StoppingStack) -> Vec<(&'static str, Option<&'static [u8]>)> {
        let put = |k: &'static str, v: &'static [u8]| async move {
            s.put(Path::new(k), v).await.unwrap();
        };
        put("kept/packed.md", b"packed, untouched").await;
        put("kept/rewritten.md", b"packed, then rewritten").await;
        put("gone/deleted.md", b"packed, then deleted").await;
        put("kept/recreated.md", b"packed, deleted, then written again").await;
        s.pack_loose().await.unwrap();
        put("kept/rewritten.md", b"the rewrite").await;
        s.delete(Path::new("gone/deleted.md")).await.unwrap();
        s.delete(Path::new("kept/recreated.md")).await.unwrap();
        put("kept/recreated.md", b"written after its delete").await;
        put("kept/loose.md", b"loose only").await;
        vec![
            ("kept/packed.md", Some(b"packed, untouched")),
            ("kept/rewritten.md", Some(b"the rewrite")),
            ("gone/deleted.md", None),
            ("kept/recreated.md", Some(b"written after its delete")),
            ("kept/loose.md", Some(b"loose only")),
        ]
    }

    async fn reads_as(s: &dyn ObjectStorage, owed: &[(&str, Option<&[u8]>)], when: &str) {
        for (key, bytes) in owed {
            let expect = match bytes {
                Some(b) => (Some(b.to_vec()), Some(b.len() as u64), Some(b.len() as u64)),
                None => (None, None, None),
            };
            assert_eq!(as_read(s, key).await, expect, "{key}, {when}");
        }
    }

    /// A packing pass stopped between any two of its writes leaves every write
    /// the store acknowledged read as it was written, and every delete
    /// deleted — the commit's tombstones are recorded before any loose
    /// original goes — and so does the next pass, run in full.
    #[tokio::test]
    async fn a_pack_pass_stopped_between_any_two_writes_reads_every_acknowledged_write() {
        let mut stops = 0;
        for writes in 0.. {
            let (s, stop) = stopping_store();
            let owed = before_a_pass(&s).await;

            stop.after(writes);
            let pass = s.pack_loose().await;
            stop.resume();
            reads_as(&s, &owed, &format!("after a pass stopped after {writes} writes")).await;

            s.pack_loose().await.unwrap();
            reads_as(&s, &owed, &format!("after the next pass, {writes} writes")).await;

            if pass.is_ok() {
                break;
            }
            stops += 1;
        }
        assert!(stops > 4, "the pass was stopped at only {stops} points");
    }

    /// The paths a delete lands on while a pass runs: a packed file, a loose
    /// file the pass is packing, a packed file whose loose rewrite it is
    /// packing, and a file written again after a delete the pass read.
    const DELETED_DURING_A_PASS: [&str; 4] =
        ["gone/packed.md", "gone/loose.md", "gone/rewritten.md", "gone/twice.md"];

    /// A store ready for a pass that deletes will land in, and what a reader
    /// is owed once they have.
    async fn before_deletes_in_a_pass(s: &StoppingStack) -> Vec<(&'static str, Option<&'static [u8]>)> {
        let put = |k: &'static str, v: &'static [u8]| async move {
            s.put(Path::new(k), v).await.unwrap();
        };
        put("gone/packed.md", b"packed").await;
        put("gone/rewritten.md", b"packed, then rewritten").await;
        put("gone/before.md", b"deleted before the pass").await;
        put("gone/twice.md", b"packed, then deleted").await;
        put("kept/packed.md", b"packed, kept").await;
        s.pack_loose().await.unwrap();
        s.delete(Path::new("gone/twice.md")).await.unwrap();
        put("gone/twice.md", b"written again, then deleted again").await;
        put("gone/rewritten.md", b"the rewrite").await;
        put("gone/loose.md", b"loose only").await;
        put("kept/loose.md", b"loose, kept").await;
        s.delete(Path::new("gone/before.md")).await.unwrap();
        vec![
            ("gone/packed.md", None),
            ("gone/loose.md", None),
            ("gone/rewritten.md", None),
            ("gone/before.md", None),
            ("gone/twice.md", None),
            ("kept/packed.md", Some(b"packed, kept")),
            ("kept/loose.md", Some(b"loose, kept")),
        ]
    }

    /// Run a pass with a hold armed on `stop`, and land the deletes at the
    /// hold. Whether the pass reached it; a pass that finishes first lands
    /// none, and the hold is disarmed.
    async fn a_pass_with_deletes_at_the_hold(s: &StoppingStack, stop: &Stop) -> bool {
        let deletes = async {
            for key in DELETED_DURING_A_PASS {
                s.delete(Path::new(key)).await.unwrap();
            }
        };
        // Held inside its read or save of the set, the pass holds the
        // tombstone lock, and the deletes wait for it.
        a_pass_with_writes_at_the_hold(stop, s.pack_loose(), deletes, || s.tombstone_lock.try_lock().is_ok())
            .await
    }

    /// Run `pass` with a hold armed on `stop`, and land `writes` at the hold:
    /// at once where `may_land_now` says nothing the pass holds stands in
    /// their way, and otherwise alongside the pass once it lets go. Whether
    /// the pass reached the hold; a pass that finishes first lands none, and
    /// the hold is disarmed.
    async fn a_pass_with_writes_at_the_hold<T>(
        stop: &Stop,
        pass: impl std::future::Future<Output = ObjectStorageResult<T>>,
        writes: impl std::future::Future<Output = ()>,
        may_land_now: impl Fn() -> bool,
    ) -> bool {
        tokio::pin!(pass);
        let reached = tokio::select! {
            biased;
            done = &mut pass => {
                done.unwrap();
                false
            }
            () = stop.held() => true,
        };
        if !reached {
            stop.unhold();
            return false;
        }
        if may_land_now() {
            writes.await;
            stop.release();
            pass.await.unwrap();
        } else {
            stop.release();
            let (done, ()) = tokio::join!(pass, writes);
            done.unwrap();
        }
        true
    }

    /// A delete that lands while a packing pass runs, at any one of the pass's
    /// writes — before its commit, at its save of the tombstone set, while it
    /// retires loose originals or old superblocks — still holds after the pass
    /// and after the next one ([`DELETED_DURING_A_PASS`]).
    #[tokio::test]
    async fn a_delete_during_a_pack_pass_still_holds_after_it() {
        let mut held = 0;
        for writes in 0.. {
            let (s, stop) = stopping_store();
            let owed = before_deletes_in_a_pass(&s).await;
            stop.hold_after(writes);
            if !a_pass_with_deletes_at_the_hold(&s, &stop).await {
                break;
            }
            held += 1;
            reads_as(&s, &owed, &format!("after deletes held at write {writes} of the pass")).await;
            s.pack_loose().await.unwrap();
            reads_as(&s, &owed, &format!("after the next pass, write {writes}")).await;
        }
        assert!(held > 4, "the pass was held at only {held} writes");
    }

    /// A delete that lands while a packing pass reads — including between its
    /// listing of loose files and its read of one of them — leaves the pass to
    /// finish and still holds after it and after the next one.
    #[tokio::test]
    async fn a_delete_before_a_pack_pass_reads_the_file_still_holds_after_it() {
        let mut held = 0;
        for reads in 0.. {
            let (s, stop) = stopping_store();
            let owed = before_deletes_in_a_pass(&s).await;
            stop.hold_read_after(reads);
            if !a_pass_with_deletes_at_the_hold(&s, &stop).await {
                break;
            }
            held += 1;
            reads_as(&s, &owed, &format!("after deletes held at read {reads} of the pass")).await;
            s.pack_loose().await.unwrap();
            reads_as(&s, &owed, &format!("after the next pass, read {reads}")).await;
        }
        assert!(held > 2, "the pass was held at only {held} reads");
    }

    /// What a put lands while a pass runs, on a path the pass is packing: a
    /// loose file, a packed file whose loose rewrite it is packing, and a file
    /// written again after a delete the pass read.
    const PUT_DURING_A_PASS: [(&str, &[u8]); 3] = [
        ("put/loose.md", b"put while the pass packed the loose file"),
        ("put/rewritten.md", b"put while the pass packed the rewrite"),
        ("put/recreated.md", b"put while the pass packed the file written after its delete"),
    ];

    /// A loose file the pass is packing that a put and then a delete land on,
    /// and one that a delete and then a put land on.
    const PUT_THEN_DELETED: &str = "gone/put-then-deleted.md";
    const DELETED_THEN_PUT: (&str, &[u8]) = ("put/deleted-then-put.md", b"put after its delete, while the pass packed it");

    /// A store ready for a pass that puts will land in, and what a reader is
    /// owed once they have.
    async fn before_puts_in_a_pass(s: &StoppingStack) -> Vec<(&'static str, Option<&'static [u8]>)> {
        let put = |k: &'static str, v: &'static [u8]| async move {
            s.put(Path::new(k), v).await.unwrap();
        };
        put("put/rewritten.md", b"packed").await;
        put("put/recreated.md", b"packed, then deleted").await;
        put("kept/packed.md", b"packed, kept").await;
        s.pack_loose().await.unwrap();
        put("put/rewritten.md", b"the rewrite").await;
        s.delete(Path::new("put/recreated.md")).await.unwrap();
        put("put/recreated.md", b"written after its delete").await;
        put("put/loose.md", b"loose, before the put").await;
        put(PUT_THEN_DELETED, b"loose, before the put and the delete").await;
        put(DELETED_THEN_PUT.0, b"loose, before the delete and the put").await;
        put("kept/loose.md", b"loose, kept").await;
        let mut owed: Vec<(&'static str, Option<&'static [u8]>)> =
            PUT_DURING_A_PASS.iter().map(|(k, v)| (*k, Some(*v))).collect();
        owed.push((PUT_THEN_DELETED, None));
        owed.push((DELETED_THEN_PUT.0, Some(DELETED_THEN_PUT.1)));
        owed.push(("kept/packed.md", Some(b"packed, kept")));
        owed.push(("kept/loose.md", Some(b"loose, kept")));
        owed
    }

    async fn a_pass_with_puts_at_the_hold(s: &StoppingStack, stop: &Stop) -> bool {
        let puts = async {
            for (key, bytes) in PUT_DURING_A_PASS {
                s.put(Path::new(key), bytes).await.unwrap();
            }
            s.put(Path::new(PUT_THEN_DELETED), b"put, then deleted").await.unwrap();
            s.delete(Path::new(PUT_THEN_DELETED)).await.unwrap();
            s.delete(Path::new(DELETED_THEN_PUT.0)).await.unwrap();
            s.put(Path::new(DELETED_THEN_PUT.0), DELETED_THEN_PUT.1).await.unwrap();
        };
        // Held while it lists or removes a loose original, the pass holds the
        // loose lock alone, and the puts wait for it; held inside its read or
        // save of the tombstone set, it holds that lock, and the deletes wait.
        a_pass_with_writes_at_the_hold(stop, s.pack_loose(), puts, || {
            s.loose_lock.try_read().is_ok() && s.tombstone_lock.try_lock().is_ok()
        })
        .await
    }

    /// A put that lands while a packing pass runs, at any one of the pass's
    /// writes or reads, on a path the pass is packing, is what the store reads
    /// after the pass and after the next one ([`PUT_DURING_A_PASS`]). A put and
    /// then a delete on such a path leave it deleted, and a delete and then a
    /// put leave the put.
    #[tokio::test]
    async fn a_put_during_a_pack_pass_is_what_the_store_reads_after_it() {
        for reads in [false, true] {
            let mut held = 0;
            for n in 0.. {
                let (s, stop) = stopping_store();
                let owed = before_puts_in_a_pass(&s).await;
                if reads {
                    stop.hold_read_after(n);
                } else {
                    stop.hold_after(n);
                }
                if !a_pass_with_puts_at_the_hold(&s, &stop).await {
                    break;
                }
                held += 1;
                let at = format!("{} {n} of the pass", if reads { "read" } else { "write" });
                reads_as(&s, &owed, &format!("after puts held at {at}")).await;
                s.pack_loose().await.unwrap();
                reads_as(&s, &owed, &format!("after the next pass, {at}")).await;
            }
            assert!(held > 2, "the pass was held at only {held} (reads: {reads})");
        }
    }

    /// A put that begins while a packing pass lists what it packs lands after
    /// the listing, so the pass leaves it: held at its write until the pass
    /// has read the file the put replaces, it is still what the store reads
    /// after the pass and after the next one.
    #[tokio::test]
    async fn a_put_begun_while_a_pack_pass_lists_is_what_the_store_reads_after_it() {
        let (s, stop) = stopping_store();
        before_puts_in_a_pass(&s).await;
        let (key, bytes) = PUT_DURING_A_PASS[0];

        // The pass, held inside its listing.
        stop.hold_list();
        let pass = s.pack_loose();
        tokio::pin!(pass);
        tokio::select! {
            biased;
            done = &mut pass => panic!("the pass finished without listing: {done:?}"),
            () = stop.held_list() => {}
        }

        // The put begins, and is held at its write if it gets that far.
        stop.hold_put();
        let put = s.put(Path::new(key), bytes);
        tokio::pin!(put);
        let put_held = tokio::select! {
            biased;
            done = &mut put => panic!("the put went through its hold: {done:?}"),
            () = stop.held_put() => true,
            () = async {
                for _ in 0..16 {
                    tokio::task::yield_now().await;
                }
            } => false,
        };

        // The pass lists, saves its count, reads the file, and is held at its
        // first pack.
        if !put_held {
            // The save of the count is a put too, and is not the one to hold.
            stop.unhold();
        }
        stop.hold_after(1);
        stop.release_list();
        tokio::select! {
            biased;
            done = &mut pass => panic!("the pass finished without writing: {done:?}"),
            () = stop.held() => {}
        }

        // The put writes, then the pass finishes.
        if !put_held {
            stop.hold_put();
            tokio::select! {
                biased;
                done = &mut put => panic!("the put went through its hold: {done:?}"),
                () = stop.held_put() => {}
            }
        }
        stop.release_put();
        put.await.unwrap();
        stop.release();
        pass.await.unwrap();

        let owed: Vec<(&str, Option<&[u8]>)> = vec![(key, Some(bytes)), ("kept/loose.md", Some(b"loose, kept"))];
        reads_as(&s, &owed, "after a put begun while the pass listed").await;
        s.pack_loose().await.unwrap();
        reads_as(&s, &owed, "after the next pass").await;
    }

    // ── one commit at a time ────────────────────────────────────────────────

    /// A commit built on a generation another commit has since moved past is
    /// refused, and commits nothing; asked again, it builds on the current
    /// generation and commits.
    #[tokio::test]
    async fn a_commit_built_on_a_generation_no_longer_current_is_refused() {
        let s = store().with_log(WRITER, K_LOG);
        s.put(Path::new("a.md"), b"a").await.unwrap();
        s.pack_loose().await.unwrap();
        let (generation, _) = s.manifest().await.unwrap().unwrap();

        // Another writer to the shelf commits; this store's cache has not
        // seen it.
        commit_edited_manifest(&s, generation + 1, |_| {}).await;

        let refused = s.set_keep_versions(Path::new("a.md"), true).await;
        assert!(
            matches!(&refused, Err(ObjectStorageError::BackendError(e)) if e.contains("not committed")),
            "a commit on a moved base went through: {refused:?}"
        );
        assert!(
            superblocks_of(&s, generation + 1).await.len() == 1 && superblocks_of(&s, generation + 2).await.is_empty(),
            "the refused commit wrote a superblock"
        );

        s.set_keep_versions(Path::new("a.md"), true).await.unwrap();
        assert_eq!(superblocks_of(&s, generation + 2).await.len(), 1);
        assert_eq!(s.get(Path::new("a.md")).await.unwrap().as_ref(), b"a");
    }

    /// Stream `bytes` to `key` and commit.
    async fn streamed(s: &StoppingStack, key: &str, bytes: &[u8]) {
        let mut sink = s.begin_stream(Path::new(key)).await.unwrap().unwrap();
        sink.push(bytes).await.unwrap();
        sink.commit().await.unwrap();
    }

    /// The path a put or a delete lands on while a streamed write to it
    /// commits: written loose only, or packed, deleted and written again loose,
    /// so that the stream's commit clears a tombstone and removes a loose copy
    /// as well as committing.
    const LANDS_DURING_A_STREAM: &str = "stream/landed.md";
    const PUT_DURING_A_STREAM: &[u8] = b"put while the stream committed";
    const STREAMED: &[u8] = b"the streamed write";

    /// A put or a delete that lands while a streamed write to its path
    /// commits, at any one of the commit's writes, is what the store reads
    /// after the stream commits and after the next pass: the stream retires
    /// only the loose copy and the tombstone it superseded.
    #[tokio::test]
    async fn a_put_or_a_delete_during_a_streamed_write_s_commit_is_what_the_store_reads_after_it() {
        let key = LANDS_DURING_A_STREAM;
        for (put, tombstoned) in [(true, true), (false, true), (true, false), (false, false)] {
            let mut held = 0;
            for writes in 0.. {
                let (s, stop) = stopping_store();
                s.put(Path::new("kept/packed.md"), b"packed, kept").await.unwrap();
                if tombstoned {
                    s.put(Path::new(key), b"packed").await.unwrap();
                    s.pack_loose().await.unwrap();
                    s.delete(Path::new(key)).await.unwrap();
                } else {
                    s.pack_loose().await.unwrap();
                }
                s.put(Path::new(key), b"written loose before the stream").await.unwrap();

                let mut sink = s.begin_stream(Path::new(key)).await.unwrap().unwrap();
                sink.push(STREAMED).await.unwrap();
                stop.hold_after(writes);
                let lands = async {
                    if put {
                        s.put(Path::new(key), PUT_DURING_A_STREAM).await.unwrap();
                    } else {
                        s.delete(Path::new(key)).await.unwrap();
                    }
                };
                // Held while it removes the loose copy, the stream holds the
                // loose lock alone, and a put waits for it; held while it
                // clears the tombstone, it holds the tombstone lock, and a
                // delete waits for it.
                let may_land_now = || s.loose_lock.try_read().is_ok() && s.tombstone_lock.try_lock().is_ok();
                if !a_pass_with_writes_at_the_hold(&stop, sink.commit(), lands, may_land_now).await {
                    break;
                }
                held += 1;
                let landed = if put { Some(PUT_DURING_A_STREAM) } else { None };
                let owed: Vec<(&str, Option<&[u8]>)> = vec![(key, landed), ("kept/packed.md", Some(b"packed, kept"))];
                let at = format!(
                    "{} held at write {writes} of the stream's commit{}",
                    if put { "a put" } else { "a delete" },
                    if tombstoned { ", over a tombstone" } else { "" },
                );
                reads_as(&s, &owed, &format!("after {at}")).await;
                s.pack_loose().await.unwrap();
                reads_as(&s, &owed, &format!("after the next pass, {at}")).await;
            }
            assert!(held > 3, "the stream's commit was held at only {held} writes (put: {put}, tombstoned: {tombstoned})");
        }
    }

    /// A verb that deletes, puts back or replaces a person's file.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Verb {
        Delete,
        PutBack,
        Replace,
    }

    /// A put that lands on a file while it is deleted, put back or replaced,
    /// at any one of the verb's writes or reads, is lost by none of them. It is
    /// what the store reads after the verb and after the next pass, unless a
    /// delete or a replace had not yet read its path: then it is what that verb
    /// deleted, and is kept. What was there before is kept too, except where it
    /// was put back and the put is the write made after. A put waits for no
    /// commit of a put back.
    #[tokio::test]
    async fn a_put_during_a_delete_a_put_back_or_a_replace_is_not_lost() {
        const FIRST: &[u8] = b"first";
        const PUT: &[u8] = b"put while the verb ran";
        const NEW: &[u8] = b"what replaces it";
        let path = Path::new(TRIP);
        for verb in [Verb::Delete, Verb::PutBack, Verb::Replace] {
            for (loose, reads) in [(false, false), (false, true), (true, false), (true, true)] {
                let mut held = 0;
                for n in 0.. {
                    let (s, stop) = stopping_store();
                    s.put(path, FIRST).await.unwrap();
                    if !loose {
                        s.pack_loose().await.unwrap();
                    }
                    let mut back = Vec::new();
                    if verb == Verb::PutBack {
                        s.delete_kept(&[path]).await.unwrap();
                        back.push(at_its_place(&s.deleted().await.unwrap()[0].id));
                    }
                    if reads {
                        stop.hold_read_after(n);
                    } else {
                        stop.hold_after(n);
                    }
                    let run = async {
                        match verb {
                            Verb::Delete => s.delete_kept(&[path]).await,
                            Verb::PutBack => s.put_back(&back).await.map(drop),
                            Verb::Replace => s.replace_kept(path, NEW).await,
                        }
                    };
                    let put = async { s.put(path, PUT).await.unwrap() };
                    let may_land_now = || {
                        let may = s.loose_lock.try_read().is_ok();
                        assert!(may || verb != Verb::PutBack, "a put waits for a put back's commit");
                        may
                    };
                    if !a_pass_with_writes_at_the_hold(&stop, run, put, may_land_now).await {
                        break;
                    }
                    held += 1;
                    for after in ["the verb", "the next pass"] {
                        let when = format!(
                            "{verb:?}, a put held at {} {n}, loose: {loose}, after {after}",
                            if reads { "read" } else { "write" }
                        );
                        let shown = match s.get(path).await {
                            Ok(bytes) => Some(bytes.to_vec()),
                            Err(ObjectStorageError::NotFound(_)) => None,
                            Err(e) => panic!("{when}: {e}"),
                        };
                        let base = s.base().await.unwrap().2;
                        let kept: Vec<String> =
                            base.deleted.get(TRIP).into_iter().flatten().map(|d| d.entry.content_id()).collect();
                        if shown.as_deref() != Some(PUT) {
                            let left = (verb == Verb::Replace).then(|| NEW.to_vec());
                            assert!(verb != Verb::PutBack && shown == left, "{when}: the store reads {shown:?}");
                            assert!(kept.contains(&content_id_of(PUT)), "{when}: the put is lost");
                        }
                        // A put over a copy still loose may replace it before
                        // the verb has read it, as any put does.
                        if verb != Verb::PutBack && !loose {
                            assert!(kept.contains(&content_id_of(FIRST)), "{when}: what was there is lost");
                        }
                        s.pack_loose().await.unwrap();
                    }
                }
                assert!(held > 1, "{verb:?} was held at only {held} (loose: {loose}, reads: {reads})");
            }
        }
    }

    /// **A put or a delete that lands while a write over one content commits,
    /// at any one of its writes or reads, is what the store reads after**: the
    /// write lands before it or not at all. What it replaced is kept where it
    /// landed, and nothing is kept where it did not.
    #[tokio::test]
    async fn a_put_or_a_delete_during_a_write_over_one_content_is_not_lost() {
        const FIRST: &[u8] = b"first";
        const PUT: &[u8] = b"put while it was committed";
        let path = Path::new(TRIP);
        for (loose, reads, put) in [
            (false, false, true),
            (false, true, true),
            (true, false, true),
            (true, true, true),
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, false),
        ] {
            let mut outcomes = BTreeSet::new();
            for n in 0.. {
                let (s, stop) = stopping_store();
                s.put(path, FIRST).await.unwrap();
                if !loose {
                    s.pack_loose().await.unwrap();
                }
                let mut sink = s.begin_stream(path).await.unwrap().unwrap();
                sink.push(b"saved").await.unwrap();
                if reads {
                    stop.hold_read_after(n);
                } else {
                    stop.hold_after(n);
                }
                let landed = std::cell::Cell::new(None);
                let run = async {
                    match sink.commit_over(&content_id_of(FIRST), true).await {
                        Ok(written) => {
                            assert_eq!(written, content_id_of(b"saved"));
                            landed.set(Some(true));
                        }
                        Err(ObjectStorageError::NotTheContent(at)) => {
                            assert_eq!(at, TRIP);
                            landed.set(Some(false));
                        }
                        Err(e) => return Err(e),
                    }
                    Ok(())
                };
                let lands = async {
                    if put {
                        s.put(path, PUT).await.unwrap();
                    } else {
                        s.delete(path).await.unwrap();
                    }
                };
                let may_land_now = || s.loose_lock.try_read().is_ok() && s.tombstone_lock.try_lock().is_ok();
                if !a_pass_with_writes_at_the_hold(&stop, run, lands, may_land_now).await {
                    break;
                }
                let landed = landed.get().unwrap();
                outcomes.insert(landed);
                for after in ["the write", "the next pass"] {
                    let when = format!("held at {n}, loose: {loose}, reads: {reads}, put: {put}, landed: {landed}, after {after}");
                    reads_as(&s, &[(TRIP, put.then_some(PUT))], &when).await;
                    let base = s.base().await.unwrap().2;
                    let kept: Vec<String> =
                        base.deleted.get(TRIP).into_iter().flatten().map(|d| d.entry.content_id()).collect();
                    let owed = if landed { vec![content_id_of(FIRST)] } else { Vec::new() };
                    assert_eq!(kept, owed, "{when}");
                    s.pack_loose().await.unwrap();
                }
            }
            assert_eq!(outcomes.len(), 2, "it was not both landed over and refused (loose: {loose}, reads: {reads}, put: {put})");
        }
    }

    /// A write over one content that begins to commit in the middle of a
    /// delete of its file waits for the delete, and is then refused.
    #[tokio::test]
    async fn a_write_over_one_content_waits_for_a_delete_under_way() {
        let (s, stop) = stopping_store();
        let path = Path::new(TRIP);
        s.put(path, b"first").await.unwrap();
        s.pack_loose().await.unwrap();
        let mut sink = s.begin_stream(path).await.unwrap().unwrap();
        sink.push(b"saved").await.unwrap();
        stop.hold_after(0);
        let first = content_id_of(b"first");
        let (deleted, written) = tokio::join!(s.delete(path), async {
            stop.held().await;
            let commit = sink.commit_over(&first, true);
            tokio::pin!(commit);
            let early = tokio::time::timeout(std::time::Duration::from_millis(100), &mut commit).await;
            assert!(early.is_err(), "it did not wait for the delete: {early:?}");
            stop.release();
            commit.await
        });
        deleted.unwrap();
        assert!(matches!(written, Err(ObjectStorageError::NotTheContent(_))), "{written:?}");
        reads_as(&s, &[(TRIP, None)], "deleted").await;
    }

    /// Whether nothing the pass may hold at a hold stands in the way of a
    /// streamed write's commit.
    fn a_stream_may_commit_now(s: &StoppingStack) -> bool {
        s.loose_lock.try_write().is_ok() && s.tombstone_lock.try_lock().is_ok() && s.commit_lock.try_lock().is_ok()
    }

    /// Paths a streamed write commits on while a pass runs: a loose file the
    /// pass is packing, and a packed file whose loose rewrite it is packing.
    const STREAMED_DURING_A_PASS: [(&str, &[u8]); 2] = [
        ("stream/loose.md", b"streamed while the pass packed the loose file"),
        ("stream/rewritten.md", b"streamed while the pass packed the rewrite"),
    ];

    /// A store ready for a pass that streamed writes will commit in, and what
    /// the pass alone owes a reader.
    async fn before_streams_in_a_pass(s: &StoppingStack) -> Vec<(&'static str, Option<&'static [u8]>)> {
        let put = |k: &'static str, v: &'static [u8]| async move {
            s.put(Path::new(k), v).await.unwrap();
        };
        put("stream/rewritten.md", b"packed").await;
        put("stream/tombstoned.md", b"packed, then deleted").await;
        put("kept/packed.md", b"packed, kept").await;
        put("gone/packed.md", b"packed, then deleted").await;
        s.pack_loose().await.unwrap();
        s.delete(Path::new("stream/tombstoned.md")).await.unwrap();
        s.delete(Path::new("gone/packed.md")).await.unwrap();
        put("stream/rewritten.md", b"the rewrite").await;
        put("stream/loose.md", b"loose, before the stream").await;
        put("kept/loose.md", b"loose, kept").await;
        vec![
            ("kept/packed.md", Some(b"packed, kept")),
            ("kept/loose.md", Some(b"loose, kept")),
            ("gone/packed.md", None),
        ]
    }

    /// Run a pass and land streamed writes at its hold, with the hold armed
    /// at the `n`th write, or read when `reads`.
    async fn a_pass_with_streams_at_the_hold(
        s: &StoppingStack,
        stop: &Stop,
        n: usize,
        reads: bool,
        streams: &[(&str, &[u8])],
    ) -> bool {
        if reads {
            stop.hold_read_after(n);
        } else {
            stop.hold_after(n);
        }
        let commits = async {
            for (key, bytes) in streams {
                streamed(s, key, bytes).await;
            }
        };
        a_pass_with_writes_at_the_hold(stop, s.pack_loose(), commits, || a_stream_may_commit_now(s)).await
    }

    /// A streamed write that commits while a packing pass runs, at any one of
    /// the pass's writes or reads, on a path the pass is packing, is what the
    /// store reads after the pass and after the next one, and so is
    /// everything the pass packed and deleted ([`STREAMED_DURING_A_PASS`]).
    #[tokio::test]
    async fn a_streamed_write_during_a_pack_pass_and_the_pass_both_read_after_it() {
        for reads in [false, true] {
            let mut held = 0;
            for n in 0.. {
                let (s, stop) = stopping_store();
                let mut owed = before_streams_in_a_pass(&s).await;
                owed.extend(STREAMED_DURING_A_PASS.iter().map(|(k, v)| (*k, Some(*v))));
                if !a_pass_with_streams_at_the_hold(&s, &stop, n, reads, &STREAMED_DURING_A_PASS).await {
                    break;
                }
                held += 1;
                let at = format!("{} {n} of the pass", if reads { "read" } else { "write" });
                reads_as(&s, &owed, &format!("after streams committed at {at}")).await;
                s.pack_loose().await.unwrap();
                reads_as(&s, &owed, &format!("after the next pass, {at}")).await;
            }
            assert!(held > 2, "the pass was held at only {held} (reads: {reads})");
        }
    }

    /// A streamed write to a path whose tombstone a packing pass read, that
    /// commits at any one of the pass's writes or reads, is what the store
    /// reads after the pass and after the next one: the pass applies no
    /// tombstone to a path a stream has committed on since it read the set.
    #[tokio::test]
    async fn a_streamed_write_to_a_tombstoned_path_during_a_pack_pass_is_what_the_store_reads_after_it() {
        const TOMBSTONED: (&str, &[u8]) = ("stream/tombstoned.md", b"streamed over the tombstone the pass read");
        for reads in [false, true] {
            let mut held = 0;
            for n in 0.. {
                let (s, stop) = stopping_store();
                let mut owed = before_streams_in_a_pass(&s).await;
                owed.push((TOMBSTONED.0, Some(TOMBSTONED.1)));
                if !a_pass_with_streams_at_the_hold(&s, &stop, n, reads, &[TOMBSTONED]).await {
                    break;
                }
                held += 1;
                let at = format!("{} {n} of the pass", if reads { "read" } else { "write" });
                reads_as(&s, &owed, &format!("after a stream committed at {at}")).await;
                s.pack_loose().await.unwrap();
                reads_as(&s, &owed, &format!("after the next pass, {at}")).await;
            }
            assert!(held > 2, "the pass was held at only {held} (reads: {reads})");
        }
    }

    /// A commit whose cache write comes after a later commit's — held at any
    /// one of its writes, a keep-versions switch's retirement of old
    /// superblocks among them, while a streamed write commits — leaves the
    /// cache on the later commit: the stream's path reads as streamed after
    /// both, and after the next pass.
    #[tokio::test]
    async fn the_cache_holds_the_latest_commit_whatever_order_commits_finish_in() {
        const STREAMED_PATH: &str = "stream/new.md";
        let mut held = 0;
        for writes in 0.. {
            let (s, stop) = stopping_store();
            let s = s.with_log(WRITER, K_LOG);
            // Generations enough that the switch's commit retires one.
            for (key, bytes) in [("a.md", b"a"), ("b.md", b"b"), ("c.md", b"c")] {
                s.put(Path::new(key), bytes).await.unwrap();
                s.pack_loose().await.unwrap();
            }
            stop.hold_after(writes);
            // Held before its superblock, the switch finds the shelf moved by
            // the stream and is refused; held after, it commits.
            let switch = async {
                match s.set_keep_versions(Path::new("a.md"), true).await {
                    Err(ObjectStorageError::BackendError(e)) if e.contains("not committed") => Ok(()),
                    done => done,
                }
            };
            let stream = streamed(&s, STREAMED_PATH, STREAMED);
            // Held at its superblock's write, the switch holds the commit
            // lock, and the stream's commit waits for it.
            if !a_pass_with_writes_at_the_hold(&stop, switch, stream, || s.commit_lock.try_lock().is_ok()).await {
                break;
            }
            held += 1;
            let owed: Vec<(&str, Option<&[u8]>)> =
                vec![(STREAMED_PATH, Some(STREAMED)), ("a.md", Some(b"a")), ("c.md", Some(b"c"))];
            reads_as(&s, &owed, &format!("after the switch held at write {writes}")).await;
            s.pack_loose().await.unwrap();
            reads_as(&s, &owed, &format!("after the next pass, write {writes}")).await;
        }
        assert!(held > 2, "the switch was held at only {held} writes");
    }

    /// Two streamed writes to one path, the later of which begins to commit
    /// and does not land: the earlier one's content is what the store reads
    /// after its commit and after the next pass, over a loose copy and over a
    /// tombstone. The later stream takes nothing from the earlier one.
    #[tokio::test]
    async fn the_earlier_of_two_streams_to_one_path_is_what_the_store_reads_when_the_later_does_not_land() {
        const PATH: &str = "stream/twice.md";
        const FIRST: &[u8] = b"the stream that lands";
        const SECOND: &[u8] = b"the stream that does not";
        for tombstoned in [false, true] {
            let (s, stop) = stopping_store();
            s.put(Path::new("kept/packed.md"), b"packed, kept").await.unwrap();
            if tombstoned {
                s.put(Path::new(PATH), b"packed").await.unwrap();
                s.pack_loose().await.unwrap();
                s.delete(Path::new(PATH)).await.unwrap();
            } else {
                s.pack_loose().await.unwrap();
            }
            s.put(Path::new(PATH), b"written loose before the streams").await.unwrap();

            let mut first = s.begin_stream(Path::new(PATH)).await.unwrap().unwrap();
            first.push(FIRST).await.unwrap();
            let mut second = s.begin_stream(Path::new(PATH)).await.unwrap().unwrap();
            second.push(SECOND).await.unwrap();

            // The first begins to commit, and is held at its first write.
            stop.hold_after(0);
            let commit = first.commit();
            tokio::pin!(commit);
            tokio::select! {
                biased;
                done = &mut commit => panic!("the first stream's commit wrote nothing: {done:?}"),
                () = stop.held() => {}
            }

            // The second begins to commit, and fails at its first write.
            stop.after(0);
            assert!(second.commit().await.is_err(), "the second stream landed");
            stop.resume();

            stop.release();
            commit.await.unwrap();
            let owed: Vec<(&str, Option<&[u8]>)> = vec![(PATH, Some(FIRST)), ("kept/packed.md", Some(b"packed, kept"))];
            let over = if tombstoned { "over a tombstone" } else { "over a loose copy" };
            reads_as(&s, &owed, &format!("after the first stream's commit, {over}")).await;
            s.pack_loose().await.unwrap();
            reads_as(&s, &owed, &format!("after the next pass, {over}")).await;
        }
    }

    /// A commit that lands on a shelf while scan recovery scans it is the
    /// shelf's root pointer: recovery, finding a superblock listed by the time
    /// it would commit, declines as it does at its start, and what the commit
    /// wrote is what the store reads.
    #[tokio::test]
    async fn scan_recovery_declines_when_a_commit_lands_during_its_scan() {
        let (s, stop) = stopping_store();
        s.put(Path::new("a.md"), b"packed, before the superblocks were lost").await.unwrap();
        s.pack_loose().await.unwrap();
        wipe_superblocks(&s).await;

        // Recovery finds no superblock and is held at its first read of a pack.
        stop.hold_read_after(0);
        let recovery = s.recover_by_scan();
        tokio::pin!(recovery);
        tokio::select! {
            biased;
            done = &mut recovery => panic!("recovery read no pack: {done:?}"),
            () = stop.held() => {}
        }

        // A write is packed and committed on the shelf meanwhile.
        s.put(Path::new("b.md"), b"committed during the scan").await.unwrap();
        s.pack_loose().await.unwrap();

        stop.release();
        let recovered = recovery.await.unwrap();
        assert!(recovered.is_none(), "recovery committed over a shelf a commit had landed on: {recovered:?}");
        assert_eq!(s.get(Path::new("b.md")).await.unwrap().as_ref(), b"committed during the scan");
    }

    /// Another writer to the shelf commits, as the generation after the
    /// current one, the manifest this store holds: the shelf moves, and
    /// nothing a reader is owed changes. The generation it committed.
    async fn another_commit_lands<S: LooseObjectSource + 'static>(s: &PackedObjectStorage<S>) -> u64 {
        let current = superblock_keys(&*s.inner).await.unwrap().first().map_or(0, |(generation, _)| *generation);
        commit_edited_manifest(s, current + 1, |_| {}).await;
        current + 1
    }

    /// Run `op` to its first write, land another commit on the shelf there,
    /// and let it finish: what it answered, and the state the shelf held once
    /// the other commit had landed.
    async fn a_commit_lands_at_the_first_write<T: std::fmt::Debug>(
        s: &StoppingStack,
        stop: &Stop,
        op: impl std::future::Future<Output = ObjectStorageResult<T>>,
    ) -> (ObjectStorageResult<T>, Option<(u64, Manifest)>) {
        stop.hold_after(0);
        tokio::pin!(op);
        tokio::select! {
            biased;
            done = &mut op => panic!("it finished without writing: {done:?}"),
            () = stop.held() => {}
        }
        another_commit_lands(s).await;
        let landed = s.load_state_from_disk().await.unwrap();
        stop.release();
        (op.await, landed)
    }

    /// That `done` is the refusal of `what`, built on a generation no longer
    /// current.
    fn refused_on_a_moved_base<T: std::fmt::Debug>(done: &ObjectStorageResult<T>, what: &str) {
        let refusal = format!("{what} not committed: built on generation");
        assert!(
            matches!(done, Err(ObjectStorageError::BackendError(e)) if e.starts_with(&refusal)),
            "{what} on a moved base was not refused: {done:?}"
        );
    }

    /// That the shelf holds what it held once the other commit landed, and
    /// no generation after it.
    async fn the_state_is_as_the_other_commit_left_it(s: &StoppingStack, landed: &Option<(u64, Manifest)>, what: &str) {
        let generation = landed.as_ref().map(|(generation, _)| *generation).unwrap();
        assert_eq!(&s.load_state_from_disk().await.unwrap(), landed, "the state after a refused {what}");
        assert!(superblocks_of(s, generation + 1).await.is_empty(), "a refused {what} wrote a superblock");
    }

    /// A compaction whose base another commit moves past before it commits is
    /// refused, with the state as the other commit left it and every pack it
    /// would have retired still on the shelf.
    #[tokio::test]
    async fn a_compaction_on_a_moved_base_is_refused_and_leaves_the_state_unchanged() {
        let (s, stop) = stopping_store();
        // Sparse packs, so the pass rewrites and commits
        // (`compaction_merges_sparse_packs_into_fewer`).
        s.put(Path::new("a_big.bin"), &noise(10 * 1024 * 1024, 1)).await.unwrap();
        s.put(Path::new("b_small.bin"), &noise(2 * 1024 * 1024, 2)).await.unwrap();
        s.put(Path::new("c_big.bin"), &noise(10 * 1024 * 1024, 3)).await.unwrap();
        s.put(Path::new("d_small.bin"), &noise(2 * 1024 * 1024, 4)).await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete(Path::new("a_big.bin")).await.unwrap();
        s.delete(Path::new("c_big.bin")).await.unwrap();
        s.pack_loose().await.unwrap();
        let packs = || async {
            s.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap()
                .into_iter().filter(|m| !m.is_dir).map(|m| m.key).collect::<BTreeSet<String>>()
        };
        let before = packs().await;

        let (done, landed) = a_commit_lands_at_the_first_write(&s, &stop, s.compact()).await;
        refused_on_a_moved_base(&done, "compaction");
        the_state_is_as_the_other_commit_left_it(&s, &landed, "compaction").await;
        let after = packs().await;
        assert!(before.is_subset(&after), "a refused compaction retired a pack: {before:?} → {after:?}");
        assert_eq!(s.get(Path::new("b_small.bin")).await.unwrap(), noise(2 * 1024 * 1024, 2));
        assert_eq!(s.get(Path::new("d_small.bin")).await.unwrap(), noise(2 * 1024 * 1024, 4));
    }

    /// A snapshot whose base another commit moves past before it commits is
    /// refused, with the state, its log among it, as the other commit left it.
    #[tokio::test]
    async fn a_snapshot_on_a_moved_base_is_refused_and_leaves_the_state_unchanged() {
        let (s, stop) = stopping_store();
        let s = s.with_log(WRITER, K_LOG);
        for (key, bytes) in [("a.md", b"a"), ("b.md", b"b")] {
            s.put(Path::new(key), bytes).await.unwrap();
            s.pack_loose().await.unwrap();
        }

        let (done, landed) = a_commit_lands_at_the_first_write(&s, &stop, s.snapshot(0, &[])).await;
        refused_on_a_moved_base(&done, "snapshot");
        the_state_is_as_the_other_commit_left_it(&s, &landed, "snapshot").await;
        assert_eq!(s.get(Path::new("a.md")).await.unwrap().as_ref(), b"a");
        assert_eq!(s.get(Path::new("b.md")).await.unwrap().as_ref(), b"b");
    }

    /// A reconcile whose base another commit moves past before it commits is
    /// refused, with the state as the other commit left it: the segment it
    /// would have adopted is not adopted.
    #[tokio::test]
    async fn a_reconcile_on_a_moved_base_is_refused_and_leaves_the_state_unchanged() {
        let a = device("did:kel:zA");
        let (b, stop) = stopping_store();
        let b = b.with_log("did:kel:zB", K_LOG);
        a.put(Path::new("from_a.md"), b"alpha").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("from_b.md"), b"bravo").await.unwrap();
        b.pack_loose().await.unwrap();
        for m in a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            if !m.is_dir {
                let blob = a.inner.get_sealed(Path::new(&m.key)).await.unwrap();
                b.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
            }
        }

        let (done, landed) = a_commit_lands_at_the_first_write(&b, &stop, b.reconcile()).await;
        refused_on_a_moved_base(&done, "reconcile");
        the_state_is_as_the_other_commit_left_it(&b, &landed, "reconcile").await;
        assert_eq!(b.get(Path::new("from_b.md")).await.unwrap().as_ref(), b"bravo");
        assert!(matches!(b.get(Path::new("from_a.md")).await, Err(ObjectStorageError::NotFound(_))));
    }

    /// A record segment whose base another commit moves past before it
    /// commits is refused, with the state, its log among it, as the other
    /// commit left it.
    #[tokio::test]
    async fn a_record_segment_on_a_moved_base_is_refused_and_leaves_the_state_unchanged() {
        let (s, stop) = stopping_store();
        let s = s.with_log(WRITER, K_LOG);
        s.put(Path::new("a.md"), b"a").await.unwrap();
        s.pack_loose().await.unwrap();

        let rows = [b"row".to_vec()];
        let (done, landed) = a_commit_lands_at_the_first_write(&s, &stop, s.append_record_segment(&rows)).await;
        refused_on_a_moved_base(&done, "record segment");
        the_state_is_as_the_other_commit_left_it(&s, &landed, "record segment").await;
    }

    /// A conflict resolution built on a generation another writer to the
    /// shelf has since moved past is refused, with the state as that writer
    /// left it: the conflict is still retained.
    #[tokio::test]
    async fn a_conflict_resolution_on_a_moved_base_is_refused_and_leaves_the_state_unchanged() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("doc.md"), b"base").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();
        a.put(Path::new("doc.md"), b"a's edit").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("doc.md"), b"b's edit").await.unwrap();
        b.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        assert_eq!(b.reconcile().await.unwrap().unwrap().conflicts, 1);
        let current = b.get(Path::new("doc.md")).await.unwrap();

        // Another writer to the shelf commits; this store's cache has not
        // seen it.
        let generation = another_commit_lands(&b).await;
        let landed = b.load_state_from_disk().await.unwrap();

        let done = b.resolve_conflict(Path::new("doc.md"), None).await;
        refused_on_a_moved_base(&done, "conflict resolution");
        assert_eq!(b.load_state_from_disk().await.unwrap(), landed, "the state after a refused conflict resolution");
        assert!(superblocks_of(&b, generation + 1).await.is_empty(), "a refused conflict resolution wrote a superblock");
        assert!(b.retained_conflicts().await.unwrap().contains_key("doc.md"), "a refused resolution released the conflict");
        assert_eq!(b.get(Path::new("doc.md")).await.unwrap(), current);
    }

    /// A restore built on a generation another writer to the shelf has since
    /// moved past is refused, with the state as that writer left it: the
    /// current version is untouched.
    #[tokio::test]
    async fn a_restore_on_a_moved_base_is_refused_and_leaves_the_state_unchanged() {
        let s = logging_store();
        write_packed(&s, NOTE, b"the good draft").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let good = s.manifest().await.unwrap().unwrap().1.files[NOTE].content_id();
        write_packed(&s, NOTE, b"the bad edit").await;

        // Another writer to the shelf commits; this store's cache has not
        // seen it.
        let generation = another_commit_lands(&s).await;
        let landed = s.load_state_from_disk().await.unwrap();

        let done = s.restore_version(Path::new(NOTE), &good).await;
        refused_on_a_moved_base(&done, "restore");
        assert_eq!(s.load_state_from_disk().await.unwrap(), landed, "the state after a refused restore");
        assert!(superblocks_of(&s, generation + 1).await.is_empty(), "a refused restore wrote a superblock");
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"the bad edit");
    }

    /// Run `op`, and land another commit on the shelf at each build it makes,
    /// `moves` times at most: held at the write after its first `first`, and
    /// then at the next write after each commit landed. How many landed.
    async fn a_commit_lands_at_each_build<T>(
        s: &StoppingStack,
        stop: &Stop,
        op: impl std::future::Future<Output = ObjectStorageResult<T>>,
        first: usize,
        moves: usize,
    ) -> (ObjectStorageResult<T>, usize) {
        tokio::pin!(op);
        let mut moved = 0;
        stop.hold_after(first);
        loop {
            tokio::select! {
                biased;
                done = &mut op => {
                    stop.unhold();
                    return (done, moved);
                }
                () = stop.held() => {}
            }
            another_commit_lands(s).await;
            moved += 1;
            if moved < moves {
                stop.hold_after(0);
            }
            stop.release();
        }
    }

    /// That no pass or stream holds a claim on any path.
    fn no_claim_is_held(s: &StoppingStack, after: &str) {
        let in_flight = s.packing.lock().unwrap();
        assert!(
            in_flight.names.is_empty() && in_flight.decides.is_empty() && in_flight.streaming.is_empty(),
            "a claim is held after {after}: names {:?}, decides {:?}, streaming {:?}",
            in_flight.names,
            in_flight.decides,
            in_flight.streaming,
        );
    }

    /// A packing pass whose base another commit moves past at each of its
    /// builds refuses at the eighth ([`BUILDS_ON_A_MOVED_BASE`]), and leaves
    /// its loose originals, the tombstone set and the claims as they were:
    /// the store reads as before the pass, and the next pass packs it all.
    #[tokio::test]
    async fn a_pack_pass_that_builds_eight_times_on_a_moved_base_refuses_and_leaves_the_store_as_it_was() {
        let (s, stop) = stopping_store();
        let owed = before_a_pass(&s).await;
        let loose = || async { s.inner.list_loose().await.unwrap().into_iter().map(|e| e.path).collect::<BTreeSet<_>>() };
        let loose_before = loose().await;
        let tombstoned_before = s.load_tombstones().await.unwrap().deleted.clone();
        assert!(!loose_before.is_empty() && !tombstoned_before.is_empty());

        // It saves its count. Its first build then writes its content pack and
        // its index pack; each later build, its index pack alone.
        let (done, moved) = a_commit_lands_at_each_build(&s, &stop, s.pack_loose(), 2, BUILDS_ON_A_MOVED_BASE).await;
        refused_on_a_moved_base(&done, "packing pass");
        assert_eq!(moved, BUILDS_ON_A_MOVED_BASE, "the pass refused after {moved} builds");
        assert_eq!(loose().await, loose_before, "a refused pass removed a loose original");
        assert_eq!(s.load_tombstones().await.unwrap().deleted, tombstoned_before, "a refused pass changed the tombstone set");
        no_claim_is_held(&s, "a refused pass");
        reads_as(&s, &owed, "after a refused pass").await;

        s.pack_loose().await.unwrap();
        reads_as(&s, &owed, "after the next pass").await;
        assert!(s.inner.list_loose().await.unwrap().is_empty());
    }

    /// A streamed write whose base another commit moves past at each of its
    /// builds refuses at the eighth ([`BUILDS_ON_A_MOVED_BASE`]), and leaves
    /// the previous version as what the store reads, and no claim held.
    #[tokio::test]
    async fn a_streamed_write_that_builds_eight_times_on_a_moved_base_refuses_and_leaves_the_previous_version() {
        const PATH: &str = "stream/refused.md";
        const PREVIOUS: &[u8] = b"the previous version, packed";
        let (s, stop) = stopping_store();
        s.put(Path::new(PATH), PREVIOUS).await.unwrap();
        s.pack_loose().await.unwrap();

        let mut sink = s.begin_stream(Path::new(PATH)).await.unwrap().unwrap();
        sink.push(STREAMED).await.unwrap();
        // Its first build writes its content pack and then its index pack;
        // each later build, its index pack alone.
        let (done, moved) = a_commit_lands_at_each_build(&s, &stop, sink.commit(), 1, BUILDS_ON_A_MOVED_BASE).await;
        refused_on_a_moved_base(&done, "streaming write");
        assert_eq!(moved, BUILDS_ON_A_MOVED_BASE, "the stream refused after {moved} builds");
        no_claim_is_held(&s, "a refused stream");
        let owed: Vec<(&str, Option<&[u8]>)> = vec![(PATH, Some(PREVIOUS))];
        reads_as(&s, &owed, "after a refused stream").await;
        s.pack_loose().await.unwrap();
        reads_as(&s, &owed, "after the next pass").await;
    }

    /// The paths a put and a delete land on while a pass runs: each packed
    /// and then deleted, so that the pass reads its tombstone.
    const PUT_ON_A_TOMBSTONE: (&str, &[u8]) = ("tomb/put.md", b"put over the tombstone the pass read");
    const DELETED_ON_A_TOMBSTONE: &str = "tomb/deleted.md";

    /// A store ready for a pass with tombstones a put or a delete will land
    /// on, and what the pass alone owes a reader.
    async fn before_writes_on_tombstones_in_a_pass(s: &StoppingStack) -> Vec<(&'static str, Option<&'static [u8]>)> {
        let put = |k: &'static str, v: &'static [u8]| async move {
            s.put(Path::new(k), v).await.unwrap();
        };
        put(PUT_ON_A_TOMBSTONE.0, b"packed, then deleted").await;
        put(DELETED_ON_A_TOMBSTONE, b"packed, then deleted").await;
        put("kept/packed.md", b"packed, kept").await;
        put("gone/packed.md", b"packed, then deleted").await;
        s.pack_loose().await.unwrap();
        s.delete(Path::new(PUT_ON_A_TOMBSTONE.0)).await.unwrap();
        s.delete(Path::new(DELETED_ON_A_TOMBSTONE)).await.unwrap();
        s.delete(Path::new("gone/packed.md")).await.unwrap();
        put("kept/loose.md", b"loose, kept").await;
        vec![
            ("kept/packed.md", Some(b"packed, kept")),
            ("kept/loose.md", Some(b"loose, kept")),
            ("gone/packed.md", None),
        ]
    }

    /// A put on a path whose tombstone a packing pass read, that lands at any
    /// one of the pass's writes or reads, is what the store reads after the
    /// pass and after the next one.
    #[tokio::test]
    async fn a_put_on_a_tombstoned_path_during_a_pack_pass_is_what_the_store_reads_after_it() {
        for reads in [false, true] {
            let mut held = 0;
            for n in 0.. {
                let (s, stop) = stopping_store();
                let mut owed = before_writes_on_tombstones_in_a_pass(&s).await;
                owed.push((PUT_ON_A_TOMBSTONE.0, Some(PUT_ON_A_TOMBSTONE.1)));
                if reads {
                    stop.hold_read_after(n);
                } else {
                    stop.hold_after(n);
                }
                let put = async {
                    s.put(Path::new(PUT_ON_A_TOMBSTONE.0), PUT_ON_A_TOMBSTONE.1).await.unwrap();
                };
                // Held while it lists or removes a loose original, the pass
                // holds the loose lock alone, and the put waits for it.
                if !a_pass_with_writes_at_the_hold(&stop, s.pack_loose(), put, || s.loose_lock.try_read().is_ok()).await {
                    break;
                }
                held += 1;
                let at = format!("{} {n} of the pass", if reads { "read" } else { "write" });
                reads_as(&s, &owed, &format!("after a put held at {at}")).await;
                s.pack_loose().await.unwrap();
                reads_as(&s, &owed, &format!("after the next pass, {at}")).await;
            }
            assert!(held > 2, "the pass was held at only {held} (reads: {reads})");
        }
    }

    /// A delete on a path whose tombstone a packing pass read, that lands at
    /// any one of the pass's writes or reads, is what the store reads after
    /// the pass and after the next one: the path stays deleted.
    #[tokio::test]
    async fn a_delete_on_a_tombstoned_path_during_a_pack_pass_is_what_the_store_reads_after_it() {
        for reads in [false, true] {
            let mut held = 0;
            for n in 0.. {
                let (s, stop) = stopping_store();
                let mut owed = before_writes_on_tombstones_in_a_pass(&s).await;
                owed.push((DELETED_ON_A_TOMBSTONE, None));
                if reads {
                    stop.hold_read_after(n);
                } else {
                    stop.hold_after(n);
                }
                // Landing after the pass has applied the tombstone, it finds
                // the path deleted already.
                let delete = async {
                    match s.delete(Path::new(DELETED_ON_A_TOMBSTONE)).await {
                        Ok(()) | Err(ObjectStorageError::NotFound(_)) => {}
                        Err(e) => panic!("the delete failed: {e}"),
                    }
                };
                // Held inside its read or save of the set, the pass holds the
                // tombstone lock, and the delete waits for it.
                if !a_pass_with_writes_at_the_hold(&stop, s.pack_loose(), delete, || s.tombstone_lock.try_lock().is_ok()).await {
                    break;
                }
                held += 1;
                let at = format!("{} {n} of the pass", if reads { "read" } else { "write" });
                reads_as(&s, &owed, &format!("after a delete held at {at}")).await;
                s.pack_loose().await.unwrap();
                reads_as(&s, &owed, &format!("after the next pass, {at}")).await;
            }
            assert!(held > 2, "the pass was held at only {held} (reads: {reads})");
        }
    }

    // ── compaction ──────────────────────────────────────────────────────────

    /// Every pack currently on disk.
    async fn pack_ids(s: &TestStore) -> BTreeSet<String> {
        s.inner
            .list_sealed(Path::new(PACK_PREFIX))
            .await
            .unwrap()
            .into_iter()
            .filter(|m| !m.is_dir)
            .map(|m| m.key)
            .collect()
    }

    #[tokio::test]
    async fn compaction_reclaims_the_pack_a_deleted_file_left_behind() {
        let s = store();
        // Two passes so the files land in different packs, and the first pack
        // also ends up holding a manifest that the second pass supersedes.
        s.put(Path::new("a/gone.txt"), b"delete me").await.unwrap();
        s.pack_loose().await.unwrap();
        // The content pack this pass wrote holds the doomed file's only chunk.
        // (This store keeps no history log, so its index pack holds only its
        // manifest, which no later generation names; that one goes at the
        // first pass.)
        let doomed: BTreeSet<String> = pack_ids(&s).await.into_iter().filter(|p| is_content_pack(p)).collect();
        assert_eq!(doomed.len(), 1, "{doomed:?}");

        s.put(Path::new("b/stay.txt"), b"keep me").await.unwrap();
        s.pack_loose().await.unwrap();

        // Delete and fold it into the manifest. `doomed` is now wholly dead —
        // its data chunk is unreferenced and the manifest in it superseded.
        // Note this pass writes a pack of its own for the new manifest, which
        // is why the baseline for "did the set shrink" is taken after it.
        s.delete(Path::new("a/gone.txt")).await.unwrap();
        s.pack_loose().await.unwrap();
        let staged = pack_ids(&s).await;
        assert!(doomed.iter().all(|p| staged.contains(p)));

        // Dead to the base, and still named by the generation before it, which
        // is the fallback the base stands on: this pass keeps it (kotton #423).
        s.compact().await.unwrap().unwrap();
        let kept = pack_ids(&s).await;
        for p in &doomed {
            assert!(kept.contains(p), "a pack the fallback names was swept: {p}");
        }

        // One commit later nothing kept names it, and the next pass reclaims it.
        s.put(Path::new("c/also.txt"), b"and me").await.unwrap();
        s.pack_loose().await.unwrap();
        let staged = pack_ids(&s).await;
        let summary = s.compact().await.unwrap().unwrap();
        assert!(summary.packs_retired >= 1, "nothing reclaimed: {summary:?}");

        let after = pack_ids(&s).await;
        assert!(
            after.len() < staged.len(),
            "compaction did not shrink the pack set: {staged:?} → {after:?}"
        );
        for p in &doomed {
            assert!(!after.contains(p), "dead pack {p} survived compaction");
        }
        // The survivor is untouched and the deleted file stays gone.
        assert_eq!(s.get(Path::new("b/stay.txt")).await.unwrap().as_ref(), b"keep me");
        assert!(matches!(
            s.get(Path::new("a/gone.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    /// **A tear of compaction's own commit still reads** (kotton #423).
    ///
    /// Two of four files are deleted, so compaction rewrites: it salvages the
    /// survivors into fresh packs and commits generation 3 on base 2. Under
    /// the rule, it deletes nothing generation 2 names: not the sparse packs
    /// it salvaged out of, not generation 2's manifest pack. So when
    /// generation 3's superblock is torn, a fresh store opens on generation 2
    /// and reads both survivors, and the deleted files are gone there too.
    #[tokio::test]
    async fn a_tear_of_compactions_own_commit_still_reads() {
        let (s, backing) = store_with_backing();
        s.put(Path::new("a_big.bin"), &noise(10 * 1024 * 1024, 1)).await.unwrap();
        s.put(Path::new("b_small.bin"), &noise(2 * 1024 * 1024, 2)).await.unwrap();
        s.put(Path::new("c_big.bin"), &noise(10 * 1024 * 1024, 3)).await.unwrap();
        s.put(Path::new("d_small.bin"), &noise(2 * 1024 * 1024, 4)).await.unwrap();
        s.pack_loose().await.unwrap();
        let keep_b = s.get(Path::new("b_small.bin")).await.unwrap();
        let keep_d = s.get(Path::new("d_small.bin")).await.unwrap();
        s.delete(Path::new("a_big.bin")).await.unwrap();
        s.delete(Path::new("c_big.bin")).await.unwrap();
        assert_eq!(s.pack_loose().await.unwrap().unwrap().generation, Some(2));
        // The content packs hold the survivors' chunks, so generation 2 names
        // every one of them; they are what the rewrite salvages out of.
        let sparse: BTreeSet<String> = pack_ids(&s).await.into_iter().filter(|p| is_content_pack(p)).collect();
        assert!(sparse.len() >= 2, "test needs two sparse packs, got {sparse:?}");

        let summary = s.compact().await.unwrap().unwrap();
        assert_eq!(summary.packs_rewritten, sparse.len(), "the pass did not rewrite the sparse packs: {summary:?}");
        assert_eq!(summary.generation, Some(3));
        let after = pack_ids(&s).await;
        for p in &sparse {
            assert!(after.contains(p), "a pack generation 2 names was deleted by the pass that built on it: {p}");
        }

        let third = superblocks_of(&s, 3).await;
        assert_eq!(third.len(), 1);
        s.inner.put_sealed(Path::new(&third[0]), b"torn mid-write").await.unwrap();
        let fresh = store_over(backing.clone());
        assert_eq!(fresh.get(Path::new("b_small.bin")).await.expect("nothing opens once compaction's commit is torn"), keep_b);
        assert_eq!(fresh.get(Path::new("d_small.bin")).await.unwrap(), keep_d);
        assert!(matches!(fresh.get(Path::new("a_big.bin")).await, Err(ObjectStorageError::NotFound(_))));
    }

    /// **A compaction that does not rewrite keeps every pack the fallback
    /// names** (kotton #423).
    ///
    /// `b` is written in generation 2 and deleted in generation 3, so its pack
    /// is dead to the base and named by the fallback, generation 2. The pass
    /// has nothing sparse enough to rewrite, so it only sweeps, and the sweep
    /// leaves `b`'s pack. A tear of generation 3 then reads `a` and `b` from
    /// 2. One commit later generation 2 is no longer kept, and the next pass
    /// reclaims the pack.
    #[tokio::test]
    async fn a_compaction_that_does_not_rewrite_keeps_every_pack_the_fallback_names() {
        let (s, backing) = store_with_backing();
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let before_b = pack_ids(&s).await;
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        assert_eq!(s.pack_loose().await.unwrap().unwrap().generation, Some(2));
        let b_packs: BTreeSet<String> = pack_ids(&s).await.difference(&before_b).cloned().collect();
        assert!(!b_packs.is_empty(), "b was packed into no pack");
        s.delete(Path::new("notes/b.md")).await.unwrap();
        assert_eq!(s.pack_loose().await.unwrap().unwrap().generation, Some(3));

        let summary = s.compact().await.unwrap().unwrap();
        assert_eq!(summary.packs_rewritten, 0, "the pass rewrote: {summary:?}");
        let after = pack_ids(&s).await;
        for p in &b_packs {
            assert!(after.contains(p), "a pack the fallback names was swept: {p}");
        }

        let third = superblocks_of(&s, 3).await;
        assert_eq!(third.len(), 1);
        let whole = s.inner.get_sealed(Path::new(&third[0])).await.unwrap();
        s.inner.put_sealed(Path::new(&third[0]), b"torn mid-write").await.unwrap();
        let fresh = store_over(backing.clone());
        assert_eq!(fresh.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"one");
        assert_eq!(fresh.get(Path::new("notes/b.md")).await.expect("generation 2 does not read").as_ref(), b"two");

        // The superblock arrives whole after all, and one commit follows:
        // generation 2 is then no longer one of the two kept, and the pack
        // only it names goes with the next pass.
        s.inner.put_sealed(Path::new(&third[0]), &whole).await.unwrap();
        let again = store_over(backing.clone());
        again.put(Path::new("notes/c.md"), b"three").await.unwrap();
        assert_eq!(again.pack_loose().await.unwrap().unwrap().generation, Some(4));
        again.compact().await.unwrap();
        let after = pack_ids(&again).await;
        for p in &b_packs {
            assert!(!after.contains(p), "a pack no kept generation names survived: {p}");
        }
        assert_eq!(again.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"one");
        assert_eq!(again.get(Path::new("notes/c.md")).await.unwrap().as_ref(), b"three");
        assert!(matches!(again.get(Path::new("notes/b.md")).await, Err(ObjectStorageError::NotFound(_))));
    }

    /// Every object at rest in `backing`, as it rests.
    async fn at_rest(backing: &MemoryObjectStorage) -> BTreeMap<String, Vec<u8>> {
        let (mut held, mut dirs) = (BTreeMap::new(), vec![String::new()]);
        while let Some(dir) = dirs.pop() {
            for m in backing.list(Path::new(&dir)).await.unwrap() {
                if m.is_dir {
                    dirs.push(m.key);
                } else {
                    let bytes = backing.get(Path::new(&m.key)).await.unwrap();
                    held.insert(m.key, bytes.to_vec());
                }
            }
        }
        held
    }

    /// **Compaction stopped after any of its writes leaves every file whole**
    /// (kotton #1209).
    ///
    /// One shelf is compacted without a stop, and what changed on it is each
    /// pack put, the floor record saved, the superblock put, and each pack and
    /// superblock deleted. Then
    /// the same shelf is compacted once for each of those writes, with only the
    /// writes before it let through. Every file reads whole, through the store
    /// the pass ran in and through one opened anew, before the next pass and
    /// after it. A pass whose superblock landed has moved the store it ran in
    /// to that generation, though a delete after it failed.
    #[tokio::test]
    async fn compaction_stopped_after_any_of_its_writes_leaves_every_file_whole() {
        let (built, shelf) = store_with_backing();
        let kept: Vec<(String, Vec<u8>)> =
            (0u8..3).map(|i| (format!("notes/{i}.bin"), noise(200 * 1024, i.into()).to_vec())).collect();
        // One pack each, all sparse, and a packed file deleted since.
        for (key, bytes) in &kept {
            built.put(Path::new(key), bytes).await.unwrap();
            built.pack_loose().await.unwrap();
        }
        built.put(Path::new("gone.bin"), b"deleted before the pass").await.unwrap();
        built.pack_loose().await.unwrap();
        built.delete(Path::new("gone.bin")).await.unwrap();
        let base = built.pack_loose().await.unwrap().unwrap().generation.unwrap();
        let before = at_rest(&shelf).await;
        drop((built, shelf));

        async fn all_whole<S: LooseObjectSource + 'static>(s: &PackedObjectStorage<S>, kept: &[(String, Vec<u8>)], at: &str) {
            for (key, bytes) in kept {
                let read = s.get(Path::new(key)).await.unwrap_or_else(|e| panic!("{at}: {key}: {e}"));
                assert!(read.as_ref() == &bytes[..], "{at}: {key} is not what was written");
            }
            assert!(matches!(s.get(Path::new("gone.bin")).await, Err(ObjectStorageError::NotFound(_))), "{at}");
        }
        let on_a_copy = || async {
            let backing = StoppingStore::default();
            for (key, bytes) in &before {
                backing.objects.put(Path::new(key), bytes).await.unwrap();
            }
            let s = PackedObjectStorage::new(sealed_over(backing.clone(), CEK), derive_pack_key(&CEK));
            (s, backing)
        };
        let changed = |after: &BTreeMap<String, Vec<u8>>| {
            let put = after.iter().filter(|(k, v)| before.get(*k) != Some(*v)).count();
            let deleted = before.keys().filter(|k| !after.contains_key(*k)).count();
            (put, deleted)
        };

        let (s, backing) = on_a_copy().await;
        let summary = s.compact().await.unwrap().unwrap();
        assert!(summary.packs_rewritten >= 2 && summary.packs_retired >= 1, "{summary:?}");
        let (puts, deletes) = changed(&at_rest(&backing.objects).await);
        assert_eq!(puts, summary.packs_written + 2, "the packs, the floor record and the superblock");
        assert!(deletes > summary.packs_retired, "no superblock was retired: {deletes}, {summary:?}");

        for writes in 0..puts + deletes {
            let at = format!("stopped after {writes} of {puts} puts and {deletes} deletes");
            let (s, backing) = on_a_copy().await;
            // A state read before the pass, as a store in use has.
            all_whole(&s, &kept, &at).await;
            backing.stop.after(writes);
            let stopped = s.compact().await;
            backing.stop.resume();
            let (put, deleted) = changed(&at_rest(&backing.objects).await);
            assert_eq!(put + deleted, writes, "{at}: {put} put and {deleted} deleted");
            // Every pack is swept before a superblock is retired, and a
            // superblock that stays is no failure of the pass.
            assert_eq!(stopped.is_err(), writes < puts + summary.packs_retired, "{at}: {stopped:?}");

            let committed = if writes < puts { base } else { base + 1 };
            let held = match &*s.manifest_cache.lock().unwrap() {
                CacheState::Loaded(Some((generation, _))) => *generation,
                _ => panic!("{at}: the store holds no state"),
            };
            assert_eq!(held, committed, "{at}: the store is not at the generation on the shelf");
            all_whole(&s, &kept, &at).await;

            let again = PackedObjectStorage::new(sealed_over(backing.clone(), CEK), derive_pack_key(&CEK));
            all_whole(&again, &kept, &format!("{at}, opened anew")).await;
            again.compact().await.unwrap_or_else(|e| panic!("{at}: the next pass: {e}"));
            all_whole(&again, &kept, &format!("{at}, after the next pass")).await;
            all_whole(&s, &kept, &format!("{at}, after another store's pass")).await;
        }
    }

    /// A store on a directory shelf over `fs`, opened as a start opens it.
    fn on_a_directory<F: kotton_sys::fs::Filesystem + 'static>(
        fs: F,
    ) -> PackedObjectStorage<SealedOver<crate::LocalObjectStorage>> {
        in_the_directory("shelf", CEK, fs)
    }

    /// [`on_a_directory`], in the directory `at`, under `cek`.
    fn in_the_directory<F: kotton_sys::fs::Filesystem + 'static>(
        at: &str,
        cek: [u8; 32],
        fs: F,
    ) -> PackedObjectStorage<SealedOver<crate::LocalObjectStorage>> {
        let shelf = crate::LocalObjectStorage::new(std::path::PathBuf::from(at), fs);
        PackedObjectStorage::new(sealed_over(shelf, cek), derive_pack_key(&cek))
    }

    /// A pass the power is cut in.
    #[derive(Clone, Copy, Debug)]
    enum Pass {
        Packing,
        Compaction,
    }

    impl Pass {
        /// The generation it committed.
        async fn run<S: LooseObjectSource + 'static>(self, s: &PackedObjectStorage<S>) -> ObjectStorageResult<Option<u64>> {
            Ok(match self {
                Pass::Packing => s.pack_loose().await?.and_then(|p| p.generation),
                Pass::Compaction => s.compact().await?.and_then(|c| c.generation),
            })
        }
    }

    /// Run `pass` on a copy of `before` once for each step it takes on the
    /// disk, a sync among them, cut the power there, and open what is left:
    /// every file of `kept` reads whole, at the generation the pass was run on
    /// or the one it made, and does so again after the next pass.
    async fn cut_at_every_step(before: &PowerFs, kept: &[(String, Vec<u8>)], pass: Pass) {
        async fn all_whole<S: LooseObjectSource + 'static>(s: &PackedObjectStorage<S>, kept: &[(String, Vec<u8>)], at: &str) {
            for (key, bytes) in kept {
                let read = s.get(Path::new(key)).await.unwrap_or_else(|e| panic!("{at}: {key}: {e}"));
                assert!(read.as_ref() == &bytes[..], "{at}: {key} is not what was written");
            }
            let gone = s.get(Path::new("trash/gone.bin")).await;
            assert!(matches!(gone, Err(ObjectStorageError::NotFound(_))), "{at}: the deleted file: {gone:?}");
        }
        let generation = |loaded: Option<(u64, Arc<Manifest>)>| loaded.map(|(generation, _)| generation);
        let base = generation(on_a_directory(before.copy()).manifest().await.unwrap());

        for steps in 0.. {
            let (fs, stop) = (before.copy(), Stop::default());
            let s = on_a_directory(StoppingFs { fs: fs.clone(), stop: stop.clone() });
            // A state read before the pass, as a store in use has.
            all_whole(&s, kept, "before the pass").await;
            stop.after(steps);
            let ran = pass.run(&s).await;
            let mut opened_before: Vec<PowerFs> = Vec::new();
            for cut in Cut::EACH {
                let at = format!("{pass:?} cut after {steps} steps, {cut:?}");
                let disk = fs.after_a_cut(cut);
                // Where nothing waits for a sync every cut leaves the same.
                if opened_before.iter().any(|d| d.holds_what(&disk)) {
                    continue;
                }
                opened_before.push(disk.copy());
                let left = on_a_directory(disk);
                let opened = generation(left.manifest().await.unwrap_or_else(|e| panic!("{at}: does not open: {e}")));
                let made = Some(base.unwrap_or(0) + 1);
                assert!(opened == made || (ran.is_err() && opened == base), "{at}: opened at {opened:?}, from {base:?}");
                all_whole(&left, kept, &at).await;
                pass.run(&left).await.unwrap_or_else(|e| panic!("{at}: the next pass: {e}"));
                all_whole(&left, kept, &format!("{at}, after the next pass")).await;
            }
            if !stop.is_spent() {
                assert_eq!(ran.unwrap(), Some(base.unwrap_or(0) + 1), "{pass:?} made no generation");
                assert!(steps > 10, "{pass:?} took {steps} steps");
                break;
            }
        }
    }

    /// Write `file` over as a large one is written: straight into packs.
    async fn stream_over<S: LooseObjectSource + 'static>(s: &PackedObjectStorage<S>, file: &mut (String, Vec<u8>)) {
        file.1 = noise(6000, 77);
        let mut sink = s.begin_stream(Path::new(&file.0)).await.unwrap().expect("a pack store streams");
        sink.push(&file.1).await.unwrap();
        sink.commit().await.unwrap();
    }

    /// **A loss of power at any step of a compaction leaves every file whole**
    /// (kotton #1216): the shelf of
    /// `compaction_stopped_after_any_of_its_writes_leaves_every_file_whole`,
    /// in a directory, with a file written over by a stream, whose first
    /// version is a loose object the packing pass took away.
    #[tokio::test]
    async fn compaction_cut_at_any_step_leaves_every_file_whole() {
        let fs = PowerFs::with_root(Path::new("shelf"));
        let built = on_a_directory(fs.clone());
        let mut kept: Vec<(String, Vec<u8>)> =
            (0u8..2).map(|i| (format!("notes/{i}.bin"), noise(20 * 1024, i.into()))).collect();
        kept.push(("videos/long.bin".into(), noise(20 * 1024, 2)));
        for (key, bytes) in &kept {
            built.put(Path::new(key), bytes).await.unwrap();
            built.pack_loose().await.unwrap();
        }
        built.put(Path::new("trash/gone.bin"), b"deleted before the pass").await.unwrap();
        built.pack_loose().await.unwrap();
        built.delete(Path::new("trash/gone.bin")).await.unwrap();
        built.pack_loose().await.unwrap();
        stream_over(&built, &mut kept[2]).await;
        cut_at_every_step(&fs, &kept, Pass::Compaction).await;
    }

    /// **A loss of power at any step of a packing pass leaves every file
    /// whole** (kotton #1216): of the first one a store runs, and of one over a
    /// store that has packed before, with a file written over since, one
    /// written over by a stream, and one deleted.
    #[tokio::test]
    async fn packing_cut_at_any_step_leaves_every_file_whole() {
        let fs = PowerFs::with_root(Path::new("shelf"));
        let built = on_a_directory(fs.clone());
        let mut kept: Vec<(String, Vec<u8>)> =
            (0u8..3).map(|i| (format!("notes/{i}.md"), noise(3000, i.into()))).collect();
        kept.push(("videos/long.bin".into(), noise(3000, 3)));
        for (key, bytes) in &kept {
            built.put(Path::new(key), bytes).await.unwrap();
        }
        cut_at_every_step(&fs, &kept, Pass::Packing).await;

        built.put(Path::new("trash/gone.bin"), b"deleted before the pass").await.unwrap();
        built.pack_loose().await.unwrap();
        built.delete(Path::new("trash/gone.bin")).await.unwrap();
        stream_over(&built, &mut kept[3]).await;
        kept[0].1 = noise(4000, 9);
        kept.push(("photos/new.bin".into(), noise(5000, 10)));
        for (key, bytes) in [&kept[0], &kept[4]] {
            built.put(Path::new(key), bytes).await.unwrap();
        }
        cut_at_every_step(&fs, &kept, Pass::Packing).await;
    }

    /// **A loss of power at any step of a move between two drives leaves the
    /// thing whole in one of them or in both** (kotton #1225), and at any step
    /// of a copy in the one it was in: a folder of two small files and one that
    /// is streamed. The steps are the daemon's, in its order. It packs the
    /// first drive, writes each file where nothing is, packs the second, checks
    /// each content id there, and only then deletes from the first.
    #[tokio::test]
    async fn a_move_cut_at_any_step_leaves_the_thing_whole_in_one_drive_or_both() {
        type Drive = PackedObjectStorage<SealedOver<crate::LocalObjectStorage>>;
        const OTHER: [u8; 32] = [8; 32];
        const STREAMED: usize = 2;

        async fn moved(from: &Drive, to: &Drive, thing: &[(String, Vec<u8>)], removes: &mut bool) -> ObjectStorageResult<()> {
            from.pack_loose().await?;
            for (n, (key, _)) in thing.iter().enumerate() {
                let (key, bytes) = (Path::new(key), from.get(Path::new(key)).await?);
                if n == STREAMED {
                    let mut sink = to.begin_stream(key).await?.expect("a pack store streams");
                    sink.push(&bytes).await?;
                    sink.commit().await?;
                } else {
                    to.put_new(key, &bytes).await?;
                }
            }
            to.pack_loose().await?;
            for (key, _) in thing {
                let ids = (from.content_id(Path::new(key)).await?, to.content_id(Path::new(key)).await?);
                assert!(ids.0.is_some() && ids.0 == ids.1, "{key} is not what it was");
            }
            *removes = true;
            let keys: Vec<&Path> = thing.iter().map(|(key, _)| Path::new(key)).collect();
            from.delete_kept(&keys).await
        }
        /// Whether the file is in the drive's tree, where it must be whole.
        async fn is_whole(drive: &Drive, (key, bytes): &(String, Vec<u8>), at: &str) -> bool {
            match drive.get(Path::new(key)).await {
                Ok(read) => {
                    assert!(read.as_ref() == &bytes[..], "{at}: {key} is there in part");
                    true
                }
                Err(ObjectStorageError::NotFound(_)) => false,
                Err(e) => panic!("{at}: {key}: {e}"),
            }
        }

        let before = PowerFs::with_root(Path::new("drives"));
        for drive in ["drives/first", "drives/second"] {
            kotton_sys::fs::Filesystem::create_dir_all(&before, Path::new(drive)).await.unwrap();
        }
        kotton_sys::fs::Filesystem::sync(&before, Path::new("drives")).await.unwrap();
        let thing: Vec<(String, Vec<u8>)> =
            (0u8..3).map(|i| (format!("files/trip/{i}.bin"), noise(3000, i.into()))).collect();
        let built = in_the_directory("drives/first", CEK, before.clone());
        for (key, bytes) in &thing {
            built.put(Path::new(key), bytes).await.unwrap();
        }
        // One that is there already, so that the first pass is not the store's first.
        let there = ("there.md".to_string(), noise(500, 9));
        let other = in_the_directory("drives/second", OTHER, before.clone());
        other.put(Path::new(&there.0), &there.1).await.unwrap();
        other.pack_loose().await.unwrap();

        for steps in 0.. {
            let (fs, stop) = (before.copy(), Stop::default());
            let on = || StoppingFs { fs: fs.clone(), stop: stop.clone() };
            let (from, to) = (in_the_directory("drives/first", CEK, on()), in_the_directory("drives/second", OTHER, on()));
            stop.after(steps);
            // Until it removes, it is a copy.
            let mut removes = false;
            let ran = moved(&from, &to, &thing, &mut removes).await;
            let mut opened_before: Vec<PowerFs> = Vec::new();
            for cut in Cut::EACH {
                let at = format!("cut after {steps} steps, removing: {removes}, {cut:?}");
                let disk = fs.after_a_cut(cut);
                if opened_before.iter().any(|d| d.holds_what(&disk)) {
                    continue;
                }
                opened_before.push(disk.copy());
                let from = in_the_directory("drives/first", CEK, disk.clone());
                let to = in_the_directory("drives/second", OTHER, disk);
                let mut left = 0;
                for file in &thing {
                    let (stays, came) = (is_whole(&from, file, &at).await, is_whole(&to, file, &at).await);
                    assert!(stays || (removes && came), "{at}: {} is in neither drive", file.0);
                    assert!(came || !removes, "{at}: {} is removed, and did not come", file.0);
                    left += usize::from(!stays);
                }
                assert!(left == 0 || left == thing.len(), "{at}: {left} of the files left");
                assert!(ran.is_err() || left == thing.len(), "{at}: {left} of the files left");
                assert!(is_whole(&to, &there, &at).await, "{at}: what was there is gone");
                assert_eq!(from.deleted().await.unwrap().len(), left, "{at}: what left is not in its own drive's trash");
            }
            if !stop.is_spent() {
                ran.unwrap();
                assert!(steps > 20, "it took {steps} steps");
                break;
            }
        }
    }

    #[tokio::test]
    async fn compaction_sweeps_crash_orphaned_packs() {
        let s = store();
        s.put(Path::new("notes/kept.md"), b"still here").await.unwrap();
        s.pack_loose().await.unwrap();

        // A pass that wrote a pack and died before committing leaves exactly
        // this: a pack no superblock references.
        let orphan = format!("{PACK_PREFIX}/{}", "ab".repeat(16));
        s.inner
            .put_sealed(Path::new(&orphan), &vec![0u8; PACK_SIZE])
            .await
            .unwrap();
        assert!(pack_ids(&s).await.contains(&orphan));

        let summary = s.compact().await.unwrap().unwrap();
        assert!(summary.packs_retired >= 1);
        assert!(
            !pack_ids(&s).await.contains(&orphan),
            "crash debris survived compaction"
        );
        assert_eq!(
            s.get(Path::new("notes/kept.md")).await.unwrap().as_ref(),
            b"still here"
        );
    }

    #[tokio::test]
    async fn compaction_converges_and_does_not_churn() {
        let s = store();
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();

        s.compact().await.unwrap();
        let settled = pack_ids(&s).await;

        // A second pass must be a no-op. A pack is `PACK_SIZE` on disk however
        // little of it is live, so rewriting a sparse-but-fully-live pack into
        // another sparse pack reclaims nothing — and would repeat forever.
        let again = s.compact().await.unwrap().unwrap();
        assert_eq!(again.packs_retired, 0, "compaction churned: {again:?}");
        assert_eq!(again.packs_rewritten, 0);
        assert_eq!(pack_ids(&s).await, settled);
        assert_eq!(s.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"one");
        assert_eq!(s.get(Path::new("notes/b.md")).await.unwrap().as_ref(), b"two");
    }

    #[tokio::test]
    async fn compaction_merges_sparse_packs_into_fewer() {
        let s = store();
        // Two large files that will be mostly deleted, each paired with a small
        // survivor, sized so the pass fills more than one pack.
        s.put(Path::new("a_big.bin"), &noise(10 * 1024 * 1024, 1)).await.unwrap();
        s.put(Path::new("b_small.bin"), &noise(2 * 1024 * 1024, 2)).await.unwrap();
        s.put(Path::new("c_big.bin"), &noise(10 * 1024 * 1024, 3)).await.unwrap();
        s.put(Path::new("d_small.bin"), &noise(2 * 1024 * 1024, 4)).await.unwrap();
        s.pack_loose().await.unwrap();

        let before = pack_ids(&s).await;
        assert!(before.len() >= 2, "test needs multiple packs, got {before:?}");

        let keep_b = s.get(Path::new("b_small.bin")).await.unwrap();
        let keep_d = s.get(Path::new("d_small.bin")).await.unwrap();

        s.delete(Path::new("a_big.bin")).await.unwrap();
        s.delete(Path::new("c_big.bin")).await.unwrap();
        s.pack_loose().await.unwrap();
        let sparse: BTreeSet<String> = pack_ids(&s).await.into_iter().filter(|p| is_content_pack(p)).collect();
        assert_eq!(sparse.len(), 2, "two sparse content packs, got {sparse:?}");

        // The rewrite salvages the two survivors into one content pack. The
        // two sparse packs stay: the base names them, and the base is the
        // fallback the commit stands on (kotton #423).
        let summary = s.compact().await.unwrap().unwrap();
        assert_eq!(summary.packs_rewritten, 2, "the sparse packs were not rewritten: {summary:?}");
        let after = pack_ids(&s).await;
        let fresh: BTreeSet<String> = after.iter().filter(|p| is_content_pack(p) && !sparse.contains(*p)).cloned().collect();
        assert_eq!(fresh.len(), 1, "two sparse packs were not salvaged into one: {after:?} ({summary:?})");
        assert!(sparse.iter().all(|p| after.contains(p)), "a pack the base names was deleted: {before:?} → {after:?}");

        // Verify-before-delete's whole point: the survivors are byte-identical afterwards.
        assert_eq!(s.get(Path::new("b_small.bin")).await.unwrap(), keep_b);
        assert_eq!(s.get(Path::new("d_small.bin")).await.unwrap(), keep_d);
        assert!(matches!(
            s.get(Path::new("a_big.bin")).await,
            Err(ObjectStorageError::NotFound(_))
        ));

        // One commit later the base is no longer kept, and the next pass
        // reclaims the two sparse packs: fewer packs, one commit late.
        s.put(Path::new("e_tiny.bin"), b"e").await.unwrap();
        s.pack_loose().await.unwrap();
        s.compact().await.unwrap().unwrap();
        let after = pack_ids(&s).await;
        assert!(sparse.iter().all(|p| !after.contains(p)), "the sparse packs were not reclaimed: {after:?}");
        assert_eq!(s.get(Path::new("b_small.bin")).await.unwrap(), keep_b);
        assert_eq!(s.get(Path::new("d_small.bin")).await.unwrap(), keep_d);
        assert_eq!(s.get(Path::new("e_tiny.bin")).await.unwrap().as_ref(), b"e");
    }

    #[tokio::test]
    async fn compaction_retires_nothing_when_a_salvage_read_fails() {
        let s = store();
        s.put(Path::new("a_big.bin"), &noise(10 * 1024 * 1024, 1)).await.unwrap();
        s.put(Path::new("b_small.bin"), &noise(2 * 1024 * 1024, 2)).await.unwrap();
        s.put(Path::new("c_big.bin"), &noise(10 * 1024 * 1024, 3)).await.unwrap();
        s.put(Path::new("d_small.bin"), &noise(2 * 1024 * 1024, 4)).await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete(Path::new("a_big.bin")).await.unwrap();
        s.delete(Path::new("c_big.bin")).await.unwrap();
        s.pack_loose().await.unwrap();

        let before = pack_ids(&s).await;

        // Corrupt one pack the salvage must read — one holding a survivor's
        // content. A failure anywhere before the commit leaves every original
        // in place.
        let survivor = |p: &str| p == "b_small.bin";
        let holding = s.packs_holding(&survivor).await.unwrap().unwrap();
        let victim = holding.keys().next().unwrap().clone();
        s.inner
            .put_sealed(victim.as_path(), &vec![0u8; PACK_SIZE])
            .await
            .unwrap();

        assert!(s.compact().await.is_err(), "corruption was not refused");
        // Nothing is retired: not the packs being salvaged, and not a pack
        // nothing references either — here the first pass's index pack, whose
        // manifest the second superseded — whose sweep waits for the rewrite
        // to commit.
        assert_eq!(pack_ids(&s).await, before, "a pack was retired despite a failed pass");
    }

    // ── the history log ─────────────────────────────────────────────────────

    const K_LOG: [u8; 32] = [0x9e; 32];
    const WRITER: &str = "did:kel:zAlice";

    fn logging_store() -> TestStore {
        store().with_log(WRITER, K_LOG)
    }

    /// The segment the last pass appended, if any.
    async fn head_segment(s: &TestStore) -> Option<Segment> {
        let (_, manifest) = s.manifest().await.unwrap()?;
        let r = manifest.log.last()?;
        let framed = s.read_framed_chunk(r).await.unwrap();
        Some(Segment::from_chunk(&K_LOG, &framed).unwrap())
    }

    #[tokio::test]
    async fn a_pack_pass_appends_a_readable_segment() {
        let s = logging_store();
        s.put(Path::new("notes/a.md"), b"hello").await.unwrap();
        s.put(Path::new("notes/b.md"), b"world").await.unwrap();
        s.pack_loose().await.unwrap();

        let seg = head_segment(&s).await.expect("a segment was appended");
        assert_eq!(seg.writer, WRITER);
        assert_eq!(seg.seq, 1, "seq is the generation it committed at");
        assert!(seg.parents.is_empty(), "the first segment chains to nothing");

        let mut paths: Vec<&str> = seg.entries.iter().filter_map(|e| e.path()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["notes/a.md", "notes/b.md"]);
        assert!(seg
            .entries
            .iter()
            .all(|e| matches!(e, HistoryEntry::ObjectWrite { parent: None, .. })));
    }

    #[tokio::test]
    async fn a_store_without_a_log_appends_nothing() {
        let s = store();
        s.put(Path::new("notes/a.md"), b"hello").await.unwrap();
        s.pack_loose().await.unwrap();
        assert!(head_segment(&s).await.is_none());
    }

    #[tokio::test]
    async fn each_segment_chains_to_the_one_before_it() {
        let s = logging_store();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let first = head_segment(&s).await.unwrap();

        s.put(Path::new("b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        let second = head_segment(&s).await.unwrap();

        assert_eq!(second.seq, 2);
        assert_eq!(second.parents.len(), 1, "must name its predecessor");
        assert!(!second.parents[0].hex().is_empty());
        assert_ne!(first.seq, second.seq);
    }

    /// A segment's parent is named by what it says, so sealing the parent
    /// again, under the same key or another, leaves the later segment's parent
    /// found: for an object pass and a record append alike.
    #[tokio::test]
    async fn a_later_segments_parent_is_found_after_its_parent_is_sealed_again() {
        const ANOTHER: [u8; 32] = [0x42; 32];
        let s = logging_store();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        s.append_record_segment(&[b"row".to_vec()]).await.unwrap().unwrap();

        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert_eq!(m.log.len(), 3);
        let mut log = Vec::new();
        for r in &m.log {
            log.push(Segment::from_chunk(&K_LOG, &s.read_framed_chunk(r).await.unwrap()).unwrap());
        }

        // Each segment's parent, sealed again, is still the segment it names.
        let mut sealed_again = Vec::new();
        for (parent, child) in log.iter().zip(&log[1..]) {
            let (name, opened) = Segment::open_named(&K_LOG, &parent.to_chunk(&K_LOG).unwrap()).unwrap();
            let (elsewhere, _) = Segment::open_named(&ANOTHER, &parent.to_chunk(&ANOTHER).unwrap()).unwrap();
            assert_eq!(name, elsewhere, "sealed under another key, the parent keeps its name");
            assert_eq!(child.parents, vec![name.clone()], "seq {} lost its parent", child.seq);
            sealed_again.push((name, opened));
        }

        // Replayed over the copies sealed again, nothing is missing.
        let head = log.last().unwrap().clone();
        sealed_again.push((head.name().unwrap(), head));
        let state = crate::replay::replay(&sealed_again);
        assert!(state.missing_segments.is_empty(), "missing: {:?}", state.missing_segments);
        let mut live: Vec<&str> = state.live().map(|(p, _)| p).collect();
        live.sort_unstable();
        assert_eq!(live, ["a.md", "b.md"]);
    }

    /// A store whose current manifest reads and places its head segment in a
    /// pack that is gone, with the bytes under it for a second look.
    async fn store_with_an_unreadable_head() -> (TestStore, MemoryObjectStorage) {
        let (s, backing) = store_with_backing();
        let s = s.with_log(WRITER, K_LOG);
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let (generation, manifest) = s.manifest().await.unwrap().unwrap();
        let head = manifest.log.last().unwrap().pack_id.clone();
        // The next generation's manifest is in a pack of its own and places
        // the head where it was; then that pack goes.
        s.commit_manifest((*manifest).clone(), generation, "the fixture").await.unwrap();
        s.inner.delete_sealed(head.as_path()).await.unwrap();
        (s, backing)
    }

    /// What a committed store says, read cold from its bytes.
    async fn committed(backing: &MemoryObjectStorage) -> (u64, Manifest) {
        let (generation, manifest) = store_over(backing.clone()).with_log(WRITER, K_LOG).manifest().await.unwrap().unwrap();
        (generation, (*manifest).clone())
    }

    /// A pack pass over a head segment that cannot be read is refused, and
    /// leaves the generation, the manifest, the packs and the loose copy as
    /// they were: a segment does not claim a parent it did not read, and does
    /// not go on as though it were the first.
    #[tokio::test]
    async fn a_pack_pass_over_a_head_it_cannot_read_is_refused_and_changes_nothing() {
        let (s, backing) = store_with_an_unreadable_head().await;
        s.put(Path::new("b.md"), b"two").await.unwrap();
        let before = committed(&backing).await;
        let packs = pack_ids(&s).await;

        assert!(s.pack_loose().await.is_err(), "a write went on over a head it did not read");
        assert_eq!(committed(&backing).await, before, "the refused write moved the store");
        assert_eq!(pack_ids(&s).await, packs, "the refused write left packs behind");
        let loose: Vec<String> = s.inner.list_loose().await.unwrap().into_iter().map(|e| e.path).collect();
        assert_eq!(loose, ["b.md"], "the loose copy went");
        assert_eq!(store_over(backing).get(Path::new("b.md")).await.unwrap().as_ref(), b"two");
    }

    /// A record append over a head segment that cannot be read is refused,
    /// and leaves the generation, the manifest and the packs as they were.
    #[tokio::test]
    async fn a_record_append_over_a_head_it_cannot_read_is_refused_and_changes_nothing() {
        let (s, backing) = store_with_an_unreadable_head().await;
        let before = committed(&backing).await;
        let packs = pack_ids(&s).await;

        assert!(
            s.append_record_segment(&[b"row".to_vec()]).await.is_err(),
            "a record append went on over a head it did not read"
        );
        assert_eq!(committed(&backing).await, before, "the refused append moved the store");
        assert_eq!(pack_ids(&s).await, packs, "the refused append left packs behind");
    }

    /// What clears the refusal: a reconcile that adopts rebuilds the log from
    /// what the scan can open, and the next write goes on from it; one that
    /// adopts nothing leaves the log, and the refusal, as they were.
    #[tokio::test]
    async fn a_reconcile_that_adopts_clears_a_head_that_cannot_be_read() {
        let (s, _backing) = store_with_an_unreadable_head().await;
        assert_eq!(s.reconcile().await.unwrap().unwrap().segments_adopted, 0);
        assert!(s.append_record_segment(&[b"row".to_vec()]).await.is_err(), "adopting nothing cleared it");

        let peer = device("did:kel:zB");
        peer.put(Path::new("p.md"), b"peer").await.unwrap();
        peer.pack_loose().await.unwrap();
        ship_packs(&peer, &s).await;
        assert_eq!(s.reconcile().await.unwrap().unwrap().segments_adopted, 1);
        assert!(s.append_record_segment(&[b"row".to_vec()]).await.unwrap().is_some(), "adopting did not clear it");
    }

    /// A rewrite records the version it superseded — the parent link that makes
    /// a later concurrent edit detectable as a fact rather than a guess.
    #[tokio::test]
    async fn a_rewrite_records_its_parent_version() {
        let s = logging_store();
        s.put(Path::new("f.md"), b"first").await.unwrap();
        s.pack_loose().await.unwrap();
        let v1 = match &head_segment(&s).await.unwrap().entries[0] {
            HistoryEntry::ObjectWrite { digest, .. } => digest.clone(),
            other => panic!("expected a write, got {other:?}"),
        };

        s.put(Path::new("f.md"), b"second").await.unwrap();
        s.pack_loose().await.unwrap();
        match &head_segment(&s).await.unwrap().entries[0] {
            HistoryEntry::ObjectWrite { parent, digest, .. } => {
                assert_eq!(parent.as_deref(), Some(v1.as_str()));
                assert_ne!(digest, &v1, "new content, new version");
            }
            other => panic!("expected a write, got {other:?}"),
        }
    }

    /// The defect the log exists to fix: a delete becomes a recorded fact
    /// naming what it removed, not an absence to be re-inferred.
    #[tokio::test]
    async fn a_delete_is_recorded_as_an_entry_naming_its_parent() {
        let s = logging_store();
        s.put(Path::new("gone.txt"), b"bye").await.unwrap();
        s.pack_loose().await.unwrap();
        let v1 = match &head_segment(&s).await.unwrap().entries[0] {
            HistoryEntry::ObjectWrite { digest, .. } => digest.clone(),
            other => panic!("expected a write, got {other:?}"),
        };

        s.delete(Path::new("gone.txt")).await.unwrap();
        s.pack_loose().await.unwrap();
        match &head_segment(&s).await.unwrap().entries[0] {
            HistoryEntry::ObjectDelete { path, parent, .. } => {
                assert_eq!(path, "gone.txt");
                assert_eq!(parent.as_deref(), Some(v1.as_str()));
            }
            other => panic!("expected a delete, got {other:?}"),
        }
    }

    // ── the record log seam ─────────────────────────────────────────────────

    /// A record segment lands beside object segments, leaves file state
    /// untouched, surfaces its rows intact, and does not disturb object
    /// reconcile — the four things the producer/consumer seam must guarantee.
    #[tokio::test]
    async fn a_record_segment_is_appended_and_surfaced_beside_objects() {
        let s = logging_store();

        // An object pass first, so record and object segments coexist.
        s.put(Path::new("notes/a.md"), b"hello").await.unwrap();
        s.pack_loose().await.unwrap();

        let seq = s
            .append_record_segment(&[b"row-1".to_vec(), b"row-2".to_vec()])
            .await
            .unwrap()
            .expect("a logging store appends a record segment");
        assert_eq!(seq, 2, "seq is the generation it committed at, after the gen-1 pack pass");

        // A record commit does not disturb file state.
        assert_eq!(s.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"hello");

        // The rows are surfaced intact and attributed.
        let surfaced = s.scan_record_segments().await.unwrap();
        assert_eq!(surfaced.len(), 1);
        assert_eq!(surfaced[0].writer, WRITER);
        assert_eq!(surfaced[0].seq, 2);
        assert_eq!(surfaced[0].rows, vec![b"row-1".to_vec(), b"row-2".to_vec()]);

        // Object reconcile still rebuilds the file, ignoring the record segment
        // it now carries in the log.
        s.reconcile().await.unwrap();
        assert_eq!(s.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"hello");
    }

    /// Records can be logged before any object is ever packed, and successive
    /// segments surface in `(writer, seq)` order.
    #[tokio::test]
    async fn record_segments_surface_in_seq_order() {
        let s = logging_store();
        assert_eq!(s.append_record_segment(&[b"first".to_vec()]).await.unwrap(), Some(1));
        assert_eq!(s.append_record_segment(&[b"second".to_vec()]).await.unwrap(), Some(2));

        let surfaced = s.scan_record_segments().await.unwrap();
        assert_eq!(surfaced.len(), 2);
        assert_eq!((surfaced[0].seq, &surfaced[0].rows), (1, &vec![b"first".to_vec()]));
        assert_eq!((surfaced[1].seq, &surfaced[1].rows), (2, &vec![b"second".to_vec()]));
    }

    /// The two no-op paths: an empty batch writes nothing, and a store with no
    /// log (a blind storage node) cannot append or read record history at all.
    #[tokio::test]
    async fn appending_no_rows_or_without_a_log_is_a_no_op() {
        let s = logging_store();
        assert_eq!(s.append_record_segment(&[]).await.unwrap(), None);
        assert!(s.scan_record_segments().await.unwrap().is_empty());

        let no_log = store();
        assert_eq!(no_log.append_record_segment(&[b"x".to_vec()]).await.unwrap(), None);
        assert!(no_log.scan_record_segments().await.unwrap().is_empty());
    }

    /// Every readable segment anywhere in the pack set — what a reader
    /// reconstructing the log actually has to do.
    async fn all_segments(s: &TestStore) -> Vec<(SegmentName, Segment)> {
        let mut out = Vec::new();
        for m in s.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            if m.is_dir {
                continue;
            }
            let blob = s.inner.get_sealed(Path::new(&m.key)).await.unwrap();
            let Ok(plaintext) = open_pack(&s.k_pack, &blob) else {
                continue;
            };
            for (_, framed) in scan_chunks(&plaintext) {
                if let Ok(named) = Segment::open_named(&K_LOG, framed) {
                    out.push(named);
                }
            }
        }
        out
    }

    /// Compaction must not destroy history. Segments are not in the manifest,
    /// so a liveness calculation built only from file chunks sweeps the packs
    /// holding them — silently, and non-deterministically, since a segment
    /// usually shares a pack with the manifest that *is* protected.
    #[tokio::test]
    async fn compaction_preserves_history_it_cannot_collect() {
        let s = logging_store();
        s.put(Path::new("gone.txt"), b"bye").await.unwrap();
        s.pack_loose().await.unwrap();

        s.delete(Path::new("gone.txt")).await.unwrap();
        s.put(Path::new("keep.txt"), b"hi").await.unwrap();
        s.pack_loose().await.unwrap();
        let head_before = head_segment(&s).await.unwrap();
        let segments_before = all_segments(&s).await.len();
        assert_eq!(segments_before, 2, "two passes, two segments");

        s.compact().await.unwrap();

        // The head still resolves, and points at the same segment.
        assert_eq!(
            head_segment(&s).await.expect("log head survived compaction"),
            head_before
        );
        // And the whole chain is still there, not just the head. A segment
        // the rewrite salvaged is in two packs until the pack it came from is
        // reclaimed (kotton #423), and is one segment.
        let after: Vec<(SegmentName, Segment)> = {
            let mut seen = BTreeSet::new();
            all_segments(&s).await.into_iter().filter(|(d, _)| seen.insert(d.clone())).collect()
        };
        assert_eq!(after.len(), segments_before, "compaction collected history");

        // The surviving log still reproduces the store's state.
        let state = crate::replay::replay(&after);
        let live: Vec<&str> = state.live().map(|(p, _)| p).collect();
        assert_eq!(live, ["keep.txt"]);
    }

    /// End to end: what the log says the tree is must be what the store says it
    /// is. This is the property the whole mechanism rests on.
    #[tokio::test]
    async fn replaying_the_log_reproduces_the_stores_own_state() {
        let s = logging_store();
        s.put(Path::new("keep/a.md"), b"alpha").await.unwrap();
        s.put(Path::new("drop/b.md"), b"beta").await.unwrap();
        s.pack_loose().await.unwrap();
        let seg1 = head_segment(&s).await.unwrap();

        s.delete(Path::new("drop/b.md")).await.unwrap();
        s.put(Path::new("keep/c.md"), b"gamma").await.unwrap();
        s.pack_loose().await.unwrap();
        let seg2 = head_segment(&s).await.unwrap();

        let state = crate::replay::replay(&[
            (seg2.parents[0].clone(), seg1),
            (SegmentName::from_hex("head"), seg2),
        ]);
        let mut live: Vec<&str> = state.live().map(|(p, _)| p).collect();
        live.sort_unstable();
        assert_eq!(live, ["keep/a.md", "keep/c.md"]);
        assert!(!state.has_conflicts(), "one writer cannot conflict with itself");

        // And it agrees with the manifest the same pass committed.
        let (_, manifest) = s.manifest().await.unwrap().unwrap();
        let mut packed: Vec<&str> = manifest.files.keys().map(|k| k.as_str()).collect();
        packed.sort_unstable();
        assert_eq!(live, packed);
    }

    // ── snapshotting ────────────────────────────────────────────────────────

    /// Everything is inside the window, so collapsing would spend granularity
    /// for nothing.
    #[tokio::test]
    async fn a_snapshot_of_only_recent_history_is_a_no_op() {
        let s = logging_store();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();

        let out = s.snapshot(DEFAULT_KEEP_FULL_SECS, &[]).await.unwrap().unwrap();
        assert_eq!(out.segments_subsumed, 0);
        assert_eq!(out.segments_retained, 1);
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert_eq!(m.log.len(), 1, "the log was not rewritten");
    }

    /// The mechanism: history older than the window collapses into one segment,
    /// and the log stops growing.
    #[tokio::test]
    async fn a_snapshot_subsumes_history_older_than_the_window() {
        let s = logging_store();
        for (path, body) in [("a.md", "one"), ("b.md", "two"), ("c.md", "three")] {
            s.put(Path::new(path), body.as_bytes()).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        s.delete(Path::new("b.md")).await.unwrap();
        s.pack_loose().await.unwrap();
        let (_, before) = s.manifest().await.unwrap().unwrap();
        assert_eq!(before.log.len(), 4);

        // keep_full = 0 puts every existing segment outside the window.
        let out = s.snapshot(0, &[]).await.unwrap().unwrap();
        assert_eq!(out.segments_subsumed, 4);
        assert_eq!(out.segments_retained, 0);
        assert_eq!(out.files_captured, 2, "b.md was deleted");

        let (_, after) = s.manifest().await.unwrap().unwrap();
        assert_eq!(after.log.len(), 1, "the log collapsed to the snapshot");

        // The snapshot alone reproduces the state, and the delete does not
        // come back — it is absent from the base rather than asserted against.
        let seg = head_segment(&s).await.unwrap();
        let state = crate::replay::replay(&[(SegmentName::from_hex("snap"), seg)]);
        let mut live: Vec<&str> = state.live().map(|(p, _)| p).collect();
        live.sort_unstable();
        assert_eq!(live, ["a.md", "c.md"]);

        // And the files themselves still read.
        assert_eq!(s.get(Path::new("a.md")).await.unwrap().as_ref(), b"one");
        assert!(matches!(
            s.get(Path::new("b.md")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    /// Subsumed segments are no longer live, so compaction may reclaim them —
    /// which is the whole point of the log list being the liveness set.
    #[tokio::test]
    async fn subsumed_segments_become_collectable() {
        let s = logging_store();
        for (path, body) in [("a.md", "one"), ("b.md", "two")] {
            s.put(Path::new(path), body.as_bytes()).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        let all_before = all_segments(&s).await.len();
        s.snapshot(0, &[]).await.unwrap();

        // Still on disk — snapshotting decides deadness, compaction reclaims.
        assert!(all_segments(&s).await.len() > 1);
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert_eq!(m.log.len(), 1);
        assert!(all_before >= 2);

        // Compaction is now free to drop them, and the snapshot survives.
        s.compact().await.unwrap();
        let head = head_segment(&s).await.expect("the snapshot is still live");
        assert!(!head.entries.is_empty());
        assert_eq!(s.get(Path::new("a.md")).await.unwrap().as_ref(), b"one");
    }

    /// A snapshot's parents are what it subsumed, so their absence must not
    /// read as "you are missing history". Without the flag every replay after
    /// the first snapshot would report the whole collected log as missing.
    #[tokio::test]
    async fn a_snapshots_subsumed_parents_are_not_reported_missing() {
        let s = logging_store();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        s.snapshot(0, &[]).await.unwrap();

        let head = head_segment(&s).await.unwrap();
        assert!(head.snapshot, "a snapshot must say so");
        assert!(!head.parents.is_empty(), "it did subsume segments");

        let state = crate::replay::replay(&[(SegmentName::from_hex("snap"), head)]);
        assert!(
            state.missing_segments.is_empty(),
            "collected history reported as missing: {:?}",
            state.missing_segments
        );
    }

    /// A snapshot names what it subsumed as a later segment names its parent:
    /// by what each says, not by the chunk the manifest placed it in.
    #[tokio::test]
    async fn a_snapshots_parents_are_the_names_of_what_it_subsumed() {
        let s = logging_store();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();

        let (_, before) = s.manifest().await.unwrap().unwrap();
        let mut names = Vec::new();
        for r in &before.log {
            let framed = s.read_framed_chunk(r).await.unwrap();
            // Sealed again, a subsumed segment is still the one the snapshot names.
            let again = Segment::from_chunk(&K_LOG, &framed).unwrap().to_chunk(&K_LOG).unwrap();
            names.push(Segment::open_named(&K_LOG, &again).unwrap().0);
        }
        assert_eq!(names.len(), 2);

        let out = s.snapshot(0, &[]).await.unwrap().unwrap();
        assert_eq!(out.segments_subsumed, 2);
        let head = head_segment(&s).await.unwrap();
        assert!(head.snapshot);
        assert_eq!(head.parents, names, "a snapshot's parents name what it subsumed");
    }

    /// `purge` erases the record, not just the bytes — a file's whole history
    /// stops existing, which is what makes generous retention safe to default
    /// to.
    #[tokio::test]
    async fn purge_erases_a_paths_entire_history() {
        let s = logging_store();
        s.put(Path::new("secret.txt"), b"sensitive").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("secret.txt"), b"revised").await.unwrap();
        s.put(Path::new("keep.txt"), b"unrelated").await.unwrap();
        s.pack_loose().await.unwrap();

        // Ordinary deletion is non-destructive: the history still names it.
        s.delete(Path::new("secret.txt")).await.unwrap();
        s.pack_loose().await.unwrap();
        assert!(all_segments(&s)
            .await
            .iter()
            .any(|(_, seg)| seg.entries.iter().any(|e| e.path() == Some("secret.txt"))));

        s.purge(Path::new("secret.txt")).await.unwrap().unwrap();

        // The live log mentions it nowhere — not as a write, not as a delete.
        let (_, manifest) = s.manifest().await.unwrap().unwrap();
        assert!(!manifest.files.contains_key("secret.txt"));
        for r in &manifest.log {
            let framed = s.read_framed_chunk(r).await.unwrap();
            let seg = Segment::from_chunk(&K_LOG, &framed).unwrap();
            assert!(
                seg.entries.iter().all(|e| e.path() != Some("secret.txt")),
                "a live segment still names the purged path"
            );
        }

        // The unrelated file is untouched.
        assert_eq!(
            s.get(Path::new("keep.txt")).await.unwrap().as_ref(),
            b"unrelated"
        );
        assert!(matches!(
            s.get(Path::new("secret.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    /// Purging a live file removes it, not merely its past.
    #[tokio::test]
    async fn purge_removes_a_file_that_still_exists() {
        let s = logging_store();
        s.put(Path::new("live.txt"), b"here").await.unwrap();
        s.put(Path::new("other.txt"), b"stays").await.unwrap();
        s.pack_loose().await.unwrap();

        s.purge(Path::new("live.txt")).await.unwrap().unwrap();
        assert!(matches!(
            s.get(Path::new("live.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
        assert_eq!(s.get(Path::new("other.txt")).await.unwrap().as_ref(), b"stays");

        let state = crate::replay::replay(&[(SegmentName::from_hex("snap"), head_segment(&s).await.unwrap())]);
        let live: Vec<&str> = state.live().map(|(p, _)| p).collect();
        assert_eq!(live, ["other.txt"]);
    }

    /// A store with no log cannot snapshot, and neither can one with no keys.
    #[tokio::test]
    async fn a_store_without_a_log_cannot_snapshot() {
        let s = store();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        assert!(s.snapshot(0, &[]).await.unwrap().is_none());
    }

    /// The record payloads a segment carries, in order.
    fn record_rows_of(seg: &Segment) -> Vec<Vec<u8>> {
        seg.entries
            .iter()
            .filter_map(|e| match e {
                HistoryEntry::Record { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .collect()
    }

    /// The record half of a snapshot: it replaces the record versions
    /// in the segments it subsumes with the caller's current merged state, so the
    /// log stops growing while the current row survives — the object and record
    /// domains collapse in one segment.
    #[tokio::test]
    async fn a_record_snapshot_replaces_subsumed_record_versions() {
        let s = logging_store();
        // Two logged versions of one record, across two segments, plus an object,
        // so the snapshot spans both domains.
        s.append_record_segment(&[b"note@v1".to_vec()]).await.unwrap();
        s.append_record_segment(&[b"note@v2".to_vec()]).await.unwrap();
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();

        // keep_full = 0 subsumes every segment; the caller supplies only the
        // current record version as the base.
        let out = s.snapshot(0, &[b"note@v2".to_vec()]).await.unwrap().unwrap();
        assert_eq!(out.segments_subsumed, 3);
        assert_eq!(out.files_captured, 1);
        assert_eq!(out.records_captured, 1);

        // The live log is one segment — the snapshot — and it carries only the
        // current record version; v1 was subsumed with its segment.
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert_eq!(m.log.len(), 1, "the log collapsed to the snapshot");
        let snap = head_segment(&s).await.unwrap();
        assert!(snap.snapshot);
        assert_eq!(record_rows_of(&snap), vec![b"note@v2".to_vec()]);
        assert_eq!(s.get(Path::new("a.md")).await.unwrap().as_ref(), b"one");

        // Compaction reclaims the subsumed segments; the snapshot's record base
        // survives it. That the bound is realized, not the history, is the point.
        s.compact().await.unwrap();
        let snap = head_segment(&s).await.expect("the snapshot survives compaction");
        assert_eq!(record_rows_of(&snap), vec![b"note@v2".to_vec()]);
    }

    /// `purge` erases one object path, but the record entries sharing its log
    /// belong to a different domain and are carried forward verbatim —
    /// erasing a file must not silently discard the records stored beside it.
    #[tokio::test]
    async fn purge_carries_record_history_forward() {
        let s = logging_store();
        s.append_record_segment(&[b"keep-1".to_vec(), b"keep-2".to_vec()])
            .await
            .unwrap();
        s.put(Path::new("secret.txt"), b"sensitive").await.unwrap();
        s.put(Path::new("keep.txt"), b"unrelated").await.unwrap();
        s.pack_loose().await.unwrap();

        let out = s.purge(Path::new("secret.txt")).await.unwrap().unwrap();
        assert_eq!(out.records_captured, 2, "the record entries are carried, not dropped");

        // The object path is gone from the live log…
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert!(!m.files.contains_key("secret.txt"));
        assert!(matches!(
            s.get(Path::new("secret.txt")).await,
            Err(ObjectStorageError::NotFound(_))
        ));

        // …but the records that shared the log survive verbatim in the snapshot,
        // through compaction.
        let mut rows = record_rows_of(&head_segment(&s).await.unwrap());
        rows.sort();
        assert_eq!(rows, vec![b"keep-1".to_vec(), b"keep-2".to_vec()]);
        assert_eq!(s.get(Path::new("keep.txt")).await.unwrap().as_ref(), b"unrelated");

        s.compact().await.unwrap();
        let mut rows = record_rows_of(&head_segment(&s).await.expect("snapshot survives compaction"));
        rows.sort();
        assert_eq!(rows, vec![b"keep-1".to_vec(), b"keep-2".to_vec()]);
    }

    // ── log-driven reconciliation: two devices ──────────────────────────────

    /// A device in the same fleet: same keys, its own disk, its own writer DID.
    fn device(writer: &str) -> TestStore {
        store().with_log(writer, K_LOG)
    }

    /// What replication does — move packs. Superblocks stay device-local, which
    /// is the point: each device keeps its own root and merges by replaying.
    async fn ship_packs(from: &TestStore, to: &TestStore) {
        for m in from
            .inner
            .list_sealed(Path::new(PACK_PREFIX))
            .await
            .unwrap()
        {
            if m.is_dir {
                continue;
            }
            let blob = from.inner.get_sealed(Path::new(&m.key)).await.unwrap();
            to.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
        }
    }

    /// Seal `framed` alone into an index pack named by `n`, so a small `n`
    /// sorts it ahead of every pack the store wrote.
    async fn plant_index_chunk(s: &TestStore, n: u32, framed: &[u8]) {
        let (blob, _) = crate::pack::seal_pack(&derive_pack_key(&CEK), &[framed]).unwrap();
        let holder = format!("{PACK_PREFIX}/{n:032x}");
        s.inner.put_sealed(Path::new(&holder), &blob).await.unwrap();
    }

    /// A segment sealed again is another chunk and the same segment: the
    /// device that holds it adopts none of its copies, and a device that holds
    /// none adopts it once, with no write shown as its own concurrent twin.
    #[tokio::test]
    async fn a_reconcile_adopts_a_segment_once_however_many_times_it_was_sealed() {
        let a = device("did:kel:zA");
        a.put(Path::new("a.md"), b"alpha").await.unwrap();
        a.pack_loose().await.unwrap();
        let head = head_segment(&a).await.unwrap();
        // Copies sealed again, in packs the scan meets before the one the
        // manifest places the segment in.
        for n in 1..=3 {
            plant_index_chunk(&a, n, &head.to_chunk(&K_LOG).unwrap()).await;
        }

        let ra = a.reconcile().await.unwrap().unwrap();
        assert_eq!(ra.segments_adopted, 0, "a copy sealed again was adopted as a new segment");
        assert_eq!(ra.generation, Some(1), "nothing to adopt, nothing committed");

        let b = device("did:kel:zB");
        ship_packs(&a, &b).await;
        let rb = b.reconcile().await.unwrap().unwrap();
        assert_eq!(rb.segments_adopted, 1, "one segment, however many seals");
        assert_eq!(rb.conflicts, 0, "a write shown as its own twin");
        let (_, mb) = b.manifest().await.unwrap().unwrap();
        assert_eq!(mb.log.len(), 1);
        assert_eq!(b.get(Path::new("a.md")).await.unwrap().as_ref(), b"alpha");
        assert_eq!(b.reconcile().await.unwrap().unwrap().segments_adopted, 0);
    }

    /// Two devices writing independently converge on the union — no listing
    /// comparison, no timestamp arbitration.
    #[tokio::test]
    async fn two_devices_converge_by_replaying_each_others_segments() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("from_a.md"), b"alpha").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("from_b.md"), b"bravo").await.unwrap();
        b.pack_loose().await.unwrap();

        ship_packs(&a, &b).await;
        ship_packs(&b, &a).await;
        let ra = a.reconcile().await.unwrap().unwrap();
        let rb = b.reconcile().await.unwrap().unwrap();
        assert_eq!(ra.segments_adopted, 1);
        assert_eq!(rb.segments_adopted, 1);
        assert_eq!(ra.paths_pending_content, 0);
        assert_eq!(rb.paths_pending_content, 0);

        for s in [&a, &b] {
            assert_eq!(s.get(Path::new("from_a.md")).await.unwrap().as_ref(), b"alpha");
            assert_eq!(s.get(Path::new("from_b.md")).await.unwrap().as_ref(), b"bravo");
        }
    }

    /// The headline defect, fixed end to end: a delete on one device removes the
    /// file on the other instead of the other copying it back.
    #[tokio::test]
    async fn a_delete_propagates_between_devices_and_does_not_resurrect() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("shared.md"), b"content").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();
        assert_eq!(b.get(Path::new("shared.md")).await.unwrap().as_ref(), b"content");

        a.delete(Path::new("shared.md")).await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        assert!(
            matches!(
                b.get(Path::new("shared.md")).await,
                Err(ObjectStorageError::NotFound(_))
            ),
            "the delete did not propagate"
        );

        // And it stays deleted: shipping again and reconciling again must not
        // resurrect it, which is exactly what a listing diff would do.
        ship_packs(&b, &a).await;
        b.reconcile().await.unwrap();
        assert!(matches!(
            b.get(Path::new("shared.md")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    /// Written, deleted, and written again with the same contents: the file is
    /// there on the device that did it, once it replays its own log, and on the
    /// other. The other device either follows each step or was away from the
    /// first write on and gets the delete and the write together.
    #[tokio::test]
    async fn a_file_put_back_after_its_delete_stays_on_both_devices() {
        let path = Path::new("shared.md");
        for away in [false, true] {
            let a = device("did:kel:zA");
            let b = device("did:kel:zB");
            a.put(path, b"content").await.unwrap();
            a.pack_loose().await.unwrap();
            ship_packs(&a, &b).await;
            b.reconcile().await.unwrap();

            a.delete(path).await.unwrap();
            a.pack_loose().await.unwrap();
            if !away {
                ship_packs(&a, &b).await;
                b.reconcile().await.unwrap();
                assert!(matches!(b.get(path).await, Err(ObjectStorageError::NotFound(_))));
            }
            a.put(path, b"content").await.unwrap();
            a.pack_loose().await.unwrap();

            // A device replays its log when a peer's segment arrives.
            b.put(Path::new("from_b.md"), b"bravo").await.unwrap();
            b.pack_loose().await.unwrap();
            ship_packs(&a, &b).await;
            ship_packs(&b, &a).await;
            for (s, which) in [(&a, "the device that put it back"), (&b, "the other device")] {
                assert!(s.reconcile().await.unwrap().unwrap().segments_adopted > 0);
                assert_eq!(
                    s.get(path).await.ok().as_deref(),
                    Some(&b"content"[..]),
                    "{which} lost the file (other device away: {away})"
                );
            }
        }
    }

    // ── files deleted and kept ──────────────────────────────────────────────

    const TRIP: &str = "files/notes/trip.md";

    /// `s` holds `content` at `key`, or no file for `None`.
    async fn holds(s: &TestStore, key: &str, content: Option<&[u8]>, when: &str) {
        let read = match s.get(Path::new(key)).await {
            Ok(bytes) => Some(bytes.to_vec()),
            Err(ObjectStorageError::NotFound(_)) => None,
            Err(e) => panic!("{when}: {e}"),
        };
        assert!(read.as_deref() == content, "{when}: {key} holds {:?}", read.map(|b| b.len()));
    }

    /// Write `content` at `key`, packed, stamped `at`.
    async fn write_at(s: &TestStore, key: &str, content: &[u8], at: u64) {
        let (base_gen, reading, base) = s.base().await.unwrap();
        let mut writer = PackWriter::content(Arc::clone(&s.inner), s.k_pack);
        let framed = frame_chunk(ChunkKind::Data, content);
        let digest = chunk_digest(&framed);
        let chunks = vec![writer.push(framed, &digest).await.unwrap()];
        let mut next = base.clone();
        let entry = FileEntry { size: content.len() as u64, modified: Some(at), chunks, keep_versions: false };
        next.files.insert(key.to_owned(), entry);
        let change =
            Change { next, written: vec![key.to_owned()], ..Change::default() };
        let done = s.commit_change(&mut writer, (base_gen, &reading, &base), change, "test").await.unwrap();
        assert!(done.is_ok());
    }

    async fn deleted_ids(s: &TestStore) -> Vec<String> {
        s.deleted().await.unwrap().into_iter().map(|d| d.id).collect()
    }

    fn at_its_place(id: &str) -> PutBack {
        PutBack { id: id.to_owned(), to: None }
    }

    /// One exchange through a drive that holds no key: `from`'s packs onto it,
    /// and all it holds onto `to`, which then reconciles.
    async fn through(drive: &MemoryObjectStorage, from: &TestStore, to: &TestStore) {
        for m in from.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            let blob = from.inner.get_sealed(Path::new(&m.key)).await.unwrap();
            assert!(has_its_fixed_size(&m.key, blob.len() as u64), "a drive was handed {} of {}", m.key, blob.len());
            drive.put_sealed(Path::new(&m.key), &blob).await.unwrap();
        }
        for m in drive.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            let blob = drive.get_sealed(Path::new(&m.key)).await.unwrap();
            to.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
        }
        to.reconcile().await.unwrap().unwrap();
    }

    async fn content_packs(s: &TestStore) -> BTreeSet<String> {
        let listed = s.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap();
        listed.into_iter().map(|m| m.key).filter(|k| is_content_pack(k)).collect()
    }

    /// **Each change to a file of the person's is one a pass has yet to send**, whatever made it, until
    /// one that began after it has sent it; what the daemon keeps beside them, and what a pass itself
    /// writes, is none.
    #[tokio::test]
    async fn a_change_is_unsent_until_a_pass_that_began_after_it() {
        let s = logging_store();
        let changes = s.changes().unwrap();
        s.put(Path::new(TRIP), b"one").await.unwrap();
        assert_eq!(changes.is_any_unsent(), None, "no pass has sent anything");
        let sent = || changes.sent(changes.made());
        sent();
        assert_eq!(changes.is_any_unsent(), Some(false));

        let made = changes.made();
        s.put(Path::new(TRIP), b"two").await.unwrap();
        changes.sent(made);
        assert_eq!(changes.is_any_unsent(), Some(true), "the pass began before it");
        s.pack_loose().await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(true), "packed is not sent");
        sent();
        s.put(Path::new("daemon/marks"), b"none of theirs").await.unwrap();
        s.pack_loose().await.unwrap();
        s.append_record_segment(&[b"a row".to_vec()]).await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(false));

        s.rename(Path::new(TRIP), Path::new("files/notes/other.md"), 4096).await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(true), "renamed");
        sent();
        s.delete_kept(&[Path::new("files/notes/other.md")]).await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(true), "deleted");
        sent();
        s.put(Path::new(TRIP), b"three").await.unwrap();
        s.pack_loose().await.unwrap();
        sent();
        s.delete(Path::new(TRIP)).await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(true), "deleted, and not kept to be put back");
        sent();
        let mut sink = s.begin_stream(Path::new(TRIP)).await.unwrap().unwrap();
        sink.push(b"four").await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(false), "nothing is there yet");
        sink.commit().await.unwrap();
        assert_eq!(changes.is_any_unsent(), Some(true), "streamed");
    }

    /// A file deleted a second after it was written, before any pass, is kept
    /// whole and put back whole, with no chunk of it written again.
    #[tokio::test]
    async fn a_file_deleted_while_loose_is_put_back_whole() {
        let s = logging_store();
        let content = noise(300_000, 7);
        s.put(Path::new(TRIP), &content).await.unwrap();
        let before = now_secs().unwrap();
        s.delete_kept(&[Path::new(TRIP)]).await.unwrap();

        holds(&s, TRIP, None, "deleted").await;
        assert!(s.list(Path::new("files")).await.unwrap().is_empty());
        assert!(matches!(s.metadata(Path::new(TRIP)).await, Err(ObjectStorageError::NotFound(_))));
        assert!(s.packs_holding(&|_| true).await.unwrap().unwrap().is_empty());
        let kept = s.deleted().await.unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0].path.as_str(), kept[0].size), (TRIP, 300_000));
        let held_since = kept[0].expires - DELETED_KEPT_SECS;
        assert!((before..=now_secs().unwrap()).contains(&held_since), "the term runs from {held_since}, not the clock's second");

        let before = content_packs(&s).await;
        assert!(s.put_back(&[at_its_place(&kept[0].id)]).await.unwrap().is_empty());
        holds(&s, TRIP, Some(&content), "put back").await;
        assert!(s.deleted().await.unwrap().is_empty());
        assert_eq!(content_packs(&s).await, before, "put back wrote content again");
        assert!(matches!(
            s.delete_kept(&[Path::new("files/none.md")]).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    /// Nothing before the term reclaims a deleted file's bytes: not a snapshot
    /// that keeps no history in full, not compaction, however many. When it is
    /// let go they are reclaimed as any dead chunk is.
    #[tokio::test]
    async fn a_deleted_file_is_held_through_snapshots_and_compactions_until_its_term() {
        let s = logging_store();
        let now = now_secs().unwrap();
        // Three packs each mostly dead but for the deleted file, so the pass
        // moves its chunks.
        let mut want = Vec::new();
        for n in 0..3u64 {
            let path = format!("files/kept-{n}.bin");
            let content = noise(200_000, 40 + n);
            write_at(&s, &path, &content, now - 60).await;
            want.push((path, content));
        }
        let keys: Vec<&Path> = want.iter().map(|(p, _)| Path::new(p)).collect();
        s.delete_kept_at(&keys, Some(now)).await.unwrap();
        let mut moved = 0;
        for _ in 0..3 {
            s.snapshot(0, &[]).await.unwrap().unwrap();
            moved += s.compact().await.unwrap().unwrap().packs_rewritten;
        }
        assert!(moved > 0, "no pass moved a deleted file's chunks, so this shows nothing");
        assert_eq!(s.expire_deleted(DELETED_KEPT_SECS, now + DELETED_KEPT_SECS - 1).await.unwrap(), 0);

        // A reconcile rebuilds the same list out of the log the snapshot left.
        let ids = deleted_ids(&s).await;
        let other = device("did:kel:zOther");
        other.put(Path::new("files/other.md"), b"other").await.unwrap();
        other.pack_loose().await.unwrap();
        ship_packs(&other, &s).await;
        s.reconcile().await.unwrap();
        assert_eq!(deleted_ids(&s).await, ids);

        s.put_back(&[at_its_place(&ids[0])]).await.unwrap();
        let back = s.list(Path::new("files")).await.unwrap();
        let (path, content) = want.iter().find(|(p, _)| back.iter().any(|m| m.key == *p)).unwrap();
        holds(&s, path, Some(content), "put back after the passes").await;

        assert_eq!(s.expire_deleted(DELETED_KEPT_SECS, now + DELETED_KEPT_SECS).await.unwrap(), 2);
        assert!(s.deleted().await.unwrap().is_empty());
        s.remove_owed().await.unwrap();
        assert_eq!(s.manifest().await.unwrap().unwrap().1.version, 1);
    }

    /// A folder is one commit and one segment, whatever is in it, and each
    /// file in it returns by its own id. The folder's own entry goes with it
    /// and is not kept.
    #[tokio::test]
    async fn a_folder_is_deleted_in_one_commit() {
        let s = logging_store();
        let folder = crate::fs_view::folder_key("files/trip");
        for key in ["files/trip/a.md", "files/trip/deep/b.md", folder.as_str(), "files/trip.md"] {
            s.inner.put(Path::new(key), key.as_bytes()).await.unwrap();
        }
        s.pack_loose().await.unwrap();
        let (before, _) = s.manifest().await.unwrap().unwrap();
        let keys = ["files/trip/a.md", "files/trip/deep/b.md", folder.as_str()].map(Path::new);
        s.delete_kept(&keys).await.unwrap();
        let (after, manifest) = s.manifest().await.unwrap().unwrap();
        assert_eq!(after, before + 1, "a folder took more than one commit");
        assert_eq!(head_segment(&s).await.unwrap().entries.len(), 3);
        assert_eq!(manifest.files.keys().collect::<Vec<_>>(), ["files/trip.md"]);
        let kept: Vec<String> = s.deleted().await.unwrap().into_iter().map(|d| d.path).collect();
        assert_eq!(kept, ["files/trip/a.md", "files/trip/deep/b.md"]);

        let back: Vec<PutBack> = deleted_ids(&s).await.iter().map(|id| at_its_place(id)).collect();
        assert!(s.put_back(&back).await.unwrap().is_empty());
        assert_eq!(s.manifest().await.unwrap().unwrap().0, after + 1);
        holds(&s, "files/trip/deep/b.md", Some(b"files/trip/deep/b.md"), "put back").await;
    }

    /// Put back where a file now is leaves both as they are and says so, the
    /// file packed or still loose. At another name in the folder, both are
    /// there; outside the folder it is refused.
    #[tokio::test]
    async fn put_back_onto_a_taken_place_leaves_both() {
        for packed in [true, false] {
            let s = logging_store();
            s.put(Path::new(TRIP), b"first").await.unwrap();
            s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
            s.put(Path::new(TRIP), b"second").await.unwrap();
            if packed {
                s.pack_loose().await.unwrap();
            }
            let ids = deleted_ids(&s).await;
            assert_eq!(s.put_back(&[at_its_place(&ids[0])]).await.unwrap(), ids);
            holds(&s, TRIP, Some(b"second"), "left").await;
            assert_eq!(deleted_ids(&s).await, ids);
            // What was asked for with it goes back, in one commit.
            let free = ["files/free", "files/notes/free"];
            for key in free {
                s.put(Path::new(key), key.as_bytes()).await.unwrap();
            }
            s.delete_kept(&free.map(Path::new)).await.unwrap();
            let mut back: Vec<PutBack> = deleted_ids(&s).await.iter().map(|id| at_its_place(id)).collect();
            back.push(at_its_place("del-none"));
            let before = s.manifest().await.unwrap().unwrap().0;
            assert_eq!(s.put_back(&back).await.unwrap(), [ids[0].as_str(), "del-none"]);
            assert_eq!(s.manifest().await.unwrap().unwrap().0, before + 1);
            for key in free {
                holds(&s, key, Some(key.as_bytes()), "asked for beside one that was left").await;
            }
            holds(&s, TRIP, Some(b"second"), "left").await;
            assert_eq!(deleted_ids(&s).await, ids);

            let to = |key: &str| [PutBack { id: ids[0].clone(), to: Some(key.into()) }];
            assert!(matches!(
                s.put_back(&to("files/elsewhere/trip.md")).await,
                Err(ObjectStorageError::InvalidKey(_))
            ));
            assert_eq!(deleted_ids(&s).await, ids);
            assert!(s.put_back(&to("files/notes/trip 2.md")).await.unwrap().is_empty());
            holds(&s, TRIP, Some(b"second"), "kept both").await;
            holds(&s, "files/notes/trip 2.md", Some(b"first"), "kept both").await;
            assert!(s.deleted().await.unwrap().is_empty());
            assert_eq!(s.put_back(&[at_its_place("del-none")]).await.unwrap(), ["del-none"]);
        }
    }

    /// Write `content` at `key` only where nothing is, whole or as a stream;
    /// whether it was written.
    async fn written_new(s: &TestStore, streamed: bool, key: &str, content: &[u8]) -> bool {
        let written = if streamed {
            let mut sink = s.begin_stream(Path::new(key)).await.unwrap().unwrap();
            sink.push(content).await.unwrap();
            sink.commit_new().await
        } else {
            s.put_new(Path::new(key), content).await
        };
        match written {
            Ok(()) => true,
            Err(ObjectStorageError::AlreadyExists(taken)) => {
                assert_eq!(taken, key);
                false
            }
            Err(e) => panic!("{e}"),
        }
    }

    /// **A write that takes a name only where nothing is writes nothing over
    /// anything**: not a loose file, not a packed one, not a conflict held
    /// where no file is shown. Where a delete stands it writes, and the file
    /// deleted is still kept; and what it wrote is then a file like any other.
    #[tokio::test]
    async fn a_write_only_where_nothing_is_takes_no_taken_name() {
        for streamed in [false, true] {
            let when = format!("streamed {streamed}");
            let s = device("did:kel:zA");
            s.put(Path::new(TRIP), b"loose").await.unwrap();
            assert!(!written_new(&s, streamed, TRIP, b"new").await, "{when}");
            holds(&s, TRIP, Some(b"loose"), &when).await;
            s.pack_loose().await.unwrap();
            assert!(!written_new(&s, streamed, TRIP, b"new").await, "{when}");
            s.pack_loose().await.unwrap();
            holds(&s, TRIP, Some(b"loose"), &when).await;

            s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
            let deleted = deleted_ids(&s).await;
            assert_eq!(deleted.len(), 1);
            assert!(written_new(&s, streamed, TRIP, b"new").await, "{when}");
            assert!(!written_new(&s, streamed, TRIP, b"newer").await, "{when}");
            s.pack_loose().await.unwrap();
            holds(&s, TRIP, Some(b"new"), &when).await;
            assert_eq!(deleted_ids(&s).await, deleted, "{when}");

            // A delete no pass has applied yet leaves the name free too.
            s.delete(Path::new(TRIP)).await.unwrap();
            assert!(written_new(&s, streamed, TRIP, b"again").await, "{when}");
            s.pack_loose().await.unwrap();
            holds(&s, TRIP, Some(b"again"), &when).await;

            let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
            let drive = MemoryObjectStorage::new();
            let now = now_secs().unwrap();
            a.put(Path::new(TRIP), b"content").await.unwrap();
            a.delete_kept_at(&[Path::new(TRIP)], Some(now)).await.unwrap();
            through(&drive, &a, &b).await;
            let ids = deleted_ids(&b).await;
            b.put_back_at(&[at_its_place(&ids[0])], now + 10).await.unwrap();
            a.delete_for_good_at(&ids, now + 20).await.unwrap();
            settle(&drive, &a, &b).await;
            let held = b.retained_conflicts().await.unwrap();
            assert!(held.contains_key(TRIP));
            holds(&b, TRIP, None, "held and not shown").await;
            assert!(!written_new(&b, streamed, TRIP, b"new").await, "{when}");
            holds(&b, TRIP, None, "held and not shown").await;
            assert_eq!(b.retained_conflicts().await.unwrap(), held, "{when}");
        }
    }

    /// **What lands at the name while such a write is under way has it**: a
    /// put before a stream commits or in the middle of its commit, another
    /// stream's commit, and a put of the same kind. Of many at once, one is
    /// written.
    #[tokio::test]
    async fn a_name_taken_while_a_write_only_where_nothing_is_goes_on_stays() {
        for by_stream in [false, true] {
            for in_its_commit in [false, true] {
                let s = device("did:kel:zA");
                let mut sink = s.sink(Path::new(TRIP)).await;
                sink.push(b"new").await.unwrap();
                sink.lands_on = LandsOn::Nothing;
                let claim = || StreamClaim::take(Arc::clone(&s.packing), TRIP.to_owned());
                let held = in_its_commit.then(claim);
                if held.is_some() {
                    assert!(!written_new(&s, false, TRIP, b"beside").await, "a name a stream commits on is taken");
                }
                if by_stream {
                    let mut other = s.begin_stream(Path::new(TRIP)).await.unwrap().unwrap();
                    other.push(b"theirs").await.unwrap();
                    other.commit().await.unwrap();
                } else {
                    s.put(Path::new(TRIP), b"theirs").await.unwrap();
                }
                let refused = match held {
                    Some(claim) => sink.commit_claimed(claim).await.map(drop),
                    None => sink.commit_new().await,
                };
                let when = format!("by a stream {by_stream}, in its commit {in_its_commit}");
                assert!(matches!(refused, Err(ObjectStorageError::AlreadyExists(_))), "{when}: {refused:?}");
                s.pack_loose().await.unwrap();
                holds(&s, TRIP, Some(b"theirs"), &when).await;
            }
        }

        let s = device("did:kel:zA");
        let new = |streamed, content: &'static [u8]| {
            let s = &s;
            async move { written_new(s, streamed, TRIP, content).await.then_some(content) }
        };
        let (a, b, c) = tokio::join!(new(true, b"a"), new(false, b"b"), new(false, b"c"));
        let written: Vec<&[u8]> = [a, b, c].into_iter().flatten().collect();
        assert_eq!(written.len(), 1);
        holds(&s, TRIP, Some(written[0]), "of many at once").await;
    }

    /// What may run on its own between two things a person does.
    #[derive(Debug, Clone, Copy)]
    enum Between {
        Nothing,
        APass,
        ACompaction,
        ASnapshot,
    }

    impl Between {
        const ALL: [Self; 4] = [Self::Nothing, Self::APass, Self::ACompaction, Self::ASnapshot];

        async fn run(self, s: &TestStore) {
            if !matches!(self, Self::Nothing) {
                s.pack_loose().await.unwrap();
            }
            match self {
                Self::ACompaction => {
                    s.run_compaction_pass().await.unwrap();
                    s.run_compaction_pass().await.unwrap();
                }
                Self::ASnapshot => drop(s.snapshot(0, &[]).await.unwrap()),
                Self::Nothing | Self::APass => {}
            }
        }
    }

    /// Deleted, written again where nothing is, and deleted again, whatever
    /// runs between. The same contents again are the deleted file put back, so
    /// one file is then kept; other contents are another file, so two are.
    /// Each that is listed goes back whole, the newest first or the oldest,
    /// and an id no longer listed is left and takes nothing with it.
    #[tokio::test]
    async fn a_file_deleted_written_again_and_deleted_again_goes_back() {
        for between in Between::ALL {
            for (again, kept) in [(&b"content"[..], 1), (&b"other"[..], 2)] {
                for oldest in [false, true] {
                    // Paired, not crossed: how it is written again and which goes
                    // back first do not bear on each other.
                    let streamed = oldest;
                    let when = format!("{between:?}, streamed {streamed}, {kept} kept, oldest {oldest}");
                    let s = device("did:kel:zA");
                    s.put(Path::new(TRIP), b"content").await.unwrap();
                    between.run(&s).await;
                    s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
                    let first = deleted_ids(&s).await.remove(0);
                    between.run(&s).await;
                    assert!(written_new(&s, streamed, TRIP, again).await, "{when}");
                    between.run(&s).await;
                    s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
                    between.run(&s).await;

                    let ids = deleted_ids(&s).await;
                    assert_eq!(ids.len(), kept, "{when}");
                    assert_eq!(ids.contains(&first), kept == 2, "{when}");
                    if kept == 1 {
                        assert_eq!(s.put_back(&[at_its_place(&first)]).await.unwrap(), [first], "{when}");
                        assert_eq!(deleted_ids(&s).await, ids, "{when}");
                    }
                    let (id, content) = match oldest {
                        true => (&ids[kept - 1], &b"content"[..]),
                        false => (&ids[0], again),
                    };
                    assert!(s.put_back(&[at_its_place(id)]).await.unwrap().is_empty(), "{when}");
                    between.run(&s).await;
                    holds(&s, TRIP, Some(content), &when).await;
                    let left: Vec<String> = ids.iter().filter(|i| *i != id).cloned().collect();
                    assert_eq!(deleted_ids(&s).await, left, "{when}");
                    // And what is left goes back beside it.
                    for id in left {
                        let beside = PutBack { id, to: Some("files/notes/trip 2.md".into()) };
                        assert!(s.put_back(&[beside]).await.unwrap().is_empty(), "{when}");
                        let other = if oldest { again } else { &b"content"[..] };
                        holds(&s, "files/notes/trip 2.md", Some(other), &when).await;
                    }
                }
            }
        }
    }

    /// Where another file is packed at the path, the deleted contents written
    /// there replace that file and put nothing back: the deleted file is listed
    /// before the pass that packs them, as after it.
    #[tokio::test]
    async fn a_deleted_file_written_over_another_is_still_listed_as_deleted() {
        let s = device("did:kel:zA");
        s.put(Path::new(TRIP), b"content").await.unwrap();
        s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        let ids = deleted_ids(&s).await;
        assert_eq!(ids.len(), 1);
        s.put(Path::new(TRIP), b"other").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new(TRIP), b"content").await.unwrap();
        assert_eq!(deleted_ids(&s).await, ids, "before a pass");
        s.pack_loose().await.unwrap();
        assert_eq!(deleted_ids(&s).await, ids, "after a pass");
        holds(&s, TRIP, Some(b"content"), "after a pass").await;
    }

    /// The contents of the newest file deleted at a path, written there again,
    /// are that file put back from the moment they are written, not from the
    /// pass that packs them: it is at its path, so it is not among the deleted
    /// files. Deleted again before a pass, it is among them once.
    #[tokio::test]
    async fn a_deleted_file_written_again_is_not_listed_as_deleted() {
        for streamed in [false, true] {
            for packed in [false, true] {
                let when = format!("streamed {streamed}, packed {packed}");
                let s = device("did:kel:zA");
                for content in [&b"older"[..], b"content"] {
                    s.put(Path::new(TRIP), content).await.unwrap();
                    s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
                }
                let ids = deleted_ids(&s).await;
                assert_eq!(ids.len(), 2);
                assert!(written_new(&s, streamed, TRIP, b"content").await);
                if packed {
                    s.pack_loose().await.unwrap();
                }
                holds(&s, TRIP, Some(b"content"), &when).await;
                assert_eq!(deleted_ids(&s).await, ids[1..], "{when}");
                // Every file listed is kept: asked for, it goes back, or is
                // left because its place is taken and is listed still.
                assert_eq!(s.put_back(&[at_its_place(&ids[1])]).await.unwrap(), ids[1..], "{when}");
                assert_eq!(deleted_ids(&s).await, ids[1..], "{when}");
                holds(&s, TRIP, Some(b"content"), &when).await;
                s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
                assert_eq!(s.deleted().await.unwrap().len(), 2, "{when}");
            }
        }
    }

    /// Replace keeps what it replaced, an edit no pass had packed among it, in
    /// one commit after that is packed; put back beside it, both files are
    /// there, here and on another device.
    #[tokio::test]
    async fn a_replaced_file_is_kept_and_put_back_beside_the_new_one() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        a.put(Path::new(TRIP), b"first").await.unwrap();
        a.pack_loose().await.unwrap();
        a.put(Path::new(TRIP), b"edited").await.unwrap();
        a.replace_kept(Path::new(TRIP), b"imported").await.unwrap();
        holds(&a, TRIP, Some(b"imported"), "replaced").await;
        let head = head_segment(&a).await.unwrap();
        assert_eq!(head.entries.len(), 2, "the delete and the write are one commit");
        let ids = deleted_ids(&a).await;
        assert_eq!(ids.len(), 1);

        // The same content again replaces nothing.
        a.replace_kept(Path::new(TRIP), b"imported").await.unwrap();
        assert_eq!(deleted_ids(&a).await, ids);

        through(&drive, &a, &b).await;
        holds(&b, TRIP, Some(b"imported"), "replaced on the other device").await;
        assert_eq!(deleted_ids(&b).await, ids);
        let beside = "files/notes/trip (before).md";
        assert!(b.put_back(&[PutBack { id: ids[0].clone(), to: Some(beside.into()) }]).await.unwrap().is_empty());
        through(&drive, &b, &a).await;
        for s in [&a, &b] {
            holds(s, TRIP, Some(b"imported"), "both").await;
            holds(s, beside, Some(b"edited"), "both").await;
            assert!(s.deleted().await.unwrap().is_empty());
            assert!(s.retained_conflicts().await.unwrap().is_empty());
        }

        // With nothing there it is a write.
        a.replace_kept(Path::new("files/new.md"), b"new").await.unwrap();
        holds(&a, "files/new.md", Some(b"new"), "nothing replaced").await;
        assert!(a.deleted().await.unwrap().is_empty());
    }

    /// Stream `content` over what `expect` names at [`TRIP`]; whether it was
    /// written.
    async fn written_over(s: &TestStore, expect: &str, keep_replaced: bool, content: &[u8]) -> bool {
        let mut sink = s.begin_stream(Path::new(TRIP)).await.unwrap().unwrap();
        for piece in content.chunks(1_000_000) {
            sink.push(piece).await.unwrap();
        }
        match sink.commit_over(expect, keep_replaced).await {
            Ok(written) => {
                assert_eq!(written, content_id_of(content));
                true
            }
            Err(ObjectStorageError::NotTheContent(at)) => {
                assert_eq!(at, TRIP);
                false
            }
            Err(e) => panic!("{e}"),
        }
    }

    /// **A write over the content its writer expects keeps what it replaced
    /// where that is asked, and not where it is not**, whether that was loose
    /// or packed and larger than one pack; and what was kept is put back.
    #[tokio::test]
    async fn a_write_over_the_content_expected_keeps_what_it_replaced_where_asked() {
        let film = noise(crate::pack::PACK_SIZE + 3_000_000, 11);
        for (packed, keep) in [(false, true), (true, true), (false, false), (true, false)] {
            let when = format!("packed {packed}, kept {keep}");
            let s = device("did:kel:zA");
            s.put(Path::new(TRIP), b"before").await.unwrap();
            if packed {
                s.pack_loose().await.unwrap();
            }
            let before = s.content_id(Path::new(TRIP)).await.unwrap().unwrap();
            assert_eq!(before, content_id_of(b"before"), "{when}");
            assert!(written_over(&s, &before, keep, &film).await, "{when}");
            holds(&s, TRIP, Some(&film), &when).await;
            assert_eq!(s.content_id(Path::new(TRIP)).await.unwrap(), Some(content_id_of(&film)), "{when}");
            let ids = deleted_ids(&s).await;
            assert_eq!(ids.len(), usize::from(keep), "{when}");

            // The next is over what this one wrote, and keeps nothing.
            assert!(written_over(&s, &content_id_of(&film), false, b"after").await, "{when}");
            holds(&s, TRIP, Some(b"after"), &when).await;
            assert_eq!(deleted_ids(&s).await, ids, "{when}");

            s.delete(Path::new(TRIP)).await.unwrap();
            assert_eq!(s.content_id(Path::new(TRIP)).await.unwrap(), None, "{when}");
            s.pack_loose().await.unwrap();
            for id in &ids {
                assert!(s.put_back(&[at_its_place(id)]).await.unwrap().is_empty());
                holds(&s, TRIP, Some(b"before"), "put back").await;
            }
        }
    }

    /// **A write over one content writes nothing where that is not what is
    /// there**: another put or stream landed, the file was deleted, none was
    /// ever there, or a conflict is held there, whether a file is shown or not.
    #[tokio::test]
    async fn a_write_over_one_content_writes_nothing_where_other_content_is() {
        let path = Path::new(TRIP);
        let first = content_id_of(b"first");
        for landed in ["a put", "a packed put", "a stream", "a delete", "a kept delete", "nothing ever"] {
            let s = device("did:kel:zA");
            if landed != "nothing ever" {
                s.put(path, b"first").await.unwrap();
                s.pack_loose().await.unwrap();
            }
            let left: Option<&[u8]> = match landed {
                "a put" | "a packed put" => {
                    s.put(path, b"theirs").await.unwrap();
                    if landed == "a packed put" {
                        s.pack_loose().await.unwrap();
                    }
                    Some(b"theirs")
                }
                "a stream" => {
                    let mut other = s.begin_stream(path).await.unwrap().unwrap();
                    other.push(b"theirs").await.unwrap();
                    other.commit().await.unwrap();
                    Some(b"theirs")
                }
                "a delete" => {
                    s.delete(path).await.unwrap();
                    None
                }
                "a kept delete" => {
                    s.delete_kept(&[path]).await.unwrap();
                    None
                }
                _ => None,
            };
            let kept = deleted_ids(&s).await;
            for keep in [true, false] {
                assert!(!written_over(&s, &first, keep, b"saved").await, "{landed}");
            }
            s.pack_loose().await.unwrap();
            holds(&s, TRIP, left, landed).await;
            assert_eq!(deleted_ids(&s).await, kept, "{landed}");
        }

        // Two devices write over one file apart: one is shown and both are held.
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        write_packed(&a, TRIP, b"first").await;
        settle(&drive, &a, &b).await;
        write_packed(&a, TRIP, b"from a").await;
        write_packed(&b, TRIP, b"from b").await;
        settle(&drive, &a, &b).await;
        let held = a.retained_conflicts().await.unwrap();
        assert!(held.contains_key(TRIP));
        let shown = a.get(path).await.unwrap();
        for content in [b"saved".as_slice(), &shown] {
            assert!(!written_over(&a, &content_id_of(&shown), true, content).await, "a conflict is held");
        }
        holds(&a, TRIP, Some(&shown), "a conflict is held").await;
        assert_eq!(a.retained_conflicts().await.unwrap(), held);
        assert!(deleted_ids(&a).await.is_empty());
    }

    /// **The bytes already there are written over nothing**: no commit is made,
    /// no pack is written and nothing is kept, whatever was expected.
    #[tokio::test]
    async fn a_write_of_the_bytes_already_there_writes_and_keeps_nothing() {
        let s = device("did:kel:zA");
        write_packed(&s, TRIP, b"first").await;
        let (generation, _) = s.manifest().await.unwrap().unwrap();
        let packs = content_packs(&s).await;
        for expect in [content_id_of(b"first"), content_id_of(b"another")] {
            assert!(written_over(&s, &expect, true, b"first").await);
            assert_eq!(s.base().await.unwrap().0, generation, "it committed");
            assert_eq!(content_packs(&s).await, packs, "it wrote a pack");
            assert!(deleted_ids(&s).await.is_empty());
        }
    }

    /// Of two writes over one content at once, one lands, and the other is
    /// answered that the content is no longer there.
    #[tokio::test]
    async fn of_two_writes_over_one_content_one_lands() {
        let s = device("did:kel:zA");
        write_packed(&s, TRIP, b"first").await;
        let first = content_id_of(b"first");
        let (a, b) = tokio::join!(written_over(&s, &first, true, b"a"), written_over(&s, &first, true, b"b"));
        assert!(a != b, "a: {a}, b: {b}");
        holds(&s, TRIP, Some(if a { b"a" } else { b"b" }), "of two at once").await;
        assert_eq!(deleted_ids(&s).await.len(), 1);
    }

    /// Replacing a file that keeps versions is its delete and a write: the
    /// file is kept as a deleted one, its versions are released with it, and
    /// the file written in its place keeps none until its own switch is on.
    /// The same content again replaces nothing and leaves them.
    #[tokio::test]
    async fn replacing_a_file_that_keeps_versions_releases_them_with_its_delete() {
        let s = logging_store();
        write_packed(&s, TRIP, b"version one").await;
        s.set_keep_versions(Path::new(TRIP), true).await.unwrap();
        let one = chunks_of(&s, TRIP).await;
        write_packed(&s, TRIP, b"version two").await;
        let two = chunks_of(&s, TRIP).await;
        s.replace_kept(Path::new(TRIP), b"version two").await.unwrap();
        assert_eq!(s.versions(Path::new(TRIP)).await.unwrap().len(), 1);
        assert!(s.keeps_versions(Path::new(TRIP)).await.unwrap());

        s.replace_kept(Path::new(TRIP), b"imported").await.unwrap();
        holds(&s, TRIP, Some(b"imported"), "replaced").await;
        assert!(!s.keeps_versions(Path::new(TRIP)).await.unwrap());
        assert!(s.versions(Path::new(TRIP)).await.unwrap().is_empty());
        s.compact().await.unwrap();
        assert!(!held_anywhere(&s, &one).await, "a version outlived the file it was of");
        assert!(held_anywhere(&s, &two).await, "the replaced file is not held");

        let ids = deleted_ids(&s).await;
        assert_eq!(ids.len(), 1);
        s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        assert!(s.put_back(&[at_its_place(&ids[0])]).await.unwrap().is_empty());
        holds(&s, TRIP, Some(b"version two"), "put back").await;
    }

    /// Two devices and a drive that holds no key: a file deleted on one is
    /// listed on the other under the same id, and, put back there by a clock
    /// an hour behind the delete's, is on both and deleted on neither. So it
    /// is again after a snapshot, and with the log it left replayed beside the
    /// segments the drive still holds.
    #[tokio::test]
    async fn a_put_back_stands_on_both_devices_with_its_clock_behind() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap();
        a.put(Path::new(TRIP), b"content").await.unwrap();
        a.pack_loose().await.unwrap();
        through(&drive, &a, &b).await;
        a.delete_kept_at(&[Path::new(TRIP)], Some(now + 3600)).await.unwrap();
        through(&drive, &a, &b).await;
        holds(&b, TRIP, None, "deleted on the other device").await;
        let ids = deleted_ids(&a).await;
        assert_eq!(ids.len(), 1);
        assert_eq!(deleted_ids(&b).await, ids, "one delete has two ids");

        assert!(b.put_back_at(&[at_its_place(&ids[0])], now).await.unwrap().is_empty());
        through(&drive, &b, &a).await;
        b.snapshot(0, &[]).await.unwrap().unwrap();
        a.put(Path::new("files/more.md"), b"more").await.unwrap();
        a.pack_loose().await.unwrap();
        through(&drive, &a, &b).await;
        through(&drive, &b, &a).await;
        for s in [&a, &b] {
            holds(s, TRIP, Some(b"content"), "put back").await;
            assert!(s.deleted().await.unwrap().is_empty());
            assert!(s.retained_conflicts().await.unwrap().is_empty(), "a put back reads as a conflict with itself");
        }
    }

    /// Put back on one device and deleted for good on the other, neither
    /// having seen it: the newer shows on both. Where that is the delete, the
    /// device keeps what it put back as a retained conflict.
    #[tokio::test]
    async fn a_put_back_and_a_delete_for_good_made_apart() {
        for put_back_is_newer in [true, false] {
            let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
            let drive = MemoryObjectStorage::new();
            let now = now_secs().unwrap();
            a.put(Path::new(TRIP), b"content").await.unwrap();
            a.delete_kept_at(&[Path::new(TRIP)], Some(now)).await.unwrap();
            through(&drive, &a, &b).await;
            let ids = deleted_ids(&b).await;
            let (put, gone) = if put_back_is_newer { (now + 20, now + 10) } else { (now + 10, now + 20) };
            b.put_back_at(&[at_its_place(&ids[0])], put).await.unwrap();
            a.delete_for_good_at(&ids, gone).await.unwrap();
            assert!(a.deleted().await.unwrap().is_empty());
            assert_eq!(a.put_back(&[at_its_place(&ids[0])]).await.unwrap(), ids, "put back after it was let go");

            through(&drive, &a, &b).await;
            through(&drive, &b, &a).await;
            for s in [&a, &b] {
                holds(s, TRIP, put_back_is_newer.then_some(b"content"), "made apart").await;
                assert!(s.deleted().await.unwrap().is_empty());
            }
            assert_eq!(b.retained_conflicts().await.unwrap().contains_key(TRIP), !put_back_is_newer);
        }
    }

    /// A compaction with segments to reconcile and one its base names
    /// unreadable is refused with the shelf as it was, and once that one reads
    /// again takes the others in.
    #[tokio::test]
    async fn a_compaction_that_cannot_read_its_own_log_neither_reconciles_nor_removes() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        // Two commits, so the older segment is not in the pack of the manifest.
        write_packed(&a, TRIP, b"a's").await;
        write_packed(&a, "files/more.md", b"more").await;
        write_packed(&b, "files/b.md", b"b's").await;
        ship_packs(&b, &a).await;

        let (generation, manifest) = a.manifest().await.unwrap().unwrap();
        let holder = manifest.log[0].pack_id.clone();
        let whole = a.inner.get_sealed(holder.as_path()).await.unwrap();
        a.inner.put_sealed(holder.as_path(), &vec![0u8; whole.len()]).await.unwrap();
        let before = pack_ids(&a).await;
        let refused = a.compact().await.unwrap_err().to_string();
        assert!(refused.contains("could not be read"), "{refused}");
        assert_eq!(pack_ids(&a).await, before);

        a.inner.put_sealed(holder.as_path(), &whole).await.unwrap();
        assert_eq!(a.manifest().await.unwrap().unwrap().0, generation, "a refused compaction committed");
        a.compact().await.unwrap();
        holds(&a, TRIP, Some(b"a's"), "its own").await;
        holds(&a, "files/b.md", Some(b"b's"), "the other device's").await;
    }

    /// A device that holds another's packs and has not reconciled them, and
    /// commits and compacts first, still has the edit they carry.
    #[tokio::test]
    async fn an_edit_on_the_drive_outlives_a_compaction_before_the_reconcile() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        write_packed(&a, TRIP, b"old").await;
        through(&drive, &a, &b).await;
        write_packed(&b, TRIP, b"edited").await;
        through(&drive, &b, &device("did:kel:zC")).await;

        ship_packs(&b, &a).await;
        for n in 0..3 {
            write_packed(&a, &format!("files/{n}.md"), b"else").await;
            a.compact().await.unwrap();
        }
        for _ in 0..2 {
            through(&drive, &a, &b).await;
            through(&drive, &b, &a).await;
        }
        for s in [&a, &b] {
            holds(s, TRIP, Some(b"edited"), "after both reconciled").await;
        }
    }

    /// A path edited back to contents it held before, with no conflict there to
    /// settle, collapses in a snapshot to the one entry of what is shown.
    #[tokio::test]
    async fn a_path_edited_back_to_earlier_contents_collapses() {
        let s = logging_store();
        for content in [b"one", b"two", b"one"] {
            write_packed(&s, TRIP, content).await;
        }
        let entries = || async {
            let mut out = Vec::new();
            for r in &s.manifest().await.unwrap().unwrap().1.log {
                let framed = s.read_framed_chunk(r).await.unwrap();
                let segment = Segment::from_chunk(&s.log.as_ref().unwrap().k_log, &framed).unwrap();
                out.extend(segment.entries.into_iter().filter(|e| e.path() == Some(TRIP)));
            }
            out
        };
        assert_eq!(entries().await.len(), 3);
        s.snapshot(0, &[]).await.unwrap().unwrap();
        assert_eq!(entries().await.len(), 1);
        holds(&s, TRIP, Some(b"one"), "collapsed").await;
    }

    /// A file written once is in no conflict, with a snapshot's copy of the
    /// write beside the write, and a reconcile counts none.
    #[tokio::test]
    async fn a_snapshots_copy_of_a_write_is_no_conflict() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        write_packed(&a, TRIP, b"once").await;
        through(&drive, &a, &b).await;
        a.snapshot(0, &[]).await.unwrap().unwrap();
        ship_packs(&a, &b).await;
        let read = b.reconcile().await.unwrap().unwrap();
        assert_eq!((read.segments_adopted, read.conflicts), (1, 0));
        assert!(b.retained_conflicts().await.unwrap().is_empty());
        holds(&b, TRIP, Some(b"once"), "beside its copy").await;
    }

    /// Every version held at a path is released by one choice, on every device,
    /// whether what was shown is kept or one of what was held.
    #[tokio::test]
    async fn a_choice_releases_every_version_held() {
        for keeps in [None, Some(&b"by b"[..])] {
            let (a, b, c) = (device("did:kel:zA"), device("did:kel:zB"), device("did:kel:zC"));
            let drive = MemoryObjectStorage::new();
            let now = now_secs().unwrap();
            write_at(&a, TRIP, b"by a", now - 30).await;
            write_at(&b, TRIP, b"by b", now - 20).await;
            write_at(&c, TRIP, b"by c", now - 10).await;
            for _ in 0..2 {
                for s in [&a, &b, &c] {
                    through(&drive, s, s).await;
                }
            }
            let held = a.retained_conflicts().await.unwrap().remove(TRIP).unwrap();
            assert_eq!(held.len(), 2);
            // Newest first, so what B wrote is the first of them.
            let keep = keeps.map(|_| held[0].as_str());
            a.resolve_conflict(Path::new(TRIP), keep).await.unwrap();
            for n in 0..3 {
                for s in [&a, &b, &c] {
                    s.put(Path::new(&format!("files/{n}.md")), b"more").await.unwrap();
                    s.pack_loose().await.unwrap();
                    through(&drive, s, s).await;
                }
            }
            for s in [&a, &b, &c] {
                holds(s, TRIP, Some(keeps.unwrap_or(b"by c")), "chosen").await;
                assert!(s.retained_conflicts().await.unwrap().is_empty());
            }
        }
    }

    /// At a path whose log names a delete, a conflict released on one device
    /// and the file deleted on the other, neither having seen the other: what
    /// differs from the file being deleted on both, in the list of deleted
    /// files, with nothing held. `held` versions are released, each a second
    /// after the last, and the delete is stamped `later` than the first.
    async fn released_and_deleted_apart(held: usize, later: u64) -> Vec<String> {
        let mut differs = Vec::new();
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap() - 100;
        write_at(&a, TRIP, b"first", now - 90).await;
        a.delete_kept_at(&[Path::new(TRIP)], Some(now - 80)).await.unwrap();
        let id = deleted_ids(&a).await.remove(0);
        a.put_back_at(&[at_its_place(&id)], now - 70).await.unwrap();
        settle(&drive, &a, &b).await;
        let others: Vec<TestStore> = (0..held).map(|n| device(&format!("did:kel:zC{n}"))).collect();
        for (n, other) in others.iter().enumerate() {
            through(&drive, &a, other).await;
            write_at(other, TRIP, format!("held {n}").as_bytes(), now - 20).await;
        }
        write_at(&b, TRIP, b"shown", now).await;
        for s in others.iter().chain([&b, &a, &b]) {
            through(&drive, s, s).await;
        }
        assert_eq!(a.retained_conflicts().await.unwrap()[TRIP].len(), held);
        holds(&b, TRIP, Some(b"shown"), "before").await;

        a.resolve_conflict(Path::new(TRIP), None).await.unwrap();
        b.delete_kept_at(&[Path::new(TRIP)], Some(now + 1 + later)).await.unwrap();
        let stamps = |s: TestStore| async move {
            let log = s.log.as_ref().unwrap().k_log;
            let scanned = s.scan_log_and_manifests(&log).await.unwrap();
            let at = scanned.segments.iter().flat_map(|(_, _, segment)| &segment.entries).filter(|e| e.path() == Some(TRIP));
            (at.map(|e| e.at() as i64 - now as i64).max(), s)
        };
        let ((released, a), (deleted, b)) = (stamps(a).await, stamps(b).await);
        settle(&drive, &a, &b).await;
        for (s, name) in [(&a, "A"), (&b, "B")] {
            let shown = s.get(Path::new(TRIP)).await.ok().map(|b| String::from_utf8_lossy(&b).into_owned());
            let conflicts = s.retained_conflicts().await.unwrap().len();
            let listed = s.deleted().await.unwrap().len();
            if (shown.as_deref(), conflicts, listed) != (None, 0, 1) {
                differs.push(format!(
                    "released at {released:?}, deleted at {deleted:?}, on {name}: shows {shown:?}, {conflicts} held, {listed} deleted"
                ));
            }
        }
        differs
    }

    /// A delete stamped with or after the release it did not see holds.
    #[tokio::test]
    async fn a_delete_no_earlier_than_a_release_made_apart_holds() {
        for later in [0, 10] {
            let differs = released_and_deleted_apart(1, later).await;
            assert!(differs.is_empty(), "{differs:#?}");
        }
    }

    /// And so should one stamped before it.
    #[tokio::test]
    #[ignore = "#1176: the release reads as a write the delete did not see, so the file is shown and in the list of deleted files"]
    async fn a_delete_before_a_release_made_apart_holds() {
        let differs = released_and_deleted_apart(2, 0).await;
        assert!(differs.is_empty(), "{differs:#?}");
    }

    /// Where a conflict is held beside no file, releasing it deletes it: it is
    /// in the list of deleted files on both devices, and held on neither.
    #[tokio::test]
    async fn a_conflict_released_where_no_file_is_shown_is_deleted() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap();
        a.put(Path::new(TRIP), b"content").await.unwrap();
        a.delete_kept_at(&[Path::new(TRIP)], Some(now)).await.unwrap();
        through(&drive, &a, &b).await;
        let ids = deleted_ids(&b).await;
        b.put_back_at(&[at_its_place(&ids[0])], now + 10).await.unwrap();
        a.delete_for_good_at(&ids, now + 20).await.unwrap();
        settle(&drive, &a, &b).await;
        assert!(b.retained_conflicts().await.unwrap().contains_key(TRIP));

        b.resolve_conflict(Path::new(TRIP), None).await.unwrap();
        let released = deleted_ids(&b).await;
        assert_eq!(released.len(), 1);
        b.put(Path::new("files/b.md"), b"b").await.unwrap();
        settle(&drive, &b, &a).await;
        for s in [&a, &b] {
            holds(s, TRIP, None, "released").await;
            assert!(s.retained_conflicts().await.unwrap().is_empty());
            assert_eq!(deleted_ids(s).await, released);
        }
    }

    /// Letting go of an old deleted file says nothing of what is at its path
    /// now, nor of a file deleted from it since.
    #[tokio::test]
    async fn letting_go_of_a_deleted_file_leaves_what_came_after_it() {
        for then_deleted in [false, true] {
            let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
            let drive = MemoryObjectStorage::new();
            let now = now_secs().unwrap();
            a.put(Path::new(TRIP), b"first").await.unwrap();
            a.delete_kept_at(&[Path::new(TRIP)], Some(now)).await.unwrap();
            let first = deleted_ids(&a).await;
            a.put(Path::new(TRIP), b"second").await.unwrap();
            a.pack_loose().await.unwrap();
            assert_eq!(deleted_ids(&a).await, first);
            if then_deleted {
                a.delete_kept_at(&[Path::new(TRIP)], Some(now + 10)).await.unwrap();
            }
            a.delete_for_good_at(&first, now + 20).await.unwrap();
            let left = deleted_ids(&a).await;
            assert_eq!(left.len(), usize::from(then_deleted));
            through(&drive, &a, &b).await;
            b.put(Path::new("files/b.md"), b"b").await.unwrap();
            b.pack_loose().await.unwrap();
            through(&drive, &b, &a).await;
            for s in [&a, &b] {
                holds(s, TRIP, (!then_deleted).then_some(b"second"), "after letting go").await;
                assert_eq!(deleted_ids(s).await, left);
            }
        }
    }

    /// Two exchanges through `drive` between `a` and `b`, each packing what is
    /// loose and removing what is owed after it.
    async fn settle(drive: &MemoryObjectStorage, a: &TestStore, b: &TestStore) {
        for _ in 0..2 {
            for (from, to) in [(a, b), (b, a)] {
                from.pack_loose().await.unwrap();
                through(drive, from, to).await;
                to.pack_loose().await.unwrap();
            }
        }
    }

    /// Deleted on one device and edited on another, neither having seen the
    /// other: the edit is at the path on both, whichever clock is ahead,
    /// whichever device's packs cross first, and whether the edit was packed or
    /// loose. No conflict holds bytes. Nothing is listed as deleted, and the
    /// bytes of what was deleted are owed, and go, where they were held; but an
    /// edit still loose when the delete comes is packed after it and names it,
    /// so it is another file at the path and the one deleted is listed.
    #[tokio::test]
    async fn a_delete_against_an_edit_made_apart() {
        for skew in [100i64, 0, -100] {
            for (packed, edit_first) in [(true, true), (true, false), (false, true), (false, false)] {
                let when = format!("delete {skew}s from the edit, packed {packed}, edit first {edit_first}");
                let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
                let drive = MemoryObjectStorage::new();
                let now = now_secs().unwrap();
                write_at(&a, TRIP, b"content", now - 200).await;
                through(&drive, &a, &b).await;
                let gone = chunks_of(&a, TRIP).await;
                a.delete_kept_at(&[Path::new(TRIP)], Some(now.checked_add_signed(skew).unwrap())).await.unwrap();
                if packed {
                    write_at(&b, TRIP, b"edited", now).await;
                } else {
                    b.put(Path::new(TRIP), b"edited").await.unwrap();
                }
                let (first, second) = if edit_first { (&b, &a) } else { (&a, &b) };
                settle(&drive, first, second).await;
                for s in [&a, &b] {
                    holds(s, TRIP, Some(b"edited"), &when).await;
                    assert!(s.retained_conflicts().await.unwrap().is_empty(), "{when}");
                    let packed_after_the_delete_came = !packed && !edit_first;
                    assert_eq!(s.deleted().await.unwrap().len(), usize::from(packed_after_the_delete_came), "{when}");
                    if packed_after_the_delete_came {
                        continue;
                    }
                    assert!(held_anywhere(s, &gone).await, "{when}: gone with no removal, so this shows nothing");
                    assert!(!owed(s).await.is_empty(), "{when}: nothing is owed");
                    s.remove_owed().await.unwrap();
                    assert!(!held_anywhere(s, &gone).await, "{when}: the deleted contents are still held");
                    holds(s, TRIP, Some(b"edited"), &when).await;
                }
            }
        }
    }

    /// The edit a delete did not see stands, and a delete made after seeing it
    /// holds on both, though the clock it was made by is behind.
    #[tokio::test]
    async fn a_second_delete_that_saw_the_edit_holds() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap();
        write_at(&a, TRIP, b"content", now - 200).await;
        through(&drive, &a, &b).await;
        a.delete_kept_at(&[Path::new(TRIP)], Some(now + 100)).await.unwrap();
        write_at(&b, TRIP, b"edited", now).await;
        settle(&drive, &a, &b).await;
        holds(&a, TRIP, Some(b"edited"), "before the second delete").await;
        a.delete_kept_at(&[Path::new(TRIP)], Some(now - 100)).await.unwrap();
        settle(&drive, &a, &b).await;
        let ids = deleted_ids(&a).await;
        assert_eq!(deleted_ids(&b).await, ids);
        for s in [&a, &b] {
            holds(s, TRIP, None, "deleted after seeing the edit").await;
            assert!(s.retained_conflicts().await.unwrap().is_empty());
        }
        b.put_back(&[at_its_place(&ids[0])]).await.unwrap();
        holds(&b, TRIP, Some(b"edited"), "put back").await;
    }

    /// A folder deleted on one device while a file in it was edited on another:
    /// that file stays at its path on both, every other is listed as deleted on
    /// both, and put back returns it beside the edit.
    #[tokio::test]
    async fn a_file_edited_apart_stays_when_its_folder_is_deleted() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap();
        let folder = crate::fs_view::folder_key("files/trip");
        let (edited, left, deep) = ("files/trip/a.md", "files/trip/b.md", "files/trip/deep/c.md");
        for key in [edited, left, deep, folder.as_str()] {
            write_at(&a, key, key.as_bytes(), now - 200).await;
        }
        through(&drive, &a, &b).await;
        write_at(&b, edited, b"edited", now).await;
        let keys = [edited, left, deep, folder.as_str()].map(Path::new);
        a.delete_kept_at(&keys, Some(now + 100)).await.unwrap();
        settle(&drive, &a, &b).await;
        for s in [&a, &b] {
            holds(s, edited, Some(b"edited"), "edited apart").await;
            holds(s, left, None, "deleted with its folder").await;
            holds(s, deep, None, "deleted with its folder").await;
            let kept: Vec<String> = s.deleted().await.unwrap().into_iter().map(|d| d.path).collect();
            assert_eq!(kept, [left, deep]);
        }
        let back: Vec<PutBack> = deleted_ids(&b).await.iter().map(|id| at_its_place(id)).collect();
        assert!(b.put_back(&back).await.unwrap().is_empty());
        settle(&drive, &b, &a).await;
        for s in [&a, &b] {
            holds(s, edited, Some(b"edited"), "beside what was put back").await;
            holds(s, left, Some(left.as_bytes()), "put back").await;
            holds(s, deep, Some(deep.as_bytes()), "put back").await;
            assert!(s.deleted().await.unwrap().is_empty());
        }
    }

    /// Two edits made apart, one shown and one held as a conflict, then the
    /// file deleted: the one held shows on both, and the one deleted is listed.
    /// The device that deleted it replays the log when it next takes a segment
    /// from another, and shows it from then.
    #[tokio::test]
    async fn a_conflict_a_deleted_file_held_shows_in_its_place() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap();
        write_at(&a, TRIP, b"content", now - 200).await;
        through(&drive, &a, &b).await;
        write_at(&a, TRIP, b"shown", now - 50).await;
        write_at(&b, TRIP, b"held", now - 100).await;
        settle(&drive, &a, &b).await;
        for s in [&a, &b] {
            holds(s, TRIP, Some(b"shown"), "two edits").await;
            assert!(s.retained_conflicts().await.unwrap().contains_key(TRIP));
        }
        a.delete_kept_at(&[Path::new(TRIP)], Some(now)).await.unwrap();
        through(&drive, &a, &b).await;
        holds(&b, TRIP, Some(b"held"), "where the delete came").await;
        b.put(Path::new("files/b.md"), b"b").await.unwrap();
        settle(&drive, &b, &a).await;
        for s in [&a, &b] {
            holds(s, TRIP, Some(b"held"), "deleted").await;
            assert_eq!(s.deleted().await.unwrap().len(), 1);
            assert!(s.retained_conflicts().await.unwrap().is_empty());
        }
    }

    /// A device away while a file is deleted, and the log collapsed behind it,
    /// holds the file when it returns. The file is then in its list of deleted
    /// files, however long ago it was deleted: the term runs from now, when
    /// this device first holds the delete. It leaves the tree, and does not
    /// come back to the device that deleted it.
    #[tokio::test]
    async fn a_device_away_reads_the_delete_when_it_returns() {
        for ago in [3 * 24 * 60 * 60, DELETED_KEPT_SECS + 60] {
            let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
            let drive = MemoryObjectStorage::new();
            let then = now_secs().unwrap() - ago;
            write_at(&a, TRIP, b"content", then - 60).await;
            through(&drive, &a, &b).await;
            a.delete_kept_at(&[Path::new(TRIP)], Some(then)).await.unwrap();
            through(&drive, &a, &device("did:kel:zC")).await;
            a.snapshot(0, &[]).await.unwrap().unwrap();
            holds(&b, TRIP, Some(b"content"), "away").await;
            through(&drive, &a, &b).await;
            holds(&b, TRIP, None, "returned").await;
            let kept = b.deleted().await.unwrap();
            assert_eq!(kept.len(), 1);
            assert!(kept[0].expires >= then + ago + DELETED_KEPT_SECS, "the term ran while the device was away");
            b.put(Path::new("files/b.md"), b"b").await.unwrap();
            b.pack_loose().await.unwrap();
            through(&drive, &b, &a).await;
            holds(&a, TRIP, None, "after the device away returned").await;
        }
    }

    /// Deleted, put back and deleted again inside one second: each delete is
    /// its own, and the last act stands when the log is replayed, and after a
    /// snapshot of a log a reconcile put in another order.
    #[tokio::test]
    async fn deletes_and_put_backs_inside_one_second_stand_as_made() {
        for last_is_a_delete in [true, false] {
            let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
            let drive = MemoryObjectStorage::new();
            a.put(Path::new(TRIP), b"content").await.unwrap();
            for _ in 0..3 {
                a.delete_kept(&[Path::new(TRIP)]).await.unwrap();
                a.put_back(&[at_its_place(&deleted_ids(&a).await[0])]).await.unwrap();
            }
            if last_is_a_delete {
                a.delete_kept(&[Path::new(TRIP)]).await.unwrap();
            }
            let want = (!last_is_a_delete).then_some(&b"content"[..]);
            for round in 0..2 {
                b.put(Path::new("files/b.md"), format!("{round}").as_bytes()).await.unwrap();
                b.pack_loose().await.unwrap();
                through(&drive, &b, &a).await;
                through(&drive, &a, &b).await;
                for s in [&a, &b] {
                    holds(s, TRIP, want, "replayed").await;
                    assert_eq!(s.deleted().await.unwrap().len(), usize::from(last_is_a_delete));
                }
                a.snapshot(0, &[]).await.unwrap().unwrap();
            }
        }
    }

    /// A delete stamped by a clock an hour ahead and put back on another device
    /// is an id already used there: a delete of the file made there next is
    /// stamped after it, and the put back does not undo it.
    #[tokio::test]
    async fn a_delete_does_not_take_the_id_of_one_put_back_from_another_device() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        a.put(Path::new(TRIP), b"content").await.unwrap();
        a.pack_loose().await.unwrap();
        let ahead = now_secs().unwrap() + 3600;
        a.delete_kept_at(&[Path::new(TRIP)], Some(ahead)).await.unwrap();
        through(&drive, &a, &b).await;
        b.put_back(&[at_its_place(&deleted_ids(&b).await[0])]).await.unwrap();
        assert!(b.deleted().await.unwrap().is_empty());
        b.delete_kept_at(&[Path::new(TRIP)], Some(ahead)).await.unwrap();
        assert_eq!(b.deleted().await.unwrap()[0].at, ahead + 2, "the put back is a second after the delete");
        through(&drive, &b, &a).await;
        through(&drive, &a, &b).await;
        for s in [&a, &b] {
            holds(s, TRIP, None, "deleted again").await;
            assert_eq!(s.deleted().await.unwrap().len(), 1);
        }
    }

    /// What this device logs at a path is stamped after all it has seen there,
    /// whatever its clock says: a write, a delete and a delete for good after
    /// another device's write from an hour ahead, and so again in a store
    /// opened anew. Another path keeps the clock's own second.
    #[tokio::test]
    async fn an_entry_is_stamped_after_every_entry_seen_at_its_path() {
        let (a, backing) = store_with_backing();
        let a = a.with_log("did:kel:zA", K_LOG);
        let b = device("did:kel:zB");
        let now = now_secs().unwrap();
        write_at(&b, TRIP, b"from ahead", now + 3600).await;
        ship_packs(&b, &a).await;
        a.reconcile().await.unwrap().unwrap();
        write_at(&a, TRIP, b"edited", now).await;
        write_at(&a, "files/other.md", b"other", now).await;
        a.delete_kept_at(&[Path::new(TRIP)], Some(now)).await.unwrap();

        let enc = EncryptedObjectStorage::new(backing, CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        let again = PackedObjectStorage::new(blinded, derive_pack_key(&CEK)).with_log("did:kel:zA", K_LOG);
        again.delete_for_good_at(&deleted_ids(&again).await, now).await.unwrap();
        write_at(&again, TRIP, b"edited", now).await;

        let mut stamps: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for r in &again.manifest().await.unwrap().unwrap().1.log {
            let framed = again.read_framed_chunk(r).await.unwrap();
            for entry in Segment::from_chunk(&K_LOG, &framed).unwrap().entries {
                stamps.entry(entry.path().unwrap().to_owned()).or_default().push(entry.at() - now);
            }
        }
        stamps.values_mut().for_each(|at| at.sort());
        assert_eq!(stamps[TRIP], [3600, 3601, 3602, 3603, 3604]);
        assert_eq!(stamps["files/other.md"], [0]);
        holds(&again, TRIP, Some(b"edited"), "the last write").await;
    }

    /// So is one whose delete and delete for good arrive together, so that it
    /// was never kept here: the same contents written and deleted here in the
    /// second it names are another delete, kept on both devices.
    #[tokio::test]
    async fn a_delete_does_not_take_the_id_of_one_let_go_of_before_it_arrived() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        a.put(Path::new(TRIP), b"content").await.unwrap();
        a.pack_loose().await.unwrap();
        through(&drive, &a, &b).await;
        let second = now_secs().unwrap() + 2;
        a.delete_kept_at(&[Path::new(TRIP)], Some(second)).await.unwrap();
        let let_go = deleted_ids(&a).await;
        a.delete_for_good_at(&let_go, second).await.unwrap();
        through(&drive, &a, &b).await;
        holds(&b, TRIP, None, "let go of").await;
        assert!(b.deleted().await.unwrap().is_empty());

        while now_secs().unwrap() < second {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        b.put(Path::new(TRIP), b"content").await.unwrap();
        b.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        let ids = deleted_ids(&b).await;
        assert!(ids.len() == 1 && ids != let_go, "{ids:?} is the id of the delete let go of");
        through(&drive, &b, &a).await;
        through(&drive, &a, &b).await;
        for s in [&a, &b] {
            holds(s, TRIP, None, "deleted again").await;
            assert_eq!(deleted_ids(s).await, ids);
        }
    }

    // ── renaming ────────────────────────────────────────────────────────────

    const PLAN: &str = "files/notes/plan.md";
    const IDEA: &str = "files/notes/idea.md";
    /// Longer than any path here.
    const LONGEST: usize = 4096;

    async fn rename(s: &TestStore, from: &str, to: &str) -> ObjectStorageResult<()> {
        s.rename(Path::new(from), Path::new(to), LONGEST).await
    }

    fn is_taken_name(answer: &ObjectStorageResult<()>) -> bool {
        matches!(answer, Err(ObjectStorageError::AlreadyExists(_)))
    }

    /// Every path the index and what is loose name in `s`, in order.
    async fn paths(s: &TestStore) -> Vec<String> {
        let mut paths: Vec<String> = s.list(Path::new("files")).await.unwrap().into_iter().map(|m| m.key).collect();
        paths.sort();
        paths
    }

    /// Two devices that hold `content` at `path`, and the drive they sync by.
    async fn two_that_hold(path: &str, content: &[u8]) -> (TestStore, TestStore, MemoryObjectStorage) {
        let (a, b, drive) = (device("did:kel:zA"), device("did:kel:zB"), MemoryObjectStorage::new());
        write_packed(&a, path, content).await;
        through(&drive, &a, &b).await;
        (a, b, drive)
    }

    /// **A file renamed is the file it was**: its content id, its chunks where
    /// they were, and when it was written. No content pack is written for it.
    #[tokio::test]
    async fn a_renamed_file_has_the_content_id_it_had() {
        let s = logging_store();
        let content = noise(300_000, 90);
        write_packed(&s, TRIP, &content).await;
        let (generation, before) = s.manifest().await.unwrap().unwrap();
        let (id, packs) = (s.content_id(Path::new(TRIP)).await.unwrap(), content_packs(&s).await);

        rename(&s, TRIP, PLAN).await.unwrap();
        assert_eq!(s.content_id(Path::new(PLAN)).await.unwrap(), id);
        assert_eq!(s.content_id(Path::new(TRIP)).await.unwrap(), None);
        assert_eq!(content_packs(&s).await, packs, "content was written");
        let (after, now) = s.manifest().await.unwrap().unwrap();
        assert_eq!(now.files[PLAN], before.files[TRIP]);
        assert_eq!(after, generation + 1, "it was not one commit");
        holds(&s, PLAN, Some(&content), "renamed").await;
        holds(&s, TRIP, None, "renamed").await;
        assert_eq!(s.logged(Path::new(PLAN)).await.unwrap(), Some(after));

        // The bytes are not needed to rename it: a device that keeps the index
        // alone does.
        for pack in &packs {
            s.inner.delete_sealed(Path::new(pack)).await.unwrap();
        }
        rename(&s, PLAN, IDEA).await.unwrap();
        assert_eq!(s.content_id(Path::new(IDEA)).await.unwrap(), id);
    }

    /// A chunk placed only in a retiring pack is sealed again under its own
    /// digest, as any write of it is, and the file reads without the tree.
    #[tokio::test]
    async fn a_renamed_file_leaves_the_retiring_tree() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (named_old, named_new) = (backing_named("rename: retiring"), backing_named("rename: standing"));
        a_tree_before_the_order(&old, &named_old, &[(TRIP, b"carried")]).await;
        let tree = Arc::new(RetiringTree::over(sealed_over(old.clone(), CEK), derive_pack_key(&CEK), &named_old));
        let s = standing_over(&new, &named_new, Some(Arc::clone(&tree)));
        open_standing_on(&s, &tree, |_| {}).await;
        let id = s.content_id(Path::new(TRIP)).await.unwrap();

        rename(&s, TRIP, PLAN).await.unwrap();
        assert_eq!(s.content_id(Path::new(PLAN)).await.unwrap(), id);
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert!(m.files[PLAN].chunks.iter().all(|r| m.reusable(r)));
        assert_eq!(s.get(Path::new(PLAN)).await.unwrap().as_ref(), b"carried");
    }

    /// **What a file kept goes with it**, here and on another device that reads
    /// the log, through more than one name: its switch, its kept versions, and
    /// the versions it retained, none of which is left to be shown at a name it
    /// had. A snapshot unnames none of them.
    #[tokio::test]
    async fn a_renamed_file_keeps_its_versions() {
        let (a, b, drive) = two_that_hold(TRIP, b"one").await;
        for s in [&a, &b] {
            s.set_keep_versions(Path::new(TRIP), true).await.unwrap();
        }
        write_packed(&a, TRIP, b"two").await;
        write_packed(&a, TRIP, b"three").await;
        through(&drive, &a, &b).await;
        // Two edits apart, so each device shows one and retains the other.
        write_packed(&a, TRIP, b"four, on a").await;
        write_packed(&b, TRIP, b"four, on b").await;
        through(&drive, &a, &b).await;
        through(&drive, &b, &a).await;
        let shown = a.get(Path::new(TRIP)).await.unwrap();
        let retained = a.retained_conflicts().await.unwrap().remove(TRIP).expect("one is retained");
        assert_eq!(retained.len(), 1);
        let mut were = BTreeMap::new();
        for (name, s) in [("a", &a), ("b", &b)] {
            let versions = s.versions(Path::new(TRIP)).await.unwrap();
            assert!(versions.len() >= 2, "{versions:?}");
            were.insert(name, versions);
        }

        rename(&a, TRIP, PLAN).await.unwrap();
        rename(&a, PLAN, IDEA).await.unwrap();
        for snapshot in [false, true] {
            if snapshot {
                a.snapshot(0, &[]).await.unwrap().unwrap();
            }
            through(&drive, &a, &b).await;
            through(&drive, &b, &a).await;
            for (name, s) in [("a", &a), ("b", &b)] {
                let at = format!("{name}, snapshot {snapshot}");
                assert_eq!(paths(s).await, [IDEA], "{at}");
                holds(s, IDEA, Some(&shown), &at).await;
                assert!(s.keeps_versions(Path::new(IDEA)).await.unwrap(), "{at}");
                let versions = s.versions(Path::new(IDEA)).await.unwrap();
                assert_eq!(versions, were[name], "{at}");
                for v in &versions {
                    s.read_version(Path::new(IDEA), &v.content_id).await.unwrap();
                }
                let conflicts = s.retained_conflicts().await.unwrap();
                assert_eq!(conflicts, BTreeMap::from([(IDEA.to_owned(), retained.clone())]), "{at}");
                assert!(s.deleted().await.unwrap().is_empty(), "{at}");
            }
        }
        // It is the file still: an older version is restored at the new name.
        let first = a.versions(Path::new(IDEA)).await.unwrap().last().unwrap().content_id.clone();
        a.restore_version(Path::new(IDEA), &first).await.unwrap();
        holds(&a, IDEA, Some(b"one"), "restored").await;
    }

    /// **The old name is in no device's list of deleted files**, whether the
    /// file was edited since, or renamed back.
    #[tokio::test]
    async fn a_rename_leaves_nothing_in_trash_on_either_device() {
        let (a, b, drive) = two_that_hold(TRIP, b"content").await;
        for (from, to) in [(TRIP, PLAN), (PLAN, IDEA), (IDEA, TRIP), (TRIP, PLAN)] {
            rename(&a, from, to).await.unwrap();
            through(&drive, &a, &b).await;
            for s in [&a, &b] {
                assert_eq!(paths(s).await, [to]);
                holds(s, to, Some(b"content"), "renamed").await;
                assert!(s.deleted().await.unwrap().is_empty(), "{from} to {to}");
                assert!(s.retained_conflicts().await.unwrap().is_empty(), "{from} to {to}");
            }
        }
        // Nor is it once a file is made at the old name and deleted: that one is.
        write_packed(&a, TRIP, b"another").await;
        a.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        through(&drive, &a, &b).await;
        for s in [&a, &b] {
            let kept = s.deleted().await.unwrap();
            assert_eq!(kept.iter().map(|d| (d.path.as_str(), d.size)).collect::<Vec<_>>(), [(TRIP, 7)]);
            holds(s, PLAN, Some(b"content"), "beside it").await;
        }
    }

    /// **A file deleted before a rename stays deleted from where it was**, and
    /// goes back there: one from the name the file had, one from the name it
    /// has, and one from a folder that has another name since.
    #[tokio::test]
    async fn what_was_deleted_before_a_rename_is_put_back_where_it_was() {
        let (a, b, drive) = two_that_hold("files/trip/kept.md", b"kept").await;
        for path in ["files/trip/gone.md", TRIP, PLAN] {
            write_packed(&a, path, path.as_bytes()).await;
            a.delete_kept(&[Path::new(path)]).await.unwrap();
        }
        write_packed(&a, TRIP, b"another").await;
        rename(&a, TRIP, PLAN).await.unwrap();
        rename(&a, "files/trip", "files/tour").await.unwrap();
        through(&drive, &a, &b).await;
        let deleted = |kept: Vec<DeletedFile>| kept.into_iter().map(|d| d.path).collect::<BTreeSet<_>>();
        for s in [&a, &b] {
            let kept = deleted(s.deleted().await.unwrap());
            assert_eq!(kept, ["files/trip/gone.md", TRIP, PLAN].map(str::to_owned).into());
        }

        let back: Vec<PutBack> = b.deleted().await.unwrap().iter().map(|d| at_its_place(&d.id)).collect();
        assert_eq!(b.put_back(&back).await.unwrap().len(), 1, "the name that is taken is left, and it alone");
        through(&drive, &b, &a).await;
        for s in [&a, &b] {
            holds(s, "files/trip/gone.md", Some(b"files/trip/gone.md"), "put back").await;
            holds(s, TRIP, Some(TRIP.as_bytes()), "put back").await;
            holds(s, PLAN, Some(b"another"), "beside it").await;
            holds(s, "files/tour/kept.md", Some(b"kept"), "beside it").await;
            assert_eq!(deleted(s.deleted().await.unwrap()), [PLAN.to_owned()].into());
        }
    }

    /// **A folder goes with all that is in it, its empty folders too, in one
    /// commit**, and nothing beside it does.
    #[tokio::test]
    async fn a_folder_is_renamed_with_what_is_in_it() {
        let (a, b, drive) = two_that_hold("files/trip/a.md", b"a").await;
        a.put(Path::new("files/trip/day/b.md"), b"b").await.unwrap();
        a.put(Path::new("files/trip/empty/."), b"").await.unwrap();
        for beside in ["files/trip-2/c.md", "files/trip.md", "files/trip 2"] {
            a.put(Path::new(beside), b"beside").await.unwrap();
        }
        a.pack_loose().await.unwrap();
        let (generation, _) = a.manifest().await.unwrap().unwrap();
        rename(&a, "files/trip", "files/tour").await.unwrap();
        assert_eq!(a.manifest().await.unwrap().unwrap().0, generation + 1, "it was not one commit");
        through(&drive, &a, &b).await;
        let owed = ["files/tour/a.md", "files/tour/day/b.md", "files/tour/empty/.", "files/trip 2", "files/trip-2/c.md", "files/trip.md"];
        for s in [&a, &b] {
            assert_eq!(paths(s).await, owed);
            holds(s, "files/tour/day/b.md", Some(b"b"), "renamed").await;
            assert!(s.deleted().await.unwrap().is_empty());
        }
        // An empty folder alone has a name to give too.
        rename(&a, "files/tour/empty", "files/tour/still empty").await.unwrap();
        assert!(paths(&a).await.contains(&"files/tour/still empty/.".to_owned()));
        assert!(matches!(rename(&a, "files/trip", "files/none").await, Err(ObjectStorageError::NotFound(_))));
    }

    /// **A name that is taken renames nothing**: by a file, by a folder, by a
    /// write not packed yet, by a delete a pass has not applied yet, and by the
    /// thing itself. Neither does a name in another folder.
    #[tokio::test]
    async fn a_taken_name_renames_nothing() {
        let s = logging_store();
        for path in [TRIP, "files/notes/file", "files/notes/folder/x", "files/notes/deleted", "files/notes/thing/y"] {
            s.put(Path::new(path), path.as_bytes()).await.unwrap();
        }
        s.pack_loose().await.unwrap();
        s.put(Path::new("files/notes/loose"), b"loose").await.unwrap();
        s.put(Path::new("files/notes/loose folder/z"), b"loose").await.unwrap();
        s.delete(Path::new("files/notes/deleted")).await.unwrap();
        let (generation, _) = s.manifest().await.unwrap().unwrap();
        let before = paths(&s).await;
        for from in [TRIP, "files/notes/thing"] {
            for name in ["file", "folder", "loose", "loose folder", "deleted"] {
                let answer = rename(&s, from, &format!("files/notes/{name}")).await;
                assert!(is_taken_name(&answer), "{from} to {name}: {answer:?}");
            }
            assert!(is_taken_name(&rename(&s, from, from).await));
        }
        for elsewhere in ["files/plan.md", "files/notes/folder/plan.md", "notes/plan.md"] {
            assert!(matches!(rename(&s, TRIP, elsewhere).await, Err(ObjectStorageError::InvalidKey(_))), "{elsewhere}");
        }
        assert_eq!(s.manifest().await.unwrap().unwrap().0, generation, "something was committed");
        assert_eq!(paths(&s).await, before);
        holds(&s, "files/notes/loose", Some(b"loose"), "taken").await;
        // Once a pass has applied the delete, the name is free.
        s.pack_loose().await.unwrap();
        rename(&s, TRIP, "files/notes/deleted").await.unwrap();
        holds(&s, "files/notes/deleted", Some(TRIP.as_bytes()), "renamed").await;
    }

    /// **A rename here and a write there to the old name, made apart, lose
    /// nothing**: once both have reconciled, the write is at the old name and
    /// the file that was renamed at the new one, whichever clock is ahead.
    #[tokio::test]
    async fn a_rename_and_a_write_made_apart_keep_both() {
        for ahead in [-60i64, 60] {
            let (a, b, drive) = two_that_hold(TRIP, b"content").await;
            rename(&a, TRIP, PLAN).await.unwrap();
            let at = now_secs().unwrap().saturating_add_signed(ahead);
            write_at(&b, TRIP, b"edited there", at).await;
            through(&drive, &a, &b).await;
            through(&drive, &b, &a).await;
            for s in [&a, &b] {
                assert_eq!(paths(s).await, [TRIP, PLAN].map(str::to_owned).into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>());
                holds(s, TRIP, Some(b"edited there"), "the write").await;
                holds(s, PLAN, Some(b"content"), "the rename").await;
                assert!(s.deleted().await.unwrap().is_empty());
            }
        }
        // So do a rename and a delete.
        let (a, b, drive) = two_that_hold(TRIP, b"content").await;
        b.set_keep_versions(Path::new(TRIP), true).await.unwrap();
        rename(&a, TRIP, PLAN).await.unwrap();
        b.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        through(&drive, &a, &b).await;
        through(&drive, &b, &a).await;
        for s in [&a, &b] {
            assert_eq!(paths(s).await, [PLAN]);
            holds(s, PLAN, Some(b"content"), "renamed and deleted apart").await;
        }
    }

    /// **Two devices that rename one file apart leave it at both names**, whole
    /// at each on both, with what each kept of it, and nothing in Trash.
    #[tokio::test]
    async fn a_file_renamed_apart_on_two_devices_is_at_both_names() {
        let (a, b, drive) = two_that_hold(TRIP, b"first").await;
        for s in [&a, &b] {
            s.set_keep_versions(Path::new(TRIP), true).await.unwrap();
        }
        write_packed(&a, TRIP, b"second").await;
        through(&drive, &a, &b).await;
        rename(&a, TRIP, PLAN).await.unwrap();
        rename(&b, TRIP, IDEA).await.unwrap();
        for _ in 0..2 {
            through(&drive, &a, &b).await;
            through(&drive, &b, &a).await;
        }
        for (s, its_own) in [(&a, PLAN), (&b, IDEA)] {
            assert_eq!(paths(s).await, [IDEA, PLAN]);
            for path in [PLAN, IDEA] {
                holds(s, path, Some(b"second"), "renamed apart").await;
            }
            let kept = s.versions(Path::new(its_own)).await.unwrap();
            let first = kept.iter().find(|v| v.content_id == content_id_of(b"first")).expect("the version it kept");
            assert_eq!(&*s.read_version(Path::new(its_own), &first.content_id).await.unwrap(), b"first");
            assert!(s.deleted().await.unwrap().is_empty());
            assert!(s.retained_conflicts().await.unwrap().is_empty());
        }
    }

    /// **A folder is not renamed where a path beneath it would be longer than
    /// one may be**: nothing is written and every file is where it was. A path
    /// as long as may be is renamed, and a folder's own entry is no longer than
    /// the folder.
    #[tokio::test]
    async fn a_rename_that_makes_a_path_beneath_too_long_renames_nothing() {
        let s = logging_store();
        let (deep, empty) = ("files/trip/deep/down/a.md", "files/trip/deep/down/abcd");
        s.put(Path::new(deep), b"a").await.unwrap();
        s.put(Path::new(&format!("{empty}/{}", crate::fs_view::FOLDER_ENTRY)), b"").await.unwrap();
        s.pack_loose().await.unwrap();
        let (generation, before) = s.manifest().await.unwrap().unwrap();
        let (from, to) = (Path::new("files/trip"), Path::new("files/journey"));
        let longest = "files/journey/deep/down/a.md".len();
        assert_eq!(empty.len(), deep.len());

        let refused = s.rename(from, to, longest - 1).await;
        assert!(matches!(refused, Err(ObjectStorageError::OverTheLimit(_))), "{refused:?}");
        let (after, now) = s.manifest().await.unwrap().unwrap();
        assert_eq!((after, &now.files), (generation, &before.files));
        s.rename(from, to, longest).await.unwrap();
        holds(&s, "files/journey/deep/down/a.md", Some(b"a"), "as long as may be").await;
    }

    /// `entries` as a segment of another device's, read by `s`.
    async fn reads(s: &TestStore, n: u32, entries: Vec<HistoryEntry>) {
        let mut segment = Segment::new("did:kel:zC", u64::from(n));
        segment.entries = entries;
        plant_index_chunk(s, n, &segment.to_chunk(&K_LOG).unwrap()).await;
        s.reconcile().await.unwrap().unwrap();
    }

    fn left_for(to: &str, content: &[u8], at: u64) -> HistoryEntry {
        HistoryEntry::ObjectDelete { path: TRIP.into(), parent: Some(content_id_of(content)), at, renamed_to: Some(to.into()) }
    }

    fn arrived_at(path: &str, content: &[u8], at: u64) -> HistoryEntry {
        HistoryEntry::ObjectWrite {
            path: path.into(),
            digest: content_id_of(content),
            size: content.len() as u64,
            parent: None,
            at,
            written_from: None,
            renamed_from: Some(TRIP.into()),
        }
    }

    /// **A delete is read as a rename's only beside the write that arrived**, in
    /// its own segment, at the path it names and of the contents it deletes. By
    /// itself it is a delete: the file is kept as deleted, and its kept
    /// versions are at no other path. A snapshot reads it the same.
    #[tokio::test]
    async fn a_delete_that_names_a_rename_with_no_write_is_a_kept_delete() {
        let at = now_secs().unwrap() + 5;
        let beside = [
            None,
            Some(arrived_at(PLAN, b"first", at)),
            Some(arrived_at(IDEA, b"second", at)),
        ];
        for (case, write) in beside.into_iter().enumerate() {
            let s = logging_store();
            write_packed(&s, TRIP, b"first").await;
            s.set_keep_versions(Path::new(TRIP), true).await.unwrap();
            write_packed(&s, TRIP, b"second").await;
            reads(&s, 900, std::iter::once(left_for(PLAN, b"second", at)).chain(write).collect()).await;
            // The write it names, in a segment of its own.
            if case == 0 {
                reads(&s, 901, vec![arrived_at(PLAN, b"second", at + 1)]).await;
            }
            for snapshot in [false, true] {
                if snapshot {
                    s.snapshot(0, &[]).await.unwrap().unwrap();
                    s.reconcile().await.unwrap().unwrap();
                }
                let at = format!("case {case}, snapshot {snapshot}");
                holds(&s, TRIP, None, &at).await;
                let kept = s.deleted().await.unwrap();
                assert_eq!(kept.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(), [TRIP], "{at}");
                let (_, m) = s.manifest().await.unwrap().unwrap();
                assert!(m.versions.is_empty() && m.files.values().all(|e| !e.keep_versions), "{at}");
            }
            s.put_back(&[PutBack { id: deleted_ids(&s).await.remove(0), to: None }]).await.unwrap();
            holds(&s, TRIP, Some(b"second"), "put back").await;
        }
    }

    /// **A write is read as a rename's only beside the delete it left**, and is
    /// a write otherwise: the file it names is where it was, with what it kept,
    /// and the contents are a file at the path that was written.
    #[tokio::test]
    async fn a_write_that_names_a_rename_with_no_delete_is_a_write() {
        let at = now_secs().unwrap() + 5;
        for beside in [None, Some(left_for(IDEA, b"second", at))] {
            let s = logging_store();
            write_packed(&s, TRIP, b"first").await;
            s.set_keep_versions(Path::new(TRIP), true).await.unwrap();
            write_packed(&s, TRIP, b"second").await;
            let were = s.versions(Path::new(TRIP)).await.unwrap();
            let is_deleted = beside.is_some();
            reads(&s, 900, std::iter::once(arrived_at(PLAN, b"second", at)).chain(beside).collect()).await;
            holds(&s, PLAN, Some(b"second"), "the write").await;
            let written = s.versions(Path::new(PLAN)).await.unwrap();
            assert!(written.iter().all(|v| v.content_id != content_id_of(b"first")), "{written:?}");
            if is_deleted {
                assert_eq!(s.deleted().await.unwrap().len(), 1);
            } else {
                holds(&s, TRIP, Some(b"second"), "where it was").await;
                assert_eq!(s.versions(Path::new(TRIP)).await.unwrap(), were);
                assert!(s.deleted().await.unwrap().is_empty());
            }
        }
    }

    /// A file purged at the name it was renamed to is kept as deleted at the
    /// name before by no device, while the name before is in the log for a file
    /// that was deleted from it.
    #[tokio::test]
    async fn a_file_purged_after_a_rename_is_not_in_trash_at_the_name_before() {
        let (a, b, drive) = two_that_hold(TRIP, b"deleted before").await;
        a.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        write_packed(&a, TRIP, b"renamed").await;
        rename(&a, TRIP, PLAN).await.unwrap();
        through(&drive, &a, &b).await;
        a.purge(Path::new(PLAN)).await.unwrap().unwrap();
        let fresh = device("did:kel:zNew");
        let (_, m) = a.manifest().await.unwrap().unwrap();
        for pack in content_packs(&a).await {
            fresh.inner.put_sealed(Path::new(&pack), &a.inner.get_sealed(Path::new(&pack)).await.unwrap()).await.unwrap();
        }
        plant_index_chunk(&fresh, 1, &b.manifest().await.unwrap().unwrap().1.to_chunk().unwrap()).await;
        plant_index_chunk(&fresh, 2, &a.read_framed_chunk(&m.log[0]).await.unwrap()).await;
        fresh.reconcile().await.unwrap().unwrap();
        assert_eq!(m.log.len(), 1, "the purge left more than its snapshot");
        assert!(paths(&fresh).await.is_empty(), "{:?}", paths(&fresh).await);
        let kept: Vec<String> = fresh.manifest().await.unwrap().unwrap().1.deleted.values().flatten().map(|d| d.entry.content_id()).collect();
        assert_eq!(kept, [content_id_of(b"deleted before")]);
    }

    /// **The newest edit is what goes, packed or not**, and no loose copy is
    /// read at the old name after, or stands in for the file at the new one.
    /// One written while the rename is made is not left behind: the commit is
    /// refused for it, and made again with it.
    #[tokio::test]
    async fn a_file_not_yet_packed_is_renamed_with_its_newest_edit() {
        let s = logging_store();
        s.put(Path::new(TRIP), b"never packed").await.unwrap();
        rename(&s, TRIP, PLAN).await.unwrap();
        holds(&s, PLAN, Some(b"never packed"), "loose alone").await;
        s.put(Path::new(PLAN), b"edited since").await.unwrap();
        s.put(Path::new("files/trip/a.md"), b"a").await.unwrap();
        rename(&s, PLAN, IDEA).await.unwrap();
        rename(&s, "files/trip", "files/tour").await.unwrap();
        holds(&s, IDEA, Some(b"edited since"), "loose over packed").await;
        holds(&s, "files/tour/a.md", Some(b"a"), "in a folder").await;
        assert_eq!(paths(&s).await, [IDEA, "files/tour/a.md"]);

        // Copies a pass has packed, back on the shelf at both names.
        for name in [IDEA, TRIP] {
            s.inner.put_at(Path::new(name), 0, b"packed long since").await.unwrap();
        }
        assert_eq!(paths(&s).await, [IDEA, "files/tour/a.md"]);
        rename(&s, IDEA, TRIP).await.unwrap();
        holds(&s, TRIP, Some(b"edited since"), "over a copy put behind it").await;
        holds(&s, IDEA, None, "a copy left at the old name").await;

        // An edit, or a delete, that lands between the look and the commit.
        let (base_gen, reading, base) = s.base().await.unwrap();
        for lands in [TRIP, PLAN] {
            let mut writer = PackWriter::content(Arc::clone(&s.inner), s.k_pack);
            let change = s.renaming(&base, (TRIP, PLAN, LONGEST), &mut writer).await.unwrap();
            s.put(Path::new(lands), b"landed").await.unwrap();
            let settled = Some(OnlyWhere::Settled { from: TRIP, to: PLAN });
            let on = (base_gen, &reading, &base);
            let moved = s.commit_change_where(&mut writer, on, change, "test", settled).await.unwrap().unwrap_err();
            assert!(moved.by_what_is_loose, "{lands}: {moved:?}");
            assert_eq!(s.manifest().await.unwrap().unwrap().0, base_gen);
            s.inner.delete(Path::new(lands)).await.unwrap();
        }
    }

    /// `s`'s log as a build that does not know the two fields a rename adds
    /// reads it: every segment without them, planted on `to`'s shelf with the
    /// packs that hold no segment.
    async fn ship_without_the_two_fields(s: &TestStore, to: &TestStore) {
        for pack in content_packs(s).await {
            let blob = s.inner.get_sealed(Path::new(&pack)).await.unwrap();
            to.inner.put_sealed(Path::new(&pack), &blob).await.unwrap();
        }
        let (_, m) = s.manifest().await.unwrap().unwrap();
        plant_index_chunk(to, 1, &m.to_chunk().unwrap()).await;
        let mut stripped = 0;
        for (n, r) in m.log.iter().enumerate() {
            let mut segment = Segment::from_chunk(&K_LOG, &s.read_framed_chunk(r).await.unwrap()).unwrap();
            for entry in &mut segment.entries {
                let field = match entry {
                    HistoryEntry::ObjectWrite { renamed_from, .. } => renamed_from,
                    HistoryEntry::ObjectDelete { renamed_to, .. } => renamed_to,
                    HistoryEntry::Record { .. } => continue,
                };
                stripped += usize::from(field.take().is_some());
            }
            plant_index_chunk(to, 2 + n as u32, &segment.to_chunk(&K_LOG).unwrap()).await;
        }
        assert!(stripped > 0, "the log says nothing of a rename");
    }

    /// **A log that holds a rename, read without the two fields that say so,
    /// loses no contents**: the file is at its new name, whole, with what it
    /// retained, and the old name is a deleted file. That is what a build made
    /// before them reads.
    #[tokio::test]
    async fn a_rename_read_as_a_write_and_a_delete_loses_no_contents() {
        let (a, b, drive) = two_that_hold(TRIP, b"content").await;
        write_packed(&a, TRIP, b"edited on a").await;
        write_packed(&b, TRIP, b"edited on b").await;
        through(&drive, &a, &b).await;
        through(&drive, &b, &a).await;
        let shown = a.get(Path::new(TRIP)).await.unwrap();
        rename(&a, TRIP, PLAN).await.unwrap();

        let old = device("did:kel:zOld");
        ship_without_the_two_fields(&a, &old).await;
        let read = old.reconcile().await.unwrap().unwrap();
        assert_eq!(read.paths_pending_content, 0);
        assert_eq!(paths(&old).await, [PLAN], "a version is shown at the old name");
        holds(&old, PLAN, Some(&shown), "read without the fields").await;
        let retained = old.retained_conflicts().await.unwrap();
        assert_eq!(retained[PLAN].len(), 1);
        let mut both = vec![shown.to_vec(), old.read_retained(Path::new(PLAN), &retained[PLAN][0]).await.unwrap().to_vec()];
        both.sort();
        assert_eq!(both, [b"edited on a".to_vec(), b"edited on b".to_vec()]);
        assert!(old.deleted().await.unwrap().iter().all(|d| d.path == TRIP));
        assert!(!old.deleted().await.unwrap().is_empty(), "this reads the fields after all");
        old.put(Path::new("files/later.md"), b"later").await.unwrap();
        old.pack_loose().await.unwrap();
        old.snapshot(0, &[]).await.unwrap().unwrap();
        holds(&old, PLAN, Some(&shown), "after a pass and a snapshot").await;
    }

    /// A file renamed and then let go of for good is gone from a device that
    /// hears of both at once, its bytes with it, though it held them at the
    /// name before.
    #[tokio::test]
    async fn a_file_let_go_of_after_a_rename_leaves_every_device() {
        let content = noise(200_000, 91);
        let (a, b, drive) = two_that_hold(TRIP, &content).await;
        let chunks = chunks_of(&b, TRIP).await;
        rename(&a, TRIP, PLAN).await.unwrap();
        a.delete_kept(&[Path::new(PLAN)]).await.unwrap();
        a.delete_for_good(&deleted_ids(&a).await).await.unwrap();
        // The log alone crosses, as from a drive that has let go of it too.
        for m in a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            if !is_content_pack(&m.key) {
                let blob = a.inner.get_sealed(Path::new(&m.key)).await.unwrap();
                b.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
            }
        }
        b.reconcile().await.unwrap().unwrap();
        assert!(paths(&b).await.is_empty() && b.deleted().await.unwrap().is_empty());
        assert!(held_anywhere(&b, &chunks).await, "the bytes went with no pass, so this shows nothing");
        b.remove_owed().await.unwrap();
        assert!(!held_anywhere(&b, &chunks).await, "the bytes are here still");
        drop(drive);
    }

    /// **A folder of 10,000 files is renamed in one commit**, its renames in as
    /// many segments as they need, and another device reads them all. What it
    /// took is printed.
    #[tokio::test]
    async fn a_folder_of_ten_thousand_files_is_renamed() {
        const FILES: usize = 10_000;
        let (a, b, drive) = (device("did:kel:zA"), device("did:kel:zB"), MemoryObjectStorage::new());
        for n in 0..FILES {
            a.put(Path::new(&format!("files/photos/2026/summer/IMG_{n:05}.jpg")), &n.to_le_bytes()).await.unwrap();
        }
        a.pack_loose().await.unwrap();
        through(&drive, &a, &b).await;
        let (generation, before) = a.manifest().await.unwrap().unwrap();
        let began = std::time::Instant::now();
        rename(&a, "files/photos", "files/pictures").await.unwrap();
        eprintln!("a folder of {FILES} files was renamed in {:?}", began.elapsed());
        let (after, m) = a.manifest().await.unwrap().unwrap();
        assert_eq!(after, generation + 1);
        assert!(m.log.len() > before.log.len() + 1, "one segment held them all, so this shows nothing of more");
        through(&drive, &a, &b).await;
        for s in [&a, &b] {
            let (_, m) = s.manifest().await.unwrap().unwrap();
            assert_eq!(within(&m.files, "files/pictures").count(), FILES);
            assert_eq!(m.files.len(), FILES);
            assert!(s.deleted().await.unwrap().is_empty());
        }
    }

    // ── removal of what was let go of ───────────────────────────────────────

    async fn owed(s: &TestStore) -> BTreeSet<PackId> {
        s.manifest().await.unwrap().unwrap().1.owed.clone()
    }

    /// The digests of every chunk of the one deleted file kept from `path`.
    async fn chunks_kept(s: &TestStore, path: &str) -> Vec<String> {
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert_eq!(m.deleted[path].len(), 1);
        m.deleted[path][0].entry.chunks.iter().map(|r| r.digest.clone()).collect()
    }

    /// `from`'s superblocks, and its index packs with them, put on `to`'s
    /// shelf: its state is then the one `to` builds on where it is the newer.
    async fn ship_state(from: &TestStore, to: &TestStore) {
        for prefix in [PACK_PREFIX, SUPERBLOCK_PREFIX] {
            for m in from.inner.list_sealed(Path::new(prefix)).await.unwrap() {
                if !is_content_pack(&m.key) {
                    let blob = from.inner.get_sealed(Path::new(&m.key)).await.unwrap();
                    to.put_sealed(Path::new(&m.key), &blob).await.unwrap();
                }
            }
        }
    }

    /// Commit until `s`'s generation is past `other`'s.
    async fn get_ahead(s: &TestStore, other: &TestStore) {
        while s.manifest().await.unwrap().unwrap().0 <= other.manifest().await.unwrap().unwrap().0 + 3 {
            let keep = !s.keeps_versions(Path::new("files/large.bin")).await.unwrap();
            s.set_keep_versions(Path::new("files/large.bin"), keep).await.unwrap();
        }
    }

    /// A store with a deleted file beside a live one that fills most of their
    /// pack, and the deleted file's chunks. By the rule for a sparse pack,
    /// none here is rewritten.
    async fn beside_a_live_file() -> (TestStore, Vec<String>, Vec<u8>) {
        let s = logging_store();
        let large = noise(12_000_000, 71);
        s.put(Path::new(TRIP), &noise(300_000, 70)).await.unwrap();
        s.put(Path::new("files/large.bin"), &large).await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        let gone = chunks_kept(&s, TRIP).await;
        (s, gone, large)
    }

    /// A file deleted for good is in no pack here once removal has run, every
    /// pack read. One with the same contents as a live file, as a kept version
    /// or as another deleted file still kept takes no chunk of them with it.
    #[tokio::test]
    async fn deleting_for_good_removes_only_what_nothing_else_holds() {
        let s = logging_store();
        let contents: Vec<Vec<u8>> = (0..4).map(|n| noise(200_000, 80 + n)).collect();
        for (n, content) in contents.iter().enumerate() {
            s.put(Path::new(&format!("files/gone-{n}")), content).await.unwrap();
        }
        s.put(Path::new("files/live"), &contents[1]).await.unwrap();
        s.put(Path::new("files/versioned"), &contents[2]).await.unwrap();
        s.put(Path::new("files/kept"), &contents[3]).await.unwrap();
        s.pack_loose().await.unwrap();
        s.set_keep_versions(Path::new("files/versioned"), true).await.unwrap();
        write_packed(&s, "files/versioned", b"a newer version").await;
        s.delete_kept(&[Path::new("files/kept")]).await.unwrap();
        let kept = deleted_ids(&s).await;
        let gone: Vec<String> = (0..4).map(|n| format!("files/gone-{n}")).collect();
        s.delete_kept(&gone.iter().map(Path::new).collect::<Vec<_>>()).await.unwrap();
        let mut chunks = Vec::new();
        for path in &gone {
            chunks.push(chunks_kept(&s, path).await);
        }

        let ids: Vec<String> = deleted_ids(&s).await.into_iter().filter(|id| !kept.contains(id)).collect();
        s.delete_for_good(&ids).await.unwrap();
        let packs = owed(&s).await;
        assert!(!packs.is_empty(), "nothing is owed");
        assert!(held_anywhere(&s, &chunks[0]).await, "the bytes went with no pass, so this shows nothing");
        assert_eq!(s.remove_owed().await.unwrap(), packs.len());

        for (n, chunks) in chunks.iter().enumerate() {
            assert_eq!(held_anywhere(&s, chunks).await, n != 0, "the contents of gone-{n}");
        }
        assert!(owed(&s).await.is_empty());
        holds(&s, "files/live", Some(&contents[1]), "beside the removal").await;
        let versions = s.versions(Path::new("files/versioned")).await.unwrap();
        let version = s.read_version(Path::new("files/versioned"), &versions[0].content_id).await.unwrap();
        assert!(version[..] == contents[2][..]);
        assert_eq!(deleted_ids(&s).await, kept);
        s.put_back(&[at_its_place(&kept[0])]).await.unwrap();
        holds(&s, "files/kept", Some(&contents[3]), "put back after the removal").await;
        assert_eq!(s.remove_owed().await.unwrap(), 0);
    }

    /// The manifest of every generation `s` keeps that can be gone back to. One
    /// whose manifest's pack was swept cannot be.
    async fn kept_manifests(s: &TestStore) -> Vec<Manifest> {
        let mut kept = Vec::new();
        for (_, key) in superblock_keys(&*s.inner).await.unwrap() {
            let Ok(sb) = read_superblock_checked(&*s.inner, &s.k_pack, &key).await.unwrap() else {
                panic!("{key} does not open");
            };
            match s.read_framed_chunk(&sb.manifest).await {
                Ok(framed) => kept.push(Manifest::from_chunk(&framed).unwrap()),
                Err(ObjectStorageError::NotFound(_)) => {}
                Err(e) => panic!("{key}: {e}"),
            }
        }
        assert!(!kept.is_empty());
        kept
    }

    async fn kept_generations_name(s: &TestStore, path: &str) -> bool {
        kept_manifests(s).await.iter().any(|m| m.entries_at(path).next().is_some())
    }

    /// After removal no generation this device keeps names the file, or a pack
    /// that held it, so none of them can bring either back.
    #[tokio::test]
    async fn after_removal_no_kept_generation_names_the_file() {
        let (s, _, _) = beside_a_live_file().await;
        s.delete_for_good(&deleted_ids(&s).await).await.unwrap();
        assert!(kept_generations_name(&s, TRIP).await, "the generation before does not name it, so this shows nothing");
        let packs = owed(&s).await;
        assert!(!packs.is_empty());
        s.remove_owed().await.unwrap();
        assert!(!kept_generations_name(&s, TRIP).await);
        for m in kept_manifests(&s).await {
            assert!(packs_named(&m).is_disjoint(&packs), "generation {} names a pack that held it", m.generation);
        }
    }

    /// A chunk that is here in a pack owed removal, and that another file names
    /// in a pack this device does not hold, stays here: the file that read it
    /// from here still does.
    #[tokio::test]
    async fn a_chunk_also_named_in_a_pack_not_here_stays_on_this_device() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let shared = noise(3_000_000, 60);
        let ending = |tail: u64| [shared.clone(), noise(200_000, tail)].concat();
        let (here, elsewhere) = (ending(61), ending(62));
        b.put(Path::new(TRIP), &noise(300_000, 63)).await.unwrap();
        b.put(Path::new("files/y.bin"), &here).await.unwrap();
        b.pack_loose().await.unwrap();
        b.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        let gone = chunks_kept(&b, TRIP).await;

        // Of A's file, B holds the index and not the content.
        a.put(Path::new("files/a.bin"), &elsewhere).await.unwrap();
        a.pack_loose().await.unwrap();
        for m in a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            if !is_content_pack(&m.key) {
                let blob = a.inner.get_sealed(Path::new(&m.key)).await.unwrap();
                b.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
            }
        }
        b.reconcile().await.unwrap().unwrap();
        let (theirs, ours) = (chunks_of(&b, "files/a.bin").await, chunks_of(&b, "files/y.bin").await);
        assert!(theirs.iter().any(|c| ours.contains(c)), "the files share no chunk, so this shows nothing");

        b.delete_for_good(&deleted_ids(&b).await).await.unwrap();
        assert!(!owed(&b).await.is_empty());
        b.remove_owed().await.unwrap();
        assert!(!held_anywhere(&b, &gone).await);
        holds(&b, "files/y.bin", Some(&here), "beside the removal").await;
    }

    /// A path the log has a file at is not a deleted one, though where the file
    /// is has not arrived: what this device holds of the path stays.
    #[tokio::test]
    async fn a_path_whose_file_has_not_arrived_is_not_taken_for_deleted() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        write_packed(&b, TRIP, &noise(200_000, 64)).await;
        let version = chunks_of(&b, TRIP).await;
        b.set_keep_versions(Path::new(TRIP), true).await.unwrap();
        write_packed(&b, TRIP, b"second").await;
        ship_packs(&b, &a).await;
        a.reconcile().await.unwrap().unwrap();
        a.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        write_packed(&a, TRIP, b"third").await;

        // The log arrives, and no manifest.
        let mut n = 1;
        for m in a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            if is_content_pack(&m.key) {
                continue;
            }
            let plaintext = open_pack(&a.k_pack, &a.inner.get_sealed(Path::new(&m.key)).await.unwrap()).unwrap();
            for (_, framed) in scan_chunks(&plaintext) {
                if matches!(unframe_chunk(framed), Ok((ChunkKind::HistorySegment, _))) {
                    plant_index_chunk(&b, n, framed).await;
                    n += 1;
                }
            }
        }
        let read = b.reconcile().await.unwrap().unwrap();
        assert_eq!(read.paths_pending_content, 1);
        b.remove_owed().await.unwrap();
        assert!(held_anywhere(&b, &version).await, "a version went with a delete the path was written after");
    }

    /// Compaction alone rewrites no pack that is mostly live. Owed removal, one
    /// is rewritten; and stopped after any of the three commits, the next call
    /// finishes.
    #[tokio::test]
    async fn a_removal_stopped_after_any_commit_is_finished_by_the_next() {
        for commits in 1..=3 {
            let (s, gone, large) = beside_a_live_file().await;
            s.delete_for_good(&deleted_ids(&s).await).await.unwrap();
            if commits == 1 {
                // What nothing owes stays: the pack is mostly live.
                let owed = owed(&s).await;
                let (generation, _) = s.manifest().await.unwrap().unwrap();
                commit_edited_manifest(&s, generation + 1, |m| {
                    m.as_object_mut().unwrap().remove("owed");
                    m["version"] = 1.into();
                })
                .await;
                s.invalidate_manifest_cache();
                s.compact().await.unwrap();
                assert!(held_anywhere(&s, &gone).await, "compaction rewrote the pack unasked, so this shows nothing");
                let (generation, _) = s.manifest().await.unwrap().unwrap();
                commit_edited_manifest(&s, generation + 1, |m| {
                    m["owed"] = serde_json::to_value(&owed).unwrap();
                    m["version"] = 2.into();
                })
                .await;
                s.invalidate_manifest_cache();
            }
            if commits > 1 {
                assert!(s.compact().await.unwrap().unwrap().packs_rewritten > 0);
                assert!(held_anywhere(&s, &gone).await, "the generation before still names it");
            }
            if commits > 2 {
                let (generation, _) = s.manifest().await.unwrap().unwrap();
                commit_edited_manifest(&s, generation + 1, |m| {
                    m.as_object_mut().unwrap().remove("owed");
                    m["version"] = 1.into();
                })
                .await;
                s.invalidate_manifest_cache();
            }
            s.remove_owed().await.unwrap();
            if commits > 2 {
                // Nothing is owed after the last commit. What is left is a pack
                // nothing names, which is any compaction's to sweep.
                assert!(held_anywhere(&s, &gone).await, "the sweep had run, so this shows nothing");
                s.compact().await.unwrap();
            }
            assert!(!held_anywhere(&s, &gone).await, "stopped after {commits}");
            assert!(owed(&s).await.is_empty());
            assert!(!kept_generations_name(&s, TRIP).await, "stopped after {commits}");
            holds(&s, "files/large.bin", Some(&large), "beside the removal").await;
        }
    }

    /// Removal does not run beside a write whose packs no commit names yet; it
    /// is still owed, and the next call does it.
    #[tokio::test]
    async fn a_removal_refused_beside_a_write_is_still_owed() {
        let (s, gone, _) = beside_a_live_file().await;
        s.delete_for_good(&deleted_ids(&s).await).await.unwrap();
        let mut sink = s.begin_stream(Path::new("files/new.bin")).await.unwrap().unwrap();
        sink.push(b"in progress").await.unwrap();
        assert!(s.remove_owed().await.is_err());
        assert!(!owed(&s).await.is_empty());
        sink.commit().await.unwrap();
        drop(sink);
        s.remove_owed().await.unwrap();
        assert!(!held_anywhere(&s, &gone).await);
        holds(&s, "files/new.bin", Some(b"in progress"), "written beside a removal").await;
    }

    /// A pack this device does not hold owes it no removal: nothing is fetched
    /// and nothing is left owed.
    #[tokio::test]
    async fn a_pack_not_on_this_device_is_owed_nothing_here() {
        let (s, _, _) = beside_a_live_file().await;
        s.delete_for_good(&deleted_ids(&s).await).await.unwrap();
        for pack in owed(&s).await {
            s.inner.delete_sealed(Path::new(pack.as_str())).await.unwrap();
        }
        s.remove_owed().await.unwrap();
        assert!(owed(&s).await.is_empty());
    }

    /// The term runs from when this device first held the delete, by its own
    /// clock: a deleting device's clock ten days wrong either way does not
    /// change when. Each device lets go by its own term, and what one let go
    /// of is not listed again, nor its bytes brought back, by a later pass
    /// with one that keeps it still.
    #[tokio::test]
    async fn a_deleted_file_expires_by_the_term_of_the_device_that_holds_it() {
        for wrong in [-10i64, 10] {
            let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
            let drive = MemoryObjectStorage::new();
            let now = now_secs().unwrap();
            let theirs = now.checked_add_signed(wrong * 24 * 60 * 60).unwrap();
            write_at(&a, TRIP, b"content", now - 30 * 24 * 60 * 60).await;
            a.delete_kept_at(&[Path::new(TRIP)], Some(theirs)).await.unwrap();
            let gone = chunks_kept(&a, TRIP).await;
            for m in a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
                let blob = a.inner.get_sealed(Path::new(&m.key)).await.unwrap();
                b.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
            }
            let first = now - DELETED_KEPT_SECS + 5;
            b.run_reconcile(first).await.unwrap().unwrap();
            assert_eq!(b.deleted().await.unwrap()[0].expires, first + DELETED_KEPT_SECS);
            assert_eq!(b.expire_deleted(DELETED_KEPT_SECS, first + DELETED_KEPT_SECS - 1).await.unwrap(), 0);
            assert_eq!(b.expire_deleted(DELETED_KEPT_SECS, first + DELETED_KEPT_SECS).await.unwrap(), 1);
            b.remove_owed().await.unwrap();
            assert!(!held_anywhere(&b, &gone).await);

            // A keeps it still, and says so in all it sends.
            assert_eq!(a.deleted().await.unwrap().len(), 1);
            a.put(Path::new("files/a.md"), b"a").await.unwrap();
            a.pack_loose().await.unwrap();
            ship_packs(&a, &b).await;
            b.run_reconcile(first + DELETED_KEPT_SECS + 60).await.unwrap().unwrap();
            b.remove_owed().await.unwrap();
            assert!(!held_anywhere(&b, &gone).await, "brought back by a device that keeps it");
            b.expire_deleted(DELETED_KEPT_SECS, first + DELETED_KEPT_SECS + 60).await.unwrap();
            assert!(b.manifest().await.unwrap().unwrap().1.deleted.is_empty());
            holds(&b, "files/a.md", Some(b"a"), "what came with it").await;

            // So it is where A's state is the newer and B builds on it: the
            // bytes go if they came, and B does not let go again of what is
            // not here, which A's next state would only name again.
            for n in 0..12 {
                a.set_keep_versions(Path::new("files/a.md"), n % 2 == 0).await.unwrap();
            }
            for content_too in [true, false] {
                ship_state(&a, &b).await;
                if content_too {
                    ship_packs(&a, &b).await;
                }
                assert!(!b.manifest().await.unwrap().unwrap().1.deleted.is_empty(), "B does not build on A's state");
                b.run_reconcile(first + DELETED_KEPT_SECS + 60).await.unwrap().unwrap();
                b.remove_owed().await.unwrap();
                assert!(!held_anywhere(&b, &gone).await, "brought back by a state that keeps it");
                for n in 12..24 {
                    a.set_keep_versions(Path::new("files/a.md"), n % 2 == 0).await.unwrap();
                }
            }
            let (generation, _) = b.manifest().await.unwrap().unwrap();
            assert_eq!(b.expire_deleted(DELETED_KEPT_SECS, first + DELETED_KEPT_SECS + 60).await.unwrap(), 0);
            assert_eq!(b.manifest().await.unwrap().unwrap().0, generation, "let go again of what is not here");
            assert!(b.packs_named().await.unwrap().is_some());

            // And B's letting go does not end A's term.
            through(&drive, &b, &a).await;
            assert_eq!(a.deleted().await.unwrap().len(), 1);
            a.put_back(&[at_its_place(&deleted_ids(&a).await[0])]).await.unwrap();
            holds(&a, TRIP, Some(b"content"), "put back inside the term").await;
        }
    }

    /// A file deleted for good on one device leaves the shelf of another at
    /// the pass that brings the delete, though the drive holds its packs.
    #[tokio::test]
    async fn a_delete_for_good_removes_the_bytes_on_the_other_device() {
        let (a, gone, large) = beside_a_live_file().await;
        let b = device("did:kel:zB");
        let drive = MemoryObjectStorage::new();
        through(&drive, &a, &b).await;
        assert!(held_anywhere(&b, &gone).await);
        a.delete_for_good(&deleted_ids(&a).await).await.unwrap();
        a.remove_owed().await.unwrap();
        through(&drive, &a, &b).await;
        b.remove_owed().await.unwrap();
        assert!(!held_anywhere(&b, &gone).await);
        assert!(owed(&b).await.is_empty());
        for s in [&a, &b] {
            holds(s, "files/large.bin", Some(&large), "beside the removal").await;
        }
    }

    /// A device that has rewritten a pack reads what was left of it from its
    /// own copy, though it comes to build on the state of one that has not and
    /// that names the pack still; it does not ask for that pack.
    #[tokio::test]
    async fn a_rewritten_pack_is_not_asked_for_by_another_devices_state() {
        let (a, gone, large) = beside_a_live_file().await;
        let b = device("did:kel:zB");
        through(&MemoryObjectStorage::new(), &a, &b).await;
        a.delete_for_good(&deleted_ids(&a).await).await.unwrap();
        let rewritten = owed(&a).await;
        a.remove_owed().await.unwrap();
        // B reads the delete and has not yet removed the bytes: its state has
        // all of the log, and names the pack.
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap().unwrap();
        assert!(rewritten.is_subset(&packs_named(&b.manifest().await.unwrap().unwrap().1)));
        get_ahead(&b, &a).await;
        ship_state(&b, &a).await;
        for _ in 0..2 {
            a.reconcile().await.unwrap().unwrap();
            a.remove_owed().await.unwrap();
            holds(&a, "files/large.bin", Some(&large), "after B's state came").await;
            let asks: Vec<_> = SealedObjectAccess::packs_named(&a).await.unwrap().unwrap().into_iter().collect();
            assert!(rewritten.iter().all(|p| !asks.contains(p.as_key())), "{asks:?}");
            assert!(!held_anywhere(&a, &gone).await);
            get_ahead(&b, &a).await;
            ship_state(&b, &a).await;
        }
    }

    /// A put back that wins over a delete for good, on the device that removed
    /// the bytes: the file is there and its packs are named, to be fetched.
    /// Until they are here it reads as not found, and not as damaged.
    #[tokio::test]
    async fn a_put_back_that_wins_names_the_packs_to_fetch() {
        let (a, gone, _) = beside_a_live_file().await;
        let b = device("did:kel:zB");
        let drive = MemoryObjectStorage::new();
        let now = now_secs().unwrap();
        through(&drive, &a, &b).await;
        let ids = deleted_ids(&a).await;
        a.delete_for_good_at(&ids, now + 10).await.unwrap();
        a.remove_owed().await.unwrap();
        b.put_back_at(&[at_its_place(&ids[0])], now + 20).await.unwrap();
        for m in b.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            if !is_content_pack(&m.key) {
                let blob = b.inner.get_sealed(Path::new(&m.key)).await.unwrap();
                a.inner.put_sealed(Path::new(&m.key), &blob).await.unwrap();
            }
        }
        a.reconcile().await.unwrap().unwrap();
        a.remove_owed().await.unwrap();
        assert!(!held_anywhere(&a, &gone).await);
        let read = a.get(Path::new(TRIP)).await;
        assert!(matches!(read, Err(ObjectStorageError::NotFound(_))), "{read:?}");

        let named = SealedObjectAccess::packs_named(&a).await.unwrap().unwrap();
        for key in named {
            if a.inner.get_sealed(Path::new(key.as_str())).await.is_err() {
                let blob = drive.get_sealed(Path::new(key.as_str())).await.unwrap();
                a.inner.put_sealed(Path::new(key.as_str()), &blob).await.unwrap();
            }
        }
        holds(&a, TRIP, Some(&noise(300_000, 70)), "fetched").await;
        a.reconcile().await.unwrap().unwrap();
        a.remove_owed().await.unwrap();
        holds(&a, TRIP, Some(&noise(300_000, 70)), "after another pass").await;
    }

    /// Nothing is put back where a folder is, whether what is in it is packed
    /// or loose, or it is empty.
    #[tokio::test]
    async fn put_back_onto_a_folder_leaves_both() {
        let empty = crate::fs_view::folder_key(TRIP);
        for (inside, packed) in [("files/notes/trip.md/a", true), ("files/notes/trip.md/a", false), (&*empty, false)] {
            let s = logging_store();
            s.put(Path::new(TRIP), b"a file").await.unwrap();
            s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
            s.put(Path::new(inside), b"inside").await.unwrap();
            if packed {
                s.pack_loose().await.unwrap();
            }
            let ids = deleted_ids(&s).await;
            assert_eq!(s.put_back(&[at_its_place(&ids[0])]).await.unwrap(), ids, "over {inside}");
            assert_eq!(deleted_ids(&s).await, ids);
            holds(&s, TRIP, None, "a folder is there").await;
            holds(&s, inside, Some(b"inside"), "left").await;
        }
    }

    /// Of two files asked for in one call where only one can be, the first asked
    /// for goes back and the other is left: both at one place, or one at the
    /// folder the other was in. Nor does a file go back into a folder that is a
    /// file now, packed or loose. One asked for twice goes where it was first
    /// asked for, and is not said to be left.
    #[tokio::test]
    async fn of_two_put_back_at_one_place_the_first_lands() {
        let inside = format!("{TRIP}/a");
        for other in [TRIP, &inside] {
            for first in [0, 1] {
                let s = logging_store();
                for (key, content) in [(TRIP, b"one"), (other, b"two")] {
                    s.put(Path::new(key), content).await.unwrap();
                    s.delete_kept(&[Path::new(key)]).await.unwrap();
                }
                let mut back: Vec<PutBack> = deleted_ids(&s).await.iter().map(|id| at_its_place(id)).collect();
                back.rotate_left(first);
                assert_eq!(s.put_back(&back).await.unwrap(), [back[1].id.as_str()], "{other} {first}");
                assert_eq!(deleted_ids(&s).await, [back[1].id.as_str()]);
            }
        }
        for packed in [true, false] {
            let s = logging_store();
            s.put(Path::new(&inside), b"inside").await.unwrap();
            s.delete_kept(&[Path::new(&inside)]).await.unwrap();
            s.put(Path::new(TRIP), b"a file now").await.unwrap();
            if packed {
                s.pack_loose().await.unwrap();
            }
            let ids = deleted_ids(&s).await;
            assert_eq!(s.put_back(&[at_its_place(&ids[0])]).await.unwrap(), ids);
            holds(&s, TRIP, Some(b"a file now"), "left").await;

            s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
            let again = PutBack { id: ids[0].clone(), to: Some(format!("{TRIP}/b").into()) };
            assert!(s.put_back(&[at_its_place(&ids[0]), again]).await.unwrap().is_empty());
            holds(&s, &inside, Some(b"inside"), "asked for twice").await;
        }
    }

    /// Written, deleted, deleted for good and written again with the same
    /// contents, all in one second: the last write is held, here and on
    /// another device, with the log as it was made, with that second folded
    /// into a snapshot, and with the snapshot beside what it folded.
    #[tokio::test]
    async fn a_write_in_the_second_of_a_delete_for_good_is_held() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        let second = now_secs().unwrap() - 5;
        write_at(&a, TRIP, b"content", second).await;
        a.delete_kept_at(&[Path::new(TRIP)], Some(second)).await.unwrap();
        a.delete_for_good_at(&deleted_ids(&a).await, second).await.unwrap();
        write_at(&a, TRIP, b"content", second).await;
        for round in ["as made", "folded", "folded beside the originals"] {
            b.put(Path::new("files/b.md"), round.as_bytes()).await.unwrap();
            b.pack_loose().await.unwrap();
            through(&drive, &b, &a).await;
            through(&drive, &a, &b).await;
            let fresh = device("did:kel:zC");
            ship_packs(&a, &fresh).await;
            fresh.reconcile().await.unwrap().unwrap();
            for s in [&a, &b, &fresh] {
                holds(s, TRIP, Some(b"content"), round).await;
            }
            a.snapshot(0, &[]).await.unwrap().unwrap();
        }
    }

    /// What the daemon deletes of its own is kept nowhere, on the device that
    /// deleted it or on another, and a snapshot carries none of it.
    #[tokio::test]
    async fn a_record_of_the_daemons_is_not_kept_when_deleted() {
        let (a, b) = (device("did:kel:zA"), device("did:kel:zB"));
        let drive = MemoryObjectStorage::new();
        a.put(Path::new("network/members/m"), b"member").await.unwrap();
        a.pack_loose().await.unwrap();
        a.delete(Path::new("network/members/m")).await.unwrap();
        a.pack_loose().await.unwrap();
        through(&drive, &a, &b).await;
        assert!(a.deleted().await.unwrap().is_empty() && b.deleted().await.unwrap().is_empty());
        a.snapshot(0, &[]).await.unwrap().unwrap();
        assert!(head_segment(&a).await.unwrap().entries.is_empty());
    }

    /// A purge erases what was deleted from the path and still kept.
    #[tokio::test]
    async fn a_purge_erases_a_kept_deleted_file() {
        let s = logging_store();
        s.put(Path::new(TRIP), b"first").await.unwrap();
        s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        s.put(Path::new(TRIP), b"second").await.unwrap();
        s.pack_loose().await.unwrap();
        s.purge(Path::new(TRIP)).await.unwrap();
        assert!(s.deleted().await.unwrap().is_empty());
        assert!(!head_segment(&s).await.unwrap().entries.iter().any(|e| e.path() == Some(TRIP)));
    }

    /// A manifest that keeps a deleted file is found by a scan as any other
    /// is, and the file is put back from it.
    #[tokio::test]
    async fn scan_recovery_adopts_a_manifest_that_keeps_a_deleted_file() {
        let (s, backing) = store_with_backing();
        let s = s.with_log(WRITER, K_LOG);
        s.put(Path::new(TRIP), b"content").await.unwrap();
        s.delete_kept(&[Path::new(TRIP)]).await.unwrap();
        for m in backing.list_sealed(Path::new(SUPERBLOCK_PREFIX)).await.unwrap() {
            backing.delete_sealed(Path::new(&m.key)).await.unwrap();
        }
        let enc = EncryptedObjectStorage::new(backing.clone(), CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        let cold = PackedObjectStorage::new(blinded, derive_pack_key(&CEK)).with_log(WRITER, K_LOG);
        cold.recover_by_scan().await.unwrap().unwrap();
        let ids = deleted_ids(&cold).await;
        assert_eq!(ids.len(), 1);
        assert!(cold.put_back(&[at_its_place(&ids[0])]).await.unwrap().is_empty());
        holds(&cold, TRIP, Some(b"content"), "put back after a scan").await;
    }

    /// The same sequence on one device whose log is then collapsed: the
    /// snapshot, which replaces the log, still holds the file.
    #[tokio::test]
    async fn a_snapshot_holds_a_file_put_back_after_its_delete() {
        let s = logging_store();
        let path = Path::new("a.md");
        s.put(path, b"content").await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete(path).await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(path, b"content").await.unwrap();
        s.pack_loose().await.unwrap();

        let out = s.snapshot(0, &[]).await.unwrap().unwrap();
        assert_eq!(out.files_captured, 1, "the snapshot left out a file the store holds");
    }

    /// Two writers editing the same path without seeing each other: detected as
    /// a conflict rather than silently arbitrated, and the loser is retained.
    #[tokio::test]
    async fn concurrent_edits_across_devices_are_detected_not_arbitrated() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("doc.md"), b"base").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        // Both edit from the same base, neither having seen the other.
        a.put(Path::new("doc.md"), b"a's edit").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("doc.md"), b"b's edit").await.unwrap();
        b.pack_loose().await.unwrap();

        ship_packs(&a, &b).await;
        let rb = b.reconcile().await.unwrap().unwrap();
        assert_eq!(rb.conflicts, 1, "a concurrent edit must be reported");

        // Both devices pick the same winner without coordinating.
        ship_packs(&b, &a).await;
        a.reconcile().await.unwrap();
        assert_eq!(
            a.get(Path::new("doc.md")).await.unwrap(),
            b.get(Path::new("doc.md")).await.unwrap(),
            "devices disagreed on the winner"
        );
    }

    /// A save that leaves a file's contents as they were changes nothing: no
    /// entry is logged for it, whichever way the bytes came in, and the
    /// contents are shown or kept as a conflict on both devices beside a write
    /// of the path the other device made apart.
    #[tokio::test]
    async fn contents_saved_twice_are_held_beside_a_write_made_apart() {
        let path = Path::new(TRIP);
        for streamed in [false, true] {
            for other_first in [false, true] {
                let when = format!("streamed {streamed}, the other write first {other_first}");
                let a = device("did:kel:zA");
                let b = device("did:kel:zB");
                if other_first {
                    write_at(&b, TRIP, b"bravo", 1_000).await;
                }
                a.put(path, b"alpha").await.unwrap();
                a.pack_loose().await.unwrap();
                let logged = a.manifest().await.unwrap().unwrap().1.log.clone();
                if streamed {
                    let mut sink = a.begin_stream(path).await.unwrap().unwrap();
                    sink.push(b"alpha").await.unwrap();
                    sink.commit().await.unwrap();
                } else {
                    a.put(path, b"alpha").await.unwrap();
                    a.pack_loose().await.unwrap();
                }
                holds(&a, TRIP, Some(b"alpha"), &when).await;
                if !other_first {
                    b.put(path, b"bravo").await.unwrap();
                    b.pack_loose().await.unwrap();
                }

                ship_packs(&a, &b).await;
                ship_packs(&b, &a).await;
                for (s, which) in [(&a, "the device that saved twice"), (&b, "the other device")] {
                    s.reconcile().await.unwrap().unwrap();
                    let mut held = vec![s.get(path).await.unwrap()];
                    for id in s.retained_conflicts().await.unwrap().remove(TRIP).unwrap_or_default() {
                        held.push(s.read_retained(path, &id).await.unwrap());
                    }
                    held.sort();
                    assert_eq!(held, [&b"alpha"[..], b"bravo"], "{when}: held on {which}");
                }
                let log = &a.manifest().await.unwrap().unwrap().1.log;
                assert_eq!(log.len(), logged.len() + 1, "{when}: more than the other device's write was logged");
            }
        }
    }

    /// The retained loser's **bytes** survive, including across compaction.
    ///
    /// `concurrent_edits_across_devices_are_detected_not_arbitrated` proves the
    /// conflict is detected and a winner agreed. This proves the other half, and
    /// it is the half that was missing: `replay()` retained the losing `Version`
    /// (digest, size, writer) but `reconcile` rebuilt the manifest from current
    /// versions only, so the loser's chunks were referenced by nothing and the
    /// next compaction reclaimed them. Retaining the record while dropping the
    /// bytes is still destroying the write.
    #[tokio::test]
    async fn a_retained_losing_version_keeps_its_bytes_through_compaction() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("doc.md"), b"base").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        a.put(Path::new("doc.md"), b"a's edit").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("doc.md"), b"b's edit").await.unwrap();
        b.pack_loose().await.unwrap();

        ship_packs(&a, &b).await;
        assert_eq!(b.reconcile().await.unwrap().unwrap().conflicts, 1);

        // The loser is nameable, and its bytes are the ones that lost.
        let retained = b.retained_conflicts().await.unwrap();
        let ids = retained.get("doc.md").expect("doc.md must have a retained version");
        assert_eq!(ids.len(), 1, "one loser retained");

        let winner = b.get(Path::new("doc.md")).await.unwrap();
        let loser = b.read_retained(Path::new("doc.md"), &ids[0]).await.unwrap();
        assert_ne!(loser, winner, "the retained version must be the losing one");
        let both: [&[u8]; 2] = [winner.as_ref(), loser.as_ref()];
        assert!(
            both.contains(&b"a's edit".as_slice()) && both.contains(&b"b's edit".as_slice()),
            "both writes must be reachable, got {:?} and {:?}",
            String::from_utf8_lossy(&winner),
            String::from_utf8_lossy(&loser),
        );

        // The pass that used to destroy it. Compaction reclaims unreferenced
        // chunks, so this is where a retained-but-unreferenced loser died.
        b.compact().await.unwrap();
        let after = b.read_retained(Path::new("doc.md"), &ids[0]).await.unwrap();
        assert_eq!(after, loser, "compaction reclaimed the retained version's bytes");
    }

    /// Resolving a conflict releases the retained version — and promoting one
    /// makes it the current value through an ordinary write.
    ///
    /// This is what bounds the cost of keeping the only copy. Retention holds a losing write until
    /// somebody chooses; without this it holds forever.
    #[tokio::test]
    async fn resolving_a_conflict_promotes_and_releases() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("doc.md"), b"base").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        a.put(Path::new("doc.md"), b"a's edit").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("doc.md"), b"b's edit").await.unwrap();
        b.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        assert_eq!(b.reconcile().await.unwrap().unwrap().conflicts, 1);

        let ids = b.retained_conflicts().await.unwrap();
        let id = ids.get("doc.md").unwrap()[0].clone();
        let loser = b.read_retained(Path::new("doc.md"), &id).await.unwrap();

        // Promote the loser: it becomes current, and the conflict is released.
        b.resolve_conflict(Path::new("doc.md"), Some(&id)).await.unwrap();
        assert_eq!(
            b.get(Path::new("doc.md")).await.unwrap(),
            loser,
            "the promoted version must be the current one"
        );
        assert!(
            b.retained_conflicts().await.unwrap().is_empty(),
            "resolving must release the retention, or the cost never comes back"
        );
    }

    /// Resolving without promoting keeps the winner and still releases.
    #[tokio::test]
    async fn resolving_without_promoting_keeps_the_winner() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("doc.md"), b"base").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        a.put(Path::new("doc.md"), b"a's edit").await.unwrap();
        a.pack_loose().await.unwrap();
        b.put(Path::new("doc.md"), b"b's edit").await.unwrap();
        b.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        let winner = b.get(Path::new("doc.md")).await.unwrap();
        b.resolve_conflict(Path::new("doc.md"), None).await.unwrap();

        assert_eq!(b.get(Path::new("doc.md")).await.unwrap(), winner);
        assert!(b.retained_conflicts().await.unwrap().is_empty());
    }

    /// Reconciling twice changes nothing — the union is idempotent, which is
    /// what lets it run on every sync without drift.
    #[tokio::test]
    async fn reconciliation_is_idempotent() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("x.md"), b"one").await.unwrap();
        a.pack_loose().await.unwrap();
        ship_packs(&a, &b).await;

        let first = b.reconcile().await.unwrap().unwrap();
        assert_eq!(first.segments_adopted, 1);
        let second = b.reconcile().await.unwrap().unwrap();
        assert_eq!(second.segments_adopted, 0, "nothing new the second time");
        assert_eq!(second.paths_changed, 0);
        assert_eq!(b.get(Path::new("x.md")).await.unwrap().as_ref(), b"one");
    }

    /// Segments can arrive before the packs holding their content. That is
    /// reported, not treated as loss or invented into a broken entry.
    #[tokio::test]
    async fn content_that_has_not_arrived_yet_is_reported_pending() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        a.put(Path::new("big.bin"), &noise(64 * 1024, 5)).await.unwrap();
        a.pack_loose().await.unwrap();

        // Ship only the pack holding the segment and manifest — the last one
        // written — leaving the data pack behind.
        let packs: Vec<String> = a.inner
            .list_sealed(Path::new(PACK_PREFIX))
            .await
            .unwrap()
            .into_iter()
            .filter(|m| !m.is_dir)
            .map(|m| m.key)
            .collect();
        let mut shipped_any = false;
        for key in &packs {
            let blob = a.inner.get_sealed(Path::new(key)).await.unwrap();
            let pt = open_pack(&a.k_pack, &blob).unwrap();
            let has_segment = scan_chunks(&pt)
                .iter()
                .any(|(_, f)| Segment::from_chunk(&K_LOG, f).is_ok());
            if has_segment {
                b.inner.put_sealed(Path::new(key), &blob).await.unwrap();
                shipped_any = true;
            }
        }
        assert!(shipped_any);

        let r = b.reconcile().await.unwrap().unwrap();
        assert_eq!(r.segments_adopted, 1);
        // The index rides in a pack of its own (`CONTENT_PACK_PREFIX`), so the
        // pack with the segment carries the manifest that names the file and
        // where its content is: the name is known, not pending, and its
        // content is a pack this store does not hold — not found until it
        // arrives (a device fetches it on open, `crate::fetch`), and read
        // whole once it does. What must never happen is a name whose content,
        // once here, reads wrong.
        assert_eq!(r.paths_pending_content, 0, "the index named the file");
        assert!(matches!(
            b.get(Path::new("big.bin")).await,
            Err(ObjectStorageError::NotFound(_))
        ));
        for key in packs.iter().filter(|k| is_content_pack(k)) {
            let blob = a.inner.get_sealed(Path::new(key)).await.unwrap();
            b.inner.put_sealed(Path::new(key), &blob).await.unwrap();
        }
        assert_eq!(b.get(Path::new("big.bin")).await.unwrap(), noise(64 * 1024, 5));
    }

    /// **A packing pass seals content and index apart**: the file's chunks in
    /// content packs, which hold nothing else, and the segment and manifest in
    /// an index pack, which holds no content — so a device can keep the index
    /// and leave the content (kotton #55). `packs_holding` names a file's
    /// content packs from the manifest alone.
    #[tokio::test]
    async fn a_pass_seals_content_and_index_in_packs_of_their_own() {
        let a = device("did:kel:zA");
        a.put(Path::new("photo.jpg"), &noise(64 * 1024, 7)).await.unwrap();
        a.put(Path::new("note.md"), b"a note").await.unwrap();
        a.pack_loose().await.unwrap();
        let mut kinds: Vec<(bool, Vec<ChunkKind>)> = Vec::new();
        for m in a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap() {
            let blob = a.inner.get_sealed(Path::new(&m.key)).await.unwrap();
            let pt = open_pack(&a.k_pack, &blob).unwrap();
            let in_it = scan_chunks(&pt).iter().map(|(_, f)| unframe_chunk(f).unwrap().0).collect();
            kinds.push((is_content_pack(&m.key), in_it));
        }
        assert_eq!(kinds.len(), 2, "{kinds:?}");
        for (content, in_it) in &kinds {
            if *content {
                assert!(in_it.iter().all(|k| *k == ChunkKind::Data), "a content pack holds {in_it:?}");
            } else {
                assert!(!in_it.contains(&ChunkKind::Data), "an index pack holds content: {in_it:?}");
                assert!(in_it.contains(&ChunkKind::Manifest));
            }
        }
        let photo = |p: &str| p == "photo.jpg";
        let holding = a.packs_holding(&photo).await.unwrap().unwrap();
        assert_eq!(holding.len(), 1);
        let (id, paths) = holding.iter().next().unwrap();
        assert!(is_content_pack(id.as_str()), "{id}");
        assert_eq!(paths, &["photo.jpg".to_string()]);
        assert!(!is_content_pack("_pack/c0ffee00c0ffee00c0ffee00c0ffee00"), "an index pack whose hex begins with c");
    }

    // ── scan recovery ───────────────────────────────────────────────────────

    /// A second store over the same bytes — a cold device with the key material
    /// and the packs and nothing else.
    fn store_over(backing: MemoryObjectStorage) -> TestStore {
        let enc = EncryptedObjectStorage::new(backing, CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        PackedObjectStorage::new(blinded, derive_pack_key(&CEK))
    }

    /// Lose the root pointer, keeping every pack.
    async fn wipe_superblocks<S: LooseObjectSource + 'static>(s: &PackedObjectStorage<S>) {
        for m in s
            .inner
            .list_sealed(Path::new(SUPERBLOCK_PREFIX))
            .await
            .unwrap()
        {
            if !m.is_dir {
                s.inner.delete_sealed(Path::new(&m.key)).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn scan_recovery_rebuilds_a_lost_superblock() {
        let (s, backing) = store_with_backing();
        let big = noise(2 * 1024 * 1024, 11);
        s.put(Path::new("photos/big.jpg"), &big).await.unwrap();
        s.put(Path::new("notes/a.md"), b"hello").await.unwrap();
        s.pack_loose().await.unwrap();
        wipe_superblocks(&s).await;

        // A cold store over the same packs: no cache, no superblock, just the
        // key material — the premise of continuity.
        let cold = store_over(backing);
        assert!(
            cold.get(Path::new("notes/a.md")).await.is_err(),
            "a store with no root pointer must not resolve names"
        );

        let rec = cold.recover_by_scan().await.unwrap().unwrap();
        assert_eq!(rec.files_recovered, 2, "{rec:?}");
        assert!(rec.generation >= 1);
        assert!(rec.manifests_found >= 1);

        assert_eq!(cold.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"hello");
        assert_eq!(cold.get(Path::new("photos/big.jpg")).await.unwrap(), big);
    }

    /// The log lives in the manifest, so recovering the manifest recovers the
    /// log with it. When the log head sat in the superblock this was not
    /// possible at all — a scan could rebuild the files and still lose every
    /// segment.
    #[tokio::test]
    async fn scan_recovery_restores_the_log_with_the_manifest() {
        let (s, backing) = store_with_backing();
        let s = s.with_log(WRITER, K_LOG);
        s.put(Path::new("a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        let head_before = head_segment(&s).await.unwrap();
        wipe_superblocks(&s).await;

        let cold = store_over(backing);
        cold.recover_by_scan().await.unwrap().unwrap();

        assert_eq!(
            head_segment(&cold).await.expect("the log came back too"),
            head_before
        );
        let (_, manifest) = cold.manifest().await.unwrap().unwrap();
        assert_eq!(manifest.log.len(), 2, "both segments recovered");
    }

    #[tokio::test]
    async fn scan_recovery_declines_when_a_superblock_still_loads() {
        let s = store();
        s.put(Path::new("notes/a.md"), b"hi").await.unwrap();
        s.pack_loose().await.unwrap();
        assert!(
            s.recover_by_scan().await.unwrap().is_none(),
            "recovery must not compete with a working root pointer"
        );
    }

    #[tokio::test]
    async fn scan_recovery_adopts_the_newest_manifest() {
        let (s, backing) = store_with_backing();
        s.put(Path::new("a.md"), b"first").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("b.md"), b"second").await.unwrap();
        s.pack_loose().await.unwrap();
        wipe_superblocks(&s).await;

        // Both passes left a manifest in a pack; only the newer knows about b.
        let cold = store_over(backing);
        let rec = cold.recover_by_scan().await.unwrap().unwrap();
        assert!(rec.manifests_found >= 2, "{rec:?}");
        assert_eq!(rec.generation, 2, "{rec:?}");
        assert_eq!(rec.files_recovered, 2);
        assert_eq!(cold.get(Path::new("b.md")).await.unwrap().as_ref(), b"second");
    }

    #[tokio::test]
    async fn scan_recovery_falls_back_past_a_damaged_manifest() {
        let (s, backing) = store_with_backing();
        s.put(Path::new("a.md"), b"survives").await.unwrap();
        s.pack_loose().await.unwrap();
        let first_pass = pack_ids(&s).await;
        s.put(Path::new("b.md"), b"lost with its pack").await.unwrap();
        s.pack_loose().await.unwrap();

        // Destroy the second pass's pack: its manifest *and* b's chunk go with
        // it. The first pass's manifest is intact and self-contained.
        let doomed: Vec<String> = pack_ids(&s)
            .await
            .into_iter()
            .filter(|p| !first_pass.contains(p))
            .collect();
        assert!(!doomed.is_empty());
        for p in &doomed {
            s.inner
                .put_sealed(Path::new(p), &vec![0u8; PACK_SIZE])
                .await
                .unwrap();
        }
        wipe_superblocks(&s).await;

        let cold = store_over(backing);
        let rec = cold.recover_by_scan().await.unwrap().unwrap();
        assert_eq!(rec.generation, 1, "should have fallen back: {rec:?}");
        assert_eq!(rec.files_recovered, 1);
        assert_eq!(cold.get(Path::new("a.md")).await.unwrap().as_ref(), b"survives");
    }

    // ── failure modes ───────────────────────────────────────────────────────

    /// A corrupted pack fails the reads that depend on it and no others —
    /// detection, never wrong bytes.
    #[tokio::test]
    async fn a_corrupted_pack_fails_closed_and_is_scoped() {
        let (s, backing) = store_with_backing();
        s.put(Path::new("first.bin"), &noise(100 * 1024, 1))
            .await
            .unwrap();
        s.pack_loose().await.unwrap();
        let survivor = noise(100 * 1024, 2);
        s.put(Path::new("second.bin"), &survivor).await.unwrap();
        s.pack_loose().await.unwrap();

        // Corrupt the pack holding the *first* file's chunks.
        let (_, manifest) = s.manifest().await.unwrap().unwrap();
        let victim_pack = manifest.files["first.bin"].chunks[0].pack_id.clone();
        let mut blob = backing
            .get_sealed(victim_pack.as_path())
            .await
            .unwrap()
            .to_vec();
        blob[1000] ^= 0xff;
        backing
            .put_sealed(victim_pack.as_path(), &blob)
            .await
            .unwrap();

        assert!(
            s.get(Path::new("first.bin")).await.is_err(),
            "a corrupt pack must fail the read, not return wrong bytes"
        );
        assert_eq!(
            s.get(Path::new("second.bin")).await.unwrap(),
            survivor,
            "corruption in one pack must not affect files in another"
        );
    }

    /// The crash window between superblock commit and loose deletion: both
    /// copies exist. Reads serve identical content and a re-run converges.
    #[tokio::test]
    async fn the_commit_to_delete_crash_window_converges() {
        let s = store();
        let content = noise(500 * 1024, 5);
        s.put(Path::new("docs/crash.bin"), &content).await.unwrap();
        s.pack_loose().await.unwrap();

        // Simulate the crash window: the loose copy reappears (as if deletion
        // never ran) while the packed copy is committed.
        s.put(Path::new("docs/crash.bin"), &content).await.unwrap();
        assert_eq!(s.get(Path::new("docs/crash.bin")).await.unwrap(), content);

        let summary = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(summary.packs_written, 1, "all data chunks must dedup");
        assert_eq!(s.get(Path::new("docs/crash.bin")).await.unwrap(), content);
        assert!(s.inner.list_loose().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_empty_pass_is_a_noop() {
        let (s, backing) = store_with_backing();
        let summary = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(summary, PackSummary::default());
        assert!(
            backing.list(Path::new("")).await.unwrap().is_empty(),
            "a no-op pass must write nothing"
        );
    }

    // ── listing and merge semantics ─────────────────────────────────────────

    #[tokio::test]
    async fn list_merges_loose_and_packed_with_loose_winning() {
        let s = store();
        s.put(Path::new("notes/packed.md"), b"packed").await.unwrap();
        s.put(Path::new("notes/both.md"), b"old").await.unwrap();
        s.pack_loose().await.unwrap();

        s.put(Path::new("notes/loose.md"), b"loose!").await.unwrap();
        s.put(Path::new("notes/both.md"), b"new and longer").await.unwrap();

        let listed = s.list(Path::new("notes")).await.unwrap();
        let mut keys: Vec<&str> = listed.iter().map(|m| m.key.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["notes/both.md", "notes/loose.md", "notes/packed.md"]);

        // The duplicate path reports the loose (newer) size.
        let both = listed.iter().find(|m| m.key == "notes/both.md").unwrap();
        assert_eq!(both.size, b"new and longer".len() as u64);
    }

    // ---- streaming ingest and ranged reads (large objects) ----------------
    //
    // These exist because a model is gigabytes and everything above was written
    // for files. The sizes below cross a pack boundary (PACK_SIZE is 16 MiB) on
    // purpose: a single-pack object would exercise none of the seams that
    // actually break.

    /// Stream an object larger than one pack and read it back byte for byte.
    #[tokio::test]
    async fn a_streamed_object_reads_back_byte_for_byte() {
        let s = store();
        let want = noise(20 * 1024 * 1024, 0xA11CE);

        let mut sink = s
            .begin_stream(Path::new("models/w.gguf"))
            .await
            .unwrap()
            .expect("the packed store offers streaming ingest");
        for piece in want.chunks(4 * 1024 * 1024) {
            sink.push(piece).await.unwrap();
        }
        sink.commit().await.unwrap();

        let got = s.get(Path::new("models/w.gguf")).await.unwrap();
        assert_eq!(got.len(), want.len(), "size round-trips");
        assert_eq!(got.as_ref(), want.as_slice(), "bytes round-trip");
    }

    /// A ranged read serves exactly what a whole read would, including across
    /// pack boundaries and at the ends — the property `read_file` now depends
    /// on to stop decrypting the whole object per range.
    #[tokio::test]
    async fn a_ranged_read_serves_the_same_bytes_as_a_whole_read() {
        let s = store();
        let want = noise(20 * 1024 * 1024, 0xBEEF);
        let mut sink = s.begin_stream(Path::new("m.bin")).await.unwrap().unwrap();
        for piece in want.chunks(4 * 1024 * 1024) {
            sink.push(piece).await.unwrap();
        }
        sink.commit().await.unwrap();

        // Walk it the way the client does, and rebuild.
        let mut rebuilt = Vec::with_capacity(want.len());
        let mut offset = 0u64;
        loop {
            let (part, total) = s
                .get_range(Path::new("m.bin"), offset, 4 * 1024 * 1024)
                .await
                .unwrap();
            assert_eq!(total, want.len() as u64, "every range reports the true size");
            if part.is_empty() {
                break;
            }
            rebuilt.extend_from_slice(&part);
            offset += part.len() as u64;
        }
        assert_eq!(rebuilt, want, "a walk of ranges equals the whole object");

        // Awkward ranges: unaligned, straddling a boundary, and past the end.
        let (mid, _) = s.get_range(Path::new("m.bin"), 1_234_567, 999_999).await.unwrap();
        assert_eq!(mid.as_ref(), &want[1_234_567..1_234_567 + 999_999]);
        let (tail, _) = s
            .get_range(Path::new("m.bin"), want.len() as u64 - 10, 4096)
            .await
            .unwrap();
        assert_eq!(tail.as_ref(), &want[want.len() - 10..], "a short tail is not padded");
        let (past, _) = s
            .get_range(Path::new("m.bin"), want.len() as u64 + 1, 16)
            .await
            .unwrap();
        assert!(past.is_empty(), "reading past the end yields nothing, not an error");
    }

    /// A stream that is never committed is invisible — the property the hash
    /// gate in `write_file` rests on. Bytes are on disk; no name resolves to
    /// them.
    #[tokio::test]
    async fn an_uncommitted_stream_is_invisible() {
        let s = store();
        let mut sink = s.begin_stream(Path::new("half.bin")).await.unwrap().unwrap();
        sink.push(&noise(20 * 1024 * 1024, 7)).await.unwrap();
        drop(sink);

        assert!(
            matches!(
                s.get(Path::new("half.bin")).await,
                Err(ObjectStorageError::NotFound(_))
            ),
            "an uncommitted stream must not resolve"
        );
        let listed = s.list(Path::new("")).await.unwrap();
        assert!(
            !listed.iter().any(|m| m.key == "half.bin"),
            "nor appear in a listing"
        );
    }

    /// While a replacement streams, the old bytes keep serving. The swap is the
    /// commit, not the first push — so a reader during a long ingest sees one
    /// version or the other and never a mixture.
    #[tokio::test]
    async fn a_streamed_overwrite_serves_the_old_bytes_until_it_commits() {
        let s = store();
        s.put(Path::new("m.bin"), b"the old bytes").await.unwrap();

        let replacement = noise(20 * 1024 * 1024, 0xF00D);
        let mut sink = s.begin_stream(Path::new("m.bin")).await.unwrap().unwrap();
        for piece in replacement.chunks(4 * 1024 * 1024) {
            sink.push(piece).await.unwrap();
            assert_eq!(
                s.get(Path::new("m.bin")).await.unwrap().as_ref(),
                b"the old bytes",
                "the old version serves for the whole ingest"
            );
        }
        sink.commit().await.unwrap();
        assert_eq!(
            s.get(Path::new("m.bin")).await.unwrap().as_ref(),
            replacement.as_slice(),
            "and the new one only after the commit"
        );
    }

    /// Peak resident memory, in bytes, from the kernel rather than from a guess.
    ///
    /// `VmHWM` is a high-water mark and never falls, which is exactly what makes
    /// it the right instrument here: measure it after a small ingest and again
    /// after a much larger one, and if the second reading has barely moved then
    /// nothing held the object.
    fn peak_rss_bytes() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kb: u64 = rest
                    .trim()
                    .trim_end_matches(" kB")
                    .trim()
                    .parse()
                    .unwrap_or(0);
                return kb * 1024;
            }
        }
        0
    }

    /// One deterministic 4 MiB piece, generated on demand.
    ///
    /// The source is produced piece by piece rather than as one buffer: a test
    /// that holds the whole object cannot measure whether the code under it
    /// holds the whole object. The first version of this measurement did
    /// exactly that and reported the test's own allocation as the system's.
    fn piece(seed: u64, index: usize, len: usize) -> Vec<u8> {
        noise(len, seed.wrapping_mul(0x9E37_79B9).wrapping_add(index as u64))
    }

    /// **The property this whole unit exists for**: peak memory is bounded by
    /// the chunk, not by the object.
    ///
    /// Before this change a file was reassembled whole and sealed as one AEAD
    /// envelope, so peak memory was a multiple of the file and a model-sized
    /// object could not be installed at all — `MAX_SEALED_OBJECT_BYTES` refused
    /// it at 256 MiB.
    ///
    /// **This measurement is run against a store backed by real files.** The
    /// `store()` helper above is backed by `MemoryObjectStorage`, which holds
    /// every byte in RAM by design, so resident memory there scales with the
    /// object however well the ingest streams — the instrument cannot perceive
    /// the property. Measured against the memory-backed store: peak RSS rose
    /// 481 MiB for 192 MiB of additional object, which says nothing
    /// about the ingest.
    ///
    /// The instrument is `VmHWM`, which only ever rises, so a second larger
    /// ingest that barely moves it is the assertion.
    ///
    /// **It is measured in a process of its own.** `VmHWM` is the process's,
    /// and the test binary runs every test in this crate on threads of one
    /// process, so a test sealing packs beside this one raised the peak this
    /// one reads — it went red at 71 MiB against 64 once tests that seal
    /// several 16 MiB packs across three stores ran beside it. So the test
    /// runs itself again, alone, in a child of this binary, and asserts that
    /// the child passed.
    #[tokio::test]
    async fn peak_memory_does_not_scale_with_the_object() {
        const ALONE: &str = "KOTTON_STORE_PEAK_MEMORY_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let name = "provider::packed::tests::peak_memory_does_not_scale_with_the_object";
            let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
                .args([name, "--exact", "--test-threads=1", "--nocapture"])
                .env(ALONE, "1")
                .output()
                .expect("the measurement runs in a process of its own");
            let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(out.status.success() && said.contains("1 passed"), "the measurement alone failed:\n{said}");
            eprintln!("{}", said.lines().filter(|l| l.contains("peak RSS")).collect::<Vec<_>>().join("\n"));
            return;
        }
        let dir = tempfile::tempdir().expect("a temporary directory");
        let backing = crate::LocalObjectStorage::new(
            dir.path().to_path_buf(),
            kotton_fs::provider::os::OsFilesystem,
        );
        let enc = EncryptedObjectStorage::new(backing, CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        let s = PackedObjectStorage::new(blinded, derive_pack_key(&CEK));

        const PIECE: usize = 4 * 1024 * 1024;
        async fn ingest(
            s: &PackedObjectStorage<
                BlindedObjectStorage<EncryptedObjectStorage<crate::LocalObjectStorage>>,
            >,
            key: &str,
            pieces: usize,
            seed: u64,
        ) -> std::time::Duration {
            let t0 = std::time::Instant::now();
            let mut sink = s.begin_stream(Path::new(key)).await.unwrap().unwrap();
            for i in 0..pieces {
                sink.push(&piece(seed, i, PIECE)).await.unwrap();
            }
            sink.commit().await.unwrap();
            t0.elapsed()
        }

        // Warm every allocation path, so the first real reading is not measuring
        // lazy initialisation.
        let _ = ingest(&s, "warm.bin", 2, 1).await;

        let small_pieces = 16; // 64 MiB
        let t_small = ingest(&s, "small.bin", small_pieces, 2).await;
        let after_small = peak_rss_bytes();

        let large_pieces = 64; // 256 MiB — four times the object
        let t_large = ingest(&s, "large.bin", large_pieces, 3).await;
        let after_large = peak_rss_bytes();

        let grew = after_large.saturating_sub(after_small);
        let extra = ((large_pieces - small_pieces) * PIECE) as u64;
        eprintln!(
            "peak RSS {} MiB -> {} MiB (+{} MiB) for {} MiB more object; {:?} -> {:?}",
            after_small >> 20,
            after_large >> 20,
            grew >> 20,
            extra >> 20,
            t_small,
            t_large,
        );

        // Loose on purpose: this asserts the *shape* — flat rather than
        // proportional — and a tight bound would flake on a different allocator.
        assert!(
            grew < 64 * 1024 * 1024,
            "peak RSS grew by {} MiB for {} MiB more object — memory is still \
             scaling with the object",
            grew >> 20,
            extra >> 20,
        );

        // A bound that held because the write truncated would be worse than no
        // bound, so check the far end arrived.
        let total_len = (large_pieces * PIECE) as u64;
        let (tail, total) = s
            .get_range(Path::new("large.bin"), total_len - 8, 8)
            .await
            .unwrap();
        assert_eq!(total, total_len, "the whole object is there");
        assert_eq!(tail.len(), 8);
    }

    // ── a file keeps its versions ───────────────────────────────────────────
    //
    // A file keeps its versions when the person asks: a switch on the file,
    // on or off; the log's own entries name each version; the kept set is
    // what keeps its bytes; restore is a new write; off, and a delete, release.

    const NOTE: &str = "notes/plan.md";

    /// Write `bytes` at `path` and run the pass maintenance would.
    async fn write_packed(s: &TestStore, path: &str, bytes: &[u8]) {
        s.put(Path::new(path), bytes).await.unwrap();
        s.pack_loose().await.unwrap();
    }

    /// The chunk digests `path`'s packed entry holds right now.
    async fn chunks_of(s: &TestStore, path: &str) -> Vec<String> {
        let (_, m) = s.manifest().await.unwrap().unwrap();
        m.files[path].chunks.iter().map(|r| r.digest.clone()).collect()
    }

    /// Whether any chunk with one of these digests is still anywhere in the
    /// pack set — what "reclaimed" means once compaction has run.
    async fn held_anywhere(s: &TestStore, digests: &[String]) -> bool {
        for id in pack_ids(s).await {
            let blob = s.inner.get_sealed(Path::new(&id)).await.unwrap();
            let plaintext = open_pack(&s.k_pack, &blob).unwrap();
            for (_, framed) in scan_chunks(&plaintext) {
                if digests.contains(&chunk_digest(framed)) {
                    return true;
                }
            }
        }
        false
    }

    /// Off is the default and is **absent** from the manifest, so a store where
    /// nobody touched the switch writes the bytes it wrote before it existed.
    #[tokio::test]
    async fn a_file_keeps_no_versions_until_the_person_turns_it_on() {
        let s = logging_store();
        write_packed(&s, NOTE, b"first").await;
        write_packed(&s, NOTE, b"second").await;
        assert!(!s.keeps_versions(Path::new(NOTE)).await.unwrap());
        assert!(s.versions(Path::new(NOTE)).await.unwrap().is_empty());
        assert_eq!(s.versions_cost(Path::new(NOTE)).await.unwrap(), 0);

        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert!(m.versions.is_empty());
        let json = String::from_utf8(m.to_chunk().unwrap()[1..].to_vec()).unwrap();
        assert!(
            !json.contains("keep_versions") && !json.contains("\"versions\""),
            "an off switch changed the manifest's bytes: {json}"
        );
    }

    /// Off is today's behaviour: what a write superseded is dead, and
    /// compaction reclaims it.
    #[tokio::test]
    async fn off_a_superseded_version_is_reclaimed() {
        let s = logging_store();
        write_packed(&s, NOTE, b"version one").await;
        let one = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version two").await;
        let two = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version three").await;

        assert!(held_anywhere(&s, &one).await, "the bytes are there until compaction runs");
        s.compact().await.unwrap();
        assert!(!held_anywhere(&s, &one).await, "an off file's superseded version survived");
        assert!(!held_anywhere(&s, &two).await, "an off file's superseded version survived");
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"version three");
    }

    /// On: every write that supersedes the file keeps what it superseded, the
    /// log names each one, and compaction — which reclaims everything else a
    /// write left behind — keeps them.
    #[tokio::test]
    async fn on_a_superseded_version_is_retained_through_compaction() {
        let s = logging_store();
        write_packed(&s, NOTE, b"version one").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        assert!(s.keeps_versions(Path::new(NOTE)).await.unwrap());
        let one = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version two").await;
        let two = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version three!").await;

        let versions = s.versions(Path::new(NOTE)).await.unwrap();
        assert_eq!(versions.len(), 2, "two writes superseded two versions: {versions:?}");
        assert!(versions[0].at >= versions[1].at, "newest first");
        assert_eq!(
            versions.iter().map(|v| v.size).collect::<Vec<_>>(),
            vec![11, 11],
            "each version is the size the log recorded for it"
        );
        // Each one is exactly the chunks that differ: two one-chunk notes.
        assert_eq!(s.versions_cost(Path::new(NOTE)).await.unwrap(), 22);
        assert_eq!(s.versions_cost_total().await.unwrap(), 22);

        s.compact().await.unwrap();
        assert!(held_anywhere(&s, &one).await && held_anywhere(&s, &two).await);
        let mut back: Vec<Vec<u8>> = Vec::new();
        for v in &versions {
            back.push(s.read_version(Path::new(NOTE), &v.content_id).await.unwrap().to_vec());
        }
        assert_eq!(back, vec![b"version two".to_vec(), b"version one".to_vec()]);
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"version three!");
    }

    /// Versions written inside one second carry the same `at`, and list in the
    /// order the log wrote them, newest first — not in the order of their
    /// content ids. The log is built by hand, so the second is the same however
    /// fast the writes are.
    #[test]
    fn versions_written_in_one_second_list_newest_write_first() {
        let write = |digest: &str, parent: Option<&str>, at: u64| HistoryEntry::ObjectWrite {
            path: NOTE.into(),
            digest: digest.into(),
            size: 1,
            parent: parent.map(Into::into),
            at,
            written_from: parent.map(Into::into),
            renamed_from: None,
        };
        let kept = |digest: &str| {
            (
                digest.to_string(),
                FileEntry {
                    size: 1,
                    modified: Some(7),
                    chunks: Vec::new(),
                    keep_versions: true,
                },
            )
        };
        // Content ids chosen so their order is the reverse of the newest-first
        // order: "a" first, then "b" over it, then "c" over that, all in
        // second 7.
        let segment = |seq: u64, entries| {
            let mut s = Segment::new(WRITER, seq);
            s.entries = entries;
            s
        };
        let readable: BTreeMap<String, FileEntry> = [kept("a"), kept("b"), kept("c")].into();
        let log = vec![
            segment(1, vec![write("a", None, 7)]),
            segment(2, vec![write("b", Some("a"), 7)]),
            segment(3, vec![write("c", Some("b"), 7)]),
            // The current version, over "c": not listed, still in the chain.
            segment(4, vec![write("d", Some("c"), 7)]),
        ];
        let listed = |log: Vec<Segment>| {
            versions_in_log(NOTE, &readable, log)
                .into_iter()
                .map(|v| (v.content_id, v.at))
                .collect::<Vec<_>>()
        };
        let newest_first = vec![("c".to_string(), 7), ("b".to_string(), 7), ("a".to_string(), 7)];
        assert_eq!(listed(log.clone()), newest_first);
        // The order the segments are read in does not decide it.
        assert_eq!(listed(log.into_iter().rev().collect()), newest_first);

        // Two writes over the same version, neither seeing the other, are
        // ordered the same on every device: by content id. Both are newer than
        // the version they were written over.
        let concurrent = vec![
            segment(1, vec![write("a", None, 7)]),
            segment(2, vec![write("c", Some("a"), 7)]),
            segment(3, vec![write("b", Some("a"), 7)]),
        ];
        assert_eq!(
            listed(concurrent),
            vec![("b".to_string(), 7), ("c".to_string(), 7), ("a".to_string(), 7)]
        );
    }

    /// Two versions each written over the other inside one second — a
    /// restore makes that — are each the other's ancestor: the listing ends,
    /// and the two tie on descent and list by content id.
    #[test]
    fn versions_each_written_over_the_other_in_one_second_list_by_content_id() {
        let write = |digest: &str, parent: &str| HistoryEntry::ObjectWrite {
            path: NOTE.into(),
            digest: digest.into(),
            size: 1,
            parent: Some(parent.into()),
            at: 7,
            written_from: Some(parent.into()),
            renamed_from: None,
        };
        let kept = |digest: &str| {
            (
                digest.to_string(),
                FileEntry {
                    size: 1,
                    modified: Some(7),
                    chunks: Vec::new(),
                    keep_versions: true,
                },
            )
        };
        let mut s = Segment::new(WRITER, 1);
        s.entries = vec![write("b", "a"), write("a", "b")];
        let readable: BTreeMap<String, FileEntry> = [kept("a"), kept("b")].into();
        let listed: Vec<(String, u64)> = versions_in_log(NOTE, &readable, vec![s])
            .into_iter()
            .map(|v| (v.content_id, v.at))
            .collect();
        assert_eq!(listed, vec![("a".to_string(), 7), ("b".to_string(), 7)]);
    }

    /// Off again releases what was kept, in the commit that turns it off, and
    /// the next compaction reclaims it.
    #[tokio::test]
    async fn turning_it_off_again_reclaims_what_it_kept() {
        let s = logging_store();
        write_packed(&s, NOTE, b"version one").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let one = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version two").await;
        let two = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version three").await;
        let kept = s.versions(Path::new(NOTE)).await.unwrap();
        assert_eq!(kept.len(), 2);

        s.set_keep_versions(Path::new(NOTE), false).await.unwrap();
        assert!(!s.keeps_versions(Path::new(NOTE)).await.unwrap());
        assert!(s.versions(Path::new(NOTE)).await.unwrap().is_empty());
        assert_eq!(s.versions_cost_total().await.unwrap(), 0);
        assert!(matches!(
            s.read_version(Path::new(NOTE), &kept[0].content_id).await,
            Err(ObjectStorageError::NotFound(_))
        ));

        s.compact().await.unwrap();
        assert!(!held_anywhere(&s, &one).await, "turning it off did not reclaim version one");
        assert!(!held_anywhere(&s, &two).await, "turning it off did not reclaim version two");
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"version three");
    }

    /// A restore is **a new write of old bytes**: the log only grows, the entry
    /// it appends names what it superseded, and the version it replaced is
    /// itself kept.
    #[tokio::test]
    async fn a_restore_is_a_new_write_and_the_log_only_grows() {
        let s = logging_store();
        write_packed(&s, NOTE, b"the good draft").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let good = s.manifest().await.unwrap().unwrap().1.files[NOTE].content_id();
        write_packed(&s, NOTE, b"the bad edit").await;
        let bad = s.manifest().await.unwrap().unwrap().1.files[NOTE].content_id();
        let log_before = s.manifest().await.unwrap().unwrap().1.log.clone();

        s.restore_version(Path::new(NOTE), &good).await.unwrap();
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"the good draft");
        s.pack_loose().await.unwrap();

        let log_after = s.manifest().await.unwrap().unwrap().1.log.clone();
        assert_eq!(
            &log_after[..log_before.len()],
            &log_before[..],
            "a restore rewrote history instead of adding to it"
        );
        let head = head_segment(&s).await.unwrap();
        assert!(
            head.entries.iter().any(|e| matches!(
                e,
                HistoryEntry::ObjectWrite { path, digest, parent, .. }
                    if path == NOTE && digest == &good && parent.as_deref() == Some(bad.as_str())
            )),
            "the restore is not a write naming what it superseded: {head:?}"
        );
        let now: Vec<String> =
            s.versions(Path::new(NOTE)).await.unwrap().into_iter().map(|v| v.content_id).collect();
        assert_eq!(now, vec![bad.clone()], "the bad edit is now the version, and the good one is current");
        assert_eq!(
            s.read_version(Path::new(NOTE), &bad).await.unwrap().as_ref(),
            b"the bad edit"
        );
    }

    /// The owner's step, in the store: turn it on, edit badly, get the old one
    /// back — before maintenance has packed the bad edit.
    #[tokio::test]
    async fn the_version_before_an_edit_not_yet_packed_is_already_reachable() {
        let s = logging_store();
        write_packed(&s, NOTE, b"what I meant").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        s.put(Path::new(NOTE), b"what I typed at 2am").await.unwrap();

        let versions = s.versions(Path::new(NOTE)).await.unwrap();
        assert_eq!(versions.len(), 1, "the packed version is already before this write");
        s.restore_version(Path::new(NOTE), &versions[0].content_id).await.unwrap();
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"what I meant");

        // The bad edit was packed before the restore superseded it, so it is a
        // version now rather than bytes the restore overwrote unseen.
        let now = s.versions(Path::new(NOTE)).await.unwrap();
        assert_eq!(now.len(), 1);
        assert_eq!(
            s.read_version(Path::new(NOTE), &now[0].content_id).await.unwrap().as_ref(),
            b"what I typed at 2am"
        );
    }

    /// The version a write was made from: two writes made
    /// apart from one version record that same version and neither records the
    /// other; a restore records the version it restored; a fresh file's first
    /// write records none. And a restore's written-from is not its parent: it
    /// is written from what it restores and supersedes what was current, and
    /// the test pins both. What replay makes of that sequence is not asserted
    /// here — it reads the cycle as a conflict, which is filed, not pinned;
    /// see the note at the end of the test.
    #[tokio::test]
    async fn a_write_records_the_version_it_was_written_from() {
        fn write_of(seg: &Segment, path: &str) -> (String, Option<String>, Option<String>) {
            seg.entries
                .iter()
                .find_map(|e| match e {
                    HistoryEntry::ObjectWrite { path: p, digest, parent, written_from, .. }
                        if p == path =>
                    {
                        Some((digest.clone(), parent.clone(), written_from.clone()))
                    }
                    _ => None,
                })
                .expect("the segment holds a write of the path")
        }

        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        write_packed(&a, NOTE, b"base").await;
        let (base, _, first) = write_of(&head_segment(&a).await.unwrap(), NOTE);
        assert_eq!(first, None, "a fresh file's first write was written from nothing");
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();

        write_packed(&a, NOTE, b"a's edit").await;
        write_packed(&b, NOTE, b"b's edit").await;
        let (a_edit, _, a_from) = write_of(&head_segment(&a).await.unwrap(), NOTE);
        let (b_edit, _, b_from) = write_of(&head_segment(&b).await.unwrap(), NOTE);
        assert_eq!(a_from.as_deref(), Some(base.as_str()));
        assert_eq!(b_from, a_from, "two writes from one version share it");
        assert_ne!(a_from.as_deref(), Some(b_edit.as_str()));
        assert_ne!(b_from.as_deref(), Some(a_edit.as_str()));

        // A restore on one device: written from what it restores, superseding
        // what was current.
        b.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        write_packed(&b, NOTE, b"b's second edit").await;
        let (second, _, _) = write_of(&head_segment(&b).await.unwrap(), NOTE);
        b.restore_version(Path::new(NOTE), &b_edit).await.unwrap();
        let (restored, parent, from) = write_of(&head_segment(&b).await.unwrap(), NOTE);
        assert_eq!(restored, b_edit);
        assert_eq!(from.as_deref(), Some(b_edit.as_str()), "a restore is written from what it restores");
        assert_eq!(parent.as_deref(), Some(second.as_str()), "and supersedes what was current");
        let listed = b.versions(Path::new(NOTE)).await.unwrap();
        assert_eq!(listed[0].content_id, second);
        assert_eq!(listed[0].written_from.as_deref(), Some(b_edit.as_str()));

        assert_eq!(b.get(Path::new(NOTE)).await.unwrap().as_ref(), b"b's edit");
        // Replay of this log is not asserted here, on purpose: a write that
        // returns a file to content it held before (A → B → A) is a cycle in
        // content-id parents and replay reads it as a conflict, restore or
        // not. That is a known gap.
    }

    /// A file written but never packed has no entry for the switch to sit
    /// beside, so turning it on puts the file in the tree first.
    #[tokio::test]
    async fn turning_it_on_for_a_file_not_yet_packed_puts_it_in_the_tree() {
        let s = logging_store();
        s.put(Path::new(NOTE), b"fresh").await.unwrap();
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert!(m.files[NOTE].keep_versions);
        write_packed(&s, NOTE, b"fresher").await;
        assert_eq!(s.versions(Path::new(NOTE)).await.unwrap().len(), 1);
    }

    /// A store that keeps no log has nothing to name a version by, so it says
    /// so rather than keeping bytes nobody can reach; a missing file is missing.
    #[tokio::test]
    async fn the_switch_is_refused_where_nothing_could_name_a_version() {
        let plain = store();
        write_packed(&plain, NOTE, b"x").await;
        assert!(plain.set_keep_versions(Path::new(NOTE), true).await.is_err());
        assert!(!plain.keeps_versions(Path::new(NOTE)).await.unwrap());

        let s = logging_store();
        assert!(matches!(
            s.set_keep_versions(Path::new("nowhere.md"), true).await,
            Err(ObjectStorageError::NotFound(_))
        ));
    }

    /// Rule 2: two devices that edit one file apart produce two versions; the
    /// store keeps both, byte for byte, and names neither. The destructuring of
    /// `FileVersion` is the other half of the rule: a field a person could name
    /// a version by would stop this from compiling.
    #[tokio::test]
    async fn two_writes_apart_are_two_versions_neither_merged_nor_named() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        write_packed(&a, NOTE, b"base").await;
        ship_packs(&a, &b).await;
        b.reconcile().await.unwrap();
        b.set_keep_versions(Path::new(NOTE), true).await.unwrap();

        write_packed(&a, NOTE, b"a's edit").await;
        write_packed(&b, NOTE, b"b's edit").await;
        ship_packs(&a, &b).await;
        assert_eq!(b.reconcile().await.unwrap().unwrap().conflicts, 1);

        // A sync did not take the switch away: it is this device's fact.
        assert!(b.keeps_versions(Path::new(NOTE)).await.unwrap());

        let mut reachable: Vec<Vec<u8>> = vec![b.get(Path::new(NOTE)).await.unwrap().to_vec()];
        for v in b.versions(Path::new(NOTE)).await.unwrap() {
            let FileVersion { content_id, size, at: _, written_from: _ } = v;
            let bytes = b.read_version(Path::new(NOTE), &content_id).await.unwrap();
            assert_eq!(bytes.len() as u64, size);
            reachable.push(bytes.to_vec());
        }
        for id in b.retained_conflicts().await.unwrap().remove(NOTE).unwrap_or_default() {
            reachable.push(b.read_retained(Path::new(NOTE), &id).await.unwrap().to_vec());
        }
        reachable.sort();
        reachable.dedup();
        assert_eq!(
            reachable,
            vec![b"a's edit".to_vec(), b"b's edit".to_vec(), b"base".to_vec()],
            "each write is reachable exactly as written, and nothing else is"
        );
    }

    /// A snapshot collapses history, and would unname a kept file's versions
    /// while their bytes stayed kept. It carries a kept file's entries instead,
    /// and collapses everything else as before.
    #[tokio::test]
    async fn a_snapshot_keeps_the_entries_that_name_a_kept_version() {
        let s = logging_store();
        write_packed(&s, NOTE, b"version one").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        write_packed(&s, NOTE, b"version two").await;
        write_packed(&s, NOTE, b"version three").await;
        write_packed(&s, "other.md", b"a").await;
        write_packed(&s, "other.md", b"b").await;
        let before = s.versions(Path::new(NOTE)).await.unwrap();
        assert_eq!(before.len(), 2);

        let summary = s.snapshot(0, &[]).await.unwrap().unwrap();
        assert!(summary.segments_subsumed > 1, "{summary:?}");
        assert_eq!(s.manifest().await.unwrap().unwrap().1.log.len(), 1);

        assert_eq!(s.versions(Path::new(NOTE)).await.unwrap(), before, "a snapshot unnamed a kept version");
        let head = head_segment(&s).await.unwrap();
        let other = head.entries.iter().filter(|e| e.path() == Some("other.md")).count();
        assert_eq!(other, 1, "a file that keeps nothing still collapses to one entry");
        assert_eq!(s.get(Path::new(NOTE)).await.unwrap().as_ref(), b"version three");
    }

    /// The switch is the file's, so a deleted file has none: its versions are
    /// released with it and compaction reclaims them.
    #[tokio::test]
    async fn deleting_a_kept_file_releases_its_versions() {
        let s = logging_store();
        write_packed(&s, NOTE, b"version one").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let one = chunks_of(&s, NOTE).await;
        write_packed(&s, NOTE, b"version two").await;
        write_packed(&s, "other.md", b"bystander").await;
        assert_eq!(s.versions(Path::new(NOTE)).await.unwrap().len(), 1);

        s.delete(Path::new(NOTE)).await.unwrap();
        assert!(s.versions(Path::new(NOTE)).await.unwrap().is_empty());
        s.pack_loose().await.unwrap();
        assert!(s.manifest().await.unwrap().unwrap().1.versions.is_empty());
        s.compact().await.unwrap();
        assert!(!held_anywhere(&s, &one).await);
    }

    /// A purge erases a path's history, and a kept version is history.
    #[tokio::test]
    async fn purge_erases_a_kept_files_versions() {
        let s = logging_store();
        write_packed(&s, NOTE, b"version one").await;
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        write_packed(&s, NOTE, b"version two").await;
        s.purge(Path::new(NOTE)).await.unwrap();
        let (_, m) = s.manifest().await.unwrap().unwrap();
        assert!(!m.versions.contains_key(NOTE) && !m.files.contains_key(NOTE));
    }

    /// **The wire half.** A kept version is chunks in ordinary sealed packs, so
    /// whatever moves packs moves it, and nothing a target holds says which
    /// chunk is a version and which a photo: every pack it ships is the same
    /// size. And the scope is **one device**: the bytes arrive, but
    /// the switch and the kept set are the writer's manifest, which does not
    /// travel, so the peer lists no version of the file. What a root's history
    /// means on its targets is undecided.
    #[tokio::test]
    async fn a_kept_version_travels_as_a_pack_and_the_promise_is_one_device() {
        let a = device("did:kel:zA");
        let b = device("did:kel:zB");
        write_packed(&a, NOTE, b"version one").await;
        a.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let one = chunks_of(&a, NOTE).await;
        write_packed(&a, NOTE, b"version two").await;
        a.compact().await.unwrap();
        assert!(held_anywhere(&a, &one).await);

        // Every pack is its class's fixed size (`has_its_fixed_size`), and the
        // pack the version is in is a content pack like any other.
        let packs = a.inner.list_sealed(Path::new(PACK_PREFIX)).await.unwrap();
        for m in packs.iter().filter(|m| !m.is_dir) {
            assert!(has_its_fixed_size(&m.key, m.size), "pack {} is shaped differently: {}", m.key, m.size);
        }
        let held_in = |r: &PackChunkRef| packs.iter().find(|m| m.key == r.pack_id.as_str()).map(|m| (is_content_pack(&m.key), m.size));
        let (_, manifest) = a.manifest().await.unwrap().unwrap();
        let kept = manifest.versions.get(NOTE).expect("the version is kept");
        for r in kept.iter().flat_map(|e| &e.chunks) {
            assert_eq!(held_in(r), Some((true, PACK_SIZE as u64)), "a version is not in a content pack like any other");
        }
        ship_packs(&a, &b).await;
        assert!(held_anywhere(&b, &one).await, "a kept version did not travel with the packs");

        b.reconcile().await.unwrap();
        assert_eq!(b.get(Path::new(NOTE)).await.unwrap().as_ref(), b"version two");
        assert!(!b.keeps_versions(Path::new(NOTE)).await.unwrap(), "the switch travelled");
        assert!(b.versions(Path::new(NOTE)).await.unwrap().is_empty(), "a peer listed a version");
        assert_eq!(a.versions(Path::new(NOTE)).await.unwrap().len(), 1);
    }

    /// **The cost, measured.** Small edits to a large file: a version costs the
    /// chunks that differ, so each edit costs about the chunk it landed in —
    /// not a copy of the file.
    ///
    /// The full measurement is a hundred edits:
    /// `KOTTON_VERSIONS_EDITS=100 cargo test -p kotton-store --lib -- \
    /// small_edits_to_a_large_file --nocapture`, whose printed line is the
    /// number. The
    /// suite runs ten, because every edit here is a packing pass that seals a
    /// fixed-size 16 MiB pack and reads it back, and a hundred of them would add
    /// most of an hour to `just test` to prove the same per-edit bound.
    #[tokio::test]
    async fn small_edits_to_a_large_file_cost_the_chunks_they_touched() {
        const SIZE: usize = 4 * 1024 * 1024;
        let edits: usize = std::env::var("KOTTON_VERSIONS_EDITS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(10);
        let s = logging_store();
        let original = noise(SIZE, 7);
        write_packed(&s, "big.bin", &original).await;
        s.set_keep_versions(Path::new("big.bin"), true).await.unwrap();
        let file_chunks = chunks_of(&s, "big.bin").await.len();

        let mut current = original.clone();
        for i in 0..edits {
            // A few bytes overwritten in place, somewhere different each time.
            let at = (i * 40_503 + 1_234) % (SIZE - 16);
            current[at..at + 8].copy_from_slice(&(i as u64).to_le_bytes());
            write_packed(&s, "big.bin", &current).await;
            // What maintenance does between passes; without it the test holds
            // a hundred mostly-empty 16 MiB packs in memory.
            if i % 10 == 9 {
                s.compact().await.unwrap();
            }
        }

        let versions = s.versions(Path::new("big.bin")).await.unwrap();
        assert_eq!(versions.len(), edits, "one version per superseding write");
        let cost = s.versions_cost(Path::new("big.bin")).await.unwrap();
        let copies = (edits * SIZE) as u64;
        eprintln!(
            "versions cost: {edits} edits of 8 bytes to a {} MiB file ({file_chunks} chunks) \
             cost {cost} bytes ({:.1} MiB, {:.2} chunks of 256 KiB per edit); \
             {edits} full copies would be {} MiB — {:.1}% of that",
            SIZE >> 20,
            cost as f64 / (1 << 20) as f64,
            cost as f64 / edits as f64 / crate::chunker::TARGET_CHUNK as f64,
            copies >> 20,
            100.0 * cost as f64 / copies as f64,
        );
        assert!(
            cost <= (edits * 2 * crate::chunker::MAX_CHUNK) as u64,
            "a small edit cost more than the chunks around it: {cost} bytes"
        );
        assert!(cost < copies / 4, "versions cost like copies: {cost} of {copies}");

        // And the oldest is the original, byte for byte, after every compaction.
        let oldest = versions.last().unwrap();
        assert_eq!(
            s.read_version(Path::new("big.bin"), &oldest.content_id).await.unwrap().as_ref(),
            original.as_slice()
        );
    }

    /// **A pack id is admitted where the manifest is decoded** (kotton #273).
    ///
    /// The manifest names the packs every read and every compaction builds a
    /// key from, and the device that wrote it may not be this one. So a
    /// manifest naming a pack id outside the reserved grammar ([`PackId`]) is
    /// refused when it is decoded, before a key is built from it. Here it is
    /// the only generation, so there is none to fall back to
    /// ([`load_committed`]; the fallback is the next test): the read fails
    /// naming the id, compaction fails, nothing is asked of a drive and
    /// nothing is written. The shelf here is a memory store, which takes a
    /// key's characters as they are, as a bucket does: refused at decode, `..`
    /// never reaches a shelf of either kind.
    #[tokio::test]
    async fn a_manifest_naming_a_pack_outside_the_grammar_is_refused_and_nothing_is_fetched_or_written() {
        use crate::fetch::PackSlot;
        use std::sync::atomic::Ordering;

        for bad in ["_pack/../x", &format!("{CONTENT_PACK_PREFIX}{}", "zz".repeat(16)), ""] {
            let backing = MemoryObjectStorage::new();
            let slot = PackSlot::default();
            let s = fetching(&backing, &slot);
            s.put(Path::new("notes/a.md"), b"hello").await.unwrap();
            s.pack_loose().await.unwrap();

            // A manifest that names `bad` where the file's pack was, committed
            // as the current generation the way any device's commit is.
            let (generation, _) = s.manifest().await.unwrap().unwrap();
            let earlier = s.inner.list_sealed(Path::new(SUPERBLOCK_PREFIX)).await.unwrap();
            commit_forged_manifest(&s, "notes/a.md", bad, generation + 1).await;
            for m in earlier {
                s.inner.delete_sealed(Path::new(&m.key)).await.unwrap();
            }

            let drive = Arc::new(AnsweringDrive { asked: Default::default() });
            slot.lend(drive.clone());
            let before = shelf_keys(&backing).await;
            let fresh = fetching(&backing, &slot);
            match fresh.get(Path::new("notes/a.md")).await {
                Err(e) => assert!(e.to_string().contains(&format!("storage key {bad:?} refused")), "{bad:?}: {e}"),
                Ok(b) => panic!("{bad:?}: a manifest naming it was read: {b:?}"),
            }
            assert!(fresh.compact().await.is_err(), "{bad:?}: compaction ran on a manifest naming it");
            assert_eq!(drive.asked.load(Ordering::SeqCst), 0, "{bad:?}: a drive was asked for it");
            assert_eq!(shelf_keys(&backing).await, before, "{bad:?}: something was written");
        }
    }

    /// A drive that answers every fetch, as a hostile one would.
    struct AnsweringDrive {
        asked: std::sync::atomic::AtomicUsize,
    }
    #[async_trait]
    impl crate::fetch::PackSource for AnsweringDrive {
        async fn fetch(&self, _user_id: &str, _key: &str) -> anyhow::Result<Option<Bytes>> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Some(Bytes::from_static(b"whatever the drive serves")))
        }
    }

    /// A packed store over a shelf that fetches what it misses from the drive
    /// lent to `slot`, the shelf a memory store: it takes a key's characters
    /// as they are, as a bucket does.
    fn fetching(
        backing: &MemoryObjectStorage,
        slot: &crate::fetch::PackSlot,
    ) -> PackedObjectStorage<BlindedObjectStorage<EncryptedObjectStorage<crate::fetch::FetchOnMiss>>> {
        route_warns();
        let shelf = crate::fetch::FetchOnMiss::new(Arc::new(backing.clone()), "alice", slot.clone(), &backing_named("a fetching shelf of a case's own"));
        let enc = EncryptedObjectStorage::new(shelf, CEK);
        PackedObjectStorage::new(BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK)), derive_pack_key(&CEK))
    }

    async fn shelf_keys(backing: &MemoryObjectStorage) -> BTreeSet<String> {
        backing.list(Path::new("")).await.unwrap().into_iter().map(|m| m.key).collect()
    }

    /// Commit, as generation `generation`, the current manifest with the
    /// first chunk of `path` naming pack `bad`: what a device of the person's
    /// that writes a bad ref commits. Only that ref changes; another file's
    /// ref into the same pack keeps naming it.
    async fn commit_forged_manifest<S: LooseObjectSource + 'static>(
        s: &PackedObjectStorage<S>,
        path: &str,
        bad: &str,
        generation: u64,
    ) {
        commit_edited_manifest(s, generation, |m| {
            m["files"][path]["chunks"][0]["pack_id"] = serde_json::Value::from(bad);
        })
        .await;
    }

    /// Commit, as generation `generation`, the current manifest as `edit`
    /// leaves its JSON. Sealed under the store's own key, so everything but
    /// the edit is authentic.
    async fn commit_edited_manifest<S: LooseObjectSource + 'static>(
        s: &PackedObjectStorage<S>,
        generation: u64,
        edit: impl FnOnce(&mut serde_json::Value),
    ) {
        let (_, manifest) = s.manifest().await.unwrap().unwrap();
        let mut value = serde_json::to_value(&*manifest).unwrap();
        edit(&mut value);
        let json = serde_json::to_string(&value).unwrap();
        let framed = frame_chunk(ChunkKind::Manifest, json.as_bytes());
        let (blob, refs) = crate::pack::seal_pack(&derive_pack_key(&CEK), &[framed.as_slice()]).unwrap();
        let holder = format!("{PACK_PREFIX}/{:032x}", generation | 0xab00);
        s.inner.put_sealed(Path::new(&holder), &blob).await.unwrap();
        let manifest_ref: PackChunkRef = serde_json::from_value(serde_json::json!({
            "pack_id": holder,
            "offset": refs[0].offset,
            "length": refs[0].length,
            "digest": crate::manifest::chunk_digest(&framed),
        }))
        .unwrap();
        let sb = Superblock { version: 1, generation, manifest: manifest_ref };
        commit_superblock(&*s.inner, &derive_pack_key(&CEK), &sb).await.unwrap();
    }

    /// The superblock keys of generation `generation` on `s`'s shelf.
    async fn superblocks_of<S: LooseObjectSource + 'static>(s: &PackedObjectStorage<S>, generation: u64) -> Vec<String> {
        let tag = format!("{generation:020}-");
        s.inner.list_sealed(Path::new(SUPERBLOCK_PREFIX)).await.unwrap()
            .into_iter().map(|m| m.key).filter(|k| k.contains(&tag)).collect()
    }

    /// The `warn` lines emitted on a thread while a [`WarnCapture`] is open
    /// on it: the channel the generation fallback reports on
    /// (`crate::superblock`). A current-thread test runtime keeps every poll
    /// on the test's thread.
    ///
    /// It is installed once, as the process's subscriber, by [`route_warns`]
    /// before any store is built, not per test with `set_default`. With one
    /// dispatcher, tracing-core computes a callsite's interest against the
    /// *registering thread's* default and stores it afterwards
    /// (`DefaultCallsite::register`, 0.1.36). So a test thread that registered
    /// the refusal's `warn` while another had a scoped capture open stored
    /// "never" for it, past that capture's `rebuild_interest_cache`, and the
    /// capture came back empty (seen beside kotton #316's test, which passes
    /// over a generation as early as the fallback test does). With this
    /// subscriber every thread's default, every interest it computes is the
    /// same, whichever thread registers.
    struct WarnRouter;
    thread_local! {
        static WARN_CAPTURE: std::cell::RefCell<Option<Arc<Mutex<Vec<String>>>>> =
            const { std::cell::RefCell::new(None) };
    }
    impl tracing::Subscriber for WarnRouter {
        fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
            *m.level() <= tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Line<'a>(&'a mut String);
            impl tracing::field::Visit for Line<'_> {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    use std::fmt::Write as _;
                    let _ = write!(self.0, "{}={v:?} ", f.name());
                }
            }
            WARN_CAPTURE.with(|capture| {
                if let Some(lines) = capture.borrow().as_ref() {
                    let mut line = String::new();
                    event.record(&mut Line(&mut line));
                    lines.lock().unwrap().push(line);
                }
            });
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Install [`WarnRouter`] as the process's subscriber, once. Every store a
    /// capturing test builds comes from [`fetching`], which calls this first.
    fn route_warns() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            tracing::subscriber::set_global_default(WarnRouter).expect("no other subscriber in kotton-store's tests");
        });
    }

    /// The `warn` lines emitted on this thread until it is dropped.
    struct WarnCapture(Arc<Mutex<Vec<String>>>);
    impl WarnCapture {
        fn open() -> Self {
            route_warns();
            let lines = Arc::new(Mutex::new(Vec::new()));
            WARN_CAPTURE.with(|capture| *capture.borrow_mut() = Some(lines.clone()));
            WarnCapture(lines)
        }
        fn lines(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }
    impl Drop for WarnCapture {
        fn drop(&mut self) {
            WARN_CAPTURE.with(|capture| *capture.borrow_mut() = None);
        }
    }

    /// **A newer manifest that does not decode is passed over, like a
    /// superblock that does not open** (kotton #273, PR 298's assessment).
    ///
    /// Two files across two generations; the newer generation's manifest names
    /// `_pack/../x`. The store reads the generation before it: the older file
    /// reads, the listing works, nothing is asked of a drive or written for the
    /// bad id, and the refusal is reported on the channel the existing
    /// fallback reports on. Compaction, the one pass that deletes, does not run
    /// on the strength of a fallback.
    #[tokio::test]
    async fn a_newer_manifest_that_does_not_decode_falls_back_to_the_last_good_generation() {
        use crate::fetch::PackSlot;
        use std::sync::atomic::Ordering;

        let backing = MemoryObjectStorage::new();
        let slot = PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"older").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"newer").await.unwrap();
        s.pack_loose().await.unwrap();

        // Generation 2 is replaced by a generation 2 whose manifest names the
        // bad id for `b.md`, as the device that wrote it would have committed.
        let (generation, _) = s.manifest().await.unwrap().unwrap();
        assert_eq!(generation, 2);
        let sbs = superblocks_of(&s, 2).await;
        commit_forged_manifest(&s, "notes/b.md", "_pack/../x", 2).await;
        for k in sbs {
            s.inner.delete_sealed(Path::new(&k)).await.unwrap();
        }

        let drive = Arc::new(AnsweringDrive { asked: Default::default() });
        slot.lend(drive.clone());
        let before = shelf_keys(&backing).await;
        let capture = WarnCapture::open();

        let fresh = fetching(&backing, &slot);
        assert_eq!(fresh.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"older");
        let listed: Vec<String> = fresh.list(Path::new("")).await.unwrap().into_iter().map(|m| m.key).collect();
        assert_eq!(listed, ["notes/a.md"], "the listing is not generation 1's");
        assert!(
            matches!(fresh.get(Path::new("notes/b.md")).await, Err(ObjectStorageError::NotFound(_))),
            "a file only the refused generation names was served"
        );
        let refused = capture.lines();
        assert!(
            refused.iter().any(|l| l.contains("_pack/../x") && l.contains("00000000000000000002-")),
            "the refusal was not reported: {refused:?}"
        );

        let err = fresh.compact().await.expect_err("compaction ran over a generation it passed over");
        assert!(err.to_string().contains("_pack/../x"), "{err}");
        assert_eq!(drive.asked.load(Ordering::SeqCst), 0, "a drive was asked for the bad id");
        assert_eq!(shelf_keys(&backing).await, before, "something was written or deleted");
    }

    /// **A name under `_pack/` outside the grammar is left, and counted**
    /// (kotton #273). A peer's object sync admits a structurally canonical
    /// key such as `_pack/zz`, which is no pack id. Compaction never reads or
    /// deletes it, as the store never wrote it, so its summary is where it
    /// shows.
    #[tokio::test]
    async fn compaction_counts_the_names_it_leaves_unadmitted() {
        let s = store();
        s.put(Path::new("notes/a.md"), b"hello").await.unwrap();
        s.pack_loose().await.unwrap();
        for planted in ["_pack/zz", "_pack/c-zz"] {
            s.inner.put_sealed(Path::new(planted), b"planted").await.unwrap();
        }
        let summary = s.compact().await.unwrap().unwrap();
        assert_eq!(summary.packs_unadmitted, 2, "{summary:?}");
        for planted in ["_pack/zz", "_pack/c-zz"] {
            assert_eq!(s.inner.get_sealed(Path::new(planted)).await.unwrap().as_ref(), b"planted");
        }
        assert_eq!(s.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"hello");
    }

    /// **Data only a skipped generation names is held, not deleted**
    /// (kotton #273, PR 298's second assessment).
    ///
    /// Generation 1 holds `a`; generation 2 holds `a`, `b` and `c`, and only
    /// `c`'s ref names `_pack/../x`, so `b`'s pack is named by the refused
    /// manifest alone. Two later writes commit above the skipped generation
    /// (numbered past it, #308), and compaction stays off while it is present:
    /// it refuses naming the generation and the id, and `b`'s pack and the
    /// skipped superblock are still on the shelf. `b` is unreadable meanwhile;
    /// everything else reads and writes.
    #[tokio::test]
    async fn a_pack_only_a_skipped_generation_names_is_held_and_compaction_stays_off() {
        use crate::fetch::PackSlot;
        use std::sync::atomic::Ordering;

        let backing = MemoryObjectStorage::new();
        let slot = PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.put(Path::new("notes/c.md"), b"three").await.unwrap();
        s.pack_loose().await.unwrap();
        let (generation, manifest) = s.manifest().await.unwrap().unwrap();
        assert_eq!(generation, 2);
        let b_pack = manifest.files["notes/b.md"].chunks[0].pack_id.to_string();
        let real = superblocks_of(&s, 2).await;
        commit_forged_manifest(&s, "notes/c.md", "_pack/../x", 2).await;
        for k in real {
            s.inner.delete_sealed(Path::new(&k)).await.unwrap();
        }
        let skipped = superblocks_of(&s, 2).await;
        assert_eq!(skipped.len(), 1);

        let drive = Arc::new(AnsweringDrive { asked: Default::default() });
        slot.lend(drive.clone());
        let fresh = fetching(&backing, &slot);
        fresh.put(Path::new("notes/d.md"), b"four").await.unwrap();
        let first = fresh.pack_loose().await.unwrap().unwrap();
        assert_eq!(first.generation, Some(3), "a commit past the skipped generation is not numbered above it");
        fresh.put(Path::new("notes/e.md"), b"five").await.unwrap();
        fresh.pack_loose().await.unwrap();

        let err = fresh.compact().await.expect_err("compaction ran while a skipped generation names data");
        assert!(err.to_string().contains("_pack/../x") && err.to_string().contains(&skipped[0]), "{err}");
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&b_pack), "the pack only the skipped generation names was deleted");
        assert!(shelf.contains(&skipped[0]), "the skipped generation's superblock was retired");
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/d.md", b"four"), ("notes/e.md", b"five")] {
            assert_eq!(fresh.get(Path::new(path)).await.unwrap().as_ref(), bytes, "{path}");
        }
        assert!(matches!(fresh.get(Path::new("notes/b.md")).await, Err(ObjectStorageError::NotFound(_))));
        assert_eq!(drive.asked.load(Ordering::SeqCst), 0, "a drive was asked for the bad id");
    }

    /// **A commit past a held generation keeps the last good generation**
    /// (kotton #316, PR 298's review).
    ///
    /// Generation 1 holds `a`; generation 2 is held (its manifest names
    /// `_pack/../x`); a write commits generation 3. Retirement keeps two
    /// generations that are not held beside the held one, so generation 1 is
    /// still on the shelf, and when generation 3 is then torn the mount reads
    /// `a` from it. A further commit retires generation 1 and keeps the held
    /// one: two adoptable generations are kept, not every one.
    #[tokio::test]
    async fn a_commit_past_a_held_generation_keeps_the_last_good_generation() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let good = superblocks_of(&s, 1).await;
        assert_eq!(good.len(), 1);
        commit_forged_manifest(&s, "notes/a.md", "_pack/../x", 2).await;
        let held = superblocks_of(&s, 2).await;
        assert_eq!(held.len(), 1);

        let fresh = fetching(&backing, &slot);
        fresh.put(Path::new("notes/d.md"), b"four").await.unwrap();
        let third = fresh.pack_loose().await.unwrap().unwrap();
        assert_eq!(third.generation, Some(3));
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&held[0]), "the held generation was retired");
        assert!(shelf.contains(&good[0]), "the last good generation was retired");

        let newest = superblocks_of(&fresh, 3).await;
        assert_eq!(newest.len(), 1);
        fresh.inner.put_sealed(Path::new(&newest[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        assert_eq!(
            after_tear.get(Path::new("notes/a.md")).await.expect("no generation decodes once generation 3 is torn").as_ref(),
            b"one"
        );

        // Remove the torn superblock and commit twice: generation 1 is then the third
        // generation that is not held, and goes; the held one stays.
        let again = fetching(&backing, &slot);
        again.inner.delete_sealed(Path::new(&newest[0])).await.unwrap();
        again.put(Path::new("notes/e.md"), b"five").await.unwrap();
        let recommitted = again.pack_loose().await.unwrap().unwrap();
        assert_eq!(recommitted.generation, Some(3), "the recommit is numbered above the held generation");
        again.put(Path::new("notes/f.md"), b"six").await.unwrap();
        again.pack_loose().await.unwrap();
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&held[0]), "the held generation was retired");
        assert!(!shelf.contains(&good[0]), "a third generation that is not held was kept");
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/e.md", b"five"), ("notes/f.md", b"six")] {
            assert_eq!(fetching(&backing, &slot).get(Path::new(path)).await.unwrap().as_ref(), bytes, "{path}");
        }
    }

    /// **A held generation above the good ones does not count toward the two**
    /// (kotton #372, PR 367's review).
    ///
    /// Generations 1 and 2 hold `a` and `b`; a held generation is forged at 9,
    /// above both. Retirement run then keeps all three: the forged one is not
    /// yet known to the store, so it is kept and not counted (kotton #319),
    /// and 2 and 1 are the two. A write by the store that committed 1 and 2
    /// commits generation 10 (numbered above the held one, #308), its load
    /// passing over 9, now known held; retirement keeps 10, the held 9 and 2,
    /// and retires 1. When 10 is torn the mount reads from 2, past the held 9.
    /// The held generation sorting above the good ones, not below them as in
    /// `a_commit_past_a_held_generation_keeps_the_last_good_generation`, is
    /// not what the rule depends on.
    #[tokio::test]
    async fn a_held_generation_above_the_good_ones_does_not_count_toward_the_two() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        let first = superblocks_of(&s, 1).await;
        let second = superblocks_of(&s, 2).await;
        assert_eq!((first.len(), second.len()), (1, 1));
        commit_forged_manifest(&s, "notes/a.md", "_pack/../x", 9).await;
        let held = superblocks_of(&s, 9).await;
        assert_eq!(held.len(), 1);

        let retired = retire_superseded(&*s.inner, &s.k_pack, &s.known, &second[0], &ShelfReading::of_cached_state()).await.unwrap();
        assert_eq!(retired, 0, "a generation was retired with only two that are not held present");
        let shelf = shelf_keys(&backing).await;
        for (key, what) in [(&held[0], "held"), (&second[0], "second"), (&first[0], "first")] {
            assert!(shelf.contains(key), "the {what} generation was retired");
        }

        s.put(Path::new("notes/c.md"), b"three").await.unwrap();
        let tenth = s.pack_loose().await.unwrap().unwrap();
        assert!(matches!(s.known.standing(&held[0]), Some(Standing::Held(_))), "the load did not learn the held generation");
        let fresh = fetching(&backing, &slot);
        assert_eq!(tenth.generation, Some(10), "the commit is not numbered above the held generation");
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&held[0]), "the held generation was retired");
        assert!(shelf.contains(&second[0]), "the generation the commit was built on was retired");
        assert!(!shelf.contains(&first[0]), "a third generation that is not held was kept");

        let newest = superblocks_of(&fresh, 10).await;
        assert_eq!(newest.len(), 1);
        fresh.inner.put_sealed(Path::new(&newest[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two")] {
            let read = after_tear.get(Path::new(path)).await;
            assert_eq!(read.expect("no generation decodes once generation 10 is torn").as_ref(), bytes, "{path}");
        }
        assert!(
            matches!(after_tear.get(Path::new("notes/c.md")).await, Err(ObjectStorageError::NotFound(_))),
            "the torn generation's write was served"
        );
    }

    /// **A twin compaction read as torn is held once it arrives whole**
    /// (PR 409's assessment).
    ///
    /// Generations 1 and 2 hold `a` and `b`; a held twin is forged at 9, and
    /// torn, its bytes and its manifest pack set aside. Compaction reads it
    /// then as neither, a reading of the shelf at that moment which decides
    /// that pass's retirement and is not kept: it is kept and not counted,
    /// and compaction's commit is numbered 10, above it (kotton #368). The
    /// twin's bytes and pack then arrive whole. The same store commits 11 on
    /// 10; the twin is not known, so retirement keeps it, and a tear of 11
    /// still reads from 10. Compaction then finds the twin held and refuses,
    /// naming it, and the store learns it held. Had compaction's reading been
    /// kept, the twin would be known as something it is not.
    #[tokio::test]
    async fn a_twin_compaction_read_as_torn_is_held_once_it_arrives_whole() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        commit_forged_manifest(&s, "notes/a.md", "_pack/../x", 9).await;
        let twin = superblocks_of(&s, 9).await;
        assert_eq!(twin.len(), 1);
        let twin_pack = format!("{PACK_PREFIX}/{:032x}", 9u64 | 0xab00);
        let twin_bytes = backing.get_sealed(Path::new(&twin[0])).await.unwrap();
        let pack_bytes = backing.get_sealed(Path::new(&twin_pack)).await.unwrap();
        backing.put_sealed(Path::new(&twin[0]), b"torn mid-delivery").await.unwrap();
        backing.delete_sealed(Path::new(&twin_pack)).await.unwrap();

        s.compact().await.unwrap();
        assert_eq!(s.known.standing(&twin[0]), None, "compaction's reading outlived its pass");
        let compacted = superblocks_of(&s, 10).await;
        assert_eq!(compacted.len(), 1, "compaction did not commit generation 10, above the torn twin");
        assert!(shelf_keys(&backing).await.contains(&twin[0]), "compaction retired the torn twin");

        backing.put_sealed(Path::new(&twin[0]), &twin_bytes).await.unwrap();
        backing.put_sealed(Path::new(&twin_pack), &pack_bytes).await.unwrap();
        s.put(Path::new("notes/c.md"), b"three").await.unwrap();
        let eleventh = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(eleventh.generation, Some(11), "the commit is not numbered above compaction's");
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&twin[0]), "the held generation was retired");
        assert!(shelf.contains(&compacted[0]), "the generation the commit was built on was retired");
        assert_eq!(s.known.standing(&twin[0]), None, "a reading of the twin was kept");

        let newest = superblocks_of(&s, 11).await;
        assert_eq!(newest.len(), 1);
        backing.put_sealed(Path::new(&newest[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two")] {
            let read = after_tear.get(Path::new(path)).await;
            assert_eq!(read.expect("no generation decodes once generation 11 is torn").as_ref(), bytes, "{path}");
        }
        let err = s.compact().await.expect_err("compaction ran while a held generation is present");
        assert!(err.to_string().contains(&twin[0]), "{err}");
        assert!(matches!(s.known.standing(&twin[0]), Some(Standing::Held(_))), "the held finding was discarded");
    }

    /// **A not-held reading does not outlive the compaction that made it**
    /// (PR 409's second assessment).
    ///
    /// Generations 1 and 2 hold `a` and `b`; a held twin is forged at 9, then
    /// torn and its manifest pack removed. Compaction reads it then as
    /// neither, commits 10, numbered above it, and keeps it, not counted
    /// toward the two (kotton #368). A decodable state arrives at 11, as from
    /// another device, and the twin then arrives whole, with its pack. The
    /// same store commits 12; its load adopts 11 and never reads 9. Compaction's reading
    /// of 9 was about the shelf during that pass and must not be what this
    /// retirement counts on: 9 is not known, so it is kept, and compaction
    /// then refuses, naming it.
    #[tokio::test]
    async fn a_not_held_reading_does_not_outlive_the_compaction_that_made_it() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        commit_forged_manifest(&s, "notes/a.md", "_pack/../x", 9).await;
        let twin = superblocks_of(&s, 9).await;
        assert_eq!(twin.len(), 1);
        let twin_pack = format!("{PACK_PREFIX}/{:032x}", 9u64 | 0xab00);
        let twin_bytes = backing.get_sealed(Path::new(&twin[0])).await.unwrap();
        let pack_bytes = backing.get_sealed(Path::new(&twin_pack)).await.unwrap();
        backing.put_sealed(Path::new(&twin[0]), b"torn mid-delivery").await.unwrap();
        backing.delete_sealed(Path::new(&twin_pack)).await.unwrap();

        s.compact().await.unwrap();
        assert_eq!(superblocks_of(&s, 10).await.len(), 1, "compaction did not commit generation 10, above the torn twin");
        assert!(shelf_keys(&backing).await.contains(&twin[0]), "compaction retired the torn twin");

        commit_edited_manifest(&s, 11, |_| {}).await;
        let arrived = superblocks_of(&s, 11).await;
        assert_eq!(arrived.len(), 1);
        backing.put_sealed(Path::new(&twin[0]), &twin_bytes).await.unwrap();
        backing.put_sealed(Path::new(&twin_pack), &pack_bytes).await.unwrap();

        s.put(Path::new("notes/c.md"), b"three").await.unwrap();
        let twelfth = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(twelfth.generation, Some(12));
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&twin[0]), "the held twin was retired on a stale reading");
        assert!(shelf.contains(&arrived[0]), "the generation the commit was built on was retired");
        let err = s.compact().await.expect_err("compaction ran while a held generation is present");
        assert!(err.to_string().contains(&twin[0]), "{err}");
    }

    /// **Two held generations between commits keep the last good generation**
    /// (kotton #372, PR 367's review).
    ///
    /// Generation 1 holds `a`; generations 2 and 3 are held; a write commits
    /// generation 4. Retirement keeps all four: neither held generation counts
    /// toward the two that are not held, so 4 and 1 are those two, however
    /// many held ones sort between them. When 4 is torn the mount reads `a`
    /// from 1, past both held generations.
    #[tokio::test]
    async fn two_held_generations_between_commits_keep_the_last_good_generation() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let good = superblocks_of(&s, 1).await;
        assert_eq!(good.len(), 1);
        commit_forged_manifest(&s, "notes/a.md", "_pack/../x", 2).await;
        commit_forged_manifest(&s, "notes/a.md", "_pack/../y", 3).await;
        let held: Vec<String> = [superblocks_of(&s, 2).await, superblocks_of(&s, 3).await].concat();
        assert_eq!(held.len(), 2);

        let fresh = fetching(&backing, &slot);
        fresh.put(Path::new("notes/d.md"), b"four").await.unwrap();
        let fourth = fresh.pack_loose().await.unwrap().unwrap();
        assert_eq!(fourth.generation, Some(4), "the commit is not numbered above the held generations");
        let shelf = shelf_keys(&backing).await;
        for key in &held {
            assert!(shelf.contains(key), "the held generation {key} was retired");
        }
        assert!(shelf.contains(&good[0]), "the last good generation was retired");

        let newest = superblocks_of(&fresh, 4).await;
        assert_eq!(newest.len(), 1);
        fresh.inner.put_sealed(Path::new(&newest[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        assert_eq!(
            after_tear.get(Path::new("notes/a.md")).await.expect("no generation decodes once generation 4 is torn").as_ref(),
            b"one"
        );
    }

    /// A drive that serves what it holds and records every pack it is asked
    /// for, in order.
    struct RecordingDrive {
        held: MemoryObjectStorage,
        asked: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl crate::fetch::PackSource for RecordingDrive {
        async fn fetch(&self, _user_id: &str, key: &str) -> anyhow::Result<Option<Bytes>> {
            self.asked.lock().unwrap().push(key.to_owned());
            match self.held.get_sealed(Path::new(key)).await {
                Ok(b) => Ok(Some(b)),
                Err(ObjectStorageError::NotFound(_)) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Move the pack holding generation `generation`'s manifest off `backing`
    /// and onto `drive`: an old index pack this device no longer holds, which
    /// a fetching shelf would ask the drive for. Returns the pack's key.
    async fn move_manifest_pack_to_drive<S: LooseObjectSource + 'static>(
        s: &PackedObjectStorage<S>,
        backing: &MemoryObjectStorage,
        drive: &RecordingDrive,
        generation: u64,
    ) -> String {
        let keys = superblocks_of(s, generation).await;
        assert_eq!(keys.len(), 1, "generation {generation}");
        let sb = read_superblock(&*s.inner, &s.k_pack, &keys[0]).await.unwrap().unwrap();
        let pack = sb.manifest.pack_id.to_string();
        let blob = backing.get_sealed(Path::new(&pack)).await.unwrap();
        drive.held.put_sealed(Path::new(&pack), &blob).await.unwrap();
        backing.delete_sealed(Path::new(&pack)).await.unwrap();
        pack
    }

    /// **A commit past a superseded generation asks the drive for nothing**
    /// (kotton #319, PR 298's review).
    ///
    /// Generations 1 to 3 are committed, and the pack holding generation 2's
    /// manifest is moved to the drive: an old index pack the device no longer
    /// holds, on a fetching shelf. A store new to the shelf commits 4, and the
    /// drive is asked for nothing: retirement decides from what the commit
    /// knows, and generation 2, which this store never committed or loaded,
    /// is kept for compaction to decide. The store that committed 2 and 3
    /// then commits 5, again asking for nothing, and retires both from what it
    /// knows. Compaction keeps the full check: with generation 4's manifest
    /// moved to the drive, a new store's compaction reads it from there,
    /// timed to compaction, and retires it.
    #[tokio::test]
    async fn a_commit_past_a_superseded_generation_asks_the_drive_for_nothing() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two"), ("notes/c.md", b"three")] {
            s.put(Path::new(path), bytes).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        let second = superblocks_of(&s, 2).await;
        let third = superblocks_of(&s, 3).await;
        assert_eq!((second.len(), third.len()), (1, 1));
        let drive = Arc::new(RecordingDrive { held: MemoryObjectStorage::new(), asked: Mutex::new(Vec::new()) });
        let moved = move_manifest_pack_to_drive(&s, &backing, &drive, 2).await;
        slot.lend(drive.clone());

        let fresh = fetching(&backing, &slot);
        fresh.put(Path::new("notes/d.md"), b"four").await.unwrap();
        let fourth = fresh.pack_loose().await.unwrap().unwrap();
        assert_eq!(fourth.generation, Some(4));
        assert_eq!(*drive.asked.lock().unwrap(), Vec::<String>::new(), "the drive was asked during a commit");
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&second[0]), "a generation this store does not know was retired");
        assert!(!shelf.contains(&moved), "the superseded manifest's pack was fetched");

        s.put(Path::new("notes/e.md"), b"five").await.unwrap();
        let fifth = s.pack_loose().await.unwrap().unwrap();
        assert_eq!(fifth.generation, Some(5));
        assert_eq!(*drive.asked.lock().unwrap(), Vec::<String>::new(), "the drive was asked during a commit");
        let shelf = shelf_keys(&backing).await;
        assert!(!shelf.contains(&second[0]), "a generation the committing store knows superseded was kept");
        assert!(!shelf.contains(&third[0]), "a third generation that is not held was kept");
        assert_eq!(superblocks_of(&s, 4).await.len() + superblocks_of(&s, 5).await.len(), 2);

        let fourth_pack = move_manifest_pack_to_drive(&s, &backing, &drive, 4).await;
        let compacting = fetching(&backing, &slot);
        compacting.compact().await.unwrap();
        assert_eq!(*drive.asked.lock().unwrap(), vec![fourth_pack], "compaction did not read every present generation");
        assert!(superblocks_of(&s, 4).await.is_empty(), "compaction kept a third generation that is not held");
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/d.md", b"four"), ("notes/e.md", b"five")] {
            assert_eq!(fetching(&backing, &slot).get(Path::new(path)).await.unwrap().as_ref(), bytes, "{path}");
        }
    }

    /// A drive that cannot be reached: every fetch fails.
    struct UnreachableDrive {
        asked: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl crate::fetch::PackSource for UnreachableDrive {
        async fn fetch(&self, _user_id: &str, key: &str) -> anyhow::Result<Option<Bytes>> {
            self.asked.lock().unwrap().push(key.to_owned());
            anyhow::bail!("the drive did not answer in time")
        }
    }

    /// **A drive that could not be reached is not a drive that holds nothing**
    /// (kotton #410).
    ///
    /// Generations 1 and 2 hold `a` and `b`; generation 3 is held, its
    /// manifest refused for a pack id; `b` is deleted at 4 and `c` written at
    /// 5, so the packs `b` was written into are named by the held generation
    /// alone. The held generation's manifest pack is not on this device, and
    /// the drive it would be fetched from cannot be reached. A store new to
    /// the shelf, which knows nothing of generation 3, compacts: its check
    /// asks the drive for that manifest, the fetch fails, and the pass is
    /// refused naming the failure. Nothing is retired and nothing is swept:
    /// the held superblock and every pack only it names are still here.
    #[tokio::test]
    async fn compaction_with_the_drive_unreachable_keeps_a_held_generation_and_its_packs() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let before_b = shelf_keys(&backing).await;
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        let b_packs: BTreeSet<String> = shelf_keys(&backing)
            .await
            .difference(&before_b)
            .filter(|k| k.starts_with(PACK_PREFIX))
            .cloned()
            .collect();
        assert!(!b_packs.is_empty(), "b was packed into no pack");
        commit_forged_manifest(&s, "notes/a.md", "_pack/../x", 3).await;
        let held = superblocks_of(&s, 3).await;
        assert_eq!(held.len(), 1);
        s.delete(Path::new("notes/b.md")).await.unwrap();
        assert_eq!(s.pack_loose().await.unwrap().unwrap().generation, Some(4));
        s.put(Path::new("notes/c.md"), b"three").await.unwrap();
        assert_eq!(s.pack_loose().await.unwrap().unwrap().generation, Some(5));
        let (_, base) = s.manifest().await.unwrap().unwrap();
        let named_by_base: BTreeSet<String> = base
            .files
            .values()
            .flat_map(|e| e.chunks.iter().map(|r| r.pack_id.to_string()))
            .chain(base.log.iter().map(|r| r.pack_id.to_string()))
            .collect();
        assert!(b_packs.is_disjoint(&named_by_base), "the base still names b's packs");

        // The held generation's manifest pack lives on the drive alone, and
        // the drive cannot be reached.
        let held_manifest_pack = format!("{PACK_PREFIX}/{:032x}", 3u64 | 0xab00);
        backing.delete_sealed(Path::new(&held_manifest_pack)).await.unwrap();
        let drive = Arc::new(UnreachableDrive { asked: Mutex::new(Vec::new()) });
        slot.lend(drive.clone());

        let before = shelf_keys(&backing).await;
        let compacting = fetching(&backing, &slot);
        let err = compacting.compact().await.expect_err("compaction ran with the drive unreachable");
        assert!(err.to_string().contains("did not answer in time"), "the refusal does not say why: {err}");
        assert_eq!(*drive.asked.lock().unwrap(), vec![held_manifest_pack], "compaction did not ask for the held manifest");
        let shelf = shelf_keys(&backing).await;
        assert!(shelf.contains(&held[0]), "the held generation was retired");
        for pack in &b_packs {
            assert!(shelf.contains(pack), "a pack only the held generation names was swept: {pack}");
        }
        assert_eq!(shelf, before, "compaction deleted or wrote something");
    }

    /// **Only a pack-id refusal is skipped.** A manifest of a version this
    /// code does not read is not a bad ref: it is a newer format, and building
    /// past it would roll back the device that wrote it. Its generation fails
    /// the load as before, and nothing is written or deleted.
    #[tokio::test]
    async fn a_manifest_of_an_unsupported_version_fails_the_load_and_is_not_skipped() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        commit_edited_manifest(&s, 2, |m| m["version"] = serde_json::Value::from(3)).await;

        let before = shelf_keys(&backing).await;
        let fresh = fetching(&backing, &slot);
        let err = fresh.get(Path::new("notes/a.md")).await.expect_err("a newer format was skipped");
        assert!(err.to_string().contains("unsupported manifest version 3"), "{err}");
        assert!(fresh.list(Path::new("")).await.is_err(), "a newer format was listed past");
        assert!(fresh.compact().await.is_err(), "compaction ran past a newer format");
        assert_eq!(shelf_keys(&backing).await, before, "something was written or deleted");
    }

    /// **A superblock of a version this code does not read refuses
    /// compaction** (kotton #423's second note). It is a newer device's
    /// correct write, not a torn one: compaction's check names it and runs
    /// nothing, so neither its superblock nor a pack only it names is
    /// deleted, and the shelf is as it was. The load still passes it over and
    /// reads the generation below.
    #[tokio::test]
    async fn a_superblock_of_an_unsupported_version_refuses_compaction_and_is_not_swept() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete(Path::new("notes/b.md")).await.unwrap();
        s.pack_loose().await.unwrap();
        let newest = superblocks_of(&s, 3).await;
        assert_eq!(newest.len(), 1);
        let current = read_superblock(&*s.inner, &derive_pack_key(&CEK), &newest[0]).await.unwrap().unwrap();
        // A newer device's commit, in a format this code does not read.
        let newer = Superblock { version: 2, generation: 4, manifest: current.manifest.clone() };
        commit_superblock(&*s.inner, &derive_pack_key(&CEK), &newer).await.unwrap();
        assert_eq!(superblocks_of(&s, 4).await.len(), 1);

        let before = shelf_keys(&backing).await;
        let fresh = fetching(&backing, &slot);
        let err = fresh.compact().await.expect_err("compaction ran beside a newer device's superblock");
        assert!(err.to_string().contains("superblock version 2"), "the refusal does not say why: {err}");
        assert_eq!(shelf_keys(&backing).await, before, "compaction deleted or wrote something");
        assert_eq!(fresh.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"one");
    }

    /// **A torn superblock does not count toward the two** (kotton #368).
    ///
    /// Generations 1 to 3 hold `a`, `b` and `c`; generation 3's superblock is
    /// then torn. The same store writes `d` and commits past it, built on 2.
    /// Retirement must keep 2: the torn 3 cannot stand for one of the two.
    /// When the new commit is torn too, the mount still reads `a` and `b`
    /// from 2.
    #[tokio::test]
    async fn a_commit_past_a_torn_superblock_keeps_the_generation_below_it() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two"), ("notes/c.md", b"three")] {
            s.put(Path::new(path), bytes).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        let second = superblocks_of(&s, 2).await;
        let third = superblocks_of(&s, 3).await;
        assert_eq!((second.len(), third.len()), (1, 1));
        backing.put_sealed(Path::new(&third[0]), b"torn mid-write").await.unwrap();

        s.put(Path::new("notes/d.md"), b"four").await.unwrap();
        s.pack_loose().await.unwrap();
        assert!(shelf_keys(&backing).await.contains(&second[0]), "the generation the commit was built on was retired");

        let newest: Vec<String> = superblock_keys(&*s.inner).await.unwrap().into_iter()
            .map(|(_, k)| k).filter(|k| k != &third[0] && k != &second[0]).take(1).collect();
        backing.put_sealed(Path::new(&newest[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two")] {
            let read = after_tear.get(Path::new(path)).await;
            assert_eq!(read.expect("nothing opens once the new commit is torn").as_ref(), bytes, "{path}");
        }
    }

    /// **A commit past a torn superblock is numbered above it** (kotton #368,
    /// by #308's rule): generation numbers stay strictly increasing over every
    /// superblock on the shelf, so a torn 3 and the next commit never share 3.
    #[tokio::test]
    async fn a_commit_past_a_torn_superblock_is_numbered_above_it() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two"), ("notes/c.md", b"three")] {
            s.put(Path::new(path), bytes).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        let third = superblocks_of(&s, 3).await;
        assert_eq!(third.len(), 1);
        backing.put_sealed(Path::new(&third[0]), b"torn mid-write").await.unwrap();

        let fresh = fetching(&backing, &slot);
        fresh.put(Path::new("notes/d.md"), b"four").await.unwrap();
        let next = fresh.pack_loose().await.unwrap().unwrap();
        assert_eq!(next.generation, Some(4), "the commit is not numbered above the torn generation");
        assert_eq!(superblocks_of(&fresh, 3).await, third, "a second generation 3 was written");
    }

    /// **`Known::learn`'s precedence** (PR 409's review): held beats
    /// adoptable, and nothing replaces held.
    #[test]
    fn known_learn_held_beats_adoptable_and_nothing_replaces_held() {
        let known = Known::default();
        known.learn("k1", Standing::Adoptable);
        known.learn("k1", Standing::Held("refused".into()));
        assert_eq!(known.standing("k1"), Some(Standing::Held("refused".into())), "held did not replace adoptable");
        known.learn("k1", Standing::Adoptable);
        assert_eq!(known.standing("k1"), Some(Standing::Held("refused".into())), "adoptable replaced held");

        known.learn("k2", Standing::Held("first".into()));
        known.learn("k2", Standing::Adoptable);
        assert_eq!(known.standing("k2"), Some(Standing::Held("first".into())), "adoptable replaced held");
        known.learn("k3", Standing::Adoptable);
        assert_eq!(known.standing("k3"), Some(Standing::Adoptable));
    }

    /// **A commit on the cached state counts no torn key either** (kotton
    /// #368, PR 424's assessment).
    ///
    /// Generations 1 to 3 hold `a`, `b` and `c`, all committed by one store,
    /// which knows each as adoptable; generation 3's superblock is then torn
    /// at rest. The store commits a manifest on its cached state, generation
    /// 3's, as a released conflict or a turned switch does: generation 4.
    /// Retirement must not count the torn 3 from what the store knew of it,
    /// so it keeps 2, and a tear of 4 still reads `a` and `b` from 2.
    #[tokio::test]
    async fn a_commit_on_the_cached_state_does_not_count_a_superblock_torn_since() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two"), ("notes/c.md", b"three")] {
            s.put(Path::new(path), bytes).await.unwrap();
            s.pack_loose().await.unwrap();
        }
        let second = superblocks_of(&s, 2).await;
        let third = superblocks_of(&s, 3).await;
        assert_eq!((second.len(), third.len()), (1, 1));
        backing.put_sealed(Path::new(&third[0]), b"torn at rest").await.unwrap();

        let (generation, manifest) = s.manifest().await.unwrap().unwrap();
        assert_eq!(generation, 3, "the fixture needs the cached state of generation 3");
        s.commit_manifest((*manifest).clone(), generation, "a cached commit").await.unwrap();
        let fourth = superblocks_of(&s, 4).await;
        assert_eq!(fourth.len(), 1);
        assert!(shelf_keys(&backing).await.contains(&second[0]), "the cached commit retired 2, counting the torn 3 from Known");

        backing.put_sealed(Path::new(&fourth[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        for (path, bytes) in [("notes/a.md", &b"one"[..]), ("notes/b.md", b"two")] {
            let read = after_tear.get(Path::new(path)).await;
            assert_eq!(read.expect("nothing opens once the cached commit is torn").as_ref(), bytes, "{path}");
        }
    }

    /// **A restore on the cached state counts no torn key either** (kotton
    /// #368, PR 424's assessment).
    ///
    /// A note is packed (1), set to keep its versions (2), and edited (3),
    /// all by one store; generation 3's superblock is then torn at rest. The
    /// good draft is restored, built on the cached state of 3, as generation
    /// 4. Retirement must not count the torn 3, so it keeps 2, and a tear of
    /// 4 still reads the good draft from 2.
    #[tokio::test]
    async fn a_restore_on_the_cached_state_does_not_count_a_superblock_torn_since() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot).with_log(WRITER, K_LOG);
        s.put(Path::new(NOTE), b"the good draft").await.unwrap();
        s.pack_loose().await.unwrap();
        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        let good = s.manifest().await.unwrap().unwrap().1.files[NOTE].content_id();
        s.put(Path::new(NOTE), b"the bad edit").await.unwrap();
        s.pack_loose().await.unwrap();
        let second = superblocks_of(&s, 2).await;
        let third = superblocks_of(&s, 3).await;
        assert_eq!((second.len(), third.len()), (1, 1));
        backing.put_sealed(Path::new(&third[0]), b"torn at rest").await.unwrap();

        s.restore_version(Path::new(NOTE), &good).await.unwrap();
        let fourth = superblocks_of(&s, 4).await;
        assert_eq!(fourth.len(), 1, "the restore did not commit generation 4 on the cached state");
        assert!(shelf_keys(&backing).await.contains(&second[0]), "the restore retired 2, counting the torn 3 from Known");

        backing.put_sealed(Path::new(&fourth[0]), b"torn mid-write").await.unwrap();
        let after_tear = fetching(&backing, &slot);
        let read = after_tear.get(Path::new(NOTE)).await;
        assert_eq!(read.expect("nothing opens once the restore is torn").as_ref(), b"the good draft");
    }

    /// **A commit on the cached state asks the drive for nothing** (kotton
    /// #319, #368). Retirement opens the superblocks it would count, which
    /// are local, and reads no manifest: with the manifest packs of every
    /// superseded generation moved to the drive, a switch turned on and a
    /// restore, both built on the cached state, ask the drive for nothing,
    /// and still retire what is past the two.
    #[tokio::test]
    async fn a_commit_on_the_cached_state_asks_the_drive_for_nothing() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let s = fetching(&backing, &slot).with_log(WRITER, K_LOG);
        s.put(Path::new(NOTE), b"the good draft").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        let drive = Arc::new(RecordingDrive { held: MemoryObjectStorage::new(), asked: Mutex::new(Vec::new()) });
        move_manifest_pack_to_drive(&s, &backing, &drive, 1).await;
        slot.lend(drive.clone());

        s.set_keep_versions(Path::new(NOTE), true).await.unwrap();
        assert_eq!(*drive.asked.lock().unwrap(), Vec::<String>::new(), "the drive was asked during a cached commit");
        assert!(superblocks_of(&s, 1).await.is_empty(), "a third adoptable generation was kept");
        let good = s.manifest().await.unwrap().unwrap().1.files[NOTE].content_id();
        s.put(Path::new(NOTE), b"the bad edit").await.unwrap();
        s.pack_loose().await.unwrap();
        move_manifest_pack_to_drive(&s, &backing, &drive, 3).await;

        s.restore_version(Path::new(NOTE), &good).await.unwrap();
        assert_eq!(*drive.asked.lock().unwrap(), Vec::<String>::new(), "the drive was asked during a cached commit");
        assert!(superblocks_of(&s, 3).await.is_empty(), "a third adoptable generation was kept");
        assert_eq!(superblocks_of(&s, 4).await.len() + superblocks_of(&s, 5).await.len(), 2);
    }


    // ── one pack store per backing ──────────────────────────────────────────

    /// A store over `backing` built as the stack builds one, keeping its rules
    /// with every other store of this process over the backing `named`.
    fn store_on(backing: &MemoryObjectStorage, named: &Backing) -> TestStore {
        let enc = EncryptedObjectStorage::new(backing.clone(), CEK);
        let blinded = BlindedObjectStorage::new(enc, derive_path_blind_key(&CEK));
        PackedObjectStorage::over(blinded, derive_pack_key(&CEK), named)
    }

    /// A backing name no other case uses, so cases running at once never
    /// share a store's state.
    fn backing_named(case: &str) -> Backing {
        Backing::new(format!("memory: {case}"))
    }

    /// **Two stores over one backing are one pack store: a pack through one
    /// is read through the other.** The second has read the shelf and found
    /// nothing packed; the first then packs a file, removing its loose copy.
    /// The second reads the file, because the state the first's commit
    /// recorded is the second's too.
    #[tokio::test]
    async fn a_pack_through_one_store_is_read_through_another_over_the_same_backing() {
        let backing = MemoryObjectStorage::new();
        let named = backing_named("a pack through one store is read through another");
        let first = store_on(&backing, &named);
        let second = store_on(&backing, &named);
        let note = Path::new("notes/a.md");

        assert!(
            matches!(second.get(note).await, Err(ObjectStorageError::NotFound(_))),
            "the second read a file nobody wrote"
        );
        first.put(note, b"packed through the first").await.unwrap();
        assert_eq!(first.pack_loose().await.unwrap().unwrap().files_packed, 1);
        assert_eq!(second.get(note).await.unwrap().as_ref(), b"packed through the first");
    }

    /// **A store over the backing under another pack key keeps its own
    /// state**: its manifests do not open under the first's key, so it is
    /// handed nothing the first holds, and a stream through the first holds
    /// none of its passes. State no store holds is not handed on, and its
    /// backing leaves the map once the next store is built.
    #[tokio::test]
    async fn a_store_over_the_backing_under_another_key_is_handed_none_of_its_state() {
        let named = backing_named("a store under another key");
        let first = PackState::of(&named, derive_pack_key(&CEK));
        let again = PackState::of(&named, derive_pack_key(&CEK));
        let other = PackState::of(&named, derive_pack_key(&[0x43; 32]));
        assert!(Arc::ptr_eq(&first, &again), "a second store under the key was handed state of its own");
        assert!(!Arc::ptr_eq(&first, &other), "a store under another key was handed the first's state");
        drop((first, again));
        let after = PackState::of(&named, derive_pack_key(&CEK));
        assert_eq!(after.known.0.lock().unwrap().len(), 0, "state no store held was kept");
        drop((after, other));
        PackState::of(&backing_named("a store under another key, the next built"), derive_pack_key(&CEK));
        assert!(
            !STATES.lock().unwrap().contains_key(&named),
            "a backing no store holds was kept in the map after the next store was built"
        );
    }

    /// **Compaction does not run beside a streamed write, through this store
    /// or another over the backing.** The stream has filled a pack, which is
    /// on the shelf and named by no commit, the shape of crash debris that
    /// compaction sweeps. Compaction through either store is refused and
    /// sweeps nothing; the stream commits and reads back whole, and once the
    /// sink is gone compaction runs.
    #[tokio::test]
    async fn compaction_does_not_run_beside_a_streamed_write_through_any_store_over_the_backing() {
        let backing = MemoryObjectStorage::new();
        let named = backing_named("compaction beside a streamed write");
        let first = store_on(&backing, &named);
        let second = store_on(&backing, &named);
        first.put(Path::new("notes/a.md"), b"a committed generation").await.unwrap();
        first.pack_loose().await.unwrap();

        let content_packs = || async {
            backing
                .list(Path::new(""))
                .await
                .unwrap()
                .into_iter()
                .filter(|m| m.key.starts_with(CONTENT_PACK_PREFIX))
                .count()
        };
        let before = content_packs().await;
        let big = noise(PACK_SIZE + (1 << 20), 957);
        let mut sink = first.begin_stream(Path::new("models/big.bin")).await.unwrap().unwrap();
        sink.push(&big).await.unwrap();
        assert!(content_packs().await > before, "the stream put no pack on the shelf before its commit");

        let shelf = backing.list(Path::new("")).await.unwrap().len();
        for (which, store) in [("this store", &first), ("another store over the backing", &second)] {
            let refused = store.compact().await;
            assert!(
                matches!(refused, Err(ObjectStorageError::WriteInProgress(_))),
                "compaction through {which} did not step aside for the stream: {refused:?}"
            );
        }
        assert_eq!(backing.list(Path::new("")).await.unwrap().len(), shelf, "a refused compaction swept or wrote");

        sink.commit().await.unwrap();
        drop(sink);
        second.compact().await.unwrap();
        assert_eq!(second.get(Path::new("models/big.bin")).await.unwrap().as_ref(), &big[..]);
        assert_eq!(first.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"a committed generation");
    }

    /// **Replication's replacement of the tombstone set takes the lock a
    /// delete takes.** While a delete holds it, the replacement waits; once
    /// the delete lets go, it lands, and the store reads the set it put.
    #[tokio::test]
    async fn replication_replacing_the_tombstone_set_takes_the_lock_a_delete_takes() {
        let s = store();
        let note = Path::new("notes/a.md");
        s.put(note, b"packed, then deleted").await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete(note).await.unwrap();
        let set = s.inner.get_sealed(Path::new(TOMBSTONES_KEY)).await.unwrap();
        s.loose.save_set(Tombstones::default()).await.unwrap();
        assert!(!s.load_tombstones().await.unwrap().deleted.contains_key("notes/a.md"), "the set still holds the tombstone");

        // A peer's set, which still holds it, replaces this store's.
        let delete = s.tombstone_lock.lock().await;
        let mut replaced = Box::pin(s.put_sealed(Path::new(TOMBSTONES_KEY), &set));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut replaced).await.is_err(),
            "the tombstone set was replaced while a delete held the lock"
        );
        drop(delete);
        replaced.await.unwrap();
        assert!(
            s.load_tombstones().await.unwrap().deleted.contains_key("notes/a.md"),
            "the replaced set is not what the store reads"
        );
    }

    /// **Replication's write of a superblock takes the lock a commit takes.**
    /// While a commit holds it, between its check that its base is current
    /// and its write, the superblock waits; once the commit lets go, it
    /// lands, and the store reads the generation it names.
    #[tokio::test]
    async fn replication_writing_a_superblock_takes_the_lock_a_commit_takes() {
        let (s, backing) = store_with_backing();
        let peer = store_over(backing);
        let note = Path::new("notes/a.md");
        assert!(s.manifest().await.unwrap().is_none(), "a generation before any commit");
        peer.put(note, b"committed by a peer").await.unwrap();
        peer.pack_loose().await.unwrap();
        let (_, key) = superblock_keys(&*peer.inner).await.unwrap().remove(0);
        let superblock = peer.inner.get_sealed(Path::new(&key)).await.unwrap();

        let commit = s.commit_lock.lock().await;
        let mut written = Box::pin(s.put_sealed(Path::new(&key), &superblock));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut written).await.is_err(),
            "a superblock was written while a commit held the lock"
        );
        drop(commit);
        written.await.unwrap();
        assert_eq!(s.manifest().await.unwrap().map(|(generation, _)| generation), Some(1), "the store reads the generation before it");
        assert_eq!(s.get(note).await.unwrap().as_ref(), b"committed by a peer");
    }

    /// **A packed store never replaces a pack it holds.** For an index pack
    /// and a content pack alike: the bytes it holds, written again, are
    /// answered as landed; other bytes under the pack's name are refused by
    /// name; and after both, the shelf holds the bytes it had and the file
    /// reads.
    #[tokio::test]
    async fn a_packed_store_refuses_to_replace_a_pack_it_holds() {
        let (s, backing) = store_with_backing();
        let photo = noise(64 * 1024, 21);
        s.put(Path::new("photos/a.jpg"), &photo).await.unwrap();
        s.pack_loose().await.unwrap();
        let packs = pack_ids(&s).await;
        assert!(packs.iter().any(|p| is_content_pack(p)) && packs.iter().any(|p| !is_content_pack(p)), "{packs:?}");
        for pack in &packs {
            let pack = Path::new(pack);
            let held = backing.get_sealed(pack).await.unwrap();
            s.put_sealed(pack, &held).await.expect("the bytes it holds, written again, are landed");
            let refused = s.put_sealed(pack, &vec![0u8; held.len()]).await;
            assert!(backing.get_sealed(pack).await.unwrap() == held, "the bytes of {pack:?} changed");
            assert!(
                matches!(&refused, Err(ObjectStorageError::AlreadyExists(m)) if m.contains(pack.to_str().unwrap())),
                "other bytes under {pack:?}: {refused:?}"
            );
        }
        assert_eq!(s.get(Path::new("photos/a.jpg")).await.unwrap().as_ref(), photo);
    }

    /// **Packs arriving at once land one at a time**, so of two writes under
    /// one name the second finds the first's pack held.
    #[tokio::test]
    async fn a_pack_lands_alone() {
        let s = store();
        let pack = format!("{PACK_PREFIX}/{:032x}", 1);
        let landing = s.state.landing.0.lock().await;
        let mut written = Box::pin(s.put_sealed(Path::new(&pack), b"a sealed pack"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut written).await.is_err(),
            "a pack was written while another was landing"
        );
        drop(landing);
        written.await.unwrap();
        assert_eq!(s.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), b"a sealed pack");
    }

    /// **Whether a pack is held is asked of this device's shelf alone.** A
    /// pack this device lacks lands as it was sent, and the drive it could be
    /// fetched from is asked for nothing.
    #[tokio::test]
    async fn a_pack_that_arrives_is_looked_for_on_no_drive() {
        let backing = MemoryObjectStorage::new();
        let slot = crate::fetch::PackSlot::default();
        let drive = Arc::new(AnsweringDrive { asked: Default::default() });
        slot.lend(Arc::clone(&drive) as Arc<dyn crate::fetch::PackSource>);
        let s = fetching(&backing, &slot);
        let pack = format!("{PACK_PREFIX}/{:032x}", 1);
        s.put_sealed(Path::new(&pack), b"a sealed pack").await.unwrap();
        assert_eq!(backing.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), b"a sealed pack");
        assert_eq!(drive.asked.load(std::sync::atomic::Ordering::SeqCst), 0, "the drive was asked for a pack that was arriving");
    }

    /// A drive that answers a fetch with `answer`, and only once the pack
    /// asked for has been put through `door` with the bytes `lands`: a pack
    /// that lands while a read's fetch is on its way.
    struct LandsFirst {
        door: TestStore,
        lands: &'static [u8],
        answer: &'static [u8],
    }
    #[async_trait]
    impl crate::fetch::PackSource for LandsFirst {
        async fn fetch(&self, _user_id: &str, key: &str) -> anyhow::Result<Option<Bytes>> {
            self.door.put_sealed(Path::new(key), self.lands).await?;
            Ok(Some(Bytes::from_static(self.answer)))
        }
    }

    /// **A fetch on open never writes over a pack that landed since its
    /// read.** The read finds no pack and asks the drive, which answers only
    /// once the pack has come through the store's door with other bytes. The
    /// shelf keeps the door's bytes, and the read returns them.
    #[tokio::test]
    async fn a_fetch_on_open_never_writes_over_a_pack_that_landed_since_its_read() {
        let backing = MemoryObjectStorage::new();
        let named = backing_named("a pack lands while a fetch is on its way");
        let slot = crate::fetch::PackSlot::default();
        slot.lend(Arc::new(LandsFirst { door: store_on(&backing, &named), lands: b"what the door landed", answer: b"what the drive answered" }));
        let shelf = crate::fetch::FetchOnMiss::new(Arc::new(backing.clone()), "alice", slot, &named);
        let s = PackedObjectStorage::over(sealed_over(shelf, CEK), derive_pack_key(&CEK), &named);
        let pack = format!("{CONTENT_PACK_PREFIX}{:032x}", 1);
        let read = s.get_sealed(Path::new(&pack)).await.unwrap();
        assert_eq!(backing.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), b"what the door landed", "the fetch wrote over the pack held");
        assert_eq!(read.as_ref(), b"what the door landed", "the read was not answered from the pack held");
    }

    /// **Nor does a retiring tree's cache fill.** The tree takes no sealed
    /// write itself; the pack lands through another store of this process
    /// over the same shelf.
    #[tokio::test]
    async fn a_retiring_trees_cache_fill_never_writes_over_a_pack_that_landed_since_its_read() {
        let shelf = MemoryObjectStorage::new();
        let named = backing_named("a pack lands while a retiring tree's cache fill is on its way");
        let slot = crate::fetch::PackSlot::default();
        slot.lend(Arc::new(LandsFirst { door: store_on(&shelf, &named), lands: b"what the door landed", answer: b"what the drive answered" }));
        let fetching = crate::fetch::FetchOnMiss::new(Arc::new(shelf.clone()), "alice", slot, &named);
        let tree = RetiringTree::over(sealed_over(fetching, CEK), derive_pack_key(&CEK), &named);
        let pack = format!("{CONTENT_PACK_PREFIX}{:032x}", 1);
        let read = tree.get_sealed(Path::new(&pack)).await.unwrap();
        assert_eq!(shelf.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), b"what the door landed", "the cache fill wrote over the pack held");
        assert_eq!(read.as_ref(), b"what the door landed", "the read was not answered from the pack held");
    }

    /// A drive that answers each fetch with the bytes sent for it, in the
    /// order it was asked.
    struct AnswersInTurn(tokio::sync::Mutex<std::collections::VecDeque<tokio::sync::oneshot::Receiver<&'static [u8]>>>);
    #[async_trait]
    impl crate::fetch::PackSource for AnswersInTurn {
        async fn fetch(&self, _user_id: &str, _key: &str) -> anyhow::Result<Option<Bytes>> {
            let answer = self.0.lock().await.pop_front().expect("a fetch more than the case has answers for");
            Ok(Some(Bytes::from_static(answer.await?)))
        }
    }

    /// **Two fetches of one pack at once leave the first one's bytes**, and
    /// both reads return them.
    #[tokio::test]
    async fn two_fetches_of_one_pack_at_once_leave_the_first_ones_bytes() {
        let backing = MemoryObjectStorage::new();
        let ((first, asked_first), (second, asked_second)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel());
        let slot = crate::fetch::PackSlot::default();
        slot.lend(Arc::new(AnswersInTurn(tokio::sync::Mutex::new([asked_first, asked_second].into()))));
        let s = fetching(&backing, &slot);
        let pack = format!("{CONTENT_PACK_PREFIX}{:032x}", 1);
        let (mut one, mut two) = (Box::pin(s.get_sealed(Path::new(&pack))), Box::pin(s.get_sealed(Path::new(&pack))));
        // Each polled once, in this order: both have asked the drive.
        tokio::select! {
            biased;
            read = &mut one => panic!("a read was answered with no pack anywhere: {read:?}"),
            read = &mut two => panic!("a read was answered with no pack anywhere: {read:?}"),
            _ = std::future::ready(()) => {}
        }
        first.send(b"the first answer").unwrap();
        assert_eq!(one.await.unwrap().as_ref(), b"the first answer");
        second.send(b"the second answer").unwrap();
        let second_read = two.await.unwrap();
        assert_eq!(backing.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), b"the first answer", "the second fetch wrote over the first's pack");
        assert_eq!(second_read.as_ref(), b"the first answer");
    }

    /// **A fetch on open and the door land one at a time.** While a fetched
    /// pack is being written, a pack handed to the door under its name waits;
    /// it then finds that pack held, and is refused.
    #[tokio::test]
    async fn a_fetch_on_open_and_the_door_land_one_at_a_time() {
        let shelf = StoppingStore::default();
        let named = backing_named("a fetch on open and the door land one at a time");
        let slot = crate::fetch::PackSlot::default();
        slot.lend(Arc::new(AnsweringDrive { asked: Default::default() }));
        let fetching = crate::fetch::FetchOnMiss::new(Arc::new(shelf.clone()), "alice", slot, &named);
        let s = PackedObjectStorage::over(sealed_over(fetching, CEK), derive_pack_key(&CEK), &named);
        let pack = format!("{CONTENT_PACK_PREFIX}{:032x}", 1);

        shelf.stop.hold_put();
        let mut read = Box::pin(s.get_sealed(Path::new(&pack)));
        tokio::select! {
            _ = shelf.stop.held_put() => {}
            read = &mut read => panic!("the read was answered before its pack was written: {read:?}"),
        }
        let mut sent = Box::pin(s.put_sealed(Path::new(&pack), b"what the door was handed"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut sent).await.is_err(),
            "the door wrote a pack while a fetched one was landing"
        );
        shelf.stop.release_put();
        let served: &[u8] = b"whatever the drive serves";
        assert_eq!(read.await.unwrap().as_ref(), served);
        let refused = sent.await;
        assert!(matches!(refused, Err(ObjectStorageError::AlreadyExists(_))), "{refused:?}");
        assert_eq!(shelf.objects.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), served);
    }

    /// **The door does not wait for itself.** A pack handed to the door is
    /// held, and is let go of before the door has read it to compare: that
    /// read fetches it and lands it, under the lock the door asked its
    /// question under, and the write is answered.
    #[tokio::test]
    async fn a_pack_let_go_of_while_the_door_compares_it_is_fetched_and_the_door_answers() {
        let shelf = StoppingStore::default();
        let named = backing_named("a pack let go of while the door compares it");
        let slot = crate::fetch::PackSlot::default();
        slot.lend(Arc::new(AnsweringDrive { asked: Default::default() }));
        let fetching = crate::fetch::FetchOnMiss::new(Arc::new(shelf.clone()), "alice", slot, &named);
        let s = PackedObjectStorage::over(sealed_over(fetching, CEK), derive_pack_key(&CEK), &named);
        let pack = format!("{CONTENT_PACK_PREFIX}{:032x}", 1);
        let served: &[u8] = b"whatever the drive serves";
        shelf.objects.put_sealed(Path::new(&pack), served).await.unwrap();

        shelf.stop.hold_read_after(0);
        let mut sent = Box::pin(s.put_sealed(Path::new(&pack), served));
        tokio::select! {
            _ = shelf.stop.held() => {}
            sent = &mut sent => panic!("the door answered without reading the pack held: {sent:?}"),
        }
        shelf.objects.delete_sealed(Path::new(&pack)).await.unwrap();
        shelf.stop.release();
        tokio::time::timeout(std::time::Duration::from_secs(10), sent)
            .await
            .expect("the door waited for a lock it holds")
            .expect("the bytes the drive holds, sent again, are landed");
        assert_eq!(shelf.objects.get_sealed(Path::new(&pack)).await.unwrap().as_ref(), served);
    }

    // ── a store over a retiring tree ────────────────────────────────────────

    /// The keys the standing tree is under, after the order.
    const NEW_CEK: [u8; 32] = [0x24; 32];

    type SealedOver<B> = BlindedObjectStorage<EncryptedObjectStorage<B>>;

    /// The sealed layers under `cek` over `shelf`, as the stack builds them.
    fn sealed_over<B: kotton_sys::store::SyncableStore + 'static>(shelf: B, cek: [u8; 32]) -> SealedOver<B> {
        BlindedObjectStorage::new(EncryptedObjectStorage::new(shelf, cek), derive_path_blind_key(&cek))
    }

    /// The person's tree under the keys before the order, with `files`
    /// packed in it, one packing pass each, so each file's content is in a
    /// pack of its own.
    async fn a_tree_before_the_order(backing: &MemoryObjectStorage, named: &Backing, files: &[(&str, &[u8])]) {
        let before = PackedObjectStorage::over(sealed_over(backing.clone(), CEK), derive_pack_key(&CEK), named);
        for (path, bytes) in files {
            before.put(Path::new(path), bytes).await.unwrap();
            before.pack_loose().await.unwrap();
        }
    }

    /// The opening commit of a standing tree over `standing`: the retiring
    /// tree's manifest, every pack its files name placed in the retiring
    /// tree of keys 0, with `edit` applied. (The log is left out: these
    /// stores keep none.)
    async fn open_standing_on<S: LooseObjectSource + 'static, R: LooseObjectSource + 'static>(
        standing: &PackedObjectStorage<S>,
        tree: &RetiringTree<R>,
        edit: impl FnOnce(&mut Manifest),
    ) -> Manifest {
        let (_, retiring) = tree.store.manifest().await.unwrap().expect("the retiring tree holds a manifest");
        let mut opening = (*retiring).clone();
        opening.log.clear();
        for r in opening.files.values().flat_map(|e| e.chunks.iter()) {
            opening.retiring.insert(r.pack_id.clone(), 0);
        }
        edit(&mut opening);
        let base = standing.manifest().await.unwrap().map_or(0, |(generation, _)| generation);
        standing.commit_manifest(opening.clone(), base, "opening").await.unwrap();
        opening
    }

    type StandingTree = PackedObjectStorage<SealedOver<MemoryObjectStorage>>;

    /// A standing tree over `standing`, under the new keys, reading through
    /// `tree` for keys 0.
    fn standing_over<R: LooseObjectSource + 'static>(
        standing: &MemoryObjectStorage,
        named: &Backing,
        tree: Option<Arc<RetiringTree<R>>>,
    ) -> StandingTree {
        let store = PackedObjectStorage::over(sealed_over(standing.clone(), NEW_CEK), derive_pack_key(&NEW_CEK), named);
        match tree {
            Some(tree) => store.with_retiring(0, tree),
            None => store,
        }
    }

    /// **A chunk in a retiring pack is read from the retiring tree, and
    /// verified.** The standing tree's opening manifest places two files in
    /// the retiring tree's packs; the standing shelf holds none of them. Both
    /// read whole, and in a range, through the tree. A store not handed the
    /// tree says the pack is in a tree it was not given, never not found.
    /// Then one retiring pack's bytes are replaced on the retiring shelf by
    /// another pack sealed under the same keys, which opens and holds a
    /// chunk of the same length where the ref points: the read is refused on
    /// the manifest's digest, as a read of a standing pack is.
    #[tokio::test]
    async fn a_chunk_in_a_retiring_pack_is_read_from_the_retiring_tree_and_verified() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let old_named = backing_named("a retiring chunk is read and verified: the retiring tree");
        let new_named = backing_named("a retiring chunk is read and verified: the standing tree");
        let first = noise(200 * 1024, 3);
        a_tree_before_the_order(
            &old,
            &old_named,
            &[("notes/a.md", b"kept before the order"), ("photos/b.jpg", &first), ("notes/c.md", b"kept beside the order")],
        )
        .await;
        let tree = Arc::new(RetiringTree::over(sealed_over(old.clone(), CEK), derive_pack_key(&CEK), &old_named));
        let standing = standing_over(&new, &new_named, Some(Arc::clone(&tree)));
        let opening = open_standing_on(&standing, &tree, |_| {}).await;

        assert_eq!(standing.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"kept before the order");
        assert_eq!(standing.get(Path::new("photos/b.jpg")).await.unwrap(), first);
        let (range, size) = standing.get_range(Path::new("photos/b.jpg"), 1000, 4096).await.unwrap();
        assert_eq!((range.as_ref(), size), (&first[1000..5096], first.len() as u64));

        let on_the_standing_shelf: BTreeSet<String> = new.list_sealed(Path::new(PACK_PREFIX)).await.unwrap().into_iter().map(|m| m.key).collect();
        for pack in opening.retiring.keys() {
            assert!(!on_the_standing_shelf.contains(pack.as_str()), "{pack} was read from the standing shelf");
        }

        let not_given = standing_over::<SealedOver<MemoryObjectStorage>>(&new, &backing_named("a retiring chunk: a store not given the tree"), None);
        match not_given.get(Path::new("notes/a.md")).await {
            Err(ObjectStorageError::BackendError(m)) => assert!(m.contains("which this store was not given"), "{m}"),
            other => panic!("a pack in a tree the store was not given: {other:?}"),
        }

        let pack_of = |path: &str| opening.files[path].chunks[0].pack_id.clone();
        // A note of the same length in a pack of its own, so the chunk the
        // ref names is where the ref says, of the length it says, and only
        // the digest can tell.
        let (a, c) = (pack_of("notes/a.md"), pack_of("notes/c.md"));
        assert_ne!(a, c, "the two notes share a pack");
        let other = old.get_sealed(c.as_path()).await.unwrap();
        old.put_sealed(a.as_path(), &other).await.unwrap();
        match standing.get(Path::new("notes/a.md")).await {
            Err(ObjectStorageError::BackendError(m)) => assert!(m.contains("chunk digest mismatch"), "{m}"),
            other => panic!("a relocated retiring pack was served: {other:?}"),
        }
    }

    /// **The retiring tree takes no write but a cache fill.** Its shelf
    /// fetches on a miss from the drive's old tree, and this device keeps
    /// all of it but one content pack. Every verb that would change what the
    /// tree holds is refused, and the shelf is as it was. A read of the file
    /// in the pack it does not keep is answered, and the one change to the
    /// shelf is that pack, kept: the cache fill.
    #[tokio::test]
    async fn the_retiring_store_takes_no_write_but_a_cache_fill() {
        let drive = MemoryObjectStorage::new();
        let named = backing_named("the retiring tree takes no write: the drive's old tree");
        let photo = noise(64 * 1024, 11);
        a_tree_before_the_order(&drive, &named, &[("notes/a.md", b"kept before the order"), ("photos/b.jpg", &photo)]).await;

        // This device's shelf of the old tree: all of the drive's, but the
        // content pack the photo is in.
        let shelf = MemoryObjectStorage::new();
        let reading = PackedObjectStorage::new(sealed_over(drive.clone(), CEK), derive_pack_key(&CEK));
        let photo_pack = reading.manifest().await.unwrap().unwrap().1.files["photos/b.jpg"].chunks[0].pack_id.clone();
        for m in drive.list_sealed(Path::new("")).await.unwrap() {
            if m.key != photo_pack.as_str() {
                shelf.put_sealed(Path::new(&m.key), &drive.get_sealed(Path::new(&m.key)).await.unwrap()).await.unwrap();
            }
        }
        struct OldTree(MemoryObjectStorage);
        #[async_trait]
        impl crate::fetch::PackSource for OldTree {
            async fn fetch(&self, _user_id: &str, key: &str) -> anyhow::Result<Option<Bytes>> {
                Ok(self.0.get_sealed(Path::new(key)).await.ok())
            }
        }
        let slot = crate::fetch::PackSlot::default();
        slot.lend(Arc::new(OldTree(drive.clone())));
        let shelf_named = backing_named("the retiring tree takes no write: this device's shelf");
        let fetching = crate::fetch::FetchOnMiss::new(Arc::new(shelf.clone()), "alice", slot, &shelf_named);
        let tree = RetiringTree::over(sealed_over(fetching, CEK), derive_pack_key(&CEK), &shelf_named);
        let before = shelf_keys(&shelf).await;
        let note = Path::new("notes/a.md");
        let sealed_key = before.iter().next().unwrap().clone();

        let refused: Vec<(&str, ObjectStorageResult<()>)> = vec![
            ("a put", tree.put(note, b"written to a retiring tree").await),
            ("a put of a new path", tree.put(Path::new("notes/new.md"), b"new").await),
            ("a delete", tree.delete(note).await),
            ("a streamed write", tree.begin_stream(note).await.map(|_| ())),
            ("a sealed write", tree.put_sealed(Path::new(&sealed_key), b"over it").await),
            ("a sealed delete", tree.delete_sealed(Path::new(&sealed_key)).await),
            ("migrating its keys", tree.migrate_blinding().await.map(|_| ())),
            ("a packing pass", tree.pack_loose().await.map(|_| ())),
            ("compaction", tree.compact().await.map(|_| ())),
            ("scan recovery", tree.recover_by_scan().await.map(|_| ())),
            ("a snapshot", tree.snapshot(0, &[]).await.map(|_| ())),
            ("a purge", tree.purge(note).await.map(|_| ())),
            ("a reconcile", tree.reconcile().await.map(|_| ())),
            ("resolving a conflict", tree.resolve_conflict(note, None).await),
            ("the keep-versions switch", tree.set_keep_versions(note, true).await),
            ("a restore", tree.restore_version(note, "whatever").await),
            ("a record segment", tree.append_record_segment(&[b"row".to_vec()]).await.map(|_| ())),
        ];
        for (what, answer) in refused {
            match answer {
                Err(ObjectStorageError::PermissionDenied(m)) => assert!(m.contains("a retiring tree takes no write"), "{what}: {m}"),
                other => panic!("{what} through a retiring tree: {other:?}"),
            }
            assert_eq!(shelf_keys(&shelf).await, before, "{what} changed the retiring shelf");
        }
        for key in &before {
            assert_eq!(
                shelf.get_sealed(Path::new(key)).await.unwrap(),
                drive.get_sealed(Path::new(key)).await.unwrap(),
                "{key} was written over"
            );
        }

        assert_eq!(tree.get(note).await.unwrap().as_ref(), b"kept before the order");
        assert_eq!(shelf_keys(&shelf).await, before, "a read of what the shelf keeps wrote to it");
        assert_eq!(tree.get(Path::new("photos/b.jpg")).await.unwrap(), photo);
        let mut filled = before.clone();
        filled.insert(photo_pack.as_str().to_owned());
        assert_eq!(shelf_keys(&shelf).await, filled, "the read changed more of the shelf than the pack it fetched");
    }

    /// **Two stores over two backings keep one pack store per backing.** The
    /// retiring tree is opened by a pack store over its own backing, and the
    /// standing tree by one over its own: each is handed the state of its
    /// backing, and neither the other's. A second retiring tree built over
    /// the same backing, and any other store of this process over it under
    /// its keys, is handed the first's state, so the rule holds for each.
    #[tokio::test]
    async fn two_stores_over_two_backings_keep_one_pack_store_per_backing() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let old_named = backing_named("two stores over two backings: the retiring tree");
        let new_named = backing_named("two stores over two backings: the standing tree");
        a_tree_before_the_order(&old, &old_named, &[("notes/a.md", b"kept before the order")]).await;

        let tree = crate::stack::build_retiring_tree(
            old.clone(),
            &old_named,
            CEK,
            derive_path_blind_key(&CEK),
            None,
            kotton_wire::remote::KeyFormat::Blinded,
        );
        let again = crate::stack::build_retiring_tree(
            old.clone(),
            &old_named,
            CEK,
            derive_path_blind_key(&CEK),
            None,
            kotton_wire::remote::KeyFormat::Blinded,
        );
        let other_over_old = PackedObjectStorage::over(sealed_over(old.clone(), CEK), derive_pack_key(&CEK), &old_named);
        let standing = standing_over(&new, &new_named, Some(Arc::clone(&tree)));

        assert!(Arc::ptr_eq(&tree.store.state, &again.store.state), "a second retiring tree over the backing is a second pack store");
        assert!(Arc::ptr_eq(&tree.store.state, &other_over_old.state), "a store over the retiring backing keeps its rules apart from the tree's");
        assert!(!Arc::ptr_eq(&tree.store.state, &standing.state), "the standing tree was handed the retiring tree's state");
        assert!(Arc::ptr_eq(&standing.state, &PackState::of(&new_named, derive_pack_key(&NEW_CEK))), "the standing tree is not its backing's one pack store");
        assert!(!Arc::ptr_eq(&tree.store.state, &PackState::of(&new_named, derive_pack_key(&CEK))), "two backings share a pack store");

        // Each holds for its own backing: what the standing tree commits is
        // its own state's, and the retiring tree's read of its own shelf is
        // unchanged by it.
        open_standing_on(&standing, &tree, |_| {}).await;
        standing.put(Path::new("notes/b.md"), b"after the order").await.unwrap();
        standing.pack_loose().await.unwrap();
        assert_eq!(standing.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"kept before the order");
        assert_eq!(tree.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"kept before the order");
        assert!(matches!(tree.get(Path::new("notes/b.md")).await, Err(ObjectStorageError::NotFound(_))), "a standing write reached the retiring tree");
        assert!(matches!(again.get(Path::new("notes/b.md")).await, Err(ObjectStorageError::NotFound(_))));
    }

    /// **A write reuses no chunk placed only in a retiring pack.** A file
    /// written to the standing tree with the very content of one the
    /// retiring tree holds is sealed again in the standing tree, and a
    /// restore of a kept version whose chunks are in a retiring pack seals
    /// them again under the same digests. Each then reads from a store over
    /// the standing shelf that was given no retiring tree at all.
    #[tokio::test]
    async fn a_write_reuses_no_chunk_placed_only_in_a_retiring_pack() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let old_named = backing_named("a write reuses no retiring chunk: the retiring tree");
        let new_named = backing_named("a write reuses no retiring chunk: the standing tree");
        let photo = noise(300 * 1024, 5);
        a_tree_before_the_order(&old, &old_named, &[("photos/b.jpg", &photo), ("notes/a.md", b"the version before the order")]).await;
        let tree = Arc::new(RetiringTree::over(sealed_over(old.clone(), CEK), derive_pack_key(&CEK), &old_named));
        let standing = standing_over(&new, &new_named, Some(Arc::clone(&tree)));
        let opening = open_standing_on(&standing, &tree, |m| {
            m.files.get_mut("notes/a.md").unwrap().keep_versions = true;
        })
        .await;
        let kept = opening.files["notes/a.md"].content_id();

        standing.put(Path::new("photos/copy.jpg"), &photo).await.unwrap();
        standing.put(Path::new("notes/a.md"), b"the version after").await.unwrap();
        standing.pack_loose().await.unwrap();
        let (_, after) = standing.manifest().await.unwrap().unwrap();
        assert_eq!(
            after.files["photos/copy.jpg"].chunks.iter().map(|r| r.digest.clone()).collect::<Vec<_>>(),
            opening.files["photos/b.jpg"].chunks.iter().map(|r| r.digest.clone()).collect::<Vec<_>>(),
            "the copy is not the same content"
        );
        for r in &after.files["photos/copy.jpg"].chunks {
            assert!(after.reusable(r), "the copy reuses {} in a retiring pack", r.pack_id);
        }
        assert!(after.versions["notes/a.md"].iter().any(|v| v.content_id() == kept), "the version before was not kept");

        standing.restore_version(Path::new("notes/a.md"), &kept).await.unwrap();
        let (_, restored) = standing.manifest().await.unwrap().unwrap();
        assert_eq!(restored.files["notes/a.md"].content_id(), kept, "the restore is not the version it restored");
        for r in &restored.files["notes/a.md"].chunks {
            assert!(restored.reusable(r), "the restore reuses {} in a retiring pack", r.pack_id);
        }

        let standing_alone = standing_over::<SealedOver<MemoryObjectStorage>>(&new, &backing_named("a write reuses no retiring chunk: the standing shelf alone"), None);
        assert_eq!(standing_alone.get(Path::new("photos/copy.jpg")).await.unwrap(), photo);
        assert_eq!(standing_alone.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"the version before the order");
        assert!(standing_alone.get(Path::new("photos/b.jpg")).await.is_err(), "the retiring file read without its tree");
    }

    // ── the opening ─────────────────────────────────────────────────────────

    /// The log key of the standing pair, after the order.
    const NEW_K_LOG: [u8; 32] = [0x3c; 32];

    /// Every object on `shelf`, by key, as its bytes.
    async fn shelf_bytes(shelf: &MemoryObjectStorage) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for key in shelf_keys(shelf).await {
            out.insert(key.clone(), shelf.get(Path::new(&key)).await.unwrap().to_vec());
        }
        out
    }

    /// The person's store before the order, over `old`, keeping history.
    fn store_before_the_order(old: &MemoryObjectStorage, named: &Backing) -> TestStore {
        PackedObjectStorage::over(sealed_over(old.clone(), CEK), derive_pack_key(&CEK), named).with_log("did:kel:zBefore", K_LOG)
    }

    /// The paths of [`a_tree_that_holds_everything`] and what each reads.
    const EVERY_PATH: [&str; 8] = [
        "notes/a.md",
        "photos/b.jpg",
        "notes/kept.md",
        "doc.md",
        "notes/gone.md",
        "notes/back.md",
        "notes/loose.md",
        "notes/never.md",
    ];

    /// A tree before the order that holds one of everything a store holds:
    /// packed files (one large), a file keeping two versions, a retained
    /// conflict, a record segment, a tombstoned file, a file deleted and
    /// written again since, and a loose write not yet packed.
    async fn a_tree_that_holds_everything(old: &MemoryObjectStorage, named: &Backing) {
        let before = store_before_the_order(old, named);
        before.put(Path::new("notes/a.md"), b"kept before the order").await.unwrap();
        before.put(Path::new("photos/b.jpg"), &noise(200 * 1024, 7)).await.unwrap();
        before.put(Path::new("notes/kept.md"), b"the first version").await.unwrap();
        before.put(Path::new("doc.md"), b"base").await.unwrap();
        before.put(Path::new("notes/gone.md"), b"deleted before the order").await.unwrap();
        before.put(Path::new("notes/back.md"), b"the version deleted").await.unwrap();
        before.pack_loose().await.unwrap();
        before.set_keep_versions(Path::new("notes/kept.md"), true).await.unwrap();
        before.put(Path::new("notes/kept.md"), b"the second version").await.unwrap();
        before.pack_loose().await.unwrap();

        // A retained conflict: another device of the person's edits doc.md
        // from the same base.
        let other = device("did:kel:zOther");
        ship_packs(&before, &other).await;
        other.reconcile().await.unwrap();
        other.put(Path::new("doc.md"), b"the other device's edit").await.unwrap();
        other.pack_loose().await.unwrap();
        before.put(Path::new("doc.md"), b"this device's edit").await.unwrap();
        before.pack_loose().await.unwrap();
        ship_packs(&other, &before).await;
        assert_eq!(before.reconcile().await.unwrap().unwrap().conflicts, 1, "the fixture holds no conflict");

        before.append_record_segment(&[b"a row before the order".to_vec()]).await.unwrap();
        before.delete(Path::new("notes/gone.md")).await.unwrap();
        before.delete(Path::new("notes/back.md")).await.unwrap();
        before.put(Path::new("notes/back.md"), b"written again after the delete").await.unwrap();
        before.put(Path::new("notes/loose.md"), b"written, never packed").await.unwrap();
    }

    /// The retiring tree over `old` under the keys before the order, as the
    /// stack builds it, with its log key.
    fn retiring_stack(old: &MemoryObjectStorage, named: &Backing) -> Arc<crate::stack::SealedRetiringTree> {
        crate::stack::build_retiring_tree(old.clone(), named, CEK, derive_path_blind_key(&CEK), Some(K_LOG), kotton_wire::remote::KeyFormat::Blinded)
    }

    /// The standing store over `new` under the standing keys, as the stack
    /// builds it, over the tree of keys 0.
    fn standing_stack(
        new: &MemoryObjectStorage,
        named: &Backing,
        tree: &Arc<crate::stack::SealedRetiringTree>,
    ) -> Arc<crate::stack::SealedStandingStore> {
        let log = kotton_context::LogIdentity { writer_did: "did:kel:zStanding".into(), k_log: NEW_K_LOG };
        crate::stack::build_standing_store(
            new.clone(),
            named,
            NEW_CEK,
            derive_path_blind_key(&NEW_CEK),
            Some(&log),
            kotton_wire::remote::KeyFormat::Blinded,
            &[(0, Arc::clone(tree))],
        )
    }

    type StoppingStanding = StandingStore<BlindedObjectStorage<EncryptedObjectStorage<StoppingStore>>>;

    /// A standing store over a shelf a test can stop partway through a call,
    /// over `tree` for keys 0.
    fn stopping_standing<R: LooseObjectSource + 'static>(tree: &Arc<RetiringTree<R>>, case: &str) -> (Arc<StoppingStanding>, MemoryObjectStorage, Stop) {
        let shelf = StoppingStore::default();
        let (objects, stop) = (shelf.objects.clone(), shelf.stop.clone());
        let store = PackedObjectStorage::over(
            BlindedObjectStorage::new(EncryptedObjectStorage::new(shelf, NEW_CEK), derive_path_blind_key(&NEW_CEK)),
            derive_pack_key(&NEW_CEK),
            &backing_named(case),
        )
        .with_retiring(0, Arc::clone(tree))
        .with_log("did:kel:zStanding", NEW_K_LOG);
        (Arc::new(StandingStore::new(store)), objects, stop)
    }

    /// What a reader of the store is answered: each path's bytes and size,
    /// the listing (path and size), each path's versions and their bytes,
    /// the retained conflicts and their bytes, and the record segments.
    async fn as_the_person_reads<T: SyncableStore>(s: &T) -> Vec<String> {
        let mut out = Vec::new();
        for path in EVERY_PATH {
            out.push(format!("{path}: {:?}", as_read(s, path).await));
            let versions = s.versions(Path::new(path)).await.unwrap();
            for v in &versions {
                let bytes = s.read_version(Path::new(path), &v.content_id).await.unwrap();
                out.push(format!("{path} version {v:?}: {bytes:?}"));
            }
        }
        let mut listing: Vec<(String, u64)> = s.list(Path::new("")).await.unwrap().into_iter().map(|m| (m.key, m.size)).collect();
        listing.sort();
        out.push(format!("listing: {listing:?}"));
        for (path, ids) in s.retained_conflicts().await.unwrap() {
            for id in ids {
                let bytes = s.read_retained(Path::new(&path), &id).await.unwrap();
                out.push(format!("{path} retained {id}: {bytes:?}"));
            }
        }
        out.push(format!("records: {:?}", s.scan_record_segments().await.unwrap()));
        out
    }

    /// Whether `shelf` lists a superblock: a commit.
    async fn holds_a_commit(shelf: &MemoryObjectStorage) -> bool {
        shelf_keys(shelf).await.iter().any(|k| k.starts_with(SUPERBLOCK_PREFIX))
    }

    /// **What is filed after a removal does not open under the keys that
    /// stood before it.** After the opening, a loose write, a packed write, a
    /// streamed write, a record segment and a delete land on the standing
    /// shelf. Not one object on it opens under the keys before the order: no
    /// pack, no superblock, no tombstone set, no loose object, and no history
    /// segment in any pack, the retiring tree's own carried over among them.
    /// Nor does the floor record. Each opens under the standing keys. The
    /// retiring shelf is byte for byte what it was.
    #[tokio::test]
    async fn what_is_filed_after_a_removal_does_not_open_under_the_keys_that_stood_before_it() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (old_named, new_named) = (backing_named("filed after a removal: the retiring tree"), backing_named("filed after a removal: the standing tree"));
        a_tree_that_holds_everything(&old, &old_named).await;
        let retiring_before = shelf_bytes(&old).await;
        let tree = retiring_stack(&old, &old_named);
        let standing = standing_stack(&new, &new_named, &tree);
        assert!(standing.open().await.unwrap(), "the opening did not commit");

        let streamed = noise(300 * 1024, 9);
        standing.put(Path::new("after/loose.md"), b"loose after the order").await.unwrap();
        standing.put(Path::new("after/packed.md"), b"packed after the order").await.unwrap();
        standing.pack_loose().await.unwrap();
        standing.put(Path::new("after/loose.md"), b"loose after the order").await.unwrap();
        let mut sink = standing.begin_stream(Path::new("after/streamed.bin")).await.unwrap().unwrap();
        sink.push(&streamed).await.unwrap();
        sink.commit().await.unwrap();
        drop(sink);
        standing.append_record_segment(&[b"a row after the order".to_vec()]).await.unwrap();
        standing.delete(Path::new("notes/a.md")).await.unwrap();
        assert_eq!(standing.get(Path::new("after/loose.md")).await.unwrap().as_ref(), b"loose after the order");
        assert_eq!(standing.get(Path::new("after/packed.md")).await.unwrap().as_ref(), b"packed after the order");
        assert_eq!(standing.get(Path::new("after/streamed.bin")).await.unwrap(), streamed);
        assert_eq!(standing.scan_record_segments().await.unwrap().len(), 2, "the record segments before and after");

        let (old_pack, new_pack) = (derive_pack_key(&CEK), derive_pack_key(&NEW_CEK));
        let (mut packs, mut segments, mut loose, mut superblocks, mut tombstones, mut floors) = (0, 0, 0, 0, 0, 0);
        for (key, blob) in shelf_bytes(&new).await {
            match kind(&key) {
                ObjectKind::ContentPack | ObjectKind::IndexPack => {
                    packs += 1;
                    assert!(open_pack(&old_pack, &blob).is_err(), "{key} opens under the pack key before the order");
                    let plaintext = open_pack(&new_pack, &blob).unwrap();
                    for (_, framed) in scan_chunks(&plaintext) {
                        if matches!(unframe_chunk(framed), Ok((ChunkKind::HistorySegment, _))) {
                            segments += 1;
                            assert!(Segment::open(&K_LOG, framed).is_err(), "a segment in {key} opens under the log key before the order");
                            Segment::open(&NEW_K_LOG, framed).unwrap();
                        }
                    }
                }
                ObjectKind::Superblock => {
                    superblocks += 1;
                    let reading = MemoryObjectStorage::new();
                    reading.put(Path::new(&key), &blob).await.unwrap();
                    assert!(!matches!(load_current_superblock(&reading, &old_pack).await, Ok(Some(_))), "{key} opens under the pack key before the order");
                    assert!(load_current_superblock(&reading, &new_pack).await.unwrap().is_some());
                }
                _ if key == TOMBSTONES_KEY => {
                    tombstones += 1;
                    assert!(open_local::<Tombstones>(&old_pack, TOMBSTONES_KEY, &blob).is_err(), "the tombstone set opens under the pack key before the order");
                    open_local::<Tombstones>(&new_pack, TOMBSTONES_KEY, &blob).unwrap();
                }
                _ if key == FLOOR_KEY => {
                    floors += 1;
                    assert!(open_local::<FloorRecord>(&old_pack, FLOOR_KEY, &blob).is_err(), "the floor record opens under the pack key before the order");
                    open_local::<FloorRecord>(&new_pack, FLOOR_KEY, &blob).unwrap();
                }
                _ => {
                    loose += 1;
                    let under = |cek| EncryptedObjectStorage::new(new.clone(), cek);
                    assert!(under(CEK).get(Path::new(&key)).await.is_err(), "{key} opens under the content key before the order");
                    under(NEW_CEK).get(Path::new(&key)).await.unwrap();
                }
            }
        }
        assert!(packs >= 3 && segments >= 4 && loose >= 1 && superblocks >= 1 && tombstones == 1 && floors == 1, "{packs} packs, {segments} segments, {loose} loose, {superblocks} superblocks, {tombstones} sets, {floors} floor records");
        let under_old = PackedObjectStorage::new(sealed_over(new.clone(), CEK), old_pack);
        assert!(!matches!(under_old.manifest().await, Ok(Some(_))), "the standing tree opens under the keys before the order");
        assert_eq!(shelf_bytes(&old).await, retiring_before, "the retiring shelf was written");
    }

    /// **What was filed before reads as it did from the moment the keys are
    /// taken.** Bytes, listing, versions, retained conflicts and the log read
    /// the same through the standing store before the opening, while it runs
    /// (held at each of its writes) and after it, as through the retiring
    /// tree. A loose write reads afterwards with the opening's time, so the
    /// listing is compared on path and size.
    #[tokio::test]
    async fn what_was_filed_before_reads_as_it_did_from_the_moment_the_keys_are_taken() {
        let old = MemoryObjectStorage::new();
        let old_named = backing_named("reads as it did: the retiring tree");
        a_tree_that_holds_everything(&old, &old_named).await;
        let tree = retiring_stack(&old, &old_named);
        let as_it_was = as_the_person_reads(&*tree).await;
        assert!(as_it_was.iter().any(|l| l.starts_with("notes/kept.md version")), "the fixture keeps no version");
        assert!(as_it_was.iter().any(|l| l.contains("retained")), "the fixture retains no conflict");

        // Held at each write of the opening in turn: the tombstone set, two
        // loose objects, the index pack, the superblock.
        for write in 0..5 {
            let (standing, shelf, stop) = stopping_standing(&tree, &format!("reads as it did: held at write {write}"));
            assert_eq!(as_the_person_reads(&*standing).await, as_it_was, "before the opening");
            stop.hold_after(write);
            let opening = tokio::spawn({
                let standing = Arc::clone(&standing);
                async move { standing.open().await }
            });
            stop.held().await;
            assert!(!holds_a_commit(&shelf).await, "held at write {write}, the standing shelf holds a commit");
            assert_eq!(as_the_person_reads(&*standing).await, as_it_was, "while the opening is held at write {write}");
            stop.release();
            assert!(opening.await.unwrap().unwrap());
            assert_eq!(as_the_person_reads(&*standing).await, as_it_was, "after the opening held at write {write}");
        }
    }

    /// **A delete after the opening holds over a file only the retiring tree
    /// places**, and holds when the stores are built again, after a packing
    /// pass, and when built again after that.
    #[tokio::test]
    async fn a_delete_after_the_opening_holds_over_a_file_only_the_retiring_tree_places() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (old_named, new_named) = (backing_named("a delete holds: the retiring tree"), backing_named("a delete holds: the standing tree"));
        a_tree_that_holds_everything(&old, &old_named).await;
        let note = Path::new("notes/a.md");
        let gone = |s: &str| format!("{s}: notes/a.md still reads");
        {
            let tree = retiring_stack(&old, &old_named);
            let standing = standing_stack(&new, &new_named, &tree);
            standing.open().await.unwrap();
            let (_, opening) = standing.store.manifest().await.unwrap().unwrap();
            assert!(opening.files[&"notes/a.md".to_string()].chunks.iter().all(|r| opening.retiring.contains_key(&r.pack_id)), "the file is not placed only in the retiring tree");
            standing.delete(note).await.unwrap();
            assert!(matches!(standing.get(note).await, Err(ObjectStorageError::NotFound(_))), "{}", gone("after the delete"));
            assert!(!standing.list(Path::new("")).await.unwrap().iter().any(|m| m.key == "notes/a.md"), "listed after the delete");
        }
        for when in ["built again", "after a packing pass", "built again after the pass"] {
            let tree = retiring_stack(&old, &old_named);
            let standing = standing_stack(&new, &new_named, &tree);
            assert!(!standing.open().await.unwrap(), "{when}: the opening ran again");
            if when == "after a packing pass" {
                standing.pack_loose().await.unwrap();
            }
            assert!(matches!(standing.get(note).await, Err(ObjectStorageError::NotFound(_))), "{}", gone(when));
            assert!(!standing.list(Path::new("")).await.unwrap().iter().any(|m| m.key == "notes/a.md"), "{when}: listed");
            assert_eq!(tree.get(note).await.unwrap().as_ref(), b"kept before the order", "{when}: the retiring tree changed");
        }
    }

    /// **The opening stopped at each write leaves the retiring tree the
    /// store.** Stopped at the tombstone set's write, each loose object's
    /// put, the index pack's write and the superblock's write: the standing
    /// shelf holds no commit, the retiring shelf is byte for byte what it
    /// was, every file reads as the tree reads it, and a write is refused
    /// naming the opening. Asked again, the opening ends with every file
    /// reading.
    #[tokio::test]
    async fn the_opening_stopped_at_each_write_leaves_the_retiring_tree_the_store() {
        let old = MemoryObjectStorage::new();
        let old_named = backing_named("the opening stopped: the retiring tree");
        a_tree_that_holds_everything(&old, &old_named).await;
        let retiring_before = shelf_bytes(&old).await;
        let tree = retiring_stack(&old, &old_named);
        let as_it_was = as_the_person_reads(&*tree).await;

        let mut stopped_at = 0;
        loop {
            let (standing, shelf, stop) = stopping_standing(&tree, &format!("the opening stopped at write {stopped_at}"));
            stop.after(stopped_at);
            if standing.open().await.is_ok() {
                break;
            }
            assert!(!holds_a_commit(&shelf).await, "stopped at write {stopped_at}, the standing shelf holds a commit");
            assert_eq!(shelf_bytes(&old).await, retiring_before, "stopped at write {stopped_at}, the retiring shelf was written");
            assert_eq!(as_the_person_reads(&*standing).await, as_it_was, "stopped at write {stopped_at}");
            for (what, refused) in [
                ("a put", standing.put(Path::new("notes/new.md"), b"during the opening").await),
                ("a delete", standing.delete(Path::new("notes/a.md")).await),
                ("a streamed write", standing.begin_stream(Path::new("notes/new.md")).await.map(|_| ())),
                ("a packing pass", standing.pack_loose().await.map(|_| ())),
            ] {
                match refused {
                    Err(ObjectStorageError::PermissionDenied(m)) => assert!(m.contains(OPENING_REFUSAL), "{what}: {m}"),
                    other => panic!("stopped at write {stopped_at}, {what} was taken: {other:?}"),
                }
            }
            stop.resume();
            assert!(standing.open().await.unwrap(), "asked again after write {stopped_at}, the opening did not commit");
            assert!(holds_a_commit(&shelf).await);
            assert_eq!(as_the_person_reads(&*standing).await, as_it_was, "asked again after write {stopped_at}");
            stopped_at += 1;
        }
        // The tombstone set, two loose objects, one index pack, the floor
        // record, the superblock.
        assert_eq!(stopped_at, 6, "the opening made other writes than the six");
    }

    /// **An opening asked again after the standing tree took a write changes
    /// nothing.** After a put, a put over a path the set tombstones, a delete
    /// of a loose object the opening moved, a delete of a file only the
    /// retiring tree places and a packing pass, the opening is asked of
    /// stores built anew over both backings: it writes nothing, both shelves
    /// are byte for byte what they were, and every path reads as before.
    #[tokio::test]
    async fn an_opening_asked_again_after_the_standing_tree_took_a_write_changes_nothing() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (old_named, new_named) = (backing_named("asked again after a write: the retiring tree"), backing_named("asked again after a write: the standing tree"));
        a_tree_that_holds_everything(&old, &old_named).await;
        let as_it_reads = {
            let tree = retiring_stack(&old, &old_named);
            let standing = standing_stack(&new, &new_named, &tree);
            standing.open().await.unwrap();
            standing.put(Path::new("notes/new.md"), b"after the order").await.unwrap();
            standing.put(Path::new("notes/gone.md"), b"back after the order").await.unwrap();
            standing.delete(Path::new("notes/loose.md")).await.unwrap();
            standing.delete(Path::new("notes/a.md")).await.unwrap();
            standing.pack_loose().await.unwrap();
            let mut reads = as_the_person_reads(&*standing).await;
            reads.push(format!("{:?}", as_read(&*standing, "notes/new.md").await));
            reads
        };
        assert!(as_it_reads.iter().any(|l| l.starts_with("notes/gone.md: (Some(")), "the put over a tombstoned path does not read");
        let (old_then, new_then) = (shelf_bytes(&old).await, shelf_bytes(&new).await);

        let tree = retiring_stack(&old, &old_named);
        let standing = standing_stack(&new, &new_named, &tree);
        let opened = standing.open().await.unwrap();
        assert_eq!(shelf_bytes(&old).await, old_then, "the retiring shelf changed");
        assert_eq!(shelf_bytes(&new).await, new_then, "the standing shelf changed");
        assert!(!opened, "the opening ran again over a standing tree");
        let mut reads = as_the_person_reads(&*standing).await;
        reads.push(format!("{:?}", as_read(&*standing, "notes/new.md").await));
        assert_eq!(reads, as_it_reads);
    }

    /// **An opening begun again carries what the retiring tree holds then.**
    /// A first run stops after the loose objects are on the standing shelf;
    /// one of them then leaves the retiring tree. The opening asked again
    /// carries the tree as it is: that loose object is not in the standing
    /// tree, and the other reads.
    #[tokio::test]
    async fn an_opening_begun_again_carries_what_the_retiring_tree_holds_then() {
        let old = MemoryObjectStorage::new();
        let old_named = backing_named("begun again: the retiring tree");
        let before = store_before_the_order(&old, &old_named);
        before.put(Path::new("notes/stays.md"), b"held when the opening began again").await.unwrap();
        before.put(Path::new("notes/left.md"), b"held when the opening first ran").await.unwrap();
        let tree = retiring_stack(&old, &old_named);
        let (standing, shelf, stop) = stopping_standing(&tree, "begun again: the standing tree");

        // The tombstone set and both loose objects, then the stop.
        stop.after(3);
        assert!(standing.open().await.is_err());
        let left_behind = standing.store.inner.list_loose().await.unwrap();
        assert_eq!(left_behind.len(), 2, "the first run did not leave both loose objects");
        assert!(!holds_a_commit(&shelf).await);

        before.delete(Path::new("notes/left.md")).await.unwrap();
        stop.resume();
        assert!(standing.open().await.unwrap());
        assert!(matches!(standing.get(Path::new("notes/left.md")).await, Err(ObjectStorageError::NotFound(_))), "what the tree no longer holds is in the standing tree");
        let loose: Vec<String> = standing.store.inner.list_loose().await.unwrap().into_iter().map(|e| e.path).collect();
        assert_eq!(loose, vec!["notes/stays.md".to_string()]);
        assert_eq!(standing.get(Path::new("notes/stays.md")).await.unwrap().as_ref(), b"held when the opening began again");
    }

    /// **A deletion carried by the opening keeps its time.** The tree's set
    /// holds a deletion made at another time than the opening, and after the
    /// file it deleted. After the opening and the standing tree's next packing
    /// pass, the log records the delete at that time, not at the opening's.
    #[tokio::test]
    async fn a_deletion_carried_by_the_opening_keeps_its_time() {
        let deleted_at = now_secs().unwrap() + 1_000;
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (old_named, new_named) = (backing_named("a carried deletion: the retiring tree"), backing_named("a carried deletion: the standing tree"));
        let before = store_before_the_order(&old, &old_named);
        before.put(Path::new("notes/gone.md"), b"deleted before the order").await.unwrap();
        before.put(Path::new("notes/a.md"), b"kept").await.unwrap();
        before.pack_loose().await.unwrap();
        let mut set = Tombstones::default();
        set.deleted.insert("notes/gone.md".into(), PendingDelete { at: deleted_at, count: 0 });
        before.loose.carry_pending(set).await.unwrap();

        let tree = retiring_stack(&old, &old_named);
        let standing = standing_stack(&new, &new_named, &tree);
        standing.open().await.unwrap();
        assert!(matches!(standing.get(Path::new("notes/gone.md")).await, Err(ObjectStorageError::NotFound(_))));
        standing.pack_loose().await.unwrap();

        let (_, manifest) = standing.store.manifest().await.unwrap().unwrap();
        let mut deletes = Vec::new();
        for r in &manifest.log {
            let segment = Segment::from_chunk(&NEW_K_LOG, &standing.store.read_framed_chunk(r).await.unwrap()).unwrap();
            for entry in segment.entries {
                if let HistoryEntry::ObjectDelete { path, at, .. } = entry {
                    deletes.push((path, at));
                }
            }
        }
        assert_eq!(deletes, vec![("notes/gone.md".to_string(), deleted_at)], "the deletion's time was not kept");
    }

    /// **An opening over a tree whose segments it cannot open refuses and
    /// writes nothing**: a tree built without its log key, and one built
    /// with another key.
    #[tokio::test]
    async fn an_opening_over_a_tree_whose_segments_it_cannot_open_refuses_and_writes_nothing() {
        let old = MemoryObjectStorage::new();
        let old_named = backing_named("segments it cannot open: the retiring tree");
        a_tree_that_holds_everything(&old, &old_named).await;
        let retiring_before = shelf_bytes(&old).await;
        for (what, k_log) in [("no log key", None), ("another log key", Some([0x77; 32]))] {
            let tree = crate::stack::build_retiring_tree(old.clone(), &old_named, CEK, derive_path_blind_key(&CEK), k_log, kotton_wire::remote::KeyFormat::Blinded);
            let new = MemoryObjectStorage::new();
            let standing = standing_stack(&new, &backing_named(&format!("segments it cannot open: {what}")), &tree);
            match standing.open().await {
                Err(ObjectStorageError::BackendError(m)) => assert!(m.contains("cannot open the retiring tree's history"), "{what}: {m}"),
                other => panic!("{what}: the opening was not refused: {other:?}"),
            }
            assert!(shelf_keys(&new).await.is_empty(), "{what}: the opening wrote to the standing shelf");
            assert_eq!(shelf_bytes(&old).await, retiring_before, "{what}: the retiring shelf was written");
            assert_eq!(standing.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"kept before the order", "{what}: the tree is not the store");
        }
    }

    /// **Scan recovery resolves a retiring placement through the tree it
    /// was given**, and adopts no manifest that places a pack in a tree it
    /// was not given. The standing shelf loses its superblocks; a store over
    /// it not given the tree finds the manifest and adopts none of it; one
    /// given the tree adopts it, and every file reads.
    #[tokio::test]
    async fn scan_recovery_resolves_a_retiring_placement_through_the_tree_it_was_given() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (old_named, new_named) = (backing_named("scan recovery: the retiring tree"), backing_named("scan recovery: the standing tree"));
        a_tree_before_the_order(&old, &old_named, &[("notes/a.md", b"kept before the order"), ("photos/b.jpg", &noise(100 * 1024, 4))]).await;
        let tree = Arc::new(RetiringTree::over(sealed_over(old.clone(), CEK), derive_pack_key(&CEK), &old_named));
        {
            let standing = StandingStore::new(standing_over(&new, &new_named, Some(Arc::clone(&tree))));
            standing.open().await.unwrap();
        }
        for key in shelf_keys(&new).await {
            if key.starts_with(SUPERBLOCK_PREFIX) {
                new.delete(Path::new(&key)).await.unwrap();
            }
        }

        let not_given = standing_over::<SealedOver<MemoryObjectStorage>>(&new, &backing_named("scan recovery: a store not given the tree"), None);
        let found = not_given.recover_by_scan().await.unwrap().unwrap();
        assert!(found.manifests_found >= 1, "the opening manifest was not found");
        assert_eq!((found.generation, found.files_recovered), (0, 0), "a manifest placing a pack in a tree not given was adopted");
        assert!(!holds_a_commit(&new).await);

        let given = standing_over(&new, &backing_named("scan recovery: a store given the tree"), Some(Arc::clone(&tree)));
        let recovered = given.recover_by_scan().await.unwrap().unwrap();
        assert_eq!(recovered.files_recovered, 2, "the opening manifest was not adopted");
        assert!(holds_a_commit(&new).await);
        assert_eq!(given.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"kept before the order");
        assert_eq!(given.get(Path::new("photos/b.jpg")).await.unwrap(), noise(100 * 1024, 4));
    }

    /// **The stack builds a standing store over each retiring tree it is
    /// given**, one pack store per backing. Given trees of keys 0 and 1, the
    /// store reads a pack placed in either through that tree, opens from
    /// the tree of the highest generation, and keeps its rules with its own
    /// backing's, as each tree keeps its own.
    #[tokio::test]
    async fn the_stack_builds_a_standing_store_over_each_retiring_tree_it_is_given() {
        const FIRST_CEK: [u8; 32] = [0x55; 32];
        let (first, old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let first_named = backing_named("the stack builds a standing store: the tree of keys 0");
        let (old_named, new_named) = (backing_named("the stack builds a standing store: the tree of keys 1"), backing_named("the stack builds a standing store: the standing tree"));
        {
            let earliest = PackedObjectStorage::over(sealed_over(first.clone(), FIRST_CEK), derive_pack_key(&FIRST_CEK), &first_named);
            earliest.put(Path::new("notes/first.md"), b"under keys 0").await.unwrap();
            earliest.pack_loose().await.unwrap();
        }
        a_tree_before_the_order(&old, &old_named, &[("notes/a.md", b"under keys 1")]).await;
        let keys_0 = crate::stack::build_retiring_tree(first.clone(), &first_named, FIRST_CEK, derive_path_blind_key(&FIRST_CEK), None, kotton_wire::remote::KeyFormat::Blinded);
        let keys_1 = crate::stack::build_retiring_tree(old.clone(), &old_named, CEK, derive_path_blind_key(&CEK), None, kotton_wire::remote::KeyFormat::Blinded);
        let standing = crate::stack::build_standing_store(
            new.clone(),
            &new_named,
            NEW_CEK,
            derive_path_blind_key(&NEW_CEK),
            None,
            kotton_wire::remote::KeyFormat::Blinded,
            &[(0, Arc::clone(&keys_0)), (1, Arc::clone(&keys_1))],
        );
        assert_eq!(standing.store.retiring.keys().copied().collect::<Vec<_>>(), vec![0, 1], "a tree it was given is not beneath it");
        assert!(Arc::ptr_eq(&standing.store.state, &PackState::of(&new_named, derive_pack_key(&NEW_CEK))), "the standing store is not its backing's one pack store");
        assert!(Arc::ptr_eq(&keys_0.store.state, &PackState::of(&first_named, derive_pack_key(&FIRST_CEK))));
        assert!(Arc::ptr_eq(&keys_1.store.state, &PackState::of(&old_named, derive_pack_key(&CEK))));
        assert!(!Arc::ptr_eq(&standing.store.state, &keys_1.store.state) && !Arc::ptr_eq(&keys_0.store.state, &keys_1.store.state), "two backings share a pack store");

        // Before the opening the tree of keys 1 is the store; after it, the
        // standing tree is, its packs placed in that tree.
        assert_eq!(standing.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"under keys 1");
        assert!(standing.open().await.unwrap());
        let (_, opening) = standing.store.manifest().await.unwrap().unwrap();
        assert!(opening.retiring.values().all(|generation| *generation == 1) && !opening.retiring.is_empty(), "{:?}", opening.retiring);
        assert_eq!(standing.get(Path::new("notes/a.md")).await.unwrap().as_ref(), b"under keys 1");
        assert!(matches!(standing.get(Path::new("notes/first.md")).await, Err(ObjectStorageError::NotFound(_))), "the opening carried the tree of keys 0");

        // A pack a manifest places in the tree of keys 0 is read through it.
        let (_, earliest) = keys_0.store.manifest().await.unwrap().unwrap();
        let mut placed = (*earliest).clone();
        let pack = placed.files["notes/first.md"].chunks[0].pack_id.clone();
        placed.retiring.insert(pack.clone(), 0);
        let plaintext = standing.store.open_placed(&placed, &pack).await.unwrap();
        let r = &placed.files["notes/first.md"].chunks[0];
        framed_from_plaintext(&plaintext, r).unwrap();
        assert!(!shelf_keys(&new).await.contains(pack.as_str()), "the pack was read from the standing shelf");
    }

    // ── the gate over what is loose ─────────────────────────────────────────

    const REWRITTEN: &str = "notes/rewritten.md";
    const GONE: &str = "notes/gone.md";
    /// Under the person's files, whose deletes are kept.
    const TRASHED: &str = "files/trashed.md";

    /// What rests loose in `backing`, and the set of pending deletes, as they
    /// rest.
    async fn loose_side(backing: &MemoryObjectStorage) -> BTreeMap<String, Vec<u8>> {
        let mut held = at_rest(backing).await;
        held.retain(|key, _| kind(key) == ObjectKind::File || key == TOMBSTONES_KEY);
        held
    }

    async fn put_at_rest(backing: &MemoryObjectStorage, objects: &BTreeMap<String, Vec<u8>>) {
        for (key, bytes) in objects {
            backing.put(Path::new(key), bytes).await.unwrap();
        }
    }

    /// A shelf holding what `backing` does, and `back` over it.
    async fn a_copy_with(backing: &MemoryObjectStorage, back: &BTreeMap<String, Vec<u8>>) -> MemoryObjectStorage {
        let copy = MemoryObjectStorage::new();
        put_at_rest(&copy, &at_rest(backing).await).await;
        put_at_rest(&copy, back).await;
        copy
    }

    /// The store over `backing`, keeping history, as a start opens it.
    fn opened(backing: &MemoryObjectStorage) -> TestStore {
        store_over(backing.clone()).with_log(WRITER, K_LOG)
    }

    /// A shelf after two passes and a commit, and what was loose on it before
    /// the first: a file written over since that keeps its versions, one
    /// deleted, and one moved to the trash. Nothing is loose on the shelf.
    async fn packed_since() -> (MemoryObjectStorage, BTreeMap<String, Vec<u8>>) {
        let backing = MemoryObjectStorage::new();
        let s = opened(&backing);
        for key in [REWRITTEN, GONE, TRASHED] {
            s.put(Path::new(key), b"first").await.unwrap();
        }
        let loose = loose_side(&backing).await;
        assert_eq!(loose.len(), 3);
        s.pack_loose().await.unwrap();
        s.set_keep_versions(Path::new(REWRITTEN), true).await.unwrap();
        s.put(Path::new(REWRITTEN), b"second one").await.unwrap();
        s.delete(Path::new(GONE)).await.unwrap();
        s.pack_loose().await.unwrap();
        s.delete_kept(&[Path::new(TRASHED)]).await.unwrap();
        assert_eq!(s.deleted().await.unwrap().len(), 1, "the premise: what is deleted is kept");
        assert!(loose_side(&backing).await.is_empty());
        (backing, loose)
    }

    /// Every read the gate stands behind. Those from `set_keep_versions` on
    /// change the store too, and their answer ends with what it then reads.
    const EVERY_READ: [&str; 17] = [
        "get",
        "get_range",
        "metadata",
        "list",
        "list_page",
        "content_id",
        "versions",
        "read_version",
        "logged",
        "deleted",
        "set_keep_versions",
        "restore_version",
        "delete",
        "put_new",
        "a stream where nothing is",
        "a packing pass",
        "the opening",
    ];

    /// What `read` answers of the three files on `s`, over `backing`.
    async fn answer(s: &TestStore, backing: &MemoryObjectStorage, read: &str) -> String {
        let paths = [REWRITTEN, GONE, TRASHED].map(Path::new);
        let first = content_id_of(b"first");
        let mut said = Vec::new();
        let mut say = |what: String| said.push(what);
        match read {
            "list" => say(format!("{:?}", s.list(Path::new("")).await)),
            "list_page" => say(format!("{:?}", s.list_page(Path::new("notes"), None, 10).await)),
            "deleted" => say(format!("{:?}", s.deleted().await.unwrap().into_iter().map(|d| d.path).collect::<Vec<_>>())),
            "a packing pass" => say(format!("{}", s.pack_loose().await.unwrap().unwrap().files_packed)),
            "the opening" => {
                let old_named = backing_named("what came back: the retiring tree");
                let new_named = backing_named("what came back: the standing tree");
                let standing = standing_stack(&MemoryObjectStorage::new(), &new_named, &retiring_stack(backing, &old_named));
                standing.open().await.unwrap();
                for path in [REWRITTEN, GONE, TRASHED] {
                    say(format!("{:?}", as_read(&*standing, path).await));
                }
            }
            _ => {
                for path in paths {
                    say(match read {
                        "get" => format!("{:?}", s.get(path).await),
                        "get_range" => format!("{:?}", s.get_range(path, 1, 4).await),
                        "metadata" => format!("{:?}", s.metadata(path).await),
                        "content_id" => format!("{:?}", s.content_id(path).await),
                        "versions" => format!("{:?}", s.versions(path).await),
                        "read_version" => format!("{:?}", s.read_version(path, &first).await),
                        "logged" => format!("{:?}", s.logged(path).await),
                        "set_keep_versions" => format!("{:?}", s.set_keep_versions(path, true).await),
                        "restore_version" => format!("{:?}", s.restore_version(path, &first).await),
                        "delete" => format!("{:?}", s.delete(path).await),
                        "put_new" => format!("{:?}", s.put_new(path, b"new").await),
                        "a stream where nothing is" => {
                            let mut sink = s.begin_stream(path).await.unwrap().unwrap();
                            sink.push(b"new").await.unwrap();
                            format!("{:?}", sink.commit_new().await)
                        }
                        other => panic!("no such read: {other}"),
                    });
                }
            }
        }
        if EVERY_READ.iter().position(|r| *r == read) >= EVERY_READ.iter().position(|r| *r == "set_keep_versions") {
            for path in [REWRITTEN, GONE, TRASHED] {
                say(format!("{:?}", as_read(s, path).await));
            }
        }
        said.join("; ")
    }

    /// **A loose object that returns after its pass is not read**, by any read
    /// the gate stands behind ([`EVERY_READ`]): each answers as it does where
    /// none came back, of a store in use when they do and of one opened after.
    #[tokio::test]
    async fn a_loose_object_that_returns_after_its_pass_is_not_read() {
        let (backing, back) = packed_since().await;
        let nothing = BTreeMap::new();
        let mut reads = Vec::new();
        for read in EVERY_READ {
            let as_it_was = a_copy_with(&backing, &nothing).await;
            let expect = answer(&opened(&as_it_was), &as_it_was, read).await;

            let shelf = a_copy_with(&backing, &back).await;
            if answer(&opened(&shelf), &shelf, read).await != expect {
                reads.push(format!("{read}, of a store opened after"));
            }
            let shelf = a_copy_with(&backing, &nothing).await;
            let in_use = opened(&shelf);
            in_use.list(Path::new("")).await.unwrap();
            put_at_rest(&shelf, &back).await;
            if answer(&in_use, &shelf, read).await != expect {
                reads.push(format!("{read}, of a store in use"));
            }
        }
        assert!(reads.is_empty(), "read what a pass has packed: {reads:#?}");
    }

    /// **What a ranged read opens whole is answered with nothing opened**: the
    /// size of what is loose at the path, below its floor or not, since the
    /// read opens either.
    #[tokio::test]
    async fn what_a_read_opens_whole_is_answered_with_nothing_opened() {
        let (backing, back) = packed_since().await;
        put_at_rest(&backing, &back).await;
        opened(&backing).put(Path::new("notes/new.md"), b"new").await.unwrap();
        let stop = Stop::default();
        let s = stopping_over(StoppingStore { objects: backing, stop: stop.clone() });
        stop.hold_read_after(0);
        for (key, size) in [(REWRITTEN, Some(5)), ("notes/new.md", Some(3)), ("notes/none.md", None)] {
            tokio::select! {
                biased;
                () = stop.held() => panic!("{key}: an object was read"),
                said = s.opened_whole(Path::new(key)) => assert_eq!(said.unwrap(), size, "{key}"),
            }
        }
    }

    /// **A pass does not pack a loose object below its floor**: beside one
    /// that is above it, it packs that one alone, names the other to nothing,
    /// and leaves it where it was.
    #[tokio::test]
    async fn a_pass_does_not_pack_a_loose_object_below_its_floor() {
        let (backing, back) = packed_since().await;
        put_at_rest(&backing, &back).await;
        let s = opened(&backing);
        let before = s.manifest().await.unwrap().unwrap().1;
        s.put(Path::new("notes/new.md"), b"new").await.unwrap();

        let pass = s.pack_loose().await.unwrap().unwrap();
        assert_eq!((pass.files_packed, pass.loose_deleted, pass.loose_superseded), (1, 1, 3));
        let mut after = (*s.manifest().await.unwrap().unwrap().1).clone();
        assert!(after.files.remove("notes/new.md").is_some());
        assert_eq!(after.files, before.files);
        assert_eq!(after.deleted, before.deleted);
        assert_eq!(loose_side(&backing).await, back, "what is below its floor was not left as it was");
    }

    /// **An object below its floor is left, counted, and replaced by the next
    /// write**: each pass counts it, the log names it once, and what is
    /// written at its path is read, packed and taken off the shelf as any
    /// other.
    #[tokio::test]
    async fn an_object_below_its_floor_is_left_counted_and_replaced_by_the_next_write() {
        let (backing, back) = packed_since().await;
        put_at_rest(&backing, &back).await;
        let s = opened(&backing);
        for _ in 0..2 {
            let pass = s.pack_loose().await.unwrap().unwrap();
            assert_eq!((pass.files_packed, pass.loose_superseded), (0, 3));
            assert_eq!(loose_side(&backing).await, back);
        }
        assert_eq!(s.state.superseded.lock().unwrap().len(), 3);

        for key in [REWRITTEN, GONE, TRASHED] {
            s.put(Path::new(key), b"the next write").await.unwrap();
            assert_eq!(s.get(Path::new(key)).await.unwrap().as_ref(), b"the next write");
            assert_eq!(opened(&backing).get(Path::new(key)).await.unwrap().as_ref(), b"the next write");
        }
        let pass = s.pack_loose().await.unwrap().unwrap();
        assert_eq!((pass.files_packed, pass.loose_deleted, pass.loose_superseded), (3, 3, 0));
        assert!(loose_side(&backing).await.is_empty());
        assert_eq!(opened(&backing).get(Path::new(GONE)).await.unwrap().as_ref(), b"the next write");
    }

    /// **A loose object that returns under a streamed write is not read**, nor
    /// is a pending delete that does: the path's floor went past both when the
    /// stream committed, before any pass raised the floor for the rest. A
    /// file beside it that is still loose reads as it did.
    #[tokio::test]
    async fn a_loose_object_that_returns_under_a_streamed_write_is_not_read() {
        let backing = MemoryObjectStorage::new();
        let s = opened(&backing);
        s.put(Path::new(GONE), b"first").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new(REWRITTEN), b"first").await.unwrap();
        s.put(Path::new("notes/beside.md"), b"beside").await.unwrap();
        s.delete(Path::new(GONE)).await.unwrap();
        let back = loose_side(&backing).await;
        assert_eq!(back.len(), 3, "two loose files and the set");
        for key in [REWRITTEN, GONE] {
            let mut sink = s.begin_stream(Path::new(key)).await.unwrap().unwrap();
            sink.push(b"streamed").await.unwrap();
            sink.commit().await.unwrap();
        }
        assert_eq!(loose_side(&backing).await.len(), 1);

        put_at_rest(&backing, &back).await;
        for when in ["when they return", "after the next pass"] {
            for s in [&s, &opened(&backing)] {
                for key in [REWRITTEN, GONE] {
                    assert_eq!(s.get(Path::new(key)).await.unwrap().as_ref(), b"streamed", "{key}, {when}");
                }
                assert_eq!(s.get(Path::new("notes/beside.md")).await.unwrap().as_ref(), b"beside", "{when}");
            }
            s.pack_loose().await.unwrap();
        }
    }

    /// **A path a stream took from a pass, and then let go, keeps what was
    /// loose there**: the pass committed around it, so the floor it left does
    /// not go past it, and the next pass packs it.
    #[tokio::test]
    async fn a_file_a_pass_left_to_a_stream_that_failed_is_still_read() {
        let backing = StoppingStore::default();
        let (objects, stop) = (backing.objects.clone(), backing.stop.clone());
        let s = stopping_over(backing);
        s.put(Path::new(REWRITTEN), b"loose").await.unwrap();
        s.put(Path::new("notes/beside.md"), b"beside").await.unwrap();
        // At the save of the count, its paths listed.
        stop.hold_after(0);
        let (pass, claim) = tokio::join!(s.pack_loose(), async {
            stop.held().await;
            let claim = StreamClaim::take(Arc::clone(&s.packing), REWRITTEN.to_owned());
            stop.release();
            claim
        });
        assert_eq!(pass.unwrap().unwrap().files_packed, 1, "the pass packed the path the stream had");
        drop(claim);
        for s in [&s, &stopping_over(StoppingStore { objects: objects.clone(), stop: stop.clone() })] {
            assert_eq!(s.get(Path::new(REWRITTEN)).await.unwrap().as_ref(), b"loose");
        }
        assert_eq!(s.pack_loose().await.unwrap().unwrap().files_packed, 1);
        assert_eq!(s.get(Path::new(REWRITTEN)).await.unwrap().as_ref(), b"loose");
        assert!(s.loose.record().await.unwrap().was.paths.is_empty(), "the path kept a floor of its own");
    }

    /// **A write that lands while a pass runs is read after it and after a
    /// restart**, wherever the pass then stops: a put over what the pass is
    /// packing, a put where nothing was, a delete of a file it is packing, one
    /// of a file packed before, and one made again of a file whose delete it
    /// is applying.
    #[tokio::test]
    async fn a_write_that_lands_while_a_pass_runs_is_read_after_it_and_after_a_restart() {
        let mut stopped = 0;
        for writes in 0.. {
            let backing = StoppingStore::default();
            let (objects, stop) = (backing.objects.clone(), backing.stop.clone());
            let restarted = || stopping_over(StoppingStore { objects: objects.clone(), stop: Stop::default() });
            let s = stopping_over(backing);
            for key in ["over.md", "packed.md", "twice.md", "applied.md"] {
                s.put(Path::new(key), b"packed").await.unwrap();
            }
            s.pack_loose().await.unwrap();
            s.delete(Path::new("applied.md")).await.unwrap();
            s.put(Path::new("over.md"), b"loose").await.unwrap();
            s.put(Path::new("dropped.md"), b"loose").await.unwrap();
            s.delete(Path::new("twice.md")).await.unwrap();
            s.put(Path::new("twice.md"), b"loose").await.unwrap();

            // Past the save of the count, at the first pack.
            stop.hold_after(1);
            let (ran, ()) = tokio::join!(s.pack_loose(), async {
                stop.held().await;
                s.put(Path::new("over.md"), b"while it ran").await.unwrap();
                s.put(Path::new("new.md"), b"while it ran").await.unwrap();
                for key in ["dropped.md", "packed.md", "twice.md"] {
                    s.delete(Path::new(key)).await.unwrap();
                }
                stop.after(writes);
                stop.release();
            });
            stop.resume();
            let owed: [(&str, Option<&[u8]>); 6] = [
                ("over.md", Some(b"while it ran")),
                ("new.md", Some(b"while it ran")),
                ("dropped.md", None),
                ("packed.md", None),
                ("twice.md", None),
                ("applied.md", None),
            ];
            let after = restarted();
            reads_as(&s, &owed, &format!("after a pass stopped after {writes} writes")).await;
            reads_as(&after, &owed, &format!("after a restart, {writes} writes")).await;
            after.pack_loose().await.unwrap();
            reads_as(&after, &owed, &format!("after the next pass, {writes} writes")).await;
            reads_as(&restarted(), &owed, &format!("after it and a restart, {writes} writes")).await;
            if ran.is_ok() {
                break;
            }
            stopped += 1;
        }
        // Its two packs, the superblock, the floor and the set.
        assert!(stopped >= 5, "the pass was stopped at only {stopped} points");
    }

    /// **A set of pending deletes that returns after its pass hides nothing**:
    /// a file written again since its delete, and packed, reads; and a delete
    /// made since still holds beside it.
    #[tokio::test]
    async fn a_set_of_pending_deletes_that_returns_after_its_pass_hides_nothing() {
        let backing = MemoryObjectStorage::new();
        let s = opened(&backing);
        for key in [REWRITTEN, GONE] {
            s.put(Path::new(key), b"first").await.unwrap();
        }
        s.pack_loose().await.unwrap();
        s.delete(Path::new(REWRITTEN)).await.unwrap();
        let back = loose_side(&backing).await;
        assert_eq!(back.len(), 1, "the set");
        s.pack_loose().await.unwrap();
        s.put(Path::new(REWRITTEN), b"written again").await.unwrap();
        s.pack_loose().await.unwrap();

        put_at_rest(&backing, &back).await;
        let s = opened(&backing);
        assert_eq!(s.get(Path::new(REWRITTEN)).await.unwrap().as_ref(), b"written again");
        assert_eq!(s.list(Path::new("notes")).await.unwrap().len(), 2);
        s.delete(Path::new(GONE)).await.unwrap();
        for s in [&s, &opened(&backing)] {
            assert_eq!(s.get(Path::new(REWRITTEN)).await.unwrap().as_ref(), b"written again");
            assert!(matches!(s.get(Path::new(GONE)).await, Err(ObjectStorageError::NotFound(_))));
            s.pack_loose().await.unwrap();
        }
        assert!(loose_side(&backing).await.is_empty(), "the next pass left the set");
    }

    /// **The opening carries what is loose at the standing tree's own count**,
    /// where the retiring tree's is past it: a loose object and a pending
    /// delete each take the standing tree's, and the standing tree's own
    /// passes order them from there.
    #[tokio::test]
    async fn the_opening_carries_what_is_loose_at_the_standing_trees_own_count() {
        let (old, new) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        let (old_named, new_named) = (backing_named("its own count: the retiring tree"), backing_named("its own count: the standing tree"));
        let before = store_before_the_order(&old, &old_named);
        for key in [REWRITTEN, GONE, TRASHED] {
            before.put(Path::new(key), b"first").await.unwrap();
            before.pack_loose().await.unwrap();
        }
        before.put(Path::new(REWRITTEN), b"loose").await.unwrap();
        before.delete(Path::new(GONE)).await.unwrap();
        assert_eq!(before.inner.loose_at(Path::new(REWRITTEN)).await.unwrap().0, 3);

        let standing = standing_stack(&new, &new_named, &retiring_stack(&old, &old_named));
        standing.open().await.unwrap();
        let count = standing.store.loose.record().await.unwrap().count;
        assert_eq!(count, 0);
        assert_eq!(standing.store.inner.loose_at(Path::new(REWRITTEN)).await.unwrap().0, count);
        assert_eq!(standing.store.loose.set().await.unwrap().deleted[GONE].count, count);

        let back = loose_side(&new).await;
        assert_eq!(back.len(), 2, "the loose object and the set");
        standing.pack_loose().await.unwrap();
        standing.put(Path::new(REWRITTEN), b"written since").await.unwrap();
        standing.put(Path::new(GONE), b"written since").await.unwrap();
        standing.pack_loose().await.unwrap();
        put_at_rest(&new, &back).await;
        for key in [REWRITTEN, GONE] {
            assert_eq!(standing.get(Path::new(key)).await.unwrap().as_ref(), b"written since", "{key}");
        }
    }

    /// **A floor record that cannot be opened reads as none, and nothing is
    /// lost**: the store reads, lists, puts, deletes, streams and commits as
    /// one whose shelf holds no record does, and an edit of a packed file that
    /// was not yet packed is what it reads. Opening it changes nothing on the
    /// shelf, the log says so once, and the next commit saves the record whole.
    #[tokio::test]
    async fn a_floor_record_that_cannot_be_opened_reads_as_none_and_nothing_is_lost() {
        let (packed, _) = packed_since().await;
        let s = opened(&packed);
        for key in [GONE, "notes/deleted.md"] {
            s.put(Path::new(key), b"first").await.unwrap();
        }
        s.pack_loose().await.unwrap();
        s.put(Path::new(REWRITTEN), b"edited since").await.unwrap();
        s.put(Path::new("notes/loose.md"), b"loose").await.unwrap();
        s.delete(Path::new(GONE)).await.unwrap();
        let set = packed.get(Path::new(TOMBSTONES_KEY)).await.unwrap().to_vec();

        for (what, record) in [
            ("none", None),
            ("too short", Some(b"short".to_vec())),
            ("no seal", Some(b"not a record at all".to_vec())),
            ("another name's seal", Some(set)),
        ] {
            let backing = a_copy_with(&packed, &BTreeMap::new()).await;
            match &record {
                Some(record) => backing.put(Path::new(FLOOR_KEY), record).await.unwrap(),
                None => backing.delete(Path::new(FLOOR_KEY)).await.unwrap(),
            }
            let before = at_rest(&backing).await;
            let warns = WarnCapture::open();
            let s = opened(&backing);
            let mut owed: Vec<(&str, Option<&[u8]>)> = vec![
                (REWRITTEN, Some(b"edited since")),
                ("notes/loose.md", Some(b"loose")),
                ("notes/deleted.md", Some(b"first")),
                (GONE, None),
            ];
            reads_as(&s, &owed, &format!("{what}, as it opens")).await;
            assert!(at_rest(&backing).await == before, "reading changed the shelf, {what}");

            s.put(Path::new("notes/loose.md"), b"written after").await.unwrap();
            s.delete(Path::new("notes/deleted.md")).await.unwrap();
            owed[1].1 = Some(b"written after");
            owed[2].1 = None;
            reads_as(&s, &owed, &format!("{what}, after a put and a delete")).await;
            let said = warns.lines().iter().filter(|line| line.contains("cannot be opened")).count();
            assert_eq!(said, usize::from(record.is_some()), "{what}: {:#?}", warns.lines());
            reads_as(&opened(&backing), &owed, &format!("{what}, after a start")).await;

            let mut sink = s.begin_stream(Path::new("notes/streamed.md")).await.unwrap().unwrap();
            sink.push(b"streamed").await.unwrap();
            sink.commit().await.unwrap();
            owed.push(("notes/streamed.md", Some(b"streamed")));
            let whole = |blob: Bytes| open_local::<FloorRecord>(&s.k_pack, FLOOR_KEY, &blob).unwrap();
            let saved = whole(backing.get(Path::new(FLOOR_KEY)).await.unwrap());
            assert_eq!(saved.generation, s.manifest().await.unwrap().unwrap().0, "{what}");
            reads_as(&s, &owed, &format!("{what}, after a commit")).await;

            assert_eq!(s.pack_loose().await.unwrap().unwrap().files_packed, 2, "{what}");
            for s in [&s, &opened(&backing)] {
                reads_as(s, &owed, &format!("{what}, after a pass")).await;
            }
            assert!(whole(backing.get(Path::new(FLOOR_KEY)).await.unwrap()).was.all > 0, "the pass left no floor, {what}");
        }
    }

    /// **A pass without a floor keeps the version it displaces**: where the
    /// floor record cannot be opened and an older loose object is back on the
    /// shelf, the pass packs it and the newer version stays a version of the
    /// file, through a commit and a restart before the pass, and a compaction
    /// after it. The next pass is an ordinary one, and keeps none.
    #[tokio::test]
    async fn a_pass_without_a_floor_keeps_the_version_it_displaces() {
        for restarted in [false, true] {
            let backing = MemoryObjectStorage::new();
            let s = opened(&backing);
            let (file, other) = (Path::new("notes/file.md"), Path::new("notes/other.md"));
            s.put(file, b"older").await.unwrap();
            let back = loose_side(&backing).await;
            s.put(other, b"first").await.unwrap();
            s.pack_loose().await.unwrap();
            let mut sink = s.begin_stream(file).await.unwrap().unwrap();
            sink.push(b"newer").await.unwrap();
            sink.commit().await.unwrap();

            put_at_rest(&backing, &back).await;
            backing.put(Path::new(FLOOR_KEY), b"not a record at all").await.unwrap();
            let mut s = opened(&backing);
            if restarted {
                s.append_record_segment(&[b"a row".to_vec()]).await.unwrap();
                s = opened(&backing);
            }
            assert_eq!(s.pack_loose().await.unwrap().unwrap().files_packed, 1);
            assert_eq!(s.get(file).await.unwrap().as_ref(), b"older");
            let newer = content_id_of(b"newer");
            assert_eq!(s.read_version(file, &newer).await.unwrap().as_ref(), b"newer", "restarted: {restarted}");
            assert_eq!(s.versions(file).await.unwrap().len(), 1);

            s.put(other, b"second").await.unwrap();
            s.pack_loose().await.unwrap();
            assert!(!s.keeps_versions(other).await.unwrap(), "an ordinary pass turned the switch on");
            assert!(s.versions(other).await.unwrap().is_empty());
            assert!(!s.loose.record().await.unwrap().unopened);
            s.compact().await.unwrap();
            assert_eq!(opened(&backing).read_version(file, &newer).await.unwrap().as_ref(), b"newer");
        }
    }

    /// **A packed file no pending delete names reads while the floor record is
    /// refused**, its shelf failing to read it: in whole, in part and by its
    /// size, beside a pending delete of another. What does ask the record is
    /// refused, changes nothing, and is answered once the shelf reads again.
    #[tokio::test]
    async fn a_packed_file_no_pending_delete_names_reads_while_the_floor_record_is_refused() {
        let (backing, _) = packed_since().await;
        let s = opened(&backing);
        s.put(Path::new(GONE), b"first").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/loose.md"), b"loose").await.unwrap();
        s.delete(Path::new(GONE)).await.unwrap();

        let stop = Stop::default();
        let s = stopping_over(StoppingStore { objects: backing.clone(), stop: stop.clone() }).with_log(WRITER, K_LOG);
        stop.refuse_reads_of(Some(FLOOR_KEY));
        let before = at_rest(&backing).await;
        let packed = Path::new(REWRITTEN);
        assert_eq!(s.get(packed).await.unwrap().as_ref(), b"second one");
        assert_eq!(s.get_range(packed, 7, 3).await.unwrap(), (Bytes::from_static(b"one"), 10));
        assert_eq!(s.metadata(packed).await.unwrap().size, 10);

        let loose = Path::new("notes/loose.md");
        let mut sink = s.begin_stream(Path::new("notes/streamed.md")).await.unwrap().unwrap();
        sink.push(b"streamed").await.unwrap();
        for (verb, done) in [
            ("get, of a deleted file", s.get(Path::new(GONE)).await.map(drop)),
            ("get", s.get(loose).await.map(drop)),
            ("metadata", s.metadata(loose).await.map(drop)),
            ("list", s.list(Path::new("")).await.map(drop)),
            ("put", s.put(loose, b"new").await),
            ("delete", s.delete(loose).await),
            ("a packing pass", s.pack_loose().await.map(drop)),
            ("a streamed write", sink.commit().await),
            // Its packs are written, and it is refused before its superblock.
            ("a record segment", s.append_record_segment(&[b"a row".to_vec()]).await.map(drop)),
        ] {
            assert!(
                matches!(&done, Err(ObjectStorageError::BackendError(m)) if m.contains("nothing was deleted")),
                "{verb}: {done:?}"
            );
        }
        let mut after = at_rest(&backing).await;
        after.retain(|key, _| before.contains_key(key) || !is_pack(key));
        assert!(after == before, "the shelf changed");

        stop.refuse_reads_of(None);
        assert_eq!(s.get(loose).await.unwrap().as_ref(), b"loose");
        assert!(matches!(s.get(Path::new(GONE)).await, Err(ObjectStorageError::NotFound(_))));
    }
}
