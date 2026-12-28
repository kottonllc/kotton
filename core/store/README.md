# kotton-store

A person's sealed tree of objects: how a device keeps it, how a vault keeps it, and what
moves between the two. Nothing that leaves a device through this crate can be read where it
lands; a vault holds only fixed-size packs and superblocks under blinded keys.

## The stack

`stack::build_local_store` assembles one mount from these layers, outermost first:

- **`PackedObjectStorage`** (`provider/packed.rs`): a write lands loose, and a packing pass
  gathers loose objects into **packs** of a fixed size (`provider/pack.rs`). A *content pack*
  holds file content; an *index pack* holds the manifest (`provider/manifest.rs`, which maps
  each path to its chunks) and the history log's segments, and is sealed at the smaller index
  size when it fits. A **superblock** (`provider/superblock.rs`) is the root pointer, committed
  crash-atomically under a generation-numbered key. Files are cut by content-defined chunking
  (`provider/chunker.rs`), so an edit moves a bounded neighbourhood.
- **`BlindedObjectStorage`** (`provider/blinded.rs`): the key the shelf sees is a keyed
  derivation of the path; the path travels inside the sealed body.
- **`EncryptedObjectStorage`** (`provider/encrypted.rs`): every object under a fresh DEK, the
  DEK wrapped with the person's CEK. On a node that holds no data keys (a vault)
  **`SealedOnlyStorage`** (`provider/sealed_only.rs`) stands in its place: it carries what was
  sealed elsewhere, verbatim, and refuses to put or get content, so it cannot write any in the
  clear.
- **The shelf** (`shelf.rs`): what the mount rests on, a directory (`LocalShelves`) or, at a
  vault whose landlord chose one, an S3-compatible bucket (`provider/s3.rs`). Nothing above the
  shelf can tell which.

## The history log, and the records in it

Changes are **facts** in a sealed log (`provider/history.rs`), replayed into current state by a
pure function (`provider/replay.rs`): a file written or removed, and a **record** changed. A
record entry is an opaque payload here; `kotton_record::replication` writes it from the
person's record store before a pass and merges what the log carries after one. Each segment is
sealed twice: inside, under `K_log`, derived from the master secret (`runtime/keys.rs`,
`UserKeys::with_log`), and so in the record key domain rather than the content one; outside, as
a chunk of an index pack. A device holding only the CEK carries segments without reading them,
and a vault reads neither seal.

Segments ride in **index packs**, and every device takes every index pack of a drive at
each pass, whatever it keeps of the content. So a device that keeps `personal` on demand
receives every record, and fetches a content pack only when something opens it (`fetch.rs`).

## Mounts, drives and a pass

`runtime::user::UserStore` holds a person's mounts, their configured remotes
(`runtime/config.rs`), the path router (`runtime/router.rs`), their roots
(`runtime/roots.rs`), and their private objects, which no sync carries
(`runtime/private.rs`). Mount `local` is the tree this device keeps of the person's first
drive, `personal`: one drive, at one vault, which every device's tree syncs with wherever it
lives, and which `drive move` carries sealed, byte for byte, to another vault.

A pass (`runtime/user/sync.rs`) first **transfers** sealed bytes, packs and superblocks being
unique-named and immutable so the transfer is a set union that destroys neither side, then
**reconciles** by replaying the union of segments. `runtime/maintenance.rs` packs, compacts
and recovers a mount by scanning its packs.

## When a pass is cut off

Compaction writes its new packs, reads them back, commits a superblock that names them, and only
then deletes, and it deletes nothing that the new generation or the one before it names. Those
are the only two states a file is read from, so a process stopped after any of these writes
leaves every file whole, and the next pass sweeps what was left over. A delete that fails after
the commit ends the pass with an error: the store is already at the new generation, in memory as
on the shelf, and the pack that stayed is swept later. A pass that finds a write in progress
steps aside, having changed nothing.

**A loss of power is not held to that yet.** On a directory shelf a pack and a superblock are
each written beside their place and renamed into it, and neither is synced to the disk
(`kotton-fs`, `OsFilesystem`), so the order they were written in is not the order the disk is
sure to keep, and the read-back may be answered from memory. What a cut in the seconds after a
pass can leave:

- the new superblock absent or torn: the store opens on the generation before, whose packs were
  all kept, only if that generation had itself reached the disk: maintenance commits a packing
  pass, a snapshot and a compaction seconds apart, and only two superblocks are kept;
- the superblock whole and the pack holding its manifest torn: the store does not open, and says
  so, with the generation before and its packs still on the shelf;
- both of those whole and a content pack torn: the store opens, and a file whose bytes were moved
  into that pack is refused, never answered wrong. The packs they were moved from stay only until
  a compaction that follows one more commit.

The same holds of a packing pass, and after one the loose originals are gone, so a pack of it
that is torn leaves the files in it unreadable on that shelf. An S3-compatible shelf answers for
what it has accepted.

The guarantee that what a directory shelf has accepted is on the disk is built in kotton #1216.

## What a vault can read

At a vault, a person's drive is a directory (or a bucket prefix) of packs of their class's
fixed size and superblocks of one length, under blinded keys. It says nothing of a file's
name or size, and nothing of a record: not its fields, its id, or its schema's NSID. Two
integration tests hold this off the vault's own disk. `vault::the_pool_holds_only_packs`
holds the shape. `records_drive` holds a record's bytes, id and NSID: it scans the vault that
keeps `personal` before `drive move personal`, and after it both the vault `personal` moved to
and the one it left. Where the vault keeps the drive, the scan is shown to have read at least
the files and bytes the vault lists in the drive's tree, `users/<user>/drives/<tree>`.

## Depends on

`kotton-sys` (the storage traits and the storage key), `kotton-sealed` (replication's view of
a store), `kotton-crypto` and `kotton-context` (path blinding), `kotton-wire`,
`kotton-schemas`, `kotton-common`. It never depends on `kotton-record`: the record layer
names only the `SyncableStore` capability, and this crate provides it.
