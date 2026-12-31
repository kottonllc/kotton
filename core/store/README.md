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

**A rename is told as one.** `rename` commits one generation in which a file, or a folder with
everything in it, is at its new path over the chunks it had, so nothing is sealed again but a chunk
of a pack that is being retired. The log has two entries for each version a renamed file holds: a
write at the new path that says `renamed_from`, and a delete at the old one that says `renamed_to`.
The two fields are read as a rename only as a pair in one commit, the write being at the path the
delete names and of the contents it deletes. A field without its pair is not read: the delete is a
delete, whose file is kept as deleted for its term, and the write is a write. A device that reads
them keeps the file's versions, its switch and the versions a conflict retained, and lists nothing
at the old path as deleted. A write to the old path that had not seen the rename stands there,
beside the renamed file, and one file renamed apart on two devices is at both names. A snapshot
keeps both entries while it carries either path's history, and otherwise needs neither field: the
entry it writes is the file at the path it is at. A build that does not read the two fields takes
the pair as the write and the delete they are: the file is at its new path with its contents, the
old path is among its deleted files, and the kept versions that build held of it are let go of
there.

Segments ride in **index packs**, and every device takes every index pack of a drive at
each pass, whatever it keeps of the content. So a device that keeps `personal` on demand
receives every record, and fetches a content pack only when something opens it (`fetch.rs`). It
lets go of a content pack only once the storage has shown, just before, that it holds it: the pack is
its fixed size there, and 64 KiB of it at an offset drawn fresh are the device's bytes. What is not
shown is kept, and the pass goes on (`runtime/user/sync.rs`).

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

**A pass takes packs and superblocks from a drive, and nothing else.** What is loose, the set of
pending deletes and every other name of a device's own are written by that device's own writes. A
key of any other kind that a drive lists is counted as skipped and is not asked for. A pass between
this device and a directory in the person's own key domain carries what it did.

**What is loose is read through one gate.** A loose object says, inside its seal, the count its
store was at when it was written, and so does each pending delete. The store keeps a floor beside
its packs (`_floor`, sealed, this device's own): the count below which everything loose has been
packed, written over or applied by a commit of this store, for the whole store and for a path a
streamed write has since committed on. What is at or above its floor is read, and what is below it
is passed over by every read and by every pass, whatever put it on the shelf. A pass counts what it
passed over (`loose_superseded`), and the next write to the path replaces it. The record is saved
again for each commit, before its superblock is written.

**A floor record that cannot be opened reads as none does.** The store opens, reads, lists, writes,
deletes, packs and commits. Everything loose on the shelf is read, and every delete in the set is
pending, since nothing says what a commit has replaced; nothing is deleted. The log says so once,
and the next commit saves the record whole. Until a pass has raised the floor again, a pass keeps
the version it displaces, as a version of the file, and turns on the file's keeping of versions,
since what it packs may be the older of the two. A delete such a pass applies is a kept delete, as
any delete is, and the file can be put back for its term. Where the shelf holds the record and fails
to read it, the call that asked is refused and the next asks again, and a file that the index names
still reads where nothing is loose at its path and no pending delete names it.

## When a pass is cut off

Compaction writes its new packs, reads them back, commits a superblock that names them, and only
then deletes, and it deletes nothing that the new generation or the one before it names. Those
are the only two states a file is read from, so a process stopped after any of these writes
leaves every file whole, and the next pass sweeps what was left over. A delete that fails after
the commit ends the pass with an error: the store is already at the new generation, in memory as
on the shelf, and the pack that stayed is swept later. A pass that finds a write in progress
steps aside, having changed nothing.

**A loss of power is held to the same.** What a directory shelf has accepted is on the disk
(`provider/local.rs`). A put returns once it has written its copy beside the object, synced it,
renamed it into place, and synced the directory that names it, with any directory above it, up to
the shelf's root, whose own name is not on the disk yet. A delete returns once its directory is
synced. So packs are on the disk before the superblock that names them is written, and that
superblock is on the disk before anything is deleted. A superblock is whole or absent, and after
power is lost a store opens on the new generation or on the one before, never on neither. Tests
cut the power after every step of a packing pass, a compaction, a streamed
write, a rename and a deletion that is a commit of its own (`delete_kept`), each sync and each save of the
floor among them, and read every file.

**A loose original that a pass has packed is not read again**, nor is a delete that a pass has
applied, whether or not its going lasted, wherever the floor that was saved after the commit
lasted and opens. The floor is saved before anything loose is deleted, and on a shelf that syncs
its directories it is on the disk by then, name and all, so what comes back is below it.

What that rests on, and where it ends:

- **The disk does what it is asked.** A sync that the drive answers before it has kept the bytes
  keeps nothing. On macOS a sync is the one that asks the drive itself (`F_FULLFSYNC`).
- **Windows, and a file system with no sync of a directory.** The copy is synced before the
  rename there too, so an object is whole or as it was; the rename and a delete last from when the
  file system next writes its own journal, and a loss of power before then may undo them, a put
  that has returned among them. So after power is lost such a store may open on neither
  generation. The floor record's own name is no exception: a loose original that comes back is
  not read where the saved floor lasted, and is read where the floor's rename was undone with
  it. A file system that cannot sync a file refuses the put.
- **What is written and not yet packed** is ordered by the shelf alone until the next pass, about
  an hour. A delete of a file not yet packed, and a write over one, last as the file system makes
  them last.
- **A directory put back whole** is the earlier state it was, and opens as that. A drive that a
  storage keeps takes the later state again at its next pass; a drive of a device's own is one copy.
- **The root's own name** is not synced by anything here: whoever makes a shelf's root makes it
  and does not sync the directory that names it, and a put syncs up to the root and not above
  it. A root made just before power is lost may be gone, with everything put in it.
- **A put costs one file sync and one directory sync**, and a delete one directory sync. A commit
  saves the floor record once, at the cost of a put. A packing pass saves it twice more, and a
  streamed write over something loose once more.

An S3-compatible shelf answers for what it has accepted.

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
