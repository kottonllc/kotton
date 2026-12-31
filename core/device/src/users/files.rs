// SPDX-License-Identifier: AGPL-3.0-or-later
//! File operations, remote storage management, and sync IPC handlers.

use kotton_wire::ipc::SyncDirection;
use kotton_wire::remote::{RemoteBackend, RemoteConfig};
use kotton_diag::service::{Event, EventCategory, EventLevel, EventScope};
use serde_json::json;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

use kotton_wire::ipc::UserResponse;
use kotton_sys::store::ObjectStorageError;

// ---------------------------------------------------------------------------
// What these handlers need from the node
// ---------------------------------------------------------------------------

/// What the handlers that read and write a resident person's objects ask of
/// the machine: an event bus, a mount's key domain, the node's key domain for
/// a user, and the user's store.
///
/// **The half a peer's request is served with** (kotton #222). The file verbs
/// at a path and the sealed-replication verbs take this and nothing more, so
/// the daemon serves them to a peer with a host that has no sync engine
/// behind it — no `sync_mount`, no record stores, no dialer — and the
/// compiler holds that, not an arm. [`FileHost`] is this plus what the local
/// door's mount verbs need besides.
pub trait StoreHost: Send + Sync {
    /// Where file and mount events are published.
    fn events(&self) -> &Arc<kotton_diag::service::EventBus>;

    /// The key domain a blind mount was pinned to by its first sealed write:
    /// `Ok(None)` when it has none, and an error when the store could not say.
    ///
    /// Three answers, not two. An `Option` had no way to say *could not read*,
    /// so both hosts flattened a store's error into *not pinned*, and the next
    /// sealed write pinned the mount to its own domain over the one it had.
    fn mount_domain(&self, user_id: &str, mount: &str) -> io::Result<Option<String>>;

    /// Record the domain a mount's objects are sealed in, on that first write.
    fn pin_mount_domain(&self, user_id: &str, mount: &str, domain: &str) -> io::Result<()>;

    /// Which key domain this node treats as authoritative for a user.
    ///
    /// Takes the store rather than the runtime because that is all it reads —
    /// the key the user's objects actually seal under. The live store is
    /// authoritative over the keychain, which is the invariant `user_cek_domain_id`
    /// exists to hold.
    fn cek_domain_id(
        &self,
        user_id: &str,
        store: Option<&kotton_store::runtime::user::UserStore>,
    ) -> Option<String>;

    /// This user's store, if they are resident on this node.
    ///
    /// The one thing these handlers ever wanted from a `UserRuntime`: production
    /// called `.store()` on it seventeen times and nothing else. Asking for the
    /// store directly is what takes the daemon's residency map out of twenty-three
    /// signatures — a domain crate cannot name that map, because bookkeeping of
    /// which users are live in this process is the daemon's.
    fn user_store(
        &self,
        user_id: &str,
    ) -> Option<Arc<kotton_store::runtime::user::UserStore>>;
}

/// The whole of what the file and mount handlers ask of the machine, with
/// [`StoreHost`].
///
/// Enumerated rather than assumed: every `runtime.*` call in this file was
/// counted, and it is four things — an event bus, a mount's pinned key domain, the
/// node's key domain for a user, and dialing a peer for its store.
///
/// **Custody is not handed over, and that is the point.** `&dyn
/// SecretsStore` would let these handlers read *any* secret, identity signing
/// keys included. The named operations below are what they actually do: pin and
/// read a mount's key domain, and delete what an earlier build kept for a remote.
/// A capability named for its purpose can be audited; a provider handed over cannot.
///
/// This is the [`kotton_peer::membership::MemberStore`] inversion — domain logic naming what it needs, not who supplies it — applied
/// where it narrows a reach rather than merely relocating one.
///
/// [`StoreHost`], plus what the mount and remote verbs of the local door need:
/// a replication pass, and a dial to a paired node.
/// Never handed to the peer path.
#[async_trait::async_trait]
pub trait FileHost: StoreHost {
    /// Replicate a mount, records included.
    ///
    /// Listed because these handlers serve the `SyncMount` verb, not because
    /// they own replication — the pass itself is `sync_engine`'s, and it still
    /// holds the machine for mount locks and peer dialing. Routing it through
    /// the host is what keeps *this* file free of the runtime while that stays
    /// true.
    async fn sync_mount(
        &self,
        user_id: &str,
        mount: &str,
        remote: &str,
        direction: Option<kotton_wire::ipc::SyncDirection>,
    ) -> anyhow::Result<kotton_wire::remote::SyncResult>;

    /// Dial a paired node and return its object store.
    async fn open_peer_storage(
        &self,
        node: kotton_wire::peer::PairedNode,
        user_id: &str,
        store: Option<&kotton_store::runtime::user::UserStore>,
    ) -> anyhow::Result<Arc<dyn kotton_sys::store::SyncableStore>>;
}

// ---------------------------------------------------------------------------
// File operations
// ---------------------------------------------------------------------------

pub async fn read_file(
    host: &dyn StoreHost,
    user_id: String,
    path: String,
    offset: u64,
    length: u32,
) -> io::Result<UserResponse> {
    let user_store = match host.user_store(&user_id) {
        Some(store) => store,
        None => {
            return Ok(UserResponse::Error {
                message: format!("user '{}' not found", user_id),
            })
        }
    };
    // A large file exceeds the IPC frame cap, so it is read in ranges: return
    // `[offset, offset+length)` plus the whole file's size.
    //
    // The range is asked of the *store*. It used to be taken here, out of a
    // whole-file read, and the comment that stood in this place called a
    // storage-level ranged read "the later optimization" — which was true right
    // up to the size at which it stopped being an optimization and became the
    // difference between a file that can be read and one that cannot. A client
    // walks a file in 4 MiB ranges, so a whole-file read per range is work
    // quadratic in the file's size: measured, a 200 MiB object did not finish
    // in twenty-five minutes of CPU.
    match user_store.read_file_range(&path, offset, length as u64).await {
        Ok((data, total_size)) => Ok(UserResponse::FileData { data, total_size }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Sealed replication
// ---------------------------------------------------------------------------

/// The key domain a blind mount was pinned to by its first sealed write, or
/// the store's error naming the mount — never `None` for *could not read*.
fn blind_mount_domain(host: &dyn StoreHost, user_id: &str, mount: &str) -> io::Result<Option<String>> {
    host.mount_domain(user_id, mount).map_err(|e| {
        io::Error::new(e.kind(), format!("the key domain mount '{mount}' is pinned to could not be read: {e}"))
    })
}

/// Which key domain this node treats as authoritative for `mount`: its own if it
/// holds data keys, otherwise whatever the mount was pinned to.
///
/// Delegates to the runtime so the daemon and the peer client cannot disagree
/// about which domain this node's objects belong to.
fn effective_domain(
    host: &dyn StoreHost,
    // Takes the store rather than the runtime: everything this needs is the
    // store's, and the VFS is `core/store`'s. With this,
    // `files.rs` names nothing from the runtime crate but the machine itself.
    user_store: &kotton_store::runtime::user::UserStore,
    mount: &str,
) -> io::Result<Option<String>> {
    let user_id = user_store.user_id();
    match host.cek_domain_id(user_id, Some(user_store)) {
        Some(own) => Ok(Some(own)),
        None => blind_mount_domain(host, user_id, mount),
    }
}

/// Serve an object as a sealed blob, with the epoch it is sealed under.
///
/// **Caller narrowing lives in the peer dispatcher, not here.** This handler is
/// reached from two places and deliberately makes no authorisation decision of
/// its own. `handle_peer_request` holds the DID of the key the handshake proved
/// and refuses sealed replication to anything but a permanently paired device;
/// local IPC callers have already cleared the session and trust
/// floor. Putting the check here as well would duplicate a decision that belongs
/// where the caller's identity is actually known.
pub async fn read_sealed(
    host: &dyn StoreHost,
    user_id: String,
    mount: String,
    path: String,
    offset: u64,
    length: u32,
) -> io::Result<UserResponse> {
    let Some(user_store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{user_id}' not found"),
        });
    };

    let domain_id = match effective_domain(host, &user_store, &mount) {
        Ok(domain) => domain,
        Err(e) => return Ok(UserResponse::Error { message: e.to_string() }),
    };
    let Some(domain_id) = domain_id else {
        return Ok(UserResponse::Error {
            message: format!(
                "mount '{mount}' has no recorded key domain; nothing sealed has been \
                 replicated to it yet"
            ),
        });
    };

    // A sealed object can be a whole 16 MiB pack, larger than the peer channel's
    // response cap, so the caller fetches it in ranges. Return `[offset, offset+
    // length)` of the object plus its total size. (The whole object is read to
    // serve each range — fine at pack sizes; a storage-level ranged read is a
    // later optimization if objects grow.)
    match user_store.read_sealed(&mount, &path).await {
        Ok(blob) => {
            let total_size = blob.len() as u64;
            let start = (offset as usize).min(blob.len());
            let end = start.saturating_add(length as usize).min(blob.len());
            Ok(UserResponse::SealedObject {
                blob: blob[start..end].to_vec(),
                domain_id,
                total_size,
            })
        }
        // Absence is the store's own answer, typed where the store gave it:
        // a reader takes `SealedNotFound` as "this drive holds nothing", so
        // it is never inferred from an error's words (kotton #412). Every
        // other failure, the pool and the mount above among them, is `Error`.
        Err(e) if matches!(e.downcast_ref::<ObjectStorageError>(), Some(ObjectStorageError::NotFound(_))) => {
            Ok(UserResponse::SealedNotFound)
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Server-side reassembly of chunked writes, keyed by
/// `(user_id, mount, path, content_hash, sender)`.
///
/// A large sealed object (a 16 MiB pack) exceeds the peer frame cap, so it
/// arrives as a run of `WriteSealed` chunks. A transfer is one sender's: two of
/// a person's devices sending one object at once are two transfers, and neither
/// one's chunks are read against how far the other has got. The content hash
/// keeps one sender's writes of *different* content to one path apart too.
///
/// The sender is the key the connection proved at its handshake, as the door
/// was told it, never anything a request says; `None` is this machine's own
/// IPC, which names no peer. It is here and nowhere else: in memory, for as
/// long as the transfer is in progress, and in no store, log line or answer.
///
/// Shared for the peer listener's lifetime.
pub type SealedReassembly =
    Arc<tokio::sync::Mutex<HashMap<TransferKey, ReassemblyBuf>>>;

/// `(user_id, mount, path, content_hash, sender)`: see [`SealedReassembly`].
type TransferKey = (String, String, String, String, Option<String>);

/// The key of the transfer in which `sender` sends one sealed object. A first
/// chunk under it starts the object over.
///
/// Slot 2 namespaces the reassembly so a VFS write and a sealed write to the
/// same path and hash cannot share a buffer. Sealed writes still address a
/// store, so theirs carries the mount; VFS writes name none and use a marker no
/// `sealed:` key can equal.
pub fn sealed_transfer(user_id: &str, mount: &str, path: &str, content_hash: &str, sender: &str) -> TransferKey {
    (user_id.into(), format!("sealed:{mount}"), path.into(), content_hash.into(), Some(sender.into()))
}

/// The declared bytes of the transfers in progress for `user_id`. One whose
/// writer has gone quiet past the TTL, or that is past [`TRANSFER_TTL`], is
/// dropped here and not counted.
pub async fn open_bytes(map: &SealedReassembly, user_id: &str) -> u64 {
    let mut guard = map.lock().await;
    reap_stale(&mut guard);
    guard.iter().filter(|(key, _)| key.0 == user_id).map(|(_, open)| open.total_size).sum()
}

/// One in-progress reassembly.
pub struct ReassemblyBuf {
    body: ReassemblyBody,
    total_size: u64,
    last_touch: Instant,
    held: Option<Held>,
}

/// The bytes a host holds in its memory for transfers in progress: one number
/// for everyone together; for one person's devices together half of it, but
/// never less than one object of the largest size; and for each device one
/// object of that size. No share is more than the host's number.
///
/// A transfer is counted at its declared size from its first chunk until its
/// object is written, refused or abandoned.
pub struct InFlight {
    host: u64,
    person: u64,
    each: u64,
    held: std::sync::Mutex<HashMap<Holder, u64>>,
}

/// Whose bytes in an [`InFlight`]: the person a write is for, and the device
/// that sends it.
type Holder = (String, String);

impl InFlight {
    /// The host's number where it is not told one: 512 MiB.
    pub const DEFAULT: u64 = 512 * 1024 * 1024;

    /// `host` bytes for everyone together; `0` is no number for them together,
    /// so none for one person, and each device is still held to its share.
    pub fn new(host: u64) -> Arc<Self> {
        let host = if host == 0 { u64::MAX } else { host };
        let person = (host / 2).max(MAX_SEALED_OBJECT_BYTES).min(host);
        Arc::new(Self { host, person, each: host.min(MAX_SEALED_OBJECT_BYTES), held: Default::default() })
    }

    fn take(self: &Arc<Self>, user_id: &str, sender: &str, bytes: u64) -> Result<Held, &'static str> {
        let mut held = self.held.lock().unwrap();
        let past = |most: u64, counts: &dyn Fn(&Holder) -> bool| {
            let already: u64 = held.iter().filter(|(holder, _)| counts(holder)).map(|(_, bytes)| bytes).sum();
            already.saturating_add(bytes) > most
        };
        if past(self.each, &|holder| holder.1 == sender) {
            return Err("this device has as many bytes in progress here as this host allows one; try again");
        }
        if past(self.host, &|_| true) {
            return Err("this host has as many bytes in progress as it allows; try again");
        }
        if past(self.person, &|holder| holder.0 == user_id) {
            return Err("this person's devices have as many bytes in progress here as this host allows one person; try again");
        }
        let holder = (user_id.to_string(), sender.to_string());
        *held.entry(holder.clone()).or_default() += bytes;
        Ok(Held { of: Arc::clone(self), holder, bytes, begun: Instant::now() })
    }
}

/// One transfer's bytes in an [`InFlight`], given back when this is dropped.
pub(super) struct Held {
    of: Arc<InFlight>,
    holder: Holder,
    bytes: u64,
    /// When the transfer's first chunk came: see [`TRANSFER_TTL`].
    begun: Instant,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut held = self.of.held.lock().unwrap();
        if let Some(theirs) = held.get_mut(&self.holder) {
            *theirs -= self.bytes;
            if *theirs == 0 {
                held.remove(&self.holder);
            }
        }
    }
}

/// Where a transfer's bytes are going while it is in flight.
///
/// `Buffered` is the original behaviour and still the answer for everything
/// small: hold the object, hash it, write it once. `Streamed` exists because a
/// model is gigabytes and holding one costs a multiple of it in memory — the
/// bytes go to the store as they arrive and the hash is computed on the way
/// past.
pub enum ReassemblyBody {
    Buffered(Vec<u8>),
    Streamed {
        sink: Box<dyn kotton_sys::store::ObjectSink>,
        /// Boxed: a hasher is about 1.9 KB, and every `Buffered` transfer in the
        /// map would otherwise be that size too.
        hasher: Box<blake3::Hasher>,
        received: u64,
    },
}

impl ReassemblyBody {
    /// Bytes accepted so far — the offset the next chunk must start at.
    fn received(&self) -> u64 {
        match self {
            ReassemblyBody::Buffered(d) => d.len() as u64,
            ReassemblyBody::Streamed { received, .. } => *received,
        }
    }
}

/// Reject a declared `total_size` above this — a bound on what one hostile or
/// buggy chunk stream can make the receiver buffer.
///
/// This is the **sealed peer path**, which is still whole-buffer, so this is
/// still a memory bound and it does not move.
const MAX_SEALED_OBJECT_BYTES: u64 = 256 * 1024 * 1024;

/// What one **streamed** file may write before its hash is checked.
///
/// Defined on the wire, not here: it is a property of the channel rather than of
/// this end, and it used to be written down twice. See
/// [`kotton_wire::ipc::MAX_STREAMED_FILE_BYTES`] for what it bounds and why it
/// moved.
use kotton_wire::ipc::MAX_STREAMED_FILE_BYTES;
use kotton_wire::ipc::{MAX_BUFFERED_FILE_BYTES, STREAM_ABOVE_BYTES};

/// Reap a reassembly buffer a writer abandoned this long ago.
const REASSEMBLY_TTL: Duration = Duration::from_secs(120);

/// End a transfer a host holds in its memory ([`InFlight`]) this long after its
/// first chunk, however lately it was touched, so its bytes come back.
///
/// A sender sends one chunk after another with no limit of its own on the
/// whole (`put_sealed` in `core/peer`), and the largest object, 256 MiB, takes
/// 36 minutes at 1 Mbit/s: two hours is room for it at 300 kbit/s sustained. A
/// transfer ended here is begun again at its device's next pass. A device's own
/// daemon counts no transfer this way, and none of its transfers ends for this:
/// a model it takes in may be many times larger.
const TRANSFER_TTL: Duration = Duration::from_secs(2 * 60 * 60);

/// How many transfers one peer may have in progress here at once.
///
/// A device sends one object at a time to each drive it syncs, and its engine
/// runs four drives at once, so this is room for that and for what a broken
/// pass left to be reaped. Past it a new transfer is refused, and the ones in
/// progress go on; an object that arrives whole in one chunk is never held, so
/// it is never refused for this.
const MAX_TRANSFERS_PER_PEER: usize = 16;

/// Store a sealed blob, reassembled from chunks and verified against its content
/// hash before it is written.
///
/// `reassembly` is `Some` on the peer path (chunks accumulate in the shared map,
/// under the peer they came from: its `did:key`, as the transport admitted it;
/// a host passes the [`InFlight`] they are held to, and a device's own daemon none)
/// and `None` on the local path, which admits only a single complete chunk —
/// there is no local chunked-write caller. See [`read_sealed`] for the
/// caller-narrowing gap that applies here too.
#[allow(clippy::too_many_arguments)]
pub async fn write_sealed(
    host: &dyn StoreHost,
    user_id: String,
    mount: String,
    path: String,
    blob: Vec<u8>,
    domain_id: String,
    offset: u64,
    total_size: u64,
    content_hash: String,
    reassembly: Option<(&SealedReassembly, &str, Option<&Arc<InFlight>>)>,
) -> io::Result<UserResponse> {
    let Some(user_store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{user_id}' not found"),
        });
    };

    if total_size > MAX_SEALED_OBJECT_BYTES {
        return Ok(UserResponse::Error {
            message: format!("sealed object too large: {total_size} bytes"),
        });
    }

    // The domain decision is content-independent, so make it once, at the start
    // of the transfer, before buffering — a wrong-domain write is refused
    // without occupying a reassembly buffer. A node holding data keys can only
    // open blobs from its own domain; a blind node pins the mount to the first
    // domain it sees. A pin that could not be read refuses the write and pins
    // nothing: an error is not *no pin*, and pinning over it is what would
    // admit a second domain to a single-domain mount.
    if offset == 0 {
        match effective_domain(host, &user_store, &mount) {
            Err(e) => return Ok(UserResponse::Error { message: format!("{e}; the write was refused") }),
            Ok(Some(expected)) if expected != domain_id => {
                return Ok(UserResponse::SealedDomainMismatch {
                    expected,
                    got: domain_id,
                });
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(e) = host.pin_mount_domain(&user_id, &mount, &domain_id) {
                    return Ok(UserResponse::Error {
                        message: format!("failed to pin mount '{mount}' to a key domain: {e}"),
                    });
                }
            }
        }
    }

    // Assemble the whole object. What a host counts for it stays counted until
    // this returns, the object written or refused.
    let (full, _held): (Vec<u8>, Option<Held>) = match reassembly {
        // Local path: a single complete chunk, or nothing (no local chunked
        // caller exists, so refuse rather than half-store).
        None => {
            if offset != 0 || blob.len() as u64 != total_size {
                return Ok(UserResponse::Error {
                    message: "chunked sealed writes are only accepted over a peer connection"
                        .into(),
                });
            }
            (blob, None)
        }
        // Peer path: accumulate into the shared buffer for this transfer.
        Some((map, sender, in_flight)) => {
            let key = sealed_transfer(&user_id, &mount, &path, &content_hash, sender);
            // `None`: the sealed peer path stays whole-buffer, bounded by
            // MAX_SEALED_OBJECT_BYTES above. Streaming here would need the
            // sealed view rather than the file view, and nothing asks for it
            // yet — a sealed object is a peer's replication unit, not a model.
            match accept_chunk(map, &key, &blob, offset, total_size, None, in_flight).await {
                ChunkOutcome::NeedMore => return Ok(UserResponse::Ok),
                ChunkOutcome::Reject(m) => {
                    return Ok(UserResponse::Error { message: m.into() })
                }
                ChunkOutcome::Complete(full, held) => (full, held),
                ChunkOutcome::CompleteStreamed { .. } => {
                    return Ok(UserResponse::Error {
                        message: "sealed writes do not stream".into(),
                    })
                }
            }
        }
    };

    // Integrity gate: the reassembled bytes must hash to what the sender
    // declared. A corrupt or interleaved reassembly fails here — at write time,
    // a clean rejection — rather than being stored to fail later at read.
    let got = blake3::hash(&full).to_hex().to_string();
    if got != content_hash {
        return Ok(UserResponse::Error {
            message: format!(
                "sealed content hash mismatch (declared {content_hash}, got {got}); refusing to store"
            ),
        });
    }

    match user_store.write_sealed(&mount, &path, &full).await {
        Ok(()) => Ok(UserResponse::Ok),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Drop reassembly buffers whose writer has gone quiet past the TTL, and those a
/// host has held for [`TRANSFER_TTL`].
fn reap_stale(map: &mut HashMap<TransferKey, ReassemblyBuf>) {
    let now = Instant::now();
    map.retain(|_, b| {
        now.duration_since(b.last_touch) < REASSEMBLY_TTL
            && b.held.as_ref().is_none_or(|held| now.duration_since(held.begun) < TRANSFER_TTL)
    });
}

/// What feeding one chunk to the reassembly map produced.
pub(super) enum ChunkOutcome {
    /// The buffer is not yet full; the caller acknowledges and awaits more.
    NeedMore,
    /// The buffer is complete; here are the assembled bytes (still unverified),
    /// and what a host counts for them until they are dropped.
    Complete(Vec<u8>, Option<Held>),
    /// A streamed transfer received its last byte. The sink is **not yet
    /// committed** and `hash` is what actually arrived: the caller compares it
    /// to what was declared and commits only on a match, so bytes whose hash is
    /// wrong never become visible under any name.
    CompleteStreamed {
        sink: Box<dyn kotton_sys::store::ObjectSink>,
        hash: String,
    },
    /// The chunk was inconsistent (out of order, wrong size, overran); the
    /// buffer was dropped.
    Reject(&'static str),
}

/// Append one chunk at `offset` into the reassembly buffer for `key`, in order,
/// and report whether the object is now complete. The caller verifies the
/// content hash on `Complete` — this only assembles. Shared by chunked sealed
/// and plaintext writes, so the two cannot drift. `in_flight` is a host's bound on
/// its sealed writes; a plaintext write passes none.
pub(super) async fn accept_chunk(
    map: &SealedReassembly,
    key: &TransferKey,
    chunk: &[u8],
    offset: u64,
    total_size: u64,
    new_sink: Option<Box<dyn kotton_sys::store::ObjectSink>>,
    in_flight: Option<&Arc<InFlight>>,
) -> ChunkOutcome {
    let mut guard = map.lock().await;
    reap_stale(&mut guard);

    // A sink is only ever adopted at the start of a transfer. Handing one to a
    // transfer already in flight would mean two destinations for one object.
    if offset == 0 {
        guard.remove(key);
        // Only a peer's, and only one that stays open past this chunk.
        if key.4.is_some()
            && (chunk.len() as u64) < total_size
            && guard.keys().filter(|open| open.4 == key.4).count() >= MAX_TRANSFERS_PER_PEER
        {
            return ChunkOutcome::Reject("too many transfers in progress from this device");
        }
        // The same transfers, held to the host's bytes.
        let held = match (in_flight, &key.4) {
            (Some(in_flight), Some(sender)) if (chunk.len() as u64) < total_size => match in_flight.take(&key.0, sender, total_size) {
                Ok(held) => Some(held),
                Err(why) => return ChunkOutcome::Reject(why),
            },
            _ => None,
        };
        let body = match new_sink {
            Some(sink) => ReassemblyBody::Streamed {
                sink,
                hasher: Box::new(blake3::Hasher::new()),
                received: 0,
            },
            // Sized once where it is counted, so growing it holds no more.
            None => ReassemblyBody::Buffered(Vec::with_capacity(held.as_ref().map_or(0, |h| h.bytes as usize))),
        };
        guard.insert(
            key.clone(),
            ReassemblyBuf {
                body,
                total_size,
                last_touch: Instant::now(),
                held,
            },
        );
    }

    let Some(buf) = guard.get_mut(key) else {
        // A later chunk with no transfer open: the first chunk was refused, or
        // the buffer was reaped. Either way there is nothing to append to.
        return ChunkOutcome::Reject("no transfer in progress for this object");
    };

    // Chunks must arrive in order and agree on the size; a mismatch is a
    // confused or hostile stream — drop the whole transfer. Unchanged for both
    // bodies, which is why `received()` exists rather than two copies of this.
    if buf.total_size != total_size || offset != buf.body.received() {
        guard.remove(key);
        return ChunkOutcome::Reject("out-of-order or inconsistent chunk");
    }

    // Overrun is checked *before* the chunk is taken, so an overrunning stream
    // never writes its last chunk. Buffered order is unchanged in effect.
    if buf.body.received().saturating_add(chunk.len() as u64) > total_size {
        guard.remove(key);
        return ChunkOutcome::Reject("transfer overran its declared size");
    }

    match &mut buf.body {
        ReassemblyBody::Buffered(data) => data.extend_from_slice(chunk),
        ReassemblyBody::Streamed {
            sink,
            hasher,
            received,
        } => {
            if let Err(e) = sink.push(chunk).await {
                guard.remove(key);
                tracing::warn!("streamed write failed mid-transfer: {e}");
                return ChunkOutcome::Reject("the store refused a chunk mid-transfer");
            }
            hasher.update(chunk);
            *received += chunk.len() as u64;
        }
    }
    buf.last_touch = Instant::now();

    if buf.body.received() < total_size {
        return ChunkOutcome::NeedMore;
    }
    match guard.remove(key).map(|b| (b.body, b.held)) {
        Some((ReassemblyBody::Buffered(data), held)) => ChunkOutcome::Complete(data, held),
        Some((ReassemblyBody::Streamed { sink, hasher, .. }, _)) => ChunkOutcome::CompleteStreamed {
            sink,
            hash: hasher.finalize().to_hex().to_string(),
        },
        None => ChunkOutcome::Reject("transfer vanished while completing"),
    }
}

/// List a mount in storage-key space — the opaque keys replication
/// addresses. See [`read_sealed`] on why authorisation lives in the dispatcher.
///
/// `prefix` is the caller's word — a peer's, through kuserd's and kvaultd's
/// doors — so it is parsed here, once, before anything is asked: empty is the
/// mount's root, and anything else must be a canonical
/// [`StorageKey`](kotton_store::StorageKey). `../x` is refused with the
/// [`NotCanonical`](kotton_store::NotCanonical) text, not answered for `x`
/// (kotton #275).
pub async fn list_sealed(
    host: &dyn StoreHost,
    user_id: String,
    mount: String,
    prefix: String,
) -> io::Result<UserResponse> {
    let prefix = match prefix.as_str() {
        "" => None,
        given => match kotton_store::StorageKey::parse(given) {
            Ok(key) => Some(key),
            Err(refused) => {
                return Ok(UserResponse::Error {
                    message: refused.to_string(),
                })
            }
        },
    };
    let Some(user_store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{user_id}' not found"),
        });
    };
    match user_store.list_sealed(&mount, prefix.as_ref()).await {
        Ok(entries) => Ok(UserResponse::SealedList {
            entries: entries
                .into_iter()
                .map(|(key, size, modified)| kotton_wire::ipc::SealedListEntry {
                    key,
                    size,
                    modified,
                })
                .collect(),
        }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Write a file, reassembled from chunks and verified against its content hash.
///
/// A file over the IPC frame cap arrives as a run of chunks accumulated in
/// `reassembly` (the local path always supplies it), under the peer they came
/// from, or `None` for this machine's own IPC. A single complete chunk is the
/// common small-file case and commits immediately.
#[allow(clippy::too_many_arguments)]
pub async fn write_file(
    host: &dyn StoreHost,
    user_id: String,
    path: String,
    data: Vec<u8>,
    offset: u64,
    total_size: u64,
    content_hash: String,
    reassembly: Option<(&SealedReassembly, Option<&str>)>,
) -> io::Result<UserResponse> {
    let user_store = match host.user_store(&user_id) {
        Some(store) => store,
        None => {
            return Ok(UserResponse::Error {
                message: format!("user '{}' not found", user_id),
            })
        }
    };

    // The absolute ceiling, checked on every chunk: no file write may exceed
    // what a stream is allowed to put on disk, whichever path it takes.
    if total_size > MAX_STREAMED_FILE_BYTES {
        return Ok(UserResponse::Error {
            message: format!(
                "file too large: {total_size} bytes exceeds the {MAX_STREAMED_FILE_BYTES}-byte ceiling"
            ),
        });
    }

    // Stream or buffer — decided once, at the start of the transfer, from the
    // declared size alone. Content-independent, like the domain pin above it,
    // and for the same reason: a write that cannot be accepted is refused
    // before it occupies anything.
    //
    // A store that offers no streaming ingest answers `None`, and the transfer
    // falls back to buffering under the smaller cap. That is a refusal for a
    // model-sized file rather than an attempt, because a clean refusal and an
    // out-of-memory are not the same failure.
    let mut new_sink: Option<Box<dyn kotton_sys::store::ObjectSink>> = None;
    if offset == 0 && reassembly.is_some() && total_size > STREAM_ABOVE_BYTES {
        match user_store.begin_file_write(&path).await {
            Ok(sink) => new_sink = sink,
            Err(e) => {
                return Ok(UserResponse::Error {
                    message: format!("could not begin a streamed write: {e}"),
                })
            }
        }
    }
    if offset == 0 && new_sink.is_none() && total_size > MAX_BUFFERED_FILE_BYTES {
        return Ok(UserResponse::Error {
            message: format!(
                "file too large to buffer: {total_size} bytes exceeds \
                 {MAX_BUFFERED_FILE_BYTES} and this store offers no streaming ingest"
            ),
        });
    }

    // Assemble the whole file from its chunks.
    let full: Vec<u8> = match reassembly {
        None => {
            if offset != 0 || data.len() as u64 != total_size {
                return Ok(UserResponse::Error {
                    message: "chunked file writes require the local IPC path".into(),
                });
            }
            data
        }
        Some((map, sender)) => {
            let key = (
                user_id.clone(),
                "vfs".to_string(),
                path.clone(),
                content_hash.clone(),
                sender.map(str::to_string),
            );
            match accept_chunk(map, &key, &data, offset, total_size, new_sink, None).await {
                ChunkOutcome::NeedMore => return Ok(UserResponse::Ok),
                ChunkOutcome::Reject(m) => {
                    return Ok(UserResponse::Error { message: m.into() })
                }
                ChunkOutcome::Complete(full, _) => full,
                // The streamed path ends here rather than falling through: the
                // bytes are already down, so there is nothing to hand to
                // `write_file` and the only remaining question is whether they
                // may be seen.
                ChunkOutcome::CompleteStreamed { mut sink, hash } => {
                    // The same gate the buffered path applies, at the same
                    // point in the object's life: before anything can name it.
                    // On a mismatch the sink is dropped uncommitted, so no key
                    // resolves to the bytes and compaction reclaims them.
                    if hash != content_hash {
                        return Ok(UserResponse::Error {
                            message: format!(
                                "file content hash mismatch (declared {content_hash}, got {hash}); \
                                 refusing to write"
                            ),
                        });
                    }
                    if let Err(e) = sink.commit().await {
                        return Ok(UserResponse::Error {
                            message: format!("streamed write failed to commit: {e}"),
                        });
                    }
                    let _ = host.events().publish(
                        Event::with_payload(
                            EventCategory::VFS,
                            EventLevel::Debug,
                            format!("WriteFile: {user_id}{path}"),
                            json!({ "path": format!("{path}"), "bytes": total_size, "streamed": true }),
                        )
                        .in_scope(EventScope::User(user_id.clone())),
                    );
                    return Ok(UserResponse::Ok);
                }
            }
        }
    };

    // Integrity gate before the write: the assembled bytes must hash to what the
    // client declared, so a corrupt or interleaved reassembly is refused here.
    let got = blake3::hash(&full).to_hex().to_string();
    if got != content_hash {
        return Ok(UserResponse::Error {
            message: format!(
                "file content hash mismatch (declared {content_hash}, got {got}); refusing to write"
            ),
        });
    }
    let data = full;

    match user_store.write_file(&path, &data).await {
        Ok(_) => {
            let bytes = data.len();
            let _ = host.events().publish(Event::with_payload(
                EventCategory::VFS,
                EventLevel::Debug,
                format!("WriteFile: {user_id}{path}"),
                json!({ "path": format!("{path}"), "bytes": bytes }),
            )
            .in_scope(EventScope::User(user_id.clone())));
            Ok(UserResponse::Ok)
        }
        Err(e) => {
            let _ = host.events().publish(Event::with_payload(
                EventCategory::System,
                EventLevel::Error,
                format!("WriteFile failed {user_id}/{path}: {e}"),
                json!({ "path": format!("{path}"), "error": e.to_string() }),
            )
            .in_scope(EventScope::User(user_id.clone())));
            Ok(UserResponse::Error {
                message: e.to_string(),
            })
        }
    }
}

pub async fn list_files(
    host: &dyn StoreHost,
    user_id: String,
    prefix: String,
) -> io::Result<UserResponse> {
    let user_store = match host.user_store(&user_id) {
        Some(store) => store,
        None => {
            return Ok(UserResponse::Error {
                message: format!("user '{}' not found", user_id),
            })
        }
    };
    match user_store.list_files(&prefix).await {
        Ok(files) => Ok(UserResponse::FileList { files }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

pub async fn delete_file(
    host: &dyn StoreHost,
    user_id: String,
    path: String,
) -> io::Result<UserResponse> {
    let user_store = match host.user_store(&user_id) {
        Some(store) => store,
        None => {
            return Ok(UserResponse::Error {
                message: format!("user '{}' not found", user_id),
            })
        }
    };
    match user_store.delete_file(&path).await {
        Ok(_) => Ok(UserResponse::Ok),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Paths with a retained losing version, and the content ids kept for each.
///
/// Replication keeps the loser of a concurrent write rather than destroying it.
/// This is how anyone finds out: without it the retention is real and invisible.
pub async fn list_conflicts(
    host: &dyn FileHost,
    user_id: String,
) -> io::Result<UserResponse> {
    let Some(user_store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{user_id}' not found"),
        });
    };
    // In the person's tree, by their paths: the same tree `kotton fs write`
    // and every app's `files` handle address (`UserStore::file_conflicts`).
    match user_store.file_conflicts().await {
        Ok(conflicts) => Ok(UserResponse::ConflictList { conflicts }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Settle the conflict on `path`, releasing what was retained for it.
///
/// `keep` promotes a retained version by writing its bytes as an ordinary new
/// version, so the resolution replays elsewhere as a decision naming what it
/// superseded rather than as an unexplained reversal.
pub async fn resolve_conflict(
    host: &dyn FileHost,
    user_id: String,
    path: String,
    keep: Option<String>,
) -> io::Result<UserResponse> {
    let Some(user_store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{user_id}' not found"),
        });
    };
    match user_store.resolve_file_conflict(&path, keep.as_deref()).await {
        Ok(()) => Ok(UserResponse::Ok),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Erase a path and its entire history (`purge`).
///
/// Local-origin only — see the verb. A delete stays recoverable because the log
/// records it; this removes the record, and nothing brings it back.
pub async fn purge_file(
    host: &dyn FileHost,
    user_id: String,
    path: String,
) -> io::Result<UserResponse> {
    let Some(user_store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{user_id}' not found"),
        });
    };
    match user_store.purge_file(&path).await {
        Ok(()) => Ok(UserResponse::Ok),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Remote storage management
// ---------------------------------------------------------------------------

pub async fn remote_add(
    db: &Arc<SqlitePool>,
    host: &dyn FileHost,
    user_id: String,
    name: String,
    backend: RemoteBackend,
) -> io::Result<UserResponse> {
    // Handle Kotton peer remotes separately — they require DB access for node
    // lookup and a dial to the node, bypassing the standard add_user_remote path.
    if let RemoteBackend::Kotton {
        ref peer_did,
        ref label,
    } = backend
    {
        return remote_add_kotton(db, host, user_id, name, peer_did.clone(), label.clone())
            .await;
    }

    // Validate and prepare the backend before resolving the runtime. Moved here
    // from the runtime's `remote_cmds` wrapper: deciding whether a *request* is
    // well-formed is the daemon's job, and this is the only caller.
    let local_path = match &backend {
        RemoteBackend::Local { path } => {
            if let Err(e) = std::fs::create_dir_all(path) {
                return Ok(UserResponse::Error {
                    message: format!("failed to create local remote dir {path:?}: {e}"),
                });
            }
            path.clone()
        }
        RemoteBackend::S3 { .. } => {
            return Ok(UserResponse::Error {
                message: "S3 remote not supported in this build".to_string(),
            });
        }
        RemoteBackend::Ipfs { .. } => {
            return Ok(UserResponse::Error {
                message: "IPFS remote not supported in this build".to_string(),
            });
        }
        // Handled above.
        RemoteBackend::Kotton { .. } => unreachable!("Kotton peer remotes return earlier"),
    };

    let config = kotton_wire::remote::RemoteConfig {
        backend,
        cache_dir: None,
        // Born blinded: a new mount has no legacy objects to migrate.
        key_format: kotton_wire::remote::KeyFormat::Blinded,
    };

    // Built through the user's runtime so the mount lands in their key domain.
    // Constructing a bare LocalObjectStorage here is what once left
    // runtime-added mounts storing plaintext while startup mounts were sealed.
    // The store is the host's answer now: this handler asks for the user it is
    // serving, rather than resolving one out of the daemon's residency map.
    let added = host
        .user_store(&user_id)
        .ok_or_else(|| anyhow::anyhow!("user '{user_id}' is not active"))
        .and_then(|user_store| {
        // `OsFilesystem` is supplied here because `store` must not name a host
        // OS — see `UserStore::local_store_with`. The daemon is a layer that
        // legitimately knows one exists.
        let storage = user_store.local_store_with(
            local_path,
            kotton_fs::OsFilesystem,
            kotton_wire::remote::KeyFormat::Blinded,
        );
        user_store.add_remote(name.clone(), storage, config)
    });
    match added {
        Ok(_) => {
            let _ = host.events().publish(Event::with_payload(
                EventCategory::Storage,
                EventLevel::Info,
                format!("Remote added: {user_id}/{name}"),
                json!({ "user_id": user_id, "name": name }),
            )
            .in_scope(EventScope::User(user_id.clone())));
            Ok(UserResponse::RemoteAdded { name })
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Handle `RemoteBackend::Kotton`: look up the drive's node, connect via NAT
/// traversal, then register the live `KottonPeerObjectStorage`. Only a drive.
async fn remote_add_kotton(
    db: &Arc<SqlitePool>,
    host: &dyn FileHost,
    user_id: String,
    name: String,
    peer_did: String,
    label: String,
) -> io::Result<UserResponse> {
    // 1. Resolve the name → the node one of the person's drives is reached
    //    through. The name goes through the one resolver a node a person names
    //    goes through (`nodes::node_named`, kottonllc/kotton#610), over the rows
    //    the drive record names (`Reach::Drives`, kottonllc/kotton#597, 37A): a
    //    DID as stored, then a label, whole, by equality, refused where two
    //    drives carry the label. A peer remote is a drive and nothing else: a
    //    device replicates to its person's drives, and no device is another's
    //    target, so a device is not in reach, and a label a drive and a device
    //    both carry names the drive. This is the one place a peer remote is
    //    opened from a request; `sync` hands its name here.
    use kotton_peer::daemon::nodes::{node_named, Named, Reach};
    let node = match node_named(db, &user_id, &peer_did, Reach::Drives).await {
        Ok(Some(Named::Row(row))) => Some(row),
        Ok(_) => None,
        Err(e) => return Ok(UserResponse::Error { message: e.to_string() }),
    };
    let node = match node {
        Some(n) => n,
        None => {
            // Asked of every row for the words only: whether the name is a
            // device, which is no sync target, or names nothing. What it finds
            // opens nothing.
            let a_device = !matches!(node_named(db, &user_id, &peer_did, Reach::Rows).await, Ok(None));
            return Ok(UserResponse::Error {
                message: if a_device {
                    format!(
                        "'{peer_did}' is not one of your drives: a device is not a sync target — \
                         devices sync to their drives, never to each other"
                    )
                } else {
                    format!(
                        "no paired node named '{peer_did}' — pair this device first with \
                         `kotton pair`"
                    )
                },
            });
        }
    };
    // The remote is kept under the node's DID as stored, the row's own name in
    // the store, whichever of its names was given.
    let peer_did = node.device_did.to_string();

    // 2. Dial the node (the address held, else its relay's circuit) → KottonPeerObjectStorage.
    let user_store = host.user_store(&user_id);
    let storage = match host
        .open_peer_storage(node, &user_id, user_store.as_deref())
        .await
    {
        Ok(s) => s,
        Err(e) => {
            return Ok(UserResponse::Error {
                message: format!("peer connection failed: {e}"),
            });
        }
    };

    // 3. Register with the user runtime (no DB write — exists only for this session).
    let config = RemoteConfig {
        backend: RemoteBackend::Kotton {
            peer_did: peer_did.clone(),
            label,
        },
        cache_dir: None,
        key_format: kotton_wire::remote::KeyFormat::default(),
    };
    match user_store
        .ok_or_else(|| anyhow::anyhow!("user '{user_id}' is not active"))
        .and_then(|store| store.add_remote(name.clone(), storage, config))
    {
        Ok(_) => {
            let _ = host.events().publish(Event::with_payload(
                EventCategory::Storage,
                EventLevel::Info,
                format!("Kotton peer remote added: {user_id}/{name} (peer: {peer_did})"),
                json!({ "user_id": user_id, "name": name, "peer_did": peer_did }),
            )
            .in_scope(EventScope::User(user_id.clone())));
            Ok(UserResponse::RemoteAdded { name })
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

pub async fn remote_remove(
    host: &dyn FileHost,
    user_id: String,
    name: String,
) -> io::Result<UserResponse> {
    match host
        .user_store(&user_id)
        .ok_or_else(|| anyhow::anyhow!("user '{user_id}' is not active"))
        .and_then(|store| store.remove_remote(&name))
    {
        Ok(_) => {
            let _ = host.events().publish(Event::with_payload(
                EventCategory::Storage,
                EventLevel::Info,
                format!("Remote removed: {user_id}/{name}"),
                json!({ "user_id": user_id, "name": name }),
            )
            .in_scope(EventScope::User(user_id.clone())));
            Ok(UserResponse::Ok)
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

pub async fn remote_list(
    host: &dyn FileHost,
    user_id: String,
) -> io::Result<UserResponse> {
    match host
        .user_store(&user_id)
        .ok_or_else(|| anyhow::anyhow!("user '{user_id}' is not active"))
        .map(|store| store.list_remotes())
    {
        Ok(remotes) => Ok(UserResponse::RemoteList { remotes }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

pub async fn remote_cache_clear(
    _host: &dyn FileHost,
    user_id: String,
    name: String,
) -> io::Result<UserResponse> {
    // Not wired to `CachedObjectStorage`: this only acknowledges.
    eprintln!("RemoteCacheClear: {user_id}/{name} (no-op until Phase 5)");
    Ok(UserResponse::Ok)
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

pub async fn sync_mount(
    db: &Arc<SqlitePool>,
    host: &dyn FileHost,
    user_id: String,
    mount: String,
    remote: String,
    direction: Option<SyncDirection>,
) -> io::Result<UserResponse> {
    let Some(store) = host.user_store(&user_id) else {
        return Ok(UserResponse::Error {
            message: format!("user '{}' not found", user_id),
        });
    };
    // A drive is a remote by the id of the node it is reached through. The
    // enrolment records the drive; the remote — the peer storage opened to the
    // vault — is derivable from that record and nothing else, so naming a
    // drive's node here opens it, and no client has to know that a `remote add`
    // stands between `drive enrol` and `sync`: the line the product prints
    // after admitting a vault — "run `sync <id>`" — works as typed.
    //
    // Only a drive. A name that is no remote yet is handed to
    // `remote_add_kotton` as typed, and it alone resolves it, through the one
    // resolver over the rows the drive record names (`Reach::Drives`,
    // kottonllc/kotton#597, 37A): so `sync <name>` and `remote add <name>` open
    // the same node, or refuse in the same words, and `sync` names the drive
    // because a device is not in reach, not because of a rule of its own. Its
    // refusal is the answer here, word for word.
    if !store.list_remotes().contains(&remote) {
        if let UserResponse::Error { message } =
            remote_add_kotton(db, host, user_id.clone(), remote.clone(), remote.clone(), remote.clone()).await?
        {
            return Ok(UserResponse::Error { message });
        }
    }
    // Records ride the same pass as objects, so a manual `kotton sync`
    // converges the record store too, not just files.
    match host.sync_mount(&user_id, &mount, &remote, direction)
        .await
    {
        Ok(result) => {
            let _ = host.events().publish(Event::with_payload(
                EventCategory::Storage,
                EventLevel::Info,
                format!(
                    "Sync complete: {user_id}\u{2194}{remote}: \
                     pushed={}, pulled={}, skipped={}",
                    result.pushed, result.pulled, result.skipped
                ),
                json!({
                    "user_id": user_id,
                    "mount": mount,
                    "remote": remote,
                    "pushed": result.pushed,
                    "pulled": result.pulled,
                    "skipped": result.skipped,
                }),
            ));
            Ok(UserResponse::SyncComplete {
                pushed: result.pushed,
                pulled: result.pulled,
                skipped: result.skipped,
                transfers: result.transfers,
            })
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host that answers nothing: any question a handler asks of it fails
    /// the test, so a handler that returns has asked nothing.
    struct AsksNothing;

    impl StoreHost for AsksNothing {
        fn events(&self) -> &Arc<kotton_diag::service::EventBus> {
            unreachable!("the host was asked for its events")
        }
        fn mount_domain(&self, _: &str, _: &str) -> io::Result<Option<String>> {
            unreachable!("the host was asked for a mount's domain")
        }
        fn pin_mount_domain(&self, _: &str, _: &str, _: &str) -> io::Result<()> {
            unreachable!("the host was asked to pin a domain")
        }
        fn cek_domain_id(&self, _: &str, _: Option<&kotton_store::runtime::user::UserStore>) -> Option<String> {
            unreachable!("the host was asked for a key domain")
        }
        fn user_store(&self, _: &str) -> Option<Arc<kotton_store::runtime::user::UserStore>> {
            unreachable!("the host was asked for a store")
        }
    }

    /// A host that records the node a remote is opened to and opens none, over
    /// the person's store where it is given one (`sync` asks for it first).
    #[derive(Default)]
    struct Dials(
        std::sync::Mutex<Vec<kotton_wire::peer::PairedNode>>,
        Option<Arc<kotton_store::runtime::user::UserStore>>,
    );

    impl StoreHost for Dials {
        fn events(&self) -> &Arc<kotton_diag::service::EventBus> {
            unreachable!("the host was asked for its events")
        }
        fn mount_domain(&self, _: &str, _: &str) -> io::Result<Option<String>> {
            unreachable!("the host was asked for a mount's domain")
        }
        fn pin_mount_domain(&self, _: &str, _: &str, _: &str) -> io::Result<()> {
            unreachable!("the host was asked to pin a domain")
        }
        fn cek_domain_id(&self, _: &str, _: Option<&kotton_store::runtime::user::UserStore>) -> Option<String> {
            unreachable!("the host was asked for a key domain")
        }
        fn user_store(&self, _: &str) -> Option<Arc<kotton_store::runtime::user::UserStore>> {
            self.1.clone()
        }
    }

    #[async_trait::async_trait]
    impl FileHost for Dials {
        async fn sync_mount(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<kotton_wire::ipc::SyncDirection>,
        ) -> anyhow::Result<kotton_wire::remote::SyncResult> {
            unreachable!("the host was asked to sync")
        }
        async fn open_peer_storage(
            &self,
            node: kotton_wire::peer::PairedNode,
            _: &str,
            _: Option<&kotton_store::runtime::user::UserStore>,
        ) -> anyhow::Result<Arc<dyn kotton_sys::store::SyncableStore>> {
            self.0.lock().unwrap().push(node);
            anyhow::bail!("not dialled in a test")
        }
    }

    /// **`remote add` and `sync` resolve a name through the one resolver, over the
    /// rows the drive record names** (kottonllc/kotton#610; kottonllc/kotton#597, 29A,
    /// 37A): for each name, `remote add <name>` and `sync <name>` dial the same node or
    /// none, and answer in the same words. A drive's node is named by its label or its
    /// DID as stored, each whole; a label a drive and a device both carry names the
    /// drive; a drive's label that is another row's DID names the drive; a label two
    /// drives carry is refused with the DIDs that tell them apart and opens nothing; a
    /// device, by its DID or by a label two devices carry, is refused as a device; a
    /// name that is no row's is refused as naming nothing.
    #[tokio::test]
    async fn remote_add_resolves_its_name_through_the_one_resolver() {
        let dir = tempfile::tempdir().unwrap();
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("agent.db")).create_if_missing(true);
        let db = Arc::new(SqlitePool::connect_with(options).await.unwrap());
        crate::db::MIGRATOR.run(db.as_ref()).await.unwrap();
        let key = |seed: u8| kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[seed; 32]));
        let did = |k: &kotton_crypto::ed25519::VerifyingKey| kotton_crypto::DidKeyMethod::from_public_key(k).to_string();
        let insert = |id: String, k: kotton_crypto::ed25519::VerifyingKey, drive: bool| {
            let db = Arc::clone(&db);
            async move {
                kotton_peer::daemon::db::insert_paired_node(&db, &id, "alice", &k, "[]", 0, None).await.unwrap();
                if drive {
                    kotton_peer::daemon::drives::record(&db, "alice", k.as_bytes()).await.unwrap();
                }
            }
        };
        let (vault, laptop, phone) = (key(51), key(52), key(53));
        let (shared_drive, shared_device, labelled_by_did, first, second) = (key(54), key(55), key(56), key(57), key(58));
        insert("home vault".into(), vault, true).await;
        insert("twin".into(), laptop, false).await;
        insert("twin".into(), phone, false).await;
        insert("shared".into(), shared_drive, true).await;
        insert("shared".into(), shared_device, false).await;
        insert(did(&laptop), labelled_by_did, true).await;
        insert("pair".into(), first, true).await;
        insert("pair".into(), second, true).await;

        let store_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            kotton_store::runtime::user::UserStore::create(
                "alice",
                "did:key:zAlice",
                store_dir.path().to_path_buf(),
                kotton_store::runtime::UserKeys::new(Some(kotton_crypto::derive_cek(&[7u8; 32]))),
                &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
            )
            .unwrap(),
        );
        let dialled = |host: &Dials| host.0.lock().unwrap().iter().map(|n| n.device_did.to_string()).collect::<Vec<_>>();
        let error = |said: UserResponse| match said {
            UserResponse::Error { message } => message,
            other => panic!("{other:?}"),
        };
        let both = |name: String| {
            let (db, store) = (Arc::clone(&db), Arc::clone(&store));
            async move {
                let host = Dials(Default::default(), Some(Arc::clone(&store)));
                let backend = RemoteBackend::Kotton { peer_did: name.clone(), label: "vault".into() };
                let added = error(remote_add(&db, &host, "alice".into(), "vault".into(), backend).await.unwrap());
                let added = (added, dialled(&host));
                let host = Dials(Default::default(), Some(store));
                let synced = error(sync_mount(&db, &host, "alice".into(), "local".into(), name.clone(), None).await.unwrap());
                let synced = (synced, dialled(&host));
                assert_eq!(added, synced, "{name}: `remote add` and `sync` gave two answers");
                added
            }
        };

        for (name, opens) in [
            ("home vault".to_string(), did(&vault)),
            (did(&vault), did(&vault)),
            ("shared".to_string(), did(&shared_drive)),
            (did(&laptop), did(&labelled_by_did)),
        ] {
            let (said, dialled) = both(name.clone()).await;
            assert_eq!(dialled, vec![opens], "{name}: {said}");
            assert!(said.starts_with("peer connection failed"), "{name}: {said}");
        }
        let (said, dialled) = both("pair".into()).await;
        assert!(said.contains("is the label of 2 of your drives"), "{said}");
        assert!(said.contains(&did(&first)) && said.contains(&did(&second)), "{said}");
        assert!(dialled.is_empty());
        for name in [did(&phone), "twin".to_string()] {
            let (said, dialled) = both(name.clone()).await;
            assert!(said.contains("is not one of your drives"), "{name}: {said}");
            assert!(dialled.is_empty(), "{name}");
        }
        let (said, dialled) = both("nobody".into()).await;
        assert!(said.contains("no paired node named 'nobody'"), "{said}");
        assert!(dialled.is_empty());
    }

    /// A `ListSealed` prefix that is not canonical is refused where it
    /// enters, with the `NotCanonical` text, before the host is asked for a
    /// store (kotton #275).
    #[tokio::test]
    async fn a_list_prefix_that_is_not_canonical_is_refused_before_any_store_is_asked() {
        for (prefix, why) in [
            ("../x", "a component is `.` or `..`"),
            ("x/../y", "a component is `.` or `..`"),
            ("/x", "it starts with `/`"),
            ("x/", "a component is empty"),
        ] {
            let resp = list_sealed(&AsksNothing, "alice".into(), "local".into(), prefix.into())
                .await
                .unwrap();
            match resp {
                UserResponse::Error { message } => {
                    assert_eq!(message, format!("storage key {prefix:?} refused: {why}"))
                }
                other => panic!("{prefix:?} was answered: {other:?}"),
            }
        }
    }

    const MIB: u64 = 1024 * 1024;

    fn transfers() -> SealedReassembly {
        Arc::default()
    }

    /// `sender`'s chunk of `object` at `offset`, held to `in_flight`.
    async fn send(map: &SealedReassembly, in_flight: &Arc<InFlight>, sender: &str, object: &str, chunk: &[u8], offset: u64, total: u64) -> ChunkOutcome {
        send_for("alice", map, in_flight, sender, object, chunk, offset, total).await
    }

    /// [`send`], for `user_id`.
    #[allow(clippy::too_many_arguments)]
    async fn send_for(user_id: &str, map: &SealedReassembly, in_flight: &Arc<InFlight>, sender: &str, object: &str, chunk: &[u8], offset: u64, total: u64) -> ChunkOutcome {
        let key = sealed_transfer(user_id, "local", object, "hash", sender);
        accept_chunk(map, &key, chunk, offset, total, None, Some(in_flight)).await
    }

    fn refused(outcome: ChunkOutcome, why: &str) {
        match outcome {
            ChunkOutcome::Reject(said) => assert!(said.starts_with(why), "{said}"),
            ChunkOutcome::NeedMore => panic!("a transfer past {why:?} was begun"),
            _ => panic!("the transfer completed"),
        }
    }

    const DEVICE_FULL: &str = "this device has as many bytes in progress";
    const PERSON_FULL: &str = "this person's devices have as many bytes in progress";
    const HOST_FULL: &str = "this host has as many bytes in progress";

    /// **A device whose transfers in progress reach its share is refused one
    /// more, and another device is not.** An object that arrives whole is taken
    /// from the first all the same, what it has in progress goes on, and a
    /// transfer it begins again is counted once.
    #[tokio::test]
    async fn a_device_at_its_share_of_the_hosts_memory_is_refused_one_more_transfer_and_another_device_is_not() {
        let (map, held) = (transfers(), InFlight::new(2 * InFlight::DEFAULT));
        for object in ["a", "b", "b"] {
            assert!(matches!(send(&map, &held, "laptop", object, b"x", 0, 128 * MIB).await, ChunkOutcome::NeedMore), "{object}");
        }
        refused(send(&map, &held, "laptop", "c", b"x", 0, 2).await, DEVICE_FULL);
        assert!(matches!(send(&map, &held, "phone", "c", b"x", 0, 2).await, ChunkOutcome::NeedMore), "another device");
        assert!(matches!(send(&map, &held, "laptop", "c", b"xy", 0, 2).await, ChunkOutcome::Complete(..)), "whole in one chunk");
        assert!(matches!(send(&map, &held, "laptop", "a", b"y", 1, 128 * MIB).await, ChunkOutcome::NeedMore), "what is in progress");
    }

    /// **One person's devices together are held to half the host's number**, and
    /// another person's device is taken while theirs wait; a transfer of theirs
    /// that ends makes room for the next. The share is never less than one object
    /// of the largest size, nor more than the host's number; a host with no
    /// number holds one person to none.
    #[tokio::test]
    async fn two_devices_of_one_person_at_the_persons_share_are_refused_one_more_and_another_persons_is_not() {
        let (map, held) = (transfers(), InFlight::new(InFlight::DEFAULT));
        for device in ["laptop", "phone"] {
            assert!(matches!(send(&map, &held, device, "a", b"x", 0, 128 * MIB).await, ChunkOutcome::NeedMore), "{device}");
        }
        for device in ["laptop", "phone", "tablet"] {
            refused(send(&map, &held, device, "b", b"x", 0, 2).await, PERSON_FULL);
        }
        let bobs = send_for("bob", &map, &held, "bobs", "a", b"x", 0, MAX_SEALED_OBJECT_BYTES).await;
        assert!(matches!(bobs, ChunkOutcome::NeedMore), "another person's device");
        refused(send(&map, &held, "phone", "a", b"y", 7, 128 * MIB).await, "out-of-order");
        assert!(matches!(send(&map, &held, "tablet", "b", b"x", 0, 128 * MIB).await, ChunkOutcome::NeedMore), "in the room it left");

        for (host, person) in [
            (1024 * MIB, 512 * MIB),
            (512 * MIB, 256 * MIB),
            (511 * MIB, 256 * MIB),
            (257 * MIB, 256 * MIB),
            (256 * MIB, 256 * MIB),
            (10, 10),
            // No number: more than any device's transfers come to.
            (0, u64::MAX / 2),
        ] {
            assert_eq!(InFlight::new(host).person, person, "a host of {host}");
        }
    }

    /// **A transfer touched every minute still ends at the total time**, and
    /// gives its bytes back to the host's memory and to the person's room. One
    /// that no host counts goes on.
    #[tokio::test(start_paused = true)]
    async fn a_transfer_touched_every_minute_ends_at_the_total_time_and_gives_its_bytes_back() {
        let (map, held) = (transfers(), InFlight::new(200));
        let own = sealed_transfer("bob", "local", "a", "hash", "bobs");
        let minutes = TRANSFER_TTL.as_secs() / 60;
        for minute in 0..minutes {
            assert!(matches!(send(&map, &held, "laptop", "a", b"x", minute, 200).await, ChunkOutcome::NeedMore), "at minute {minute}");
            assert!(matches!(accept_chunk(&map, &own, b"x", minute, 200, None, None).await, ChunkOutcome::NeedMore));
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert_eq!(open_bytes(&map, "alice").await, 0, "still counted toward the person's room");
        refused(send(&map, &held, "laptop", "a", b"x", minutes, 200).await, "no transfer in progress");
        assert!(matches!(accept_chunk(&map, &own, b"x", minutes, 200, None, None).await, ChunkOutcome::NeedMore), "one no host counts");
        assert!(held.held.lock().unwrap().is_empty(), "its bytes did not come back");
        assert!(matches!(send(&map, &held, "phone", "a", b"x", 0, 200).await, ChunkOutcome::NeedMore));
    }

    /// **All devices together are held to the host's number**, and an object
    /// counts until it is let go, past its last chunk. A host with no number
    /// still holds each device to its share.
    #[tokio::test]
    async fn every_device_together_is_held_to_the_hosts_number() {
        let (map, held) = (transfers(), InFlight::new(10));
        assert!(matches!(send(&map, &held, "laptop", "a", b"abc", 0, 6).await, ChunkOutcome::NeedMore));
        assert!(matches!(send(&map, &held, "phone", "a", b"x", 0, 4).await, ChunkOutcome::NeedMore));
        refused(send(&map, &held, "tablet", "a", b"x", 0, 2).await, HOST_FULL);
        let landing = send(&map, &held, "laptop", "a", b"def", 3, 6).await;
        assert!(matches!(landing, ChunkOutcome::Complete(..)));
        refused(send(&map, &held, "tablet", "a", b"x", 0, 2).await, HOST_FULL);
        drop(landing);
        assert!(matches!(send(&map, &held, "tablet", "a", b"x", 0, 6).await, ChunkOutcome::NeedMore), "its bytes came back");

        let (map, none) = (transfers(), InFlight::new(0));
        for device in ["laptop", "phone", "tablet"] {
            assert!(matches!(send(&map, &none, device, "a", b"x", 0, MAX_SEALED_OBJECT_BYTES).await, ChunkOutcome::NeedMore));
        }
        refused(send(&map, &none, "laptop", "b", b"x", 0, 2).await, DEVICE_FULL);
    }

    /// **A transfer abandoned for the reaping time gives its bytes back**, to
    /// the host's memory and to the person's room; one still being sent keeps
    /// them.
    #[tokio::test]
    async fn an_abandoned_transfer_gives_its_bytes_back() {
        let (map, held) = (transfers(), InFlight::new(10));
        assert!(matches!(send(&map, &held, "laptop", "a", b"x", 0, 6).await, ChunkOutcome::NeedMore));
        assert!(matches!(send(&map, &held, "phone", "a", b"x", 0, 4).await, ChunkOutcome::NeedMore));
        assert_eq!((open_bytes(&map, "alice").await, open_bytes(&map, "bob").await), (10, 0));
        for (key, open) in map.lock().await.iter_mut() {
            if key.4.as_deref() == Some("laptop") {
                open.last_touch = Instant::now().checked_sub(REASSEMBLY_TTL).expect("a clock older than the reaping time");
            }
        }
        assert_eq!(open_bytes(&map, "alice").await, 4);
        assert!(matches!(send(&map, &held, "tablet", "a", b"x", 0, 6).await, ChunkOutcome::NeedMore), "the bytes given back");
        refused(send(&map, &held, "laptop", "b", b"x", 0, 2).await, HOST_FULL);
    }
}
