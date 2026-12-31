// SPDX-License-Identifier: AGPL-3.0-or-later
//! Assembling a user's sealed storage stack.
//!
//! Every layer this builds — `LocalObjectStorage`, `EncryptedObjectStorage`,
//! `SealedOnlyStorage`, `BlindedObjectStorage`, `PackedObjectStorage` — lives in
//! this crate, so the assembly does too, beside its own parts.
//!
//! The filesystem arrives as a parameter rather than being named here. `core/fs`
//! is a dev-dependency of this crate and deliberately not a real one: naming
//! `OsFilesystem` would bake "there is a host OS" into the storage domain and
//! foreclose the bare-metal path. The caller that
//! knows it is running on an OS is the one that says so.
//!
//! This is the one place key material is *used to construct* rather than merely
//! carried: `store` builds the sealed stack, and every domain above it operates on the result
//! without ever seeing a key. The order is what `cargo xtask blindness-check`
//! defends one layer down — sealing decorators wrap the backend, never the
//! reverse.

use std::sync::Arc;

use kotton_context::LogIdentity;
use kotton_wire::remote::KeyFormat;
use kotton_sys::fs::Filesystem;
use kotton_sys::store::{
    Backing, ObjectMetadata, ObjectStorage, ObjectStorageResult, SealedObjectAccess, SyncableStore,
};

use crate::provider::{
    BlindedObjectStorage, EncryptedObjectStorage, LocalObjectStorage, PackedObjectStorage,
    RetiringTree, SealedOnlyStorage, StandingStore,
};

/// Build a filesystem-backed store in a user's key domains: sealed under `cek`,
/// keyed under `path_key`, packed under `K_pack`.
///
/// A free function because `UserRuntime::new` needs it before a `UserRuntime`
/// exists. Keeping one implementation is the point — a divergence between
/// startup and runtime mount construction is what would leave `kotton remote
/// add --local` writing plaintext to disk.
pub fn build_local_store<F: Filesystem + 'static>(
    path: std::path::PathBuf,
    filesystem: F,
    cek: Option<[u8; 32]>,
    path_key: Option<[u8; 32]>,
    log: Option<&LogIdentity>,
    format: KeyFormat,
) -> Arc<dyn SyncableStore> {
    let backing = crate::shelf::dir_backing(&path);
    build_sealed_store(
        LocalObjectStorage::new(path, filesystem),
        &backing,
        cek,
        path_key,
        log,
        format,
    )
}

/// Build the sealed stack over any shelf: the same layers
/// `build_local_store` puts over a directory, over whatever `backend` is — a
/// bucket, a directory, memory. The stack does not know and the shelf does not
/// get to know; every byte that reaches `backend` is sealed by a layer above
/// it or refused by `SealedOnlyStorage`.
///
/// `backing` is where `backend` rests, as the shelves that opened it name it
/// (`Shelves::backing`). Every pack store this process builds over one
/// backing keeps its rules in one place (`PackedObjectStorage::over`), so a
/// stack built again over a backing a live stack rests on is the same pack
/// store to it. A keyless store shares the lock packs land under the same way.
pub fn build_sealed_store<B: SyncableStore + 'static>(
    backend: B,
    backing: &Backing,
    cek: Option<[u8; 32]>,
    path_key: Option<[u8; 32]>,
    log: Option<&LogIdentity>,
    format: KeyFormat,
) -> Arc<dyn SyncableStore> {
    let sealed: Arc<dyn SyncableStore> = match cek {
        Some(key) => Arc::new(EncryptedObjectStorage::new(backend, key)),
        // No key means this node cannot encrypt, so it must not accept content.
        // It previously got a bare `LocalObjectStorage`, which wrote plaintext —
        // correct for a blind storage node holding foreign sealed blobs, silently
        // wrong for a node whose key is merely absent. `SealedOnlyStorage`
        // refuses plaintext `get`/`put` and forwards the sealed path, so the two
        // cases stop sharing a behaviour.
        None => Arc::new(SealedOnlyStorage::new(backend, backing)),
    };

    // No path key means no `master_secret` on this node — a blind storage node, or a
    // dev store with no keys at all. Such a node holds only material sealed
    // elsewhere and has nothing of its own to blind or pack; packs a peer
    // pushes rest here as opaque sealed objects.
    let (Some(path_key), Some(cek)) = (path_key, cek) else {
        return sealed;
    };

    let packed = packed_stack(sealed, backing, cek, path_key, format);
    // A node with no log identity still packs; it simply appends no history.
    // That is the blind-storage case: it carries segments others
    // wrote and can open none of them.
    Arc::new(match log {
        Some(l) => packed.with_log(l.writer_did.clone(), l.k_log),
        None => packed,
    })
}

/// A retiring tree's stack (`RetiringTree`), as [`build_retiring_tree`] builds it.
pub type SealedRetiringTree = RetiringTree<BlindedObjectStorage<ArcStore>>;

/// Build the sealed stack of a **retiring tree** over `backend`, which rests
/// on `backing`: the layers [`build_sealed_store`] puts over a shelf, under
/// the keys that tree is sealed under (`cek`, `path_key`), with a pack store
/// on top that takes no write but a cache fill.
///
/// `k_log` is the log key of the tree's own keys, derived beside `cek` from
/// the same pair: with it the tree opens its own history, as it opens its
/// own packs, and an opening carries its segments; without it an opening
/// over a tree with a log refuses and writes nothing. No standing store is
/// handed it.
///
/// Its pack store keeps its rules with every store of this process over
/// `backing` under the tree's pack key, so a retiring tree is one pack store
/// per backing as every other store is.
pub fn build_retiring_tree<B: SyncableStore + 'static>(
    backend: B,
    backing: &Backing,
    cek: [u8; 32],
    path_key: [u8; 32],
    k_log: Option<[u8; 32]>,
    format: KeyFormat,
) -> Arc<SealedRetiringTree> {
    let sealed: Arc<dyn SyncableStore> = Arc::new(EncryptedObjectStorage::new(backend, cek));
    let blinded = blinded_stack(sealed, path_key, format);
    let tree = RetiringTree::over(blinded, kotton_crypto::derive_pack_key(&cek), backing);
    Arc::new(match k_log {
        Some(k_log) => tree.with_log(k_log),
        None => tree,
    })
}

/// A standing store's stack (`StandingStore`), as [`build_standing_store`]
/// builds it.
pub type SealedStandingStore = StandingStore<BlindedObjectStorage<ArcStore>>;

/// Build a **standing store** over `backend`, which rests on `backing`: the
/// sealed stack [`build_sealed_store`] builds under the standing keys, with
/// each retiring tree in `retiring` beneath it, by the generation of the keys
/// it is under (each from [`build_retiring_tree`]).
///
/// The one door to the opening ([`StandingStore::open`]): until the standing
/// shelf holds a commit, the retiring tree of the highest generation given is
/// the store and every write is refused. The standing tree and each retiring
/// tree are stores over backings of their own, one pack store per backing;
/// this store holds none of a retiring tree's keys.
pub fn build_standing_store<B: SyncableStore + 'static>(
    backend: B,
    backing: &Backing,
    cek: [u8; 32],
    path_key: [u8; 32],
    log: Option<&LogIdentity>,
    format: KeyFormat,
    retiring: &[(u64, Arc<SealedRetiringTree>)],
) -> Arc<SealedStandingStore> {
    let sealed: Arc<dyn SyncableStore> = Arc::new(EncryptedObjectStorage::new(backend, cek));
    let mut packed = packed_stack(sealed, backing, cek, path_key, format);
    for (generation, tree) in retiring {
        packed = packed.with_retiring(*generation, Arc::clone(tree));
    }
    let packed = match log {
        Some(l) => packed.with_log(l.writer_did.clone(), l.k_log),
        None => packed,
    };
    Arc::new(StandingStore::new(packed))
}

/// The blinded layer over `sealed`, reading plaintext keys mid-migration.
fn blinded_stack(
    sealed: Arc<dyn SyncableStore>,
    path_key: [u8; 32],
    format: KeyFormat,
) -> BlindedObjectStorage<ArcStore> {
    let blinded = BlindedObjectStorage::new(ArcStore(sealed), path_key);
    match format {
        // Mid-migration reads fall back to plaintext keys; the pack layer is
        // still safe to stack on top, because a packing pass over an
        // unmigrated store fails loudly at enumeration rather than packing
        // around the stragglers.
        KeyFormat::Plain => blinded.with_plaintext_fallback(),
        KeyFormat::Blinded => blinded,
    }
}

/// The pack layer over the blinded layer over `sealed`, its rules kept with
/// every store of this process over `backing` ([`PackedObjectStorage::over`]).
fn packed_stack(
    sealed: Arc<dyn SyncableStore>,
    backing: &Backing,
    cek: [u8; 32],
    path_key: [u8; 32],
    format: KeyFormat,
) -> PackedObjectStorage<BlindedObjectStorage<ArcStore>> {
    PackedObjectStorage::over(
        blinded_stack(sealed, path_key, format),
        kotton_crypto::derive_pack_key(&cek),
        backing,
    )
}

/// Lets an already-erased `Arc<dyn SyncableStore>` be wrapped again.
///
/// `BlindedObjectStorage<S>` is generic over a concrete `S`, but the layer below
/// it here is already a trait object — whether the store is encrypted is decided
/// before whether it is blinded. This forwards the traits through the `Arc` so
/// the two decisions stay independent.
pub struct ArcStore(pub Arc<dyn SyncableStore>);

#[async_trait::async_trait]
impl ObjectStorage for ArcStore {
    async fn get(&self, key: &std::path::Path) -> ObjectStorageResult<bytes::Bytes> {
        self.0.get(key).await
    }
    async fn put(&self, key: &std::path::Path, data: &[u8]) -> ObjectStorageResult<()> {
        self.0.put(key, data).await
    }
    // Forwarded, not defaulted: the defaults would re-derive a range, a page and
    // a streaming ingest from *this* wrapper's whole-object view, throwing away
    // whatever the erased store can actually do.
    async fn get_range(
        &self,
        key: &std::path::Path,
        offset: u64,
        length: u64,
    ) -> ObjectStorageResult<(bytes::Bytes, u64)> {
        self.0.get_range(key, offset, length).await
    }
    async fn opened_whole(&self, key: &std::path::Path) -> ObjectStorageResult<Option<u64>> {
        self.0.opened_whole(key).await
    }
    async fn list_page(&self, dir: &std::path::Path, after: Option<&str>, limit: usize) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.0.list_page(dir, after, limit).await
    }
    async fn begin_stream(
        &self,
        key: &std::path::Path,
    ) -> ObjectStorageResult<Option<Box<dyn kotton_sys::store::ObjectSink>>> {
        self.0.begin_stream(key).await
    }
    async fn delete(&self, key: &std::path::Path) -> ObjectStorageResult<()> {
        self.0.delete(key).await
    }
    async fn list(&self, prefix: &std::path::Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.0.list(prefix).await
    }
    async fn metadata(&self, key: &std::path::Path) -> ObjectStorageResult<ObjectMetadata> {
        self.0.metadata(key).await
    }
    fn backend_name(&self) -> &str {
        self.0.backend_name()
    }
}


#[async_trait::async_trait]
impl SealedObjectAccess for ArcStore {
    async fn get_sealed(&self, key: &std::path::Path) -> ObjectStorageResult<bytes::Bytes> {
        self.0.get_sealed(key).await
    }
    async fn get_sealed_range(&self, key: &std::path::Path, offset: u64, length: u64) -> ObjectStorageResult<(bytes::Bytes, u64)> {
        self.0.get_sealed_range(key, offset, length).await
    }
    async fn put_sealed(&self, key: &std::path::Path, blob: &[u8]) -> ObjectStorageResult<()> {
        self.0.put_sealed(key, blob).await
    }
    // The defaults would re-derive these from this wrapper's logical view —
    // forward them so the erased store's own storage-space semantics survive.
    async fn delete_sealed(&self, key: &std::path::Path) -> ObjectStorageResult<()> {
        self.0.delete_sealed(key).await
    }
    async fn list_sealed(
        &self,
        prefix: &std::path::Path,
    ) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.0.list_sealed(prefix).await
    }
    async fn open_sealed(&self, key: &std::path::Path, blob: &[u8]) -> ObjectStorageResult<bytes::Bytes> {
        self.0.open_sealed(key, blob).await
    }
    async fn migrate_blinding(&self) -> ObjectStorageResult<usize> {
        self.0.migrate_blinding().await
    }
    async fn pack_loose(
        &self,
    ) -> ObjectStorageResult<Option<kotton_sys::store::PackSummary>> {
        self.0.pack_loose().await
    }
}
