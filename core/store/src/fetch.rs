// SPDX-License-Identifier: AGPL-3.0-or-later
//! **Fetch on open**: a pack this device does not hold is fetched from where
//! the person's things live when something reads it (kotton #55, pins).
//!
//! A device keeps a drive's index always and its content as its person chose
//! ("a device keeps what its person chose"; on demand "fetches on open").
//! The index names every file and the content packs that hold it
//! (`crate::packed::CONTENT_PACK_PREFIX`); a content pack a device was not
//! told to keep whole is not fetched by a sync pass. When anything reads a
//! file whose content is in such a pack — a person's `cat`, an app, the
//! daemon's own verification of a chunk a new write reuses — the read reaches
//! the shelf, the shelf has no such pack, and this layer asks the
//! [`PackSource`] the host lent the store for it, keeps it, and answers.
//!
//! **What is never fetched here: the index, and the claims in it.** A pass
//! pulls every index pack before anything consults a pin setting or a
//! whole-keeper claim (kotton #171; kotton-protocol #26), and this layer is
//! for content packs alone. The index packs carry the history log, the
//! manifests and the person's record segments — among them each device's
//! whole-keeper claim, one small sealed record per device and drive it keeps
//! whole (`kotton_device::users::pins`) — so a device always holds every claim
//! its passes have brought, and nothing a setting or a claim says can withhold
//! the index from it. Pin settings are not here at all: they are each device's
//! own, in its own database, and never in a drive. What this layer fetches is
//! what a device on demand chose not to keep; how many index packs it holds is
//! kotton #144's.
//!
//! **Where it sits, and why there.** At the very bottom of the stack, over the
//! shelf, so every layer above reads the pack exactly as if it had always been
//! here: the bytes it fetches are the sealed pack the drive holds, verbatim,
//! and are opened by the same layers that open a pack synced in a pass. It
//! sees only storage keys under `_pack/`, each admitted before it was built:
//! a pack id a manifest or superblock names is admitted where it is decoded
//! ([`crate::packed::PackId`], kotton #273), and a key a sync pass lists
//! where it is listed ([`crate::StorageKey`], kotton #265), so a manifest
//! naming `_pack/../x` asks no drive for anything. A pack's name says nothing about
//! what is in it, and the source is asked for nothing else — not a path, not a
//! file. What the drive learns is that this device asked for one pack — and,
//! unlike a pass, *when*: a fetch is timed to a read, often a person's, so the
//! drive learns when a device opened something it does not keep, and which
//! pack. That is the cost of keeping on demand, which the protocol's storage
//! model chooses; a device that keeps a drive whole pays none of it.
//!
//! **Not found is an answer; a failed fetch is not** (kotton #410). A miss
//! here is answered one of three ways:
//!
//! - **The pack fetched**: kept, and read as if it had always been here. A
//!   fetch takes time, and the pack may have landed here meanwhile, from a
//!   pass or from another read's fetch: then the one held stays, the fetched
//!   copy is dropped, and the read is answered from the one held.
//! - **Not found** ([`ObjectStorageError::NotFound`]): the source was asked
//!   and every drive it reached said it holds no such pack — including a
//!   source with no drive to ask. That is a finding about the pack, and a
//!   caller may act on it: compaction's check reads a manifest pack held
//!   nowhere as a generation that holds nothing (`crate::packed`'s
//!   `held_generation`).
//! - **A backend error** ([`ObjectStorageError::BackendError`]): the fetch
//!   failed — the drive could not be reached, did not answer in time, or
//!   answered with an error. It says nothing about whether the pack exists,
//!   and carries both the miss here and why the fetch failed. A caller that
//!   would delete on "not found" refuses on this instead, and so compaction
//!   with the drive down deletes nothing.
//!
//! **Offline.** A write on a device that cannot reach a drive fails, with
//! the fetch's error, when it reuses a chunk whose pack this device does not
//! hold: the commit reads back every chunk the new state depends on, the
//! reused one included (`crate::packed`'s `commit_new_state`), and that read
//! is a fetch the drive did not answer. An overwrite of a file kept on
//! demand, unopened, offline, is that case.
//!
//! **A retiring tree's shelf.** A retiring tree (`crate::packed::RetiringTree`)
//! takes no write, and a pack this layer keeps beneath it is not one: the
//! shelf keeps what the drive's tree under the same keys already holds,
//! verbatim, as a cache of it. That is the one change a read makes to a
//! retiring shelf. A host that lends a source beneath a retiring shelf lends
//! the one that reaches that tree; no host lends one yet.
//!
//! **Who lends the source.** The store cannot dial a vault — it does not know
//! one exists — so the daemon that hosts it lends one ([`PackSlot::lend`]),
//! once, for every user it makes resident. Until one is lent, a read of a
//! pack this device does not hold fails as it did before this layer existed:
//! not found. That is this shelf's own answer, the one it gave before any
//! drive could be asked, and the answer a store never lent a source must
//! give: a vault's own tree is a store of this kind, and its shelf is where
//! the drive's packs are, so a miss there is the drive holding nothing.

use async_trait::async_trait;
/// The bytes a [`PackSource`] hands back, named here so a source need not
/// depend on the crate that defines them.
pub use bytes::Bytes;
use kotton_sys::store::{
    Backing, ObjectMetadata, ObjectSink, ObjectStorage, ObjectStorageError, ObjectStorageResult,
    SealedObjectAccess, SyncableStore,
};
use std::path::Path;
use std::sync::{Arc, RwLock};

/// Somewhere a store's missing packs can be fetched from: the person's drives,
/// as the host reaches them.
#[async_trait]
pub trait PackSource: Send + Sync {
    /// The sealed pack stored under `key` in `user_id`'s first drive, as the
    /// drive holds it, or `None` when no drive this source reaches has it.
    async fn fetch(&self, user_id: &str, key: &str) -> anyhow::Result<Option<Bytes>>;
}

/// The one place a store's [`PackSource`] is lent: shared by the store and
/// the bottom layer of its `local` mount, so a source lent after the store was
/// built reaches the layer that reads.
#[derive(Clone, Default)]
pub struct PackSlot(Arc<RwLock<Option<Arc<dyn PackSource>>>>);

impl PackSlot {
    /// Lend `source` to every read of this store from now on.
    pub fn lend(&self, source: Arc<dyn PackSource>) {
        *self.0.write().unwrap() = Some(source);
    }

    fn source(&self) -> Option<Arc<dyn PackSource>> {
        self.0.read().unwrap().clone()
    }
}

/// The shelf of a `local` mount, with fetch on open beneath every layer
/// (module doc).
pub struct FetchOnMiss {
    inner: Arc<dyn SyncableStore>,
    user_id: String,
    slot: PackSlot,
    /// The lock a fetched pack lands under: the backing's one, which the
    /// sealed door of every store over it takes too (`crate::landing`).
    landing: Arc<crate::landing::Landing>,
}

impl FetchOnMiss {
    /// Over the shelf `inner`, which rests on `backing`: named as the store
    /// built over this layer names it, so a pack this layer fetches and one
    /// that store is handed land under one lock.
    pub fn new(inner: Arc<dyn SyncableStore>, user_id: &str, slot: PackSlot, backing: &Backing) -> Self {
        Self { inner, user_id: user_id.to_string(), slot, landing: crate::landing::Landing::of(backing) }
    }

    /// Whether `key` names a pack: the one thing this layer fetches.
    fn is_pack(key: &Path) -> bool {
        crate::packed::is_pack(&key.to_string_lossy())
    }

    /// `read`, and when it finds no pack here, the pack fetched, kept unless
    /// one landed meanwhile, and read again: not found only when no drive
    /// holds it, and a backend error when the fetch failed (module doc).
    async fn read_or_fetch<T, F, Fut>(&self, key: &Path, read: F) -> ObjectStorageResult<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = ObjectStorageResult<T>>,
    {
        match read().await {
            Err(ObjectStorageError::NotFound(missing)) if Self::is_pack(key) => {
                let Some(source) = self.slot.source() else {
                    return Err(ObjectStorageError::NotFound(missing));
                };
                let wanted = key.to_string_lossy().into_owned();
                match source.fetch(&self.user_id, &wanted).await {
                    Ok(Some(blob)) => {
                        // This shelf's own answer: `metadata` fetches nothing.
                        let kept = self.landing.if_absent(&*self.inner, self.inner.exists(key), key, &blob).await?;
                        tracing::debug!(user_id = %self.user_id, pack = %wanted, kept, "fetched a pack on open");
                        read().await
                    }
                    Ok(None) => Err(ObjectStorageError::NotFound(format!(
                        "{missing}: this device does not keep it, and no drive it reached holds it"
                    ))),
                    // Unreachable, or erroring: no finding about the pack
                    // (module doc), so never `NotFound`.
                    Err(e) => Err(ObjectStorageError::BackendError(format!(
                        "{missing}: this device does not keep it, and fetching it from a drive failed: {e:#}"
                    ))),
                }
            }
            other => other,
        }
    }
}

#[async_trait]
impl ObjectStorage for FetchOnMiss {
    async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        self.read_or_fetch(key, || self.inner.get(key)).await
    }
    async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        self.inner.put(key, data).await
    }
    async fn get_range(&self, key: &Path, offset: u64, length: u64) -> ObjectStorageResult<(Bytes, u64)> {
        self.read_or_fetch(key, || self.inner.get_range(key, offset, length)).await
    }
    async fn opened_whole(&self, key: &Path) -> ObjectStorageResult<Option<u64>> {
        self.inner.opened_whole(key).await
    }
    async fn list_page(&self, dir: &Path, after: Option<&str>, limit: usize) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.inner.list_page(dir, after, limit).await
    }
    async fn begin_stream(&self, key: &Path) -> ObjectStorageResult<Option<Box<dyn ObjectSink>>> {
        self.inner.begin_stream(key).await
    }
    async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
        self.inner.delete(key).await
    }
    async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.inner.list(prefix).await
    }
    async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
        self.inner.metadata(key).await
    }
    fn backend_name(&self) -> &str {
        self.inner.backend_name()
    }
}

#[async_trait]
impl SealedObjectAccess for FetchOnMiss {
    async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        self.read_or_fetch(key, || self.inner.get_sealed(key)).await
    }
    async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
        self.inner.put_sealed(key, blob).await
    }
    async fn delete_sealed(&self, key: &Path) -> ObjectStorageResult<()> {
        self.inner.delete_sealed(key).await
    }
    async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.inner.list_sealed(prefix).await
    }
}

/// A node's shelves, with fetch on open beneath the `local` mount — the tree
/// a device keeps of its person's first drive, and the only one a pass keeps
/// less than whole of. Every other mount is the node's shelf as it was.
pub struct FetchingShelves<'a> {
    pub inner: &'a dyn kotton_sys::store::Shelves,
    pub slot: PackSlot,
}

impl kotton_sys::store::Shelves for FetchingShelves<'_> {
    fn open(&self, user_id: &str, mount: &str, path: &Path) -> Arc<dyn SyncableStore> {
        let shelf = self.inner.open(user_id, mount, path);
        if mount == "local" {
            Arc::new(FetchOnMiss::new(shelf, user_id, self.slot.clone(), &self.inner.backing(user_id, mount, path)))
        } else {
            shelf
        }
    }

    /// The inner shelf's: fetching on a miss changes what is read, not where
    /// it rests.
    fn backing(&self, user_id: &str, mount: &str, path: &Path) -> Backing {
        self.inner.backing(user_id, mount, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryObjectStorage;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A backing these cases' shelves name. One lock for all of them holds
    /// nothing of any case back but a fill's one write.
    fn own() -> Backing {
        Backing::new("memory: a fetching shelf of a case's own")
    }

    struct Drive {
        held: MemoryObjectStorage,
        asked: AtomicUsize,
    }

    #[async_trait]
    impl PackSource for Drive {
        async fn fetch(&self, user_id: &str, key: &str) -> anyhow::Result<Option<Bytes>> {
            assert_eq!(user_id, "alice");
            self.asked.fetch_add(1, Ordering::SeqCst);
            match self.held.get_sealed(Path::new(key)).await {
                Ok(b) => Ok(Some(b)),
                Err(ObjectStorageError::NotFound(_)) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// **A pack this device does not keep is fetched when read, and kept.**
    /// Before a source is lent the read fails as it always did; once lent, the
    /// pack comes from the drive, verbatim, and the second read is answered
    /// here without asking. Anything that is not a pack is never asked for.
    #[tokio::test]
    async fn a_missing_pack_is_fetched_on_open_and_kept() {
        let held = MemoryObjectStorage::new();
        held.put_sealed(Path::new("_pack/cabc"), b"sealed pack").await.unwrap();
        held.put_sealed(Path::new("files-blinded"), b"not a pack").await.unwrap();
        let drive = Arc::new(Drive { held, asked: AtomicUsize::new(0) });
        let slot = PackSlot::default();
        let here = FetchOnMiss::new(Arc::new(MemoryObjectStorage::new()), "alice", slot.clone(), &own());

        assert!(matches!(here.get_sealed(Path::new("_pack/cabc")).await, Err(ObjectStorageError::NotFound(_))));
        slot.lend(drive.clone());
        assert_eq!(here.get(Path::new("_pack/cabc")).await.unwrap().as_ref(), b"sealed pack");
        assert_eq!(here.get_sealed(Path::new("_pack/cabc")).await.unwrap().as_ref(), b"sealed pack");
        assert_eq!(drive.asked.load(Ordering::SeqCst), 1, "a kept pack was fetched again");
        assert!(here.get_sealed(Path::new("files-blinded")).await.is_err(), "a file was fetched");
        match here.get_sealed(Path::new("_pack/gone")).await {
            Err(ObjectStorageError::NotFound(m)) => assert!(m.contains("no drive it reached holds it"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(drive.asked.load(Ordering::SeqCst), 2, "only packs are asked for");
    }

    /// A drive that cannot be reached.
    struct Unreachable;

    #[async_trait]
    impl PackSource for Unreachable {
        async fn fetch(&self, _user_id: &str, _key: &str) -> anyhow::Result<Option<Bytes>> {
            anyhow::bail!("the drive did not answer in time")
        }
    }

    /// **Not found is an answer; a failed fetch is not** (kotton #410). A
    /// drive reached that holds nothing, and a store with no source lent,
    /// answer not found; a fetch that failed answers a backend error carrying
    /// both the miss here and why the fetch failed, never not found.
    #[tokio::test]
    async fn only_a_drive_that_holds_nothing_answers_not_found() {
        let key = Path::new("_pack/cabc");

        let unlent = FetchOnMiss::new(Arc::new(MemoryObjectStorage::new()), "alice", PackSlot::default(), &own());
        assert!(matches!(unlent.get_sealed(key).await, Err(ObjectStorageError::NotFound(_))), "no source lent");

        let slot = PackSlot::default();
        slot.lend(Arc::new(Drive { held: MemoryObjectStorage::new(), asked: AtomicUsize::new(0) }));
        let empty = FetchOnMiss::new(Arc::new(MemoryObjectStorage::new()), "alice", slot, &own());
        match empty.get_sealed(key).await {
            Err(ObjectStorageError::NotFound(m)) => assert!(m.contains("no drive it reached holds it"), "{m}"),
            other => panic!("a drive that holds nothing: {other:?}"),
        }

        let slot = PackSlot::default();
        slot.lend(Arc::new(Unreachable));
        let down = FetchOnMiss::new(Arc::new(MemoryObjectStorage::new()), "alice", slot, &own());
        for read in [down.get_sealed(key).await, down.get(key).await, down.get_range(key, 0, 1).await.map(|(b, _)| b)] {
            match read {
                Err(ObjectStorageError::BackendError(m)) => {
                    assert!(m.contains("_pack/cabc"), "the miss here is not named: {m}");
                    assert!(m.contains("fetching it from a drive failed: the drive did not answer in time"), "{m}");
                }
                other => panic!("a drive that could not be reached: {other:?}"),
            }
        }
    }
}
