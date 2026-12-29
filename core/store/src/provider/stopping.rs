// SPDX-License-Identifier: AGPL-3.0-or-later
//! A store, and a filesystem, that a test can stop partway through a call.
//!
//! Both share one [`Stop`]. Armed with [`Stop::after`], the next `n` writes go
//! through and every write after them is refused, as if the process had
//! stopped there; [`Stop::resume`] lets writes through again. A stop refuses no
//! read, so a test reads exactly what a stopped call left behind. A write is
//! anything that changes what is held: a put or a delete for the store; a
//! write, create, delete, copy, move or sync for the filesystem.
//!
//! A store's writes, or its reads, can also be held: armed with
//! [`Stop::hold_after`] (or [`Stop::hold_read_after`]), the next `n` go through
//! and the one after waits, at [`Stop::held`], until [`Stop::release`] lets it
//! through, so a test can act while a call is partway. A read here is a
//! `get`.
//!
//! Two more holds have signals of their own, so they can wait beside the one
//! above: the store's next listing ([`Stop::hold_list`]), and its next put
//! ([`Stop::hold_put`]).
//!
//! One object's reads can be made to fail, as where a disk does not give it
//! ([`Stop::refuse_reads_of`]).

use async_trait::async_trait;
use bytes::Bytes;
use kotton_sys::fs::{FileMetadata, Filesystem, FilesystemError, FilesystemResult};
use kotton_sys::store::{ObjectMetadata, ObjectStorage, ObjectStorageError, ObjectStorageResult, SealedObjectAccess};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::MemoryObjectStorage;

/// How many more writes go through before the stop; `None` is not armed.
#[derive(Clone, Default)]
pub struct Stop(Arc<Mutex<Option<usize>>>, Arc<Hold>, Arc<Gate>, Arc<Gate>, Arc<Mutex<Option<String>>>);

/// One hold with signals of its own: armed, reached, released.
#[derive(Default)]
struct Gate {
    armed: Mutex<bool>,
    reached: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

impl Gate {
    fn arm(&self) {
        *self.armed.lock().unwrap() = true;
    }

    async fn here(&self) {
        let hold = std::mem::take(&mut *self.armed.lock().unwrap());
        if hold {
            self.reached.notify_one();
            self.released.notified().await;
        }
    }
}

/// How many more store writes, or reads, go through before the one that
/// waits, and the two signals of the wait: reached, and released.
#[derive(Default)]
struct Hold {
    armed: Mutex<Option<usize>>,
    reads: Mutex<Option<usize>>,
    reached: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

impl Stop {
    /// Let the next `writes` writes through, and refuse every one after.
    pub fn after(&self, writes: usize) {
        *self.0.lock().unwrap() = Some(writes);
    }

    /// Let every write through again.
    pub fn resume(&self) {
        *self.0.lock().unwrap() = None;
    }

    /// Whether every write [`Self::after`] let through has been made.
    pub fn is_spent(&self) -> bool {
        *self.0.lock().unwrap() == Some(0)
    }

    /// Let the next `writes` store writes through, and hold the one after
    /// until [`Self::release`]; the hold is spent once it has held a write.
    pub fn hold_after(&self, writes: usize) {
        *self.1.armed.lock().unwrap() = Some(writes);
    }

    /// Let the next `reads` store reads through, and hold the one after until
    /// [`Self::release`]; the hold is spent once it has held a read.
    pub fn hold_read_after(&self, reads: usize) {
        *self.1.reads.lock().unwrap() = Some(reads);
    }

    /// Disarm a hold that has not held anything yet.
    pub fn unhold(&self) {
        *self.1.armed.lock().unwrap() = None;
        *self.1.reads.lock().unwrap() = None;
        *self.2.armed.lock().unwrap() = false;
        *self.3.armed.lock().unwrap() = false;
    }

    /// Hold the store's next listing until [`Self::release_list`].
    pub fn hold_list(&self) {
        self.2.arm();
    }

    /// Wait until a listing is held.
    pub async fn held_list(&self) {
        self.2.reached.notified().await;
    }

    /// Let the held listing through.
    pub fn release_list(&self) {
        self.2.released.notify_one();
    }

    /// Hold the store's next put, after any hold on writes, until
    /// [`Self::release_put`].
    pub fn hold_put(&self) {
        self.3.arm();
    }

    /// Wait until a put is held.
    pub async fn held_put(&self) {
        self.3.reached.notified().await;
    }

    /// Let the held put through.
    pub fn release_put(&self) {
        self.3.released.notify_one();
    }

    /// Wait until a store write or read is held.
    pub async fn held(&self) {
        self.1.reached.notified().await;
    }

    /// Let the held store write or read through.
    pub fn release(&self) {
        self.1.released.notify_one();
    }

    /// Wait here if this store write is the one to hold.
    async fn hold_here(&self) {
        self.hold_on(&self.1.armed).await
    }

    /// Wait here if this store read is the one to hold.
    async fn hold_read_here(&self) {
        self.hold_on(&self.1.reads).await
    }

    async fn hold_on(&self, counter: &Mutex<Option<usize>>) {
        let hold = {
            let mut armed = counter.lock().unwrap();
            match armed.as_mut() {
                None => false,
                Some(0) => {
                    *armed = None;
                    true
                }
                Some(left) => {
                    *left -= 1;
                    false
                }
            }
        };
        if hold {
            self.1.reached.notify_one();
            self.1.released.notified().await;
        }
    }

    /// Whether this write goes through; counts it if it does.
    fn admits(&self) -> bool {
        match self.0.lock().unwrap().as_mut() {
            None => true,
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
        }
    }

    /// Fail every store read of the object at `key`, or of none.
    pub fn refuse_reads_of(&self, key: Option<&str>) {
        *self.4.lock().unwrap() = key.map(str::to_owned);
    }

    fn store_read(&self, key: &Path) -> ObjectStorageResult<()> {
        if self.4.lock().unwrap().as_deref().is_some_and(|refused| Path::new(refused) == key) {
            return Err(ObjectStorageError::BackendError("not read".into()));
        }
        Ok(())
    }

    fn store_write(&self) -> ObjectStorageResult<()> {
        if self.admits() {
            Ok(())
        } else {
            Err(ObjectStorageError::BackendError("stopped".into()))
        }
    }

    fn fs_write(&self) -> FilesystemResult<()> {
        if self.admits() {
            Ok(())
        } else {
            Err(FilesystemError::IoError("stopped".into()))
        }
    }
}

/// An in-memory store whose writes can be stopped.
#[derive(Clone, Default)]
pub struct StoppingStore {
    pub objects: MemoryObjectStorage,
    pub stop: Stop,
}

#[async_trait]
impl ObjectStorage for StoppingStore {
    async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        self.stop.hold_read_here().await;
        self.stop.store_read(key)?;
        self.objects.get(key).await
    }
    async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        self.stop.hold_here().await;
        self.stop.3.here().await;
        self.stop.store_write()?;
        self.objects.put(key, data).await
    }
    async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
        self.stop.hold_here().await;
        self.stop.store_write()?;
        self.objects.delete(key).await
    }
    async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        self.stop.2.here().await;
        self.objects.list(prefix).await
    }
    async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
        self.objects.metadata(key).await
    }
    fn backend_name(&self) -> &str {
        "stopping"
    }
}

/// At rest as it is read and written: this store seals nothing.
#[async_trait]
impl SealedObjectAccess for StoppingStore {
    async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        self.get(key).await
    }
    async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
        self.put(key, blob).await
    }
}

/// A filesystem whose writes can be stopped, over the one it wraps.
pub struct StoppingFs<F: Filesystem> {
    pub fs: F,
    pub stop: Stop,
}

#[async_trait]
impl<F: Filesystem> Filesystem for StoppingFs<F> {
    async fn read_file(&self, path: &Path) -> FilesystemResult<Bytes> {
        self.fs.read_file(path).await
    }
    async fn write_file(&self, path: &Path, contents: &[u8]) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.write_file(path, contents).await
    }
    async fn append_file(&self, path: &Path, contents: &[u8]) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.append_file(path, contents).await
    }
    async fn create_file(&self, path: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.create_file(path).await
    }
    async fn delete_file(&self, path: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.delete_file(path).await
    }
    async fn file_exists(&self, path: &Path) -> FilesystemResult<bool> {
        self.fs.file_exists(path).await
    }
    async fn file_metadata(&self, path: &Path) -> FilesystemResult<FileMetadata> {
        self.fs.file_metadata(path).await
    }
    async fn create_dir_all(&self, path: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.create_dir_all(path).await
    }
    async fn delete_dir(&self, path: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.delete_dir(path).await
    }
    async fn delete_dir_all(&self, path: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.delete_dir_all(path).await
    }
    async fn list_dir(&self, path: &Path) -> FilesystemResult<Vec<FileMetadata>> {
        self.fs.list_dir(path).await
    }
    async fn dir_exists(&self, path: &Path) -> FilesystemResult<bool> {
        self.fs.dir_exists(path).await
    }
    async fn copy_file(&self, src: &Path, dst: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.copy_file(src, dst).await
    }
    async fn move_path(&self, src: &Path, dst: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.move_path(src, dst).await
    }
    async fn sync(&self, path: &Path) -> FilesystemResult<()> {
        self.stop.fs_write()?;
        self.fs.sync(path).await
    }
}
