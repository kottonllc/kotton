// SPDX-License-Identifier: AGPL-3.0-or-later
//! Virtual File System (VFS) operations for UserRuntime
//!
//! Provides file operations that work across remote storage backends using the ObjectStorage abstraction.
//! Files are stored as objects in the underlying storage backend (local, S3, IPFS, etc.).

use super::UserStore;
use anyhow::{anyhow, Context as _, Result};
use crate::fs_view::rooted_key;
use crate::{Fs, StorageKey};
use kotton_sealed::Sealed;
use kotton_sys::store::{DeletedFile, PutBack, SyncableStore};
use std::sync::Arc;

/// The key prefix a person's own tree lives under in their store.
///
/// **Every path a person or an app names is a path in this tree**, and
/// resolves beneath this prefix: `/notes/a.md` is the object `files/notes/a.md`.
/// The daemon keeps its own records — the membership set at
/// `network/members/`, read marks at `messages/read/` — in the same store,
/// sealed and synced the same way, but at keys outside this prefix, and the
/// only verbs that reach them are [`UserStore::write_daemon_object`] and its
/// siblings, which no person-facing door calls.
///
/// **Why a prefix, and why this direction.** If the person's tree *were* the
/// store's key space, a `files.write` grant on `/` — the one the shell holds —
/// would reach `network/members/`, and an app could write an own-device member
/// record that the daemon then projects into the paired-key allowlist. A
/// refusal of `/network` in the `files` door would have been a check made
/// necessary by the records being reachable; this makes them unreachable. The
/// person's tree moved rather than the daemon's records, because records that
/// fail to be found unpair a person's devices, while files written before the
/// prefix existed are still in the store to be adopted; such a file is outside
/// the person's tree until it is.
pub const PERSON_TREE_ROOT: &str = "files";

/// The stored key a path in the person's tree names.
fn person_key(path: &str) -> String {
    rooted_key(PERSON_TREE_ROOT, path)
}

// Used only by the `test-support` methods below, which address a store directly
// and so must canonicalise the key themselves rather than going through `Fs`.
#[cfg(feature = "test-support")]
use std::path::Path;

/// Why `dir` was not listed. A refusal past a bound goes on as the store's own
/// ([`ObjectStorageError::OverTheLimit`](kotton_sys::store::ObjectStorageError::OverTheLimit)),
/// with nothing before its words, because an app is told it.
fn not_listed(dir: &str, e: kotton_sys::store::ObjectStorageError) -> anyhow::Error {
    match e {
        over @ kotton_sys::store::ObjectStorageError::OverTheLimit(_) => over.into(),
        e => anyhow!("Failed to list '{dir}': {e}"),
    }
}

/// One immediate child of a directory in a person's tree, as
/// [`UserStore::list_children`] answers it.
///
/// A directory is a prefix some file lies under, or a folder the person made
/// ([`UserStore::create_dir`]), which the store keeps as an object of its own
/// so that it can be empty. Either way it has no size and no time of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirChild {
    /// The child's own name — one segment, no slash.
    pub name: String,
    /// Whether the child is a directory.
    pub is_dir: bool,
    /// The file's length in bytes; `0` for a directory.
    pub size: u64,
    /// When the file was last written, seconds since the Unix epoch, where the
    /// store records it; `None` for a directory.
    pub modified: Option<u64>,
}

impl From<kotton_sys::store::ObjectMetadata> for DirChild {
    fn from(child: kotton_sys::store::ObjectMetadata) -> Self {
        Self { name: child.key, is_dir: child.is_dir, size: child.size, modified: child.modified }
    }
}

/// What a path names in a person's tree, as [`UserStore::path_kind`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// An object is stored at this path.
    File,
    /// At least one object lies beneath this path — a file, or the folder's
    /// own entry when the person made it — or it is the root.
    Dir,
}

/// File metadata for VFS operations (not yet constructed)
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FileInfo {
    pub path: String,
    pub size: u64,
    pub created_at: std::time::SystemTime,
    pub modified_at: std::time::SystemTime,
}

/// One drive of a person's as this device holds its tree, and every verb a
/// person has for a path in it.
///
/// Answered by [`UserStore::tree_in_data`], for the tree the `local` mount
/// carries, and by [`UserStore::own_drive`], for a drive of this device's own.
/// A verb acts on the one drive it was asked of: what it deletes, puts back or
/// keeps a version of is in that drive's store and in no other.
///
/// Every path resolves beneath [`PERSON_TREE_ROOT`], in an own drive as in
/// `data`. The daemon's records are reached by none of these.
pub struct PersonTree<'a> {
    user: &'a UserStore,
    /// The store of a drive of this device's own, or `None` for the tree in
    /// `data`, whose paths the person's mount table routes.
    own: Option<Arc<dyn SyncableStore>>,
}

impl<'a> PersonTree<'a> {
    pub(super) fn own(user: &'a UserStore, store: Arc<dyn SyncableStore>) -> Self {
        Self { user, own: Some(store) }
    }

    /// Where `path` lands: in an own drive always that drive's store, since the
    /// mount table routes paths of the tree in `data` alone.
    fn door(&self, path: &str) -> super::PersonDoor {
        match &self.own {
            Some(store) => super::PersonDoor { storage: store.clone(), addressing: crate::runtime::router::Addressing::Keys },
            None => self.user.person_door(path),
        }
    }

    /// The store this tree is kept in on this device.
    pub(super) fn store(&self) -> Result<Arc<dyn SyncableStore>> {
        match &self.own {
            Some(store) => Ok(Arc::clone(store)),
            None => self.user.local_mount(),
        }
    }

    /// A packing pass over this tree's store on this device ([`crate::runtime::pack_mount`]).
    pub async fn pack(&self) -> Result<()> {
        let kept = if self.own.is_some() { "a drive of this device's own" } else { kotton_common::LOCAL_MOUNT };
        crate::runtime::pack_mount(&*self.store()?, kept).await.map(drop)
    }

    /// Write a file whole at `path`, over whatever is there.
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        self.door(path).fs().write(path, data).await
    }

    /// Read a file from a specific storage mount
    ///
    /// # Arguments
    /// * `mount_name` - Name of the storage mount
    /// * `path` - File path
    ///
    /// # Returns
    /// File contents as bytes
    ///
    /// # Example
    /// ```no_run
    /// # use kotton_store::runtime::user::UserStore;
    /// # async fn example(store: &UserStore) -> anyhow::Result<()> {
    /// let contents = store.read_file("/documents/hello.txt").await?;
    /// println!("{}", String::from_utf8_lossy(&contents));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.door(path).fs().read(path).await
    }

    /// Read `[offset, offset + length)` of a file, and the file's total size.
    ///
    /// What a caller reading a large file in ranges should use. `read_file`
    /// returns the whole thing, so serving N ranges through it costs N whole
    /// reads — a quadratic cost, measured on a model larger than the store
    /// would seal. Where the
    /// store keeps a file as packed chunks this reads only the chunks the range
    /// touches; where it does not, it is exactly `read_file` plus a slice,
    /// which is what a single-envelope object permits.
    pub async fn read_file_range(
        &self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<(Vec<u8>, u64)> {
        self.door(path).fs().read_range(path, offset, length).await
    }

    /// The size of the file a ranged read of `path` opens whole, or `None` where the read opens
    /// only the pieces its range touches, as it does of a packed file. It opens nothing. An
    /// error on a mount that is not a sealed store of this device's own, which cannot say.
    pub async fn opened_whole(&self, path: &str) -> Result<Option<u64>> {
        let door = self.door(path);
        let key = door.fs().key(path);
        door.storage()
            .opened_whole(std::path::Path::new(&key))
            .await
            .map_err(|e| anyhow!("Failed to look up '{path}': {e}"))
    }

    /// Begin writing a file as a stream, or `None` from a store that can only
    /// take an object whole.
    ///
    /// `write_file` takes a `&[u8]`, so the largest file it can accept is
    /// bounded by what the caller can hold in memory — the ceiling that stood
    /// between a person and a model of their own. A sink takes the bytes as
    /// they arrive and seals them as they land.
    ///
    /// **Nothing appears at `path` until the sink commits.** That is what lets
    /// the caller hash the stream as it feeds it and refuse at the end without
    /// having published anything, which is where the integrity gate belongs —
    /// with whoever declared the hash.
    pub async fn begin_file_write(
        &self,
        path: &str,
    ) -> Result<Option<Box<dyn kotton_sys::store::ObjectSink>>> {
        self.door(path).fs().begin_write(path).await
    }

    /// Delete the file at `path` in the person's tree. It is kept for thirty
    /// days ([`Self::deleted_files`]), where [`Self::put_back`] returns it.
    ///
    /// On a mount of the person's other than this device's own store it is
    /// deleted as that mount deletes: a paired device keeps what it deletes by
    /// its own store.
    pub async fn delete_file(&self, path: &str) -> Result<()> {
        let door = self.door(path);
        let Some(local) = self.keeping(&door) else {
            return door.fs().delete(path).await;
        };
        let key = person_key(path);
        let deleted = local.delete_kept(&[std::path::Path::new(&key)]).await;
        self.removal_owed();
        deleted.with_context(|| format!("Failed to delete file '{path}'"))
    }

    /// Delete the folder at `path` and everything in it, in one step, each
    /// file kept by its own path as [`Self::delete_file`] keeps one.
    ///
    /// `not found`, in those words, where no folder is: the root, which is not
    /// deleted, and a file, among them. Refused on a paired device's mount,
    /// whose wire has no verb for a folder.
    pub async fn delete_dir(&self, path: &str) -> Result<()> {
        let door = self.door(path);
        if door.addressing() == crate::runtime::router::Addressing::Names {
            return Err(anyhow!("'{path}' is on a paired device's mount, which cannot delete a folder yet"));
        }
        let root = kotton_schemas::to_object_key(path).is_empty();
        if root || self.path_kind(path).await? != Some(PathKind::Dir) {
            return Err(anyhow!("not found"));
        }
        let dir = person_key(path);
        let beneath = format!("{dir}/");
        let mut keys = Vec::new();
        let mut open = vec![dir];
        while let Some(dir) = open.pop() {
            let listed = door
                .storage()
                .list(std::path::Path::new(&dir))
                .await
                .map_err(|e| anyhow!("Failed to list '{path}': {e}"))?;
            for found in listed.into_iter().filter(|m| m.key.starts_with(&beneath) && m.key != dir) {
                if found.is_dir {
                    open.push(found.key);
                } else {
                    keys.push(found.key);
                }
            }
        }
        let keys: Vec<&std::path::Path> = keys.iter().map(std::path::Path::new).collect();
        let deleted = match self.keeping(&door) {
            Some(local) => {
                let deleted = local.delete_kept(&keys).await;
                self.removal_owed();
                deleted
            }
            None => {
                for key in keys {
                    door.storage().delete(key).await.with_context(|| format!("Failed to delete folder '{path}'"))?;
                }
                Ok(())
            }
        };
        deleted.with_context(|| format!("Failed to delete folder '{path}'"))
    }

    /// Write `data` at `path`, and keep the file it replaces as
    /// [`Self::delete_file`] keeps one, in one step.
    pub async fn replace_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let door = self.door(path);
        let Some(local) = self.keeping(&door) else {
            return door.fs().write(path, data).await;
        };
        let replaced = local.replace_kept(std::path::Path::new(&person_key(path)), data).await;
        self.removal_owed();
        replaced.with_context(|| format!("Failed to replace file '{path}'"))
    }

    /// Write `data` at `path` only where nothing is, in one step. `false`, with
    /// nothing written, where something is. Refused on a mount that is not this
    /// device's own store, which has no such step.
    pub async fn write_new_file(&self, path: &str, data: &[u8]) -> Result<bool> {
        use kotton_sys::store::ObjectStorageError::AlreadyExists;
        let local = self.on_its_own_store(path)?;
        match local.put_new(std::path::Path::new(&person_key(path)), data).await {
            Ok(()) => Ok(true),
            Err(AlreadyExists(_)) => Ok(false),
            Err(e) => Err(e).with_context(|| format!("Failed to write file '{path}'")),
        }
    }

    /// [`Self::begin_file_write`] for a file that is committed only where
    /// nothing is (`ObjectSink::commit_new`), or only over the content its
    /// writer expects there (`ObjectSink::commit_over`), which it names by
    /// [`Self::content_id`]. What it replaces and keeps is kept as
    /// [`Self::replace_file`] keeps one. Refused where
    /// [`Self::write_new_file`] is.
    pub async fn begin_new_file_write(&self, path: &str) -> Result<Option<Box<dyn kotton_sys::store::ObjectSink>>> {
        self.on_its_own_store(path)?;
        let sink = self.begin_file_write(path).await?;
        let tell = match &self.own {
            Some(_) => Some(self.user.own_removal_signal()),
            None => self.user.removal_owed.get().cloned(),
        };
        let user_id = self.user.user_id().to_owned();
        Ok(sink.map(|sink| Box::new(TellsWhatIsOwed { sink, tell, user_id }) as _))
    }

    /// The content id of the file at `path`, or `None` where no file is
    /// (`SealedObjectAccess::content_id`). Refused where
    /// [`Self::write_new_file`] is.
    pub async fn content_id(&self, path: &str) -> Result<Option<String>> {
        let id = self.on_its_own_store(path)?.content_id(std::path::Path::new(&person_key(path))).await;
        id.with_context(|| format!("Failed to look up '{path}'"))
    }

    /// This device's own store, where `path` is on it.
    fn on_its_own_store(&self, path: &str) -> Result<Arc<dyn SyncableStore>> {
        self.keeping(&self.door(path)).ok_or_else(|| {
            anyhow!("'{path}' is not on this device's own store, and a write that looks at what is there first is made only there")
        })
    }

    /// The files deleted from the person's tree and still kept, newest first,
    /// each by its path in the tree (without the leading `/`).
    pub async fn deleted_files(&self) -> Result<Vec<DeletedFile>> {
        let local = self.store()?;
        let base = format!("{PERSON_TREE_ROOT}/");
        Ok(local
            .deleted()
            .await
            .map_err(|e| anyhow!("{e}"))?
            .into_iter()
            .filter_map(|file| {
                let path = file.path.strip_prefix(base.as_str())?.to_string();
                Some(DeletedFile { path, ..file })
            })
            .collect())
    }

    /// Put deleted files back, in one step, each by its id and at its place, or,
    /// where a path is given with it, at that path in the same folder. Returns
    /// the ids of those left as they were: one whose place is taken, and one no
    /// longer kept.
    pub async fn put_back(&self, back: &[(String, Option<String>)]) -> Result<Vec<String>> {
        let back: Vec<PutBack> = back
            .iter()
            .map(|(id, to)| PutBack { id: id.clone(), to: to.as_deref().map(|to| person_key(to).into()) })
            .collect();
        self.store()?.put_back(&back).await.map_err(|e| anyhow!("{e}"))
    }

    /// Delete deleted files for good, now, each by its id. None can be put
    /// back, on any device of the person's once it syncs, and their bytes are
    /// owed removal from this one, which whoever runs its passes is told
    /// ([`UserStore::on_removal_owed`]) or, for a drive of this device's own,
    /// finds at its next loop ([`UserStore::take_own_removal_owed`]). An id no longer kept is passed over.
    pub async fn delete_now(&self, ids: &[String]) -> Result<()> {
        let deleted = self.store()?.delete_for_good(ids).await;
        self.removal_owed();
        deleted.map_err(|e| anyhow!("{e}"))
    }

    /// Say that removal may be owed in this tree. Whoever runs the passes is
    /// told of the tree in `data`; of a drive of this device's own it is noted
    /// and nobody is woken, since such a drive syncs with nothing.
    fn removal_owed(&self) {
        match &self.own {
            Some(_) => (self.user.own_removal_signal())(self.user.user_id()),
            None => self.user.removal_owed(),
        }
    }

    /// The store that keeps what is deleted through `door`: this tree's own,
    /// where the door is on it. What another mount keeps, nothing here lists.
    fn keeping(&self, door: &super::PersonDoor) -> Option<Arc<dyn SyncableStore>> {
        self.store()
            .ok()
            .filter(|own| std::ptr::addr_eq(Arc::as_ptr(own), std::ptr::from_ref(door.storage())))
    }

    /// List all files in a directory (prefix) on a specific storage mount
    ///
    /// # Arguments
    /// * `mount_name` - Name of the storage mount
    /// * `prefix` - Directory path prefix (e.g., "/documents/")
    ///
    /// # Returns
    /// List of object keys matching the prefix
    pub async fn list_files(&self, prefix: &str) -> Result<Vec<String>> {
        self.door(prefix).fs().list(prefix).await
    }

    /// The immediate children of `dir` — the shape a file browser draws, and
    /// what an app's `files.list-entries` is answered from.
    ///
    /// **Folded from the store's own listing**, which reports files at every
    /// depth under a prefix (the blinded layer walks leaves; the pack layer
    /// adds what its manifest holds): a file one level down is a child, and
    /// anything deeper names the directory it lies in. A folder the person
    /// made is kept as its own entry beneath it ([`crate::fs_view::FOLDER_ENTRY`]),
    /// which folds the same way — so the folder is listed in its parent while
    /// it is empty, and its own entry is never listed as a child of it.
    ///
    /// **The cost is the listing's, not this fold's.** A packed file is listed
    /// from the sealed manifest; a loose one is opened to read the path it
    /// carries, because its stored key is blinded and names nothing.
    /// The measurement is a test below.
    ///
    /// A backend that lists one level and reports prefixes as `is_dir` (a
    /// routed mount on a plain-keyed store) folds the same way.
    pub async fn list_children(&self, dir: &str) -> Result<Vec<DirChild>> {
        Ok(self.fold_children(dir).await?.0)
    }

    /// [`Self::list_children`], and whether `dir` holds the entry a folder the
    /// person made is kept at — which is not a child, but is what makes an
    /// empty folder a directory rather than nothing.
    async fn fold_children(&self, dir: &str) -> Result<(Vec<DirChild>, bool)> {
        let door = self.door(dir);
        let key = door.fs().key(dir);
        let listed = door
            .storage()
            .list(std::path::Path::new(&key))
            .await
            .map_err(|e| not_listed(dir, e))?;
        // Never empty where the store holds keys: the person's own root is
        // `PERSON_TREE_ROOT`, so every row this folds lies beneath it and
        // nothing of the daemon's does. Through a naming door (a peer) the far
        // side answers in the person's own paths, and the root's rows begin at
        // the top.
        let mut children = kotton_sys::store::children_of(&key, listed);
        let made = children.remove(crate::fs_view::FOLDER_ENTRY).is_some();
        Ok((children.into_values().map(DirChild::from).collect(), made))
    }

    /// The first `limit` children of `dir` whose names come after `after`, in the order of the
    /// bytes of their names: a page of [`Self::list_children`].
    ///
    /// In the store on this device a page costs what it asks for of what is packed, and is
    /// refused where more than [`LOOSE_IN_A_PAGE`](crate::packed::LOOSE_IN_A_PAGE) beneath
    /// `dir` is not packed yet. A mount that is another kind of store refuses, and lists nothing.
    pub async fn list_children_page(&self, dir: &str, after: Option<&str>, limit: usize) -> Result<Vec<DirChild>> {
        let door = self.door(dir);
        let key = door.fs().key(dir);
        // One more than was asked for, since the folder's own entry may be among them.
        let mut page = door
            .storage()
            .list_page(std::path::Path::new(&key), after, limit.saturating_add(1))
            .await
            .map_err(|e| not_listed(dir, e))?;
        page.retain(|child| child.key != crate::fs_view::FOLDER_ENTRY);
        page.truncate(limit);
        Ok(page.into_iter().map(DirChild::from).collect())
    }

    /// Whether `path` names a file, a directory, or nothing in this person's
    /// tree. The root is always a directory, empty or not.
    pub async fn path_kind(&self, path: &str) -> Result<Option<PathKind>> {
        if kotton_schemas::to_object_key(path).is_empty() {
            return Ok(Some(PathKind::Dir));
        }
        let door = self.door(path);
        let key = door.fs().key(path);
        // `metadata` rather than `exists`: a filesystem shelf answers for the
        // directory a loose object's blinded key lies in, too, and that is not
        // a file.
        match door.storage().metadata(std::path::Path::new(&key)).await {
            Ok(meta) if !meta.is_dir => return Ok(Some(PathKind::File)),
            Ok(_) | Err(kotton_sys::store::ObjectStorageError::NotFound(_)) => {}
            Err(e) => return Err(anyhow!("Failed to look up '{path}': {e}")),
        }
        let (children, made) = self.fold_children(path).await?;
        Ok((made || !children.is_empty()).then_some(PathKind::Dir))
    }

    /// The size of the file at `path` and the second it was last written, where the store records
    /// it. Packing the file changes neither.
    pub async fn file_stamp(&self, path: &str) -> Result<(u64, Option<u64>)> {
        let door = self.door(path);
        let key = door.fs().key(path);
        let meta = door.storage().metadata(std::path::Path::new(&key)).await;
        meta.map(|meta| (meta.size, meta.modified)).map_err(|e| anyhow!("Failed to look up '{path}': {e}"))
    }

    /// Make an empty folder at `path` in this person's tree.
    ///
    /// **A folder is an object here, not a side effect of a file.** It is kept
    /// at the folder's own entry ([`crate::fs_view::FOLDER_ENTRY`]), sealed,
    /// blinded and packable like any file, so it is listed while it is empty,
    /// syncs to the person's other devices, and outlives the last file taken
    /// out of it. Missing parents appear with it, as they do for a file.
    ///
    /// `already exists`, in those words, when anything is at `path` — a file,
    /// or a folder, made or implied by what is in it. A person who asked for a
    /// new folder and was told it was made should find a new, empty folder.
    ///
    /// **Through a paired device, refused.** A naming door is handed the
    /// person's path and canonicalises it again on the far side, where the
    /// folder's entry would collapse onto the folder's own name and land as an
    /// empty *file*. The peer wire has no verb for a folder, so a folder cannot
    /// be made on a paired device's mount.
    pub async fn create_dir(&self, path: &str) -> Result<()> {
        if self.path_kind(path).await?.is_some() {
            return Err(anyhow!("already exists"));
        }
        let door = self.door(path);
        if door.addressing() == crate::runtime::router::Addressing::Names {
            return Err(anyhow!(
                "'{path}' is on a paired device's mount, which cannot make an empty folder yet"
            ));
        }
        let key = crate::fs_view::folder_key(&door.fs().key(path));
        door.storage()
            .put(std::path::Path::new(&key), &[])
            .await
            .map_err(|e| anyhow!("Failed to make folder '{path}': {e}"))
    }

    /// Call the file or folder at `path` `name`, in the folder it is in: a
    /// folder with everything in it, its empty folders too, in one step. A file
    /// goes with its kept versions, its switch and the versions it retained,
    /// and none of it is written again. What it had been called is not among
    /// the [`Self::deleted_files`], and a file deleted from there before is
    /// still among them, at the path it was deleted from.
    ///
    /// `not found`, in those words, where nothing is, and for the root;
    /// `already exists` where a file or a folder has the name, and nothing is
    /// renamed. Refused on a paired device's mount, whose wire has no verb for
    /// it, for a `name` that is not one name, and, as
    /// [`PATHS_TOO_LONG`](kotton_wire::runner::PATHS_TOO_LONG), where a path,
    /// the thing's own or one beneath it, would be over `longest` bytes in the
    /// tree, its leading `/` among them.
    pub async fn rename(&self, path: &str, name: &str, longest: usize) -> Result<()> {
        use kotton_sys::store::ObjectStorageError::{AlreadyExists, NotFound, OverTheLimit};
        let door = self.door(path);
        if door.addressing() == crate::runtime::router::Addressing::Names {
            return Err(anyhow!("'{path}' is on a paired device's mount, which cannot rename a file or a folder yet"));
        }
        if !kotton_schemas::is_one_name(name) {
            return Err(anyhow!("'{name}' is not one name in a folder"));
        }
        let Some(local) = self.keeping(&door) else {
            return Err(anyhow!("'{path}' is not on this device's own store, and a file or a folder is renamed only there"));
        };
        if kotton_schemas::to_object_key(path).is_empty() {
            return Err(anyhow!("not found"));
        }
        let from = person_key(path);
        let beside = |path: &str| match path.rsplit_once('/') {
            Some((folder, _)) => format!("{folder}/{name}"),
            None => name.to_owned(),
        };
        // Another mount is at that name, and would stand in front of what was renamed.
        if self.keeping(&self.door(&beside(&kotton_schemas::to_object_key(path)))).is_none() {
            return Err(anyhow!("already exists"));
        }
        let to = beside(&from);
        // The key of a path is the path beneath the tree's root.
        let longest = longest.saturating_add(PERSON_TREE_ROOT.len());
        match local.rename(std::path::Path::new(&from), std::path::Path::new(&to), longest).await {
            Err(NotFound(_)) => Err(anyhow!("not found")),
            Err(AlreadyExists(_)) => Err(anyhow!("already exists")),
            Err(OverTheLimit(_)) => Err(anyhow!(kotton_wire::runner::PATHS_TOO_LONG)),
            renamed => renamed.with_context(|| format!("Failed to rename '{path}'")),
        }
    }

    /// The conflicts retained in this person's tree, each by
    /// its path in the tree (without the leading `/`, as the store's own
    /// listing spells it) and the versions kept for it.
    ///
    /// **The person's tree only.** A retained version of one of the daemon's
    /// own records is not a file of theirs and has no path in their tree to be
    /// named by; it is not listed here, and `resolve_file_conflict` could not
    /// reach it if it were.
    pub async fn file_conflicts(&self) -> Result<Vec<(String, Vec<String>)>> {
        let local = self.store()?;
        let base = format!("{PERSON_TREE_ROOT}/");
        Ok(local
            .retained_conflicts()
            .await
            .map_err(|e| anyhow!("{e}"))?
            .into_iter()
            .filter_map(|(key, versions)| {
                key.strip_prefix(base.as_str())
                    .map(|path| (path.to_string(), versions))
            })
            .collect())
    }

    /// Settle the conflict on `path` in the person's tree, releasing what was
    /// retained for it; `keep` promotes a retained version.
    pub async fn resolve_file_conflict(&self, path: &str, keep: Option<&str>) -> Result<()> {
        let local = self.store()?;
        local
            .resolve_conflict(std::path::Path::new(&person_key(path)), keep)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Erase `path` in the person's tree and its entire history (`purge`).
    pub async fn purge_file(&self, path: &str) -> Result<()> {
        let local = self.store()?;
        local
            .purge(std::path::Path::new(&person_key(path)))
            .await
            .map(|_| ())
            .map_err(|e| anyhow!("{e}"))
    }

    /// Turn the **keep versions** switch on `path` in the person's tree on or
    /// off.
    ///
    /// The person-facing door to the mount's `set_keep_versions`, which takes a
    /// store key: this is where a path the person names becomes one, beneath
    /// [`PERSON_TREE_ROOT`], so the switch lands on their file and never on a
    /// key the same spelling would name outside their tree — one of the
    /// daemon's own records.
    pub async fn set_file_keep_versions(&self, path: &str, on: bool) -> Result<()> {
        let local = self.store()?;
        local
            .set_keep_versions(std::path::Path::new(&person_key(path)), on)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Whether `path` in the person's tree keeps its versions. See
    /// [`Self::set_file_keep_versions`].
    pub async fn file_keeps_versions(&self, path: &str) -> Result<bool> {
        let local = self.store()?;
        local
            .keeps_versions(std::path::Path::new(&person_key(path)))
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// The prior versions of `path` in the person's tree, newest first. See
    /// [`Self::set_file_keep_versions`].
    pub async fn file_versions(&self, path: &str) -> Result<Vec<kotton_sys::store::FileVersion>> {
        let local = self.store()?;
        local
            .versions(std::path::Path::new(&person_key(path)))
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Restore a prior version of `path` in the person's tree — a new write of
    /// its old bytes. See [`Self::set_file_keep_versions`].
    pub async fn restore_file_version(&self, path: &str, content_id: &str) -> Result<()> {
        let local = self.store()?;
        local
            .restore_version(std::path::Path::new(&person_key(path)), content_id)
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

/// The person's verbs on the tree in `data`, by the names they have on a
/// [`PersonTree`].
impl UserStore {
    /// The tree the `local` mount carries, which is synced to where the
    /// person's things are kept. It is empty on a new identity's device until
    /// a drive a storage keeps is made or followed there.
    pub fn tree_in_data(&self) -> PersonTree<'_> {
        PersonTree { user: self, own: None }
    }

    /// [`PersonTree::write_file`], of the tree in `data`.
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        self.tree_in_data().write_file(path, data).await
    }

    /// [`PersonTree::read_file`], of the tree in `data`.
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.tree_in_data().read_file(path).await
    }

    /// [`PersonTree::read_file_range`], of the tree in `data`.
    pub async fn read_file_range(&self, path: &str, offset: u64, length: u64) -> Result<(Vec<u8>, u64)> {
        self.tree_in_data().read_file_range(path, offset, length).await
    }

    /// [`PersonTree::opened_whole`], of the tree in `data`.
    pub async fn opened_whole(&self, path: &str) -> Result<Option<u64>> {
        self.tree_in_data().opened_whole(path).await
    }

    /// [`PersonTree::begin_file_write`], of the tree in `data`.
    pub async fn begin_file_write(&self, path: &str) -> Result<Option<Box<dyn kotton_sys::store::ObjectSink>>> {
        self.tree_in_data().begin_file_write(path).await
    }

    /// [`PersonTree::delete_file`], of the tree in `data`.
    pub async fn delete_file(&self, path: &str) -> Result<()> {
        self.tree_in_data().delete_file(path).await
    }

    /// [`PersonTree::delete_dir`], of the tree in `data`.
    pub async fn delete_dir(&self, path: &str) -> Result<()> {
        self.tree_in_data().delete_dir(path).await
    }

    /// [`PersonTree::replace_file`], of the tree in `data`.
    pub async fn replace_file(&self, path: &str, data: &[u8]) -> Result<()> {
        self.tree_in_data().replace_file(path, data).await
    }

    /// [`PersonTree::write_new_file`], of the tree in `data`.
    pub async fn write_new_file(&self, path: &str, data: &[u8]) -> Result<bool> {
        self.tree_in_data().write_new_file(path, data).await
    }

    /// [`PersonTree::begin_new_file_write`], of the tree in `data`.
    pub async fn begin_new_file_write(&self, path: &str) -> Result<Option<Box<dyn kotton_sys::store::ObjectSink>>> {
        self.tree_in_data().begin_new_file_write(path).await
    }

    /// [`PersonTree::content_id`], of the tree in `data`.
    pub async fn content_id(&self, path: &str) -> Result<Option<String>> {
        self.tree_in_data().content_id(path).await
    }

    /// [`PersonTree::deleted_files`], of the tree in `data`.
    pub async fn deleted_files(&self) -> Result<Vec<DeletedFile>> {
        self.tree_in_data().deleted_files().await
    }

    /// [`PersonTree::put_back`], of the tree in `data`.
    pub async fn put_back(&self, back: &[(String, Option<String>)]) -> Result<Vec<String>> {
        self.tree_in_data().put_back(back).await
    }

    /// [`PersonTree::delete_now`], of the tree in `data`.
    pub async fn delete_now(&self, ids: &[String]) -> Result<()> {
        self.tree_in_data().delete_now(ids).await
    }

    /// [`PersonTree::list_files`], of the tree in `data`.
    pub async fn list_files(&self, prefix: &str) -> Result<Vec<String>> {
        self.tree_in_data().list_files(prefix).await
    }

    /// [`PersonTree::list_children`], of the tree in `data`.
    pub async fn list_children(&self, dir: &str) -> Result<Vec<DirChild>> {
        self.tree_in_data().list_children(dir).await
    }

    /// [`PersonTree::list_children_page`], of the tree in `data`.
    pub async fn list_children_page(&self, dir: &str, after: Option<&str>, limit: usize) -> Result<Vec<DirChild>> {
        self.tree_in_data().list_children_page(dir, after, limit).await
    }

    /// [`PersonTree::path_kind`], of the tree in `data`.
    pub async fn path_kind(&self, path: &str) -> Result<Option<PathKind>> {
        self.tree_in_data().path_kind(path).await
    }

    /// [`PersonTree::file_stamp`], of the tree in `data`.
    pub async fn file_stamp(&self, path: &str) -> Result<(u64, Option<u64>)> {
        self.tree_in_data().file_stamp(path).await
    }

    /// [`PersonTree::create_dir`], of the tree in `data`.
    pub async fn create_dir(&self, path: &str) -> Result<()> {
        self.tree_in_data().create_dir(path).await
    }

    /// [`PersonTree::rename`], of the tree in `data`.
    pub async fn rename(&self, path: &str, name: &str, longest: usize) -> Result<()> {
        self.tree_in_data().rename(path, name, longest).await
    }

    /// [`PersonTree::file_conflicts`], of the tree in `data`.
    pub async fn file_conflicts(&self) -> Result<Vec<(String, Vec<String>)>> {
        self.tree_in_data().file_conflicts().await
    }

    /// [`PersonTree::resolve_file_conflict`], of the tree in `data`.
    pub async fn resolve_file_conflict(&self, path: &str, keep: Option<&str>) -> Result<()> {
        self.tree_in_data().resolve_file_conflict(path, keep).await
    }

    /// [`PersonTree::purge_file`], of the tree in `data`.
    pub async fn purge_file(&self, path: &str) -> Result<()> {
        self.tree_in_data().purge_file(path).await
    }

    /// [`PersonTree::set_file_keep_versions`], of the tree in `data`.
    pub async fn set_file_keep_versions(&self, path: &str, on: bool) -> Result<()> {
        self.tree_in_data().set_file_keep_versions(path, on).await
    }

    /// [`PersonTree::file_keeps_versions`], of the tree in `data`.
    pub async fn file_keeps_versions(&self, path: &str) -> Result<bool> {
        self.tree_in_data().file_keeps_versions(path).await
    }

    /// [`PersonTree::file_versions`], of the tree in `data`.
    pub async fn file_versions(&self, path: &str) -> Result<Vec<kotton_sys::store::FileVersion>> {
        self.tree_in_data().file_versions(path).await
    }

    /// [`PersonTree::restore_file_version`], of the tree in `data`.
    pub async fn restore_file_version(&self, path: &str, content_id: &str) -> Result<()> {
        self.tree_in_data().restore_file_version(path, content_id).await
    }
}

impl UserStore {
    /// List a mount in **storage-key space** — the opaque stored keys
    /// replication addresses, not the caller's logical paths.
    ///
    /// Returns **leaves only, at every depth**. A filesystem backend lists one
    /// directory level and reports subdirectories as `is_dir` entries, but the
    /// wire format (`SealedListEntry`) carries no `is_dir`, so a remote caller
    /// cannot descend — the walk has to happen here, on the side that can. An
    /// earlier version filtered directory entries out without descending them,
    /// which hid every nested object from a peer's view: the pull half of sync
    /// looked complete while silently missing everything below the top level.
    /// Directory-marker keys (trailing `/`) are skipped — never readable
    /// objects.
    ///
    /// `prefix` is the mount's root (`None`) or an admitted key: a prefix
    /// from outside is parsed into a [`StorageKey`] where it enters, so a
    /// `../x` is refused there and never answered for `x` (kotton #275).
    pub async fn list_sealed(
        &self,
        mount_name: &str,
        prefix: Option<&StorageKey>,
    ) -> Result<Vec<(String, u64, Option<u64>)>> {
        let storage = self
            .get_remote(mount_name)
            .ok_or_else(|| anyhow!("Remote '{mount_name}' not found"))?;
        Sealed::new(storage.as_ref(), mount_name).list(prefix).await
    }

    /// Write plaintext to a **named** store, bypassing path routing.
    ///
    /// **Compiled only under the `test-support` feature.** A production build of
    /// `kuserd` or `kotton-cli` does not contain it, so the invariant below is
    /// not merely a convention they are asked to respect.
    ///
    /// Deliberately absent from the protocol. The invariant the IPC surface
    /// holds is that **anything addressing a store sees only
    /// ciphertext, and anything seeing plaintext addresses only paths** — so
    /// `WriteSealed` names a store and takes a blob, while `WriteFile` takes a
    /// path and no store.
    ///
    /// This grants nothing new: `UserRuntime` already holds every key and every
    /// store. It exists for in-process callers — chiefly tests staging a
    /// two-store scenario — that would otherwise need a protocol verb breaking
    /// that invariant.
    #[cfg(feature = "test-support")]
    pub async fn write_file_to(&self, mount_name: &str, path: &str, data: &[u8]) -> Result<()> {
        let storage = self
            .get_remote(mount_name)
            .ok_or_else(|| anyhow!("Remote '{mount_name}' not found"))?;
        let object_key = person_key(path);
        storage
            .put(Path::new(&object_key), data)
            .await
            .with_context(|| format!("Failed to write '{path}' to store '{mount_name}'"))?;
        Ok(())
    }

    /// Read plaintext from a **named** store. Counterpart to
    /// `write_file_to`; the same reasoning and the same feature gate apply.
    #[cfg(feature = "test-support")]
    pub async fn read_file_from(&self, mount_name: &str, path: &str) -> Result<Vec<u8>> {
        let storage = self
            .get_remote(mount_name)
            .ok_or_else(|| anyhow!("Remote '{mount_name}' not found"))?;
        let object_key = person_key(path);
        let bytes = storage
            .get(Path::new(&object_key))
            .await
            .with_context(|| format!("Failed to read '{path}' from store '{mount_name}'"))?;
        Ok(bytes.to_vec())
    }

    /// Read an object as a **sealed blob** — the bytes as they rest, with no
    /// decryption.
    ///
    /// This is the read half of replication. It addresses the blob by its
    /// storage key as given — the VFS methods add [`PERSON_TREE_ROOT`] to a
    /// person's path first; this one does not — which is what lets the
    /// `path_aad` binding survive a transfer: the same key on the far side still
    /// opens, and a relocated one does not.
    ///
    /// `path` is a peer's word, so it is admitted ([`StorageKey`]) before any
    /// store is addressed: a key that is not canonical is refused, never
    /// rewritten into one that is (kotton #265).
    pub async fn read_sealed(&self, mount_name: &str, path: &str) -> Result<Vec<u8>> {
        let key = StorageKey::parse(path)?;
        let storage = self
            .get_remote(mount_name)
            .ok_or_else(|| anyhow!("Remote '{mount_name}' not found"))?;
        Sealed::new(storage.as_ref(), mount_name).read(&key).await
    }

    /// Write a **sealed blob** verbatim — no sealing is applied.
    ///
    /// `blob` must be an envelope produced by [`read_sealed`] on a store in the
    /// same key domain. Writing bytes that are not a valid envelope does not
    /// corrupt anything else: the object simply fails to open on read, because
    /// the DEK unwrap and the AEAD open both fail closed.
    ///
    /// `path` is admitted as [`read_sealed`]'s is.
    ///
    /// [`read_sealed`]: UserStore::read_sealed
    pub async fn write_sealed(&self, mount_name: &str, path: &str, blob: &[u8]) -> Result<()> {
        let key = StorageKey::parse(path)?;
        let storage = self
            .get_remote(mount_name)
            .ok_or_else(|| anyhow!("Remote '{mount_name}' not found"))?;
        Sealed::new(storage.as_ref(), mount_name).write(&key, blob).await
    }

    /// Check if a file exists in a specific storage mount
    ///
    /// # Arguments
    /// * `mount_name` - Name of the storage mount
    /// * `path` - File path
    pub async fn file_exists(&self, mount_name: &str, path: &str) -> Result<bool> {
        let storage = self
            .get_remote(mount_name)
            .ok_or_else(|| anyhow!("Remote '{mount_name}' not found"))?;
        match self.addressing_of(mount_name) {
            crate::runtime::router::Addressing::Keys => {
                Fs::rooted(storage.as_ref(), PERSON_TREE_ROOT).exists(path).await
            }
            crate::runtime::router::Addressing::Names => {
                Fs::naming(storage.as_ref()).exists(path).await
            }
        }
    }

    /// The generation at which `path`'s current version in the person's tree
    /// entered the history log of the mount that carries it, or `None` while
    /// it has not — the readout a hand-over to a device of theirs says *sent*
    /// on (*a device of your own*). See
    /// [`SealedObjectAccess::logged`](kotton_sys::store::SealedObjectAccess::logged).
    pub async fn file_logged(&self, path: &str) -> Result<Option<u64>> {
        let local = self.local_mount()?;
        local
            .logged(std::path::Path::new(&person_key(path)))
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Write one of **the daemon's own records** — the membership set, a read
    /// mark — at `path` in the store's key space, outside the person's tree.
    ///
    /// Sealed, blinded, packed and synced to the person's other devices exactly
    /// as a file is: it is the same `local` mount. What differs is who can name
    /// it. Every person-facing verb above resolves beneath
    /// [`PERSON_TREE_ROOT`], so no path a person types or an app is granted
    /// reaches a key these verbs address; only the daemon's own domain
    /// code calls them (`MemberStore` in `kotton-peer`, `ReadMarkStore` in
    /// `kuserd`).
    ///
    /// Always the `local` mount. The person's mount table routes paths in
    /// *their* tree; a record of the daemon's is not one, and a mount of
    /// `/network` the person made for their own files must not carry the
    /// membership set away with it.
    pub async fn write_daemon_object(&self, path: &str, data: &[u8]) -> Result<()> {
        Fs::new(self.local_mount()?.as_ref()).write(path, data).await
    }

    /// Read one of the daemon's own records. See [`Self::write_daemon_object`].
    pub async fn read_daemon_object(&self, path: &str) -> Result<Vec<u8>> {
        Fs::new(self.local_mount()?.as_ref()).read(path).await
    }

    /// Begin writing one of the daemon's own objects as a stream, or `None`
    /// from a store that takes objects whole only — the streaming sibling of
    /// [`Self::write_daemon_object`], as [`Self::begin_file_write`] is of
    /// [`Self::write_file`].
    ///
    /// A model's weights are the daemon's object and gigabytes long, so they cannot go through a verb that takes a `&[u8]`. **Nothing appears
    /// at `path` until the sink commits**, which is what lets the model verb
    /// hash the stream as it lands and commit only at the declared hash.
    pub async fn begin_daemon_object_write(
        &self,
        path: &str,
    ) -> Result<Option<Box<dyn kotton_sys::store::ObjectSink>>> {
        Fs::new(self.local_mount()?.as_ref()).begin_write(path).await
    }

    /// Read `[offset, offset + length)` of one of the daemon's own objects, and
    /// its total size. See [`Self::write_daemon_object`]; what
    /// [`Self::read_file_range`] is to the person's tree, so a caller checking
    /// a multi-gigabyte object never holds it whole.
    pub async fn read_daemon_object_range(
        &self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<(Vec<u8>, u64)> {
        Fs::new(self.local_mount()?.as_ref())
            .read_range(path, offset, length)
            .await
    }

    /// Whether one of the daemon's own records is held, from the store's
    /// metadata alone: nothing of it is read. See [`Self::write_daemon_object`].
    pub async fn daemon_object_exists(&self, path: &str) -> Result<bool> {
        Fs::new(self.local_mount()?.as_ref()).exists(path).await
    }

    /// Delete one of the daemon's own records. See [`Self::write_daemon_object`].
    pub async fn delete_daemon_object(&self, path: &str) -> Result<()> {
        Fs::new(self.local_mount()?.as_ref()).delete(path).await
    }

    /// List the daemon's own records under `prefix`, by key. See
    /// [`Self::write_daemon_object`].
    pub async fn list_daemon_objects(&self, prefix: &str) -> Result<Vec<String>> {
        Fs::new(self.local_mount()?.as_ref()).list(prefix).await
    }

    fn local_mount(&self) -> Result<Arc<dyn SyncableStore>> {
        self.get_remote("local")
            .ok_or_else(|| anyhow!("no local store for this user"))
    }
}

/// A person's file being written as a stream, which says that removal may be
/// owed once it has replaced one ([`PersonTree::removal_owed`]).
struct TellsWhatIsOwed {
    sink: Box<dyn kotton_sys::store::ObjectSink>,
    tell: Option<super::RemovalOwed>,
    user_id: String,
}

#[async_trait::async_trait]
impl kotton_sys::store::ObjectSink for TellsWhatIsOwed {
    async fn push(&mut self, bytes: &[u8]) -> kotton_sys::store::ObjectStorageResult<()> {
        self.sink.push(bytes).await
    }

    async fn commit(&mut self) -> kotton_sys::store::ObjectStorageResult<()> {
        self.sink.commit().await
    }

    async fn commit_new(&mut self) -> kotton_sys::store::ObjectStorageResult<()> {
        self.sink.commit_new().await
    }

    async fn commit_over(&mut self, expect: &str, keep_replaced: bool) -> kotton_sys::store::ObjectStorageResult<String> {
        let written = self.sink.commit_over(expect, keep_replaced).await;
        if let Some(tell) = &self.tell {
            tell(&self.user_id);
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::UserStore;
    use crate::runtime::UserKeys;
    // Explicit rather than via `super::*`, which only re-exports it when the
    // `test-support` feature happens to be on.
    use kotton_schemas::to_object_key;
    use crate::MemoryObjectStorage;
    use std::sync::Arc;

    /// Data keys for an **unlocked** node — what a logged-in user's device holds.
    ///
    /// These tests exercise the ordinary VFS path, so they need a key. They used
    /// `UserKeys::keyless()`, which is keyless: before `SealedOnlyStorage` that
    /// silently produced a bare local store, so every assertion below was passing
    /// against **unencrypted** storage while production encrypts. The tests now
    /// fail loudly without a key, which is how the substitution came to light.
    fn unlocked_keys() -> UserKeys {
        UserKeys::new(Some([7u8; 32]))
    }

    #[tokio::test]
    async fn test_write_and_read_file() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        // Write a file
        runtime
            .write_file("/test.txt", b"Hello, world!")
            .await
            .unwrap();

        // Read it back
        let contents = runtime.read_file("/test.txt").await.unwrap();
        assert_eq!(contents, b"Hello, world!");
    }

    #[tokio::test]
    async fn test_file_exists() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        // File doesn't exist yet
        assert!(!runtime.file_exists("local", "/test.txt").await.unwrap());

        // Write file
        runtime
            .write_file("/test.txt", b"test")
            .await
            .unwrap();

        // Now it exists
        assert!(runtime.file_exists("local", "/test.txt").await.unwrap());
    }

    #[tokio::test]
    async fn test_delete_file() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        // Write and verify
        runtime
            .write_file("/test.txt", b"test")
            .await
            .unwrap();
        assert!(runtime.file_exists("local", "/test.txt").await.unwrap());

        // Delete
        runtime.delete_file("/test.txt").await.unwrap();
        assert!(!runtime.file_exists("local", "/test.txt").await.unwrap());
    }

    #[tokio::test]
    async fn test_list_files() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        // Write multiple files
        runtime
            .write_file("/docs/file1.txt", b"one")
            .await
            .unwrap();
        runtime
            .write_file("/docs/file2.txt", b"two")
            .await
            .unwrap();
        runtime
            .write_file("/other/file3.txt", b"three")
            .await
            .unwrap();

        // List files in /docs/
        let files = runtime.list_files("/docs/").await.unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.contains(&"docs/file1.txt".to_string()));
        assert!(files.contains(&"docs/file2.txt".to_string()));
    }

    /// A node with no data keys must **refuse** content, not store it in the clear.
    ///
    /// This is the invariant `SealedOnlyStorage` exists for. A keyless runtime is
    /// either a blind storage node — which moves data over the sealed path, not this
    /// one — or a device whose key is absent because it is locked. Neither may
    /// write a user's bytes to disk unencrypted, and both used to.
    #[tokio::test]
    async fn a_keyless_runtime_refuses_to_write_plaintext() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            UserKeys::keyless(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        assert!(
            runtime
                .write_file("/secrets.txt", b"not for disk")
                .await
                .is_err(),
            "a node holding no CEK must refuse content rather than write plaintext"
        );

        // And nothing landed: the refusal is not a partial write.
        assert!(!runtime.file_exists("local", "/secrets.txt").await.unwrap());
    }

    #[tokio::test]
    async fn routes_a_configured_prefix_to_its_mount() {
        use crate::runtime::{StorageMountEntry, StorageMountsFile};

        let temp = tempfile::tempdir().unwrap();
        let runtime = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        let memory_storage = Arc::new(MemoryObjectStorage::new());
        runtime
            .add_remote(
                "memory".to_string(),
                memory_storage.clone(),
                kotton_wire::remote::RemoteConfig {
                    backend: kotton_wire::remote::RemoteBackend::Local {
                        path: temp.path().join("memory-data"),
                    },
                    cache_dir: None,
                    key_format: kotton_wire::remote::KeyFormat::default(),
                },
            )
            .unwrap();

        // Route `/mem` to the memory remote, the way a user would.
        StorageMountsFile {
            mounts: vec![StorageMountEntry {
                path: "/mem".to_string(),
                remote: "memory".to_string(),
            }],
        }
        .save(temp.path())
        .unwrap();
        runtime.invalidate_mount_router();

        // The caller names a path, never a store.
        runtime.write_file("/mem/test.txt", b"routed!").await.unwrap();
        let contents = runtime.read_file("/mem/test.txt").await.unwrap();
        assert_eq!(contents, b"routed!");

        // A path outside the mount falls back to local, and the two do not mix.
        runtime.write_file("/elsewhere.txt", b"local!").await.unwrap();
        assert_eq!(
            runtime.read_file("/elsewhere.txt").await.unwrap(),
            b"local!"
        );
    }

    /// **A routed mount holds the key the person's door names** — the same key
    /// the store's own backend would, however the path was spelled — never
    /// rooted twice.
    ///
    /// The second backend is a plain in-memory store so the key it is handed
    /// can be read off it directly. `/photos/a.jpg` rests there at
    /// `files/photos/a.jpg`, which is [`super::person_key`] — the one function
    /// that names a key under the root — and at no bare `photos/a.jpg`; a read,
    /// a listing and a `path_kind` through the person's door find it. A second
    /// spelling of a path under the mount, `\photos\b.jpg`, lands on the mount
    /// too: the door routes on the path it keys by, so a spelling cannot send
    /// one file's bytes to the local store while its name points at the mount.
    #[tokio::test]
    async fn a_routed_mount_stores_the_key_the_persons_door_names() {
        use crate::runtime::{StorageMountEntry, StorageMountsFile};
        use kotton_sys::store::ObjectStorage as _;

        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let archive = Arc::new(MemoryObjectStorage::new());
        store
            .add_remote(
                "archive".to_string(),
                archive.clone(),
                kotton_wire::remote::RemoteConfig {
                    backend: kotton_wire::remote::RemoteBackend::Local {
                        path: temp.path().join("archive"),
                    },
                    cache_dir: None,
                    key_format: kotton_wire::remote::KeyFormat::default(),
                },
            )
            .unwrap();
        StorageMountsFile {
            mounts: vec![StorageMountEntry {
                path: "/photos".to_string(),
                remote: "archive".to_string(),
            }],
        }
        .save(temp.path())
        .unwrap();
        store.invalidate_mount_router();

        store.write_file("/photos/a.jpg", b"alpha").await.unwrap();
        let key = super::person_key("/photos/a.jpg");
        assert_eq!(key, "files/photos/a.jpg");
        assert_eq!(
            archive.get(std::path::Path::new(&key)).await.unwrap().as_ref(),
            b"alpha",
            "the mount holds the key the store's own backend would"
        );
        assert!(
            archive.get(std::path::Path::new("photos/a.jpg")).await.is_err(),
            "nothing rests at the bare key"
        );
        assert_eq!(store.read_file("/photos/a.jpg").await.unwrap(), b"alpha");

        store.write_file("\\photos\\b.jpg", b"bravo").await.unwrap();
        assert_eq!(
            archive
                .get(std::path::Path::new(&super::person_key("/photos/b.jpg")))
                .await
                .expect("a second spelling of a path under the mount lands on the mount")
                .as_ref(),
            b"bravo"
        );
        assert_eq!(store.read_file("/photos/b.jpg").await.unwrap(), b"bravo");

        let names: Vec<String> = store
            .list_children("/photos")
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, vec!["a.jpg".to_string(), "b.jpg".to_string()]);
        assert_eq!(store.path_kind("/photos/a.jpg").await.unwrap(), Some(super::PathKind::File));
        assert!(
            !store.list_files("/").await.unwrap().iter().any(|k| k.contains("photos")),
            "the local store holds none of the mount's files"
        );
    }

    /// A file's stamp is its own size and time, the same once it is packed, and another once it is
    /// written over.
    #[tokio::test]
    async fn a_files_stamp_changes_with_a_write_and_not_with_packing() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.write_file("/notes/a.md", b"alpha").await.unwrap();
        let loose = store.file_stamp("/notes/a.md").await.unwrap();
        assert!(loose.0 == 5 && loose.1.is_some(), "{loose:?}");
        // Into the next second, so that a time taken at the packing would be another.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        store.local_mount().unwrap().pack_loose().await.unwrap().expect("it packs");
        assert_eq!(store.opened_whole("/notes/a.md").await.unwrap(), None, "it is not packed");
        assert_eq!(store.file_stamp("/notes/a.md").await.unwrap(), loose);
        store.write_file("/notes/a.md", b"bravo").await.unwrap();
        assert_ne!(store.file_stamp("/notes/a.md").await.unwrap(), loose);
        store.file_stamp("/notes/none.md").await.unwrap_err();
    }

    /// **A directory listing is one level deep, loose or packed.** The store
    /// lists files at every depth; `list_children` folds that into what a file
    /// browser draws — the files directly inside, and one row per directory
    /// that anything deeper lies in — and the answer does not change when the
    /// packing pass moves the objects out of their loose files.
    #[tokio::test]
    async fn a_directory_lists_its_own_children_before_and_after_packing() {
        use super::{DirChild, PathKind};
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.write_file("/notes/a.md", b"alpha").await.unwrap();
        store.write_file("/notes/trip/b.md", b"bravo!").await.unwrap();
        store.write_file("/notes/trip/deeper/c.md", b"c").await.unwrap();
        store.write_file("/elsewhere.md", b"not in notes").await.unwrap();

        let shape = |children: Vec<DirChild>| {
            children
                .into_iter()
                .map(|c| (c.name, c.is_dir, c.size))
                .collect::<Vec<_>>()
        };
        let want = vec![
            ("a.md".to_string(), false, 5),
            ("trip".to_string(), true, 0),
        ];
        assert_eq!(shape(store.list_children("/notes").await.unwrap()), want);
        assert_eq!(
            shape(store.list_children("/").await.unwrap()),
            vec![("elsewhere.md".to_string(), false, 12), ("notes".to_string(), true, 0)]
        );
        let a = store
            .list_children("/notes")
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.name == "a.md")
            .unwrap();
        assert!(a.modified.is_some(), "a loose file carries the time it was written");

        crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local")
            .await
            .unwrap()
            .expect("an unlocked store packs");
        assert_eq!(
            shape(store.list_children("/notes").await.unwrap()),
            want,
            "packing changed what the directory lists"
        );

        assert_eq!(store.path_kind("/notes/a.md").await.unwrap(), Some(PathKind::File));
        assert_eq!(store.path_kind("/notes/trip").await.unwrap(), Some(PathKind::Dir));
        assert_eq!(store.path_kind("/").await.unwrap(), Some(PathKind::Dir));
        assert_eq!(store.path_kind("/nothing").await.unwrap(), None);
        assert_eq!(store.path_kind("/note").await.unwrap(), None, "a prefix of a name is not a directory");
    }

    /// **A folder the person makes is an object: listed while empty, packed,
    /// and outliving its last file.**
    ///
    /// A store that kept files only would keep a folder exactly as long as
    /// something was in it, and could not make one empty at all.
    #[tokio::test]
    async fn a_folder_the_person_makes_is_listed_empty_and_outlives_its_last_file() {
        use super::{DirChild, PathKind};
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.write_file("/notes/a.md", b"alpha").await.unwrap();
        store.create_dir("/notes/trip").await.unwrap();

        let shape = |children: Vec<DirChild>| {
            children
                .into_iter()
                .map(|c| (c.name, c.is_dir, c.size))
                .collect::<Vec<_>>()
        };
        let parent = vec![("a.md".to_string(), false, 5), ("trip".to_string(), true, 0)];
        assert_eq!(shape(store.list_children("/notes").await.unwrap()), parent);
        assert!(
            store.list_children("/notes/trip").await.unwrap().is_empty(),
            "a new folder is empty: its own entry is not a child of it"
        );
        assert_eq!(store.path_kind("/notes/trip").await.unwrap(), Some(PathKind::Dir));
        assert!(
            store.list_files("/notes/").await.unwrap().contains(&"notes/trip/".to_string()),
            "the flat listing names the folder as a folder"
        );

        // Missing parents appear with it, as they do for a file.
        store.create_dir("/deep/er/still").await.unwrap();
        assert_eq!(store.path_kind("/deep/er").await.unwrap(), Some(PathKind::Dir));

        // Anything already there refuses: a file, a made folder, an implied one,
        // and the root.
        for taken in ["/notes/a.md", "/notes/trip", "/notes", "/"] {
            let err = store.create_dir(taken).await.unwrap_err().to_string();
            assert_eq!(err, "already exists", "{taken}");
        }

        // A file put in and taken out leaves the folder, still empty.
        store.write_file("/notes/trip/b.md", b"b").await.unwrap();
        store.delete_file("/notes/trip/b.md").await.unwrap();
        assert!(store.list_children("/notes/trip").await.unwrap().is_empty());
        assert_eq!(store.path_kind("/notes/trip").await.unwrap(), Some(PathKind::Dir));

        crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local")
            .await
            .unwrap()
            .expect("an unlocked store packs");
        assert_eq!(
            shape(store.list_children("/notes").await.unwrap()),
            parent,
            "packing changed what the folder's parent lists"
        );
        assert!(store.list_children("/notes/trip").await.unwrap().is_empty());
        assert_eq!(store.path_kind("/notes/trip").await.unwrap(), Some(PathKind::Dir));
    }

    /// **No path names the entry a folder is kept at**, so no guard keeps it:
    /// every spelling of it canonicalises onto the folder's own name, which is
    /// not a file, and the entry survives every file verb aimed at it.
    #[tokio::test]
    async fn no_path_reaches_the_entry_a_folder_is_kept_at() {
        use super::PathKind;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.create_dir("/trip").await.unwrap();
        for spelling in ["/trip/.", "/trip/./", "trip\\.", "/trip/x/..", "/trip/."] {
            assert!(store.read_file(spelling).await.is_err(), "{spelling} read as a file");
            let _ = store.delete_file(spelling).await;
            assert_eq!(
                store.path_kind("/trip").await.unwrap(),
                Some(PathKind::Dir),
                "a delete of {spelling} took the folder away"
            );
        }
        assert!(store.list_children("/trip").await.unwrap().is_empty());
    }

    /// **The folder's name does not reach the disk.** Its entry is sealed and
    /// blinded like a file, so what rests under the store's own directory
    /// carries no segment of the path the person chose.
    #[tokio::test]
    async fn a_folders_name_rests_nowhere_on_disk() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.create_dir("/Divorce-Filings/Mediator").await.unwrap();
        fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                out.push(e.file_name().to_string_lossy().into_owned());
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), out);
                }
                if e.file_type().unwrap().is_file() {
                    let bytes = std::fs::read(e.path()).unwrap();
                    let text = String::from_utf8_lossy(&bytes);
                    assert!(!text.contains("Divorce") && !text.contains("Mediator"), "{:?}", e.path());
                }
            }
        }
        let mut names = Vec::new();
        walk(temp.path(), &mut names);
        assert!(!names.is_empty(), "nothing rests on disk at all");
        for n in names {
            assert!(!n.contains("Divorce") && !n.contains("Mediator"), "{n} rests on disk");
        }
    }

    /// **What one listing of a hundred files costs, loose and packed** —
    /// measured. A hundred files of the size the "before" run used (the
    /// sandbox's `list-entries` over a plain directory, the same hundred plus
    /// one), listed seven times each way, with every timing printed:
    ///
    /// ```text
    /// cargo test -p kotton-store --lib a_listing_of_a_hundred_files -- --nocapture
    /// ```
    ///
    /// Loose, every object is opened to read the path it carries — its stored
    /// key is blinded and names nothing — so the cost grows with
    /// the bytes under the prefix. Packed, the sealed manifest answers.
    #[tokio::test]
    async fn a_listing_of_a_hundred_files_is_measured_loose_and_packed() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        for i in 0..100 {
            let body = format!("body {i} ").repeat(40);
            store
                .write_file(&format!("/notes/note-{i:03}.md"), body.as_bytes())
                .await
                .unwrap();
        }
        store.write_file("/notes/ok.txt", b"in-grant").await.unwrap();

        let time = |label: &'static str| {
            let store = &store;
            async move {
                let mut times = Vec::new();
                for _ in 0..7 {
                    let t = std::time::Instant::now();
                    let listed = store.list_children("/notes").await.unwrap();
                    times.push(t.elapsed());
                    assert_eq!(listed.len(), 101);
                }
                eprintln!("{label}: list of 101 entries through the store: {times:?}");
            }
        };
        time("loose").await;
        crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local")
            .await
            .unwrap()
            .expect("an unlocked store packs");
        time("packed").await;
    }

    /// **No path in the person's tree names one of the daemon's records** —
    /// the reach half, at the store.
    ///
    /// Without the prefix, an app granted `files.write` on `/` could write
    /// `network/members/did:key:z6MkForgedByAnApp` and the membership set would
    /// read it back as an own device. The person's tree is rooted at
    /// [`super::PERSON_TREE_ROOT`] now, so the same path, and every spelling
    /// that tries to climb out of it, lands in the person's own tree, and the
    /// daemon's listing of its records does not see it.
    #[tokio::test]
    async fn a_path_in_the_persons_tree_cannot_name_a_daemon_record() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store
            .write_daemon_object("/network/members/did:key:zReal", b"the daemon's")
            .await
            .unwrap();

        for spelling in [
            "/network/members/did:key:zForged",
            "network/members/did:key:zForged2",
            "/../network/members/did:key:zForged3",
            "/notes/../../network/members/did:key:zForged4",
            "..\\..\\network\\members\\did:key:zForged5",
        ] {
            store.write_file(spelling, b"an app's").await.unwrap();
        }
        assert_eq!(
            store.list_daemon_objects("/network/members/").await.unwrap(),
            vec!["network/members/did:key:zReal".to_string()],
            "a write in the person's tree reached the daemon's records"
        );
        assert!(
            store.read_file("/network/members/did:key:zReal").await.is_err(),
            "a read in the person's tree reached the daemon's record"
        );
        assert_eq!(
            store
                .read_daemon_object("/network/members/did:key:zReal")
                .await
                .unwrap(),
            b"the daemon's"
        );
        assert_eq!(
            store.path_kind("/network/members/did:key:zReal").await.unwrap(),
            None
        );
        // And deleting through the person's tree deletes nothing of the
        // daemon's — the Files view's delete, which unpaired devices.
        assert!(
            store.delete_file("/network/members/did:key:zReal").await.is_err(),
            "there is nothing at that path in the person's tree to delete"
        );
        assert!(store
            .read_daemon_object("/network/members/did:key:zReal")
            .await
            .is_ok());
    }

    /// **A daemon object streamed in lands outside the person's tree, and not
    /// before it commits** — the door a model's weights come through, which no
    /// `files` grant reaches.
    ///
    /// An uncommitted sink leaves nothing at the key; a committed one reads
    /// back whole and in ranges through the daemon's verbs; and every spelling
    /// of the same path in the person's tree — read, list, write, delete —
    /// reaches their own file and never the daemon's object.
    #[tokio::test]
    async fn a_streamed_daemon_object_lands_outside_the_persons_tree() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let key = "models/abc.weights";
        let body: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();

        // Dropped uncommitted: nothing is there under any name.
        {
            let mut sink = store
                .begin_daemon_object_write(key)
                .await
                .unwrap()
                .expect("the local mount streams");
            sink.push(&body[..1024]).await.unwrap();
        }
        assert!(store.read_daemon_object(key).await.is_err());

        let mut sink = store
            .begin_daemon_object_write(key)
            .await
            .unwrap()
            .expect("the local mount streams");
        for chunk in body.chunks(1 << 20) {
            sink.push(chunk).await.unwrap();
        }
        sink.commit().await.unwrap();

        assert_eq!(store.read_daemon_object(key).await.unwrap(), body);
        let (mid, total) = store
            .read_daemon_object_range(key, 1_000_000, 4096)
            .await
            .unwrap();
        assert_eq!(total, body.len() as u64);
        assert_eq!(mid, &body[1_000_000..1_004_096]);

        // The person's tree does not see it, and cannot touch it.
        assert!(store.read_file("/models/abc.weights").await.is_err());
        assert!(store.list_files("/").await.unwrap().is_empty());
        assert!(store.list_children("/").await.unwrap().is_empty());
        assert!(store.delete_file("/models/abc.weights").await.is_err());
        store
            .write_file("/models/abc.weights", b"a file of the person's")
            .await
            .unwrap();
        assert_eq!(store.read_daemon_object(key).await.unwrap(), body);
        assert_eq!(
            store.read_file("/models/abc.weights").await.unwrap(),
            b"a file of the person's"
        );
    }

    /// **The person's tree lists their files and nothing of the daemon's** —
    /// what the file browser draws at *Personal*, loose and packed.
    #[tokio::test]
    async fn the_persons_tree_lists_no_daemon_record() {
        use super::PathKind;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store
            .write_daemon_object("/network/members/did:key:zReal", b"{}")
            .await
            .unwrap();
        store
            .write_daemon_object("/messages/read/did:key:zSarah", b"{}")
            .await
            .unwrap();
        store.write_file("/notes/a.md", b"mine").await.unwrap();
        store.write_file("/top.md", b"mine too").await.unwrap();

        for when in ["loose", "packed"] {
            let names: Vec<String> = store
                .list_children("/")
                .await
                .unwrap()
                .into_iter()
                .map(|c| c.name)
                .collect();
            assert_eq!(names, vec!["notes".to_string(), "top.md".to_string()], "{when}");
            let mut all = store.list_files("/").await.unwrap();
            all.sort();
            assert_eq!(all, vec!["notes/a.md".to_string(), "top.md".to_string()], "{when}");
            assert_eq!(store.path_kind("/network").await.unwrap(), None, "{when}");
            assert_eq!(store.path_kind("/messages").await.unwrap(), None, "{when}");
            assert_eq!(store.path_kind("/notes").await.unwrap(), Some(PathKind::Dir), "{when}");
            crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local")
                .await
                .unwrap()
                .expect("an unlocked store packs");
        }
        // Both halves are the same mount, sealed and packed by the same pass.
        assert_eq!(
            store.read_daemon_object("/messages/read/did:key:zSarah").await.unwrap(),
            b"{}"
        );
        assert_eq!(store.read_file("/notes/a.md").await.unwrap(), b"mine");
    }

    /// **The versions switch a person flips lands under their tree's root** —
    /// the switch works on store keys. Through `UserStore` the person's `/notes/a.md` is the
    /// object `files/notes/a.md`: the switch, the versions and a restore all
    /// reach it, and the same verbs spelled at a daemon record's key find
    /// nothing of the person's and switch nothing of the daemon's.
    #[tokio::test]
    async fn the_versions_switch_a_person_flips_lands_under_their_trees_root() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            UserKeys::new(Some([7u8; 32])).with_log("did:key:zThisDevice", &[3u8; 32]),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let local = store.get_remote("local").unwrap();
        let pack = || async {
            crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local")
                .await
                .unwrap()
                .expect("an unlocked store packs");
        };
        store
            .write_daemon_object("/network/members/did:key:zReal", b"the daemon's")
            .await
            .unwrap();
        store.write_file("/notes/a.md", b"the good draft").await.unwrap();

        store.set_file_keep_versions("/notes/a.md", true).await.unwrap();
        assert!(store.file_keeps_versions("/notes/a.md").await.unwrap());
        assert!(
            local
                .keeps_versions(std::path::Path::new("files/notes/a.md"))
                .await
                .unwrap(),
            "the switch did not land on the object beneath the person's root"
        );
        assert!(
            !local.keeps_versions(std::path::Path::new("notes/a.md")).await.unwrap(),
            "the switch landed on the unrooted key"
        );

        store.write_file("/notes/a.md", b"the bad edit").await.unwrap();
        pack().await;
        let versions = store.file_versions("/notes/a.md").await.unwrap();
        assert!(!versions.is_empty(), "a superseded version was not kept");
        let good = versions
            .iter()
            .find(|v| v.size == b"the good draft".len() as u64)
            .expect("the good draft is among the kept versions")
            .content_id
            .clone();
        store.restore_file_version("/notes/a.md", &good).await.unwrap();
        assert_eq!(store.read_file("/notes/a.md").await.unwrap(), b"the good draft");

        // The daemon's record is not a file of the person's: the switch
        // spelled at its key finds nothing, and the record keeps no versions.
        let daemon_path = "/network/members/did:key:zReal";
        assert!(store.set_file_keep_versions(daemon_path, true).await.is_err());
        assert!(
            !matches!(store.file_keeps_versions(daemon_path).await, Ok(true)),
            "the daemon's record reads as keeping versions through the person's door"
        );
        assert!(
            store
                .file_versions(daemon_path)
                .await
                .map(|v| v.is_empty())
                .unwrap_or(true),
            "the person's door listed versions of the daemon's record"
        );
        assert!(
            store.restore_file_version(daemon_path, &good).await.is_err(),
            "a restore through the person's door wrote at the daemon record's path"
        );
        assert!(!local
            .keeps_versions(std::path::Path::new("network/members/did:key:zReal"))
            .await
            .unwrap());
        assert_eq!(
            store
                .read_daemon_object("/network/members/did:key:zReal")
                .await
                .unwrap(),
            b"the daemon's"
        );
    }

    /// **A hand-over is *sent* when its write is in the log, and not before**
    /// (*a device of your own*; the share sheet reads this).
    ///
    /// A write lands loose: durable, and in no segment, so the readout says
    /// nothing. The packing pass commits it into a segment and the readout
    /// names that segment's generation. A second write to the same path is
    /// loose again — the version the log holds is no longer the current one —
    /// and the next pass names a later generation. A path nobody wrote, and a
    /// store that keeps no history, answer nothing rather than a number.
    #[tokio::test]
    async fn a_write_is_in_the_log_once_a_pass_commits_it_and_not_while_it_is_loose() {
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            UserKeys::new(Some([7u8; 32])).with_log("did:key:zThisDevice", &[3u8; 32]),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let pack = || async {
            crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local")
                .await
                .unwrap()
                .expect("an unlocked store packs");
        };

        store.write_file("/Inbox/photo.jpg", b"the first").await.unwrap();
        assert_eq!(
            store.file_logged("/Inbox/photo.jpg").await.unwrap(),
            None,
            "a loose write read as in the log"
        );
        pack().await;
        let first = store
            .file_logged("/Inbox/photo.jpg")
            .await
            .unwrap()
            .expect("the pass committed the write into a segment");

        store.write_file("/Inbox/photo.jpg", b"the second").await.unwrap();
        assert_eq!(
            store.file_logged("/Inbox/photo.jpg").await.unwrap(),
            None,
            "the log's version read as current while a newer write is loose"
        );
        pack().await;
        let second = store
            .file_logged("/Inbox/photo.jpg")
            .await
            .unwrap()
            .expect("the second pass committed the second write");
        assert!(second > first, "{second} is not after {first}");

        assert_eq!(store.file_logged("/Inbox/nobody.jpg").await.unwrap(), None);

        let bare = tempfile::tempdir().unwrap();
        let unlogged = UserStore::create(
            "bob",
            "did:key:z6Mk...",
            bare.path().to_path_buf(),
            UserKeys::new(Some([7u8; 32])),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        unlogged.write_file("/Inbox/photo.jpg", b"the first").await.unwrap();
        crate::runtime::pack_mount(&*unlogged.get_remote("local").unwrap(), "local")
            .await
            .unwrap();
        assert_eq!(
            unlogged.file_logged("/Inbox/photo.jpg").await.unwrap(),
            None,
            "a store that keeps no history named a generation"
        );
    }

    #[test]
    fn test_to_object_key() {
        assert_eq!(to_object_key("/foo/bar"), "foo/bar");
        assert_eq!(to_object_key("foo/bar"), "foo/bar");
        assert_eq!(to_object_key("/foo\\bar"), "foo/bar");
        // Redundant slashes are collapsed by normalization (was: leading-only).
        assert_eq!(to_object_key("///foo///bar"), "foo/bar");
        // `.`/`..` are collapsed so a traversal cannot map to a sibling key (H3).
        assert_eq!(to_object_key("/notes/../../etc/identity"), "etc/identity");
        assert_eq!(to_object_key("/a/./b/../c"), "a/c");
        assert_eq!(to_object_key("/"), "");
    }

    /// A person's file or folder is renamed by their own paths, in the folder it
    /// is in, and nothing of it is among what was deleted. What has no place to
    /// go, or is not there, stays as it was.
    #[tokio::test]
    async fn a_person_renames_a_file_and_a_folder() {
        use super::PathKind;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.create_dir("/trip/empty").await.unwrap();
        for path in ["/trip/a.md", "/trip/deep/b.md", "/trip.md"] {
            store.write_file(path, path.as_bytes()).await.unwrap();
        }
        store.rename("/trip/deep/../a.md", "z.md", 4096).await.unwrap();
        store.rename("/trip", "tour", 4096).await.unwrap();
        store.rename("/trip.md", "about.md", 4096).await.unwrap();
        for (path, bytes) in [("/tour/z.md", "/trip/a.md"), ("/tour/deep/b.md", "/trip/deep/b.md"), ("/about.md", "/trip.md")] {
            assert_eq!(store.read_file(path).await.unwrap(), bytes.as_bytes(), "{path}");
        }
        assert_eq!(store.path_kind("/tour/empty").await.unwrap(), Some(PathKind::Dir));
        for gone in ["/trip", "/trip.md", "/tour/a.md"] {
            assert_eq!(store.path_kind(gone).await.unwrap(), None, "{gone}");
        }
        assert!(store.deleted_files().await.unwrap().is_empty());

        for (path, name, why) in [
            ("/", "x", "not found"),
            ("/none", "x", "not found"),
            ("/none", "tour", "not found"),
            ("/tour", "about.md", "already exists"),
            ("/about.md", "tour", "already exists"),
            ("/tour/z.md", "deep", "already exists"),
        ] {
            assert_eq!(store.rename(path, name, 4096).await.unwrap_err().to_string(), why, "{path} {name}");
        }
        for name in ["", ".", "..", "a/b", "a\\b"] {
            store.rename("/about.md", name, 4096).await.expect_err(name);
        }
        assert_eq!(store.read_file("/about.md").await.unwrap(), b"/trip.md");

        // The longest path there would be, and a byte less.
        let longest = "/voyage/deep/b.md".len();
        let refused = store.rename("/tour", "voyage", longest - 1).await.unwrap_err().to_string();
        assert_eq!(refused, kotton_wire::runner::PATHS_TOO_LONG);
        assert_eq!(store.path_kind("/voyage").await.unwrap(), None);
        store.rename("/tour", "voyage", longest).await.unwrap();
        assert_eq!(store.read_file("/voyage/deep/b.md").await.unwrap(), b"/trip/deep/b.md");
    }

    /// **On a paired device's mount a rename is refused in words**, as making a
    /// folder there is, and nothing is renamed to where a mount is.
    #[tokio::test]
    async fn a_paired_devices_mount_renames_nothing() {
        use crate::runtime::router::{Addressing, UserStorageRouter};
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        store.write_file("/trip/a.md", b"a").await.unwrap();
        let mut router = UserStorageRouter::new(store.get_remote("local").unwrap());
        let peer = crate::MemoryObjectStorage::new();
        router.add_mount_addressed("/laptop", std::sync::Arc::new(peer), Addressing::Names);
        *store.mount_router.write().unwrap() = Some(std::sync::Arc::new(router));

        for refused in [store.rename("/laptop/a.md", "b.md", 4096).await, store.create_dir("/laptop/trip").await] {
            let why = refused.unwrap_err().to_string();
            assert!(why.contains("is on a paired device's mount"), "{why}");
        }
        assert_eq!(store.rename("/trip", "laptop", 4096).await.unwrap_err().to_string(), "already exists");
        assert_eq!(store.read_file("/trip/a.md").await.unwrap(), b"a");
    }

    /// A person's delete is kept and put back by their own paths: a file, a
    /// folder with all in it as one step, and what a replace replaced, beside
    /// the new file. Nothing of the daemon's is listed, and its records are
    /// deleted as they were.
    #[tokio::test]
    async fn what_a_person_deletes_is_kept_and_put_back() {
        use super::PathKind;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6Mk...",
            temp.path().to_path_buf(),
            unlocked_keys(),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let paths = |kept: &[kotton_sys::store::DeletedFile]| {
            let mut paths: Vec<String> = kept.iter().map(|d| d.path.clone()).collect();
            paths.sort();
            paths
        };
        store.write_daemon_object("network/members/m", b"member").await.unwrap();
        store.delete_daemon_object("network/members/m").await.unwrap();
        store.create_dir("/trip/empty").await.unwrap();
        for path in ["/trip/a.md", "/trip/deep/b.md", "/trip.md"] {
            store.write_file(path, path.as_bytes()).await.unwrap();
        }

        for not_a_folder in ["/", "/trip.md", "/none"] {
            assert_eq!(store.delete_dir(not_a_folder).await.unwrap_err().to_string(), "not found", "{not_a_folder}");
        }
        store.delete_dir("/trip").await.unwrap();
        assert_eq!(store.path_kind("/trip").await.unwrap(), None);
        assert_eq!(store.read_file("/trip.md").await.unwrap(), b"/trip.md");
        store.delete_file("/trip.md").await.unwrap();
        assert!(store.delete_file("/trip.md").await.is_err(), "a file no longer there was deleted");
        let kept = store.deleted_files().await.unwrap();
        assert_eq!(paths(&kept), ["trip.md", "trip/a.md", "trip/deep/b.md"]);

        let back: Vec<_> = kept.iter().map(|d| (d.id.clone(), None)).collect();
        assert!(store.put_back(&back).await.unwrap().is_empty());
        assert_eq!(store.read_file("/trip/deep/b.md").await.unwrap(), b"/trip/deep/b.md");
        assert_eq!(store.path_kind("/trip/empty").await.unwrap(), None::<PathKind>);

        store.replace_file("/trip/a.md", b"imported").await.unwrap();
        let kept = store.deleted_files().await.unwrap();
        assert_eq!(paths(&kept), ["trip/a.md"]);
        assert_eq!(store.put_back(&[(kept[0].id.clone(), None)]).await.unwrap(), [kept[0].id.clone()]);
        let beside = (kept[0].id.clone(), Some("/trip/a 2.md".to_owned()));
        assert!(store.put_back(&[beside]).await.unwrap().is_empty());
        assert_eq!(store.read_file("/trip/a.md").await.unwrap(), b"imported");
        assert_eq!(store.read_file("/trip/a 2.md").await.unwrap(), b"/trip/a.md");

        // So is what a streamed write over the content expected replaced, and removal is told of.
        let told = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tell = Arc::clone(&told);
        store.on_removal_owed(Arc::new(move |_| {
            tell.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));
        let imported = store.content_id("/trip/a.md").await.unwrap().expect("a file is there");
        let mut sink = store.begin_new_file_write("/trip/a.md").await.unwrap().expect("it streams");
        sink.push(b"saved").await.unwrap();
        let saved = sink.commit_over(&imported, true).await.unwrap();
        assert_eq!(store.content_id("/trip/a.md").await.unwrap(), Some(saved));
        assert_eq!(store.read_file("/trip/a.md").await.unwrap(), b"saved");
        assert_eq!(paths(&store.deleted_files().await.unwrap()), ["trip/a.md"]);
        assert_eq!(told.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
