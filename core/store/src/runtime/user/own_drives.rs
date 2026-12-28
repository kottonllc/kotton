// SPDX-License-Identifier: AGPL-3.0-or-later
//! The drives of a device's own: what a person keeps on this
//! device alone and at no storage.
//!
//! Each is a sealed store of its own at `drives/<random name>` in the person's
//! directory, built by the stack that builds `local`
//! ([`crate::stack::build_sealed_store`]) under the keys their unlock brought.
//! So a drive has its own deleted files, its own versions and its own history,
//! and nothing of one is listed, put back or let go through another.
//!
//! **Nothing that carries bytes off this device can name one.** A pass, a
//! peer, a mount table and the roots index take a mount's name and resolve it
//! out of [`UserStore`]'s `remotes` and `config.remotes`. A drive here is in
//! neither, so none of them needs a check that passes over it. Nor is its store
//! lent a pack source (`crate::fetch`): every pack it names is on this device.
//!
//! **What says there are any is one sealed file**, [`RECORD`], in no tree a pass
//! carries: each drive's id, its name, the directory its store rests in and
//! when it was made. The id is a drive's one durable name, so the directory is
//! named by another random word: whoever lists the directories without the
//! person's key learns how many there are and no name a drive is known by.
//!
//! **What this device's disk says without the key**: how many directories there
//! are under `drives/`, how many packs and loose objects each holds and their
//! sizes and times, and the length of the record, which grows with the drives
//! and their names. The directories' names are random and are not the ids.
//!
//! **The shelves must be this device's.** A drive is opened only where they
//! rest it in its directory here; shelves that rest it elsewhere, as a
//! bucket's do, are refused before anything is written.

use super::files::PersonTree;
use super::UserStore;
use crate::runtime::roots::{new_root_id, write_durably};
use anyhow::{anyhow, Context as _, Result};
use kotton_sys::store::{Shelves, SyncableStore};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, RwLock};

/// The directory under a person's own that the drives' stores rest in.
const DIR: &str = "drives";
/// The sealed record of them, beside it.
const RECORD: &str = "own-drives.sealed";
/// What the record is sealed as: a domain of its own.
const DOMAIN: &[u8] = b"kotton/own-drives/v1\0";
/// The record's shape. Another is refused, never read as this one.
const VERSION: u32 = 1;

/// Held across a change to a record: read, changed and written as one step,
/// whichever handle on the person's store asks.
static CHANGING: Mutex<()> = Mutex::new(());

/// A drive of this device's own, as its person is told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnDrive {
    /// Its one durable name, made at random with it.
    pub id: String,
    /// What the person calls it.
    pub name: String,
    /// When it was made, seconds since the Unix epoch.
    pub made: u64,
}

impl OwnDrive {
    /// How many copies there are of what is in it: one, on this device, by what
    /// such a drive is.
    pub const COPIES: u32 = 1;
}

/// One drive in the record.
#[derive(Clone, Serialize, Deserialize)]
struct Recorded {
    id: String,
    name: String,
    /// The directory under [`DIR`] its store rests in.
    dir: String,
    made: u64,
}

#[derive(Serialize, Deserialize)]
struct Record {
    version: u32,
    drives: Vec<Recorded>,
}

/// A recorded drive and its open store.
pub(super) struct Open {
    recorded: Recorded,
    store: Arc<dyn SyncableStore>,
}

impl Open {
    fn said(&self) -> OwnDrive {
        let Recorded { id, name, made, .. } = self.recorded.clone();
        OwnDrive { id, name, made }
    }
}

/// The open drives, or why this handle opened none: no keys, or a record that
/// did not read. Kept as the reason rather than as no drives, so a record this
/// device could not read is never answered as empty nor written over.
pub(super) type Held = RwLock<Result<Vec<Open>, String>>;

/// Before [`UserStore::open_own_drives`] has run.
pub(super) fn none_opened() -> Held {
    RwLock::new(Err("this device's own drives are not open".into()))
}

/// A drive's name: some text. What else a name may be is the asking verb's to
/// say, which has the person's other drives to compare it with.
fn named(name: &str) -> Result<String> {
    match name.trim() {
        "" => Err(anyhow!("a drive needs a name")),
        name => Ok(name.to_owned()),
    }
}

impl UserStore {
    /// Open the drives the record names, over the device's own shelves.
    pub(super) fn open_own_drives(&self, shelves: &dyn Shelves) {
        let opened = self.recorded().map(|recorded| {
            recorded.into_iter().map(|recorded| Ok(Open { store: self.open_own(shelves, &recorded.dir)?, recorded })).collect()
        });
        let opened: Result<Vec<Open>> = opened.and_then(|opened| opened);
        if let Err(why) = &opened {
            // A store with no keys is the locked state every restart begins in.
            if self.sealing_keys().is_some() {
                tracing::warn!(user_id = self.user_id(), "this device's own drives were not opened: {why:#}");
            }
        }
        *self.own_drives.write().unwrap() = opened.map_err(|why| format!("{why:#}"));
    }

    /// The store of the drive that rests in `dir`: the sealed stack `local` is,
    /// over the shelf `shelves` opens, with no fetch beneath it. Refused where
    /// that shelf does not rest in `dir` on this device.
    fn open_own(&self, shelves: &dyn Shelves, dir: &str) -> Result<Arc<dyn SyncableStore>> {
        let path = self.base_dir().join(DIR).join(dir);
        let backing = shelves.backing(self.user_id(), dir, &path);
        if backing != crate::shelf::dir_backing(&path) {
            return Err(anyhow!("a drive of this device's own is kept on this device, and this node keeps its files elsewhere"));
        }
        let keys = self.sealing_keys();
        Ok(crate::stack::build_sealed_store(
            crate::stack::ArcStore(shelves.open(self.user_id(), dir, &path)),
            &backing,
            keys.map(|k| *k.cek),
            keys.map(|k| *k.path_key),
            self.ctx.log_identity(),
            kotton_wire::remote::KeyFormat::Blinded,
        ))
    }

    fn own_drives_key(&self) -> Result<&[u8; 32]> {
        let keys = self.sealing_keys();
        let keys = keys.ok_or_else(|| anyhow!("this node holds no keys for {}, so it has no drive of its own open for them", self.user_id()))?;
        Ok(keys.cek)
    }

    /// The drives in the record: none where there is no record yet.
    fn recorded(&self) -> Result<Vec<Recorded>> {
        let key = self.own_drives_key()?;
        let sealed = match std::fs::read(self.base_dir().join(RECORD)) {
            Ok(sealed) => sealed,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).context("the record of this device's own drives could not be read"),
        };
        let plain = crate::provider::open_envelope(key, DOMAIN, &sealed)
            .map_err(|e| anyhow!("the record of this device's own drives does not open under this person's key: {e}"))?;
        let record: Record = serde_json::from_slice(&plain).context("the record of this device's own drives does not read")?;
        if record.version != VERSION {
            return Err(anyhow!("the record of this device's own drives is of version {}, which this version does not read", record.version));
        }
        Ok(record.drives)
    }

    /// Seal the record and write it, so that a crash leaves the old or the new.
    fn record(&self, drives: Vec<Recorded>) -> Result<()> {
        let plain = serde_json::to_vec(&Record { version: VERSION, drives })?;
        let sealed = crate::provider::seal_envelope(self.own_drives_key()?, DOMAIN, &plain)
            .map_err(|e| anyhow!("sealing the record of this device's own drives: {e}"))?;
        write_durably(&self.base_dir().join(RECORD), &sealed)
    }

    /// Make a drive of this device's own called `name`, empty: its store, and
    /// the record that names it saved before this answers. `shelves` are the
    /// device's, as [`UserStore::create`] is handed them.
    ///
    /// Refused on a store with no keys.
    pub fn make_own_drive(&self, name: &str, shelves: &dyn Shelves) -> Result<OwnDrive> {
        let name = named(name)?;
        let mut held = self.own_drives.write().unwrap();
        let open = held.as_mut().map_err(|why| anyhow!("{why}"))?;
        let _changing = CHANGING.lock().unwrap();
        let mut drives = self.recorded()?;
        let made = u64::try_from(kotton_common::time::now_secs()).unwrap_or(0);
        let new = Recorded { id: new_root_id(), name, dir: new_root_id(), made };
        let store = self.open_own(shelves, &new.dir)?;
        let path = self.base_dir().join(DIR).join(&new.dir);
        kotton_common::fs::create_dir_all_owner_only(&path).with_context(|| format!("making {path:?}"))?;
        drives.push(new.clone());
        if let Err(e) = self.record(drives) {
            // Named by no record, and empty.
            let _ = std::fs::remove_dir(&path);
            return Err(e);
        }
        let opened = Open { store, recorded: new };
        let said = opened.said();
        open.push(opened);
        Ok(said)
    }

    /// This device's own drives, in the order they were made. Refused, with
    /// why, where none could be opened: this node holds no keys, or the record
    /// did not read.
    pub fn own_drives(&self) -> Result<Vec<OwnDrive>> {
        let held = self.own_drives.read().unwrap();
        Ok(held.as_ref().map_err(|why| anyhow!("{why}"))?.iter().map(Open::said).collect())
    }

    /// The tree of the drive of this device's own whose id is `id`.
    pub fn own_drive(&self, id: &str) -> Result<PersonTree<'_>> {
        let held = self.own_drives.read().unwrap();
        let open = held.as_ref().map_err(|why| anyhow!("{why}"))?;
        let drive = open.iter().find(|drive| drive.recorded.id == id).ok_or_else(no_such_drive)?;
        Ok(PersonTree::own(self, Arc::clone(&drive.store)))
    }

    /// Call the drive of this device's own whose id is `id` by `name` from now
    /// on, in the record before this answers. Its id and its store stay.
    pub fn rename_own_drive(&self, id: &str, name: &str) -> Result<()> {
        let name = named(name)?;
        let mut held = self.own_drives.write().unwrap();
        let open = held.as_mut().map_err(|why| anyhow!("{why}"))?;
        let open = open.iter_mut().find(|drive| drive.recorded.id == id).ok_or_else(no_such_drive)?;
        let _changing = CHANGING.lock().unwrap();
        let mut drives = self.recorded()?;
        drives.iter_mut().find(|drive| drive.id == id).ok_or_else(no_such_drive)?.name.clone_from(&name);
        self.record(drives)?;
        open.recorded.name = name;
        Ok(())
    }
}

fn no_such_drive() -> anyhow::Error {
    anyhow!("no drive of this device's own has that id")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::roots::enrolled_targets;
    use crate::runtime::user::sync::Outbound;
    use crate::runtime::{EarlierLayout, UserKeys};
    use kotton_wire::ipc::SyncDirection;
    use kotton_wire::remote::{KeyFormat, RemoteBackend, RemoteConfig};
    use std::collections::BTreeMap;
    use std::path::Path;

    const SHELVES: crate::LocalShelves<kotton_fs::OsFilesystem> = crate::LocalShelves(kotton_fs::OsFilesystem);

    fn keys() -> UserKeys {
        UserKeys::new(Some([7u8; 32])).with_log("did:key:zThisDevice", &[3u8; 32])
    }

    /// Alice's store at `at`, made and its configuration saved.
    fn made(at: &Path) -> UserStore {
        let store = UserStore::create("alice", "did:key:zAlice", at.to_path_buf(), keys(), &SHELVES).unwrap();
        store.save_config().unwrap();
        store
    }

    async fn load(at: &Path, keys: UserKeys) -> Result<UserStore> {
        UserStore::load("alice", "did:key:zAlice", at.to_path_buf(), keys, &SHELVES).await
    }

    /// Every path under `at`, with a file's bytes and nothing for a directory.
    fn everything(at: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
        let mut all = BTreeMap::new();
        let mut open = vec![at.to_path_buf()];
        while let Some(dir) = open.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let named = path.strip_prefix(at).unwrap().to_string_lossy().into_owned();
                if path.is_dir() {
                    all.insert(named, None);
                    open.push(path);
                } else {
                    all.insert(named, Some(std::fs::read(&path).unwrap()));
                }
            }
        }
        all
    }

    async fn pack(tree: &PersonTree<'_>) {
        crate::runtime::pack_mount(&*tree.store().unwrap(), "own").await.unwrap().expect("a store with keys packs");
    }

    async fn deleted(tree: &PersonTree<'_>) -> Vec<String> {
        tree.deleted_files().await.unwrap().into_iter().map(|file| file.id).collect()
    }

    /// **A folder without this version's mark is refused, and left byte for byte
    /// as it was**: with no mark, with an earlier one, and with no
    /// `config.toml`; with the keys and without them.
    #[tokio::test]
    async fn a_store_without_the_layout_mark_is_refused_and_left_as_it_was() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("config.toml");
        let store = made(temp.path());
        store.write_file("/notes/a.md", b"alpha").await.unwrap();
        drop(store);
        let marked = std::fs::read_to_string(&config).unwrap();
        assert!(marked.contains("layout = 2\n"), "{marked}");
        load(temp.path(), keys()).await.unwrap();

        for spelled in [Some(""), Some("layout = 1\n"), Some("layout = 3\n"), None] {
            match spelled {
                Some(mark) => std::fs::write(&config, marked.replacen("layout = 2\n", mark, 1)).unwrap(),
                None => std::fs::remove_file(&config).unwrap(),
            }
            let before = everything(temp.path());
            for keys in [keys(), UserKeys::keyless()] {
                let refused = load(temp.path(), keys).await.err().expect("a folder without the mark was opened");
                assert!(refused.is::<EarlierLayout>(), "{spelled:?}: {refused:#}");
            }
            assert!(everything(temp.path()) == before, "{spelled:?}: the refusal changed the folder");
        }
    }

    #[test]
    fn the_refusal_is_these_words() {
        assert_eq!(
            EarlierLayout.to_string(),
            "This Kotton folder was made by an earlier version, and this version does not open it. Nothing in it was \
             changed. Open it with the version that made it, or start again with a new folder."
        );
    }

    #[tokio::test]
    async fn a_new_identitys_tree_in_data_is_empty_and_its_first_drive_is_a_store_of_its_own() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        assert!(store.list_children("/").await.unwrap().is_empty());
        assert!(store.own_drives().unwrap().is_empty(), "a drive was made unasked");
        assert!(!temp.path().join(DIR).exists() && !temp.path().join(RECORD).exists());

        let data = everything(&temp.path().join("data"));
        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        let tree = store.own_drive(&desk.id).unwrap();
        tree.write_file("/a.md", b"alpha").await.unwrap();
        tree.create_dir("/Photos").await.unwrap();
        pack(&tree).await;

        assert_eq!(tree.read_file("/a.md").await.unwrap(), b"alpha");
        assert_eq!(tree.list_children("/").await.unwrap().len(), 2);
        assert!(store.list_children("/").await.unwrap().is_empty(), "the drive's files are in the tree in `data`");
        assert!(store.read_file("/a.md").await.is_err());
        assert!(everything(&temp.path().join("data")) == data, "the drive wrote in `data`");
    }

    /// **No mount name names one**, by its id, its name or its directory, and
    /// what lists or resolves mounts answers as it did.
    #[tokio::test]
    async fn an_own_drive_is_no_mount() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let config = std::fs::read(temp.path().join("config.toml")).unwrap();
        let answers = |store: &UserStore| {
            (store.list_remotes(), store.shelf_mounts(), enrolled_targets(&store.config.read().unwrap()).len())
        };
        let before = answers(&store);

        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        store.own_drive(&desk.id).unwrap().write_file("/a.md", b"alpha").await.unwrap();
        // Whatever saves the configuration next writes nothing of it.
        store.save_config().unwrap();

        assert_eq!(answers(&store), before);
        assert_eq!(std::fs::read(temp.path().join("config.toml")).unwrap(), config);
        let dir = store.recorded().unwrap()[0].dir.clone();
        for name in [&desk.id, &desk.name, &dir, &format!("{DIR}/{dir}")] {
            assert!(store.get_remote(name).is_none(), "a mount name reached the drive");
            assert!(store.list_sealed(name, None).await.is_err());
            assert!(store.read_sealed(name, "x").await.is_err());
            assert!(store.write_sealed(name, "x", b"sealed").await.is_err());
            assert!(store.sync_mount(name, "local", None, Outbound::Everything).await.is_err());
            assert!(store.sync_mount("local", name, None, Outbound::Everything).await.is_err());
        }
        // The mount table too: a path routed to one of its names stays in `data`.
        crate::runtime::StorageMountsFile {
            mounts: vec![crate::runtime::StorageMountEntry { path: "/desk".into(), remote: desk.id.clone() }],
        }
        .save(temp.path())
        .unwrap();
        store.invalidate_mount_router();
        store.write_file("/desk/b.md", b"bravo").await.unwrap();
        assert!(store.own_drive(&desk.id).unwrap().read_file("/b.md").await.is_err());
        assert_eq!(store.tree_in_data().read_file("/desk/b.md").await.unwrap(), b"bravo");
        // Nor does the table route a path of the drive's anywhere.
        store.own_drive(&desk.id).unwrap().write_file("/desk/c.md", b"charlie").await.unwrap();
        assert!(store.read_file("/desk/c.md").await.is_err());
    }

    /// **A pass carries nothing of one.** The drive written to and packed, a
    /// pass of `local` each way leaves a remote's listing as it was.
    #[tokio::test]
    async fn a_pass_carries_nothing_of_an_own_drive() {
        let (temp, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let store = made(temp.path());
        let remote = crate::stack::build_local_store(there.path().into(), kotton_fs::OsFilesystem, None, None, None, KeyFormat::Blinded);
        let config = RemoteConfig {
            backend: RemoteBackend::Local { path: there.path().into() },
            cache_dir: None,
            key_format: KeyFormat::Blinded,
        };
        store.add_remote("storage".into(), remote, config).unwrap();
        store.write_file("/shared.md", b"shared").await.unwrap();
        crate::runtime::pack_mount(&*store.get_remote("local").unwrap(), "local").await.unwrap();
        let pass = |direction| store.sync_mount("local", "storage", Some(direction), Outbound::Everything);
        pass(SyncDirection::Push).await.unwrap();
        pass(SyncDirection::Pull).await.unwrap();
        let before = everything(there.path());
        assert!(before.values().any(Option::is_some), "the premise: the pass carries `local`");

        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        let tree = store.own_drive(&desk.id).unwrap();
        tree.write_file("/packed.md", b"packed").await.unwrap();
        pack(&tree).await;
        tree.write_file("/loose.md", b"loose").await.unwrap();
        pass(SyncDirection::Push).await.unwrap();
        pass(SyncDirection::Pull).await.unwrap();
        assert!(everything(there.path()) == before, "a pass carried something of the drive");
    }

    /// **It rests sealed**, loose and packed: no file, folder, content, name or
    /// id of a drive is in a path or a byte under the person's directory.
    #[tokio::test]
    async fn an_own_drive_rests_sealed() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let desk = store.make_own_drive("Desk of Alice", &SHELVES).unwrap();
        let tree = store.own_drive(&desk.id).unwrap();
        tree.write_file("/Folder-of-hers/file-of-hers.md", b"content of hers").await.unwrap();
        for when in ["loose", "packed"] {
            for (path, bytes) in everything(temp.path()) {
                for word in [desk.id.as_str(), "Desk of Alice", "Folder-of-hers", "file-of-hers", "content of hers"] {
                    assert!(!path.contains(word), "{when}: `{word}` is in the path {path}");
                    let bytes = bytes.as_deref().unwrap_or_default();
                    assert!(!bytes.windows(word.len()).any(|w| w == word.as_bytes()), "{when}: `{word}` is in {path}");
                }
            }
            pack(&tree).await;
        }
    }

    #[tokio::test]
    async fn the_directory_is_not_the_id() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let ids = ["Desk", "Desk"].map(|name| store.make_own_drive(name, &SHELVES).unwrap().id);
        let dirs: Vec<String> = everything(&temp.path().join(DIR)).into_keys().collect();
        assert_eq!(dirs.len(), 2);
        assert!(ids[0] != ids[1] && ids.iter().all(|id| id.len() == 32 && !dirs.contains(id)), "{ids:?} {dirs:?}");
        #[cfg(unix)]
        for dir in dirs {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(temp.path().join(DIR).join(dir)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "a drive's directory is not its owner's alone");
        }
    }

    /// A store with no keys makes none and opens none, and says so rather than
    /// that there are none.
    #[tokio::test]
    async fn a_keyless_store_makes_and_opens_no_own_drive() {
        let temp = tempfile::tempdir().unwrap();
        let id = made(temp.path()).make_own_drive("Desk", &SHELVES).unwrap().id;
        let before = everything(temp.path());

        let locked = load(temp.path(), UserKeys::keyless()).await.unwrap();
        let refusals = [
            locked.make_own_drive("Other", &SHELVES).unwrap_err(),
            locked.own_drives().unwrap_err(),
            locked.own_drive(&id).err().unwrap(),
            locked.rename_own_drive(&id, "Other").unwrap_err(),
        ];
        for refused in refusals {
            assert!(refused.to_string().contains("holds no keys"), "{refused:#}");
        }
        assert!(everything(temp.path()) == before);
    }

    /// **What is deleted in one drive is kept there and put back there**, by a
    /// delete, a folder's delete and a replace. The same id put back or deleted
    /// for good through another drive, or through the tree in `data`, leaves it.
    #[tokio::test]
    async fn what_is_deleted_in_one_drive_is_kept_and_put_back_in_that_drive() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let [desk, shed] = ["Desk", "Shed"].map(|name| store.make_own_drive(name, &SHELVES).unwrap());
        let (desk, shed) = (store.own_drive(&desk.id).unwrap(), store.own_drive(&shed.id).unwrap());
        for tree in [&desk, &shed, &store.tree_in_data()] {
            tree.write_file("/a.md", b"alpha").await.unwrap();
        }
        desk.write_file("/trip/b.md", b"bravo").await.unwrap();
        desk.write_file("/c.md", b"charlie").await.unwrap();

        desk.delete_file("/a.md").await.unwrap();
        desk.delete_dir("/trip").await.unwrap();
        desk.replace_file("/c.md", b"delta").await.unwrap();
        let mut paths: Vec<String> = desk.deleted_files().await.unwrap().into_iter().map(|file| file.path).collect();
        paths.sort();
        assert_eq!(paths, ["a.md", "c.md", "trip/b.md"]);
        let kept = deleted(&desk).await;
        let back: Vec<_> = kept.iter().map(|id| (id.clone(), Some("/back.md".to_owned()))).collect();
        for other in [&shed, &store.tree_in_data()] {
            assert!(deleted(other).await.is_empty(), "a delete in one drive is listed in another");
            assert_eq!(other.read_file("/a.md").await.unwrap(), b"alpha");
            assert_eq!(other.put_back(&back).await.unwrap(), kept, "another drive put it back");
            other.delete_now(&kept).await.unwrap();
        }
        assert_eq!(deleted(&desk).await, kept, "another drive let go of it");

        let (a, rest): (Vec<_>, Vec<_>) =
            desk.deleted_files().await.unwrap().into_iter().partition(|file| file.path == "a.md");
        assert!(desk.put_back(&[(a[0].id.clone(), None)]).await.unwrap().is_empty());
        assert_eq!(desk.read_file("/a.md").await.unwrap(), b"alpha");
        desk.delete_now(&rest.into_iter().map(|file| file.id).collect::<Vec<_>>()).await.unwrap();
        assert!(deleted(&desk).await.is_empty());
        assert_eq!(desk.read_file("/c.md").await.unwrap(), b"delta");
    }

    #[tokio::test]
    async fn versions_stay_in_the_drive_they_were_made_in() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        let desk = store.own_drive(&desk.id).unwrap();
        let data = store.tree_in_data();
        desk.write_file("/a.md", b"the good draft").await.unwrap();
        data.write_file("/a.md", b"another file").await.unwrap();
        desk.set_file_keep_versions("/a.md", true).await.unwrap();
        assert!(!data.file_keeps_versions("/a.md").await.unwrap(), "one drive's switch is another's");
        desk.write_file("/a.md", b"the bad edit").await.unwrap();
        pack(&desk).await;
        pack(&data).await;

        let versions = desk.file_versions("/a.md").await.unwrap();
        let good = versions.iter().find(|v| v.size == 14).expect("the good draft is kept").content_id.clone();
        assert!(data.file_versions("/a.md").await.unwrap().is_empty());
        assert!(data.restore_file_version("/a.md", &good).await.is_err(), "another drive restored it");
        desk.restore_file_version("/a.md", &good).await.unwrap();
        assert_eq!(desk.read_file("/a.md").await.unwrap(), b"the good draft");
        assert_eq!(data.read_file("/a.md").await.unwrap(), b"another file");
    }

    /// Every spelling lands beneath the person's root in the drive's store, and
    /// the daemon's verbs reach `data` alone.
    #[tokio::test]
    async fn a_path_in_an_own_drive_cannot_name_a_daemon_record() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        let desk = store.own_drive(&desk.id).unwrap();
        store.write_daemon_object("/network/members/m", b"the daemon's").await.unwrap();
        assert!(desk.list_children("/").await.unwrap().is_empty());
        assert!(desk.store().unwrap().list(Path::new("")).await.unwrap().is_empty(), "a daemon record is in the drive");

        let spellings = ["/network/members/m", "/../network/members/m", "..\\..\\network\\members\\m"];
        for spelling in spellings {
            assert!(desk.read_file(spelling).await.is_err());
            desk.write_file(spelling, b"an app's").await.unwrap();
            let held = desk.store().unwrap().list(Path::new("")).await.unwrap();
            assert!(held.iter().all(|object| object.key.starts_with("files/")), "{spelling} left the person's root");
            desk.delete_file(spelling).await.unwrap();
        }
        assert_eq!(store.list_daemon_objects("/network/members/").await.unwrap(), ["network/members/m"]);
        assert_eq!(store.read_daemon_object("/network/members/m").await.unwrap(), b"the daemon's");
    }

    /// A content id is of the content and not of the drive or the path, small
    /// and streamed, so a copy in another drive can be checked by it.
    #[tokio::test]
    async fn the_same_content_has_one_id_in_two_drives() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        let desk = store.own_drive(&desk.id).unwrap();
        let big: Vec<u8> = (0..3_000_000u32).flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
        let mut ids = Vec::new();
        for (tree, path) in [(&desk, "/a.bin"), (&store.tree_in_data(), "/elsewhere/b.bin")] {
            let mut sink = tree.begin_new_file_write(path).await.unwrap().expect("it streams");
            for part in big.chunks(1 << 20) {
                sink.push(part).await.unwrap();
            }
            sink.commit_new().await.unwrap();
            assert!(tree.write_new_file("/small", b"small").await.unwrap());
            assert_eq!(tree.read_file_range(path, 5_000_000, 10).await.unwrap().0, &big[5_000_000..5_000_010]);
            ids.push((tree.content_id(path).await.unwrap().unwrap(), tree.content_id("/small").await.unwrap().unwrap()));
        }
        assert_eq!(ids[0], ids[1]);
        assert_ne!(ids[0].0, ids[0].1);
    }

    #[tokio::test]
    async fn an_own_drive_survives_a_reload() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let drives = ["Desk", "Shed"].map(|name| store.make_own_drive(name, &SHELVES).unwrap());
        assert_eq!(store.own_drives().unwrap(), drives);
        store.own_drive(&drives[0].id).unwrap().write_file("/a.md", b"alpha").await.unwrap();
        drop(store);

        let again = load(temp.path(), keys()).await.unwrap();
        assert_eq!(again.own_drives().unwrap(), drives);
        assert_eq!(again.own_drive(&drives[0].id).unwrap().read_file("/a.md").await.unwrap(), b"alpha");
        assert!(again.own_drive(&drives[1].id).unwrap().read_file("/a.md").await.is_err());
        assert!(again.own_drive("first").is_err());
    }

    /// A rename is in the record before it answers, and a handle opened before
    /// another made a drive does not write that drive out of the record.
    #[tokio::test]
    async fn a_rename_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let desk = store.make_own_drive("Desk", &SHELVES).unwrap();
        let other = load(temp.path(), keys()).await.unwrap();
        let shed = other.make_own_drive("Shed", &SHELVES).unwrap();

        store.rename_own_drive(&desk.id, " Study ").unwrap();
        assert!(store.rename_own_drive(&desk.id, " ").is_err() && store.make_own_drive("", &SHELVES).is_err());
        assert!(store.rename_own_drive("none", "Study").is_err());
        let renamed = OwnDrive { name: "Study".into(), ..desk };
        assert_eq!(store.own_drives().unwrap(), std::slice::from_ref(&renamed));
        assert_eq!(load(temp.path(), keys()).await.unwrap().own_drives().unwrap(), [renamed, shed]);
    }

    /// A record that does not open is said, and is not written over by a make;
    /// the tree in `data` opens as it did.
    #[tokio::test]
    async fn a_record_that_does_not_open_is_never_read_as_no_drives() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        store.make_own_drive("Desk", &SHELVES).unwrap();
        store.write_file("/a.md", b"alpha").await.unwrap();
        let record = temp.path().join(RECORD);
        let mut bytes = std::fs::read(&record).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&record, &bytes).unwrap();

        let again = load(temp.path(), keys()).await.unwrap();
        assert!(again.own_drives().unwrap_err().to_string().contains("does not open"));
        assert!(again.make_own_drive("Shed", &SHELVES).is_err());
        assert_eq!(std::fs::read(&record).unwrap(), bytes);
        assert_eq!(again.read_file("/a.md").await.unwrap(), b"alpha");
    }

    /// Shelves that rest each mount under a prefix of its own and pass over the
    /// path, as a bucket's do. Opening one is a failure of the case.
    struct Elsewhere;

    impl Shelves for Elsewhere {
        fn open(&self, _: &str, mount: &str, _: &Path) -> Arc<dyn SyncableStore> {
            assert_eq!(mount, "local", "a drive of the device's own was opened elsewhere");
            Arc::new(crate::MemoryObjectStorage::new())
        }
        fn backing(&self, user_id: &str, mount: &str, _: &Path) -> kotton_sys::store::Backing {
            kotton_sys::store::Backing::new(format!("bucket:{user_id}/{mount}"))
        }
    }

    /// **It rests on this device whatever shelves the node has**: with shelves
    /// that rest a mount elsewhere none is made, nothing is written for one, and
    /// one made before is not opened, while `data` opens as it does.
    #[tokio::test]
    async fn an_own_drive_is_refused_on_shelves_that_rest_elsewhere() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let before = everything(temp.path());
        let refused = store.make_own_drive("Desk", &Elsewhere).unwrap_err().to_string();
        assert!(refused.contains("kept on this device"), "{refused}");
        assert!(everything(temp.path()) == before && store.own_drives().unwrap().is_empty());

        store.make_own_drive("Desk", &SHELVES).unwrap();
        let again = UserStore::load("alice", "did:key:zAlice", temp.path().to_path_buf(), keys(), &Elsewhere).await.unwrap();
        assert!(again.own_drives().unwrap_err().to_string().contains("kept on this device"));
        again.write_file("/a.md", b"alpha").await.unwrap();
        assert_eq!(again.read_file("/a.md").await.unwrap(), b"alpha");
    }

    /// Counts what it is asked for, and holds nothing.
    #[derive(Default)]
    struct Asked(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl crate::fetch::PackSource for Asked {
        async fn fetch(&self, _: &str, _: &str) -> Result<Option<bytes::Bytes>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(None)
        }
    }

    /// **A read of a pack that is gone asks nobody for it**: the source lent to
    /// `local` is beneath no drive of the device's own. The same loss in `data`
    /// asks, so the count is one the source would show.
    #[tokio::test]
    async fn a_read_of_a_missing_pack_in_an_own_drive_fetches_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let store = made(temp.path());
        let id = store.make_own_drive("Desk", &SHELVES).unwrap().id;
        for tree in [store.own_drive(&id).unwrap(), store.tree_in_data()] {
            tree.write_file("/a.md", b"alpha").await.unwrap();
            pack(&tree).await;
        }
        drop(store);
        for path in everything(temp.path()).into_keys().filter(|path| path.contains("_pack")) {
            let path = temp.path().join(path);
            if path.is_file() {
                std::fs::remove_file(path).unwrap();
            }
        }

        let store = load(temp.path(), keys()).await.unwrap();
        let asked = Arc::new(Asked::default());
        store.lend_pack_source(asked.clone());
        let count = || asked.0.load(std::sync::atomic::Ordering::Relaxed);
        assert!(store.own_drive(&id).unwrap().read_file("/a.md").await.is_err());
        assert_eq!(count(), 0, "a drive of the device's own asked for a pack");
        assert!(store.read_file("/a.md").await.is_err());
        assert!(count() > 0, "the premise: `data` asks");
    }
}
