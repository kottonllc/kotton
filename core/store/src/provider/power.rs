// SPDX-License-Identifier: AGPL-3.0-or-later
//! A filesystem whose power a test can cut.
//!
//! It holds what every reader sees now beside what a loss of power would
//! leave. A write, a rename, a delete or a directory made is seen at once and
//! lasts only once it is synced: a file's bytes when the file is, a name when
//! the directory that holds it is. [`PowerFs::after_a_cut`] is the filesystem
//! the next start finds.
//!
//! A disk may also keep what nobody synced, in part and in any order, so there
//! is more than one thing a cut can leave; [`Cut`] names the ones a test runs.

use async_trait::async_trait;
use bytes::Bytes;
use kotton_sys::fs::{FileMetadata, Filesystem, FilesystemError, FilesystemResult};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// What a loss of power leaves of everything that was not synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// Nothing: every unsynced write, rename and delete is undone.
    Drops,
    /// The deletes alone: every unsynced write and rename is undone.
    KeepsDeletes,
    /// Every name as it stood, and none of the bytes under one: a file never
    /// synced is torn.
    KeepsNames,
    /// All but the deletes: every write and rename stands, and a name that was
    /// deleted, and whose going was not synced, is back.
    UndoesDeletes,
}

impl Cut {
    pub const EACH: [Cut; 4] = [Cut::Drops, Cut::KeepsDeletes, Cut::KeepsNames, Cut::UndoesDeletes];

    /// The cuts that keep every name a write made: all that can be asked where
    /// no sync of a directory says when a name lasts.
    pub const KEEPING_WRITES: [Cut; 2] = [Cut::KeepsNames, Cut::UndoesDeletes];
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    Dir,
    /// The file's place in [`Disk::files`].
    File(usize),
}

#[derive(Clone)]
struct File {
    now: Vec<u8>,
    synced: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
struct Disk {
    files: Vec<File>,
    /// Every name as a reader finds it, and as a loss of power leaves it.
    now: BTreeMap<PathBuf, Named>,
    synced: BTreeMap<PathBuf, Named>,
    /// Whether a sync of a directory does nothing, as on a filesystem that has
    /// none.
    no_directory_sync: bool,
    /// Each verb that changed something, or synced it, and the path it was on.
    done: Vec<(&'static str, PathBuf)>,
}

/// A [`Filesystem`] in memory whose power can be cut. A clone is the same one;
/// [`Self::copy`] is another that holds the same.
#[derive(Clone)]
pub struct PowerFs(Arc<Mutex<Disk>>);

impl PowerFs {
    /// One that holds the directory `root`, on the disk already.
    pub fn with_root(root: &Path) -> Self {
        let mut disk = Disk::default();
        disk.now.insert(root.to_path_buf(), Named::Dir);
        disk.synced = disk.now.clone();
        Self(Arc::new(Mutex::new(disk)))
    }

    /// [`Self::with_root`], where a directory has no sync: one is answered as
    /// done and makes no name last.
    pub fn with_no_directory_sync(root: &Path) -> Self {
        let fs = Self::with_root(root);
        fs.0.lock().unwrap().no_directory_sync = true;
        fs
    }

    /// Another filesystem holding what this one does, synced and not.
    pub fn copy(&self) -> Self {
        Self(Arc::new(Mutex::new(self.0.lock().unwrap().clone())))
    }

    /// Whether a reader finds here just what it finds in `other`.
    pub fn holds_what(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        let (here, there) = (self.0.lock().unwrap(), other.0.lock().unwrap());
        // Compared where they are: a disk holds megabytes, and a test asks of many.
        let same = |(mine, theirs): ((&PathBuf, &Named), (&PathBuf, &Named))| {
            mine.0 == theirs.0
                && match (mine.1, theirs.1) {
                    (Named::Dir, Named::Dir) => true,
                    (Named::File(a), Named::File(b)) => here.files[*a].now == there.files[*b].now,
                    _ => false,
                }
        };
        here.now.len() == there.now.len() && here.now.iter().zip(&there.now).all(same)
    }

    /// The verbs done since the last call, in order.
    pub fn take_done(&self) -> Vec<(&'static str, PathBuf)> {
        std::mem::take(&mut self.0.lock().unwrap().done)
    }

    /// The filesystem a loss of power now would leave. This one is unchanged.
    pub fn after_a_cut(&self, cut: Cut) -> Self {
        let was = self.0.lock().unwrap().clone();
        let mut names = match cut {
            Cut::Drops => was.synced.clone(),
            Cut::KeepsDeletes => {
                was.synced.iter().filter(|(p, _)| was.now.contains_key(*p)).map(|(p, n)| (p.clone(), *n)).collect()
            }
            Cut::KeepsNames => was.now.clone(),
            Cut::UndoesDeletes => {
                let mut names = was.synced.clone();
                names.extend(was.now.iter().map(|(p, n)| (p.clone(), *n)));
                names
            }
        };
        // A name is found only through the directories above it. Sorted, so a
        // directory is decided before what is in it; the root has none above.
        let roots: Vec<PathBuf> = names.keys().take(1).cloned().collect();
        let mut found: BTreeMap<PathBuf, Named> = BTreeMap::new();
        for (path, named) in std::mem::take(&mut names) {
            let above = path.parent().and_then(|p| found.get(p)) == Some(&Named::Dir);
            if above || roots.contains(&path) {
                found.insert(path, named);
            }
        }
        let files = was
            .files
            .into_iter()
            .map(|f| {
                let left = f.synced.unwrap_or_else(|| f.now[..f.now.len() / 2].to_vec());
                File { now: left.clone(), synced: Some(left) }
            })
            .collect();
        Self(Arc::new(Mutex::new(Disk {
            files,
            now: found.clone(),
            synced: found,
            no_directory_sync: was.no_directory_sync,
            done: Vec::new(),
        })))
    }

    fn change<T>(
        &self,
        verb: &'static str,
        path: &Path,
        change: impl FnOnce(&mut Disk) -> FilesystemResult<T>,
    ) -> FilesystemResult<T> {
        let mut disk = self.0.lock().unwrap();
        let done = change(&mut disk)?;
        disk.done.push((verb, path.to_path_buf()));
        Ok(done)
    }
}

fn not_found(path: &Path) -> FilesystemError {
    FilesystemError::NotFound(path.to_string_lossy().into_owned())
}

impl Disk {
    fn file(&self, path: &Path) -> FilesystemResult<usize> {
        match self.now.get(path) {
            Some(Named::File(at)) => Ok(*at),
            _ => Err(not_found(path)),
        }
    }

    /// `path` and every directory above it that is missing, as the OS one does.
    fn make_dirs(&mut self, path: &Path) {
        for dir in path.ancestors() {
            if self.now.contains_key(dir) {
                break;
            }
            self.now.insert(dir.to_path_buf(), Named::Dir);
        }
    }

    fn write(&mut self, path: &Path, contents: &[u8]) {
        if let Some(above) = path.parent() {
            self.make_dirs(above);
        }
        match self.file(path) {
            Ok(at) => self.files[at].now = contents.to_vec(),
            Err(_) => {
                self.files.push(File { now: contents.to_vec(), synced: None });
                self.now.insert(path.to_path_buf(), Named::File(self.files.len() - 1));
            }
        }
    }

    fn metadata(&self, path: &Path) -> FilesystemResult<FileMetadata> {
        let named = self.now.get(path).ok_or_else(|| not_found(path))?;
        // Written now, so that no listing takes a put's copy for a stale one.
        let modified = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(FileMetadata {
            path: path.to_string_lossy().into_owned(),
            size: match named {
                Named::Dir => 0,
                Named::File(at) => self.files[*at].now.len() as u64,
            },
            is_directory: *named == Named::Dir,
            created: modified,
            modified,
        })
    }
}

#[async_trait]
impl Filesystem for PowerFs {
    async fn read_file(&self, path: &Path) -> FilesystemResult<Bytes> {
        let disk = self.0.lock().unwrap();
        Ok(Bytes::from(disk.files[disk.file(path)?].now.clone()))
    }
    async fn write_file(&self, path: &Path, contents: &[u8]) -> FilesystemResult<()> {
        self.change("write", path, |disk| {
            disk.write(path, contents);
            Ok(())
        })
    }
    async fn append_file(&self, path: &Path, contents: &[u8]) -> FilesystemResult<()> {
        self.change("append", path, |disk| {
            let mut whole = disk.file(path).map(|at| disk.files[at].now.clone()).unwrap_or_default();
            whole.extend_from_slice(contents);
            disk.write(path, &whole);
            Ok(())
        })
    }
    async fn create_file(&self, path: &Path) -> FilesystemResult<()> {
        self.change("create", path, |disk| {
            disk.write(path, b"");
            Ok(())
        })
    }
    async fn delete_file(&self, path: &Path) -> FilesystemResult<()> {
        self.change("delete", path, |disk| {
            disk.file(path)?;
            disk.now.remove(path);
            Ok(())
        })
    }
    async fn file_exists(&self, path: &Path) -> FilesystemResult<bool> {
        Ok(self.0.lock().unwrap().file(path).is_ok())
    }
    async fn file_metadata(&self, path: &Path) -> FilesystemResult<FileMetadata> {
        self.0.lock().unwrap().metadata(path)
    }
    async fn create_dir_all(&self, path: &Path) -> FilesystemResult<()> {
        self.change("make", path, |disk| {
            disk.make_dirs(path);
            Ok(())
        })
    }
    async fn delete_dir(&self, path: &Path) -> FilesystemResult<()> {
        self.change("delete", path, |disk| {
            if disk.now.keys().any(|p| p.parent() == Some(path)) {
                return Err(FilesystemError::DirectoryNotEmpty(path.to_string_lossy().into_owned()));
            }
            disk.now.remove(path).map(|_| ()).ok_or_else(|| not_found(path))
        })
    }
    async fn delete_dir_all(&self, path: &Path) -> FilesystemResult<()> {
        self.change("delete", path, |disk| {
            disk.now.retain(|p, _| !p.starts_with(path));
            Ok(())
        })
    }
    async fn list_dir(&self, path: &Path) -> FilesystemResult<Vec<FileMetadata>> {
        let disk = self.0.lock().unwrap();
        if disk.now.get(path) != Some(&Named::Dir) {
            return Err(not_found(path));
        }
        disk.now.keys().filter(|p| p.parent() == Some(path)).map(|p| disk.metadata(p)).collect()
    }
    async fn dir_exists(&self, path: &Path) -> FilesystemResult<bool> {
        Ok(self.0.lock().unwrap().now.get(path) == Some(&Named::Dir))
    }
    async fn copy_file(&self, src: &Path, dst: &Path) -> FilesystemResult<()> {
        self.change("copy", dst, |disk| {
            let contents = disk.files[disk.file(src)?].now.clone();
            disk.write(dst, &contents);
            Ok(())
        })
    }
    async fn move_path(&self, src: &Path, dst: &Path) -> FilesystemResult<()> {
        self.change("rename", dst, |disk| {
            let at = disk.file(src)?;
            disk.now.remove(src);
            disk.now.insert(dst.to_path_buf(), Named::File(at));
            Ok(())
        })
    }
    async fn sync(&self, path: &Path) -> FilesystemResult<()> {
        self.change("sync", path, |disk| {
            match disk.now.get(path).copied().ok_or_else(|| not_found(path))? {
                Named::File(at) => {
                    let file = &mut disk.files[at];
                    file.synced = Some(file.now.clone());
                }
                Named::Dir if disk.no_directory_sync => {}
                Named::Dir => {
                    disk.synced.retain(|p, _| p.parent() != Some(path));
                    let held = disk.now.iter().filter(|(p, _)| p.parent() == Some(path));
                    let held: Vec<_> = held.map(|(p, named)| (p.clone(), *named)).collect();
                    disk.synced.extend(held);
                }
            }
            Ok(())
        })
    }
}

/// What a store on a directory shelf reads after its power is cut.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::packed::PackedObjectStorage;
    use kotton_crypto::{derive_pack_key, path_blind::derive_path_blind_key};
    use crate::stopping::{Stop, StoppingFs};
    use crate::{BlindedObjectStorage, EncryptedObjectStorage, LocalObjectStorage};
    use kotton_sys::store::{ObjectStorage, ObjectStorageError, ObjectStorageResult, SealedObjectAccess};

    type Store = PackedObjectStorage<BlindedObjectStorage<EncryptedObjectStorage<LocalObjectStorage>>>;

    const CEK: [u8; 32] = [3; 32];

    /// The store in the directory `shelf`, as a start opens it.
    fn opened(fs: impl Filesystem + 'static) -> Store {
        let shelf = EncryptedObjectStorage::new(LocalObjectStorage::new(PathBuf::from("shelf"), fs), CEK);
        PackedObjectStorage::new(BlindedObjectStorage::new(shelf, derive_path_blind_key(&CEK)), derive_pack_key(&CEK))
    }

    async fn read(s: &Store, key: &str) -> Option<Vec<u8>> {
        match s.get(Path::new(key)).await {
            Ok(bytes) => Some(bytes.to_vec()),
            Err(ObjectStorageError::NotFound(_)) => None,
            Err(e) => panic!("{key}: {e}"),
        }
    }

    async fn stream(s: &Store, key: &str, bytes: &[u8]) -> ObjectStorageResult<()> {
        let mut sink = s.begin_stream(Path::new(key)).await?.expect("a pack store streams");
        sink.push(bytes).await?;
        sink.commit().await
    }

    /// **A loose original that comes back when power is lost is not read**,
    /// where a directory has no sync and so nothing says when a delete lasts:
    /// one a pass packed and a later one wrote over, one whose file was then
    /// deleted, and one a streamed write replaced. Every read answers from the
    /// index, and so it does after the next pass, which counts all three.
    #[tokio::test]
    async fn a_loose_original_that_comes_back_when_power_is_lost_is_not_read() {
        let fs = PowerFs::with_no_directory_sync(Path::new("shelf"));
        let s = opened(fs.clone());
        for key in ["notes/rewritten.md", "notes/deleted.md", "notes/streamed.md"] {
            s.put(Path::new(key), b"first").await.unwrap();
        }
        // Written long enough ago to have reached the disk, name and all.
        let fs = fs.after_a_cut(Cut::KeepsNames);
        let s = opened(fs.clone());
        stream(&s, "notes/streamed.md", b"streamed").await.unwrap();
        s.pack_loose().await.unwrap();
        s.put(Path::new("notes/rewritten.md"), b"second").await.unwrap();
        s.delete(Path::new("notes/deleted.md")).await.unwrap();
        s.pack_loose().await.unwrap();

        let left = opened(fs.after_a_cut(Cut::UndoesDeletes));
        for when in ["at the start after", "after the next pass"] {
            assert_eq!(read(&left, "notes/rewritten.md").await.as_deref(), Some(&b"second"[..]), "{when}");
            assert_eq!(read(&left, "notes/deleted.md").await, None, "{when}");
            assert_eq!(read(&left, "notes/streamed.md").await.as_deref(), Some(&b"streamed"[..]), "{when}");
            assert_eq!(left.list(Path::new("")).await.unwrap().len(), 2, "{when}");
            let pass = left.pack_loose().await.unwrap().unwrap();
            assert_eq!((pass.files_packed, pass.loose_superseded), (0, 3), "the three are not all back, {when}");
        }
    }

    /// What a test cuts the power in.
    #[derive(Clone, Copy, Debug)]
    enum Work {
        Pass,
        StreamOverALooseCopy,
        StreamOverADelete,
        /// A commit of neither: a file taken out of the index.
        Commit,
    }

    impl Work {
        const EACH: [Work; 4] = [Work::Pass, Work::StreamOverALooseCopy, Work::StreamOverADelete, Work::Commit];

        async fn run(self, s: &Store) -> ObjectStorageResult<()> {
            match self {
                Work::Pass => s.pack_loose().await.map(drop),
                Work::StreamOverALooseCopy => stream(s, "notes/loose.md", b"streamed").await,
                Work::StreamOverADelete => stream(s, "notes/deleted.md", b"streamed").await,
                Work::Commit => s.delete_kept(&[Path::new("notes/packed.md")]).await,
            }
        }

        /// The path it changes, and what that reads once it is done.
        fn changes(self) -> Option<(&'static str, Option<&'static [u8]>)> {
            match self {
                Work::Pass => None,
                Work::StreamOverALooseCopy => Some(("notes/loose.md", Some(b"streamed"))),
                Work::StreamOverADelete => Some(("notes/deleted.md", Some(b"streamed"))),
                Work::Commit => Some(("notes/packed.md", None)),
            }
        }
    }

    /// **A pass, a streamed write or a commit cut off at any step reads every
    /// write**, the saves of the floor among the steps, on a shelf that syncs
    /// its directories and on one that has no such sync. What the work changes
    /// reads as before it or after it, and as after it where it was answered;
    /// everything else reads as it was written. So it does after the next
    /// pass, and so does a write made between the two, after a second start.
    #[tokio::test]
    async fn a_pass_a_stream_or_a_commit_cut_off_at_any_step_reads_every_write() {
        for (built, cuts) in [
            (PowerFs::with_root(Path::new("shelf")), &Cut::EACH[..]),
            (PowerFs::with_no_directory_sync(Path::new("shelf")), &Cut::KEEPING_WRITES[..]),
        ] {
            let s = opened(built.clone());
            for key in ["notes/packed.md", "notes/rewritten.md", "notes/deleted.md"] {
                s.put(Path::new(key), b"first").await.unwrap();
            }
            s.pack_loose().await.unwrap();
            s.put(Path::new("notes/rewritten.md"), b"second").await.unwrap();
            s.put(Path::new("notes/loose.md"), b"loose").await.unwrap();
            s.delete(Path::new("notes/deleted.md")).await.unwrap();
            // Long enough ago to have reached the disk, name and all.
            let before = built.after_a_cut(Cut::KeepsNames);
            let was: [(&str, Option<&[u8]>); 4] = [
                ("notes/packed.md", Some(b"first")),
                ("notes/rewritten.md", Some(b"second")),
                ("notes/deleted.md", None),
                ("notes/loose.md", Some(b"loose")),
            ];

            for work in Work::EACH {
                let mut floor_saves = 0;
                let mut opened_before: Vec<PowerFs> = Vec::new();
                for steps in 0.. {
                    let (fs, stop) = (before.copy(), Stop::default());
                    let s = opened(StoppingFs { fs: fs.clone(), stop: stop.clone() });
                    stop.after(steps);
                    let ran = work.run(&s).await;
                    let done = fs.take_done();
                    floor_saves = done.iter().filter(|(verb, path)| *verb == "rename" && path.ends_with("_floor")).count();
                    for cut in cuts {
                        let at = format!("{work:?} cut after {steps} steps, {cut:?}, {done:?}");
                        let disk = fs.after_a_cut(*cut);
                        // Many cuts leave the same, and it is owed the same
                        // until the work is answered.
                        if ran.is_err() && opened_before.iter().any(|d| d.holds_what(&disk)) {
                            continue;
                        }
                        opened_before.push(disk.copy());
                        let left = opened(disk.clone());
                        let mut owed = was;
                        for (key, bytes) in &mut owed {
                            let found = read(&left, key).await;
                            match work.changes() {
                                Some((changed, after)) if changed == *key && (ran.is_ok() || found.as_deref() != *bytes) => {
                                    *bytes = after
                                }
                                _ => {}
                            }
                            assert_eq!(found.as_deref(), *bytes, "{at}: {key}");
                        }
                        left.put(Path::new("notes/after.md"), b"after").await.unwrap();
                        left.pack_loose().await.unwrap_or_else(|e| panic!("{at}: the next pass: {e}"));
                        left.put(Path::new("notes/after.md"), b"after the pass").await.unwrap();
                        let again = opened(disk);
                        for (key, bytes) in owed.into_iter().chain([("notes/after.md", Some(&b"after the pass"[..]))]) {
                            for s in [&left, &again] {
                                assert_eq!(read(s, key).await.as_deref(), bytes, "{at}, after the next pass: {key}");
                            }
                        }
                    }
                    if !stop.is_spent() {
                        ran.unwrap();
                        break;
                    }
                }
                let saves = match work {
                    // One before each superblock, and what the work itself
                    // changes: the count and the floor, or a path's floor.
                    Work::Pass => 3,
                    Work::StreamOverALooseCopy | Work::StreamOverADelete => 2,
                    Work::Commit => 1,
                };
                assert_eq!(floor_saves, saves, "{work:?} saved the floor {floor_saves} times");
            }
        }
    }

    /// **A rename cut off at any step leaves the folder whole under one name or
    /// the other**: every file in it, the newest edit of one not packed yet
    /// among them, and nothing at the other name. Where it was answered, the
    /// name is the new one. So it is after the next pass, and the folder can be
    /// renamed then.
    #[tokio::test]
    async fn a_rename_cut_off_at_any_step_leaves_the_folder_whole_under_one_name() {
        const IN_IT: [(&str, &[u8]); 3] = [("a.md", b"packed"), ("day/b.md", b"edited"), ("day/c.md", b"loose")];
        let under = |folder: &str| IN_IT.map(|(name, bytes)| (format!("files/{folder}/{name}"), bytes.to_vec())).to_vec();
        async fn all(s: &Store) -> Vec<(String, Vec<u8>)> {
            let mut found = Vec::new();
            for m in s.list(Path::new("files")).await.unwrap() {
                let bytes = read(s, &m.key).await.expect("what is listed reads");
                found.push((m.key, bytes));
            }
            found.sort();
            found
        }
        for (built, cuts) in [
            (PowerFs::with_root(Path::new("shelf")), &Cut::EACH[..]),
            (PowerFs::with_no_directory_sync(Path::new("shelf")), &Cut::KEEPING_WRITES[..]),
        ] {
            let s = opened(built.clone());
            s.put(Path::new("files/trip/a.md"), b"packed").await.unwrap();
            s.put(Path::new("files/trip/day/b.md"), b"first").await.unwrap();
            s.pack_loose().await.unwrap();
            s.put(Path::new("files/trip/day/b.md"), b"edited").await.unwrap();
            s.put(Path::new("files/trip/day/c.md"), b"loose").await.unwrap();
            // Long enough ago to have reached the disk, name and all.
            let before = built.after_a_cut(Cut::KeepsNames);
            let (mut old, mut new) = (0, 0);
            let mut opened_before: Vec<PowerFs> = Vec::new();
            for steps in 0.. {
                let (fs, stop) = (before.copy(), Stop::default());
                let s = opened(StoppingFs { fs: fs.clone(), stop: stop.clone() });
                stop.after(steps);
                let ran = s.rename(Path::new("files/trip"), Path::new("files/tour"), 4096).await;
                for cut in cuts {
                    let at = format!("cut after {steps} steps, {cut:?}, answered {ran:?}");
                    let disk = fs.after_a_cut(*cut);
                    // Many cuts leave the same, which is owed the same until it is answered.
                    if ran.is_err() && opened_before.iter().any(|d| d.holds_what(&disk)) {
                        continue;
                    }
                    opened_before.push(disk.copy());
                    let left = opened(disk);
                    let found = all(&left).await;
                    let renamed = found == under("tour");
                    assert!(renamed || (ran.is_err() && found == under("trip")), "{at}: {found:?}");
                    *(if renamed { &mut new } else { &mut old }) += 1;
                    left.pack_loose().await.unwrap_or_else(|e| panic!("{at}: the next pass: {e}"));
                    assert_eq!(all(&left).await, found, "{at}, after the next pass");
                    let now = if renamed { "files/tour" } else { "files/trip" };
                    left.rename(Path::new(now), Path::new("files/again"), 4096).await.unwrap_or_else(|e| panic!("{at}: again: {e}"));
                    assert_eq!(all(&left).await, under("again"), "{at}, renamed again");
                }
                if !stop.is_spent() {
                    ran.unwrap();
                    break;
                }
            }
            assert!(old > 1 && new > 1, "{old} cuts left the old name and {new} the new");
        }
    }
}
