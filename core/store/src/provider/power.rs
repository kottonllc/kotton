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
}

impl Cut {
    pub const EACH: [Cut; 3] = [Cut::Drops, Cut::KeepsDeletes, Cut::KeepsNames];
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

    /// Another filesystem holding what this one does, synced and not.
    pub fn copy(&self) -> Self {
        Self(Arc::new(Mutex::new(self.0.lock().unwrap().clone())))
    }

    /// Whether a reader finds here just what it finds in `other`.
    pub fn holds_what(&self, other: &Self) -> bool {
        let held = |fs: &Self| -> Vec<(PathBuf, Option<Vec<u8>>)> {
            let disk = fs.0.lock().unwrap();
            let bytes = |named: &Named| match named {
                Named::Dir => None,
                Named::File(at) => Some(disk.files[*at].now.clone()),
            };
            disk.now.iter().map(|(path, named)| (path.clone(), bytes(named))).collect()
        };
        held(self) == held(other)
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
        Self(Arc::new(Mutex::new(Disk { files, now: found.clone(), synced: found, done: Vec::new() })))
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
