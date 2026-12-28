// SPDX-License-Identifier: AGPL-3.0-or-later
//! Where on the computer the copies of files open outside are, and their removal.
//!
//! Each copy is in a folder of its own, `<base>/outside/<this daemon's>/<the open's>/`, and both
//! names are random: no part of the path says whose file it is or which app asked. A folder is made for
//! its owner alone where the system has a mode to say it; on Windows it has the access list of the folder
//! Kotton keeps its data in, and none of its own.
//!
//! One daemon runs for each person of the device, under one base directory. So each holds a lock in
//! its own folder for as long as it runs, and a start removes the folders nobody holds.
//!
//! Nothing here says a path: an error is answered by its kind, and no type that has one is `Debug`.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use kotton_common::fs::{create_dir_all_owner_only, remove_dir_all_retrying};

/// The folder of every daemon's copies, under the base directory.
pub(super) const OUTSIDE: &str = "outside";

/// Held while a daemon makes its folder and while one removes what is left of others', so that a
/// folder is never found between its making and its lock.
const GATE: &str = "lock";

/// The file in a daemon's folder that it holds a lock on for as long as it runs.
pub(super) const HELD: &str = "held";

/// What a test has [`Folder::has_no_writer`] answer. Where it says nothing, the system is asked.
#[cfg(test)]
pub(super) type NoWriter = std::sync::Arc<std::sync::Mutex<Option<Box<dyn FnMut() -> bool + Send>>>>;

/// A daemon's own folder, held.
pub(super) struct Run {
    at: PathBuf,
    held: File,
    /// Whether a program holds every copy, as one may on Windows.
    #[cfg(test)]
    pub(super) in_use: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    pub(super) no_writer: NoWriter,
}

fn random_name() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Whether the folder of all copies is a folder, or nothing yet. A link in its place, or another file, is
/// not followed: nothing is written through it and nothing removed.
fn may_be_a_folder(all: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(all) {
        Ok(is) => Ok(is.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

/// Make the folder `at`, which nothing is at.
fn make(at: &Path) -> io::Result<()> {
    if create_dir_all_owner_only(at)? { Ok(()) } else { Err(io::ErrorKind::AlreadyExists.into()) }
}

fn lock_file(at: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).truncate(false).write(true).open(at)
}

fn gate(all: &Path) -> io::Result<File> {
    let gate = lock_file(&all.join(GATE))?;
    gate.lock()?;
    Ok(gate)
}

impl Run {
    /// Make this daemon's folder under `base`, and hold it.
    pub(super) fn begin(base: &Path) -> io::Result<Self> {
        let all = base.join(OUTSIDE);
        if !may_be_a_folder(&all)? {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        create_dir_all_owner_only(&all)?;
        let _gate = gate(&all)?;
        let at = all.join(random_name());
        make(&at)?;
        let held = lock_file(&at.join(HELD))?;
        held.lock()?;
        Ok(Self {
            at,
            held,
            #[cfg(test)]
            in_use: Default::default(),
            #[cfg(test)]
            no_writer: Default::default(),
        })
    }

    /// A folder for one copy, to be named `name` there.
    pub(super) fn folder(&self, name: &str) -> io::Result<Folder> {
        let at = self.at.join(random_name());
        make(&at)?;
        Ok(Folder {
            at,
            name: name.to_owned(),
            gone: false,
            #[cfg(test)]
            in_use: std::sync::Arc::clone(&self.in_use),
            #[cfg(test)]
            no_writer: std::sync::Arc::clone(&self.no_writer),
        })
    }

    /// Let go of it, and remove it where every copy in it is removed.
    pub(super) fn end(self) {
        let Self { at, held, .. } = self;
        drop(held);
        if std::fs::read_dir(&at).is_ok_and(|there| there.flatten().all(|entry| entry.file_name() == HELD)) {
            let _ = std::fs::remove_dir_all(&at);
        }
    }
}

/// Remove what daemons that no longer run left under `base`, opening none of it. Whether nothing of
/// theirs is left: a program may still hold a copy.
pub(super) fn sweep(base: &Path) -> bool {
    let all = base.join(OUTSIDE);
    match may_be_a_folder(&all) {
        Ok(true) => {}
        // No daemon wrote there.
        Ok(false) => return true,
        Err(_) => return false,
    }
    let found = match std::fs::read_dir(&all) {
        Ok(found) => found,
        Err(e) => return e.kind() == io::ErrorKind::NotFound,
    };
    let Ok(_gate) = gate(&all) else { return false };
    let mut clear = true;
    for entry in found.flatten().filter(|entry| entry.file_name() != GATE) {
        let at = entry.path();
        // Never made: a folder with no such file is nobody's.
        let held = OpenOptions::new().write(true).open(at.join(HELD));
        if held.is_ok_and(|held| matches!(held.try_lock(), Err(std::fs::TryLockError::WouldBlock))) {
            continue;
        }
        let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        clear &= if is_folder { remove_dir_all_retrying(&at).is_ok() } else { std::fs::remove_file(&at).is_ok() };
    }
    clear
}

/// The folder of one copy. It is removed when this is dropped, where it was not before.
pub(super) struct Folder {
    at: PathBuf,
    /// The copy's name.
    name: String,
    gone: bool,
    /// [`Run::in_use`].
    #[cfg(test)]
    in_use: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    no_writer: NoWriter,
}

/// Whether `copy` opens to a reader that shares it with no writer, which Windows refuses while a program
/// has it open to write. It is let go of at once and nothing of it is read. A program that opens it to
/// write in that moment is refused, so it is asked only of a copy that changed and is the same again.
#[cfg(windows)]
fn opens_beside_no_writer(copy: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt as _;
    /// `FILE_SHARE_READ | FILE_SHARE_DELETE`: another may read it, rename it or put a file in its place.
    const SHARED: u32 = 0x1 | 0x4;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`: what has the name, and never what a link there names.
    const ITSELF: u32 = 0x0020_0000;
    OpenOptions::new().read(true).share_mode(SHARED).custom_flags(ITSELF).open(copy).is_ok()
}

/// What a file on the computer is known by without reading it. A file written, or another given its
/// name, has another.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    size: u64,
    modified: Option<SystemTime>,
    /// Which file it is, where the system says.
    file: u64,
}

impl Folder {
    /// Where the copy is.
    pub(super) fn copy(&self) -> PathBuf {
        self.at.join(&self.name)
    }

    /// Make the copy, empty, for its owner alone.
    pub(super) fn create(&self) -> io::Result<File> {
        let mut making = OpenOptions::new();
        making.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut making, 0o600);
        making.open(self.copy())
    }

    /// The stamp of the file that has the copy's name now, or `None` where no file has.
    pub(super) async fn stamp(&self) -> Option<Stamp> {
        let is = tokio::fs::symlink_metadata(self.copy()).await.ok()?;
        #[cfg(unix)]
        let file = std::os::unix::fs::MetadataExt::ino(&is);
        #[cfg(not(unix))]
        let file = 0;
        is.is_file().then(|| Stamp { size: is.len(), modified: is.modified().ok(), file })
    }

    /// Whether the system says that no program has the copy open to write. `false` where it does not say:
    /// where it cannot be asked, and on every system but Windows.
    pub(super) async fn has_no_writer(&self) -> bool {
        #[cfg(test)]
        if let Some(says) = &mut *self.no_writer.lock().unwrap() {
            return says();
        }
        #[cfg(windows)]
        {
            let copy = self.copy();
            tokio::task::spawn_blocking(move || opens_beside_no_writer(&copy)).await.unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Remove it and all that is in it, or hand it back where it is still there.
    pub(super) async fn remove(mut self) -> Result<(), Self> {
        // Where the removal did not run, dropping it has removed the folder.
        tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if self.in_use.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(self);
            }
            self.gone = remove_dir_all_retrying(&self.at).is_ok();
            if self.gone { Ok(()) } else { Err(self) }
        })
        .await
        .unwrap_or(Ok(()))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if !self.gone {
            let _ = std::fs::remove_dir_all(&self.at);
        }
    }
}
