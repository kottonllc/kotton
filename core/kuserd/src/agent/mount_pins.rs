// SPDX-License-Identifier: AGPL-3.0-or-later
//! **Which key domain each of a person's mounts is pinned to on this device.**
//!
//! A mount whose person's content key is not held here is pinned to the domain of the
//! first sealed object written to it, and refuses an object of another
//! (`kotton_device::users::files::write_sealed`). A domain id is no secret: it names a key
//! and opens nothing. So it is kept with the person's files, in one small JSON file of
//! theirs, `users/<id>/mount-pins.json`, by mount, readable while they are locked and gone
//! when they are removed. A vault keeps its own in its secrets file.
//!
//! A file that is not there pins nothing. One that does not read or parse is an error and
//! never *not pinned*, since pinning over it would admit a second domain to a mount.

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// One pin at a time in this process, from the read of the file to its replacement, so two
/// mounts pinned at once are both kept.
static PINNING: Mutex<()> = Mutex::new(());

fn path_of(base: &Path, user_id: &str) -> PathBuf {
    base.join("users").join(user_id).join("mount-pins.json")
}

fn read(path: &Path) -> io::Result<BTreeMap<String, String>> {
    let json = match std::fs::read(path) {
        Ok(json) => json,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(io::Error::new(e.kind(), format!("read {}: {e}", path.display()))),
    };
    serde_json::from_slice(&json)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{} does not parse: {e}", path.display())))
}

/// The domain `mount` of `user_id`'s is pinned to, or `None` where it is pinned to none.
pub fn pinned(base: &Path, user_id: &str, mount: &str) -> io::Result<Option<String>> {
    Ok(read(&path_of(base, user_id))?.remove(mount))
}

/// Pin `mount` of `user_id`'s to `domain`.
pub fn pin(base: &Path, user_id: &str, mount: &str, domain: &str) -> io::Result<()> {
    let _one = PINNING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = path_of(base, user_id);
    let mut pins = read(&path)?;
    pins.insert(mount.to_owned(), domain.to_owned());
    replace(&path, &pins)
}

/// Replace the file at `path` whole, through one beside it, which is removed where the write
/// fails.
fn replace(path: &Path, pins: &BTreeMap<String, String>) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(pins)?;
    let beside = path.with_extension("json.tmp");
    let written = (|| {
        let mut file = std::fs::File::create(&beside)?;
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&beside, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each mount of each person has a pin of its own; pins made at once are all kept; and a
    /// file that does not parse is an error for a read and a pin alike, and is left as it is.
    #[test]
    fn a_pin_is_a_mounts_own_and_a_file_that_does_not_parse_pins_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for person in ["alice", "bob"] {
            std::fs::create_dir_all(base.join("users").join(person)).unwrap();
        }
        assert_eq!(pinned(base, "alice", "local").unwrap(), None);
        std::thread::scope(|scope| {
            for n in 0..8 {
                scope.spawn(move || pin(base, "alice", &format!("m{n}"), &format!("d{n}")).unwrap());
            }
        });
        for n in 0..8 {
            assert_eq!(pinned(base, "alice", &format!("m{n}")).unwrap(), Some(format!("d{n}")));
        }
        assert_eq!(pinned(base, "bob", "m1").unwrap(), None, "bob reads alice's pin");

        let file = path_of(base, "alice");
        std::fs::write(&file, b"{not json").unwrap();
        assert!(pinned(base, "alice", "m1").is_err());
        assert!(pin(base, "alice", "m1", "another").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"{not json", "a pin was written over it");
    }

    /// A pin that cannot be put in place is an error, and leaves no file beside.
    #[test]
    fn a_pin_that_fails_leaves_no_file_beside() {
        let dir = tempfile::tempdir().unwrap();
        let hers = dir.path().join("users").join("alice");
        std::fs::create_dir_all(&hers).unwrap();
        let (path, pins) = (path_of(dir.path(), "alice"), BTreeMap::from([("local".to_owned(), "aaaa".to_owned())]));
        std::fs::create_dir_all(path.join("in the way")).unwrap();
        assert!(replace(&path, &pins).is_err(), "a file was renamed over a directory");
        assert_eq!(std::fs::read_dir(&hers).unwrap().count(), 1, "the file beside was left");
    }
}
