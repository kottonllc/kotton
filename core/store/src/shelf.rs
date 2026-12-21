// SPDX-License-Identifier: AGPL-3.0-or-later
//! The shelves a node's mounts rest on.
//!
//! [`Shelves`] is the seam: it is asked for the raw backend of each local mount
//! when a store is created or reloaded, and the sealed stack is built over what
//! it answers. On a device the answer is a directory through the host's
//! filesystem — [`LocalShelves`] here. On a rented vault the landlord may
//! answer with a bucket instead ([`S3Shelves`](crate::provider::s3::S3Shelves)),
//! and nothing above the stack can tell the difference, which is the property:
//! a device that pushes to a vault is not told, and cannot ask, where its packs
//! rest.
//!
//! The filesystem arrives as a parameter rather than being named here, for the
//! reason `stack` gives: this crate must not know a host OS exists.

use kotton_sys::fs::Filesystem;
use kotton_sys::store::{Backing, Shelves, SyncableStore};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// One shelf per mount, each a directory at the path the mount's configuration
/// names, written through the host's filesystem.
#[derive(Clone)]
pub struct LocalShelves<F>(pub F);

impl<F: Filesystem + Clone + 'static> Shelves for LocalShelves<F> {
    /// Opens the shelf at `path` and makes no directory: the mount's maker
    /// made the root once (`UserStore::create`, `add_shelf_tree`), and a
    /// write makes none (`LocalObjectStorage::put`, kotton #415), so a root
    /// that has gone since is refused by every verb rather than remade empty.
    fn open(&self, _user_id: &str, _mount: &str, path: &Path) -> Arc<dyn SyncableStore> {
        Arc::new(crate::provider::LocalObjectStorage::new(
            path.to_path_buf(),
            self.0.clone(),
        ))
    }

    /// The directory at `path`, whoever's mount it is ([`dir_backing`]).
    fn backing(&self, _user_id: &str, _mount: &str, path: &Path) -> Backing {
        dir_backing(path)
    }
}

/// The backing of a directory shelf at `path`: the path with `.` dropped and
/// each `..` taken against the component before it, so two spellings of one
/// path name one backing.
///
/// Read from the path as written, never from the filesystem: this crate does
/// not know a host OS exists. A directory reached by two paths that differ by
/// a link is two backings here.
pub fn dir_backing(path: &Path) -> Backing {
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if matches!(normal.components().next_back(), Some(Component::Normal(_))) => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    // The `Debug` form, not `display`: it escapes what is not UTF-8 rather
    // than replacing it, so two paths never print as one.
    Backing::new(format!("dir:{normal:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Two spellings of one directory are one backing, and two directories
    /// are two.**
    #[test]
    fn a_directory_is_one_backing_however_its_path_is_spelled() {
        let one = dir_backing(Path::new("/srv/kotton/users/alice/data"));
        assert!(dir_backing(Path::new("/srv/kotton/users/alice/data/")) == one, "a trailing separator");
        assert!(dir_backing(Path::new("/srv/kotton/./users/alice/data")) == one, "a `.`");
        assert!(dir_backing(Path::new("/srv/kotton/users/bob/../alice/data")) == one, "a `..`");
        assert!(dir_backing(Path::new("/srv/kotton/users/alice/data/x")) != one, "a directory inside it");
        assert!(dir_backing(Path::new("/srv/kotton/users/bob/data")) != one, "another directory");
    }
}
