// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mount maintenance — packing, compaction, and scan recovery.
//!
//! Each takes the store it acts on rather than a runtime holding every mount,
//! which is least reach in its smallest form: a function that packs
//! one mount should not be able to reach a second user's.

use anyhow::{Context, Result};
use kotton_sys::store::{CompactSummary, ObjectStorageError, PackSummary, ScanRecovery, SyncableStore};
use std::path::Path;

/// What a log says of a pass that did not run to its end: every cause of
/// `error`, outermost first, or `None` where the pass only stepped aside for a
/// write in progress, which is no failure and which the next pass makes good.
///
/// `base_dir` is where the person's stores rest on this device
/// ([`UserStore::base_dir`](crate::runtime::user::UserStore::base_dir)). A
/// shelf's own errors name it, so it is taken out here: the line then names a
/// shelf's object by its key, and never where this computer keeps it. An empty
/// `base_dir` names no place, and nothing is taken out for it.
pub fn failure_in_a_log(error: &anyhow::Error, base_dir: &Path) -> Option<String> {
    if let Some(ObjectStorageError::WriteInProgress(_)) = error.downcast_ref() {
        return None;
    }
    let said = format!("{error:#}");
    let base_dir = base_dir.to_string_lossy();
    if base_dir.is_empty() {
        return Some(said);
    }
    Some(said.replace(&*base_dir, "(the store)"))
}

/// Run one packing pass on a mount: fold loose objects into packs.
///
/// Returns `None` for a store with no pack layer.
///
/// Run on a person's own store with nobody asking: by the sync engine, in its
/// maintenance pass, for a hand-over and before a push to a peer; and while an
/// app brings files in from the computer, before the first of them and then as
/// they come, so that their folder stays within what a listing opens.
pub async fn pack_mount(store: &dyn SyncableStore, name: &str) -> Result<Option<PackSummary>> {
    let summary = store
        .pack_loose()
        .await
        .with_context(|| format!("packing pass on mount '{name}'"))?;
    if let Some(s) = &summary {
        tracing::info!(
            mount = %name,
            files = s.files_packed,
            packs = s.packs_written,
            generation = ?s.generation,
            "RFC-0045: packing pass complete"
        );
    }
    Ok(summary)
}

/// Run one compaction pass on a mount: sweep packs no committed manifest
/// references, and merge sparse packs into fewer dense ones — reading the
/// replacements back and committing before anything is unlinked.
///
/// Returns `None` for a store with no pack layer. Compaction must read chunks to
/// know which are live, so a blind storage node can never run it.
///
/// A pack that no committed manifest references is treated as reclaimable, so
/// a packing pass, a streamed write or a commit running beside it, whose packs
/// are written but not yet committed, is indistinguishable from crash debris.
/// The store runs compaction alone beside its own passes, streams and
/// commits: it refuses while any of them is in flight on the backing, and
/// each of them waits for it to finish. A pack written through the sealed
/// door (`put_sealed`), as replication writes one, is the caller's to keep
/// apart from compaction: the sync this device drives holds the mount's lock
/// across its writes and the superblock that names them.
pub async fn compact_mount(
    store: &dyn SyncableStore,
    name: &str,
) -> Result<Option<CompactSummary>> {
    let summary = store
        .compact()
        .await
        .with_context(|| format!("compaction pass on mount '{name}'"))?;
    if let Some(s) = &summary {
        tracing::info!(
            mount = %name,
            rewritten = s.packs_rewritten,
            written = s.packs_written,
            retired = s.packs_retired,
            chunks_kept = s.chunks_kept,
            unadmitted = s.packs_unadmitted,
            generation = ?s.generation,
            "RFC-0045: compaction pass complete"
        );
    }
    Ok(summary)
}

/// Rebuild a mount's root pointer by scanning its packs, for a
/// store whose superblock is missing or unreadable.
///
/// This is the operation behind "a device with the mnemonic and the pack set can
/// reconstruct every file with no external index" — the storage half of
/// continuity. Returns `None` for a store with no pack layer, or when a
/// superblock still loads: recovery never competes with a working root pointer.
pub async fn recover_mount(
    store: &dyn SyncableStore,
    name: &str,
) -> Result<Option<ScanRecovery>> {
    let recovery = store
        .recover_by_scan()
        .await
        .with_context(|| format!("scan recovery on mount '{name}'"))?;
    if let Some(r) = &recovery {
        tracing::info!(
            mount = %name,
            packs = r.packs_scanned,
            manifests = r.manifests_found,
            files = r.files_recovered,
            generation = r.generation,
            "RFC-0045: scan recovery complete"
        );
    }
    Ok(recovery)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure is said with every cause and without the store's directory;
    /// an empty directory takes nothing out, and a pass that stepped aside is
    /// no failure.
    #[test]
    fn a_failure_is_said_whole_and_without_the_stores_directory() {
        let failed = anyhow::Error::new(ObjectStorageError::IoError("/home/alice/data: gone".into())).context("a pass");
        assert_eq!(
            failure_in_a_log(&failed, Path::new("/home/alice")).as_deref(),
            Some("a pass: I/O error: (the store)/data: gone")
        );
        assert_eq!(
            failure_in_a_log(&failed, Path::new("")).as_deref(),
            Some("a pass: I/O error: /home/alice/data: gone")
        );
        let aside = anyhow::Error::new(ObjectStorageError::WriteInProgress("a stream".into())).context("a pass");
        assert_eq!(failure_in_a_log(&aside, Path::new("/home/alice")), None);
    }
}
