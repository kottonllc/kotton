// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sync operations for UserRuntime
//!
//! A sync pass has two halves. First it **transfers sealed bytes**: every leaf
//! key on each side is compared and the sealed envelope moved to wherever it is
//! missing or newer, by `modified` timestamp (ties and timestamp-less objects
//! go to local — push semantics). A **content pack** is pulled only after the
//! reconcile below, and only when the state it leaves names it: one nothing
//! names can hold a file this device let go of for good, and a remote that
//! still lists it does not bring it back. What was let go of and is wanted
//! again, a put back made apart, is named, and so is pulled. For a packed mount those keys are packs and
//! generation-keyed superblocks — unique-named, immutable blobs — so the
//! comparison is a set union that never destroys either side, and a pack the
//! remote already lists is never pushed to it again.
//!
//! Then it **reconciles**: packs carry the sealed history log, and
//! replaying the union of this device's segments with a peer's rebuilds current
//! state. That, not the timestamp comparison, is the authority for packed
//! mounts — a delete is a segment rather than an absence, so it propagates
//! instead of resurrecting, and a concurrent overwrite keeps its loser in
//! history rather than being clobbered. The timestamp path still governs loose
//! (not-yet-packed) objects, which cross only between this device and a
//! directory in the person's own key domain ([`Outbound`]), and stores with no
//! log (a blind storage node).
//!
//! # Sync moves sealed bytes
//!
//! Transfers go through [`SealedObjectAccess`], **never** through
//! [`ObjectStorage::get`]/[`put`]. On an encrypting store `get` decrypts, so a
//! sync pass built on it reads plaintext and writes plaintext to the peer — and
//! a node whose posture withholds the data keys (`BlindStorage`) would
//! then persist the user's data in the clear, having been handed it rather than
//! having decrypted it. Moving the sealed envelope verbatim means neither side
//! materialises plaintext and a keyless peer receives bytes it cannot open.
//!
//! It is also cheaper: no decrypt-then-re-encrypt round trip per object.
//!
//! [`SealedObjectAccess`]: kotton_sys::store::SealedObjectAccess
//! [`ObjectStorage::get`]: kotton_sys::store::ObjectStorage::get
//! [`put`]: kotton_sys::store::ObjectStorage::put

use super::UserStore;
use crate::StorageKey;
use anyhow::{anyhow, Result};
use kotton_sys::store::{ObjectMetadata, ObjectStorageError, SyncableStore};
use kotton_wire::ipc::{KeptBack, SyncDirection};
pub use kotton_wire::remote::SyncResult;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash as _, Hasher as _};
use std::path::Path;

/// What a pass may carry, either way.
///
/// Decided by whoever knows who is on the other end — the sync domain reads the
/// peer's posture (`kotton_sync::engine::sync_mount_with_records`) — and held
/// here, at the one loop that moves bytes, so the property does not depend on
/// anything having happened to the mount first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outbound {
    /// Every object the comparison says to push. For a remote that holds the
    /// data keys, or one in the person's own key domain (a directory).
    Everything,
    /// Packs and superblocks only. A loose object's sealed
    /// length is its file's length plus a constant, so toward a peer that holds
    /// no data keys it is never sent: it stays in the local mount, counted as
    /// skipped, until a packing pass puts it in a pack. A write that lands after
    /// the pre-push pack — ordinary file writes take no mount lock — is withheld
    /// here rather than crossing loose.
    ///
    /// Nothing else is taken from such a remote either. What is loose, the set
    /// of pending deletes and every other device-local name are this device's
    /// own working state, written by its own writes: one that a drive lists is
    /// counted as skipped and is not asked for.
    PacksOnly,
}

impl Outbound {
    /// Whether an object at `key` may cross under this scope.
    fn admits(self, key: &StorageKey) -> bool {
        match self {
            Outbound::Everything => true,
            Outbound::PacksOnly => {
                use crate::packed::ObjectKind;
                matches!(
                    crate::packed::kind(key.as_str()),
                    ObjectKind::Superblock | ObjectKind::ContentPack | ObjectKind::IndexPack
                )
            }
        }
    }
}

/// Whether `key` names a pack, of content or of the index.
fn is_pack(key: &StorageKey) -> bool {
    crate::packed::is_pack(key.as_str())
}

/// What a device keeps of the drive a pass is with (kotton #55, pins): which
/// of the drive's files it keeps whole, and the room it has for them.
///
/// Decided by the sync domain, which reads the person's pin settings
/// (`kotton_device::users::pins`); held here, at the one loop that moves
/// bytes, because a pass that fetched first and asked afterwards would have
/// kept what it was told not to.
/// What names the setting that keeps a path whole ([`Keep::whole`]).
pub type KeptBy = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub struct Keep {
    /// The setting that keeps the file at `path` — a logical store key,
    /// `files/<person path>` for the person's tree — whole, as the person
    /// would say it to keep less (`personal:/photos`), or `None` for a file
    /// this device keeps the index of and fetches when it is opened.
    pub whole: KeptBy,
    /// The bytes of packs this device may hold of the drive, or `None` for no
    /// bound but the disk's.
    pub budget: Option<u64>,
    /// Whether this device lets go of every content pack that nothing here keeps and the drive
    /// shows it holds, and not only of what is over its room.
    pub lets_go: bool,
}

/// What a pass kept, against the room it had.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeepReport {
    /// Bytes of packs this device holds of the drive after the pass: each
    /// pack is one of two fixed sizes (`crate::pack::PACK_SIZE`,
    /// `crate::pack::INDEX_PACK_SIZE`), read from one listing of the pack
    /// directory; no pack is opened or walked to know it.
    pub held: u64,
    /// The room it was given, as [`Keep::budget`].
    pub budget: Option<u64>,
    /// Bytes of the content packs its whole pins want.
    pub wanted: u64,
    /// The settings that keep more than the room allows, each as the person
    /// would say it to keep less — empty when every whole pin was kept.
    pub short: Vec<String>,
    /// Content packs fetched for a whole pin in this pass.
    pub fetched: u32,
    /// Content packs no whole pin keeps, let go to make room, or as [`Keep::lets_go`] says: the
    /// drive showed it holds each just before, and a read fetches it again (`crate::fetch`).
    pub evicted: u32,
    /// Content packs this pass would have let go of and kept, because the drive has not shown it
    /// holds them. The room they take is no setting's, and puts none in [`Self::short`].
    pub kept_back: KeptBack,
}

impl UserStore {
    /// Synchronise a local mount against a named remote.
    ///
    /// # Arguments
    /// * `local_mount`  – local storage mount name (typically `"local"`).
    /// * `remote_name`  – named remote to sync against.
    /// * `direction`    – `None` = bidirectional last-write-wins;
    ///   `Some(Push)` = local → remote only; `Some(Pull)` = remote → local only.
    /// * `outbound`     – what may cross at all ([`Outbound`]); an object it
    ///   does not admit is skipped, never sent and never asked for.
    pub async fn sync_mount(
        &self,
        local_mount: &str,
        remote_name: &str,
        direction: Option<SyncDirection>,
        outbound: Outbound,
    ) -> Result<SyncResult> {
        Ok(self.sync_mount_keeping(local_mount, remote_name, direction, outbound, None).await?.0)
    }

    /// [`Self::sync_mount`], keeping what `keep` says of the remote's content
    /// and no more (kotton #55).
    ///
    /// With `keep`, a pass pulls in two steps. First everything but content
    /// packs (`crate::packed::CONTENT_PACK_PREFIX`) — the superblocks and the
    /// index packs, which carry the history log and the manifests — and
    /// reconciles, so this device knows every file the drive holds and where
    /// its content is. Then, from the reconciled manifest, the content packs
    /// of the files `keep` keeps whole, as far as the room allows; a setting
    /// whose packs do not fit is named in the report, never dropped silently.
    /// A pinned file brings the whole pack it was written in, with whatever
    /// else that pass wrote: such a neighbour is held as long as the pin is,
    /// counts against the room as the pin's, and is named under the pin's
    /// setting when short (kotton #168 cuts packs by folder).
    /// Then, over the room, content packs no whole pin keeps are let go, each
    /// once the drive has shown it holds it, since a read fetches them again.
    /// One it has not shown is kept and counted. A content pack is
    /// the unit: a file kept whole brings whatever else its pack holds — what
    /// one packing pass on one device wrote beside it.
    ///
    /// `None` keeps everything this device's state names.
    pub async fn sync_mount_keeping(
        &self,
        local_mount: &str,
        remote_name: &str,
        direction: Option<SyncDirection>,
        outbound: Outbound,
        keep: Option<&Keep>,
    ) -> Result<(SyncResult, Option<KeepReport>)> {
        let local = self
            .get_remote(local_mount)
            .ok_or_else(|| anyhow!("Local mount '{}' not found", local_mount))?;
        let remote = self
            .get_remote(remote_name)
            .ok_or_else(|| anyhow!("Remote '{}' not found", remote_name))?;

        // Every leaf key on each side, recursing subdirectories — a filesystem
        // backend's `list` is one level deep, so a flat listing would silently
        // skip anything nested (e.g. `notes/2026/trip.md`). Each key is
        // admitted as it is listed ([`list_sealed_recursive`]); one that is
        // not canonical is refused there, and counted among the skipped.
        let (local_map, local_refused) = list_sealed_recursive(local.as_ref(), local_mount).await?;
        let (remote_map, remote_refused) = list_sealed_recursive(remote.as_ref(), remote_name).await?;

        // Union of all object keys across both sides.
        let all_keys: BTreeSet<StorageKey> =
            local_map.keys().chain(remote_map.keys()).cloned().collect();

        let mut pushed: u32 = 0;
        let mut pulled: u32 = 0;
        let mut skipped: u32 = local_refused + remote_refused;
        let mut withheld: u32 = 0;
        let mut transfers: Vec<(SyncDirection, String, u64)> = Vec::new();
        let mut on_remote: BTreeMap<StorageKey, u64> = remote_map.iter().map(|(key, m)| (key.clone(), m.size)).collect();
        // The content packs to pull once the reconciled index says which of
        // them it names. A store that cannot say takes each as it is listed.
        let mut after_reconcile: Vec<&StorageKey> = Vec::new();
        let names_its_packs = local.packs_named().await?.is_some();

        for key in &all_keys {
            // A reserved name that is no pack and no superblock is the state
            // of the store it is on, the set of pending deletes and the floor
            // record among them, and crosses neither way.
            if crate::packed::kind(key.as_str()) == crate::packed::ObjectKind::Reserved {
                skipped += 1;
                continue;
            }
            let local_ts = local_map.get(key).map(|m| m.modified);
            let remote_ts = remote_map.get(key).map(|m| m.modified);

            // Which way this key moves, if at all.
            let wants_push = match &direction {
                Some(SyncDirection::Push) => local_ts.is_some(),
                Some(SyncDirection::Pull) => false,
                None => match (local_ts, remote_ts) {
                    // Ties go to local: `>=` keeps push semantics for objects
                    // whose timestamps match.
                    (Some(lts), Some(rts)) => lts >= rts,
                    (Some(_), None) => true,
                    _ => false,
                },
            };
            // A pack is immutable and uniquely named, so one the remote lists is
            // taken as the one held here: a pack on both sides crosses neither
            // way, whichever copy is newer and whichever way the pass was told
            // to go. Any other object listed on both, a superblock among them,
            // may cross again.
            let pack_on_both = is_pack(key) && local_map.contains_key(key) && remote_map.contains_key(key);
            let wants_push = wants_push && !pack_on_both;
            let push = wants_push && outbound.admits(key);
            if wants_push && !push {
                withheld += 1;
            }
            let pull = match &direction {
                Some(SyncDirection::Pull) => remote_ts.is_some(),
                Some(SyncDirection::Push) => false,
                None => match (local_ts, remote_ts) {
                    (Some(lts), Some(rts)) => lts < rts,
                    (None, Some(_)) => true,
                    _ => false,
                },
            };
            // Only what the scope admits is taken, as only that is sent.
            // A content pack is kept by what the reconciled index says this
            // device keeps whole, which is the second step's to decide.
            let pull = pull && outbound.admits(key) && !pack_on_both && !(keep.is_some() && crate::packed::is_content_pack(key.as_str()));

            if push {
                let Some(bytes) = transfer_listed(local.as_ref(), remote.as_ref(), key).await? else {
                    skipped += 1;
                    continue;
                };
                pushed += 1;
                transfers.push((SyncDirection::Push, key.to_string(), bytes));
                on_remote.insert(key.clone(), bytes);
            } else if pull && names_its_packs && crate::packed::is_content_pack(key.as_str()) {
                after_reconcile.push(key);
            } else if pull {
                let Some(bytes) = transfer_listed(remote.as_ref(), local.as_ref(), key).await? else {
                    skipped += 1;
                    continue;
                };
                pulled += 1;
                transfers.push((SyncDirection::Pull, key.to_string(), bytes));
            } else {
                skipped += 1;
            }
        }

        if withheld > 0 {
            tracing::info!(
                mount = local_mount,
                remote = remote_name,
                withheld,
                "sync: loose objects withheld from a peer that holds no data keys; \
                 they cross once a packing pass has packed them",
            );
        }

        // Replay is the authority. The transfer above moved packs,
        // generation-keyed superblocks, and the sealed segments they carry
        // across as opaque unique-keyed blobs; reconciling now unions this
        // device's history with whatever a peer's replication just delivered
        // and rebuilds current state from it. This is what converges where the
        // per-file `modified` comparison above never could — a delete is a
        // segment, not an absence, so it propagates instead of resurrecting.
        //
        // Only the local mount is reconciled: each device replays its own
        // history after an exchange, and in production `remote` is a peer
        // handle we do not drive. A store with no data keys (a blind storage node)
        // carries the segments and reconciles nothing — `reconcile` returns
        // `None` and this is a no-op.
        let reconciled = local.reconcile().await;
        match &reconciled {
            Ok(Some(summary)) if summary.segments_adopted > 0 => {
                tracing::info!(
                    mount = local_mount,
                    remote = remote_name,
                    segments_adopted = summary.segments_adopted,
                    paths_changed = summary.paths_changed,
                    paths_pending_content = summary.paths_pending_content,
                    conflicts = summary.conflicts,
                    generation = summary.generation,
                    "reconcile adopted peer segments after sync",
                );
            }
            Ok(_) => {}
            // A reconcile failure must not fail the transfer that already
            // succeeded: the bytes are durably on both sides, and the next
            // pass reconciles again from the same segments. Surface it loudly
            // rather than swallow it — a store that keeps failing to reconcile
            // is diverging.
            Err(e) => tracing::warn!(
                mount = local_mount,
                error = %e,
                "reconcile after sync failed; transfer preserved, retried next pass",
            ),
        }

        // What this device let go of, or now reads another did, goes here and
        // now: the pass holds the mount. Where the reconcile failed, this
        // device has not read what the pass brought, so nothing goes, and what
        // is owed stays owed.
        if reconciled.is_ok() {
            if let Err(e) = local.remove_owed().await {
                tracing::warn!(mount = local_mount, error = %e, "a deleted file's bytes were not removed; retried next pass");
            }
        }

        if !after_reconcile.is_empty() {
            let named = local.packs_named().await?.unwrap_or_default();
            for key in after_reconcile {
                if named.contains(key) {
                    let bytes = transfer_sealed(remote.as_ref(), local.as_ref(), key).await?;
                    pulled += 1;
                    transfers.push((SyncDirection::Pull, key.to_string(), bytes));
                } else {
                    skipped += 1;
                }
            }
        }

        let report = match keep {
            Some(keep) if !matches!(direction, Some(SyncDirection::Push)) => {
                let kept_paths = |path: &str| (keep.whole)(path).is_some();
                let holding = local.packs_holding(&kept_paths).await?;
                let r = keep_whole((local.as_ref(), local_mount), remote.as_ref(), keep, holding, &on_remote, &mut transfers).await?;
                pulled += r.fetched;
                Some(r)
            }
            _ => None,
        };

        // A content pack a setting keeps is fetched because it is not held here.
        let brought_new = report.as_ref().is_some_and(|r| r.fetched > 0)
            || transfers.iter().any(|(way, key, _)| {
                matches!(way, SyncDirection::Pull) && !local_map.keys().any(|held| held.as_str() == key)
            });
        Ok((
            SyncResult {
                pushed,
                pulled,
                skipped,
                transfers,
                brought_new,
                read: listing(remote_map.keys()),
                left: listing(on_remote.keys()),
            },
            report,
        ))
    }
}

/// The names in a listing, in their order, as one number.
fn listing<'a>(keys: impl Iterator<Item = &'a StorageKey>) -> u64 {
    let mut names = std::hash::DefaultHasher::new();
    keys.for_each(|key| key.hash(&mut names));
    names.finish()
}

impl UserStore {
    /// Whether this device holds, here, every pack the content of the file at
    /// `path` in the person's tree on `mount` is in — kept whole, or fetched since — so
    /// reading it asks no drive. `false` for a path the index does not name.
    pub async fn kept_here(&self, mount: &str, path: &str) -> Result<bool> {
        let key = crate::fs_view::rooted_key(super::files::PERSON_TREE_ROOT, path);
        Ok(self.packs_are_here(mount, &|p| p == key).await?.unwrap_or(false))
    }

    /// Whether this device holds, here, the content of every file the index names in the person's
    /// tree on `mount` ([`Self::kept_here`]): all of it that this device has heard of, and so
    /// nothing of a drive this device has not synced with.
    pub async fn all_kept_here(&self, mount: &str) -> Result<bool> {
        let in_tree = |p: &str| p.strip_prefix(super::files::PERSON_TREE_ROOT).is_some_and(|rest| rest.starts_with('/'));
        Ok(self.packs_are_here(mount, &in_tree).await?.unwrap_or(true))
    }

    /// Whether every pack with content of a file that is `named` is here. `None` where the index
    /// names no pack of any.
    async fn packs_are_here(&self, mount: &str, named: &(dyn for<'p> Fn(&'p str) -> bool + Send + Sync)) -> Result<Option<bool>> {
        let local = self.get_remote(mount).ok_or_else(|| anyhow!("Local mount '{mount}' not found"))?;
        let Some(holding) = local.packs_holding(named).await? else {
            return Ok(Some(true));
        };
        if holding.is_empty() {
            return Ok(None);
        }
        let here: BTreeSet<String> = local
            .list_sealed(Path::new(crate::packed::PACK_PREFIX))
            .await?
            .into_iter()
            .map(|m| m.key)
            .collect();
        Ok(Some(holding.keys().all(|id| here.contains(id.as_str()))))
    }
}

/// The second step of a pass that keeps less than everything
/// ([`UserStore::sync_mount_keeping`]): fetch the content packs `holding` names
/// that this device lacks, within the room, and let go of content packs no
/// whole pin keeps when it is over the room, or wherever [`Keep::lets_go`] says so.
///
/// A pack goes only once the remote has [`shown`] it holds it, one pushed in this pass included,
/// and at the size it was listed or pushed at (`on_remote`). One not shown stays, and the pass
/// goes on. A remote that gave no answer in time is asked no more in this pass, which holds the
/// mount.
///
/// The packs it fetches are named by the reconciled index, which other
/// devices wrote. Each id was admitted where the manifest naming it was
/// decoded ([`crate::packed::PackId`], kotton #273), so a manifest naming
/// `_pack/../x` never reaches here, and crosses
/// `SealedObjectAccess::packs_holding` as the [`StorageKey`] that admission
/// made (kotton #301): it is read and written as it comes, with no second
/// parse to stand in for a trait that carried text.
async fn keep_whole(
    (local, local_mount): (&dyn SyncableStore, &str),
    remote: &dyn SyncableStore,
    keep: &Keep,
    holding: Option<BTreeMap<StorageKey, Vec<String>>>,
    on_remote: &BTreeMap<StorageKey, u64>,
    transfers: &mut Vec<(SyncDirection, String, u64)>,
) -> Result<KeepReport> {
    let pack = crate::pack::PACK_SIZE as u64;
    // What this device holds of the drive: its packs, each its fixed size —
    // one listing of the pack directory, never a walk of what is in them.
    let mut held: BTreeMap<StorageKey, u64> = local
        .list_sealed(Path::new(crate::packed::PACK_PREFIX))
        .await?
        .into_iter()
        .filter(|m| !m.is_dir)
        .filter_map(|m| Some((admit(&m.key, local_mount)?, m.size)))
        .collect();
    let bytes = |held: &BTreeMap<StorageKey, u64>| held.values().sum::<u64>();
    let holding = holding.unwrap_or_default();
    let wanted: BTreeMap<StorageKey, &Vec<String>> = holding
        .iter()
        .filter(|(id, _)| crate::packed::is_content_pack(id.as_str()))
        .map(|(id, paths)| (id.clone(), paths))
        .collect();
    let mut report = KeepReport { budget: keep.budget, wanted: wanted.len() as u64 * pack, ..Default::default() };
    let fits = |held: &BTreeMap<StorageKey, u64>| keep.budget.is_none_or(|b| bytes(held) + pack <= b);
    let mut short: BTreeSet<String> = BTreeSet::new();
    let mut unfetched: u64 = 0;
    for (id, paths) in &wanted {
        if held.contains_key(id) {
            continue;
        }
        if !on_remote.contains_key(id) {
            // Named by the index and held by neither side: the pass that wrote
            // it has not reached this drive yet, and a later one brings it.
            continue;
        }
        if !fits(&held) {
            short.extend(paths.iter().filter_map(|p| (keep.whole)(p)));
            unfetched += pack;
            continue;
        }
        let got = transfer_sealed(remote, local, id).await?;
        transfers.push((SyncDirection::Pull, id.to_string(), got));
        held.insert(id.clone(), got);
        report.fetched += 1;
    }
    let mut kept_back: u64 = 0;
    if let Some(room) = if keep.lets_go { Some(0) } else { keep.budget } {
        let spare: Vec<StorageKey> = held
            .keys()
            .filter(|k| crate::packed::is_content_pack(k.as_str()) && !wanted.contains_key(*k))
            .cloned()
            .collect();
        let mut answers = true;
        for key in spare {
            if bytes(&held) <= room {
                break;
            }
            let size = on_remote.get(&key);
            let listed = size.is_some_and(|size| crate::packed::has_its_fixed_size(key.as_str(), *size));
            let shown = if listed && answers { shown(local, remote, &key).await } else { Some(false) };
            answers &= shown.is_some();
            if shown != Some(true) {
                kept_back += held[&key];
                let KeptBack { not_at_host, not_shown } = &mut report.kept_back;
                *(if size.is_none() { not_at_host } else { not_shown }) += 1;
                continue;
            }
            local.delete_sealed(key.as_path()).await?;
            held.remove(&key);
            report.evicted += 1;
        }
    }
    report.held = bytes(&held);
    if !report.kept_back.is_none() {
        tracing::warn!(from = local_mount, packs = ?report.kept_back, "sync: kept what the drive has not shown it holds");
        // Without what was kept back everything the pins keep would fit.
        if keep.budget.is_some_and(|b| report.held - kept_back + unfetched <= b) {
            short.clear();
        }
    }
    // Over the room with nothing left to let go: but for what was kept back,
    // what it holds is the index and what its whole pins keep, so each of
    // those settings keeps more than fits.
    if keep.budget.is_some_and(|b| report.held - kept_back > b) {
        for (id, paths) in &wanted {
            if held.contains_key(id) {
                short.extend(paths.iter().filter_map(|p| (keep.whole)(p)));
            }
        }
        if short.is_empty() {
            // The index alone: no setting keeps less, and the notice says so.
            short.insert(String::new());
        }
    }
    report.short = short.into_iter().collect();
    Ok(report)
}

/// How much of a pack is read back before this device lets go of its copy.
const SHOWN_LEN: u64 = 64 * 1024;

/// How long a remote has to answer that read.
const SHOWN_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether `remote` shows, now, that it holds the pack `key` as `local` does: in one request, the
/// pack is its fixed size there, and a range of it at an offset drawn fresh is this device's bytes.
/// Any other answer is `Some(false)`, and none in time is `None`. This device's own copy that does
/// not read is `Some(false)` too: nothing was shown to match it.
async fn shown(local: &dyn SyncableStore, remote: &dyn SyncableStore, key: &StorageKey) -> Option<bool> {
    let offset = rand::random::<u64>() % (crate::pack::PACK_SIZE as u64 - SHOWN_LEN + 1);
    let asked = remote.get_sealed_range(key.as_path(), offset, SHOWN_LEN);
    let there = match tokio::time::timeout(SHOWN_WITHIN, asked).await.ok()? {
        Ok(there) => there,
        Err(e) => {
            tracing::debug!(pack = %key, error = %e, "sync: the drive did not show a pack");
            return Some(false);
        }
    };
    let here = local.get_sealed_range(key.as_path(), offset, SHOWN_LEN).await;
    Some(crate::packed::has_its_fixed_size(key.as_str(), there.1) && here.is_ok_and(|here| here == there))
}

/// Every leaf key on a store with what it was listed with, recursing into the directory entries
/// its `list_sealed` reports, and how many keys it listed were refused.
///
/// A filesystem backend lists one level and returns `is_dir` entries, so a flat
/// `list_sealed("")` misses everything nested. This walks the tree in
/// storage-key space, one `list_sealed` per directory. A peer store never
/// reports `is_dir` — the serving side walks its own tree and answers with
/// every leaf in one round trip (see `UserStore::list_sealed`), so for a peer
/// the loop below runs exactly once.
///
/// **The admission of a pass** (kotton #265). A listing is what the other
/// side chose to answer, and every key in it becomes a read on one side and
/// a write on the other, so each key, a directory's as well as a leaf's, is
/// parsed into a [`StorageKey`] here, before anything is built from it. A key
/// that is not canonical (`../x`, `./_pack/i-1`, `/_pack/i-1`, a directory
/// marker such as `_pack/`) is refused: named in the log, counted, and never
/// read, written or descended into. Nothing after this point reads a key
/// past a leading `/` or a `.`: there is none to read past.
async fn list_sealed_recursive(
    store: &dyn SyncableStore,
    side: &str,
) -> Result<(BTreeMap<StorageKey, ObjectMetadata>, u32)> {
    let mut out = BTreeMap::new();
    let mut refused: u32 = 0;
    let mut queue: Vec<String> = vec![String::new()];
    while let Some(prefix) = queue.pop() {
        for entry in store.list_sealed(Path::new(&prefix)).await? {
            let Some(key) = admit(&entry.key, side) else {
                refused += 1;
                continue;
            };
            if entry.is_dir {
                queue.push(key.to_string());
            } else {
                out.insert(key, entry);
            }
        }
    }
    Ok((out, refused))
}

/// `key`, admitted, or `None` with the refusal in the log, naming where the
/// key came from.
fn admit(key: &str, side: &str) -> Option<StorageKey> {
    match StorageKey::parse(key) {
        Ok(key) => Some(key),
        Err(refused) => {
            tracing::warn!(from = side, "sync: {refused}; nothing is read or written under it");
            None
        }
    }
}

/// [`transfer_sealed`], or `None` for a loose object `from` lists and does not
/// read: one its own commits have replaced (`crate::packed`), or one that has
/// gone since it was listed.
async fn transfer_listed(from: &dyn SyncableStore, to: &dyn SyncableStore, key: &StorageKey) -> Result<Option<u64>> {
    let moved = transfer_sealed(from, to, key).await;
    match moved {
        Err(e)
            if crate::packed::kind(key.as_str()) == crate::packed::ObjectKind::File
                && matches!(e.downcast_ref(), Some(ObjectStorageError::NotFound(_))) =>
        {
            Ok(None)
        }
        moved => moved.map(Some),
    }
}

/// Move one object between stores as a **sealed blob**, returning its size.
///
/// The read and the write both go through the sealed view, so the envelope
/// crosses verbatim: nothing is decrypted on the way out and nothing is sealed
/// on the way in. This is the single place a sync transfer touches object bytes,
/// which is what makes *sync moves sealed bytes* checkable by inspection.
///
/// The reported size is the sealed length (plaintext plus the per-object DEK
/// header and AEAD tag) — what actually crossed the link.
///
/// It takes a [`StorageKey`], so the key it reads and writes was admitted
/// where it entered the pass.
async fn transfer_sealed(
    from: &dyn SyncableStore,
    to: &dyn SyncableStore,
    key: &StorageKey,
) -> Result<u64> {
    let blob = from.get_sealed(key.as_path()).await?;
    let bytes = blob.len() as u64;
    to.put_sealed(key.as_path(), &blob).await?;
    Ok(bytes)
}

#[cfg(test)]
mod keep_tests {
    use super::*;
    use crate::runtime::{pack_mount, UserKeys};
    use kotton_crypto::derive_cek;
    use kotton_sys::store::ObjectStorageResult;
    use kotton_wire::remote::{KeyFormat, RemoteBackend, RemoteConfig};
    use std::sync::Arc;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed;
        while out.len() < len {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// A device of alice's, writing as `writer`.
    fn device(dir: &tempfile::TempDir, writer: &str) -> UserStore {
        UserStore::create(
            "alice",
            "did:key:zAlice",
            dir.path().to_path_buf(),
            UserKeys::new(Some(derive_cek(&[42u8; 32]))).with_log(writer, &[7u8; 32]),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap()
    }

    /// A drive: a keyless tree that takes sealed bytes, as a vault keeps one.
    fn drive(dir: &tempfile::TempDir) -> Arc<dyn SyncableStore> {
        crate::stack::build_local_store(dir.path().to_path_buf(), kotton_fs::OsFilesystem, None, None, None, KeyFormat::Blinded)
    }

    fn reach(rt: &UserStore, drive: &Arc<dyn SyncableStore>, at: &tempfile::TempDir) {
        rt.add_remote(
            "drive".into(),
            Arc::clone(drive),
            RemoteConfig { backend: RemoteBackend::Local { path: at.path().to_path_buf() }, cache_dir: None, key_format: KeyFormat::Blinded },
        )
        .unwrap();
    }

    /// Keeps `/photos` whole, the rest of the person's tree on demand, and
    /// the daemon's own objects whole by no setting.
    fn photos_whole(budget: Option<u64>) -> Keep {
        Keep {
            whole: Box::new(|key: &str| match key.strip_prefix("files/") {
                Some(p) if p.starts_with("photos/") => Some("personal:/photos".to_string()),
                Some(_) => None,
                None => Some(String::new()),
            }),
            budget,
            lets_go: false,
        }
    }

    struct FromDrive(Arc<dyn SyncableStore>);

    #[async_trait::async_trait]
    impl crate::fetch::PackSource for FromDrive {
        async fn fetch(&self, _user_id: &str, key: &str) -> anyhow::Result<Option<bytes::Bytes>> {
            Ok(self.0.get_sealed(Path::new(key)).await.ok())
        }
    }

    /// **A key a remote lists that is not canonical is refused before any
    /// path is built from it** (kotton #265). The remote here is a memory
    /// store, which lists keys exactly as they were put, so it serves
    /// `../x`, `./_pack/i-1`, `/_pack/i-1` and `_pack/` as a hostile drive
    /// would. Before the admission the pull wrote `../x` beside the device's
    /// mount. Now the pass completes, pulls nothing, writes nothing outside
    /// the mount or into its pack directory, and counts each refused key
    /// among those it skipped; and the serving verbs refuse the same keys.
    #[tokio::test]
    async fn a_listed_key_that_is_not_canonical_is_refused_and_lands_nowhere() {
        let outer = tempfile::tempdir().unwrap();
        let home = outer.path().join("alice");
        std::fs::create_dir_all(&home).unwrap();
        let a = UserStore::create(
            "alice",
            "did:key:zAlice",
            home.clone(),
            UserKeys::new(Some(derive_cek(&[42u8; 32]))).with_log("did:key:zA", &[7u8; 32]),
            &crate::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let hostile = ["../x", "./_pack/i-1", "/_pack/i-1", "_pack/"];
        use kotton_sys::store::SealedObjectAccess as _;
        let served = crate::MemoryObjectStorage::new();
        for key in hostile {
            served.put_sealed(Path::new(key), b"served").await.unwrap();
        }
        a.add_remote(
            "drive".into(),
            Arc::new(served),
            RemoteConfig { backend: RemoteBackend::Local { path: outer.path().join("unused") }, cache_dir: None, key_format: KeyFormat::Blinded },
        )
        .unwrap();
        let before: BTreeSet<_> = std::fs::read_dir(&home).unwrap().map(|e| e.unwrap().file_name()).collect();

        let result = a.sync_mount("local", "drive", Some(SyncDirection::Pull), Outbound::Everything).await;

        assert!(!home.join("x").exists(), "`../x` was written beside the mount: {result:?}");
        let after: BTreeSet<_> = std::fs::read_dir(&home).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(after, before, "the pass changed the tree outside the mount");
        assert!(!home.join("data").join("_pack").join("i-1").exists(), "a served key aliased onto the pack directory");
        let result = result.expect("a pass that refuses keys still completes");
        assert_eq!((result.pulled, result.transfers.len()), (0, 0), "{result:?}");
        let held = a.list_sealed("local", None).await.unwrap().len();
        assert_eq!(result.skipped as usize, held + hostile.len(), "each refused key is counted: {result:?}");

        for key in hostile {
            assert!(a.write_sealed("local", key, b"sealed").await.is_err(), "write_sealed admitted {key:?}");
            assert!(a.read_sealed("local", key).await.is_err(), "read_sealed admitted {key:?}");
        }
        assert!(!home.join("x").exists(), "write_sealed wrote `../x` beside the mount");
    }

    /// A drive that keeps what each pass asked it for, and answers the first range it is asked
    /// for as `first` says.
    struct Asked {
        drive: Arc<dyn SyncableStore>,
        keys: std::sync::Mutex<BTreeSet<String>>,
        ranges: std::sync::Mutex<Vec<(String, u64, u64)>>,
        first: std::sync::Mutex<Option<Answer>>,
    }

    /// What a drive answers to a range of a pack it was sent whole.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        NotFound,
        /// The bytes asked for, of a pack one byte short of its size.
        Short,
        /// The size it should be, and every byte another.
        OtherBytes,
        Error,
        Nothing,
    }

    #[async_trait::async_trait]
    impl kotton_sys::store::ObjectStorage for Asked {
        async fn get(&self, key: &Path) -> ObjectStorageResult<bytes::Bytes> {
            self.keys.lock().unwrap().insert(key.to_string_lossy().into_owned());
            self.drive.get(key).await
        }
        async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
            self.drive.put(key, data).await
        }
        async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
            self.drive.delete(key).await
        }
        async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.drive.list(prefix).await
        }
        async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
            self.drive.metadata(key).await
        }
        fn backend_name(&self) -> &str {
            self.drive.backend_name()
        }
    }

    #[async_trait::async_trait]
    impl kotton_sys::store::SealedObjectAccess for Asked {
        async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<bytes::Bytes> {
            self.keys.lock().unwrap().insert(key.to_string_lossy().into_owned());
            self.drive.get_sealed(key).await
        }
        async fn get_sealed_range(&self, key: &Path, offset: u64, length: u64) -> ObjectStorageResult<(bytes::Bytes, u64)> {
            let name = key.to_string_lossy().into_owned();
            self.ranges.lock().unwrap().push((name.clone(), offset, length));
            let first = self.first.lock().unwrap().take();
            let (blob, total) = self.drive.get_sealed_range(key, offset, length).await?;
            match first {
                None => Ok((blob, total)),
                Some(Answer::NotFound) => Err(ObjectStorageError::NotFound(name)),
                Some(Answer::Short) => Ok((blob, total - 1)),
                Some(Answer::OtherBytes) => Ok((blob.iter().map(|b| !b).collect(), total)),
                Some(Answer::Error) => Err(ObjectStorageError::BackendError("the drive failed".into())),
                Some(Answer::Nothing) => {
                    // The clock goes to the next timer once nothing else is running.
                    tokio::time::pause();
                    std::future::pending().await
                }
            }
        }
        async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
            self.drive.put_sealed(key, blob).await
        }
        async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.drive.list_sealed(prefix).await
        }
    }

    /// Two devices of alice's, and a drive that can be made to list what A
    /// alone holds.
    struct Listing {
        a: UserStore,
        b: UserStore,
        drive: Arc<Asked>,
        _dirs: [tempfile::TempDir; 3],
    }

    impl Listing {
        async fn new() -> Self {
            let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let (a, b) = (device(&dirs[0], "did:key:zA"), device(&dirs[1], "did:key:zB"));
            let drive = Arc::new(Asked { drive: drive(&dirs[2]), keys: Default::default(), ranges: Default::default(), first: Default::default() });
            let shared: Arc<dyn SyncableStore> = drive.clone();
            reach(&a, &shared, &dirs[2]);
            reach(&b, &shared, &dirs[2]);
            Self { a, b, drive, _dirs: dirs }
        }

        /// The keys on A's shelf that are neither a pack nor a superblock, put
        /// on the drive as they rest.
        async fn lists_what_a_holds(&self) -> BTreeSet<String> {
            let shelf = self.a.get_remote("local").unwrap();
            let (held, _) = list_sealed_recursive(shelf.as_ref(), "A").await.unwrap();
            let mut listed = BTreeSet::new();
            for key in held.into_keys().filter(|key| !Outbound::PacksOnly.admits(key)) {
                let blob = shelf.get_sealed(key.as_path()).await.unwrap();
                self.drive.drive.put_sealed(key.as_path(), &blob).await.unwrap();
                listed.insert(key.to_string());
            }
            listed
        }

        /// B's passes with the drive, told nothing, told to pull and keeping
        /// by its pins, each of which takes and asks for nothing of `listed`.
        async fn takes_none_of(&self, listed: &BTreeSet<String>) {
            assert!(!listed.is_empty(), "the premise: the drive lists something loose");
            let shelf = self.b.get_remote("local").unwrap();
            let own = || async {
                let (held, _) = list_sealed_recursive(shelf.as_ref(), "B").await.unwrap();
                let mut own = BTreeMap::new();
                for key in held.into_keys().filter(|key| !Outbound::PacksOnly.admits(key)) {
                    own.insert(key.to_string(), shelf.get_sealed(key.as_path()).await.unwrap());
                }
                own
            };
            let before = own().await;
            let keep = photos_whole(None);
            for (direction, keep) in [(None, None), (Some(SyncDirection::Pull), None), (None, Some(&keep))] {
                self.drive.keys.lock().unwrap().clear();
                let told = format!("told {direction:?}, keeping by pins: {}", keep.is_some());
                let (local, _) = list_sealed_recursive(shelf.as_ref(), "B").await.unwrap();
                let (there, _) = list_sealed_recursive(self.drive.as_ref(), "the drive").await.unwrap();
                let every: BTreeSet<_> = local.into_keys().chain(there.into_keys()).collect();
                let (pass, _) =
                    self.b.sync_mount_keeping("local", "drive", direction, Outbound::PacksOnly, keep).await.unwrap();
                let asked = self.drive.keys.lock().unwrap().clone();
                assert!(asked.is_disjoint(listed), "a pass {told} asked for {asked:?}");
                assert!(pass.transfers.iter().all(|(_, key, _)| !listed.contains(key)), "a pass {told}: {pass:?}");
                assert_eq!(own().await, before, "a pass {told} changed what is B's own");
                let crossed = pass.pushed as usize + pass.pulled as usize;
                assert_eq!(pass.skipped as usize, every.len() - crossed, "a pass {told} did not count it: {pass:?}");
            }
        }
    }

    /// **What a store keeps to itself crosses in no pass, either way**: the
    /// floor record and the set of pending deletes stay on the shelf that
    /// wrote them, in a pass that carries everything between two directories
    /// of the person's. A loose object, which such a pass does carry, is a put
    /// where it lands: it reads there whatever count it was written at, and
    /// one the sender no longer reads is not sent.
    #[tokio::test]
    async fn what_a_store_keeps_to_itself_crosses_in_no_pass() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (a, b) = (device(&dirs[0], "did:key:zA"), device(&dirs[1], "did:key:zB"));
        let (on_a, on_b) = (a.get_remote("local").unwrap(), b.get_remote("local").unwrap());
        reach(&a, &on_b, &dirs[1]);
        let own = [crate::packed::FLOOR_KEY, crate::packed::TOMBSTONES_KEY].map(Path::new);

        // A's own: a set of pending deletes, a floor past nought, one loose
        // object it reads and one it does not.
        for key in ["files/old.md", "files/gone.md"] {
            on_a.put(Path::new(key), b"first").await.unwrap();
        }
        let loose = |listed: BTreeMap<StorageKey, ObjectMetadata>| -> Vec<StorageKey> {
            listed.into_keys().filter(|key| crate::packed::kind(key.as_ref()) == crate::packed::ObjectKind::File).collect()
        };
        let old = loose(list_sealed_recursive(on_a.as_ref(), "A").await.unwrap().0);
        let mut back = Vec::new();
        for key in &old {
            back.push(on_a.get_sealed(key.as_path()).await.unwrap());
        }
        on_a.pack_loose().await.unwrap();
        let shelf = dirs[0].path().join("data");
        for (key, blob) in old.iter().zip(&back) {
            let at = shelf.join(key.as_path());
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, blob).unwrap();
        }
        on_a.put(Path::new("files/new.md"), b"new").await.unwrap();
        on_a.delete(Path::new("files/gone.md")).await.unwrap();
        // B's own floor, past A's count.
        for n in 0..3u8 {
            on_b.put(Path::new("files/b.md"), &[n]).await.unwrap();
            on_b.pack_loose().await.unwrap();
        }
        on_b.delete(Path::new("files/b.md")).await.unwrap();
        let resting = || async {
            let mut resting = Vec::new();
            for shelf in [&on_a, &on_b] {
                for key in own {
                    resting.push(shelf.get_sealed(key).await.unwrap());
                }
            }
            resting
        };
        let held = resting().await;

        let pass = a.sync_mount("local", "drive", None, Outbound::Everything).await.unwrap();
        let own_names = own.map(|key| key.to_string_lossy().into_owned());
        assert!(pass.transfers.iter().all(|(_, key, _)| !own_names.contains(key)), "{pass:?}");
        // A commit of A's in the pass saves A's own floor record again.
        let after = resting().await;
        assert!(held[1..] == after[1..], "a pass changed what a store keeps to itself");
        assert!(!held[1..].contains(&after[0]), "A's floor record is another's");
        assert_eq!(on_b.get(Path::new("files/new.md")).await.unwrap().as_ref(), b"new");
        let landed = loose(list_sealed_recursive(on_b.as_ref(), "B").await.unwrap().0);
        assert_eq!(landed.len(), 1, "what A no longer reads was sent: {landed:?}");
        let refused = on_b.put_sealed(own[0], &held[0]).await;
        assert!(matches!(refused, Err(kotton_sys::store::ObjectStorageError::PermissionDenied(_))), "{refused:?}");
    }

    /// **A pass takes only packs and superblocks from a drive**: of a drive
    /// that lists a loose object, a set of pending deletes and a reserved name
    /// this version does not know beside its packs, B's shelf gains the packs
    /// and superblocks, and B reads what they name.
    #[tokio::test]
    async fn a_pass_takes_only_packs_and_superblocks_from_a_drive() {
        let there = Listing::new().await;
        for path in ["/packed.md", "/dropped.md"] {
            there.a.write_file(path, b"packed").await.unwrap();
        }
        let shelf = there.a.get_remote("local").unwrap();
        shelf.pack_loose().await.unwrap();
        there.a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();
        there.a.write_file("/loose.md", b"loose").await.unwrap();
        shelf.delete(Path::new("files/dropped.md")).await.unwrap();
        shelf.put_sealed(Path::new("_another"), b"of a later version").await.unwrap();
        let listed = there.lists_what_a_holds().await;
        assert!(listed.len() >= 3 && listed.contains(crate::packed::TOMBSTONES_KEY), "{listed:?}");

        there.b.write_file("/own.md", b"b's own").await.unwrap();
        there.takes_none_of(&listed).await;
        assert_eq!(there.b.read_file("/packed.md").await.unwrap(), b"packed");
        assert_eq!(there.b.read_file("/dropped.md").await.unwrap(), b"packed");
        assert_eq!(there.b.read_file("/own.md").await.unwrap(), b"b's own");
        assert!(there.b.read_file("/loose.md").await.is_err(), "a loose object crossed");
        let (held, _) = list_sealed_recursive(there.b.get_remote("local").unwrap().as_ref(), "B").await.unwrap();
        assert!(held.keys().filter(|key| Outbound::PacksOnly.admits(key)).count() >= 2, "{held:?}");
    }

    /// **A pass whose one act is its own push reads what the last one left**, and one after which
    /// another device's object lands, or an object is gone, reads another listing. What it brings
    /// is new where this device did not hold it, a superblock with no pack among it.
    #[tokio::test]
    async fn a_pass_reads_what_the_last_one_left_until_another_changes_it() {
        let there = Listing::new().await;
        let pass = |of: &'static str| {
            let device = if of == "a" { &there.a } else { &there.b };
            async move {
                device.get_remote("local").unwrap().pack_loose().await.unwrap();
                device.sync_mount("local", "drive", None, Outbound::PacksOnly).await.unwrap()
            }
        };
        there.a.write_file("/one.md", b"one").await.unwrap();
        let first = pass("a").await;
        assert!(first.pushed > 0 && first.left != first.read, "the premise: it pushed");
        there.a.write_file("/two.md", b"two").await.unwrap();
        let own = pass("a").await;
        assert!(own.pushed > 0 && own.left != own.read, "the premise: it pushed");
        assert_eq!((own.read, own.brought_new), (first.left, false), "its own push");

        there.b.write_file("/b.md", b"b's").await.unwrap();
        assert!(pass("b").await.brought_new);
        there.a.write_file("/three.md", b"three").await.unwrap();
        let beside = pass("a").await;
        assert!(beside.pushed > 0 && beside.read != own.left && beside.brought_new, "another device's, beside its own push");

        let (listed, _) = list_sealed_recursive(there.drive.as_ref(), "the drive").await.unwrap();
        let superblock = listed.keys().find(|key| crate::packed::kind(key.as_str()) == crate::packed::ObjectKind::Superblock).unwrap();
        let blob = there.drive.drive.get_sealed(superblock.as_path()).await.unwrap();
        there.drive.drive.delete_sealed(superblock.as_path()).await.unwrap();
        let gone = pass("a").await;
        assert!(gone.read != beside.left, "an object gone from the drive");
        let another = Path::new("_superblock/00000000000000000001-00000000000000aa");
        there.drive.drive.put_sealed(another, &blob).await.unwrap();
        let alone = pass("a").await;
        assert!(alone.brought_new && alone.read != gone.left, "a superblock with no pack beside it");
    }

    /// **A loose key a drive lists is skipped and never asked for**, where
    /// this device holds a loose object of its own under it: its own is what
    /// it reads.
    #[tokio::test]
    async fn a_loose_key_a_drive_lists_is_skipped_and_never_asked_for() {
        let there = Listing::new().await;
        there.b.write_file("/n.md", b"b's own").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        there.a.write_file("/n.md", b"a's").await.unwrap();
        let listed = there.lists_what_a_holds().await;
        there.takes_none_of(&listed).await;
        assert_eq!(there.b.read_file("/n.md").await.unwrap(), b"b's own");
    }

    /// **A set of pending deletes a drive lists is skipped**: a file another
    /// device is about to delete is this device's until that delete is in the
    /// log, and this device's own pending delete still holds.
    #[tokio::test]
    async fn a_set_of_pending_deletes_a_drive_lists_is_skipped() {
        let there = Listing::new().await;
        for path in ["/kept.md", "/dropped.md"] {
            there.a.write_file(path, b"packed").await.unwrap();
        }
        let (a, b) = (there.a.get_remote("local").unwrap(), there.b.get_remote("local").unwrap());
        a.pack_loose().await.unwrap();
        there.a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();
        there.b.sync_mount("local", "drive", Some(SyncDirection::Pull), Outbound::PacksOnly).await.unwrap();
        b.delete(Path::new("files/dropped.md")).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        a.delete(Path::new("files/kept.md")).await.unwrap();
        let listed = there.lists_what_a_holds().await;
        assert!(listed.contains(crate::packed::TOMBSTONES_KEY), "{listed:?}");
        there.takes_none_of(&listed).await;
        assert_eq!(there.b.read_file("/kept.md").await.unwrap(), b"packed");
        assert!(there.b.read_file("/dropped.md").await.is_err(), "this device's own delete was let go of");
    }

    /// **A pass never pushes a pack the remote already lists.** A pushes a
    /// file's packs to the drive and B pulls them, so B's copies are no older
    /// than the drive's. B's next pass, in both directions or told to push,
    /// sends none of them back; a pack of B's own, which the drive lacks,
    /// crosses.
    #[tokio::test]
    async fn a_pass_never_pushes_a_pack_the_remote_already_lists() {
        let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);
        let listed = || async {
            let packs = the_drive.list_sealed(Path::new(crate::packed::PACK_PREFIX)).await.unwrap();
            packs.into_iter().map(|m| m.key).collect::<BTreeSet<String>>()
        };
        a.write_file("/photos/a.jpg", &noise(64 * 1024, 3)).await.unwrap();
        pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();
        b.sync_mount("local", "drive", Some(SyncDirection::Pull), Outbound::PacksOnly).await.unwrap();

        for direction in [None, Some(SyncDirection::Push)] {
            b.write_file("/notes/b.md", format!("written before {direction:?}").as_bytes()).await.unwrap();
            pack_mount(&*b.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
            let before = listed().await;
            assert!(!before.is_empty(), "the drive lists no pack");
            let pass = b.sync_mount("local", "drive", direction.clone(), Outbound::PacksOnly).await.unwrap();
            let pushed: BTreeSet<String> = pass
                .transfers
                .iter()
                .filter(|(way, key, _)| matches!(way, SyncDirection::Push) && key.starts_with(crate::packed::PACK_PREFIX))
                .map(|(_, key, _)| key.clone())
                .collect();
            let again: Vec<&String> = pushed.intersection(&before).collect();
            assert!(again.is_empty(), "a pass told {direction:?} pushed packs the drive listed: {again:?}");
            assert!(!pushed.is_empty(), "a pass told {direction:?} pushed no pack of B's own");
        }
    }

    /// **A pass never pulls a pack this device already holds.** A holds a
    /// file's packs and the drive lists the same packs with a later modified
    /// time. A's pass, told nothing, told to pull, or keeping by its pins,
    /// pulls none of them: A's bytes for each are the ones it had, and its
    /// file reads. A pack of B's, which A lacks, still crosses.
    #[tokio::test]
    async fn a_pass_never_pulls_a_pack_this_device_already_holds() {
        let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);
        let photo = noise(64 * 1024, 4);
        a.write_file("/photos/a.jpg", &photo).await.unwrap();
        pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();
        let packs = || async {
            let shelf = a.get_remote("local").unwrap();
            let mut held = BTreeMap::new();
            for m in shelf.list_sealed(Path::new(crate::packed::PACK_PREFIX)).await.unwrap() {
                let bytes = shelf.get_sealed(Path::new(&m.key)).await.unwrap();
                held.insert(m.key, bytes);
            }
            held
        };

        let keep = photos_whole(None);
        for (direction, keep) in [(None, None), (Some(SyncDirection::Pull), None), (None, Some(&keep))] {
            let told = format!("told {direction:?}, keeping by pins: {}", keep.is_some());
            b.write_file("/notes/b.md", told.as_bytes()).await.unwrap();
            pack_mount(&*b.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
            b.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();
            let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
            for pack in std::fs::read_dir(dir_drive.path().join(crate::packed::PACK_PREFIX)).unwrap() {
                std::fs::File::options().write(true).open(pack.unwrap().path()).unwrap().set_modified(later).unwrap();
            }
            let before = packs().await;
            assert!(before.keys().any(|k| crate::packed::is_content_pack(k)), "A holds no content pack");
            assert!(before.keys().any(|k| !crate::packed::is_content_pack(k)), "A holds no index pack");

            let (pass, _) = a.sync_mount_keeping("local", "drive", direction, Outbound::PacksOnly, keep).await.unwrap();
            let pulled: BTreeSet<&String> = pass
                .transfers
                .iter()
                .filter(|(way, key, _)| matches!(way, SyncDirection::Pull) && key.starts_with(crate::packed::PACK_PREFIX))
                .map(|(_, key, _)| key)
                .collect();
            let again: Vec<&&String> = pulled.iter().filter(|k| before.contains_key(**k)).collect();
            assert!(again.is_empty(), "a pass {told} pulled packs A holds: {again:?}");
            assert!(!pulled.is_empty(), "a pass {told} pulled no pack of B's");
            let after = packs().await;
            for (key, bytes) in &before {
                assert!(after.get(key) == Some(bytes), "a pass {told} changed A's bytes for {key}");
            }
            assert_eq!(a.read_file("/photos/a.jpg").await.unwrap(), photo);
        }
    }

    /// **A pass does not bring back what this device let go of for good**,
    /// told to pull or not, keeping by pins or not, though the drive lists the
    /// packs still; and one that brings the delete removes the bytes. A put
    /// back made apart that wins is fetched by the pass that brings it. When a
    /// device first held each delete crosses to no drive.
    #[tokio::test]
    async fn a_pass_does_not_bring_back_what_was_deleted_for_good() {
        let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);
        let content_packs = |store: Arc<dyn SyncableStore>| async move {
            let packs = store.list_sealed(Path::new(crate::packed::PACK_PREFIX)).await.unwrap();
            packs.into_iter().map(|m| m.key).filter(|k| crate::packed::is_content_pack(k)).collect::<BTreeSet<String>>()
        };
        let on = |rt: &UserStore| content_packs(rt.get_remote("local").unwrap());
        async fn pass(rt: &UserStore, direction: Option<SyncDirection>, keep: bool) {
            let keep = keep.then(|| photos_whole(None));
            rt.sync_mount_keeping("local", "drive", direction, Outbound::Everything, keep.as_ref()).await.unwrap();
        }

        let photo = noise(300_000, 9);
        a.write_file("/photos/a.jpg", &photo).await.unwrap();
        a.delete_file("/photos/a.jpg").await.unwrap();
        pass(&a, None, false).await;
        pass(&b, None, false).await;
        assert!(!on(&b).await.is_empty(), "the pass kept no deleted file, so this shows nothing");
        let ids: Vec<String> = a.deleted_files().await.unwrap().into_iter().map(|f| f.id).collect();
        a.delete_now(&ids).await.unwrap();
        a.get_remote("local").unwrap().remove_owed().await.unwrap();
        assert!(on(&a).await.is_empty());
        for (direction, keep) in [(None, false), (Some(SyncDirection::Pull), false), (None, true)] {
            pass(&a, direction, keep).await;
            assert!(on(&a).await.is_empty(), "brought back, keeping by pins: {keep}");
        }
        assert!(!content_packs(Arc::clone(&the_drive)).await.is_empty(), "the drive holds nothing to bring back");
        assert!(the_drive.get_sealed(Path::new(crate::packed::HELD_KEY)).await.is_err());

        // B, before it hears of it, puts the file back: the newer act.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert!(b.put_back(&[(ids[0].clone(), None)]).await.unwrap().is_empty());
        pass(&b, None, false).await;
        assert_eq!(b.read_file("/photos/a.jpg").await.unwrap(), photo);
        pass(&a, None, false).await;
        assert_eq!(a.read_file("/photos/a.jpg").await.unwrap(), photo, "the put back that won was not fetched");

        // Deleted for good again, it goes from B at the pass that brings it.
        a.delete_file("/photos/a.jpg").await.unwrap();
        let ids: Vec<String> = a.deleted_files().await.unwrap().into_iter().map(|f| f.id).collect();
        a.delete_now(&ids).await.unwrap();
        pass(&a, None, false).await;
        pass(&b, None, false).await;
        assert!(on(&a).await.is_empty() && on(&b).await.is_empty());
    }

    /// A folder deleted on one device while a file in it was edited on another
    /// that had not heard of it: once each has passed, the trees and the lists
    /// of deleted files are the same on both, and the edit is in its folder.
    #[tokio::test]
    async fn a_folder_deleted_against_an_edit_is_the_same_on_both_after_a_pass() {
        let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);
        // Packed first and packs alone, as the daemon sends to a drive.
        async fn pass(rt: &UserStore) {
            rt.get_remote("local").unwrap().pack_loose().await.unwrap();
            rt.sync_mount("local", "drive", None, Outbound::PacksOnly).await.unwrap();
        }

        for path in ["/trip/a.md", "/trip/b.md", "/other.md"] {
            a.write_file(path, path.as_bytes()).await.unwrap();
        }
        pass(&a).await;
        pass(&b).await;
        b.write_file("/trip/a.md", b"edited").await.unwrap();
        b.get_remote("local").unwrap().pack_loose().await.unwrap();
        // The delete has the newer clock.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        a.delete_dir("/trip").await.unwrap();
        for rt in [&b, &a, &b] {
            pass(rt).await;
        }

        let mut both = Vec::new();
        for rt in [&a, &b] {
            assert_eq!(rt.read_file("/trip/a.md").await.unwrap(), b"edited");
            let mut tree = rt.list_files("/").await.unwrap();
            tree.sort();
            let deleted: Vec<(String, String)> =
                rt.deleted_files().await.unwrap().into_iter().map(|d| (d.id, d.path)).collect();
            assert_eq!(deleted.iter().map(|d| d.1.as_str()).collect::<Vec<_>>(), ["trip/b.md"]);
            both.push((tree, deleted));
        }
        assert_eq!(both[0], both[1]);
        assert_eq!(both[0].0.len(), 2, "{:?}", both[0].0);
    }

    /// The drive, over a link that drops at the last superblock it lists, with
    /// `writes` made on the device as the first is served.
    struct DropsAtTheLastSuperblock {
        drive: Arc<dyn SyncableStore>,
        writes: Option<(Arc<UserStore>, &'static [u8])>,
        served: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl kotton_sys::store::ObjectStorage for DropsAtTheLastSuperblock {
        async fn get(&self, key: &Path) -> ObjectStorageResult<bytes::Bytes> {
            self.drive.get(key).await
        }
        async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
            self.drive.put(key, data).await
        }
        async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
            self.drive.delete(key).await
        }
        async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.drive.list(prefix).await
        }
        async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
            self.drive.metadata(key).await
        }
        fn backend_name(&self) -> &str {
            self.drive.backend_name()
        }
    }

    #[async_trait::async_trait]
    impl kotton_sys::store::SealedObjectAccess for DropsAtTheLastSuperblock {
        async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<bytes::Bytes> {
            let superblocks = Path::new(crate::provider::superblock::SUPERBLOCK_PREFIX);
            if key.starts_with(superblocks) {
                let listed = self.drive.list_sealed(superblocks).await?;
                if listed.iter().map(|m| Path::new(&m.key)).max() == Some(key) {
                    return Err(ObjectStorageError::BackendError("the link dropped".into()));
                }
                let first = !self.served.swap(true, std::sync::atomic::Ordering::SeqCst);
                if let Some((rt, content)) = self.writes.as_ref().filter(|_| first) {
                    rt.replace_file("/n.md", content).await.unwrap();
                }
            }
            self.drive.get_sealed(key).await
        }
        async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
            self.drive.put_sealed(key, blob).await
        }
        async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.drive.list_sealed(prefix).await
        }
    }

    /// Compaction removes no write this device made that its state does not
    /// name yet. A pass is cut off once another device's superblock has
    /// landed and before it reconciles, so this device builds on that state.
    /// An edit it has that the drive does not, made before a pass that only
    /// pulls or while a pass of both ways ran, is still there after the
    /// maintenance that follows, and reaches the other device.
    #[tokio::test]
    async fn an_edit_not_yet_reconciled_outlives_the_maintenance_after_a_cut_off_pass() {
        for direction in [Some(SyncDirection::Pull), None] {
            let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (a, b) = (device(&dir_a, "did:key:zA"), Arc::new(device(&dir_b, "did:key:zB")));
            let the_drive = drive(&dir_drive);
            reach(&a, &the_drive, &dir_drive);
            reach(&b, &the_drive, &dir_drive);
            async fn pass(rt: &UserStore, direction: Option<SyncDirection>) {
                pack_mount(&*rt.get_remote("local").unwrap(), "local").await.unwrap();
                rt.sync_mount("local", "drive", direction, Outbound::PacksOnly).await.unwrap();
            }
            a.write_file("/n.md", b"old").await.unwrap();
            pass(&a, None).await;
            pass(&b, None).await;
            for n in 0..6 {
                a.write_file(&format!("/a{n}.md"), b"a's").await.unwrap();
                pass(&a, None).await;
            }

            let edited: &[u8] = b"edited";
            let while_it_runs = direction.is_none();
            if !while_it_runs {
                b.replace_file("/n.md", edited).await.unwrap();
            }
            let link = DropsAtTheLastSuperblock {
                drive: Arc::clone(&the_drive),
                writes: while_it_runs.then(|| (Arc::clone(&b), edited)),
                served: false.into(),
            };
            let config = RemoteConfig {
                backend: RemoteBackend::Local { path: dir_b.path().join("unused") },
                cache_dir: None,
                key_format: KeyFormat::Blinded,
            };
            b.add_remote("dropping".into(), Arc::new(link), config).unwrap();
            let cut = b.sync_mount("local", "dropping", direction.clone(), Outbound::PacksOnly).await;
            assert!(cut.unwrap_err().to_string().contains("the link dropped"));

            // The maintenance of an idle device, with the window it uses.
            let local = b.get_remote("local").unwrap();
            for n in 0..2 {
                b.write_file(&format!("/b{n}.md"), b"b's").await.unwrap();
                local.pack_loose().await.unwrap();
                local.snapshot(24 * 60 * 60, &[]).await.unwrap();
                local.compact().await.unwrap();
            }

            for _ in 0..2 {
                pass(&b, None).await;
                pass(&a, None).await;
            }
            for (rt, name) in [(&a, "the other device"), (&*b, "the device it was made on")] {
                let read = rt.read_file("/n.md").await.unwrap();
                assert_eq!(read, edited, "the edit is gone on {name}, the pass told {direction:?}");
                for file in ["/a5.md", "/b0.md", "/b1.md"] {
                    rt.read_file(file).await.unwrap();
                }
            }
        }
    }

    /// Two devices and the drive between them, with one path written on each
    /// before either saw the other's write.
    struct WrittenApart {
        a: UserStore,
        b: UserStore,
        _dirs: [tempfile::TempDir; 3],
    }

    impl WrittenApart {
        async fn new() -> Self {
            Self::after(false).await
        }

        /// The same, at a path a file was deleted from and put back at before
        /// where `put_back`.
        async fn after(put_back: bool) -> Self {
            let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let (a, b) = (device(&dirs[0], "did:key:zA"), device(&dirs[1], "did:key:zB"));
            let the_drive = drive(&dirs[2]);
            reach(&a, &the_drive, &dirs[2]);
            reach(&b, &the_drive, &dirs[2]);
            let both = Self { a, b, _dirs: dirs };
            both.a.write_file("/n.md", b"base").await.unwrap();
            if put_back {
                both.a.delete_file("/n.md").await.unwrap();
                let id = both.a.deleted_files().await.unwrap().remove(0).id;
                assert!(both.a.put_back(&[(id, None)]).await.unwrap().is_empty());
            }
            both.pass().await;
            both.a.write_file("/n.md", b"alpha").await.unwrap();
            pack_mount(&*both.a.get_remote("local").unwrap(), "local").await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            both.b.write_file("/n.md", b"bravo").await.unwrap();
            both.pass().await;
            both
        }

        /// Two passes of each device with the drive, in turn.
        async fn pass(&self) {
            for rt in [&self.a, &self.b, &self.a, &self.b] {
                pack_mount(&*rt.get_remote("local").unwrap(), "local").await.unwrap();
                rt.sync_mount("local", "drive", None, Outbound::PacksOnly).await.unwrap();
            }
        }

        /// A write on each device and the maintenance of an idle one, once
        /// everything written before is past the window a snapshot keeps.
        async fn tidy(&self, n: usize) {
            tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
            for (rt, name) in [(&self.a, "a"), (&self.b, "b")] {
                let local = rt.get_remote("local").unwrap();
                rt.write_file(&format!("/{name}{n}.md"), b"more").await.unwrap();
                local.pack_loose().await.unwrap();
                let snapshot = local.snapshot(1, &[]).await.unwrap().unwrap();
                assert!(snapshot.segments_subsumed > 0, "nothing was past the window");
                local.compact().await.unwrap();
            }
        }

        /// What each device shows at the path and what it holds beside it.
        async fn seen(&self) -> [(String, Vec<String>); 2] {
            [Self::on(&self.a).await, Self::on(&self.b).await]
        }

        async fn on(rt: &UserStore) -> (String, Vec<String>) {
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            let mut held = Vec::new();
            for (path, ids) in rt.file_conflicts().await.unwrap() {
                let key = format!("files/{path}");
                for id in ids {
                    let local = rt.get_remote("local").unwrap();
                    let kept = text(&local.read_retained(Path::new(&key), &id).await.unwrap());
                    held.push(if path == "n.md" { kept } else { format!("{path}: {kept}") });
                }
            }
            let shown = rt.read_file("/n.md").await;
            (shown.map_or("nothing".into(), |bytes| text(&bytes)), held)
        }

        async fn resolve(rt: &UserStore, keep: Option<&str>) {
            let (_, ids) = rt.file_conflicts().await.unwrap().remove(0);
            let id = keep.map(|_| ids[0].as_str());
            rt.resolve_file_conflict("/n.md", id).await.unwrap();
        }

        /// What differs from `want` on both devices, now and after each of
        /// two rounds of passes and maintenance.
        async fn differs(&self, want: (&str, &[&str])) -> Vec<String> {
            let mut out = Vec::new();
            for step in ["at first", "tidied", "passed", "tidied again", "passed again"] {
                match step {
                    "tidied" => self.tidy(1).await,
                    "tidied again" => self.tidy(2).await,
                    "at first" => {}
                    _ => self.pass().await,
                }
                for ((shown, held), name) in self.seen().await.into_iter().zip(["A", "B"]) {
                    if shown != want.0 || held != want.1 {
                        out.push(format!("{step}, on {name}: shows {shown}, holds {held:?}"));
                    }
                }
            }
            out
        }
    }

    /// **What lost a write made apart is held until a person settles it**, on
    /// both devices, through snapshots of a log past its window, compactions
    /// and the passes after them, and can be kept on either.
    #[tokio::test]
    async fn a_conflict_is_held_through_a_snapshot() {
        let both = WrittenApart::new().await;
        let differs = both.differs(("bravo", &["alpha"])).await;
        assert!(differs.is_empty(), "{differs:#?}");
        for rt in [&both.a, &both.b] {
            WrittenApart::resolve(rt, Some("alpha")).await;
            assert_eq!(WrittenApart::on(rt).await, ("alpha".into(), vec![]));
        }
    }

    /// **It is held on a drive that never had what the snapshots folded away**:
    /// both devices move to an empty one, which gets only what they still have.
    #[tokio::test]
    async fn a_conflict_is_held_on_moving_to_another_drive() {
        let both = WrittenApart::new().await;
        for n in [1, 2, 3] {
            both.tidy(n).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let empty = drive(&dir);
        for rt in [&both.a, &both.b] {
            rt.remove_remote("drive").unwrap();
            reach(rt, &empty, &dir);
        }
        both.pass().await;
        let differs = both.differs(("bravo", &["alpha"])).await;
        assert!(differs.is_empty(), "{differs:#?}");
    }

    /// **A conflict settled on one device is settled on the other**, by the
    /// version that was held being kept, and does not come back.
    #[tokio::test]
    async fn a_conflict_settled_for_what_was_held_is_settled_on_both() {
        let both = WrittenApart::new().await;
        WrittenApart::resolve(&both.a, Some("alpha")).await;
        both.pass().await;
        let differs = both.differs(("alpha", &[])).await;
        assert!(differs.is_empty(), "{differs:#?}");
    }

    /// The same, by the version shown being kept.
    #[tokio::test]
    async fn a_conflict_settled_for_what_is_shown_is_settled_on_both() {
        let both = WrittenApart::new().await;
        WrittenApart::resolve(&both.a, None).await;
        both.pass().await;
        let differs = both.differs(("bravo", &[])).await;
        assert!(differs.is_empty(), "{differs:#?}");
    }

    /// **A choice made while away holds.** The log is folded past it, by the
    /// window or by a purge of another file, and what was folded reclaimed,
    /// before the device that made it reaches the drive: what was released is
    /// listed on neither device, whichever contents were chosen.
    #[tokio::test]
    async fn a_choice_folded_into_a_snapshot_before_it_travels_holds() {
        for purges in [false, true] {
            for (keep, chosen) in [(None, "bravo"), (Some("alpha"), "alpha")] {
                let both = WrittenApart::new().await;
                WrittenApart::resolve(&both.a, keep).await;
                for n in 10..13 {
                    if purges {
                        both.a.write_file("/other.md", b"other").await.unwrap();
                        both.a.purge_file("/other.md").await.unwrap();
                        both.a.get_remote("local").unwrap().compact().await.unwrap();
                    } else {
                        both.tidy(n).await;
                    }
                }
                both.pass().await;
                let differs = both.differs((chosen, &[])).await;
                assert!(differs.is_empty(), "by a purge {purges}, chosen {chosen}: {differs:#?}");
            }
        }
    }

    /// **A choice does not outlive the file.** A conflict is settled on one
    /// device, and the file deleted on the other once it has seen that: the
    /// file stays deleted on both and nothing is held, whichever contents
    /// were chosen, and at a path that was deleted and put back before.
    #[tokio::test]
    async fn a_file_deleted_after_its_conflict_was_settled_stays_deleted() {
        for put_back in [false, true] {
            for keep in [None, Some("alpha")] {
                let both = WrittenApart::after(put_back).await;
                WrittenApart::resolve(&both.a, keep).await;
                both.pass().await;
                both.b.delete_file("/n.md").await.unwrap();
                both.pass().await;
                let differs = both.differs(("nothing", &[])).await;
                assert!(differs.is_empty(), "put back {put_back}, keeping {keep:?}: {differs:#?}");
            }
        }
    }

    /// A person's store whose reconcile fails, and which is otherwise the store.
    struct ReconcilesNothing(Arc<dyn SyncableStore>);

    #[async_trait::async_trait]
    impl kotton_sys::store::ObjectStorage for ReconcilesNothing {
        async fn get(&self, key: &Path) -> ObjectStorageResult<bytes::Bytes> {
            self.0.get(key).await
        }
        async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
            self.0.put(key, data).await
        }
        async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
            self.0.delete(key).await
        }
        async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.0.list(prefix).await
        }
        async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
            self.0.metadata(key).await
        }
        fn backend_name(&self) -> &str {
            self.0.backend_name()
        }
    }

    #[async_trait::async_trait]
    impl kotton_sys::store::SealedObjectAccess for ReconcilesNothing {
        async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<bytes::Bytes> {
            self.0.get_sealed(key).await
        }
        async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
            self.0.put_sealed(key, blob).await
        }
        async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.0.list_sealed(prefix).await
        }
        async fn packs_named(&self) -> ObjectStorageResult<Option<BTreeSet<StorageKey>>> {
            self.0.packs_named().await
        }
        async fn remove_owed(&self) -> ObjectStorageResult<usize> {
            self.0.remove_owed().await
        }
        async fn reconcile(&self) -> ObjectStorageResult<Option<kotton_sys::store::ReconcileSummary>> {
            Err(ObjectStorageError::BackendError("the reconcile failed".into()))
        }
    }

    /// **A pass whose reconcile failed removes nothing.** What is owed removal
    /// stays owed, this device's generations and packs are as they were, and
    /// the next pass whose reconcile runs removes it.
    #[tokio::test]
    async fn a_pass_whose_reconcile_failed_removes_nothing() {
        let (dir_a, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let a = device(&dir_a, "did:key:zA");
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        a.write_file("/photos/a.jpg", &noise(300_000, 11)).await.unwrap();
        a.delete_file("/photos/a.jpg").await.unwrap();
        let ids: Vec<String> = a.deleted_files().await.unwrap().into_iter().map(|f| f.id).collect();
        a.delete_now(&ids).await.unwrap();
        let local = a.get_remote("local").unwrap();
        let config = RemoteConfig {
            backend: RemoteBackend::Local { path: dir_a.path().join("unused") },
            cache_dir: None,
            key_format: KeyFormat::Blinded,
        };
        a.add_remote("failing".into(), Arc::new(ReconcilesNothing(Arc::clone(&local))), config).unwrap();
        let shelf = || async {
            let mut keys = BTreeSet::new();
            for prefix in [crate::packed::PACK_PREFIX, crate::provider::superblock::SUPERBLOCK_PREFIX] {
                keys.extend(local.list_sealed(Path::new(prefix)).await.unwrap().into_iter().map(|m| m.key));
            }
            keys
        };

        let before = shelf().await;
        assert!(before.iter().any(|k| crate::packed::is_content_pack(k)));
        a.sync_mount("failing", "drive", None, Outbound::PacksOnly).await.unwrap();
        assert_eq!(shelf().await, before, "a pass that did not reconcile removed something");

        a.sync_mount("local", "drive", None, Outbound::PacksOnly).await.unwrap();
        let after = shelf().await;
        assert!(!after.iter().any(|k| crate::packed::is_content_pack(k)), "what was owed no longer was: {after:?}");
    }

    /// **Nothing a setting says withholds the index** (kotton #171's rule: a
    /// device fetches a drive's index before it consults any setting or
    /// claim). A device whose settings keep nothing whole — not even the
    /// daemon's own objects — with no room at all still pulls every index
    /// pack the drive holds, the ones that carry the record segments and so
    /// every whole-keeper claim, and knows every file; it fetches no content
    /// pack. The first step of a pass reads only whether there is a `Keep`,
    /// never what it says.
    #[tokio::test]
    async fn nothing_a_setting_says_withholds_the_index() {
        let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);
        a.write_file("/photos/a.jpg", &noise(64 * 1024, 2)).await.unwrap();
        pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        a.write_file("/notes/b.md", b"a note").await.unwrap();
        pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();

        let nothing = Keep { whole: Box::new(|_: &str| None), budget: Some(0), lets_go: false };
        let (_, report) = b
            .sync_mount_keeping("local", "drive", Some(SyncDirection::Pull), Outbound::PacksOnly, Some(&nothing))
            .await
            .unwrap();
        assert_eq!(report.expect("a keeping pass reports").fetched, 0);
        let packs = |rt: Arc<dyn SyncableStore>| async move {
            rt.list_sealed(Path::new(crate::packed::PACK_PREFIX)).await.unwrap().into_iter().map(|m| m.key).collect::<BTreeSet<String>>()
        };
        let (on_drive, on_b) = (packs(Arc::clone(&the_drive)).await, packs(b.get_remote("local").unwrap()).await);
        let index: BTreeSet<&String> = on_drive.iter().filter(|k| !crate::packed::is_content_pack(k)).collect();
        assert!(!index.is_empty(), "the drive holds no index pack: {on_drive:?}");
        for key in &index {
            assert!(on_b.contains(*key), "an index pack was withheld by what the settings say: {key}");
        }
        assert!(on_b.iter().all(|k| !crate::packed::is_content_pack(k)), "a content pack was kept that nothing keeps: {on_b:?}");
        for (dir, name) in [("/photos", "a.jpg"), ("/notes", "b.md")] {
            let listed = b.list_files(dir).await.unwrap();
            assert!(format!("{listed:?}").contains(name), "the index does not name {dir}/{name}: {listed:?}");
        }
    }

    /// **A pass keeps what the pins keep whole and the index of the rest;
    /// the rest is fetched when it is opened; and the room is held.** A
    /// writes a photo and a note in two passes, and pushes both to the drive.
    /// B, keeping `/photos` whole, pulls the index and the photo's content
    /// pack and not the note's; it lists the note, cannot read it offline,
    /// and reads it once a source is lent — fetched on open, and kept. Then a
    /// budget with room for the index alone: the note's pack, which no pin
    /// keeps, is let go, and the photo's pack, which a pin keeps, is not
    /// fetched again by a fresh device, which names the setting that keeps
    /// less.
    #[tokio::test]
    async fn a_pass_keeps_what_the_pins_keep_whole_and_fetches_the_rest_on_open() {
        let (dir_a, dir_b, dir_c, dir_drive) =
            (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);

        let photo = noise(64 * 1024, 1);
        a.write_file("/photos/a.jpg", &photo).await.unwrap();
        pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        a.write_file("/notes/b.md", b"a note").await.unwrap();
        pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();

        let (_, report) = b
            .sync_mount_keeping("local", "drive", Some(SyncDirection::Pull), Outbound::PacksOnly, Some(&photos_whole(None)))
            .await
            .unwrap();
        let report = report.expect("a keeping pass reports");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert!(report.short.is_empty(), "{report:?}");
        assert!(b.kept_here("local", "/photos/a.jpg").await.unwrap(), "the photo was not kept");
        assert!(!b.kept_here("local", "/notes/b.md").await.unwrap(), "the note was kept, which nothing pins");
        assert!(!b.all_kept_here("local").await.unwrap(), "the note is not here, and all was said to be");
        assert_eq!(b.read_file("/photos/a.jpg").await.unwrap(), photo);
        let listed = b.list_files("/notes").await.unwrap();
        assert!(format!("{listed:?}").contains("b.md"), "the index does not name the note: {listed:?}");
        assert!(b.read_file("/notes/b.md").await.is_err(), "the note read with no drive to fetch it from");

        b.lend_pack_source(Arc::new(FromDrive(Arc::clone(&the_drive))));
        assert_eq!(b.read_file("/notes/b.md").await.unwrap(), b"a note", "fetched on open");
        assert!(b.kept_here("local", "/notes/b.md").await.unwrap(), "what was opened is kept");
        assert!(b.all_kept_here("local").await.unwrap(), "each was kept or opened");

        // Room for all B holds but the note's pack, which no pin keeps: it goes.
        let held = |rt: &UserStore| {
            let local = rt.get_remote("local").unwrap();
            async move { local.list_sealed(Path::new(crate::packed::PACK_PREFIX)).await.unwrap().iter().map(|m| m.size).sum::<u64>() }
        };
        let room = held(&b).await - crate::pack::PACK_SIZE as u64;
        let (_, kept) = b
            .sync_mount_keeping("local", "drive", Some(SyncDirection::Pull), Outbound::PacksOnly, Some(&photos_whole(Some(room))))
            .await
            .unwrap();
        let kept = kept.unwrap();
        assert_eq!((kept.evicted, kept.held), (1, room), "{kept:?}");
        assert!(!b.kept_here("local", "/notes/b.md").await.unwrap());
        assert!(b.kept_here("local", "/photos/a.jpg").await.unwrap(), "a pinned pack was let go");
        assert_eq!(b.read_file("/notes/b.md").await.unwrap(), b"a note", "fetched again");

        // A fresh device with room for the index alone: short, and it says
        // which setting keeps less.
        let c = device(&dir_c, "did:key:zC");
        reach(&c, &the_drive, &dir_drive);
        let index_only: u64 = the_drive
            .list_sealed(Path::new(crate::packed::PACK_PREFIX))
            .await
            .unwrap()
            .iter()
            .filter(|m| !crate::packed::is_content_pack(&m.key))
            .map(|m| m.size)
            .sum();
        assert!(index_only < crate::pack::PACK_SIZE as u64, "an index pack was sealed at the full size: {index_only}");
        let (_, short) = c
            .sync_mount_keeping("local", "drive", Some(SyncDirection::Pull), Outbound::PacksOnly, Some(&photos_whole(Some(index_only))))
            .await
            .unwrap();
        let short = short.unwrap();
        assert_eq!(short.fetched, 0, "{short:?}");
        assert_eq!(short.short, ["personal:/photos"], "{short:?}");
        assert_eq!(short.wanted, crate::pack::PACK_SIZE as u64);
        assert!(!c.kept_here("local", "/photos/a.jpg").await.unwrap());
    }

    /// **A pass with room for nothing lets go of no content pack that its host did not list and was
    /// not sent in that pass**, and the file in it reads with the host away: one packed and not sent, as
    /// what a move brought in is until its first pass, and one not packed yet. Once a pass has put the
    /// pack at the host, the same room lets it go.
    #[tokio::test]
    async fn a_pass_lets_go_of_no_pack_its_host_does_not_hold() {
        let (dir, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let rt = device(&dir, "did:key:zA");
        let the_drive = drive(&dir_drive);
        reach(&rt, &the_drive, &dir_drive);
        let moved = noise(64 * 1024, 11);
        rt.write_file("/moved/a.bin", &moved).await.unwrap();
        pack_mount(&*rt.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        rt.write_file("/moved/loose.md", b"not packed yet").await.unwrap();
        let on_the_host = || async {
            let packs = the_drive.list_sealed(Path::new(crate::packed::PACK_PREFIX)).await.unwrap();
            packs.iter().filter(|m| crate::packed::is_content_pack(&m.key)).count()
        };

        let nothing = photos_whole(Some(0));
        let pass = |direction| rt.sync_mount_keeping("local", "drive", direction, Outbound::PacksOnly, Some(&nothing));
        let kept = pass(Some(SyncDirection::Pull)).await.unwrap().1.unwrap();
        assert!(kept.held > 0 && on_the_host().await == 0, "the premise: over its room, and its host holds none of it");
        assert_eq!((kept.evicted, kept.kept_back), (0, KeptBack { not_at_host: 1, not_shown: 0 }), "{kept:?}");
        // No source is lent, so nothing is read from the host.
        assert_eq!(rt.read_file("/moved/a.bin").await.unwrap(), moved);

        let sent = pass(None).await.unwrap().1.unwrap();
        assert_eq!((sent.evicted, on_the_host().await), (1, 1), "the host holds the pack, and it was not let go: {sent:?}");
        assert!(rt.read_file("/moved/a.bin").await.is_err());
        assert_eq!(rt.read_file("/moved/loose.md").await.unwrap(), b"not packed yet");
    }

    /// **A pass that lets go of what nothing here keeps leaves no such pack its host holds, and
    /// keeps what is kept whatever the room**: the photo, by its pin, is fetched, and the note,
    /// read here before, goes. A note this device wrote and has not sent stays until the pass that
    /// sends it, and goes in it.
    #[tokio::test]
    async fn with_nothing_whole_every_content_pack_the_host_holds_goes() {
        let (dir_a, dir_b, dir_drive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (device(&dir_a, "did:key:zA"), device(&dir_b, "did:key:zB"));
        let the_drive = drive(&dir_drive);
        reach(&a, &the_drive, &dir_drive);
        reach(&b, &the_drive, &dir_drive);
        for path in ["/photos/a.jpg", "/notes/b.md"] {
            a.write_file(path, path.as_bytes()).await.unwrap();
            pack_mount(&*a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        }
        a.sync_mount("local", "drive", Some(SyncDirection::Push), Outbound::PacksOnly).await.unwrap();
        b.lend_pack_source(Arc::new(FromDrive(Arc::clone(&the_drive))));

        let keep = Keep { lets_go: true, ..photos_whole(None) };
        let pass = |direction| b.sync_mount_keeping("local", "drive", direction, Outbound::PacksOnly, Some(&keep));
        let first = pass(Some(SyncDirection::Pull)).await.unwrap().1.unwrap();
        assert_eq!((first.fetched, first.evicted, first.short.len()), (1, 0, 0), "{first:?}");
        assert_eq!(b.read_file("/notes/b.md").await.unwrap(), b"/notes/b.md");
        b.write_file("/notes/c.md", b"written here").await.unwrap();
        pack_mount(&*b.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
        let here = |path| b.kept_here("local", path);
        assert!(here("/notes/b.md").await.unwrap(), "the premise: what was read is here");

        let read = pass(Some(SyncDirection::Pull)).await.unwrap().1.unwrap();
        assert_eq!((read.evicted, read.short.len()), (1, 0), "{read:?}");
        assert_eq!(read.kept_back, KeptBack { not_at_host: 1, not_shown: 0 }, "the note not sent is not at the host: {read:?}");
        assert!(!here("/notes/b.md").await.unwrap());
        assert!(here("/notes/c.md").await.unwrap(), "what the host does not hold was let go");
        let sent = pass(None).await.unwrap().1.unwrap();
        assert_eq!((sent.evicted, sent.kept_back), (1, KeptBack::default()), "{sent:?}");
        assert!(!here("/notes/c.md").await.unwrap() && here("/photos/a.jpg").await.unwrap());
        assert_eq!(b.read_file("/notes/c.md").await.unwrap(), b"written here", "the host holds what was let go");
    }

    impl Listing {
        /// A writes each of `paths` in a content pack of its own.
        async fn a_packs(&self, paths: &[&str]) {
            for path in paths {
                self.a.write_file(path, path.as_bytes()).await.unwrap();
                pack_mount(&*self.a.get_remote("local").unwrap(), "local").await.unwrap().unwrap();
            }
        }

        /// The drive answers the first range of the next pass as `first` says.
        async fn pass(&self, rt: &UserStore, keep: &Keep, first: Option<Answer>) -> KeepReport {
            *self.drive.first.lock().unwrap() = first;
            self.drive.ranges.lock().unwrap().clear();
            rt.sync_mount_keeping("local", "drive", None, Outbound::PacksOnly, Some(keep)).await.unwrap().1.unwrap()
        }

        fn asked(&self) -> usize {
            self.drive.ranges.lock().unwrap().len()
        }
    }

    fn not_shown(packs: u32) -> KeptBack {
        KeptBack { not_at_host: 0, not_shown: packs }
    }

    const NOTES: [&str; 2] = ["/notes/a.md", "/notes/b.md"];

    fn lets_go() -> Keep {
        Keep { lets_go: true, ..photos_whole(None) }
    }

    /// Which of [`NOTES`] A holds here.
    async fn a_holds(there: &Listing) -> usize {
        let mut held = 0;
        for path in NOTES {
            held += there.a.kept_here("local", path).await.unwrap() as usize;
        }
        held
    }

    /// A packs two notes and sends both in one pass that lets go, in which the drive answers for
    /// the first of them as `first` says and for the other as it is. A holds the first still and
    /// not the other, and lets the first go in the next pass, which the drive answers as it is.
    async fn keeps_the_one_not_shown(first: Answer) {
        let there = Listing::new().await;
        there.a_packs(&NOTES).await;
        let kept = there.pass(&there.a, &lets_go(), Some(first)).await;
        assert_eq!((kept.kept_back, kept.evicted, there.asked()), (not_shown(1), 1, 2), "{first:?}: {kept:?}");
        assert_eq!(a_holds(&there).await, 1, "{first:?}");
        let next = there.pass(&there.a, &lets_go(), None).await;
        assert_eq!((next.kept_back, next.evicted, there.asked()), (KeptBack::default(), 1, 1), "{first:?}: {next:?}");
        assert_eq!(a_holds(&there).await, 0, "{first:?}");
    }

    /// **A pack its host lists and does not hold stays**, and the pass goes on to the next.
    #[tokio::test]
    async fn a_pack_the_host_lists_and_does_not_hold_stays() {
        keeps_the_one_not_shown(Answer::NotFound).await;
    }

    /// **A pack its host holds short stays**, though the bytes asked for are the right ones.
    #[tokio::test]
    async fn a_pack_the_host_holds_short_stays() {
        keeps_the_one_not_shown(Answer::Short).await;
    }

    /// **A pack whose bytes at the host are others stays**, though its size is right.
    #[tokio::test]
    async fn a_pack_the_host_holds_with_other_bytes_stays() {
        keeps_the_one_not_shown(Answer::OtherBytes).await;
    }

    /// **A pack its host answers an error for stays.**
    #[tokio::test]
    async fn a_pack_the_host_answers_an_error_for_stays() {
        keeps_the_one_not_shown(Answer::Error).await;
    }

    /// **A host that gives no answer in time keeps no pass waiting**: it is asked once, every pack
    /// stays, and the pass ends well.
    #[tokio::test]
    async fn a_host_that_answers_nothing_is_asked_once_and_every_pack_stays() {
        let there = Listing::new().await;
        there.a_packs(&NOTES).await;
        let kept = there.pass(&there.a, &lets_go(), Some(Answer::Nothing)).await;
        assert_eq!((kept.kept_back, kept.evicted, there.asked()), (not_shown(2), 0, 1), "{kept:?}");
        assert_eq!(a_holds(&there).await, 2);
    }

    /// **Every pack goes after one request each**, those sent in the same pass included: 64 KiB,
    /// inside the pack, and the pass asks for no pack whole.
    #[tokio::test]
    async fn every_pack_goes_after_one_request_each() {
        let there = Listing::new().await;
        there.a_packs(&NOTES).await;
        let kept = there.pass(&there.a, &lets_go(), None).await;
        assert_eq!((kept.kept_back, kept.evicted), (KeptBack::default(), 2), "{kept:?}");
        assert_eq!(a_holds(&there).await, 0);
        let ranges = there.drive.ranges.lock().unwrap().clone();
        let packs: BTreeSet<&String> = ranges.iter().map(|(key, ..)| key).collect();
        assert_eq!((ranges.len(), packs.len()), (2, 2), "{ranges:?}");
        for (key, offset, length) in &ranges {
            assert!(*length == 64 * 1024 && offset + length <= crate::pack::PACK_SIZE as u64, "{ranges:?}");
            assert!(!there.drive.keys.lock().unwrap().contains(key), "{key} was read whole");
        }
    }

    /// **A pack listed at another size is not held for letting go**: it stays, and the host is not
    /// asked for it.
    #[tokio::test]
    async fn a_pack_listed_at_another_size_stays_and_is_not_asked_for() {
        let there = Listing::new().await;
        there.a_packs(&NOTES[..1]).await;
        assert_eq!(there.pass(&there.a, &photos_whole(None), None).await.evicted, 0);
        let packs = std::fs::read_dir(there._dirs[2].path().join(crate::packed::PACK_PREFIX)).unwrap();
        let content = packs.map(|e| e.unwrap().path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("c-"));
        let file = std::fs::File::options().write(true).open(content.expect("the premise: the host holds it")).unwrap();
        file.set_len(crate::pack::PACK_SIZE as u64 - 1).unwrap();
        let kept = there.pass(&there.a, &lets_go(), None).await;
        assert_eq!((kept.kept_back, kept.evicted, there.asked()), (not_shown(1), 0, 0), "{kept:?}");
        assert!(there.a.kept_here("local", NOTES[0]).await.unwrap());
    }

    /// **Room taken by a pack kept back is not a pin's**: with room for the index and one pack, a
    /// pinned photo beside a note kept back names no setting, whether the photo is here or found
    /// no room. With no room for the photo itself its setting is named.
    #[tokio::test]
    async fn the_room_a_pack_kept_back_takes_is_no_pins() {
        let there = Listing::new().await;
        there.a_packs(&["/photos/a.jpg", NOTES[0], NOTES[1]]).await;
        let pack = crate::pack::PACK_SIZE as u64;
        let index = there.pass(&there.a, &photos_whole(None), None).await.held - 3 * pack;
        let room = photos_whole(Some(index + pack));

        let here = there.pass(&there.a, &room, Some(Answer::NotFound)).await;
        assert_eq!((here.kept_back, here.evicted, here.held), (not_shown(1), 1, index + 2 * pack), "{here:?}");
        assert!(here.short.is_empty(), "{here:?}");
        let none = there.pass(&there.a, &photos_whole(Some(index)), Some(Answer::NotFound)).await;
        assert_eq!((none.kept_back, &none.short[..]), (not_shown(1), &["personal:/photos".to_string()][..]), "{none:?}");

        // B holds both notes, by a read of each, and not the photo.
        there.pass(&there.b, &Keep { whole: Box::new(|_: &str| None), budget: None, lets_go: false }, None).await;
        there.b.lend_pack_source(Arc::new(FromDrive(Arc::clone(&there.drive.drive))));
        for path in NOTES {
            there.b.read_file(path).await.unwrap();
        }
        let away = there.pass(&there.b, &room, Some(Answer::NotFound)).await;
        assert_eq!((away.kept_back, away.evicted, away.fetched), (not_shown(1), 1, 0), "{away:?}");
        assert!(away.short.is_empty(), "{away:?}");
    }
}
