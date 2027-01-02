// SPDX-License-Identifier: AGPL-3.0-or-later
//! Background sync engine: **a device replicates to its person's drives, and
//! to nothing else.**
//!
//! A drive is a tenancy on a vault: where a person's things live. A device
//! keeps the folders its person chose current with the drive — it sends its
//! changes there and takes the drive's changes from there — and no device is a
//! target of another. That is the storage model the protocol decided ("a
//! drive is where things live, and a device keeps what its person chose"), and
//! it is the one path this engine holds: one design to keep, and one place a
//! person's things are. Two of a person's devices reach each other's writes by
//! way of a drive.
//!
//! **What a pass can name.** [`targets`] is the whole of the engine's
//! targeting, and it takes the drive the drive record says this device's tree
//! syncs with — the person's first drive, where it lives, and no other
//! (`kotton_peer::daemon::drives::first`; kotton #124) — and this device's rules for it
//! (`kotton_peer::daemon::drive_rules`) — a rule names a drive and this
//! device's direction for it, never a node. So what the engine can reach is
//! exactly what the drive record holds, and the record is as good as its
//! writers: enrolment, the daemon's `Recover` after the proof (it takes the
//! vault's line), and the membership projection, each of which names a vault;
//! and the join, which records the drives the admitting device handed over,
//! resting on that device's word inside the SAS-confirmed, identity-attested
//! ceremony — the device that holds the identity, which could put a member in
//! the sealed set or introduce the joiner anywhere already
//! (`kotton_peer::daemon::drives`). No other caller's word makes a node a
//! drive: the `PeerAdd { drive: true }` that recorded any key it was given went
//! with #80, and the record refuses a node paired under another posture,
//! whichever writer hands it the row: the join writes no posture over a row
//! this device holds and replaces none under another key (#105), and a row is
//! the person's and the node's DID's, so no writer's label reaches another row,
//! another person's included (#99). So no
//! device of the person's is a target, and every peer a pass reaches holds no
//! data keys: a pass toward one sends packs and nothing loose
//! ([`ensure_packed_for_peer`]).
//!
//! **What left, with the mesh.** Rules that named a paired node (any node,
//! another of the person's devices among them) and a path nothing read; the
//! trigger that could name one node (`SyncTrigger { node_id }`, and the CLI's
//! `sync now --node`), which is now `SyncDrives` and names none; the bare
//! `sync` that pulled from every paired device in turn, which now syncs this
//! device's drives; and, inside a pass, telling the other end what was pushed
//! (`SyncAvailable`, `RecordSyncAvailable`) and pushing record changesets in
//! the clear to a node holding the data keys. A drive answers none of those;
//! records reach it as sealed segments in the packs, as before.
//!
//! **What a pass keeps** (kotton #55). A device keeps what its person chose:
//! its pin settings, its own and kept in this device's database, never in a
//! drive (`kotton_device::users::pins`; kotton #171), resolved in
//! [`sync_mount_with_records`] — which also makes this device's whole-keeper
//! claims, the records it publishes in the drive, say what it keeps, so the
//! pass carries a claim made or withdrawn — the one function
//! both entry points pass through — and held at the store's transfer loop
//! (`kotton_store::runtime::user::sync::Keep`). A pass always takes the index
//! (superblocks and index packs: the history log, the manifests, the record
//! segments) and takes a content pack only for what this device keeps whole,
//! within the budget its mount for the drive records; the rest is fetched when
//! it is read ([`DrivePacks`], lent to every resident store). A pass short of
//! room says so in `status` and names the setting that keeps less. Pins are
//! over the tree a device keeps of the person's first drive, `local`; a made
//! drive has no tree on a device yet (kotton #58). Until #91 closes, the
//! sidecar's change-triggered pass is the asked-for one, so it syncs every
//! drive both ways — and now keeps only what the pins keep, so a device paired
//! later no longer pulls a drive whole on its first change.
//!
//! **What a pass tells first** (kottonllc/kotton#977). Before it syncs
//! anything, each pass, in both paths below, tells each of the person's drives
//! a device's withdrawal still owed to it ([`SyncEngine::tell_owed`]), so a
//! drive asleep at `device revoke` is told by the next pass after it wakes,
//! and by each after that until it takes it. The background pass does so
//! first of all, whatever its rules say; it dials only a drive owed one. An
//! asked-for pass does so first in its worker, after the vaults' listings
//! are read and the answer is given, and before any drive is synced.
//!
//! ## Two execution paths
//!
//! 1. **Background loop** — started by [`SyncEngine::spawn_background`].
//!    Syncs the drives whose rule says `watch`, on a 5-minute timer or whenever
//!    [`SyncEngine::wake_background`] is called (e.g. from the VFS watcher).
//!    Passes are untracked (fire-and-forget).
//!
//! 2. **Asked for** — the `SyncDrives` / `SyncAwait` dispatch arms. Syncs
//!    every drive this device has, each in the direction its rule chooses and
//!    both ways where it has none. Creates a tracked `JobId` and answers; its
//!    worker first tells each withdrawal still owed, then syncs. Callers block
//!    via `await_job` until the pass, telling included, finishes, fails, or
//!    times out.
//!
//! In both paths a running-set prevents two concurrent passes for the same
//! drive (the vault's key and the tenancy). One asked for while another runs goes once that one has
//! ended, and with it every other asked for meanwhile ([`SyncEngine::its_turn`]): what was there
//! when a pass was asked for is synced when it ends, whoever had one running.
//!
//! **One drive, wherever it lives** (RFC 0002, *A drive is where things live
//! and a device keeps what its person chose*; kotton #124). This device's tree
//! syncs with `personal` and with nothing else: the made tree its vaults list
//! sealed with the first drive's id, made at the first vault the person
//! enrolled and carried by `drive move` like any drive. A vault enrolled later
//! is a place for drives and receives no copy of the tree. So that every
//! device follows a move of it, a pass first reads every vault's listing
//! ([`SyncEngine::follow_every_vault`]), and of its drives only the listing, and then takes
//! the drive the record says those listings name
//! (`kotton_peer::daemon::drives::first`). A vault that does not answer leaves
//! its record as it was, so a pass never falls back to a tree the drive was
//! moved away from; with no listing naming `personal`, a pass syncs nothing
//! and guesses no vault, and with two it keeps the one this device synced with
//! before ([`sync_drive_with_outcome`] marks it), or syncs neither; `status`
//! says which (`kotton_device::users::pins`).
//!
//! **A pass that did not read every listing does not say it followed.** A copy
//! recorded at a vault whose listing this pass did not read is not synced: the
//! drive may have moved away from it. And where some vault's listing was not
//! read and no copy of `personal` is recorded, the drive may live at that
//! vault. Either way the pass has not learned where the drive lives, so it
//! syncs nothing and its job ends Failed with [`NotFollowed::said`], which
//! names no vault, rather than Complete with nothing synced ([`Chosen`]).
//!
//! **Nor does a pass that read no listing.** Residency and the drive record are
//! kept apart: the record is this device's, and a person whose store this
//! device has not opened can have vaults on it. A pass for them reads none of
//! those vaults' listings, and neither does a pass whose drive record does not
//! read. Neither has learned where `personal` lives, so each syncs nothing and
//! ends Failed, saying which of the two it was ([`Followed::NotRead`]). A
//! person with no vaults on record has no listing to read: their pass ends
//! Complete with no drive synced, as before.
//!
//! # Tier note
//! This module lives in `06_daemon` for the `device_sync` sprint. The sync
//! logic belongs in `05_runtime`; migration is tracked in
//! `IDEA-tier-discipline`.

use kotton_peer::daemon::drive_rules::DriveRule;
use kotton_peer::daemon::drives::Drive;
use kotton_common::LOCAL_MOUNT;
use kotton_device::users::{added, pins};
use kotton_wire::ipc::{FIRST_DRIVE_ID, FIRST_DRIVE_NAME};
use kotton_wire::ipc::{SyncDirection, SyncOutcome, VfsChangeKind};
use kotton_wire::remote::{RemoteBackend, RemoteConfig};
use kotton_store::runtime::user::sync::Outbound;
use kotton_device::DeviceRuntime;
use notify::{EventKind, RecursiveMode, Watcher};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::{Duration, interval};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Public VFS change frame type (used by VfsWatch subscribers)
// ---------------------------------------------------------------------------

/// A single VFS change event broadcast from `spawn_fs_watcher` to active
/// `VfsWatch` IPC subscribers (RFC-0017).
///
/// Fields: `(path, kind, timestamp_secs)`
pub type VfsChangeFrame = (String, VfsChangeKind, u64);

// ---------------------------------------------------------------------------
// Polling interval
// ---------------------------------------------------------------------------

/// Polling interval for the background sync loop (5 minutes per RFC-0008).
const POLL_INTERVAL_SECS: u64 = 300;

/// A mount is maintained at least this often while the daemon runs. Time rather
/// than a segment count: RFC-0047 made the same call for object snapshots, and a
/// count heuristic drifts the moment two subsystems append at different rates.
pub const MAINTENANCE_INTERVAL_SECS: u64 = 3600;
/// No sync for this long means the machine is quiet enough for the expensive
/// half (compaction). The floor below keeps that from running constantly.
const IDLE_AFTER_SECS: u64 = 120;
/// Even when idle, do not maintain more often than this.
const MAINTENANCE_FLOOR_SECS: u64 = 300;
/// How soon the loop tries again while a hand-over is still waiting to enter the
/// log — because the mount was held by another writer, or because the wake that
/// announced it arrived while a pass was running and was not stored
/// (`wake_background` keeps no permit; RFC-0071's defect list names it).
const HAND_OVER_RETRY_MILLIS: u64 = 1_000;
/// Retention window handed to the snapshot: history newer than this survives
/// intact. Mirrors the store's own default (RFC-0047's 24h full-granularity
/// window) rather than reaching into that crate's provider module for it.
const MAINTENANCE_KEEP_FULL_SECS: u64 = 24 * 60 * 60;

/// Default semaphore size: at most 4 concurrent target pairs.
const DEFAULT_MAX_PARALLEL: usize = 4;

// ---------------------------------------------------------------------------
// Job state
// ---------------------------------------------------------------------------

type SyncTarget = (String, String); // (user_id, "<vault key hex>/<tenancy>")

/// A drive's tree at its storage, and what is listed in it, as one number.
type Listed = (String, u64);

/// What a pass saw of a drive.
struct Saw {
    /// What it read there ([`SyncResult::read`](kotton_wire::remote::SyncResult::read)).
    read: Listed,
    /// What it left there, its own push with it.
    left: Listed,
    /// Whether it brought an object this device did not hold.
    brought_new: bool,
}

/// Whether a pass found something changed: it brought an object this device did not hold, or it
/// read another listing than this device's last pass there `left`.
fn found_something(left: Option<&Listed>, saw: &Saw) -> bool {
    saw.brought_new || left.is_some_and(|left| *left != saw.read)
}

/// Observed state of a tracked sync job.
#[derive(Debug, Clone)]
pub enum JobState {
    Queued,
    Running,
    Complete(SyncOutcome),
    Failed(String),
}

struct JobEntry {
    tx: watch::Sender<JobState>,
    created_at: Instant,
}

/// Result returned by [`SyncEngine::await_job`].
pub enum AwaitResult {
    Complete(SyncOutcome),
    Failed(String),
    /// The job id was not found (already evicted or never created).
    NotFound,
    /// The timeout elapsed before the job completed.
    Timeout,
}

/// `user_id`'s live store, or an error naming why not.
///
/// Was `handlers::active_user`, which took the daemon's `UserRegistry` directly.
/// Only this file ever called it, so it travels with the engine rather than
/// staying behind as the one daemon type the engine still had to name. The
/// resolution is the same; the parameter is the seam.
fn active_user(
    resources: &dyn crate::SyncHost,
    user_id: &str,
) -> anyhow::Result<Arc<kotton_store::runtime::user::UserStore>> {
    resources
        .user_store(user_id)
        .ok_or_else(|| anyhow::anyhow!("user '{user_id}' is not active"))
}

// ---------------------------------------------------------------------------
// SyncEngine
// ---------------------------------------------------------------------------

/// The one thing a peer's notice may do to this engine: wake its background
/// loop. A handle on the loop's [`Notify`] and nothing else — no pass, no
/// store, no host — so a caller holding it can ask for a pass to run sooner
/// and cannot reach what a pass reaches (kotton #222: the peer path held the
/// whole engine, and with it the host's record stores, to call one method).
#[derive(Clone)]
pub struct SyncWake(Arc<Notify>);

impl SyncWake {
    /// Wake the background loop, as [`SyncEngine::wake_background`] does.
    pub fn wake(&self) {
        self.0.notify_waiters();
    }

    /// Wake the background loop, or, when it is in a pass and so waits on nothing, keep the
    /// wake for the end of that pass: the loop's next wait ([`SyncEngine::next_turn`]) then
    /// returns at once. Any number of these during one pass keep one wake, so they are
    /// followed by exactly one more pass.
    ///
    /// What a record write calls (kotton #450). [`Self::wake`] keeps nothing
    /// (`notify_waiters`), so a write landing while a pass ran used to wake nobody and wait
    /// for the periodic tick; until then the sync sidecar's pass on every change to
    /// `records.db` hid that, and the filesystem watcher no longer tells a subscriber of that
    /// file ([`spawn_fs_watcher`]). The pass's own writes call nothing: it writes through a
    /// store with no signal ([`records_for_a_pass`]), so this cannot re-arm the loop forever.
    pub fn wake_pending(&self) {
        self.0.notify_one();
    }
}

/// What ended the background loop's wait between passes ([`SyncEngine::next_turn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// The periodic tick: a pass runs.
    Tick,
    /// A wake, kept or not: a pass runs.
    Woken,
    /// A hand-over still waits to enter a log: it is packed again, and no pass runs.
    HandOverRetry,
}

/// Central sync scheduler.  Wrap in `Arc` and share across the daemon.
pub struct SyncEngine {
    db: Arc<SqlitePool>,
    runtime: Arc<DeviceRuntime>,
    /// The host's live per-user resources. A field rather than a parameter on
    /// each method, for the same reason `runtime` is one: the engine outlives any
    /// single call and every pass needs it (RFC-0080 step 6).
    ///
    /// A trait rather than the daemon's three locator types, so nothing in this
    /// file names something that exists only in a binary crate.
    resources: Arc<dyn crate::SyncHost>,
    semaphore: Arc<Semaphore>,
    jobs: Arc<Mutex<HashMap<String, JobEntry>>>,
    /// Currently-running (user_id, node_id) pairs — prevents double-dispatch.
    running: Arc<Mutex<HashSet<SyncTarget>>>,
    /// How many passes of each drive have left [`Self::running`], said as each does.
    passes_ended: watch::Sender<HashMap<SyncTarget, u64>>,
    /// What the last pass of each drive left there, and how many passes of it found something
    /// ([`found_something`]). In this process alone.
    seen: Arc<Mutex<HashMap<SyncTarget, (Listed, u64)>>>,
    /// Wakes the background loop (from non-async contexts such as the VFS watcher).
    notify: Arc<Notify>,
    /// When each user's mount was last maintained (monotonic, for the due test).
    last_maintenance: Arc<Mutex<HashMap<String, Instant>>>,
    /// The same event in wall-clock seconds, for reporting it to a human.
    last_maintenance_secs: Arc<Mutex<HashMap<String, i64>>>,
    /// When any sync last ran, for the idle signal.
    last_activity: Arc<Mutex<Instant>>,
    /// The people with a hand-over written into their tree and not yet in its
    /// log (RFC-0090, *A device of your own*): maintenance packs their mount on
    /// the next loop whatever its clock says, under the same lock as ever. Set by
    /// [`Self::hand_over_landed`], cleared when the pack starts — so a write that
    /// lands during that pack sets it again and is taken by the next one.
    hand_overs: Arc<Mutex<HashSet<String>>>,
    /// The people in whose tree the bytes of a deleted file may be owed
    /// removal: taken by the next loop as a hand-over is, and set by
    /// [`Self::removal_owed`].
    removals: Arc<Mutex<HashSet<String>>>,
    /// Unix seconds of the last pass that actually ran, per user.
    ///
    /// `SyncStatus` reported a hardcoded "never" before this, so the CLI said a
    /// sync had never happened no matter what the engine had been doing — the
    /// product misreporting itself, which RFC-0071's defect list names.
    last_sync_at: Arc<RwLock<HashMap<String, i64>>>,
}

impl SyncEngine {
    /// Create a new engine wrapping `db` and `runtime`.
    pub fn new(
        db: Arc<SqlitePool>,
        runtime: Arc<DeviceRuntime>,
        resources: Arc<dyn crate::SyncHost>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            runtime,
            resources,
            semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_PARALLEL)),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            running: Arc::new(Mutex::new(HashSet::new())),
            passes_ended: Default::default(),
            seen: Default::default(),
            notify: Arc::new(Notify::new()),
            last_sync_at: Arc::new(RwLock::new(HashMap::new())),
            last_maintenance: Arc::new(Mutex::new(HashMap::new())),
            last_maintenance_secs: Arc::new(Mutex::new(HashMap::new())),
            last_activity: Arc::new(Mutex::new(Instant::now())),
            hand_overs: Arc::new(Mutex::new(HashSet::new())),
            removals: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    /// The per-user pool holding `user_id`'s sync rules; `None` (with a log)
    /// when the user's database cannot be opened — a rule that cannot be read
    /// is a pass that does not run, not a crash.
    async fn user_pool(&self, user_id: &str) -> Option<Arc<SqlitePool>> {
        self.resources.agent_db(user_id).await
    }

    /// When this user's last sync pass ran, in unix seconds.
    pub fn last_sync_at(&self, user_id: &str) -> Option<i64> {
        self.last_sync_at.read().unwrap().get(user_id).copied()
    }

    /// When this user's mount was last maintained, in unix seconds.
    ///
    /// Reported rather than acted on: maintenance that runs invisibly is
    /// indistinguishable from maintenance that never runs, and this session has
    /// found six mechanisms that were the second thing while looking like the
    /// first.
    pub fn last_maintenance_at(&self, user_id: &str) -> Option<i64> {
        self.last_maintenance_secs
            .lock()
            .unwrap()
            .get(user_id)
            .copied()
    }

    /// Whether a pass for `user_id` is running, whoever asked for it. A job asked for meanwhile
    /// ends at once and counts nothing of what that pass brings.
    pub fn is_syncing(&self, user_id: &str) -> bool {
        self.running.lock().unwrap().iter().any(|(who, _)| who == user_id)
    }

    /// Record that a pass ran for `user_id`.
    fn mark_synced(&self, user_id: &str) {
        let now = kotton_common::time::now_secs();
        self.last_sync_at
            .write()
            .unwrap()
            .insert(user_id.to_string(), now);
    }

    /// Wake the background loop.  Cheap; safe to call from blocking threads.
    pub fn wake_background(&self) {
        self.notify.notify_waiters();
    }

    /// A handle that wakes the background loop and reaches nothing else
    /// ([`SyncWake`]).
    pub fn waker(&self) -> SyncWake {
        SyncWake(Arc::clone(&self.notify))
    }

    /// A hand-over to a device of `user_id`'s has been written into their tree,
    /// and somebody is waiting to see it in the log.
    ///
    /// The write lands loose; it enters the log only when a packing pass commits
    /// it, and the share sheet says *sent* only then
    /// (`TASK-a-hand-over-is-not-in-the-log-until-the-next-packing-pass`). So the
    /// mount is marked for the next loop and the loop is woken: maintenance then
    /// packs it whatever its clock and the idle floor say, under the mount's lock
    /// like every other writer, and nothing else changes — no pass of its own,
    /// and none outside that lock.
    pub fn hand_over_landed(&self, user_id: &str) {
        self.hand_overs.lock().unwrap().insert(user_id.to_string());
        self.wake_background();
    }

    /// A file was deleted in `user_id`'s tree, and its bytes may be owed
    /// removal from this device: the next loop removes them, whatever the
    /// maintenance clock says and before any drive is dialled, under the
    /// mount's lock as a hand-over is packed.
    pub fn removal_owed(&self, user_id: &str) {
        self.removals.lock().unwrap().insert(user_id.to_string());
        self.wake_background();
    }

    /// [`Self::removal_owed`], as each store the host makes resident is given
    /// it (`kotton_store::runtime::user::UserStore::on_removal_owed`). It holds
    /// no engine: a store outliving its engine tells nobody.
    pub fn removal_signal(self: &Arc<Self>) -> kotton_store::runtime::user::RemovalOwed {
        let engine = Arc::downgrade(self);
        Arc::new(move |user_id| {
            if let Some(engine) = engine.upgrade() {
                engine.removal_owed(user_id);
            }
        })
    }

    /// Whether any hand-over is waiting to enter a log, or a removal to run:
    /// what the loop does not wait for its tick to do.
    fn any_waiting(&self) -> bool {
        !self.hand_overs.lock().unwrap().is_empty() || !self.removals.lock().unwrap().is_empty()
    }

    /// Whether a hand-over of `user_id`'s is waiting to enter their log —
    /// marked by [`Self::hand_over_landed`] and not yet taken by a pack.
    pub fn hand_over_waiting(&self, user_id: &str) -> bool {
        self.hand_overs.lock().unwrap().contains(user_id)
    }

    /// Where the person's stores fetch a pack they do not keep when it is
    /// read ([`DrivePacks`]): lent to each user store the host makes resident.
    pub fn pack_source(&self) -> Arc<dyn kotton_store::fetch::PackSource> {
        Arc::new(DrivePacks::new(Arc::clone(&self.db), Arc::clone(&self.resources)))
    }

    /// The one thing the host's file verbs may tell this engine: that a
    /// hand-over landed. See [`HandOverSignal`].
    pub fn hand_over_signal(self: &Arc<Self>) -> HandOverSignal {
        HandOverSignal(Arc::clone(self))
    }

    /// The drive a pass for `user_id` syncs ([`targets`]): the person's first
    /// drive, where the record says it lives once every vault's listing has
    /// been read ([`Self::follow_every_vault`]), with this device's rules from
    /// the person's own database. A record or a rule that cannot be read is a
    /// pass that syncs nothing, not a crash.
    ///
    /// Where a vault's listing was not read this pass, the drive's location is
    /// not learned (module doc): no copy is chosen, and [`Chosen::not_followed`]
    /// says so. So it is where no listing was read ([`Followed::NotRead`]), and
    /// where the record does not read when the first drive is taken from it.
    async fn drive_targets(&self, user_id: &str, background: bool) -> Chosen {
        let rules = match self.user_pool(user_id).await {
            Some(pool) => kotton_peer::daemon::drive_rules::rules(&pool, user_id).await.unwrap_or_else(|e| {
                tracing::warn!(user_id, error = %e, "sync_engine: failed to load sync rules");
                Vec::new()
            }),
            None => Vec::new(),
        };
        // A background pass with nothing to watch dials nothing.
        if background && !rules.iter().any(|r| r.watch) {
            return Chosen::default();
        }
        let not_learned = |why: NotFollowed| {
            tracing::debug!(user_id, ?why, "sync_engine: where the first drive lives was not learned; no copy of it is synced");
            Chosen { targets: Vec::new(), not_followed: Some(why) }
        };
        let unread = match self.follow_every_vault(user_id).await {
            Followed::Read { unread } => unread,
            Followed::NotRead(why) => return not_learned(why),
        };
        let first = match kotton_peer::daemon::drives::first(&self.db, user_id).await {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(user_id, error = %e, "sync_engine: the drive record does not read");
                return not_learned(NotFollowed::RecordDoesNotRead);
            }
        };
        let learned = match &first {
            Some(drive) => !unread.contains(&drive.vault_key),
            None => unread.is_empty(),
        };
        if !learned {
            return not_learned(NotFollowed::VaultUnread);
        }
        Chosen { targets: targets(first.as_slice(), &rules, background), not_followed: None }
    }

    /// **Every pass tells each of `user_id`'s drives a withdrawal or an introduction still owed to
    /// it, again, before it syncs anything** (kottonllc/kotton#977, #1321;
    /// `kotton_device::users::drive_devices::tell_owed`): a drive that missed one is told by the
    /// next pass, and by each after it until it takes it. Nothing owed dials nothing. What came of
    /// it is logged there and decides nothing about the pass.
    async fn tell_owed(&self, user_id: &str) {
        // The person's set says which computers a host is still introduced to.
        let store = self.resources.user_store(user_id);
        let set = store.as_deref().map(|s| s as &dyn kotton_peer::membership::MemberStore);
        // Boxed: the dial is on the heap, and the pass's future grows by a pointer.
        let told = Box::pin(kotton_device::users::drive_devices::tell_owed(&self.runtime, set, &self.db, user_id)).await;
        if !told.owed.is_empty() && told.holds_identity {
            tracing::info!(user_id, owed = told.owed.len(), "sync_engine: a device change is still owed to a drive; told again at the next pass");
        }
    }

    /// Read what every vault `user_id` keeps drives on lists of their drives
    /// there (`kotton_device::users::drive_verbs::follow`), so a drive another
    /// device moved — the first drive among them — is followed before a pass
    /// chooses where to sync. A vault that does not answer leaves the record as
    /// it was. Answers whether the listings were read ([`Followed`]): with the
    /// keys of the vaults whose listing was not read — not reached within
    /// [`FOLLOW_WITHIN`], or not followed once reached — or, where vaults are on
    /// record and none was asked because this device has not opened the
    /// person's store, or where the record does not read, that none was.
    ///
    /// From each vault followed, this computer also takes the events of the person's key log it
    /// lacks and the sealed recovery copies it can check (`drive_verbs::take_what_gets_back_in`),
    /// at every pass, since words change.
    async fn follow_every_vault(&self, user_id: &str) -> Followed {
        let mut unread = Vec::new();
        let vaults = match kotton_peer::daemon::drives::list(&self.db, user_id).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(user_id, error = %e, "sync_engine: the drive record does not read");
                return Followed::NotRead(NotFollowed::RecordDoesNotRead);
            }
        };
        // No vault on record: no listing to read, and none unread.
        if vaults.is_empty() {
            return Followed::Read { unread };
        }
        let Some(store) = self.resources.user_store(user_id) else {
            return Followed::NotRead(NotFollowed::StoreNotOpen);
        };
        for vault in vaults {
            let reached = tokio::time::timeout(
                FOLLOW_WITHIN,
                self.resources.open_peer_client(vault.node.clone(), user_id, Some(store.as_ref())),
            )
            .await;
            let client = match reached {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    tracing::debug!(user_id, drive = %vault.node.id, error = %e, "sync_engine: a vault was not reached to follow");
                    unread.push(vault.vault_key);
                    continue;
                }
                Err(_) => {
                    tracing::debug!(user_id, drive = %vault.node.id, "sync_engine: a vault did not answer in time to follow");
                    unread.push(vault.vault_key);
                    continue;
                }
            };
            if let Err(e) = kotton_device::users::drive_verbs::follow(&store, &self.db, user_id, &vault.vault_key, &client).await {
                tracing::debug!(user_id, drive = %vault.node.id, error = %e, "sync_engine: the vault's drives were not followed");
                unread.push(vault.vault_key);
                continue;
            }
            // What came of it decides nothing about the pass. Boxed, as `tell_owed`'s dial is.
            let taken = Box::pin(kotton_device::users::drive_verbs::take_what_gets_back_in(&self.runtime, user_id, client)).await;
            if let Err(why) = taken {
                tracing::warn!(user_id, drive = %vault.node.id, why, "sync_engine: what gets the person back in was not taken from the vault");
            }
        }
        Followed::Read { unread }
    }

    /// Sync `user_id`'s drives now — every drive this device has, each in the
    /// direction its rule chooses — and return a trackable `(job_id,
    /// drive_count)`. Non-blocking: returns as soon as the worker task is
    /// spawned. The worker first tells each withdrawal still owed
    /// ([`Self::tell_owed`]), then syncs; the job ends only after both, so
    /// `await_job` waits for the telling too, whatever the pass then syncs, and for a drive
    /// already being synced ([`Self::its_turn`]).
    pub async fn enqueue(self: &Arc<Self>, user_id: &str) -> (String, u32) {
        // 1. The drives, keyed for the running set.
        let chosen = self.drive_targets(user_id, false).await;
        let targets: Vec<(SyncTarget, DriveTarget)> =
            chosen.targets.into_iter().map(|t| (target_key(user_id, &t), t)).collect();
        // A drive whose location was not learned is still a drive this pass
        // was for: counted, and its job ends Failed below.
        let target_count = targets.len() as u32 + u32::from(chosen.not_followed.is_some());
        let job_id = Uuid::new_v4().to_string();

        // 2. Create a job entry so callers can await it immediately.
        let (tx, _rx) = watch::channel(JobState::Queued);
        self.jobs.lock().unwrap().insert(
            job_id.clone(),
            JobEntry {
                tx: tx.clone(),
                created_at: Instant::now(),
            },
        );

        // 3. Claim each drive no other pass is syncing. What the pass
        // ends as, where it syncs nothing, is decided here and said once the
        // telling is done.
        let nothing = SyncOutcome { files: 0, pulled: 0, bytes: 0, conflicts_resolved: 0, duration_ms: 0 };
        let (to_spawn, ends_as): (Vec<(bool, SyncTarget, DriveTarget)>, Option<JobState>) = if let Some(why) = chosen.not_followed {
            // Where the drive lives was not learned (module doc): nothing is
            // synced, and the pass does not say it followed.
            (Vec::new(), Some(JobState::Failed(why.said(user_id))))
        } else if targets.is_empty() {
            // No drives — complete with zero counts.
            (Vec::new(), Some(JobState::Complete(nothing)))
        } else {
            let mut running = self.running.lock().unwrap();
            let mut to_spawn: Vec<_> = targets.into_iter().map(|(key, target)| (running.insert(key.clone()), key, target)).collect();
            // Those claimed first, so that a pass that waits for another holds none.
            to_spawn.sort_by_key(|(claimed, ..)| !claimed);
            (to_spawn, None)
        };

        // 4. Spawn aggregate worker task.
        let engine = Arc::clone(self);
        let job_id_task = job_id.clone();
        let user = user_id.to_string();
        tokio::spawn(async move {
            // A withdrawal still owed to a drive is told before anything is synced.
            engine.tell_owed(&user).await;
            // `send_replace`, here and below: the state is kept whether or not
            // anyone is waiting yet. `send` keeps nothing when no receiver is
            // alive, and `enqueue`'s has gone by the time the worker says.
            if let Some(state) = ends_as {
                tx.send_replace(state);
                return;
            }
            tx.send_replace(JobState::Running);
            let start = Instant::now();
            let mut agg = SyncOutcome {
                files: 0,
                pulled: 0,
                bytes: 0,
                conflicts_resolved: 0,
                duration_ms: 0,
            };
            let mut first_error: Option<String> = None;

            for (claimed, key, target) in &to_spawn {
                if !claimed && !engine.its_turn(key).await {
                    continue;
                }
                let _permit = engine.semaphore.acquire().await.ok();
                match sync_drive_with_outcome(&engine.db, &engine.runtime, &*engine.resources, &key.0, target)
                    .await
                {
                    Ok((o, saw)) => {
                        engine.saw(key, saw);
                        engine.mark_synced(&key.0);
                        agg.files += o.files;
                        agg.pulled += o.pulled;
                        agg.bytes += o.bytes;
                        agg.conflicts_resolved += o.conflicts_resolved;
                    }
                    Err(e) => {
                        if first_error.is_none() {
                            first_error = Some(e);
                        }
                    }
                }
                engine.end_pass(key);
            }

            agg.duration_ms = start.elapsed().as_millis() as u64;

            let final_state = if let Some(err) = first_error {
                JobState::Failed(err)
            } else {
                JobState::Complete(agg)
            };

            if let Some(entry) = engine.jobs.lock().unwrap().get(&job_id_task) {
                entry.tx.send_replace(final_state);
            }

            // Evict old completed jobs (simple TTL: 120 s, cap 256 entries).
            engine.evict_old_jobs();
        });

        (job_id, target_count)
    }

    /// Wait for the pass that syncs the drive `key` to end, and claim the drive for another: `false`
    /// where one that began since took it, and has ended too, which synced all that this would.
    async fn its_turn(&self, key: &SyncTarget) -> bool {
        let mut ended = self.passes_ended.subscribe();
        let count = |ended: &mut watch::Receiver<HashMap<SyncTarget, u64>>| ended.borrow_and_update().get(key).copied().unwrap_or_default();
        // The one that runs now, and one that began since.
        let both = count(&mut ended) + 2;
        loop {
            if count(&mut ended) >= both {
                return false;
            }
            if self.running.lock().unwrap().insert(key.clone()) {
                return true;
            }
            // `self` holds the sender, so this waits for a pass to end.
            let _ = ended.changed().await;
        }
    }

    fn end_pass(&self, key: &SyncTarget) {
        self.running.lock().unwrap().remove(key);
        self.passes_ended.send_modify(|ended| *ended.entry(key.clone()).or_default() += 1);
    }

    fn saw(&self, key: &SyncTarget, saw: Saw) {
        let mut seen = self.seen.lock().unwrap();
        let (left, finds) = seen.remove(key).map_or((None, 0), |(left, finds)| (Some(left), finds));
        let found = found_something(left.as_ref(), &saw);
        seen.insert(key.clone(), (saw.left, finds + u64::from(found)));
    }

    /// How many passes of `user_id`'s drives have found something changed since this process
    /// started, whoever asked for them.
    pub fn finds(&self, user_id: &str) -> u64 {
        self.seen.lock().unwrap().iter().filter(|(key, _)| key.0 == user_id).map(|(_, (_, finds))| finds).sum()
    }

    /// Block until job `job_id` completes, fails, or `timeout` elapses.
    pub async fn await_job(&self, job_id: &str, timeout: Duration) -> AwaitResult {
        let rx = {
            let jobs = self.jobs.lock().unwrap();
            jobs.get(job_id).map(|e| e.tx.subscribe())
        };
        let Some(mut rx) = rx else {
            return AwaitResult::NotFound;
        };

        let result = tokio::time::timeout(timeout, async move {
            // Check the current value first (job may already be done).
            loop {
                {
                    let state = rx.borrow();
                    match &*state {
                        JobState::Complete(o) => return Ok(o.clone()),
                        JobState::Failed(msg) => return Err(msg.clone()),
                        _ => {}
                    }
                }
                if rx.changed().await.is_err() {
                    return Err("job dropped unexpectedly".to_string());
                }
            }
        })
        .await;

        match result {
            Ok(Ok(outcome)) => AwaitResult::Complete(outcome),
            Ok(Err(msg)) => AwaitResult::Failed(msg),
            Err(_) => AwaitResult::Timeout,
        }
    }

    /// Maintain every quiet user's mount: pack, snapshot, then compact.
    ///
    /// **The component that holds the mount maintains it.** This lives in the
    /// sync engine because the engine is what claims a mount today — not because
    /// maintenance is a sync concern. A device-scoped maintenance sidecar could
    /// not do this work at all: snapshotting reads the sealed log, which needs
    /// `K_log`, which a device-scoped process deliberately does not have. The
    /// keys are here, so the work is here.
    ///
    /// The order is fixed and not an implementation detail. Packing turns loose
    /// objects into segments, snapshotting collapses those segments, and only
    /// then can compaction see what is genuinely unreferenced. Run out of order
    /// — or concurrently — and the compactor reclaims packs a packing pass has
    /// written but not yet committed.
    async fn maintain_quiet_users(&self) {
        let idle = {
            let last = *self.last_activity.lock().unwrap();
            last.elapsed().as_secs() >= IDLE_AFTER_SECS
        };

        let users: Vec<String> = self.resources.user_ids();

        // **A mark for a person whose store is not resident is dropped.** One
        // who locks before the pack leaves `user_ids`, so nothing below would
        // ever clear their mark and the loop would retry each second until they
        // unlocked. The mark has nothing to say meanwhile: their loose writes
        // are packed once they unlock and the store is resident again.
        for marks in [&self.hand_overs, &self.removals] {
            marks.lock().unwrap().retain(|marked| users.iter().any(|u| u == marked));
        }

        for user_id in users {
            // What is owed in a drive of the device's own is removed here, whenever the loop
            // comes round, and never wakes it: a wake is followed by a pass, and such a drive
            // syncs with nothing. No lock of `data`'s mount: none of it is touched.
            if let Some(user_rt) = self.resources.user_store(&user_id).filter(|user_rt| user_rt.take_own_removal_owed()) {
                user_rt.let_go_in_own_drives(u64::try_from(kotton_common::time::now_secs()).unwrap_or(0)).await;
            }

            // **A hand-over waiting makes the mount due**, whatever the clock
            // below says — first sight, the idle floor and the interval alike.
            // Those rules keep the expensive half off a busy machine; a person
            // who has just chosen a device is waiting on this mount's log, and
            // a pass run now packs exactly what a later one would.
            let handed_over = self.hand_overs.lock().unwrap().contains(&user_id);
            // So does a removal owed, and first sight, so that what reached its
            // term while the daemon was stopped goes when it starts: with
            // nothing past its term that reads one manifest.
            let removing = self.removals.lock().unwrap().contains(&user_id)
                || !self.last_maintenance.lock().unwrap().contains_key(&user_id);
            let due = {
                let mut last = self.last_maintenance.lock().unwrap();
                match last.get(&user_id) {
                    // First sight starts the clock; it does not fire.
                    //
                    // A mount seen a moment ago is not overdue, and daemon
                    // startup is the worst moment to take one: the user is
                    // enrolling, pairing and syncing, and maintenance would hold
                    // the mount through all of it. Measured, that is what it
                    // costs — the same pass that takes ~20 ms on a quiet machine
                    // took **25 s** competing with a starting daemon, not because
                    // it had more to do (it scanned 0 segments and exported 1
                    // row) but because it was starved while holding the lock.
                    //
                    // Nothing is skipped by waiting: the idle trigger below
                    // brings the first pass along within minutes of the machine
                    // going quiet, which is when it is cheap.
                    None => {
                        last.insert(user_id.clone(), Instant::now());
                        false
                    }
                    Some(t) => {
                        let secs = t.elapsed().as_secs();
                        secs >= MAINTENANCE_INTERVAL_SECS
                            || (idle && secs >= MAINTENANCE_FLOOR_SECS)
                    }
                }
            };
            if !due && !handed_over && !removing {
                continue;
            }

            // Claim the mount itself, and only if it is free.
            //
            // This is the whole correctness argument, and an earlier version of
            // this loop got it wrong: it consulted the engine's `running` set,
            // which is a coalescing set the manual `SyncMount` path never joins,
            // so maintenance ran on top of a user's own sync and lost a record.
            // The mount's lock has no such blind spot — every writer takes it.
            //
            // `try_lock` rather than `lock`: maintenance is never urgent, so it
            // yields to real work and comes back next tick instead of queueing
            // ahead of it.
            //
            // A hand-over yields too, and stays marked: the loop comes back for
            // it within `HAND_OVER_RETRY_MILLIS`, not at the next tick.
            let Some(_mount_lock) = self.runtime.try_lock_mount(&user_id, "local") else {
                tracing::debug!(user_id, "maintenance: mount busy, deferring");
                continue;
            };

            // Cleared before the pack, not after: the file verbs take no mount
            // lock, so a hand-over can land while this pass runs, and whether
            // the pass sees it is a race. Cleared first, that write marks the
            // mount again and the next loop — soon, because it is marked — packs
            // it.
            self.hand_overs.lock().unwrap().remove(&user_id);
            self.removals.lock().unwrap().remove(&user_id);

            if !due {
                // Only the hand-over: pack, which is what puts it in the log,
                // and leave the snapshot and the compaction to their own clock.
                // A person handing a file over is the opposite of the quiet the
                // idle rule waits for, and the maintenance clock is not reset,
                // so the expensive half still comes when it would have.
                if handed_over {
                    self.pack_handed_over(&user_id).await;
                }
                if removing {
                    self.let_go(&user_id, u64::try_from(kotton_common::time::now_secs()).unwrap_or(0)).await;
                }
                continue;
            }

            self.maintain_one(&user_id).await;
            self.last_maintenance
                .lock()
                .unwrap()
                .insert(user_id.clone(), Instant::now());
            self.last_maintenance_secs
                .lock()
                .unwrap()
                .insert(user_id.clone(), kotton_common::time::now_secs());
        }
    }

    /// Pack `user_id`'s mount for a hand-over, and nothing else — the first step
    /// of [`Self::maintain_one`], run without the other two. The caller holds
    /// the mount's lock.
    async fn pack_handed_over(&self, user_id: &str) {
        let Some(user_rt) = self.resources.user_store(user_id) else {
            return;
        };
        let Some(store) = user_rt.get_remote("local") else {
            return;
        };
        match kotton_store::runtime::pack_mount(&*store, "local").await {
            Ok(Some(s)) => tracing::info!(
                user_id,
                packed = s.files_packed,
                "maintenance: packed a hand-over into the log"
            ),
            Ok(None) => {}
            // Not marked again: a pack that keeps failing would then spin
            // the loop each second. So a failed hand-over waits for the
            // clock's own pass — a limit of this unit, filed as
            // `TASK-a-hand-over-whose-pack-failed-waits-for-the-clock`.
            Err(e) => not_run_to_its_end(user_id, &user_rt, "packing a hand-over", &e),
        }
    }

    /// Let go of the files deleted from `user_id`'s tree, and from each drive of
    /// this device's own, that this device has kept for their term at `now`, and
    /// remove the bytes of every file let go of. The
    /// caller holds the mount's lock. What is refused, as it is beside a
    /// write, is still owed, and the next maintenance does it.
    async fn let_go(&self, user_id: &str, now: u64) {
        let Some(user_rt) = self.resources.user_store(user_id) else {
            return;
        };
        user_rt.let_go_in_own_drives(now).await;
        self.let_go_in_data(user_id, &user_rt, now).await;
    }

    /// [`Self::let_go`], of the tree in `data` alone.
    async fn let_go_in_data(&self, user_id: &str, user_rt: &kotton_store::runtime::user::UserStore, now: u64) {
        let Some(store) = user_rt.get_remote("local") else {
            return;
        };
        match store.expire_deleted(kotton_sys::store::DELETED_KEPT_SECS, now).await {
            Ok(0) => {}
            Ok(gone) => tracing::info!(user_id, gone, "maintenance: deleted files reached their term"),
            Err(e) => tracing::warn!(user_id, error = %e, "maintenance: expiry of deleted files failed"),
        }
        match store.remove_owed().await {
            Ok(0) => {}
            Ok(packs) => tracing::info!(user_id, packs, "maintenance: removed the bytes of deleted files"),
            Err(e) => not_run_to_its_end(user_id, user_rt, "removing the bytes of deleted files", &e.into()),
        }
    }

    /// One user's mount, in the one safe order. Every step is best-effort and
    /// logged: a store with no pack layer answers `None` to all three, which is
    /// a correct answer and not a failure.
    async fn maintain_one(&self, user_id: &str) {
        // The runtime handle is held for the whole pass. It used to be dropped
        // here, under a comment saying nothing below needed it — which was not
        // true: `snapshot_records` re-resolved the same user internally, so the
        // narrow borrow described the code rather than what it did. Now that the
        // resolution is the caller's (RFC-0080 step 6), the handle is visible and
        // the pass makes one lookup. Holding it is harmless: the remote set
        // carries its own lock, so a handle here does not block a `remote add`
        // the way it did when that path went through `Arc::get_mut`.
        let Some(user_rt) = self.resources.user_store(user_id) else {
            return;
        };
        let now = u64::try_from(kotton_common::time::now_secs()).unwrap_or(0);
        // First, since the pass over `data` below can end early. The store keeps
        // up the drives of this device's own itself: this engine is handed none
        // of their stores, so no pass of its can carry one.
        user_rt.maintain_own_drives(now).await;
        let Some(store) = user_rt.get_remote("local") else {
            return;
        };

        match kotton_store::runtime::pack_mount(&*store, "local").await {
            Ok(Some(s)) if s.files_packed > 0 => {
                tracing::info!(user_id, packed = s.files_packed, "maintenance: packed loose objects")
            }
            Ok(_) => {}
            Err(e) => not_run_to_its_end(user_id, &user_rt, "packing", &e),
        }

        self.let_go_in_data(user_id, &user_rt, now).await;

        // Record state rides the same snapshot segment as the objects (RFC-0046
        // slice 5), so this one call bounds both halves of the log. `keep_full_secs`
        // is the retention window, not a switch: segments newer than it survive.
        // This pass is best-effort and returns nothing, so a store that will not
        // open is logged and skipped rather than propagated.
        let record_store = match records_for_a_pass(&*self.resources, user_id) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, user_id, "maintenance: record store unavailable");
                return;
            }
        };
        let Some(mount_store) = user_rt.get_remote("local") else {
            tracing::warn!(user_id, "maintenance: no local mount; nothing to snapshot");
            return;
        };
        let log_pin = access_log_pin(&*self.resources, user_id, "local").await;
        match kotton_record::replication::snapshot_records(
            &self.runtime.schema_registry,
            &record_store,
            mount_store.as_ref(),
            MAINTENANCE_KEEP_FULL_SECS,
            log_pin,
        )
        .await
        {
            Ok(Some(s)) if s.segments_subsumed > 0 => tracing::info!(
                user_id,
                subsumed = s.segments_subsumed,
                "maintenance: snapshotted the log"
            ),
            Ok(_) => {}
            Err(e) => not_run_to_its_end(user_id, &user_rt, "snapshot", &e),
        }

        match kotton_store::runtime::compact_mount(&*store, "local").await {
            Ok(Some(s)) if s.packs_rewritten > 0 => {
                tracing::info!(user_id, rewritten = s.packs_rewritten, "maintenance: compacted")
            }
            Ok(_) => {}
            Err(e) => not_run_to_its_end(user_id, &user_rt, "compaction", &e),
        }
    }

    /// Start the background polling loop as a detached tokio task.
    pub fn spawn_background(self: Arc<Self>) {
        tokio::spawn(async move {
            // Initial reconciliation pass on startup.
            self.run_background_pass().await;
            self.maintain_quiet_users().await;

            let mut ticker = interval(Duration::from_secs(POLL_INTERVAL_SECS));
            ticker.tick().await; // discard the immediate first tick

            loop {
                let turn = self.next_turn(async {
                    ticker.tick().await;
                })
                .await;
                // A hand-over goes into the log before the pass dials anyone:
                // the pass in front of it can be a slow peer, and the person
                // is watching the sheet. The pass then carries the packed copy.
                if self.any_waiting() {
                    self.maintain_quiet_users().await;
                }
                if turn == Turn::HandOverRetry {
                    continue;
                }
                self.run_background_pass().await;
                self.maintain_quiet_users().await;
            }
        });
    }

    /// The background loop's wait between passes: until `tick` (the periodic tick), a wake,
    /// or, while a hand-over waits to enter a log, its retry. A wake kept while the loop was
    /// in a pass ([`SyncWake::wake_pending`]) is taken here at once, and once.
    ///
    /// Public so a host's tests can hold the wait the loop holds and see, without a clock,
    /// whether a write left a pass pending: poll it once, with a `tick` that never ends.
    pub async fn next_turn(&self, tick: impl std::future::Future<Output = ()>) -> Turn {
        // Registered before the hand-over check, so a hand-over that lands between
        // the two still wakes this wait.
        let woken = self.notify.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let waiting = self.any_waiting();
        tokio::select! {
            _ = tick => Turn::Tick,
            _ = &mut woken => {
                tracing::debug!("sync_engine: triggered by background wake");
                Turn::Woken
            }
            _ = tokio::time::sleep(Duration::from_millis(HAND_OVER_RETRY_MILLIS)), if waiting => Turn::HandOverRetry,
        }
    }

    /// Evict completed job entries older than 120 s, keeping at most 256 total.
    fn evict_old_jobs(&self) {
        const TTL_SECS: u64 = 120;
        const MAX_JOBS: usize = 256;

        let mut jobs = self.jobs.lock().unwrap();
        let now = Instant::now();

        // Remove entries that are done AND older than TTL.
        jobs.retain(|_, entry| {
            let done = matches!(
                *entry.tx.borrow(),
                JobState::Complete(_) | JobState::Failed(_)
            );
            if done && now.duration_since(entry.created_at).as_secs() > TTL_SECS {
                return false;
            }
            true
        });

        // If still over cap, evict oldest completed entries.
        if jobs.len() > MAX_JOBS {
            let mut completed_ages: Vec<(String, Instant)> = jobs
                .iter()
                .filter(|(_, e)| {
                    matches!(*e.tx.borrow(), JobState::Complete(_) | JobState::Failed(_))
                })
                .map(|(id, e)| (id.clone(), e.created_at))
                .collect();
            completed_ages.sort_by_key(|(_, t)| *t);
            let to_remove = jobs.len().saturating_sub(MAX_JOBS);
            for (id, _) in completed_ages.into_iter().take(to_remove) {
                jobs.remove(&id);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Background pass (untracked)
    // -----------------------------------------------------------------------

    async fn run_background_pass(&self) {
        // A withdrawal still owed to a drive of a resident person's is told
        // first, whatever the rules say: it dials only a drive owed one.
        for user_id in self.resources.user_ids() {
            self.tell_owed(&user_id).await;
        }
        // Each resident person's drives, from the drive record, that this
        // device's rules say the background pass syncs (`watch`). A rule with
        // it off says "sync only when asked", which `sync` still does.
        let mut work: Vec<(SyncTarget, DriveTarget)> = Vec::new();
        for user_id in self.resources.user_ids() {
            for target in self.drive_targets(&user_id, true).await.targets {
                work.push((target_key(&user_id, &target), target));
            }
        }
        if work.is_empty() {
            return;
        }
        tracing::debug!(count = work.len(), "sync_engine: running background pass");

        let mut seen: HashSet<SyncTarget> = HashSet::new();
        for (key, target) in &work {
            if !seen.insert(key.clone()) {
                continue;
            }
            let (user_id, drive) = (key.0.as_str(), target.drive.node.id.as_str());
            // Skip a drive an asked-for pass is already syncing. Maintenance
            // needs no check of its own here: it holds the mount's lock, which
            // this pass takes before it writes anything.
            {
                let mut running = self.running.lock().unwrap();
                if running.contains(key) {
                    tracing::debug!(user_id, drive, "sync_engine: background pass: drive already syncing, skipping");
                    continue;
                }
                running.insert(key.clone());
            }
            match sync_drive_with_outcome(&self.db, &self.runtime, &*self.resources, user_id, target).await {
                Ok((o, saw)) => {
                    self.saw(key, saw);
                    self.mark_synced(user_id);
                    *self.last_activity.lock().unwrap() = Instant::now();
                    tracing::info!(user_id, drive, files = o.files, "sync_engine: background pass complete");
                }
                Err(e) => tracing::warn!(error = %e, user_id, drive, "sync_engine: background pass failed"),
            }
            self.end_pass(key);
        }
    }
}

/// What the host's `files` verbs hold of the sync engine: the one call that says
/// a hand-over landed ([`SyncEngine::hand_over_landed`]).
///
/// A handle rather than the engine, because a person's file tree has no
/// business enqueuing a sync, awaiting a job or reading a peer's status, and a
/// field of type `Arc<SyncEngine>` would let it.
#[derive(Clone)]
pub struct HandOverSignal(Arc<SyncEngine>);

impl HandOverSignal {
    /// A hand-over to a device of `user_id`'s has been written into their tree.
    pub fn landed(&self, user_id: &str) {
        self.0.hand_over_landed(user_id);
    }
}

// ---------------------------------------------------------------------------
// Core sync logic (used by both paths)
// ---------------------------------------------------------------------------

/// What [`SyncEngine::drive_targets`] chose for one pass: the drives to sync,
/// and, where the first drive's location was not learned, why (module doc).
/// When it was not, `targets` is empty.
///
/// The record names no copy (`first` is `None`) when no listing read names
/// one, and also when two copies are listed and this device synced with
/// neither, which is the person's to resolve. With a vault unread too, the
/// pass is not learned either way: the vault that did not answer is reason
/// enough to say so, though not always the whole reason.
#[derive(Default)]
struct Chosen {
    targets: Vec<DriveTarget>,
    not_followed: Option<NotFollowed>,
}

/// What [`SyncEngine::follow_every_vault`] read of the vaults' listings.
enum Followed {
    /// Every vault on record was asked, or none is on record; `unread` holds
    /// the keys of those whose listing was not read.
    Read { unread: Vec<[u8; 32]> },
    /// Vaults may be on record and no listing was read
    /// ([`NotFollowed::StoreNotOpen`], [`NotFollowed::RecordDoesNotRead`]).
    NotRead(NotFollowed),
}

/// Why a pass did not learn where the first drive lives (module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotFollowed {
    /// A vault's listing was not read: it was not reached, or not followed.
    VaultUnread,
    /// Vaults are on record, and this device has not opened the person's
    /// store, so no listing was read.
    StoreNotOpen,
    /// The drive record does not read.
    RecordDoesNotRead,
}

impl NotFollowed {
    /// What the pass ends with: said to the person, so it names the drive by
    /// the name they know it by, and no vault, and says what to do next.
    fn said(self, user_id: &str) -> String {
        match self {
            Self::VaultUnread => format!(
                "the pass did not follow where '{FIRST_DRIVE_NAME}' lives: a vault did not answer, so nothing was synced with it; `drive list` shows where each drive is kept"
            ),
            Self::StoreNotOpen => format!(
                "the pass did not follow where '{FIRST_DRIVE_NAME}' lives: this device has not opened {user_id}'s store, so no vault's listing was read and nothing was synced; unlock, then sync again"
            ),
            Self::RecordDoesNotRead => format!(
                "the pass did not follow where '{FIRST_DRIVE_NAME}' lives: this device's record of {user_id}'s drives does not read, so no vault's listing was read and nothing was synced; this device's log says what did not read"
            ),
        }
    }
}

/// One drive a pass syncs, and the direction this device's rule chooses for
/// it (`None` both ways).
#[derive(Debug, Clone)]
pub struct DriveTarget {
    pub drive: Drive,
    pub direction: Option<SyncDirection>,
}

/// **Which drives a pass syncs** — the whole of the engine's targeting, and
/// what it can name: `drives`, the drives the drive record holds for the
/// person, and nothing else. A device is never in it, because nothing that is
/// not a drive is.
///
/// A pass the person asked for (`background == false`) syncs every one of
/// them, each in the direction its rule chooses and both ways where it has
/// none. The background pass syncs only the drives whose rule says `watch`. A
/// rule whose drive is no longer recorded syncs nothing.
pub fn targets(drives: &[Drive], rules: &[DriveRule], background: bool) -> Vec<DriveTarget> {
    drives
        .iter()
        .filter_map(|drive| {
            let rule = kotton_peer::daemon::drive_rules::rule_for(rules, drive);
            if background && !rule.is_some_and(|r| r.watch) {
                return None;
            }
            Some(DriveTarget { drive: drive.clone(), direction: rule.and_then(|r| r.direction.clone()) })
        })
        .collect()
}

/// The running-set key for a drive: the vault's key and the tenancy.
fn target_key(user_id: &str, target: &DriveTarget) -> SyncTarget {
    let key: String = target.drive.vault_key.iter().map(|b| format!("{b:02x}")).collect();
    (user_id.to_string(), format!("{key}/{}", target.drive.tenancy))
}

/// Sync one drive: reach the vault it is kept on through its node, and run the
/// object pass with the sealed record segments riding in its packs
/// ([`sync_mount_with_records`]). Returns a [`SyncOutcome`] and what the pass saw there, or why not.
///
/// Nothing else crosses. Until the replication model changed, a pass toward a
/// paired node went on to tell it what had been pushed (`SyncAvailable`,
/// `RecordSyncAvailable`) and to push this device's record changesets in the
/// clear to a node holding the data keys — another of the person's devices.
/// A drive answers none of those, and no device is a target, so they are gone
/// from the pass: records reach a drive as sealed segments in the packs, and
/// reach another device from there.
async fn sync_drive_with_outcome(
    db: &Arc<SqlitePool>,
    runtime: &Arc<DeviceRuntime>,
    resources: &dyn crate::SyncHost,
    user_id: &str,
    target: &DriveTarget,
) -> Result<(SyncOutcome, Saw), String> {
    let start = Instant::now();
    let node = target.drive.node.clone();
    let node_id = node.id.clone();

    // 1. Reach the vault through the node the drive is reached through.
    let prev_addr = node.addresses.first().copied();
    let prev_relay = node.relay_url.clone();
    let vault_did = node.device_did.to_string();
    let client = match resources.open_peer_client(node, user_id, resources.user_store(user_id).as_deref()).await {
        Ok(c) => {
            // Refresh the stored address from the live connection so the next
            // sync dials the current address first, and the relay the vault
            // said it reserves at.
            kotton_peer::daemon::nodes::refresh_observed_peer_address(
                db,
                user_id,
                &vault_did,
                prev_addr,
                c.observed_direct_addr(),
            )
            .await;
            kotton_peer::daemon::nodes::refresh_peer_relay(
                db,
                user_id,
                &vault_did,
                prev_relay.as_deref(),
                c.learned_relay(),
            )
            .await;
            c
        }
        Err(e) => return Err(format!("sync_engine: the drive at '{node_id}' did not answer (will retry): {e}")),
    };

    // 2. A transient (non-persisted) remote for the pass.
    // Named for the vault's key, not the node's label: a label keys no row
    // (`kotton_peer::daemon::db`), so two of the person's drives may be shown
    // under one, and two passes must not share a remote.
    let remote_name: String =
        std::iter::once("__sync_bg__".to_string()).chain(target.drive.vault_key.iter().map(|b| format!("{b:02x}"))).collect();
    // The tree the drive is kept under there: `personal`'s made tree (module
    // doc). The tenancy's own tree is no drive's, and is never a target.
    let client = client.with_remote_mount(target.drive.tree.clone());
    let client = Arc::new(client);
    let storage = Arc::clone(&client) as Arc<dyn kotton_sys::store::SyncableStore>;
    let config = RemoteConfig {
        // The vault's DID, not the node's name: the remote's configuration is
        // where every push through it learns who is on the other end
        // (`sync_mount_with_records`).
        backend: RemoteBackend::Kotton {
            peer_did: vault_did.clone(),
            label: node_id.clone(),
        },
        cache_dir: None,
        key_format: kotton_wire::remote::KeyFormat::default(),
    };
    if let Err(e) =
        active_user(resources, user_id).and_then(|user_rt| user_rt.add_remote(remote_name.clone(), storage, config))
    {
        return Err(format!("sync_engine: failed to register transient remote: {e}"));
    }

    // 3. The pass, in this device's direction for the drive. Packing toward a
    //    keyless vault is `sync_mount_with_records`'s, inside its mount lock.
    //    The transient remote is always cleaned up.
    let (direction, id) = (target.direction.clone(), target.drive.id.as_deref());
    let file_result =
        sync_mount_with_records(runtime, resources, user_id, LOCAL_MOUNT, &remote_name, direction, id).await;
    let _ = active_user(resources, user_id).and_then(|user_rt| user_rt.remove_remote(&remote_name));
    let r = file_result.map_err(|e| format!("sync_engine: file sync pass failed: {e}"))?;
    tracing::info!(
        user_id,
        drive = %node_id,
        pushed = r.pushed,
        pulled = r.pulled,
        skipped = r.skipped,
        "sync_engine: drive pass complete",
    );
    let bytes: u64 = r.transfers.iter().map(|(_, _, b)| *b).sum();

    // The copy of `personal` this device's tree synced with: the one it keeps
    // syncing with should another tree be listed as it (module doc).
    if let Err(e) = kotton_peer::daemon::drives::mark_synced(db, user_id, &target.drive.vault_key, &target.drive.tree).await {
        tracing::warn!(user_id, drive = %node_id, error = %e, "sync_engine: the drive synced with was not marked");
    }

    // What the vault keeps of the person's drives beside this one: a drive
    // another device made there, or moved there or away, is followed here at
    // this pass (`kotton_device::users::drive_verbs::follow`). Best-effort: a
    // vault that does not list leaves the record as it was.
    if let Some(store) = resources.user_store(user_id) {
        if let Err(e) =
            kotton_device::users::drive_verbs::follow(&store, db, user_id, &target.drive.vault_key, &client).await
        {
            tracing::debug!(user_id, drive = %node_id, error = %e, "sync_engine: the vault's drives were not followed");
        }
    }

    // The pass may have pulled new membership records; reproject them into the
    // person's live set and the drive record, so a device or a drive admitted on
    // another of the person's devices is known here without a restart. The set is
    // their standing's ([`DeviceRuntime::set_for`]); where they do not stand, the
    // rows are written and seed it when they next do. Additive and best-effort.
    if let Some(store) = resources.user_store(user_id) {
        let set = runtime.set_for(user_id).unwrap_or_default();
        kotton_peer::daemon::nodes::project_membership_into_allowlist(store.as_ref(), db, &set, user_id).await;
    }

    let outcome = SyncOutcome {
        files: r.pushed + r.pulled,
        pulled: packs_brought(&r.transfers),
        bytes,
        conflicts_resolved: 0,
        duration_ms: start.elapsed().as_millis() as u64,
    };
    let listed = |listing| (target.drive.tree.clone(), listing);
    Ok((outcome, Saw { read: listed(r.read), left: listed(r.left), brought_new: r.brought_new }))
}

/// How many packs a pass brought to this device. A pack held on both sides crosses neither
/// way, so each is one this device did not hold; a superblock both sides hold may cross again
/// and brings nothing, so none is counted.
fn packs_brought(transfers: &[(SyncDirection, String, u64)]) -> u32 {
    transfers
        .iter()
        .filter(|(way, key, _)| {
            matches!(way, SyncDirection::Pull) && std::path::Path::new(key).starts_with(kotton_store::packed::PACK_PREFIX)
        })
        .count() as u32
}

/// Run one object sync pass with **record sync riding alongside it** (RFC-0046).
///
/// The single place records and objects sync together, called by both sync entry
/// points — the manual/SDK `SyncMount` handler and the background engine — so a
/// record reaches a peer whichever way a sync is triggered. Four steps:
///
/// 0. **Toward a peer, send only packs**
///    ([`ensure_packed_for_peer`]): pack the mount first, so nothing is left
///    behind, and have the transfer send packs and superblocks and nothing else
///    ([`Outbound::PacksOnly`]), so a loose object never crosses whatever
///    landed after the pack. It is here and not in either caller for the reason
///    the lock below is: until 2026-10-08 the background engine packed first and
///    the `SyncMount` request did not, so a manual push handed a blind vault
///    every loose object at its own sealed length (RFC-0070 M3).
/// 1. **`log_records`** — seal this device's record changes into the history log
///    *before* the pack push, so they replicate as sealed segments inside packs.
/// 2. **`sync_mount`** — the object sync, which moves the packs (segments
///    included, now over the RFC-0048 chunked transport) and reconciles.
/// 3. **`apply_record_segments`** — merge any record segments the peer's packs
///    just delivered into the record store.
///
/// Because records travel as sealed segments in packs, this is safe toward a
/// **blind** peer too — the very reason the old plaintext push had to refuse them
/// (RFC-0041 B3). The record steps are fail-soft: a record failure is logged but
/// does not sink the object sync, whose result is what callers report.
///
/// `drive` is the id of the drive the pass is with, where the engine chose the drive and `remote`
/// reaches the copy this device's tree syncs with; `None` where a caller named the remote itself.
pub async fn sync_mount_with_records(
    runtime: &DeviceRuntime,
    resources: &dyn crate::SyncHost,
    user_id: &str,
    mount: &str,
    remote: &str,
    direction: Option<kotton_wire::ipc::SyncDirection>,
    drive: Option<&str>,
) -> anyhow::Result<kotton_wire::remote::SyncResult> {
    // Claim the mount for the whole pass — sealing records into the log, moving
    // the packs, and reconciling the manifest are one indivisible write.
    //
    // The lock is taken *here*, in the one function both sync entry points call,
    // rather than in each caller. A rule every caller must remember is a rule
    // that holds until someone adds a caller: the engine's `running` set was
    // exactly that, and the manual `SyncMount` handler never joined it.
    let _mount_lock = runtime.lock_mount(user_id, mount).await;

    // Resolve once, for the whole locked pass. This used to happen three times —
    // inside `log_records`, here, and inside `apply_record_segments` — which sat
    // badly with a lock whose whole purpose is to make the three steps one
    // indivisible write: an eviction landing mid-pass could have let the halves
    // run against different handles. One lookup, one handle, one pass.
    let user_rt = resources
        .user_store(user_id)
        .ok_or_else(|| anyhow::anyhow!("user '{user_id}' not found (session locked?)"))?;

    // Through a handle with no write signal: this pass's own writes (its whole-keeper
    // claims, a setting moved out of the drive) do not wake the engine for another.
    let store = records_for_a_pass(resources, user_id)?;
    // Resolving which mount carries the record log is the daemon's: it is the
    // only side holding both the user's store and the record domain. The
    // wrappers that used to do it were forwarding and nothing else (RFC-0080
    // step 3).
    let mount_store = user_rt
        .get_remote(mount)
        .ok_or_else(|| anyhow::anyhow!("mount '{mount}' not found for user '{user_id}'"))?;

    // Who is on the other end is the remote's own configuration, so this asks
    // it rather than being told by each caller. Before any write, so a refusal
    // leaves the mount as it found it.
    // What this device keeps of the drive (kotton #55, #171): its pin
    // settings, its own and in its own database, resolved here for both entry
    // points, as the lock above is taken here. Its whole-keeper claims are
    // made to say what they keep first, so a claim made or withdrawn rides
    // this pass's log to the drive ([`pins::claim`]). Reading the settings
    // here withholds no index: the pass below pulls every index pack whatever
    // they say, and consults them only for content packs.
    let keep = keep_for(runtime, resources, &store, user_rt.as_ref(), user_id, (mount, remote), drive).await;

    // The changes this pass sends: those made before it packs. One made after is the next one's.
    let pushes = !matches!(direction, Some(kotton_wire::ipc::SyncDirection::Pull));
    let changed = mount_store.changes().filter(|_| pushes).map(|changes| (changes, changes.made()));
    let outbound = match user_rt.peer_of(remote) {
        Some(peer_did) => {
            ensure_packed_for_peer(user_id, &peer_did, mount, mount_store.as_ref(), pushes)
                .await
                .map_err(anyhow::Error::msg)?
        }
        // Not a peer: a directory in the person's own key domain.
        None => Outbound::Everything,
    };

    // Whether this device's access log rides this pass (kotton #450): only to `personal`,
    // and only when this device's own setting pins it there.
    let log_pin = access_log_pin(resources, user_id, mount).await;
    if let Err(e) =
        kotton_record::replication::log_records(&store, mount_store.as_ref(), log_pin).await
    {
        tracing::warn!(error = %e, user_id, "sync: log_records before sync failed");
    }

    let (result, kept) = user_rt.sync_mount_keeping(mount, remote, direction, outbound, keep.as_ref()).await?;
    let machine_db = resources.machine_db();
    if let (Some(report), Some(db)) = (&kept, &machine_db) {
        if !report.short.is_empty() {
            tracing::warn!(user_id, held = report.held, budget = ?report.budget, wanted = report.wanted, "sync: short of room for what this device keeps whole");
        }
        if let Err(e) = pins::note_room(db, user_id, FIRST_DRIVE_NAME, report).await {
            tracing::warn!(user_id, error = %e, "sync: what this pass found of the room was not kept");
        }
    }
    // A remote a caller named is not the drive's host, and says nothing of what that holds. A pass
    // that only sends keeps nothing back, and has no report.
    if let (Some(drive), Some(db)) = (drive, &machine_db) {
        if let Some((changes, made)) = changed {
            changes.sent(made);
        }
        let kept_back = kept.map(|report| report.kept_back).unwrap_or_default();
        let noted = async {
            pins::note_kept_back(db, user_id, drive, kept_back).await?;
            // This pass sent everything made before it. A change made since is read after the mark
            // is off, so that an eject taken as this ends keeps the mark it set for one.
            if let Some((changes, _)) = changed.filter(|_| kept_back.is_none()) {
                pins::mark_unsent(db, user_id, drive, false).await?;
                if changes.is_any_unsent() == Some(true) {
                    pins::mark_unsent(db, user_id, drive, true).await?;
                }
            }
            std::io::Result::Ok(())
        };
        if let Err(e) = noted.await {
            tracing::warn!(user_id, error = %e, "sync: what this pass kept back was not noted");
        }
    }

    match kotton_record::replication::apply_record_segments(
        &runtime.schema_registry,
        &store,
        mount_store.as_ref(),
    )
    .await
    {
        Ok(n) if n > 0 => {
            tracing::info!(user_id, rows = n, "sync: applied record segments from the log")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, user_id, "sync: apply_record_segments after sync failed"),
    }

    // Whatever the host caches out of the store is refreshed from what just
    // arrived — here, for the reason the lock above is taken here: both entry
    // points pass through this function, and a hook each caller had to
    // remember would be missed by the next one.
    resources.pass_landed(user_id).await;

    Ok(result)
}

/// The record store a pass, or maintenance, reads and writes `user_id`'s records through:
/// the host's, the same database through the same connection, with no write signal
/// (`kotton_record::SqliteRecordStore::without_write_signal`).
///
/// **The engine's own writes do not wake the engine** (kotton #450). The host's store wakes it
/// after a person's or an app's write ([`SyncWake::wake_pending`]), and that wake is kept
/// while a pass runs; a pass writes too (`pins::claim` makes or withdraws this device's
/// `keeps-whole` claim, `pins::migrate` deletes a setting it moved out of the drive), so
/// through the host's store each pass that wrote would arm the next. A merge of rows from the
/// log signals nothing on either handle.
pub fn records_for_a_pass(
    resources: &dyn crate::SyncHost,
    user_id: &str,
) -> anyhow::Result<Arc<kotton_record::SqliteRecordStore>> {
    Ok(Arc::new(resources.record_store(user_id)?.without_write_signal()))
}

/// Say of a maintenance `step` on `user_id`'s store what stopped it, whole and
/// without where the store rests; one that only stepped aside for a write in
/// progress is no warning ([`kotton_store::runtime::failure_in_a_log`]).
fn not_run_to_its_end(
    user_id: &str,
    user_rt: &kotton_store::runtime::user::UserStore,
    step: &str,
    error: &anyhow::Error,
) {
    match kotton_store::runtime::failure_in_a_log(error, user_rt.base_dir()) {
        Some(why) => tracing::warn!(user_id, error = %why, "maintenance: {step} failed"),
        None => tracing::debug!(
            user_id,
            "maintenance: {step} stepped aside for a write in progress; the next pass runs it"
        ),
    }
}

/// Where `user_id`'s access log goes on a pass of `mount`: this device's own setting
/// (`kotton_device::users::log_pin`), and kept here when the device's database is not open.
async fn access_log_pin(
    resources: &dyn crate::SyncHost,
    user_id: &str,
    mount: &str,
) -> kotton_record::replication::AccessLogPin {
    match resources.machine_db() {
        Some(db) => kotton_device::users::log_pin::pin_for(&db, user_id, mount).await,
        None => kotton_record::replication::AccessLogPin::Unpinned,
    }
}

/// What a pass keeps of the drive `remote` reaches, for `mount` (kotton #55):
/// `None` — every byte, as before pins — for a pass whose settings cannot be
/// read, and for one with no `drive` over a mount that is no drive's tree.
/// Else the settings resolved for this device, within the budget its mount for
/// that drive records.
///
/// Of a drive not added here ([`added`]), whatever the settings say and whether or not they read,
/// the index alone ([`pins::keep_the_index`]). What the drive holds is let go of only in a pass with
/// the drive itself: a remote a caller named is not where a read would fetch it again. A tree that no
/// host is recorded as keeping is no drive to answer for, and a remote a caller named for it is
/// kept as the settings say.
async fn keep_for(
    runtime: &DeviceRuntime,
    resources: &dyn crate::SyncHost,
    records: &kotton_record::SqliteRecordStore,
    user_rt: &kotton_store::runtime::user::UserStore,
    user_id: &str,
    (mount, remote): (&str, &str),
    drive: Option<&str>,
) -> Option<kotton_store::runtime::user::sync::Keep> {
    let id = drive.or((mount == LOCAL_MOUNT).then_some(FIRST_DRIVE_ID))?;
    let added = added::all(runtime, user_id);
    let kept_by_none = match resources.machine_db() {
        Some(db) if drive.is_none() => kotton_peer::daemon::drives::firsts(&db, user_id).await.is_ok_and(|at| at.is_empty()),
        _ => false,
    };
    let index_alone = || (!added.contains(id) && !kept_by_none).then(|| pins::keep_the_index(drive.is_some()));
    // This device, among the person's, by their device key here; a person with none that
    // reads has no name here to keep or claim under, and the pass keeps everything.
    let Some(me) = runtime.device_did_of(user_id) else {
        tracing::warn!(
            user_id,
            "sync: this device holds no device key of this person's that reads, so it is named among \
             their devices by nothing; this pass keeps all of a drive added here, and claims nothing"
        );
        return index_alone();
    };
    let Some(machine_db) = resources.machine_db() else {
        tracing::warn!(user_id, "sync: this device's database is not open, so its pin settings do not read; this pass keeps all of a drive added here");
        return index_alone();
    };
    if let Err(e) = pins::migrate(&runtime.schema_registry, records, &machine_db, user_id, &me).await {
        tracing::warn!(user_id, error = %e, "sync: this device's settings in the drive were not moved into its own database");
    }
    let all = match pins::settings(&machine_db, user_id).await {
        Ok(all) => all,
        Err(e) => {
            tracing::warn!(user_id, error = %e, "sync: the pin settings do not read; this pass keeps all of a drive added here");
            return index_alone();
        }
    };
    if let Err(e) = pins::claim(&runtime.schema_registry, records, &all, &added, &me).await {
        tracing::warn!(user_id, error = %e, "sync: this device's whole-keeper claims were not made to say what it keeps");
    }
    if let Some(index) = index_alone() {
        return Some(index);
    }
    let budget = match (resources.machine_db(), user_rt.peer_of(remote)) {
        (Some(db), Some(peer_did)) => {
            // The remote names its row by the row's DID as stored; the drive
            // it reaches is found by that row's key.
            let node = kotton_peer::daemon::drives::node_for_row(&db, user_id, &peer_did)
                .await
                .ok()
                .flatten()
                .map(|n| n.id);
            // The budget is the person's mount for that drive, in their own
            // database, as `peer mount add … --budget` writes it.
            match (node, resources.agent_db(user_id).await) {
                (Some(node), Some(user_db)) => pins::budget(&user_db, user_id, &node).await.unwrap_or_else(|e| {
                    tracing::warn!(user_id, error = %e, "sync: the budget does not read; this pass keeps with no bound");
                    None
                }),
                _ => None,
            }
        }
        _ => None,
    };
    Some(pins::keep(all, budget))
}

/// Where a pack this device does not keep is fetched from when something reads
/// it (`kotton_store::fetch`): the person's first drive, where it lives
/// (`kotton_peer::daemon::drives::first`) — the one drive this device's tree
/// syncs with, and so the one that holds what the tree's index names.
pub struct DrivePacks {
    db: Arc<SqlitePool>,
    resources: Arc<dyn crate::SyncHost>,
    turns: Semaphore,
    /// How long a fetch has, from its turn: [`FETCH_WITHIN`].
    within: Duration,
}

/// The most packs fetched at once, each over a connection of its own; a read past them waits
/// its turn.
const FETCHES_AT_ONCE: usize = 4;

/// How long one drive is given to hand over one pack when something reads it, from the read's
/// turn.
const FETCH_WITHIN: Duration = Duration::from_secs(30);

impl DrivePacks {
    fn new(db: Arc<SqlitePool>, resources: Arc<dyn crate::SyncHost>) -> Self {
        Self { db, resources, turns: Semaphore::new(FETCHES_AT_ONCE), within: FETCH_WITHIN }
    }
}

/// How long a pass gives one vault to be reached before it reads that vault's
/// listing ([`SyncEngine::follow_every_vault`]).
const FOLLOW_WITHIN: Duration = Duration::from_secs(30);

#[async_trait::async_trait]
impl kotton_store::fetch::PackSource for DrivePacks {
    async fn fetch(&self, user_id: &str, key: &str) -> anyhow::Result<Option<kotton_store::fetch::Bytes>> {
        use kotton_sys::store::SealedObjectAccess as _;
        // Held until the fetch ends, its connection with it.
        let _turn = self.turns.acquire().await?;
        let mut last: Option<anyhow::Error> = None;
        let first: Vec<Drive> = kotton_peer::daemon::drives::first(&self.db, user_id).await?.into_iter().collect();
        for drive in first {
            let store = self.resources.user_store(user_id);
            let reached = tokio::time::timeout(self.within, async {
                let client = self.resources.open_peer_client(drive.node.clone(), user_id, store.as_deref()).await?;
                let client = client.with_remote_mount(drive.tree.clone());
                Ok::<_, anyhow::Error>(client.get_sealed(std::path::Path::new(key)).await)
            })
            .await;
            match reached {
                Ok(Ok(Ok(blob))) => return Ok(Some(blob)),
                Ok(Ok(Err(kotton_sys::store::ObjectStorageError::NotFound(_)))) => {}
                Ok(Ok(Err(e))) => last = Some(e.into()),
                Ok(Err(e)) => last = Some(e),
                Err(_) => last = Some(anyhow::anyhow!("the drive at '{}' did not answer in time", drive.node.id)),
            }
        }
        match last {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }
}

/// What a pass may send toward `peer_did`, a drive, packing `mount` first
/// before a push (RFC-0070 M3, carried over from RFC-0045).
///
/// A keyless peer receives only sealed bytes — but object **sizes** are a
/// channel that packing exists to close, and loose objects on the wire reopen
/// it. So toward such a peer the answer is [`Outbound::PacksOnly`]: the
/// transfer sends packs and superblocks and withholds anything loose. That is
/// the property, and it holds at the transfer, not here — ordinary file writes
/// take no mount lock, so a write can land between this pack and the transfer
/// whatever lock the pass holds. The pack before a push is what keeps
/// everything written so far from being left behind; a mount with **no pack
/// layer at all** is refused rather than pushed nothing, since `pack_loose() ==
/// None` means it could never send its files. A pull sends the peer nothing, so
/// it packs nothing.
///
/// **Every peer is answered this way.** Until #80 a peer holding the data keys
/// (a `Full` member) was answered [`Outbound::Everything`], because one of the
/// person's own devices could be a sync target. Since #54 a peer remote is a
/// drive and nothing else, and since #80 no writer of the drive record can make
/// a device one, so that branch had no peer left to answer; it went with the
/// writer, and a pass toward any peer is held to packs. Were a device ever
/// reached again, it would be sent packs, which it can read, and never loose
/// objects.
///
/// Private, with one caller: [`sync_mount_with_records`], which both entry
/// points sync by. A guard each entry point had to remember was a guard the
/// `SyncMount` request forgot.
async fn ensure_packed_for_peer(
    user_id: &str,
    peer_did: &str,
    mount: &str,
    store: &dyn kotton_sys::store::SyncableStore,
    pushes: bool,
) -> Result<Outbound, String> {
    if !pushes {
        return Ok(Outbound::PacksOnly);
    }
    match kotton_store::runtime::pack_mount(store, mount).await {
        Ok(Some(summary)) => {
            tracing::debug!(
                user_id,
                peer_did,
                files = summary.files_packed,
                "sync: pre-push pack pass for a keyless peer"
            );
            Ok(Outbound::PacksOnly)
        }
        Ok(None) => Err(format!(
            "refusing to sync mount '{mount}' to {peer_did} — the peer holds no data keys \
             and this mount has no pack layer, so its files could only cross loose, \
             their sizes in the clear (RFC-0070 M3)"
        )),
        Err(e) => Err(format!(
            "pre-sync pack pass on '{mount}' failed, not syncing to a keyless peer: {e}"
        )),
    }
}


// ---------------------------------------------------------------------------
// VFS filesystem watcher (RFC-0017)
// ---------------------------------------------------------------------------

/// Spawn a filesystem watch task that calls [`SyncEngine::wake_background`]
/// whenever a file is created, modified, or deleted under `<base_dir>/users/`,
/// and broadcasts a [`VfsChangeFrame`] for it to all active `VfsWatch` subscribers.
///
/// **A person's record database is neither** (kotton #450): a change to `records.db` or the
/// three files SQLite keeps beside it wakes no pass ([`a_change_wakes_a_pass`]) and is
/// broadcast to no subscriber ([`is_a_record_db_file`]). Those files are not files of any
/// drive's tree, and a frame per change to them was a timestamp per record write, an
/// access-log record's among them, to every `VfsWatch` subscriber: a session at `Remote`, and
/// the sync sidecar, which syncs on any frame. A record write wakes a pass by its schema
/// instead, from the store ([`SyncWake::wake_pending`]).
///
/// **Nor is a drive of the device's own** ([`is_of_an_own_drive`]): it syncs with nothing, so a
/// change there starts no pass, here or by the sidecar.
///
/// The watcher runs in a blocking thread (as required by the `notify` crate)
/// and only wakes the tokio runtime when events arrive.
/// Stops the watcher thread when dropped, releasing its inotify instance.
///
/// The thread used to have no way to end. Its loop was `for event in rx`, and the
/// sender lived inside the `Watcher` owned by that same thread's stack — so the
/// sender could not drop while the thread ran, the loop could not end, and the
/// thread held its kernel watch handle for the life of the process.
///
/// That is a leak in a long-running `kuserd` too, not only in tests: every sync
/// engine restart took another instance and never gave one back. `Linux
/// fs.inotify.max_user_instances` defaults to 128, so the 129th silently fails to
/// register.
///
/// Found on 2026-08-24 by consolidating the integration tests into one binary.
/// As 42 processes it was invisible — each exit reclaimed its instances. As one
/// process the 128 ran out partway through the suite and `vfs_watch` waited
/// forever for an event whose watcher had never registered.
#[must_use = "dropping this immediately stops the watcher; hold it for as long as \
              the watch should live"]
pub struct FsWatcherHandle {
    stop: Arc<std::sync::atomic::AtomicBool>,
    ready: watch::Receiver<FsWatchState>,
}

/// What the watcher thread has managed to do, as a subscriber can observe it.
///
/// It exists because *registered* was a fact only the log knew. `spawn_fs_watcher`
/// returns before its thread has created an inotify instance, so a caller that
/// subscribes and immediately writes a file can have the write land before there
/// is anything to catch it — no error, no frame, and nothing that says which of
/// the two happened. `VfsWatch`'s first frame is derived from this, so the answer
/// reaches the subscriber rather than only the operator reading logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsWatchState {
    /// The thread has not finished registering yet.
    Starting,
    /// The watch over `<base>/users/` is registered; changes under it are
    /// broadcast from here on.
    Watching,
    /// Registration failed. No change will ever be delivered.
    ///
    /// The reason travels with it for the same reason the state exists at all:
    /// each of the three failure sites already logs its `notify` error, and a
    /// log is not a place a subscriber can read. `Arc<str>` because every
    /// subscriber clones the state out of the `watch` channel.
    Failed(Arc<str>),
}

impl FsWatcherHandle {
    /// A receiver on the watcher's state, for handing to whoever needs to know
    /// whether the watch is up — `kuserd`'s `VfsWatch` handler, one per
    /// subscription. Read it with [`wait_until_watching`].
    pub fn state(&self) -> watch::Receiver<FsWatchState> {
        self.ready.clone()
    }
}

/// Resolve once the watch is registered, or report why it never will be.
///
/// `Ok(())` means a write under `<base>/users/` from this point on is observed.
/// It reads a *state*, not an event, so a caller that arrives after registration
/// gets the answer immediately rather than waiting for a transition that has
/// already happened.
///
/// `Err(reason)` is `Failed`, or a dropped sender — the watcher thread has ended,
/// so the watch is gone either way, and the caller's business is the same: say so
/// rather than wait. The reason is carried rather than reduced to a bool because
/// the one caller that matters, `kuserd`'s `VfsWatch` handler, puts it on the wire
/// for a client that cannot read this process's logs.
pub async fn wait_until_watching(
    rx: &mut watch::Receiver<FsWatchState>,
) -> Result<(), Arc<str>> {
    loop {
        match &*rx.borrow_and_update() {
            FsWatchState::Watching => return Ok(()),
            FsWatchState::Failed(reason) => return Err(Arc::clone(reason)),
            FsWatchState::Starting => {}
        }
        if rx.changed().await.is_err() {
            return Err(Arc::from(
                "the filesystem watcher stopped before the watch was registered",
            ));
        }
    }
}

impl Drop for FsWatcherHandle {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The files of a person's record database under `<base>/users/<user>/`: SQLite's main file
/// and the three it keeps beside it.
const RECORD_DB_FILES: [&str; 4] = ["records.db", "records.db-wal", "records.db-shm", "records.db-journal"];

/// Return `true` when `path` is a file of a person's record database: one of
/// [`RECORD_DB_FILES`] directly in a person's directory under one of `watch_dirs`, each a
/// spelling of `<base>/users/` (the path as given, and the path resolved, since a backend may
/// report either). A file of that name in a drive's tree is a file of the tree.
pub fn is_a_record_db_file(watch_dirs: &[&std::path::Path], path: &std::path::Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| RECORD_DB_FILES.contains(&n))
        && path.parent().and_then(std::path::Path::parent).is_some_and(|d| watch_dirs.contains(&d))
}

/// Return `true` when `path` is of a drive of the device's own, or of the record of them, in
/// a person's directory under one of `watch_dirs` ([`is_a_record_db_file`]). A device's own
/// drive syncs with nothing (RFC 0002), so a change there is no reason for a pass.
pub fn is_of_an_own_drive(watch_dirs: &[&std::path::Path], path: &std::path::Path) -> bool {
    let theirs = watch_dirs.iter().find_map(|dir| path.strip_prefix(dir).ok());
    theirs.is_some_and(|theirs| {
        kotton_store::runtime::user::own_drives::is_of_an_own_drive(&theirs.components().skip(1).collect::<std::path::PathBuf>())
    })
}

/// The directory in a person's own where the host they keep on this computer has its state.
pub const HOME_HOST_DIR: &str = "host";

/// Return `true` when `path` is in the state of a host kept on this computer, in a person's
/// directory under one of `watch_dirs` ([`is_a_record_db_file`]). It is another program's, and no
/// file of any drive's tree.
pub fn is_of_a_home_host(watch_dirs: &[&std::path::Path], path: &std::path::Path) -> bool {
    let theirs = watch_dirs.iter().find_map(|dir| path.strip_prefix(dir).ok());
    theirs.is_some_and(|theirs| theirs.components().nth(1).is_some_and(|part| part.as_os_str() == HOME_HOST_DIR))
}

/// Return `true` when a change to `paths` under `watch_dirs` (`<base>/users/`, as
/// [`is_a_record_db_file`] reads it) wakes the background pass: a change to anything but a
/// person's record database, the drives of the device's own ([`is_of_an_own_drive`]) and a host
/// kept here ([`is_of_a_home_host`]) does.
///
/// **A record write wakes a pass by its schema, not by the file** (kotton #450). The watcher
/// sees `records.db` change and cannot tell a note's write from an access-log record's, so
/// waking on it made every log record start a pass, and a pinned log a rhythm a host could
/// read. The store wakes the engine itself instead, after an insert or delete of any schema
/// but `access-log` (`kotton_record::SqliteRecordStore::with_write_signal`, given the
/// engine's [`SyncWake::wake_pending`] by `kuserd`'s record store cache), and a log record
/// rides the next pass that runs anyway. An event naming no path wakes, as every event did
/// before.
///
/// So nothing else that changes only `records.db` wakes a pass either, and none should: a
/// merge of rows from the log, which a pass makes; a table's creation or migration; the
/// cleanup of old tombstones; and the split and respelling of old tables when the store is
/// opened. None is a write of a row the person or an app made; the rows they touch were
/// already logged, or ride the next pass that runs anyway.
pub fn a_change_wakes_a_pass(watch_dirs: &[&std::path::Path], paths: &[std::path::PathBuf]) -> bool {
    let quiet = |p: &std::path::PathBuf| {
        is_a_record_db_file(watch_dirs, p) || is_of_an_own_drive(watch_dirs, p) || is_of_a_home_host(watch_dirs, p)
    };
    paths.is_empty() || !paths.iter().all(quiet)
}

pub fn spawn_fs_watcher(
    base_dir: std::path::PathBuf,
    engine: Arc<SyncEngine>,
    vfs_tx: tokio::sync::broadcast::Sender<VfsChangeFrame>,
) -> FsWatcherHandle {
    let watch_dir = base_dir.join("users");
    if !watch_dir.exists() {
        if let Err(e) = kotton_common::fs::create_dir_all_owner_only(&watch_dir) {
            tracing::warn!(
                error = %e,
                path = %watch_dir.display(),
                "fs_watcher: could not create users dir, skipping watch"
            );
            // A channel born in its final state, so a subscriber reads the
            // reason rather than a closed channel.
            let (_failed_tx, failed_rx) = watch::channel(FsWatchState::Failed(
                Arc::from(format!(
                    "could not create {}: {e}",
                    watch_dir.display()
                )),
            ));
            return FsWatcherHandle {
                stop: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                ready: failed_rx,
            };
        }
    }

    // Resolved once, now the directory exists, so a backend that reports resolved paths (a
    // symlinked base, macOS's `/private` under `/var`) is matched too. Should it not resolve
    // (the directory removed under us), the path as given is the only spelling matched; the
    // watch below then fails on that directory and says so.
    let resolved_dir = std::fs::canonicalize(&watch_dir).ok().filter(|r| *r != watch_dir);

    let (ready_tx, ready_rx) = watch::channel(FsWatchState::Starting);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);

    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = match notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        }) {
            Ok(w) => w,
            Err(e) => {
                // `error`, not `warn`: nothing recovers from this and nothing else
                // reports it. A caller waiting on VfsChanged waits forever, which
                // is how the inotify exhaustion above presented — as a hang.
                tracing::error!(error = %e, "fs_watcher: failed to create watcher; no VFS change events will be delivered");
                let _ = ready_tx.send(FsWatchState::Failed(Arc::from(format!(
                    "could not create a filesystem watcher: {e}"
                ))));
                return;
            }
        };

        if let Err(e) = watcher.watch(&watch_dir, RecursiveMode::Recursive) {
            tracing::error!(error = %e, path = %watch_dir.display(), "fs_watcher: failed to watch path; no VFS change events will be delivered");
            let _ = ready_tx.send(FsWatchState::Failed(Arc::from(format!(
                "could not watch {}: {e}",
                watch_dir.display()
            ))));
            return;
        }

        tracing::info!(path = %watch_dir.display(), "fs_watcher: watching for changes");
        // The same fact the line above tells an operator, told to subscribers.
        let _ = ready_tx.send(FsWatchState::Watching);
        let watch_dirs: Vec<&std::path::Path> =
            std::iter::once(watch_dir.as_path()).chain(resolved_dir.as_deref()).collect();

        loop {
            // A timed receive rather than `for … in rx`, so the thread can notice
            // the handle was dropped. The blocking form could never return: the
            // sender is owned by `watcher`, which is owned by this stack.
            // The channel carries `Result<Event, notify::Error>`, so the outer
            // Result is the receive and the inner one is the watch.
            let event_result = match rx.recv_timeout(std::time::Duration::from_millis(250)) {
                Ok(inner) => inner,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if thread_stop.load(std::sync::atomic::Ordering::Relaxed) {
                        tracing::debug!("fs_watcher: handle dropped, releasing watch");
                        break;
                    }
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            match event_result {
                Ok(event) => {
                    if matches!(
                        event.kind,
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                    ) {
                        if a_change_wakes_a_pass(&watch_dirs, &event.paths) {
                            tracing::debug!(?event.kind, "fs_watcher: change detected, waking sync engine");
                            engine.wake_background();
                        }

                        // Broadcast to VfsWatch subscribers (RFC-0017).
                        let kind = match event.kind {
                            EventKind::Create(_) => VfsChangeKind::Created,
                            EventKind::Remove(_) => VfsChangeKind::Deleted,
                            _ => VfsChangeKind::Modified,
                        };
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        // No frame for a person's record database: its files are not
                        // files of any drive's tree, and a frame per record write would
                        // tell a `VfsWatch` subscriber, at `Remote` and the sync sidecar
                        // among them, when each access-log record was written (kotton #450).
                        // Nor for a drive of the device's own: that sidecar syncs on a frame.
                        // Nor for a host kept here, which writes as other devices send it things.
                        let told = |p: &&std::path::PathBuf| {
                            !is_a_record_db_file(&watch_dirs, p)
                                && !is_of_an_own_drive(&watch_dirs, p)
                                && !is_of_a_home_host(&watch_dirs, p)
                        };
                        for path in event.paths.iter().filter(told) {
                            let _ = vfs_tx.send((
                                path.to_string_lossy().into_owned(),
                                kind.clone(),
                                now,
                            ));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "fs_watcher: watch error");
                }
            }
        }
        // `watcher` drops here, which is what returns the inotify instance.
    });

    FsWatcherHandle {
        stop,
        ready: ready_rx,
    }
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;
    use kotton_store::runtime::user::UserStore;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A host for the scheduling tests.
    ///
    /// Not a stand-in for `kuserd`'s `DaemonUserResources` — these four tests are
    /// about *when* a maintenance pass is due, which is engine-internal clock logic
    /// the host plays no part in. The tests that do depend on real host behaviour
    /// (peer eligibility, packing) stayed in `kuserd` against the real one, because
    /// there a second implementation could drift and pass while the shipped one
    /// fails.
    struct TestHost {
        users: Mutex<HashMap<String, Arc<UserStore>>>,
        base: std::path::PathBuf,
        secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync>,
    }

    #[async_trait::async_trait]
    impl crate::UserResources for TestHost {
        fn user_ids(&self) -> Vec<String> {
            self.users.lock().unwrap().keys().cloned().collect()
        }
        fn user_store(&self, user_id: &str) -> Option<Arc<UserStore>> {
            self.users.lock().unwrap().get(user_id).cloned()
        }
        fn record_store(&self, user_id: &str) -> anyhow::Result<Arc<kotton_record::SqliteRecordStore>> {
            Ok(Arc::new(kotton_record::open::user_record_store(
                &self.base, user_id, self.secrets.as_ref(),
            )?))
        }
        async fn agent_db(&self, _user_id: &str) -> Option<Arc<sqlx::SqlitePool>> {
            None
        }
    }

    #[async_trait::async_trait]
    impl crate::PeerLinks for TestHost {
        async fn open_peer_client(
            &self,
            _node: kotton_wire::peer::PairedNode,
            _user_id: &str,
            _loaded: Option<&UserStore>,
        ) -> anyhow::Result<kotton_peer::KottonPeerObjectStorage> {
            // These four tests never dial: maintenance packs a local mount. A panic
            // here is the assertion that that stays true.
            unreachable!("maintenance scheduling must not open a peer link")
        }
    }
    // `resources` is an `Arc<DaemonUserResources>`; the methods are the trait's.
    
    // Only the tests need this now: they build the daemon's host, so they name
    // daemon types on purpose. The engine's own body no longer names any.
    

    /// Returns the registry too — the engine holds a clone of the same one, so a
    /// test that needs alice's runtime must be handed the registry she was
    /// registered into rather than making an empty one of its own.
    pub(super) async fn engine() -> (
        tempfile::TempDir,
        Arc<DeviceRuntime>,
        Arc<SyncEngine>,
        Arc<dyn crate::SyncHost>,
    ) {
        let mut users: HashMap<String, Arc<UserStore>> = HashMap::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> =
            Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(
            dir.path().to_owned(),
            kotton_device::config::RuntimeConfig::default(),
            secrets,
        )
        .await
        .expect("DeviceRuntime");
        // `UserStore::create`, not the daemon's `create_user`: that lives on
        // `kuserd`'s `DeviceUsers` extension trait, and this is a real store with
        // real keys built through `store`'s own public constructor.
        let alice_rt = Arc::new(
            UserStore::create(
                "alice",
                "did:key:zAlice",
                dir.path().join("users").join("alice"),
                // With a log key, as an unlocked person's store has: without one
                // a pass packs nothing into a log, and the hand-over tests would
                // be asking a store that cannot answer them.
                kotton_store::runtime::keys::UserKeys::new(Some([7u8; 32]))
                    .with_log("did:key:zAlice", &[3u8; 32]),
                &kotton_store::LocalShelves(kotton_fs::provider::os::OsFilesystem::new()),
            )
            .expect("create user store"),
        );
        users.insert("alice".to_string(), alice_rt);
        let rt = Arc::new(rt);

        let db = Arc::new(
            kotton_record::open_sqlite(&dir.path().join("agent.db"))
                .await
                .expect("db"),
        );
        let resources: Arc<dyn crate::SyncHost> = Arc::new(TestHost {
            users: Mutex::new(users),
            base: dir.path().to_owned(),
            secrets: rt.secrets_arc(),
        });
        let engine = SyncEngine::new(
            Arc::clone(&db),
            Arc::clone(&rt),
            Arc::clone(&resources) as Arc<dyn crate::SyncHost>,
        );
        (dir, rt, engine, resources)
    }

    /// **A pass that ends before anyone waits on it is still seen to end.**
    /// carol is not resident and owes nothing: her pass's worker tells
    /// nothing and ends, before `await_job` is asked, and `await_job` answers
    /// how it ended rather than waiting out its time.
    #[tokio::test]
    async fn a_pass_that_ended_before_anyone_waited_is_seen_to_end() {
        let (_dir, _rt, engine, _resources) = engine().await;
        let (job, _) = engine.enqueue("carol").await;
        // The worker runs to its end before anything waits on the job.
        tokio::time::sleep(Duration::from_millis(200)).await;
        match engine.await_job(&job, Duration::from_secs(5)).await {
            AwaitResult::Complete(_) | AwaitResult::Failed(_) => {}
            AwaitResult::Timeout => panic!("a pass that had ended was not seen to end"),
            AwaitResult::NotFound => panic!("the job was not kept"),
        }
    }

    /// A pass running for one person is one for them and for nobody else, and none once it ends.
    #[tokio::test]
    async fn a_pass_running_for_a_person_is_theirs_alone() {
        let (_dir, _rt, engine, _resources) = engine().await;
        let key = ("bob".to_string(), "aa/personal".to_string());
        engine.running.lock().unwrap().insert(key.clone());
        assert_eq!(["bob", "carol"].map(|who| engine.is_syncing(who)), [true, false]);
        engine.running.lock().unwrap().remove(&key);
        assert!(!engine.is_syncing("bob"));
    }

    /// **A pass asked for while one runs goes once that one has ended**, and one pass goes for all that
    /// were asked for meanwhile: each of them ends when it does, and none before.
    #[tokio::test]
    async fn a_pass_asked_for_while_one_runs_goes_after_it_and_once_for_all() {
        let (_dir, _rt, engine, _resources) = engine().await;
        let key = ("bob".to_string(), "aa/personal".to_string());
        engine.running.lock().unwrap().insert(key.clone());
        let mut asked = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let (engine, key) = (Arc::clone(&engine), key.clone());
            asked.spawn(async move { engine.its_turn(&key).await });
        }
        let a_moment = Duration::from_millis(100);
        assert!(tokio::time::timeout(a_moment, asked.join_next()).await.is_err(), "one did not wait for the pass");
        engine.end_pass(&key);
        let next = tokio::time::timeout(Duration::from_secs(10), asked.join_next()).await.expect("one goes");
        assert!(next.unwrap().unwrap());
        assert!(tokio::time::timeout(a_moment, asked.join_next()).await.is_err(), "another ended before the one that goes for it");
        engine.end_pass(&key);
        for _ in 0..2 {
            let went = tokio::time::timeout(Duration::from_secs(10), asked.join_next()).await.expect("they end");
            assert!(!went.unwrap().unwrap(), "a second went");
        }
        assert!(!engine.is_syncing("bob"));
    }

    /// **`SyncDrives` answers before the telling** (kottonllc/kotton#977). bob
    /// owes a withdrawal to a drive that is reached and never answers.
    /// `enqueue` answers before the drive is dialled; the pass's worker dials
    /// it, and the job ends only once that telling has, with the withdrawal
    /// still owed.
    #[tokio::test]
    async fn an_asked_for_pass_answers_before_it_tells_a_withdrawal_owed() {
        let (dir, rt, engine, _resources) = engine().await;
        // The device tables, on the engine's own database file.
        let db = kotton_device::db::open_machine_db(dir.path().join("agent.db")).await.expect("migrated");
        // bob holds his identity and a device key here, and is not resident:
        // his pass follows no vault, and its worker still tells what is owed.
        {
            use kotton_device::users::DeviceUsers as _;
            rt.create_user("bob", "canyon-orbit-velvet-fish-hospital").await.expect("bob");
        }
        // A drive that is reached and says nothing: a socket that reads what
        // comes and answers none of it.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("socket");
        let at = silent.local_addr().unwrap();
        let (dialled_tx, mut dialled) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while silent.recv_from(&mut buf).await.is_ok() {
                let _ = dialled_tx.send(());
            }
        });
        // The drive's vault key (RFC 8032, test 1's public key) and its DID.
        let vault: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
            0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ];
        sqlx::query(
            "INSERT INTO paired_nodes (id, user_id, device_did, public_key, addresses, paired_at, posture) \
             VALUES ('vault', 'bob', 'did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw', ?, ?, 0, 'blind-storage')",
        )
        .bind(vault.as_slice())
        .bind(format!("[\"{at}\"]"))
        .execute(&db)
        .await
        .expect("the drive's row");
        let db = Arc::new(db);
        kotton_peer::daemon::drives::record(&db, "bob", &vault).await.expect("the drive record");
        sqlx::query(
            "INSERT INTO withdrawals_owed (user_id, vault_key, public_key, device_did, said_at_ms) \
             VALUES ('bob', ?, ?, 'did:key:zLaptop', 1000)",
        )
        .bind(vault.as_slice())
        .bind([6u8; 32].as_slice())
        .execute(db.as_ref())
        .await
        .expect("a withdrawal owed");

        let asked = Instant::now();
        let (job, _) = engine.enqueue("bob").await;
        let answered = asked.elapsed();
        // Nothing has yielded since the answer: the worker has not run yet.
        assert!(dialled.try_recv().is_err(), "the drive was dialled before SyncDrives answered");
        assert!(answered < Duration::from_secs(1), "SyncDrives waited {answered:?} for the telling");
        let ended = engine.await_job(&job, Duration::from_secs(60)).await;
        assert!(!matches!(ended, AwaitResult::Timeout | AwaitResult::NotFound), "the job did not end");
        assert!(dialled.try_recv().is_ok(), "the job ended before its worker told the drive owed");
        let owed = kotton_device::users::drive_devices::owed(&db, "bob").await.expect("the queue reads");
        assert_eq!(owed.len(), 1, "a drive that said nothing is owed the withdrawal still");
    }

    /// Age `user_id`'s maintenance clock past the interval, so a pass is due.
    ///
    /// First sight deliberately starts the clock rather than firing (daemon
    /// startup is the worst moment to take a mount), so a test that wants the
    /// pass to run has to say the mount has been sitting there a while.
    fn make_due(engine: &Arc<SyncEngine>, user_id: &str) {
        let overdue = Instant::now()
            .checked_sub(Duration::from_secs(MAINTENANCE_INTERVAL_SECS + 1))
            .expect("clock far enough from process start to age");
        engine
            .last_maintenance
            .lock()
            .unwrap()
            .insert(user_id.to_string(), overdue);
    }

    /// Maintenance does not fire the moment it first sees a mount.
    ///
    /// Measured: the pass costs ~20 ms on a quiet machine and **25 s** when it
    /// runs against a starting daemon — starved while holding the mount lock,
    /// with nothing to do (0 segments scanned, 1 row exported). Firing at t=0
    /// put the most expensive possible moment first.
    #[tokio::test]
    async fn a_newly_seen_mount_is_not_maintained_immediately() {
        let (_dir, _rt, engine, _resources) = engine().await;

        engine.maintain_quiet_users().await;
        assert!(
            engine.last_maintenance_at("alice").is_none(),
            "a mount first seen this tick must not be maintained on that tick"
        );

        // Started, not skipped: once the clock says it is due, it runs.
        make_due(&engine, "alice");
        engine.maintain_quiet_users().await;
        assert!(
            engine.last_maintenance_at("alice").is_some(),
            "a mount that has gone an interval without maintenance must be maintained"
        );
    }

    /// The defect this exists for: loose objects were never packed, so the log
    /// was never built, never snapshotted and never compacted. Slice 5's
    /// mechanism shipped and nothing called it.
    ///
    /// A maintenance pass turns writes into a packed, committed store.
    #[tokio::test]
    async fn maintenance_packs_a_mount_that_nothing_else_would_have_packed() {
        let (_dir, _rt, engine, resources) = engine().await;
        let user_rt = resources.user_store("alice").expect("user runtime");

        for i in 0..3 {
            user_rt
                .write_file(&format!("/notes/{i}.md"), b"something worth keeping")
                .await
                .expect("write");
        }

        engine.maintain_one("alice").await;

        // The files survive the pass — the point is that they moved into packs,
        // not that maintenance is destructive.
        for i in 0..3 {
            assert_eq!(
                user_rt
                    .read_file(&format!("/notes/{i}.md"))
                    .await
                    .expect("read after maintenance"),
                b"something worth keeping",
                "maintenance must not lose a file it packed"
            );
        }
    }

    /// Every event logged while it is the default subscriber: its level, its
    /// message, and what its `error` says.
    #[derive(Clone, Default)]
    #[allow(clippy::type_complexity)]
    struct Logged(Arc<Mutex<Vec<(tracing::Level, String, String)>>>);

    impl Logged {
        /// The level and the error of each event whose message begins with `message`.
        fn said(&self, message: &str) -> Vec<(tracing::Level, String)> {
            let events = self.0.lock().unwrap();
            events.iter().filter(|(_, m, _)| m.starts_with(message)).map(|(l, _, e)| (*l, e.clone())).collect()
        }
    }

    impl tracing::Subscriber for Logged {
        fn register_callsite(&self, _: &'static tracing::Metadata<'static>) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(String, String);
            impl tracing::field::Visit for Fields {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    match field.name() {
                        "message" => self.0 = format!("{value:?}"),
                        "error" => self.1 = format!("{value:?}"),
                        _ => {}
                    }
                }
            }
            let mut fields = Fields(String::new(), String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push((*event.metadata().level(), fields.0, fields.1));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// **A pass that fails says why, and a compaction that steps aside for a
    /// write is no warning** (kotton #1209, #1216).
    ///
    /// While a file is being written the pass steps aside, said at debug; the
    /// next pass, with the write done, says neither. Then the directory the
    /// store rests in is taken away: packing, the snapshot and compaction each
    /// fail, and the warning of each carries the cause beneath the pass's own
    /// words, and never where the directory was.
    #[tokio::test]
    async fn a_failed_pass_says_why_and_a_compaction_that_stepped_aside_is_no_warning() {
        let (dir, rt, unkeyed, resources) = engine().await;
        let user_rt = resources.user_store("alice").expect("user runtime");
        // Compaction comes after the snapshot, which opens alice's records, so
        // this host holds the key they are under.
        let secrets = kotton_secret::MemorySecrets::new();
        let master = kotton_common::crypto::kdf_labels::master_secret_keychain_key("alice");
        kotton_sys::secret::SecretsStore::set_secret(&secrets, &master, &"09".repeat(32)).expect("alice's key");
        let host = TestHost {
            users: Mutex::new(HashMap::from([("alice".to_string(), Arc::clone(&user_rt))])),
            base: dir.path().to_owned(),
            secrets: Arc::new(secrets),
        };
        let engine = SyncEngine::new(Arc::clone(&unkeyed.db), rt, Arc::new(host));
        user_rt.write_file("/notes/a.md", b"something worth keeping").await.expect("write");
        engine.maintain_one("alice").await;
        let (failed, aside) = ("maintenance: compaction failed", "maintenance: compaction stepped aside");

        let logged = Logged::default();
        let _logging = tracing::subscriber::set_default(logged.clone());
        let store = user_rt.get_remote("local").expect("the local mount");
        let mut sink = store.begin_stream(std::path::Path::new("notes/b.md")).await.unwrap().expect("a sink");
        sink.push(b"being written").await.unwrap();
        engine.maintain_one("alice").await;
        assert_eq!(logged.said(aside), [(tracing::Level::DEBUG, String::new())]);
        assert_eq!(logged.said(failed), []);

        sink.commit().await.unwrap();
        drop(sink);
        engine.maintain_one("alice").await;
        assert_eq!(logged.said(aside).len(), 1, "a pass with no write beside it stepped aside");
        assert_eq!(logged.said(failed), []);

        std::fs::remove_dir_all(user_rt.base_dir().join("data")).unwrap();
        engine.maintain_one("alice").await;
        for (message, begins) in [
            ("maintenance: packing failed", "packing pass on mount 'local': "),
            ("maintenance: snapshot failed", ""),
            (failed, "compaction pass on mount 'local': "),
        ] {
            let said = logged.said(message);
            let [(tracing::Level::WARN, why)] = &said[..] else { panic!("{message}: {said:?}") };
            assert!(why.starts_with(begins), "{message}: {why}");
            assert!(why.contains("the store's root is missing"), "{message}: the cause is not said: {why}");
            assert!(!why.contains(&*dir.path().to_string_lossy()), "{message}: the line says where the store was: {why}");
        }
    }

    /// Maintenance and sync must never hold one mount at once: a packing pass
    /// writes packs before committing a manifest, and to the compactor those are
    /// indistinguishable from crash debris.
    ///
    /// The claim being tested is the *mount's* lock, not a set private to this
    /// engine. The earlier version of this test held a `maintaining` set that the
    /// manual `SyncMount` path never consulted, so it passed while maintenance
    /// ran on top of a user's sync and lost a record.
    #[tokio::test]
    async fn a_mount_held_by_anyone_is_not_maintained() {
        let (_dir, rt, engine, _users) = engine().await;
        make_due(&engine, "alice");

        // Whoever holds it — another maintenance pass, a background sync, or a
        // sync the user triggered over IPC — takes the same lock.
        let held = rt.lock_mount("alice", "local").await;

        engine.maintain_quiet_users().await;
        assert!(
            engine.last_maintenance_at("alice").is_none(),
            "a mount someone else holds must not be maintained underneath them"
        );

        // And it is deferred, not abandoned: the next tick picks it up.
        drop(held);
        engine.maintain_quiet_users().await;
        assert!(
            engine.last_maintenance_at("alice").is_some(),
            "maintenance must resume once the mount is free"
        );
    }

    /// **A hand-over is packed whatever the maintenance clock says**
    /// (`TASK-a-hand-over-is-not-in-the-log-until-the-next-packing-pass`).
    ///
    /// The mount was seen a moment ago and the machine is busy, so by the clock
    /// nothing is due — and the control shows that is so: the write stays loose.
    /// Once a hand-over is said to have landed, the same call packs it into the
    /// log, and only packs: the snapshot and the compaction keep their clock.
    #[tokio::test]
    async fn a_hand_over_is_packed_whatever_the_maintenance_clock_says() {
        let (_dir, _rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");

        // First sight starts the clock; the engine was made a moment ago, so the
        // machine is not idle either. Nothing is due by any rule but this one.
        engine.maintain_quiet_users().await;
        alice.write_file("/Inbox/beach.jpg", b"a photo of the beach").await.expect("write");
        engine.maintain_quiet_users().await;
        assert_eq!(
            alice.file_logged("/Inbox/beach.jpg").await.expect("logged"),
            None,
            "control: with nothing due and no hand-over, the write must still be loose"
        );

        engine.hand_over_landed("alice");
        engine.maintain_quiet_users().await;
        assert!(
            alice.file_logged("/Inbox/beach.jpg").await.expect("logged").is_some(),
            "a hand-over must be in the log after the next maintenance, whatever its clock"
        );
        assert!(!engine.hand_over_waiting("alice"), "a hand-over packed is no longer waiting");
        assert!(
            engine.last_maintenance_at("alice").is_none(),
            "a hand-over packs and nothing more: the snapshot and compaction keep their own clock"
        );
    }

    /// **A hand-over does not pack on top of another writer** — Done-when's
    /// *without a packing pass running on top of another writer of the mount*.
    /// It waits, still marked, and is packed once the mount is free.
    #[tokio::test]
    async fn a_hand_over_waits_for_a_mount_another_writer_holds() {
        let (_dir, rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");
        alice.write_file("/Inbox/beach.jpg", b"a photo of the beach").await.expect("write");
        engine.hand_over_landed("alice");

        let held = rt.lock_mount("alice", "local").await;
        engine.maintain_quiet_users().await;
        assert_eq!(
            alice.file_logged("/Inbox/beach.jpg").await.expect("logged"),
            None,
            "a mount another writer holds must not be packed underneath it"
        );
        assert!(engine.hand_over_waiting("alice"), "a deferred hand-over must stay marked");

        drop(held);
        engine.maintain_quiet_users().await;
        assert!(
            alice.file_logged("/Inbox/beach.jpg").await.expect("logged").is_some(),
            "the hand-over must be packed once the mount is free"
        );
    }

    /// **A mark for a person whose store is not resident does not outlive the
    /// next maintenance.** Someone who locks before their pack drops out of
    /// the resident users; were their mark kept, nothing would clear it and the
    /// loop would retry each second until they unlocked.
    #[tokio::test]
    async fn a_hand_over_mark_for_a_person_not_resident_is_dropped() {
        let (_dir, _rt, engine, _resources) = engine().await;
        engine.hand_over_landed("carol");
        assert!(engine.hand_over_waiting("carol"), "the mark is set before maintenance");

        engine.maintain_quiet_users().await;
        assert!(
            !engine.hand_over_waiting("carol"),
            "a mark for a person with no resident store must be dropped"
        );
        assert!(!engine.any_waiting(), "and nothing is left to retry for");
    }

    /// **The bound**: on an engine whose loop runs, a hand-over is in the log
    /// within seconds — not at the five-minute tick, and not after the hour.
    ///
    /// The loop is given time to park on its wait first, so the wake is what
    /// moves it: without [`SyncEngine::hand_over_landed`]'s wake the loop
    /// sleeps to its tick and this fails at its deadline.
    ///
    /// The deadline is thirty seconds, not five, because what fills it is the
    /// pack, and a pack is slow in an unoptimised build: measured 2026-10-08,
    /// 4.8 s for two small files in `kuserd`'s test build. That is the pass's
    /// own cost, the same a later pass would pay; what this holds is that the
    /// pass starts now rather than at a tick 300 s off.
    #[tokio::test]
    async fn a_hand_over_is_in_the_log_within_seconds_on_a_running_engine() {
        let (_dir, _rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");
        Arc::clone(&engine).spawn_background();
        tokio::time::sleep(Duration::from_millis(300)).await;

        alice.write_file("/Inbox/beach.jpg", b"a photo of the beach").await.expect("write");
        engine.hand_over_signal().landed("alice");

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if alice.file_logged("/Inbox/beach.jpg").await.expect("logged").is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "a hand-over was not in the log within thirty seconds of landing"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Write `/notes/a.md`, delete it, and say how many content packs are on
    /// alice's shelf.
    async fn deleted_note(alice: &UserStore) -> usize {
        alice.write_file("/notes/a.md", &[7u8; 100_000]).await.expect("write");
        alice.delete_file("/notes/a.md").await.expect("delete");
        content_packs(alice).await
    }

    async fn content_packs(alice: &UserStore) -> usize {
        let shelf = alice.get_remote("local").expect("alice's mount");
        let packs = shelf.list_sealed(std::path::Path::new(kotton_store::packed::PACK_PREFIX)).await.expect("listed");
        packs.iter().filter(|m| kotton_store::packed::is_content_pack(&m.key)).count()
    }

    async fn delete_all_now(alice: &UserStore) {
        let ids: Vec<String> = alice.deleted_files().await.expect("deleted").into_iter().map(|f| f.id).collect();
        assert!(!ids.is_empty(), "nothing is kept");
        alice.delete_now(&ids).await.expect("deleted for good");
    }

    /// **What is owed removal goes at first sight of a mount**, so what was
    /// owed when the daemon stopped goes when it starts; after that at once
    /// where a removal is signalled, whatever the maintenance clock says, and
    /// not beside another writer of the mount.
    #[tokio::test]
    async fn what_is_owed_removal_goes_at_first_sight_and_when_signalled() {
        let (_dir, rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");
        assert!(deleted_note(&alice).await > 0);
        delete_all_now(&alice).await;
        engine.maintain_quiet_users().await;
        assert_eq!(content_packs(&alice).await, 0, "still here after first sight");

        assert!(deleted_note(&alice).await > 0);
        delete_all_now(&alice).await;
        engine.maintain_quiet_users().await;
        assert!(content_packs(&alice).await > 0, "control: nothing is due and nothing was signalled");
        engine.removal_owed("alice");
        let held = rt.lock_mount("alice", "local").await;
        engine.maintain_quiet_users().await;
        assert!(content_packs(&alice).await > 0, "removed underneath another writer");
        drop(held);
        assert!(engine.any_waiting());
        engine.maintain_quiet_users().await;
        assert_eq!(content_packs(&alice).await, 0, "still here after the signal");
        assert!(!engine.any_waiting());
        assert!(engine.last_maintenance_at("alice").is_none(), "a removal ran the whole of maintenance");

        // The hourly pass does it too, of its own accord.
        assert!(deleted_note(&alice).await > 0);
        delete_all_now(&alice).await;
        make_due(&engine, "alice");
        engine.maintain_quiet_users().await;
        assert_eq!(content_packs(&alice).await, 0, "still here after maintenance");
    }

    /// **A file is let go of at its term by the same passes**, and its bytes
    /// with it, and not a second before.
    #[tokio::test]
    async fn a_deleted_file_is_let_go_of_at_its_term() {
        let (_dir, _rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");
        assert!(deleted_note(&alice).await > 0);
        let expires = alice.deleted_files().await.expect("deleted")[0].expires;
        engine.let_go("alice", expires - 1).await;
        assert_eq!(alice.deleted_files().await.expect("deleted").len(), 1);
        engine.let_go("alice", expires).await;
        assert!(alice.deleted_files().await.expect("deleted").is_empty());
        assert_eq!(content_packs(&alice).await, 0);
    }

    /// **Maintenance keeps up the drives of the device's own and dials nothing for them**
    /// (`TestHost` ends the case at a dial): for a person with no storage,
    /// the pass packs one and lets go of its deleted files at their term. The engine is handed no store by it: alice's mounts are what they were.
    #[tokio::test]
    async fn maintenance_reaches_own_drives_and_dials_nothing_for_them() {
        let (dir, _rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");
        assert!(alice.enrolled_targets().is_empty(), "the premise: no storage");
        let mounts = alice.list_remotes();
        let shelves = kotton_store::LocalShelves(kotton_fs::provider::os::OsFilesystem::new());
        let desk = alice.make_own_drive("Desk", &shelves).expect("made").id;
        let rests = std::fs::read_dir(dir.path().join("users/alice/drives")).unwrap().next().unwrap().unwrap().path();
        let packs = || {
            let Ok(packs) = std::fs::read_dir(rests.join("_pack")) else { return 0 };
            packs.filter(|pack| pack.as_ref().unwrap().file_name().to_string_lossy().starts_with("c-")).count()
        };
        let tree = alice.own_drive(&desk).expect("open");
        tree.write_file("/a.md", &[7u8; 100_000]).await.expect("write");
        assert_eq!(packs(), 0, "control: nothing has packed it");

        make_due(&engine, "alice");
        engine.maintain_quiet_users().await;
        assert!(packs() > 0, "maintenance did not pack the drive");

        tree.delete_file("/a.md").await.expect("delete");
        let expires = tree.deleted_files().await.expect("deleted")[0].expires;
        engine.let_go("alice", expires - 1).await;
        assert_eq!(tree.deleted_files().await.expect("deleted").len(), 1);
        engine.let_go("alice", expires).await;
        assert!(tree.deleted_files().await.expect("deleted").is_empty());
        assert_eq!(packs(), 0, "its bytes are still here");
        assert_eq!(alice.list_remotes(), mounts);
    }

    /// **What removes in a drive of the device's own starts no pass** (RFC 0002: it syncs with
    /// nothing). With the store wired to the engine as the daemon's registry wires it, a delete,
    /// a folder's delete, a replace, a streamed replace and a delete for good each leave the
    /// loop's wait pending, and the loop owes nothing it would retry. What they left owed goes
    /// the next time the loop comes round. The same delete in `data` ends the wait.
    #[tokio::test]
    async fn a_removal_in_a_drive_of_the_devices_own_starts_no_pass_and_goes_at_the_next_loop() {
        use std::future::Future as _;
        use std::task::{Context, Poll, Waker};
        let (dir, _rt, engine, resources) = engine().await;
        let alice = resources.user_store("alice").expect("alice's store");
        alice.on_removal_owed(engine.removal_signal());
        let shelves = kotton_store::LocalShelves(kotton_fs::provider::os::OsFilesystem::new());
        let desk = alice.make_own_drive("Desk", &shelves).expect("made").id;
        let rests = std::fs::read_dir(dir.path().join("users/alice/drives")).unwrap().next().unwrap().unwrap().path();
        let packs = || {
            let Ok(packs) = std::fs::read_dir(rests.join("_pack")) else { return 0 };
            packs.filter(|pack| pack.as_ref().unwrap().file_name().to_string_lossy().starts_with("c-")).count()
        };
        let tree = alice.own_drive(&desk).expect("open");
        // First sight starts the clock, so nothing below is due.
        engine.maintain_quiet_users().await;

        // The wait the loop holds, registered before the verbs: a wake is not kept.
        let turn = engine.next_turn(std::future::pending());
        tokio::pin!(turn);
        let mut waits = || turn.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(waits(), Poll::Pending);

        let body = [7u8; 100_000];
        for path in ["/a.md", "/trip/b.md", "/c.md", "/d.md"] {
            tree.write_file(path, &body).await.expect("write");
        }
        tree.delete_file("/a.md").await.expect("delete");
        assert_eq!(waits(), Poll::Pending, "a delete");
        tree.delete_dir("/trip").await.expect("delete a folder");
        assert_eq!(waits(), Poll::Pending, "a folder's delete");
        tree.replace_file("/c.md", b"replaced").await.expect("replace");
        assert_eq!(waits(), Poll::Pending, "a replace");
        let was = tree.content_id("/d.md").await.expect("looked up").expect("a file");
        let mut sink = tree.begin_new_file_write("/d.md").await.expect("begun").expect("it streams");
        sink.push(b"streamed").await.expect("push");
        sink.commit_over(&was, true).await.expect("streamed over");
        // No bytes are removed beside a write still held open.
        drop(sink);
        assert_eq!(waits(), Poll::Pending, "a streamed replace");
        let ids: Vec<String> = tree.deleted_files().await.expect("deleted").into_iter().map(|f| f.id).collect();
        assert_eq!(ids.len(), 4, "the premise: each verb kept what it removed");
        // Nothing left live, so every pack of content here is of what was removed.
        for path in ["/c.md", "/d.md"] {
            tree.delete_file(path).await.expect("delete");
        }
        let ids: Vec<String> = tree.deleted_files().await.expect("deleted").into_iter().map(|f| f.id).collect();
        tree.delete_now(&ids).await.expect("deleted for good");
        assert_eq!(waits(), Poll::Pending, "a delete for good");
        assert!(!engine.any_waiting(), "the loop would retry");
        assert!(packs() > 0, "control: the loop has not come round");

        engine.maintain_quiet_users().await;
        assert_eq!(packs(), 0, "still here after the loop came round");
        assert!(engine.last_maintenance_at("alice").is_none(), "a removal ran the whole of maintenance");
        assert_eq!(waits(), Poll::Pending, "the removal itself");

        alice.write_file("/a.md", &body).await.expect("write");
        alice.delete_file("/a.md").await.expect("delete");
        assert_eq!(waits(), Poll::Ready(Turn::Woken), "control: `data` is wired to the engine");
    }

    /// And when nothing is in the way it does run — otherwise the tests above
    /// would pass on a pass that never fires at all.
    #[tokio::test]
    async fn a_quiet_user_is_maintained() {
        let (_dir, _rt, engine, _resources) = engine().await;
        make_due(&engine, "alice");
        engine.maintain_quiet_users().await;
        assert!(
            engine.last_maintenance_at("alice").is_some(),
            "a quiet mount must actually be maintained"
        );
    }
}

#[cfg(test)]
mod fs_watch_readiness_tests {
    use super::maintenance_tests::engine;
    use super::*;

    /// **A change to a person's record database wakes no pass** (kotton #450): the watcher
    /// cannot tell an access-log record's write from a note's, so the store wakes the engine by
    /// schema instead. A change to the person's tree wakes, as does an event naming both, or
    /// none, and a file named `records.db` anywhere but beside a person's other databases. The
    /// directory is matched as given and as resolved, since a backend may report either.
    #[test]
    fn a_change_to_the_record_database_alone_wakes_no_pass() {
        let users = std::path::Path::new("/base/users");
        let resolved = std::path::Path::new("/private/base/users");
        let dirs = [users, resolved];
        let at = |p: &str| users.join(p);
        for quiet in RECORD_DB_FILES {
            let quiet = format!("alice/{quiet}");
            assert!(!a_change_wakes_a_pass(&dirs, &[at(&quiet)]), "{quiet} woke a pass");
            assert!(!a_change_wakes_a_pass(&dirs, &[resolved.join(&quiet)]), "{quiet}, resolved");
        }
        assert!(a_change_wakes_a_pass(&[users], &[resolved.join("alice/records.db")]), "unresolved");
        assert!(!a_change_wakes_a_pass(&dirs, &[at("alice/records.db"), at("alice/records.db-wal")]));
        assert!(a_change_wakes_a_pass(&dirs, &[at("alice/store/files/a.txt")]));
        assert!(a_change_wakes_a_pass(&dirs, &[at("alice/records.db"), at("alice/store/files/a.txt")]));
        assert!(a_change_wakes_a_pass(&dirs, &[at("alice/store/files/records.db")]), "a file of the tree");
        assert!(a_change_wakes_a_pass(&dirs, &[]));
    }

    /// **A change in a drive of the device's own wakes no pass**: such a drive syncs with
    /// nothing (RFC 0002). Nor does one to the record of them. A change to `data` does, and one
    /// to a folder called `drives` in it.
    #[test]
    fn a_change_in_a_drive_of_the_devices_own_wakes_no_pass() {
        let users = std::path::Path::new("/base/users");
        let at = |p: &str| users.join(p);
        for quiet in ["drives", "drives/0f/_pack/c-aa", "own-drives.sealed", ".own-drives.sealed.0f.tmp"] {
            assert!(!a_change_wakes_a_pass(&[users], &[at(&format!("alice/{quiet}"))]), "{quiet} woke a pass");
        }
        assert!(a_change_wakes_a_pass(&[users], &[at("alice/drives/0f/a"), at("alice/data/a")]));
        assert!(!a_change_wakes_a_pass(&[users], &[at("alice/host/system/agent.db-wal")]), "a host kept here woke a pass");
        assert!(a_change_wakes_a_pass(&[users], &[at("alice/data/host/a"), at("host/data/a")]));
        assert!(a_change_wakes_a_pass(&[users], &[at("alice/data/drives/a")]));
        assert!(a_change_wakes_a_pass(&[users], &[at("drives/data/a")]), "a person called `drives`");
    }

    /// **No `VfsWatch` subscriber is told of a change to a person's record database**
    /// (kotton #450): its four files are not files of any drive's tree, and a frame per
    /// change was a timestamp per record write, the access log's among them, to a session at
    /// `Remote` and to the sync sidecar, which syncs on any frame. The broadcast receiver the
    /// daemon's `VfsWatch` handler reads yields no frame for `records.db`, `-wal`, `-shm` or
    /// `-journal`, written straight into a person's directory, and yields one for a file
    /// written beside them after them. The watcher reads one inotify queue in order, so every
    /// frame for the four arrives before the first for the file beside them, or never: the
    /// frames before it are all the test needs to read. The deadline is a hang guard.
    #[tokio::test]
    async fn no_subscriber_is_told_of_a_change_to_the_record_database() {
        let (dir, _rt, engine, _resources) = engine().await;
        let person = dir.path().join("users").join("alice");
        std::fs::create_dir_all(&person).unwrap();
        let (vfs_tx, mut vfs_rx) = tokio::sync::broadcast::channel(1024);
        let handle = spawn_fs_watcher(dir.path().to_owned(), Arc::clone(&engine), vfs_tx);
        let mut state = handle.state();
        tokio::time::timeout(std::time::Duration::from_secs(30), wait_until_watching(&mut state))
            .await
            .expect("the watcher registers")
            .expect("the watch is up");

        for name in RECORD_DB_FILES {
            std::fs::write(person.join(name), b"a page of the record database").unwrap();
        }
        // Nor of a change in a drive of the device's own.
        std::fs::create_dir_all(person.join("drives/0f")).unwrap();
        std::fs::write(person.join("drives/0f/_drive"), b"sealed").unwrap();
        let beside = person.join("beside-the-records.txt");
        std::fs::write(&beside, b"an ordinary file").unwrap();

        let beside = beside.to_string_lossy().into_owned();
        let mut before = Vec::new();
        loop {
            let (path, _, _) = tokio::time::timeout(std::time::Duration::from_secs(30), vfs_rx.recv())
                .await
                .expect("a frame for the file beside the record database")
                .expect("the broadcast stays open");
            if path == beside {
                break;
            }
            before.push(path);
        }
        assert!(
            !before.iter().any(|p| RECORD_DB_FILES.iter().any(|n| p.ends_with(&format!("/{n}")))),
            "a subscriber was told of the record database: {before:?}"
        );
        assert!(!before.iter().any(|p| p.contains("drives")), "a subscriber was told of a device's own drive: {before:?}");
        drop(handle);
    }

    /// The watcher says when it is up.
    ///
    /// `spawn_fs_watcher` returns before its thread has created an inotify
    /// instance, and until 2026-09-19 *registered* was a fact only the log line
    /// `fs_watcher: watching for changes` knew. A subscriber could not tell "no
    /// file has changed" from "the watch is not up", so a write made straight
    /// after subscribing could vanish with no error
    /// (`TASK-a-watcher-test-times-out-under-a-loaded-suite`). This is the
    /// signal that replaced the log as the answer, and `VfsWatch`'s first frame
    /// is derived from it.
    ///
    /// The deadline is a hang guard. The assertion is on the state, not on time.
    #[tokio::test]
    async fn the_watcher_reports_when_its_watch_is_registered() {
        let (dir, _rt, engine, _resources) = engine().await;
        let (vfs_tx, _vfs_rx) = tokio::sync::broadcast::channel(16);
        let handle = spawn_fs_watcher(dir.path().to_owned(), Arc::clone(&engine), vfs_tx);

        let mut state = handle.state();
        let watching = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            wait_until_watching(&mut state),
        )
        .await
        .expect("the watcher reaches a terminal state rather than staying `Starting`");
        assert_eq!(
            watching,
            Ok(()),
            "the watch over <base>/users/ registers"
        );
        assert_eq!(*state.borrow(), FsWatchState::Watching);
    }

    /// A failure is not a bare "no": the reason the watcher thread had — the one
    /// it writes to the log — is carried in the state, because `kuserd` puts it on
    /// the wire in `VfsWatchFailed` for a client that cannot read this process's
    /// logs. A `Failed` with nothing in it would make that field a fixed sentence.
    #[tokio::test]
    async fn a_failed_watch_carries_the_reason_it_failed() {
        // A base whose `users` cannot be created: the parent is a file.
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("not-a-directory");
        std::fs::write(&base, b"").expect("write the blocking file");

        let (_dir2, _rt, engine, _resources) = engine().await;
        let (vfs_tx, _vfs_rx) = tokio::sync::broadcast::channel(16);
        let handle = spawn_fs_watcher(base.clone(), Arc::clone(&engine), vfs_tx);

        let mut state = handle.state();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            wait_until_watching(&mut state),
        )
        .await
        .expect("a watcher that cannot start says so rather than staying `Starting`");

        let reason = outcome.expect_err("the watch cannot be registered here");
        assert!(
            reason.contains("users"),
            "the reason names the path it could not watch, got {reason:?}"
        );
    }

    /// And the signal is not simply "yes" on a handle nobody is holding: dropping
    /// the handle stops the thread, and a caller arriving afterwards is told the
    /// watch is gone instead of waiting for a readiness that will never come.
    #[tokio::test]
    async fn a_dropped_handle_reports_no_watch_rather_than_waiting() {
        let (dir, _rt, engine, _resources) = engine().await;
        let (vfs_tx, _vfs_rx) = tokio::sync::broadcast::channel(16);
        let handle = spawn_fs_watcher(dir.path().to_owned(), Arc::clone(&engine), vfs_tx);
        let mut state = handle.state();
        // Take the state first, then stop the watcher: this is the ordering a
        // subscription has when a daemon shuts down underneath it.
        drop(handle);

        // `Watching` may already have been observed before the drop landed; what
        // must not happen is an await that never resolves.
        let settled = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            wait_until_watching(&mut state),
        )
        .await;
        assert!(
            settled.is_ok(),
            "a subscription must never wait forever on a watcher that has stopped"
        );
    }
}

#[cfg(test)]
mod write_wake_tests {
    //! **A record write during a pass is followed by exactly one more pass** (kotton #450).
    //! Every test holds the wait the background loop holds ([`SyncEngine::next_turn`]) and
    //! polls it once with a tick that never comes: ready is a pass the loop would run, and
    //! pending is none. Nothing sleeps and nothing is timed; between two waits is where the
    //! loop is while it runs a pass.
    use super::maintenance_tests::engine;
    use super::*;
    use kotton_record::RecordStore as _;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    /// Poll `turn` once.
    fn once<F: Future<Output = Turn>>(turn: std::pin::Pin<&mut F>) -> Option<Turn> {
        match turn.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(t) => Some(t),
            Poll::Pending => None,
        }
    }

    /// What the loop's next wait does now.
    fn next(engine: &SyncEngine) -> Option<Turn> {
        let turn = engine.next_turn(std::future::pending());
        tokio::pin!(turn);
        once(turn)
    }

    /// A record store signalling the engine as `kuserd`'s record store cache has it.
    async fn signalled(engine: &SyncEngine) -> kotton_record::SqliteRecordStore {
        let wake = engine.waker();
        let store = kotton_record::SqliteRecordStore::in_memory()
            .unwrap()
            .with_write_signal(Arc::new(move || wake.wake_pending()));
        for cs in [kotton_schemas::CoreSchema::Notes, kotton_schemas::CoreSchema::AccessLog] {
            store.create_table(&cs.definition()).await.unwrap();
        }
        store
    }

    fn notes() -> kotton_schemas::SchemaId {
        kotton_schemas::SchemaId::from_static(kotton_common::namespace::NSID_NOTES)
    }

    fn log() -> kotton_schemas::SchemaId {
        kotton_schemas::SchemaId::from_static(kotton_common::namespace::NSID_ACCESS_LOG)
    }

    /// Writes of an ordinary schema while the loop is in a pass, three of them, are followed
    /// by exactly one more pass, and one while it waits ends the wait.
    #[tokio::test]
    async fn a_write_during_a_pass_is_followed_by_exactly_one_more_pass() {
        let (_dir, _rt, engine, _host) = engine().await;
        let store = signalled(&engine).await;
        let id = store.insert(&notes(), [("title", "during")].into_iter().collect()).await.unwrap();
        store.insert(&notes(), [("title", "and again")].into_iter().collect()).await.unwrap();
        store.delete(&notes(), &id).await.unwrap();
        assert_eq!(next(&engine), Some(Turn::Woken), "a write during a pass was followed by none");
        assert_eq!(next(&engine), None, "three writes during one pass were followed by two");

        let waiting = engine.next_turn(std::future::pending());
        tokio::pin!(waiting);
        assert_eq!(once(waiting.as_mut()), None);
        store.insert(&notes(), [("title", "while it waits")].into_iter().collect()).await.unwrap();
        assert_eq!(once(waiting.as_mut()), Some(Turn::Woken), "a write did not end the wait");
        assert_eq!(next(&engine), None, "a write that ended a wait kept another pass");
    }

    /// An access-log record written or deleted while the loop is in a pass is followed by
    /// no pass.
    #[tokio::test]
    async fn an_access_log_write_during_a_pass_is_followed_by_none() {
        let (_dir, _rt, engine, _host) = engine().await;
        let store = signalled(&engine).await;
        let entry = [("device", "did:key:a"), ("at", "2026-11-10T00:00:00Z"), ("asker", "terminal"),
            ("door", "local"), ("act", "read"), ("what", "w")];
        let id = store.insert(&log(), entry.into_iter().collect()).await.unwrap();
        store.delete(&log(), &id).await.unwrap();
        assert_eq!(next(&engine), None, "a log record's write started a pass");
    }

    /// An engine nothing was written to runs no pass after the one it ran; nor does one whose
    /// pass wrote, through the handle a pass writes through ([`records_for_a_pass`]).
    #[tokio::test]
    async fn an_idle_engine_and_a_pass_s_own_writes_start_no_pass() {
        let (_dir, _rt, engine, _host) = engine().await;
        engine.run_background_pass().await;
        assert_eq!(next(&engine), None, "an idle engine ran a pass after its pass");
        let store = signalled(&engine).await;
        let pass = store.without_write_signal();
        pass.insert(&notes(), [("title", "the pass's own")].into_iter().collect()).await.unwrap();
        assert_eq!(next(&engine), None, "a pass's own write started another");
        assert_eq!(next(&engine), None);
    }
}

#[cfg(test)]
mod drive_target_tests {
    //! The shape of what a pass syncs: drives, in this device's direction for
    //! each, and nothing that is not a drive.
    use super::{found_something, packs_brought, targets, Saw, DriveRule, SyncDirection};
    use kotton_peer::daemon::drives::Drive;
    use kotton_wire::peer::PairedNode;

    /// A drive under the vault key `[seed; 32]`, reached through the node
    /// `label`. Targeting reads the key, the tenancy and the node; the DID is
    /// only a well-formed one.
    fn a_drive(seed: u8, label: &str) -> Drive {
        Drive {
            vault_key: [seed; 32],
            tenancy: "alice".into(),
            tree: kotton_wire::ipc::MadeDrive([seed; 16]).tree(),
            name: kotton_wire::ipc::FIRST_DRIVE_NAME.into(),
            id: Some(kotton_wire::ipc::FIRST_DRIVE_ID.into()),
            called: None,
            node: PairedNode {
                id: label.into(),
                device_did: kotton_wire::did::Did::parse("did:key:z6MkqQEvkQX8axm6AzW37ZT5bSEJwFnRS7PgYhbrvzKVc4B2").unwrap(),
                public_key: [seed; 32],
                paired_at: 0,
                addresses: vec![],
                relay_url: None,
                posture: Some("blind-storage".into()),
            },
        }
    }

    fn a_rule(drive: &Drive, direction: Option<SyncDirection>, watch: bool) -> DriveRule {
        DriveRule { vault_key: drive.vault_key, tenancy: drive.tenancy.clone(), direction, watch, configured_at: 0 }
    }

    /// **What a pass brought is the packs it pulled.** A superblock that crossed again and a
    /// pack this device sent are not things that came here.
    #[test]
    fn a_pass_brought_the_packs_it_pulled_and_nothing_else() {
        let moved = |way: SyncDirection, key: &str| (way, key.to_string(), 1);
        let transfers = [
            moved(SyncDirection::Pull, "_superblock/00000000000000000001-060f834d7d4e2cbc"),
            moved(SyncDirection::Push, "_pack/c54c3ab0102096d864e3ec8a65d66b2d"),
        ];
        assert_eq!(packs_brought(&transfers), 0);
        let brought = [moved(SyncDirection::Pull, "_pack/i-1"), moved(SyncDirection::Pull, "_pack/c-1")];
        assert_eq!(packs_brought(&[&transfers[..], &brought].concat()), 2);
    }

    /// **A pass found something where it brought an object not held here, or where it read another
    /// listing than the last pass there left**, in the same tree or in another. A first pass has
    /// nothing to compare with, and what a pass pushes itself is no find.
    #[test]
    fn a_pass_found_something_where_it_brought_an_object_or_the_listing_differs() {
        let listed = |tree: &str, listing| (tree.to_string(), listing);
        let saw = |read, brought_new| Saw { read, left: listed("t", 9), brought_new };
        let left = listed("t", 1);
        assert!(!found_something(None, &saw(listed("t", 2), false)));
        assert!(!found_something(Some(&left), &saw(listed("t", 1), false)), "its own push, to 9");
        assert!(found_something(None, &saw(listed("t", 2), true)) && found_something(Some(&left), &saw(listed("t", 1), true)));
        assert!(found_something(Some(&left), &saw(listed("t", 2), false)), "another listing");
        assert!(found_something(Some(&left), &saw(listed("u", 1), false)), "another tree");
    }

    /// **A pass the person asks for syncs every drive**, each in the direction
    /// its rule chooses and both ways where it has none.
    #[test]
    fn an_asked_for_pass_syncs_every_drive_in_its_rules_direction() {
        let (home, attic) = (a_drive(1, "home"), a_drive(2, "attic"));
        let rules = [a_rule(&home, Some(SyncDirection::Pull), false)];
        let got = targets(&[home.clone(), attic.clone()], &rules, false);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].drive.node.id, "home");
        assert!(matches!(got[0].direction, Some(SyncDirection::Pull)));
        assert_eq!(got[1].drive.node.id, "attic");
        assert!(got[1].direction.is_none(), "a drive with no rule syncs both ways");
    }

    /// **The background pass syncs only the drives whose rule watches.**
    #[test]
    fn the_background_pass_syncs_only_watched_drives() {
        let (home, attic, shed) = (a_drive(1, "home"), a_drive(2, "attic"), a_drive(3, "shed"));
        let rules = [a_rule(&home, Some(SyncDirection::Push), true), a_rule(&attic, None, false)];
        let got = targets(&[home, attic, shed], &rules, true);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].drive.node.id, "home");
        assert!(matches!(got[0].direction, Some(SyncDirection::Push)));
    }

    /// **A rule is no target on its own.** A rule kept for a drive that is no
    /// longer recorded — the only thing a rule can name — syncs nothing, in
    /// either pass: what a pass can reach is the drive record and nothing else.
    #[test]
    fn a_rule_without_its_drive_syncs_nothing() {
        let gone = a_drive(4, "gone");
        let rules = [a_rule(&gone, None, true)];
        assert!(targets(&[], &rules, false).is_empty());
        assert!(targets(&[], &rules, true).is_empty());
        // And a rule for one drive does not stand for another tenancy on it.
        let mut other_tenancy = a_drive(4, "gone");
        other_tenancy.tenancy = "bob".into();
        let got = targets(&[other_tenancy], &rules, true);
        assert!(got.is_empty(), "a rule for alice's tenancy watched bob's");
    }
}

#[cfg(test)]
mod drive_packs_tests {
    //! [`DrivePacks`] over the real peer client, against a vault that fails
    //! with words that say "not found" (kotton #412).
    use super::*;
    use kotton_store::fetch::{FetchOnMiss, PackSlot, PackSource as _};
    use kotton_store::runtime::user::UserStore;
    use kotton_store::MemoryObjectStorage;
    use kotton_sys::store::{ObjectStorage as _, SealedObjectAccess as _, SyncableStore};
    use std::collections::BTreeSet;
    use std::path::Path;

    /// The words a vault's `read_sealed` answers with when the tenant's pool
    /// is not resident, as they cross the wire: a vault failing, not a drive
    /// holding nothing.
    const POOL_NOT_RESIDENT: &[u8] = br#"{"Error":{"message":"user 'alice' not found"}}"#;

    /// A vault reached over the peer link that answers every request with
    /// [`POOL_NOT_RESIDENT`], counting what it is asked.
    struct APoolNotResident {
        asked: Mutex<usize>,
    }

    #[async_trait::async_trait]
    impl kotton_peer::PeerChannel for APoolNotResident {
        async fn request(&self, _req: &[u8]) -> anyhow::Result<Vec<u8>> {
            *self.asked.lock().unwrap() += 1;
            Ok(POOL_NOT_RESIDENT.to_vec())
        }
    }

    /// A vault that holds every pack and is slow to hand one over, at the far end of one open
    /// link: how many are open, and the most that ever were.
    struct SlowLink(Arc<Mutex<(usize, usize)>>);

    impl SlowLink {
        const TAKES: Duration = Duration::from_millis(900);

        fn open(links: &Arc<Mutex<(usize, usize)>>) -> Self {
            let mut open = links.lock().unwrap();
            open.0 += 1;
            open.1 = open.1.max(open.0);
            Self(Arc::clone(links))
        }
    }

    impl Drop for SlowLink {
        fn drop(&mut self) {
            self.0.lock().unwrap().0 -= 1;
        }
    }

    #[async_trait::async_trait]
    impl kotton_peer::PeerChannel for SlowLink {
        async fn request(&self, _req: &[u8]) -> anyhow::Result<Vec<u8>> {
            tokio::time::sleep(Self::TAKES).await;
            // The bytes `a pack`, whole.
            Ok(format!(r#"{{"SealedObject":{{"blob":"YSBwYWNr","domain_id":"{DOMAIN}","total_size":6}}}}"#).into_bytes())
        }
    }

    const DOMAIN: &str = "the person's key domain";

    /// A host whose every peer link is one this opens.
    struct Host {
        link: Box<dyn Fn() -> Arc<dyn kotton_peer::PeerChannel> + Send + Sync>,
    }

    #[async_trait::async_trait]
    impl crate::UserResources for Host {
        fn user_ids(&self) -> Vec<String> {
            Vec::new()
        }
        fn user_store(&self, _user_id: &str) -> Option<Arc<UserStore>> {
            None
        }
        fn record_store(&self, _user_id: &str) -> anyhow::Result<Arc<kotton_record::SqliteRecordStore>> {
            anyhow::bail!("a fetch reads no records")
        }
        async fn agent_db(&self, _user_id: &str) -> Option<Arc<sqlx::SqlitePool>> {
            None
        }
    }

    #[async_trait::async_trait]
    impl crate::PeerLinks for Host {
        async fn open_peer_client(
            &self,
            node: kotton_wire::peer::PairedNode,
            user_id: &str,
            _loaded: Option<&UserStore>,
        ) -> anyhow::Result<kotton_peer::KottonPeerObjectStorage> {
            Ok(kotton_peer::KottonPeerObjectStorage::new((self.link)(), node, user_id.to_owned(), kotton_common::LOCAL_MOUNT)
                .with_domain_id(DOMAIN.into()))
        }
    }

    /// Alice's sealed stack over `backing`, through a fetching shelf whose
    /// source is `slot`'s: what `UserStore::create` builds over a shelf.
    fn shelf(backing: &MemoryObjectStorage, slot: &PackSlot) -> Arc<dyn SyncableStore> {
        let named = kotton_sys::store::Backing::new("memory: alice's shelf in the case of a vault failing in words that say not found");
        kotton_store::stack::build_sealed_store(
            kotton_store::stack::ArcStore(Arc::new(FetchOnMiss::new(Arc::new(backing.clone()), "alice", slot.clone(), &named))),
            &named,
            Some([7u8; 32]),
            Some([9u8; 32]),
            None,
            kotton_wire::remote::KeyFormat::Blinded,
        )
    }

    async fn keys(backing: &MemoryObjectStorage) -> BTreeSet<String> {
        backing.list(Path::new("")).await.unwrap().into_iter().map(|m| m.key).collect()
    }

    /// A device's database whose record has alice's first drive at a vault, and its directory.
    async fn alices_first_drive() -> (tempfile::TempDir, Arc<SqlitePool>) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(kotton_record::open_sqlite(&dir.path().join("agent.db")).await.unwrap());
        kotton_device::db::MIGRATOR.run(db.as_ref()).await.unwrap();
        // The public key of the Ed25519 secret `[5; 32]`: the store's writer
        // takes a key the rule admits (kottonllc/kotton#597, 27A).
        let vault = kotton_ed25519::VerifyingKey::from_bytes(&[
            110, 122, 28, 221, 41, 176, 183, 143, 209, 58, 244, 197, 89, 143, 239, 244, 239, 42, 151, 22, 110, 60, 166, 242,
            228, 251, 252, 205, 128, 80, 91, 241,
        ])
        .unwrap();
        let vault_key = *vault.as_bytes();
        kotton_peer::daemon::db::insert_paired_node(
            &db,
            "vault",
            "alice",
            &vault,
            "[]",
            0,
            Some(kotton_schemas::membership::Posture::BlindStorage.as_str()),
        )
        .await
        .unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &vault_key).await.unwrap();
        let personal = kotton_peer::daemon::drives::Listed {
            tree: kotton_wire::ipc::MadeDrive([1; 16]).tree(),
            name: kotton_wire::ipc::FIRST_DRIVE_NAME.into(),
            id: kotton_wire::ipc::FIRST_DRIVE_ID.into(),
            called: None,
        };
        kotton_peer::daemon::drives::reconcile(&db, "alice", &vault_key, &[personal]).await.unwrap();
        (dir, db)
    }

    /// **Reads of packs this device does not keep wait their turn, and each is answered**: of
    /// twelve made at once no more than [`FETCHES_AT_ONCE`] links are ever open, and the last are
    /// answered though they waited longer than a fetch is given, which counts from its turn.
    #[tokio::test]
    async fn reads_of_packs_not_kept_wait_their_turn_and_are_each_answered() {
        let (_dir, db) = alices_first_drive().await;
        let links = Arc::new(Mutex::new((0, 0)));
        let opened = Arc::clone(&links);
        let host = Host { link: Box::new(move || Arc::new(SlowLink::open(&opened)) as _) };
        let packs = Arc::new(DrivePacks { within: SlowLink::TAKES * 2, ..DrivePacks::new(db, Arc::new(host)) });
        let mut reads = tokio::task::JoinSet::new();
        for n in 0..3 * FETCHES_AT_ONCE {
            let packs = Arc::clone(&packs);
            reads.spawn(async move { packs.fetch("alice", &format!("_pack/{n}")).await });
        }
        while let Some(read) = reads.join_next().await {
            assert_eq!(read.unwrap().expect("a read that waited failed").as_deref(), Some(b"a pack".as_slice()));
        }
        assert_eq!(*links.lock().unwrap(), (0, FETCHES_AT_ONCE), "links open now, and the most open at once");
    }

    /// **A vault that fails is not a drive that holds nothing** (kotton #412).
    ///
    /// Generations 1 to 3 are committed, and the index pack generation 2's
    /// commit wrote is not on this device: an old manifest a fetching shelf
    /// asks the person's drive for. The drive is a vault reached over the
    /// peer link, and it fails with the words its `read_sealed` answers when
    /// the tenant's pool is not resident, `user 'alice' not found`. A store
    /// new to the shelf compacts. Its check of generation 2 asks the drive
    /// through [`DrivePacks`] and the real peer client, and the pass is
    /// refused with the vault's words. Nothing is retired and nothing is
    /// swept. Before the fix the client read those words as "not found",
    /// the drive as holding nothing, and generation 2 as not held, and
    /// compaction retired it.
    #[tokio::test]
    async fn a_vault_failing_in_words_that_say_not_found_reaches_compaction_as_an_error() {
        let backing = MemoryObjectStorage::new();
        let slot = PackSlot::default();
        let s = shelf(&backing, &slot);
        s.put(Path::new("notes/a.md"), b"one").await.unwrap();
        s.pack_loose().await.unwrap();
        let before_second = keys(&backing).await;
        s.put(Path::new("notes/b.md"), b"two").await.unwrap();
        s.pack_loose().await.unwrap();
        let second_index: Vec<String> = keys(&backing)
            .await
            .difference(&before_second)
            .filter(|k| k.starts_with("_pack/") && !k.starts_with(kotton_store::provider::packed::CONTENT_PACK_PREFIX))
            .cloned()
            .collect();
        assert!(!second_index.is_empty(), "generation 2 wrote no index pack");
        s.put(Path::new("notes/c.md"), b"three").await.unwrap();
        s.pack_loose().await.unwrap();
        let second = |keys: &BTreeSet<String>| {
            keys.iter().filter(|k| k.starts_with("_superblock") && k.contains(&format!("{:020}-", 2))).count()
        };
        assert_eq!(second(&keys(&backing).await), 1, "generation 2 is not present to be checked");
        for pack in &second_index {
            backing.delete_sealed(Path::new(pack)).await.unwrap();
        }

        let (_dir, db) = alices_first_drive().await;
        let vault = Arc::new(APoolNotResident { asked: Mutex::new(0) });
        let asked = Arc::clone(&vault);
        slot.lend(Arc::new(DrivePacks::new(db, Arc::new(Host { link: Box::new(move || Arc::clone(&asked) as _) }))));

        let before = keys(&backing).await;
        // A store new to the shelf: the one that wrote the generations is
        // gone, and with it what it had learned of them.
        drop(s);
        let compacting = shelf(&backing, &slot);
        let compacted = compacting.compact().await;
        assert!(*vault.asked.lock().unwrap() > 0, "compaction did not ask the drive for generation 2's manifest");
        let err = compacted.expect_err("compaction ran past a vault that failed");
        assert!(err.to_string().contains("user 'alice' not found"), "the refusal does not carry the vault's words: {err}");
        let after = keys(&backing).await;
        assert_eq!(second(&after), 1, "generation 2 was retired");
        assert_eq!(after, before, "compaction deleted or wrote something");
    }
}

#[cfg(test)]
mod not_read_tests {
    //! A pass that read no vault's listing (module doc), over the engine.
    use super::*;

    /// **A pass for a person whose store this device has not opened, with
    /// vaults on record, is not Complete** (*a drive is where things live*:
    /// a pass that could not follow says so).
    ///
    /// Bob is on this device's drive record and his store is not open here:
    /// the host answers `None` for it, and dials nothing. With no vault on
    /// record his pass has no listing to read and ends Complete with no drive,
    /// as before. Once a vault is on record, his pass reads none of its
    /// listing, so it is for `personal`, syncs nothing, and ends Failed
    /// saying this device has not opened his store, and to unlock. It names
    /// no vault.
    #[tokio::test]
    async fn a_pass_for_a_person_whose_store_is_not_open_with_vaults_on_record_is_not_complete() {
        const NOT_OPEN: &str = "the pass did not follow where 'personal' lives: this device has not opened bob's store, so no vault's listing was read and nothing was synced; unlock, then sync again";
        let (_dir, _rt, engine, resources) = super::maintenance_tests::engine().await;
        assert!(resources.user_store("bob").is_none(), "bob's store is open on this host");
        kotton_device::db::MIGRATOR.run(engine.db.as_ref()).await.unwrap();

        // No vault on record: nothing to read, and the pass ends as it did.
        let (job, drives) = engine.enqueue("bob").await;
        assert_eq!(drives, 0, "a pass with no vault on record is for a drive");
        match engine.await_job(&job, Duration::from_secs(5)).await {
            AwaitResult::Complete(o) => assert_eq!(o.files, 0, "{o:?}"),
            AwaitResult::Failed(said) => panic!("a pass with no vault on record failed: {said}"),
            AwaitResult::NotFound | AwaitResult::Timeout => panic!("a pass with no vault on record did not end"),
        }

        // A vault on record, whose listing a pass for bob does not read here.
        // The public key of the Ed25519 secret `[5; 32]`, as `drive_packs_tests` takes.
        let vault = kotton_ed25519::VerifyingKey::from_bytes(&[
            110, 122, 28, 221, 41, 176, 183, 143, 209, 58, 244, 197, 89, 143, 239, 244, 239, 42, 151, 22, 110, 60, 166, 242,
            228, 251, 252, 205, 128, 80, 91, 241,
        ])
        .unwrap();
        kotton_peer::daemon::db::insert_paired_node(
            &engine.db,
            "vault",
            "bob",
            &vault,
            "[]",
            0,
            Some(kotton_schemas::membership::Posture::BlindStorage.as_str()),
        )
        .await
        .unwrap();
        kotton_peer::daemon::drives::record(&engine.db, "bob", vault.as_bytes()).await.unwrap();
        assert_eq!(kotton_peer::daemon::drives::list(&engine.db, "bob").await.unwrap().len(), 1, "the vault is not on record");

        let (job, drives) = engine.enqueue("bob").await;
        assert_eq!(drives, 1, "bob's pass is not for personal");
        match engine.await_job(&job, Duration::from_secs(5)).await {
            AwaitResult::Failed(said) => assert_eq!(said, NOT_OPEN, "bob's pass did not say it did not follow"),
            AwaitResult::Complete(o) => panic!("bob's pass says it followed personal: {o:?}"),
            AwaitResult::NotFound | AwaitResult::Timeout => panic!("bob's pass did not end"),
        }
    }
}
