// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one meter a keeper has (RFC-0084 V3): the sealed bytes kept for each
//! person, and the quota they may fill.
//!
//! **What the number covers.** The sealed files on every shelf of the person's,
//! the sealed messages held for their devices (`crate::doors`) and the sealed
//! messages carried for them (`crate::carry`): one number, which the landlord
//! reads, the person's device is told, and [`Room::takes`] holds every write,
//! delivery and carry to, beside the declared size of every transfer in progress
//! for the person, from its first chunk. The small rows beside those, such as
//! who is paired and the keys of the doors, are bounded by count and are not in it.
//!
//! What a vault can see about what it holds is a byte count and when it
//! changes. That is the whole of what it may charge for, so it is the whole of
//! what is measured here. There is no meter for files and none for records,
//! because the vault cannot tell them apart.
//!
//! The files' part, `held`, is a cached count: measured by walking the pool's shelves — one per
//! drive the tenant keeps here (`crate::drives`) — when the pool is loaded,
//! moved by each object that lands, by what the shelf then holds of it over
//! what it held before ([`Meter::landing`]), and measured again before a
//! refusal, unless a measure at most [`RECENT`] old still stands: a full room
//! refuses many times on one walk. What the person writes ends that measure's
//! standing, so a count is wrong for a refusal for that long at most, and only
//! where bytes left the shelf by another way. Nothing is taken on a measure's
//! age: what is taken fits beside the count as it is moved. An object written
//! again is counted once, and a transfer that does not land is not counted.
//! The count is not stored anywhere: the shelf *is* the record of what is held.
//! The messages' part is not cached either: each message's row says its length,
//! written by the statement that keeps the message, and the lengths are summed
//! when the number is asked for ([`Room::messages`]), from an index that holds
//! them, so no message is read. A pickup gives its room back by deleting rows.
//!
//! **The floor** is the free space the vault leaves on the disk its state is
//! on, `KVAULTD_FREE_FLOOR_BYTES` ([`FREE_FLOOR`] when it is not set). No
//! write, delivery or carry that would leave less is taken, whoever it is for
//! and whether or not they have a quota ([`Meter::above_the_floor`]); reads,
//! pickups and recovery ask nothing of it.
//!
//! The quota is the landlord's number for one tenant — the space set aside for
//! them at `kvaultd invite <user> --quota <bytes>` and changed since with
//! `kvaultd capacity <user> --set <bytes>`. A pool with no number of its own is
//! held to the vault's default, `KVAULTD_QUOTA_BYTES`. The number is a fact the
//! landlord states about a tenant, not one the shelf can be asked for, so it
//! is kept where the vault keeps the rest of what it knows per tenant — the
//! machine db, beside the doors it holds for them (`pool_quotas`, [`init`]) —
//! and read back when the vault starts. It is a byte count keyed by the pool's
//! user id and nothing else: the vault learns a number, not what the bytes are
//! (Article VII).
//!
//! A quota lowered below what a pool already holds truncates nothing. The
//! bytes stay; the pool's next write is refused, as any write past the number
//! is, until the number is raised or the tenant's devices drop enough.
//!
//! The walk goes through the shelf's own listing rather than a directory,
//! because a shelf need not be a directory (RFC-0084 V5): a bucket answers the
//! same listing, and the meter is the same meter.

use crate::residency::Pools;
use kotton_device::users::files::{open_bytes, InFlight, SealedReassembly};
use kotton_device::users::residency::Residency as _;
use kotton_store::StorageKey;
use kotton_sys::store::{ObjectStorageError, SyncableStore};
use kotton_wire::ipc::{UserResponse, TAKES_NOTHING_NEW};
use sqlx::{Row as _, SqlitePool};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;
use tokio::time::Instant;

/// Why a write was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    pub held: u64,
    pub quota: u64,
}

/// Why something new was not taken ([`Room::takes`]).
#[derive(Debug)]
pub enum NotTaken {
    /// The person is at their number.
    Full(Full),
    /// The disk is at its floor, or what is kept could not be read: the
    /// sentence that says so.
    Said(String),
}

impl From<NotTaken> for UserResponse {
    fn from(why: NotTaken) -> Self {
        match why {
            NotTaken::Full(Full { held, quota }) => Self::VaultFull { held, quota },
            NotTaken::Said(message) => Self::Error { message },
        }
    }
}

/// The free space left on the disk when `KVAULTD_FREE_FLOOR_BYTES` sets none:
/// 1 GiB.
pub const FREE_FLOOR: u64 = 1 << 30;

/// How long a measure of a person's files answers a refusal before they are
/// measured again.
pub(crate) const RECENT: Duration = Duration::from_secs(60);

// A transfer is asked of the floor at its first chunk, so what is in progress
// may land below it: less than the floor, or the disk could fill.
const _: () = assert!(InFlight::DEFAULT < FREE_FLOOR);

/// What is asked before anything new is kept for a person: the one meter,
/// with the shelves, the rows and the transfers in progress it counts.
#[derive(Clone)]
pub struct Room {
    pub db: Arc<SqlitePool>,
    pub pools: Pools,
    pub meter: Arc<Meter>,
    pub reassembly: SealedReassembly,
}

/// The lengths of the messages held and carried for a person, added up.
const MESSAGES: &str = "SELECT COALESCE(SUM(sealed_len), 0) AS n FROM (
    SELECT sealed_len FROM held_deliveries WHERE user_id = ?1
    UNION ALL SELECT sealed_len FROM carried_messages WHERE user_id = ?1)";

/// Give `table`, of messages sealed for a person, its `sealed_len` column and
/// the index the lengths are read from, and every row that has no length its
/// own: the bytes of `sealed`. Called when the host starts, before anything is
/// kept or counted.
///
/// The index is what makes a count cheap. A row is stored in the order of its
/// columns, so a length behind `sealed` is reached by reading past the message.
///
/// Each row is given its length in a write of its own: a row that gains one is
/// written again whole, so one write for all of them would need as much free
/// disk as everything held. A start that ends part way leaves the rest without
/// a length, and the next one goes on from there; so does the next start after
/// a build from before the column, which keeps messages without one.
pub(crate) async fn keep_lengths(db: &SqlitePool, table: &'static str) -> io::Result<()> {
    let has: bool = sqlx::query("SELECT COUNT(*) AS n FROM pragma_table_info(?) WHERE name = 'sealed_len'")
        .bind(table)
        .fetch_one(db)
        .await
        .map(|r| r.get::<i64, _>("n") > 0)
        .map_err(io::Error::other)?;
    if !has {
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN sealed_len INTEGER"))
            .execute(db)
            .await
            .map_err(io::Error::other)?;
    }
    sqlx::query(&format!(
        "CREATE INDEX IF NOT EXISTS {table}_lengths ON {table} (user_id, ephemeral_pub, sealed_len)"
    ))
    .execute(db)
    .await
    .map_err(io::Error::other)?;
    let without = sqlx::query(&format!("SELECT rowid AS id FROM {table} WHERE sealed_len IS NULL"))
        .fetch_all(db)
        .await
        .map_err(io::Error::other)?;
    for row in without {
        sqlx::query(&format!("UPDATE {table} SET sealed_len = LENGTH(CAST(sealed AS BLOB)) WHERE rowid = ?"))
            .bind(row.get::<i64, _>("id"))
            .execute(db)
            .await
            .map_err(io::Error::other)?;
    }
    Ok(())
}

impl Room {
    /// The sealed bytes of the messages held and carried for a person, summed
    /// from the length kept beside each.
    pub async fn messages(&self, user_id: &str) -> io::Result<u64> {
        let bytes: i64 = sqlx::query(MESSAGES)
        .bind(user_id)
        .fetch_one(self.db.as_ref())
        .await
        .map_err(io::Error::other)?
        .get("n");
        Ok(bytes.max(0) as u64)
    }

    /// May `incoming` more bytes be kept for a person, once `leaving` bytes of
    /// their messages have gone? Asked of the floor first, then of their number,
    /// beside what the transfers in progress for them will bring. The caller
    /// holds [`Meter::keeping`] until what it asked for is kept or in progress.
    pub async fn takes(&self, user_id: &str, leaving: u64, incoming: u64) -> Result<(), NotTaken> {
        self.meter.above_the_floor(incoming).map_err(NotTaken::Said)?;
        if self.meter.quota(user_id).is_none() {
            return Ok(());
        }
        let messages = self
            .messages(user_id)
            .await
            .map_err(|e| NotTaken::Said(format!("could not count what is held: {e}")))?;
        let incoming = incoming.saturating_add(open_bytes(&self.reassembly, user_id).await);
        let shelves = self.pools.get(user_id).map(|pool| crate::peer::pool_shelves(&pool)).unwrap_or_default();
        let shelves: Vec<&dyn SyncableStore> = shelves.iter().map(|s| s.as_ref()).collect();
        self.meter
            .admits(user_id, &shelves, messages.saturating_sub(leaving), incoming)
            .await
            .map_err(NotTaken::Full)
    }
}

/// A pool's cached count.
#[derive(Default)]
struct Count {
    bytes: u64,
    /// How many times a measure has set `bytes`, so a landing can tell whether
    /// one did since it began.
    measures: u64,
    /// When [`Meter::admits`] last measured `bytes`, `None` once an object has
    /// landed since: what a refusal may be answered from for [`RECENT`].
    walked: Option<Instant>,
}

/// One object about to land on a shelf: what the shelf held under its key
/// before ([`Meter::landing`]). It ends in [`Meter::landed`] when the write
/// answered that the object landed, and in [`Meter::answered_an_error`] when
/// it answered anything else; dropped without either, it counts nothing.
pub struct Landing {
    user_id: String,
    was: u64,
    measures: u64,
    _one_at_a_time: tokio::sync::OwnedMutexGuard<()>,
}

impl Landing {
    /// How many bytes the shelf held under the key before.
    pub fn was(&self) -> u64 {
        self.was
    }
}

/// The lock of each drive an object is landing in, by person and drive. Weak,
/// so a drive nothing is landing in leaves nothing here past the next landing.
type LandingLocks = Mutex<HashMap<(String, String), Weak<tokio::sync::Mutex<()>>>>;

pub struct Meter {
    held: RwLock<HashMap<String, Count>>,
    landings: LandingLocks,
    /// The number a pool with none of its own is held to — the keeper's
    /// `KVAULTD_QUOTA_BYTES`; `0` is no default, so such a pool has no quota.
    default: AtomicU64,
    /// Each pool's own number, by user id: what the landlord set at the invite
    /// or since. Persisted in `pool_quotas` before it is written here, so what
    /// this map says is what a restart reads back.
    quotas: RwLock<HashMap<String, u64>>,
    /// One landlord's set at a time, so the row and the map cannot be left
    /// saying different numbers by two sets racing for one pool.
    setting: tokio::sync::Mutex<()>,
    /// The free space left on the disk `state` is on; `0` is no floor.
    floor: AtomicU64,
    state: PathBuf,
}

/// Make the table the per-pool quotas persist in, in the vault's machine db —
/// the same file and the same idiom as the doors it holds (`doors::init`).
pub async fn init(db: &SqlitePool) -> io::Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pool_quotas (
            user_id TEXT PRIMARY KEY NOT NULL,
            quota INTEGER NOT NULL
        )",
    )
    .execute(db)
    .await
    .map_err(io::Error::other)?;
    Ok(())
}

impl Meter {
    /// A meter whose pools start with `default` — `None` meaning a pool with
    /// no number of its own has no quota.
    pub fn new(default: Option<u64>) -> Self {
        Self {
            held: RwLock::new(HashMap::new()),
            landings: LandingLocks::default(),
            default: AtomicU64::new(default.unwrap_or(0)),
            quotas: RwLock::new(HashMap::new()),
            setting: tokio::sync::Mutex::new(()),
            floor: AtomicU64::new(0),
            state: PathBuf::new(),
        }
    }

    /// The default quota and the floor read from the keeper's environment:
    /// `KVAULTD_QUOTA_BYTES`, absent or `0` meaning none, and
    /// `KVAULTD_FREE_FLOOR_BYTES`, `0` meaning none, kept on the disk `state`
    /// is on.
    pub fn from_env(state: &Path) -> Self {
        let quota = std::env::var("KVAULTD_QUOTA_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|q| *q > 0);
        let floor = number_set("KVAULTD_FREE_FLOOR_BYTES", FREE_FLOOR);
        Self { floor: AtomicU64::new(floor), state: state.to_path_buf(), ..Self::new(quota) }
    }

    /// Change the floor while serving, as [`Self::set_default_quota`] does the
    /// default quota.
    pub fn set_floor(&self, floor: u64) {
        self.floor.store(floor, Ordering::Relaxed);
    }

    /// Would `incoming` more bytes leave the floor free on the disk the state
    /// is on? A disk that does not say how much is free takes nothing.
    pub fn above_the_floor(&self, incoming: u64) -> Result<(), String> {
        let floor = self.floor.load(Ordering::Relaxed);
        if floor == 0 {
            return Ok(());
        }
        let free = crate::disk::free_space(&self.state)
            .map_err(|e| format!("{TAKES_NOTHING_NEW}: it could not read how much space is free on its disk: {e}"))?;
        if free.checked_sub(incoming).is_some_and(|left| left >= floor) {
            return Ok(());
        }
        tracing::warn!(free, floor, incoming, "the disk is at its floor; nothing new is taken");
        Err(format!("{TAKES_NOTHING_NEW}: it is low on disk space; what it holds can still be read"))
    }

    /// Read back every pool's own number from `pool_quotas`. Called once when
    /// the vault starts, after [`init`]; what was set before a restart is what
    /// holds after it.
    pub async fn load(&self, db: &SqlitePool) -> io::Result<()> {
        let rows = sqlx::query("SELECT user_id, quota FROM pool_quotas")
            .fetch_all(db)
            .await
            .map_err(io::Error::other)?;
        let mut quotas = self.quotas.write().unwrap();
        for row in rows {
            let user_id: String = row.get("user_id");
            let quota: i64 = row.get("quota");
            // Only a positive number is ever written; anything else in the
            // file is not a number this vault set, and it is not honoured.
            if let Ok(q) = u64::try_from(quota) {
                if q > 0 {
                    quotas.insert(user_id, q);
                }
            }
        }
        Ok(())
    }

    /// The number a pool with none of its own is held to.
    pub fn default_quota(&self) -> Option<u64> {
        Some(self.default.load(Ordering::Relaxed)).filter(|q| *q > 0)
    }

    /// Change the default while serving — what a restart with a new
    /// `KVAULTD_QUOTA_BYTES` would do, without the restart. Pools with a
    /// number of their own are not moved by it.
    pub fn set_default_quota(&self, quota: Option<u64>) {
        self.default.store(quota.unwrap_or(0), Ordering::Relaxed);
    }

    /// The number this pool is held to: its own, else the default.
    pub fn quota(&self, user_id: &str) -> Option<u64> {
        self.quotas
            .read()
            .unwrap()
            .get(user_id)
            .copied()
            .or_else(|| self.default_quota())
    }

    /// Set this pool's own number, while serving: persisted first, then
    /// held, so a number the landlord was told was set survives a restart.
    ///
    /// A quota is a positive number of bytes. `0` is refused rather than read
    /// as "none" (what it means for the default) or as "nothing more" — a
    /// landlord typing it could mean either, and the two are opposites.
    /// Lowering a number below what the pool holds is allowed and truncates
    /// nothing; the pool's next write is refused.
    pub async fn set_pool_quota(&self, db: &SqlitePool, user_id: &str, quota: u64) -> io::Result<()> {
        if quota == 0 {
            return Err(io::Error::other(
                "a quota is a positive number of bytes; 0 is not one",
            ));
        }
        let _one_at_a_time = self.setting.lock().await;
        let stored = i64::try_from(quota)
            .map_err(|_| io::Error::other(format!("a quota of {quota} bytes is past what this vault can record")))?;
        sqlx::query(
            "INSERT INTO pool_quotas (user_id, quota) VALUES (?, ?)
             ON CONFLICT(user_id) DO UPDATE SET quota = excluded.quota",
        )
        .bind(user_id)
        .bind(stored)
        .execute(db)
        .await
        .map_err(io::Error::other)?;
        self.quotas.write().unwrap().insert(user_id.to_string(), quota);
        Ok(())
    }

    /// Forget a pool: its cached count and its own number, so a name invited
    /// again starts on the default rather than a number set for someone else.
    /// Memory only — the `pool_quotas` row is deleted by the drop's sweep of
    /// every row keyed by the tenant (`tenancy::sweep`), in the same act.
    pub async fn forget(&self, user_id: &str) {
        let _one_at_a_time = self.setting.lock().await;
        self.held.write().unwrap().remove(user_id);
        self.quotas.write().unwrap().remove(user_id);
    }

    /// Sum of object sizes on a shelf, walked through its sealed listing. A
    /// shelf that cannot be listed holds nothing it can be charged for.
    pub async fn measure(shelf: &dyn SyncableStore) -> u64 {
        let mut total = 0u64;
        // The root is the empty prefix; every other directory is a key the
        // listing named and this walk admitted, so the walk holds no name it
        // did not parse and cannot leave the tree (kotton #352).
        let mut pending: Vec<Option<StorageKey>> = vec![None];
        while let Some(dir) = pending.pop() {
            let Ok(entries) = shelf
                .list_sealed(dir.as_ref().map_or(Path::new(""), StorageKey::as_path))
                .await
            else {
                continue;
            };
            for e in entries {
                if e.is_dir {
                    match StorageKey::parse(&e.key) {
                        Ok(key) => pending.push(Some(key)),
                        Err(refused) => tracing::warn!(
                            "meter: {refused}; the directory is not descended"
                        ),
                    }
                } else {
                    total = total.saturating_add(e.size);
                }
            }
        }
        total
    }

    /// Sum of object sizes on every shelf of a pool — its first drive's and
    /// each made beside it (`crate::drives`): what the tenant is charged for is
    /// everything the vault keeps for them, whichever drive holds it.
    pub async fn measure_all(shelves: &[&dyn SyncableStore]) -> u64 {
        let mut total = 0u64;
        for shelf in shelves {
            total = total.saturating_add(Self::measure(*shelf).await);
        }
        total
    }

    /// Record a freshly measured count for a pool.
    pub fn set(&self, user_id: &str, held: u64) {
        let mut map = self.held.write().unwrap();
        let count = map.entry(user_id.to_string()).or_default();
        count.bytes = held;
        count.measures += 1;
        count.walked = None;
    }

    /// Bytes this vault believes it holds for a pool, `None` for a pool it has
    /// not measured.
    pub fn held(&self, user_id: &str) -> Option<u64> {
        self.held.read().unwrap().get(user_id).map(|count| count.bytes)
    }

    /// Begin counting an object about to land under `key` on `shelf`, the
    /// person's `drive`: read what the shelf holds there now. Objects land in
    /// one drive one at a time while this is held, so of two landings under
    /// one key the second finds what the first left.
    ///
    /// A shelf that cannot say what it holds is read as holding nothing, so
    /// an object it did hold is counted beside its old length: the count may
    /// stand above what is held until the next measure, not below it.
    pub async fn landing(&self, user_id: &str, drive: &str, shelf: &dyn SyncableStore, key: &StorageKey) -> Landing {
        let one_at_a_time = self.one_at_a_time(user_id, drive).await;
        let measures = self.held.read().unwrap().get(user_id).map_or(0, |count| count.measures);
        let was = shelf.metadata(key.as_path()).await.map_or(0, |held| held.size);
        Landing { user_id: user_id.to_string(), was, measures, _one_at_a_time: one_at_a_time }
    }

    /// Hold a person's room still while something is checked against it and kept,
    /// a message or an object, so of two that arrive at once the second is
    /// counted after the first. Taken before a landing's lock, never after. A
    /// pickup does not wait: it only gives room back.
    pub async fn keeping(&self, user_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        // No drive has the empty name, so this is no landing's lock.
        self.one_at_a_time(user_id, "").await
    }

    async fn one_at_a_time(&self, user_id: &str, drive: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.landings.lock().unwrap();
            locks.retain(|_, lock| lock.strong_count() > 0);
            let of = (user_id.to_string(), drive.to_string());
            locks.get(&of).and_then(Weak::upgrade).unwrap_or_else(|| {
                let lock = Arc::default();
                locks.insert(of, Arc::downgrade(&lock));
                lock
            })
        };
        lock.lock_owned().await
    }

    /// The object of `landing` landed, and the shelf holds `now` bytes of it:
    /// the count moves by the difference.
    ///
    /// A count that was measured since the landing began may already have the
    /// object at its new length. A smaller one is then not taken off a second
    /// time, which would leave the count below what is held and admit a write
    /// past the quota.
    pub fn landed(&self, landing: Landing, now: u64) {
        let mut map = self.held.write().unwrap();
        let count = map.entry(landing.user_id).or_default();
        count.walked = None;
        if now >= landing.was {
            count.bytes = count.bytes.saturating_add(now - landing.was);
        } else if count.measures == landing.measures {
            count.bytes = count.bytes.saturating_sub(landing.was - now);
        }
    }

    /// The write of `landing`, of `total_size` bytes, answered something other
    /// than that it landed. That does not say the shelf holds nothing of it: a
    /// bucket can keep an object whose answer was lost. So `shelf` is asked
    /// again what it holds under `key`, while nothing else lands in the drive,
    /// and the count moves by the difference. After a write refused before it
    /// reached the shelf that is nothing, unless the shelf did not answer the
    /// first look ([`Meter::landing`]): what it held is then counted twice,
    /// until the next measure.
    ///
    /// Where the shelf does not say, the object is counted as landed, at the
    /// larger of what was held and `total_size`; where it says it holds
    /// nothing there, the count stays as it was. Either may stand above what
    /// is held until the next measure, and neither lowers the count.
    pub async fn answered_an_error(&self, landing: Landing, shelf: &dyn SyncableStore, key: &StorageKey, total_size: u64) {
        match shelf.metadata(key.as_path()).await {
            Ok(held) => self.landed(landing, held.size),
            Err(ObjectStorageError::NotFound(_)) => {}
            Err(_) => {
                let most = landing.was.max(total_size);
                self.landed(landing, most);
            }
        }
    }

    /// May `incoming` bytes land in this pool, under this pool's own number,
    /// beside its files and the `messages` bytes held and carried for the
    /// person ([`Room::messages`])? What brings the pool to exactly its quota
    /// lands; one byte past it is refused —
    /// `files + messages + incoming <= quota`. The pool's shelves — every drive it keeps — are
    /// walked only when the cached count says no and no walk in the last
    /// [`RECENT`] stands behind it, so a full room is walked once a minute
    /// however much is refused. The messages are counted each time, so a pickup
    /// gives its room back at once.
    pub async fn admits(
        &self,
        user_id: &str,
        shelves: &[&dyn SyncableStore],
        messages: u64,
        incoming: u64,
    ) -> Result<(), Full> {
        let Some(quota) = self.quota(user_id) else {
            return Ok(());
        };
        let cached = self.held(user_id).unwrap_or(0);
        if cached.saturating_add(messages).saturating_add(incoming) <= quota {
            return Ok(());
        }
        let now = Instant::now();
        let (measures, walked) = self.held.read().unwrap().get(user_id).map_or((0, None), |count| (count.measures, count.walked));
        if walked.is_some_and(|at| now.duration_since(at) < RECENT) {
            return Err(Full { held: cached.saturating_add(messages), quota });
        }
        let measured = Self::measure_all(shelves).await;
        // A drive retired while this walked has set a newer count, and a dropped
        // person has none: this one is then older, and is not kept.
        let mut map = self.held.write().unwrap();
        if map.get(user_id).map_or(0, |count| count.measures) == measures {
            let count = map.entry(user_id.to_string()).or_default();
            *count = Count { bytes: measured, measures: measures + 1, walked: Some(now) };
        }
        drop(map);
        let held = measured.saturating_add(messages);
        if held.saturating_add(incoming) <= quota {
            Ok(())
        } else {
            Err(Full { held, quota })
        }
    }
}

/// The setting `name` as the keeper's environment has it: a number, of bytes or
/// of what the setting counts, `unset` where it is not set or is not one.
pub fn number_set(name: &str, unset: u64) -> u64 {
    number_from(name, std::env::var(name).ok().as_deref(), unset)
}

fn number_from(name: &str, set: Option<&str>, unset: u64) -> u64 {
    match set.map(str::trim) {
        None | Some("") => unset,
        Some(set) => set.parse().unwrap_or_else(|_| {
            tracing::warn!("{name} is not a number; it is taken as {unset}");
            unset
        }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    use kotton_store::fetch::Bytes;
    use kotton_store::MemoryObjectStorage;
    use kotton_sys::store::{
        ObjectMetadata, ObjectStorage, ObjectStorageResult, SealedObjectAccess,
    };

    /// Land `bytes` bytes under `key` on `shelf`, counted for `user_id`.
    async fn land(m: &Meter, user_id: &str, shelf: &MemoryObjectStorage, key: &str, bytes: usize) {
        let key = StorageKey::parse(key).unwrap();
        let landing = m.landing(user_id, "local", shelf, &key).await;
        shelf.put(key.as_path(), &vec![0u8; bytes]).await.unwrap();
        m.landed(landing, bytes as u64);
    }

    /// **Of two landings under one key the second waits for the first**, and
    /// finds what it left, so one object two devices send at once is counted
    /// once. Another drive's landing does not wait.
    #[tokio::test]
    async fn two_landings_of_one_object_at_once_count_it_once() {
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(None);
        let key = StorageKey::parse("_pack/i-1").unwrap();
        let first = m.landing("a", "local", &shelf, &key).await;
        let mut second = Box::pin(m.landing("a", "local", &shelf, &key));
        let waited = tokio::time::timeout(std::time::Duration::from_millis(50), &mut second).await;
        assert!(waited.is_err(), "two objects were landing in one drive at once");
        m.landing("a", "drive-01", &shelf, &key).await;
        shelf.put(key.as_path(), &[0u8; 60]).await.unwrap();
        m.landed(first, 60);
        m.landed(second.await, 60);
        assert_eq!(m.held("a"), Some(60));
    }

    /// **A count measured while a smaller object lands is not lowered a second
    /// time**: the measure already had the object at its new length, and a
    /// count below what is held would admit a write past the quota.
    #[tokio::test]
    async fn a_measure_during_a_landing_never_leaves_the_count_below_what_is_held() {
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(None);
        land(&m, "a", &shelf, "_superblock/1", 100).await;
        let key = StorageKey::parse("_superblock/1").unwrap();
        let landing = m.landing("a", "local", &shelf, &key).await;
        shelf.put(key.as_path(), &[0u8; 40]).await.unwrap();
        m.set("a", Meter::measure(&shelf).await);
        m.landed(landing, 40);
        assert_eq!(m.held("a"), Some(40));
        land(&m, "a", &shelf, "_superblock/1", 10).await;
        assert_eq!(m.held("a"), Some(10), "with no measure between, it is lowered");
    }

    /// **A tenant's quota holds over every drive they keep here**: bytes in
    /// a made drive count against the pool as bytes in its first drive do,
    /// so a second drive is not a way past the number.
    #[tokio::test]
    async fn a_pools_quota_holds_over_every_drive_it_keeps() {
        let first = MemoryObjectStorage::new();
        let made = MemoryObjectStorage::new();
        first.put(Path::new("x/a"), &[0u8; 60]).await.unwrap();
        made.put(Path::new("x/b"), &[0u8; 40]).await.unwrap();
        let m = Meter::new(Some(100));
        m.set("a", 101);
        assert_eq!(Meter::measure_all(&[&first, &made]).await, 100);
        assert_eq!(m.admits("a", &[&first, &made], 0, 0).await, Ok(()), "exactly at the quota, across both");
        assert_eq!(m.admits("a", &[&first, &made], 0, 1).await, Err(Full { held: 100, quota: 100 }));
    }

    #[tokio::test]
    async fn a_pool_fills_to_its_quota_and_no_further() {
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(Some(100));
        assert_eq!(m.admits("a", &[&shelf], 0, 60).await, Ok(()));
        m.set("a", 60);
        assert_eq!(m.admits("a", &[&shelf], 0, 40).await, Ok(()));
        m.set("a", 100);
        // The cache says full; the walk says the shelf is empty, so the
        // refusal is re-measured and the write lands. The number is honest.
        assert_eq!(m.admits("a", &[&shelf], 0, 1).await, Ok(()));
        assert_eq!(m.held("a"), Some(0), "the re-measure corrected the cache");
        // Now the bytes are really there, counted as a completed write counts
        // them: the cache says full, the walk agrees, and the refusal carries
        // the measured number.
        land(&m, "a", &shelf, "packs/pack", 100).await;
        assert_eq!(
            m.admits("a", &[&shelf], 0, 1).await,
            Err(Full {
                held: 100,
                quota: 100
            })
        );
    }

    /// Two pools, two numbers, one meter: each is held to its own at the
    /// boundary. Exactly at the quota lands; one byte past it is refused —
    /// `held + incoming <= quota`, the rule the single quota had.
    #[tokio::test]
    async fn each_pool_is_held_to_its_own_number_at_the_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let db = kotton_device::db::open_machine_db(dir.path().join("agent.db"))
            .await
            .unwrap();
        init(&db).await.unwrap();
        let (small, large) = (MemoryObjectStorage::new(), MemoryObjectStorage::new());
        // The default is smaller than either pool's own number, so a meter
        // that read it instead would refuse both.
        let m = Meter::new(Some(10));
        m.set_pool_quota(&db, "small", 100).await.unwrap();
        m.set_pool_quota(&db, "large", 1000).await.unwrap();
        assert_eq!(m.quota("small"), Some(100));
        assert_eq!(m.quota("large"), Some(1000));

        land(&m, "small", &small, "packs/a", 60).await;
        assert_eq!(m.admits("small", &[&small], 0, 40).await, Ok(()), "exactly at the quota lands");
        assert_eq!(
            m.admits("small", &[&small], 0, 41).await,
            Err(Full { held: 60, quota: 100 }),
            "one byte past it is refused, and the refusal names the pool's own number"
        );

        // The small pool is full; the large one takes what the small one
        // could not, up to its own number and no further.
        land(&m, "small", &small, "packs/b", 40).await;
        assert_eq!(m.admits("small", &[&small], 0, 1).await, Err(Full { held: 100, quota: 100 }));
        assert_eq!(m.admits("large", &[&large], 0, 1000).await, Ok(()));
        assert_eq!(m.admits("large", &[&large], 0, 1001).await, Err(Full { held: 0, quota: 1000 }));
    }

    #[tokio::test]
    async fn a_pool_with_no_number_of_its_own_is_held_to_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let db = kotton_device::db::open_machine_db(dir.path().join("agent.db"))
            .await
            .unwrap();
        init(&db).await.unwrap();
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(Some(50));
        m.set_pool_quota(&db, "own", 500).await.unwrap();
        assert_eq!(m.quota("other"), Some(50));
        assert_eq!(m.admits("other", &[&shelf], 0, 51).await, Err(Full { held: 0, quota: 50 }));
        // Moving the default moves every pool without a number, and none with one.
        m.set_default_quota(Some(80));
        assert_eq!(m.quota("other"), Some(80));
        assert_eq!(m.quota("own"), Some(500));
        m.set_default_quota(None);
        assert_eq!(m.quota("other"), None);
        assert_eq!(m.admits("other", &[&shelf], 0, u64::MAX).await, Ok(()));
    }

    /// Lowered below what the pool holds: nothing is removed, and the next
    /// write is refused with both numbers.
    #[tokio::test]
    async fn a_quota_lowered_below_held_refuses_the_next_write_and_truncates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = kotton_device::db::open_machine_db(dir.path().join("agent.db"))
            .await
            .unwrap();
        init(&db).await.unwrap();
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(None);
        m.set_pool_quota(&db, "a", 1000).await.unwrap();
        land(&m, "a", &shelf, "packs/a", 300).await;
        m.set_pool_quota(&db, "a", 100).await.unwrap();
        assert_eq!(m.admits("a", &[&shelf], 0, 1).await, Err(Full { held: 300, quota: 100 }));
        assert_eq!(Meter::measure(&shelf).await, 300, "the shelf still holds every byte");
        assert_eq!(m.held("a"), Some(300));
    }

    #[tokio::test]
    async fn zero_is_not_a_quota() {
        let dir = tempfile::tempdir().unwrap();
        let db = kotton_device::db::open_machine_db(dir.path().join("agent.db"))
            .await
            .unwrap();
        init(&db).await.unwrap();
        let m = Meter::new(Some(50));
        m.set_pool_quota(&db, "a", 0).await.expect_err("0 is refused");
        assert_eq!(m.quota("a"), Some(50), "and nothing was set");
    }

    /// The number survives the vault: set, close the machine db, open it again
    /// under a fresh meter whose default differs, and the pool's own number is
    /// what it reads back.
    #[tokio::test]
    async fn a_pools_quota_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("system").join("agent.db");
        {
            let db = kotton_device::db::open_machine_db(&path).await.unwrap();
            init(&db).await.unwrap();
            let m = Meter::new(Some(10));
            m.set_pool_quota(&db, "alice", 4096).await.unwrap();
            m.set_pool_quota(&db, "bob", 1 << 20).await.unwrap();
            m.set_pool_quota(&db, "bob", 1 << 21).await.unwrap();
            db.close().await;
        }
        let db = kotton_device::db::open_machine_db(&path).await.unwrap();
        init(&db).await.unwrap();
        let m = Meter::new(Some(99));
        assert_eq!(m.quota("alice"), Some(99), "nothing is known before the load");
        m.load(&db).await.unwrap();
        assert_eq!(m.quota("alice"), Some(4096));
        assert_eq!(m.quota("bob"), Some(1 << 21), "the last number set is the one kept");
        assert_eq!(m.quota("carol"), Some(99), "a pool with no number reads this start's default");
    }

    /// A shelf that records every prefix it is asked to list, and lists, for
    /// a prefix, the entries it was given for it (nothing otherwise).
    struct Asked {
        asked: std::sync::Mutex<Vec<String>>,
        listing: Vec<(&'static str, Vec<ObjectMetadata>)>,
        /// What happens while it is being listed.
        meanwhile: Box<dyn Fn() + Send + Sync>,
    }

    fn dir(key: &str) -> ObjectMetadata {
        ObjectMetadata { key: key.into(), is_dir: true, size: 0, modified: None }
    }

    fn leaf(key: &str, size: u64) -> ObjectMetadata {
        ObjectMetadata { key: key.into(), is_dir: false, size, modified: Some(7) }
    }

    #[async_trait::async_trait]
    impl ObjectStorage for Asked {
        async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
            Err(ObjectStorageError::NotFound(key.display().to_string()))
        }
        async fn put(&self, _: &Path, _: &[u8]) -> ObjectStorageResult<()> {
            unreachable!("the meter writes nothing")
        }
        async fn delete(&self, _: &Path) -> ObjectStorageResult<()> {
            unreachable!("the meter deletes nothing")
        }
        async fn list(&self, _: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            unreachable!("the meter lists through `list_sealed`")
        }
        async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
            Err(ObjectStorageError::NotFound(key.display().to_string()))
        }
        fn backend_name(&self) -> &str {
            "asked"
        }
    }

    #[async_trait::async_trait]
    impl SealedObjectAccess for Asked {
        async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
            Err(ObjectStorageError::NotFound(key.display().to_string()))
        }
        async fn put_sealed(&self, _: &Path, _: &[u8]) -> ObjectStorageResult<()> {
            unreachable!("the meter writes nothing")
        }
        async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            let prefix = prefix.to_string_lossy().into_owned();
            self.asked.lock().unwrap().push(prefix.clone());
            (self.meanwhile)();
            Ok(self.listing.iter().find(|(p, _)| *p == prefix).map(|(_, l)| l.clone()).unwrap_or_default())
        }
    }

    /// **The meter descends only into directory keys it admitted** (kotton
    /// #352). A filesystem shelf no longer lists a directory named `..%2Fx`
    /// as `../x`, since its encoding never writes that name (kotton #349),
    /// but a bucket's listing can name `../x`, as this one does, and the
    /// admission stands for it. The walk refuses it where the listing enters, before it asks
    /// the shelf for anything under it: the store is asked at the root and
    /// under `a` only, and the bytes counted are the root's leaf and the leaf
    /// under `a`, none from outside the tree.
    #[tokio::test]
    async fn a_listed_directory_that_is_not_canonical_is_not_measured() {
        let shelf = Asked {
            asked: Default::default(),
            listing: vec![
                ("", vec![dir("../x"), leaf("top", 3), dir("a")]),
                ("a", vec![leaf("a/b", 5)]),
                ("../x", vec![leaf("../x/served", 6)]),
            ],
            meanwhile: Box::new(|| ()),
        };
        let total = Meter::measure(&shelf).await;

        let mut asked = shelf.asked.lock().unwrap().clone();
        asked.sort();
        assert_eq!(asked, ["", "a"], "the store was asked under a directory key that is not canonical");
        assert_eq!(total, 8);
    }

    /// **A walk that a newer count overtakes is not kept**: a drive retired while
    /// the shelves are walked sets what is left, and that count stands, with no
    /// refusal answered from the older walk.
    #[tokio::test]
    async fn a_walk_overtaken_by_a_newer_count_is_not_kept() {
        let m = Arc::new(Meter::new(Some(100)));
        m.set("a", 150);
        let retires = Arc::clone(&m);
        let shelf = Asked {
            asked: Default::default(),
            listing: vec![("", vec![leaf("top", 150)])],
            meanwhile: Box::new(move || retires.set("a", 40)),
        };
        assert_eq!(m.admits("a", &[&shelf], 0, 1).await, Err(Full { held: 150, quota: 100 }));
        assert_eq!(m.held("a"), Some(40), "the older walk replaced the newer count");
        assert_eq!(m.admits("a", &[&shelf], 0, 60).await, Ok(()), "what fits beside the newer count");
        assert!(m.admits("a", &[&shelf], 0, 61).await.is_err());
        assert_eq!(shelf.asked.lock().unwrap().len(), 2, "a refusal was answered from the older walk");
    }

    #[tokio::test]
    async fn no_quota_admits_everything() {
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(None);
        assert_eq!(m.admits("a", &[&shelf], 0, u64::MAX).await, Ok(()));
    }

    /// A person's room over `db`, their pool on no shelf, held to `quota` and
    /// to no floor.
    pub(crate) fn a_room(db: &Arc<SqlitePool>, quota: Option<u64>) -> Room {
        Room { db: Arc::clone(db), pools: Pools::new(), meter: Arc::new(Meter::new(quota)), reassembly: Default::default() }
    }

    /// **The number covers the files, what is held and what is carried**, in
    /// bytes, and nobody else's. What brings the three to the number is taken;
    /// one byte past it is refused with the whole of what is kept.
    #[tokio::test]
    async fn a_pools_room_counts_what_is_held_at_its_doors_and_what_is_carried() {
        let db = Arc::new(SqlitePool::connect("sqlite::memory:").await.unwrap());
        crate::doors::init(&db).await.unwrap();
        crate::carry::init(&db).await.unwrap();
        for (who, id, sealed) in [("alice", "h1", "ten bytes."), ("alice", "h2", "é"), ("bob", "h3", "bob's own")] {
            sqlx::query("INSERT INTO held_deliveries (user_id, handle_did, ephemeral_pub, sealed, received_at) VALUES (?, '', ?, ?, 0)")
                .bind(who).bind(id).bind(sealed).execute(db.as_ref()).await.unwrap();
        }
        sqlx::query("INSERT INTO carried_messages (user_id, ephemeral_pub, sealed, doors, handed_at, attempts, next_at) VALUES ('alice', 'c1', 'carried', '[]', 0, 0, 0)")
            .execute(db.as_ref()).await.unwrap();
        // The rows say no length, as a build from before the column leaves
        // them: the next start gives each its own.
        crate::doors::init(&db).await.unwrap();
        crate::carry::init(&db).await.unwrap();
        let room = a_room(&db, Some(100));
        let messages = room.messages("alice").await.unwrap();
        assert_eq!(messages, 10 + 2 + 7, "bytes held and carried for alice");
        assert_eq!(room.messages("nobody").await.unwrap(), 0);

        let shelf = MemoryObjectStorage::new();
        land(&room.meter, "alice", &shelf, "packs/a", 60).await;
        assert_eq!(room.meter.admits("alice", &[&shelf], messages, 21).await, Ok(()));
        assert_eq!(room.meter.admits("alice", &[&shelf], messages, 22).await, Err(Full { held: 79, quota: 100 }));
    }

    /// What a person's messages add up to, read from the messages themselves.
    async fn read_whole(db: &SqlitePool, user_id: &str) -> u64 {
        let n: i64 = sqlx::query(
            "SELECT COALESCE(SUM(LENGTH(CAST(sealed AS BLOB))), 0) AS n FROM (
                SELECT sealed FROM held_deliveries WHERE user_id = ?1
                UNION ALL SELECT sealed FROM carried_messages WHERE user_id = ?1)",
        )
        .bind(user_id).fetch_one(db).await.unwrap().get("n");
        n as u64
    }

    /// Every message kept, as it is kept.
    async fn kept(db: &SqlitePool) -> Vec<(String, String, String, i64)> {
        sqlx::query_as(
            "SELECT user_id, ephemeral_pub, sealed, received_at FROM held_deliveries
             UNION ALL SELECT user_id, ephemeral_pub, sealed, handed_at FROM carried_messages ORDER BY 1, 2",
        )
        .fetch_all(db).await.unwrap()
    }

    /// **A host started on state from before the lengths shows the number it
    /// showed**, and shows it again after a restart: the tables gain the column,
    /// each row its length, and every message is kept as it was. A message kept
    /// with no length since, as an older build keeps one, is counted from the
    /// next start.
    #[tokio::test]
    async fn a_host_started_on_state_from_before_the_lengths_shows_the_same_number() {
        let base = crate::instance::tests::a_state_dir();
        crate::instance::tests::created(base.path()).await;
        let path = base.path().join("system").join("agent.db");
        let db = kotton_device::db::open_machine_db(&path).await.unwrap();
        // The tables and the rows as that build wrote them.
        for ddl in [
            "CREATE TABLE held_deliveries (user_id TEXT NOT NULL, handle_did TEXT NOT NULL, ephemeral_pub TEXT NOT NULL,
             sealed TEXT NOT NULL, received_at INTEGER NOT NULL, handed_out INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (user_id, ephemeral_pub))",
            "CREATE TABLE carried_messages (user_id TEXT NOT NULL, ephemeral_pub TEXT NOT NULL, sealed TEXT NOT NULL,
             doors TEXT NOT NULL, handed_at INTEGER NOT NULL, attempts INTEGER NOT NULL, next_at INTEGER NOT NULL,
             through_epoch INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, ephemeral_pub))",
        ] {
            sqlx::query(ddl).execute(&db).await.unwrap();
        }
        const HOLD: &str = "INSERT INTO held_deliveries (user_id, handle_did, ephemeral_pub, sealed, received_at) VALUES (?, '', ?, ?, 7)";
        for (who, id, sealed) in [("alice", "h1", "é".repeat(100_000)), ("alice", "h2", "short".into()), ("bob", "h3", "bob's".into())] {
            sqlx::query(HOLD).bind(who).bind(id).bind(sealed).execute(&db).await.unwrap();
        }
        sqlx::query("INSERT INTO carried_messages (user_id, ephemeral_pub, sealed, doors, handed_at, attempts, next_at) VALUES ('alice', 'c1', ?, '[]', 5, 0, 0)")
            .bind("c".repeat(9_000)).execute(&db).await.unwrap();
        let (alice, bob, before) = (read_whole(&db, "alice").await, read_whole(&db, "bob").await, kept(&db).await);
        assert_eq!((alice, bob), (200_000 + 5 + 9_000, 5));
        kotton_record::close_sqlite(&db).await;

        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        for start in ["first", "second"] {
            let (_dir, door) = crate::control::tests::a_door();
            let host = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets.clone()).await.expect("a host");
            let room = host.peer.room();
            assert_eq!(room.messages("alice").await.unwrap(), alice, "alice's number at the {start} start");
            assert_eq!(room.messages("bob").await.unwrap(), bob, "bob's number at the {start} start");
            assert_eq!(kept(&room.db).await, before, "a message changed at the {start} start");
            host.shutdown().await;
        }

        let db = kotton_device::db::open_machine_db(&path).await.unwrap();
        sqlx::query(HOLD).bind("bob").bind("h4").bind("older build's").execute(&db).await.unwrap();
        crate::doors::init(&db).await.unwrap();
        assert_eq!(a_room(&Arc::new(db), None).messages("bob").await.unwrap(), bob + 13);
    }

    /// **Counting reads no message**: every table a count goes to is answered
    /// from an index that covers it, and no index holds a message.
    #[tokio::test]
    async fn counting_a_persons_room_reads_no_message() {
        let db = SqlitePool::connect("sqlite::memory:").await.unwrap();
        crate::doors::init(&db).await.unwrap();
        crate::carry::init(&db).await.unwrap();
        for (count, tables) in [(MESSAGES, vec!["held_deliveries", "carried_messages"]), (crate::carry::LENGTHS, vec!["carried_messages"])] {
            let plan: Vec<String> = sqlx::query(&format!("EXPLAIN QUERY PLAN {count}"))
                .bind("alice").fetch_all(&db).await.unwrap().iter().map(|r| r.get("detail")).collect();
            let reads: Vec<&String> = plan.iter().filter(|step| step.contains("held_") || step.contains("carried_")).collect();
            let covered: Vec<String> = tables.iter().map(|t| format!("SEARCH {t} USING COVERING INDEX {t}_lengths (user_id=?)")).collect();
            assert_eq!(reads, covered.iter().collect::<Vec<_>>(), "{plan:?}");
        }
        let holding: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM sqlite_master AS m, pragma_index_info(m.name) AS i WHERE m.type = 'index' AND i.name = 'sealed'",
        )
        .fetch_one(&db).await.unwrap().get("n");
        assert_eq!(holding, 0);
    }

    /// **A pickup, a drop and an expiry give back exactly what was counted.**
    /// After each, the number is what the messages still kept add up to.
    #[tokio::test]
    async fn a_pickup_a_drop_and_an_expiry_give_back_exactly_what_was_counted() {
        use kotton_wire::ipc::{CarriedMessage, HeldDoor, SealedDm};
        let db = Arc::new(SqlitePool::connect("sqlite::memory:").await.unwrap());
        crate::doors::init(&db).await.unwrap();
        crate::carry::init(&db).await.unwrap();
        sqlx::query("INSERT INTO held_doors (user_id, epoch, handle_did, seed, admit) VALUES ('alice', 1, 'h', '', '')")
            .execute(db.as_ref()).await.unwrap();
        let room = a_room(&db, None);
        let sealed = |id: &str, pad: usize| SealedDm { ephemeral_pub: id.into(), nonce: "n".into(), body: "é".repeat(pad) };
        let len = |id: &str, pad| serde_json::to_string(&sealed(id, pad)).unwrap().len() as u64;
        let door = || HeldDoor { epoch: 1, seed: B64.encode([1; 32]), admit: B64.encode([2; 32]) };
        let carried = |id: &str, pad| CarriedMessage { sealed: sealed(id, pad), doors: vec![door()] };
        let week = crate::doors::HELD_FOR_SECS;

        for (id, pad, at) in [("h1", 10, 5 * week), ("h2", 2_000, 5 * week), ("h3", 300, 6 * week)] {
            crate::doors::keep_at(&room, "alice", "h", sealed(id, pad), at).await;
        }
        crate::carry::carry(&room, "alice", vec![carried("c1", 40), carried("c2", 5_000)], vec![]).await;
        // Handed again with other bytes, the message kept is the first.
        crate::carry::carry(&room, "alice", vec![carried("c1", 41)], vec![]).await;
        let mut number = len("h1", 10) + len("h2", 2_000) + len("h3", 300) + len("c1", 40) + len("c2", 5_000);
        assert_eq!(room.messages("alice").await.unwrap(), number);

        crate::doors::take_at(&db, "alice", vec!["h1".into()], 6 * week).await;
        number -= len("h1", 10);
        assert_eq!(room.messages("alice").await.unwrap(), number, "a pickup");
        crate::carry::carry(&room, "alice", vec![], vec!["c2".into()]).await;
        number -= len("c2", 5_000);
        assert_eq!(room.messages("alice").await.unwrap(), number, "a drop");
        crate::doors::take_at(&db, "alice", vec![], 6 * week + 1).await;
        number -= len("h2", 2_000);
        assert_eq!(room.messages("alice").await.unwrap(), number, "an expiry");
        assert_eq!(read_whole(&db, "alice").await, number, "what is still kept");
    }

    /// The floor is what is left free after what arrives, on the disk the
    /// state is on; a disk that cannot be read takes nothing, and no floor
    /// asks nothing.
    #[test]
    fn the_floor_is_the_space_left_free_on_the_disk_the_state_is_on() {
        let dir = tempfile::tempdir().unwrap();
        let on = |state: &Path, floor| Meter { floor: AtomicU64::new(floor), state: state.to_path_buf(), ..Meter::new(None) };
        assert_eq!(on(dir.path(), 1).above_the_floor(1), Ok(()));
        assert!(on(dir.path(), 1).above_the_floor(u64::MAX).is_err(), "more than the disk has free");
        let low = on(dir.path(), u64::MAX).above_the_floor(1).unwrap_err();
        assert!(low.contains("low on disk space"), "{low}");
        let gone = dir.path().join("gone");
        let unread = on(&gone, 1).above_the_floor(1).unwrap_err();
        assert!(unread.contains("could not read how much space is free"), "{unread}");
        assert_eq!(on(&gone, 0).above_the_floor(u64::MAX), Ok(()));
    }

    #[test]
    fn the_floor_is_one_gib_where_the_setting_is_absent_or_no_number() {
        for (set, floor) in [(None, FREE_FLOOR), (Some(""), FREE_FLOOR), (Some("1 GiB"), FREE_FLOOR), (Some(" 4096 "), 4096), (Some("0"), 0)] {
            assert_eq!(number_from("KVAULTD_FREE_FLOOR_BYTES", set, FREE_FLOOR), floor, "{set:?}");
        }
    }
}
