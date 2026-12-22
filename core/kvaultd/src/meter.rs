// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one meter a keeper has (RFC-0084 V3): sealed bytes held per pool, and
//! the quota each pool may fill.
//!
//! What a vault can see about what it holds is a byte count and when it
//! changes. That is the whole of what it may charge for, so it is the whole of
//! what is measured here. There is no meter for files and none for records,
//! because the vault cannot tell them apart.
//!
//! `held` is a cached count: measured by walking the pool's shelves — one per
//! drive the tenant keeps here (`crate::drives`) — when the pool is loaded,
//! moved by each object that lands, by what the shelf then holds of it over
//! what it held before ([`Meter::landing`]), and re-measured before any
//! refusal — so a write is never refused on a stale number, and the walk is
//! paid only at the boundary rather than on every write. An object written
//! again is counted once, and a transfer that does not land is not counted.
//! The count is not stored anywhere: the shelf *is* the record of what is held.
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

use kotton_store::StorageKey;
use kotton_sys::store::{ObjectStorageError, SyncableStore};
use sqlx::{Row as _, SqlitePool};
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

/// Why a write was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    pub held: u64,
    pub quota: u64,
}

/// A pool's cached count.
#[derive(Default)]
struct Count {
    bytes: u64,
    /// How many times a measure has set `bytes`, so a landing can tell whether
    /// one did since it began.
    measures: u64,
    /// A write may have left the shelf holding more than `bytes` says
    /// ([`Meter::answered_an_error`]), so the pool is measured before the
    /// count is used. The next measure settles it.
    unsettled: bool,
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
        }
    }

    /// The default read from the keeper's environment: `KVAULTD_QUOTA_BYTES`,
    /// absent or `0` meaning none.
    pub fn from_env() -> Self {
        let quota = std::env::var("KVAULTD_QUOTA_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|q| *q > 0);
        Self::new(quota)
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
        count.unsettled = false;
    }

    /// Bytes this vault believes it holds for a pool, `None` for a pool it has
    /// to measure to say: one never measured, or whose count is unsettled.
    pub fn held(&self, user_id: &str) -> Option<u64> {
        self.held.read().unwrap().get(user_id).filter(|count| !count.unsettled).map(|count| count.bytes)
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
        let one_at_a_time = lock.lock_owned().await;
        let measures = self.held.read().unwrap().get(user_id).map_or(0, |count| count.measures);
        let was = shelf.metadata(key.as_path()).await.map_or(0, |held| held.size);
        Landing { user_id: user_id.to_string(), was, measures, _one_at_a_time: one_at_a_time }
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
        if now >= landing.was {
            count.bytes = count.bytes.saturating_add(now - landing.was);
        } else if count.measures == landing.measures {
            count.bytes = count.bytes.saturating_sub(landing.was - now);
        }
    }

    /// The write of `landing` answered something other than that it landed.
    /// That does not say the shelf holds nothing of it: a bucket can keep an
    /// object whose answer was lost. So `shelf` is asked again what it holds
    /// under `key`, while nothing else lands in the drive, and the count moves
    /// by the difference. A write refused before it reached the shelf left
    /// what was there, and moves nothing.
    ///
    /// Where the shelf does not say, or says that an object it held is gone,
    /// which no write does, the count is unsettled and the pool is measured
    /// before it is used.
    pub async fn answered_an_error(&self, landing: Landing, shelf: &dyn SyncableStore, key: &StorageKey) {
        match shelf.metadata(key.as_path()).await {
            Ok(held) => self.landed(landing, held.size),
            Err(ObjectStorageError::NotFound(_)) if landing.was == 0 => {}
            Err(_) => self.held.write().unwrap().entry(landing.user_id).or_default().unsettled = true,
        }
    }

    /// May a write of `incoming` bytes land in this pool, under this pool's
    /// own number? A write that brings the pool to exactly its quota lands;
    /// one byte past it is refused — `held + incoming <= quota`, the rule the
    /// single quota had. The pool's shelves — every drive it keeps — are
    /// walked only when the cached count says no or is unsettled, so the
    /// answer at the boundary is exact and the walk is not paid on every write.
    pub async fn admits(
        &self,
        user_id: &str,
        shelves: &[&dyn SyncableStore],
        incoming: u64,
    ) -> Result<(), Full> {
        let Some(quota) = self.quota(user_id) else {
            return Ok(());
        };
        let (cached, unsettled) =
            self.held.read().unwrap().get(user_id).map_or((0, false), |count| (count.bytes, count.unsettled));
        if !unsettled && cached.saturating_add(incoming) <= quota {
            return Ok(());
        }
        let measured = Self::measure_all(shelves).await;
        self.set(user_id, measured);
        if measured.saturating_add(incoming) <= quota {
            Ok(())
        } else {
            Err(Full {
                held: measured,
                quota,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(m.admits("a", &[&first, &made], 0).await, Ok(()), "exactly at the quota, across both");
        assert_eq!(m.admits("a", &[&first, &made], 1).await, Err(Full { held: 100, quota: 100 }));
    }

    #[tokio::test]
    async fn a_pool_fills_to_its_quota_and_no_further() {
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(Some(100));
        assert_eq!(m.admits("a", &[&shelf], 60).await, Ok(()));
        m.set("a", 60);
        assert_eq!(m.admits("a", &[&shelf], 40).await, Ok(()));
        m.set("a", 100);
        // The cache says full; the walk says the shelf is empty, so the
        // refusal is re-measured and the write lands. The number is honest.
        assert_eq!(m.admits("a", &[&shelf], 1).await, Ok(()));
        assert_eq!(m.held("a"), Some(0), "the re-measure corrected the cache");
        // Now the bytes are really there, counted as a completed write counts
        // them: the cache says full, the walk agrees, and the refusal carries
        // the measured number.
        land(&m, "a", &shelf, "packs/pack", 100).await;
        assert_eq!(
            m.admits("a", &[&shelf], 1).await,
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
        assert_eq!(m.admits("small", &[&small], 40).await, Ok(()), "exactly at the quota lands");
        assert_eq!(
            m.admits("small", &[&small], 41).await,
            Err(Full { held: 60, quota: 100 }),
            "one byte past it is refused, and the refusal names the pool's own number"
        );

        // The small pool is full; the large one takes what the small one
        // could not, up to its own number and no further.
        land(&m, "small", &small, "packs/b", 40).await;
        assert_eq!(m.admits("small", &[&small], 1).await, Err(Full { held: 100, quota: 100 }));
        assert_eq!(m.admits("large", &[&large], 1000).await, Ok(()));
        assert_eq!(m.admits("large", &[&large], 1001).await, Err(Full { held: 0, quota: 1000 }));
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
        assert_eq!(m.admits("other", &[&shelf], 51).await, Err(Full { held: 0, quota: 50 }));
        // Moving the default moves every pool without a number, and none with one.
        m.set_default_quota(Some(80));
        assert_eq!(m.quota("other"), Some(80));
        assert_eq!(m.quota("own"), Some(500));
        m.set_default_quota(None);
        assert_eq!(m.quota("other"), None);
        assert_eq!(m.admits("other", &[&shelf], u64::MAX).await, Ok(()));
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
        assert_eq!(m.admits("a", &[&shelf], 1).await, Err(Full { held: 300, quota: 100 }));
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
        };
        let total = Meter::measure(&shelf).await;

        let mut asked = shelf.asked.lock().unwrap().clone();
        asked.sort();
        assert_eq!(asked, ["", "a"], "the store was asked under a directory key that is not canonical");
        assert_eq!(total, 8);
    }

    #[tokio::test]
    async fn no_quota_admits_everything() {
        let shelf = MemoryObjectStorage::new();
        let m = Meter::new(None);
        assert_eq!(m.admits("a", &[&shelf], u64::MAX).await, Ok(()));
    }
}
