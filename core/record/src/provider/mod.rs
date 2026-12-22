// SPDX-License-Identifier: AGPL-3.0-or-later
//! Relational database provider (SQLite)
//!
//! ## Modules
//!
//! ### Connection pool
//!
//! - [`open_sqlite`] — open/create a connection pool
//! - [`close_sqlite`] — close a pool, every connection of it
//! - [`migrate`] — run an embedded `sqlx::migrate!()` migrator
//! - [`SqlitePool`] — re-exported for callers that need the pool type
//!
//! ### Schema-aware record store (M16+)
//!
//! - [`record_store`] — [`RecordStore`] trait, [`Record`], [`RecordFilter`], error types
//! - [`sqlite_record_store`] — [`SqliteRecordStore`] implementation backed by rusqlite
//!
//! ```rust,no_run
//! use kotton_record::{
//!     record_store::{RecordFilter, RecordStore},
//!     sqlite_record_store::SqliteRecordStore,
//! };
//! use kotton_schemas::{core::CoreSchema, SchemaId};
//! use std::path::Path;
//!
//! # #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let store = SqliteRecordStore::open(Path::new("records.db"), None)?;
//! let notes = CoreSchema::Notes.definition();
//! store.create_table(&notes).await?;
//!
//! let nsid = SchemaId::from_static(kotton_common::namespace::NSID_NOTES);
//! let id = store.insert(&nsid, serde_json::json!({"title": "Hello"})).await?;
//! let records = store.query(&nsid, RecordFilter::new()).await?;
//! # Ok(()) }
//! ```

pub mod record_store;
pub mod sqlite_record_store;

// Re-exports — record store
pub use record_store::{
    ChangesetRow, Record, RecordChangeset, RecordFilter, RecordId, RecordStore, RecordStoreError,
    RootSelection, SyncWatermark,
};
pub use sqlite_record_store::{SqliteRecordStore, StoreClock, WriteSignal};

// Re-exports — connection pool
pub use sqlx::SqlitePool;

use std::path::Path;

/// Open (or create) a SQLite database at `path`.
///
/// Creates missing parent directories owner-only (`0700`), and leaves an
/// existing one as it is (`kotton_common::fs::create_dir_all_owner_only`):
/// the record store is often the first to make a node's base dir and
/// `system/`. Returns a connection pool ready
/// for queries. Callers are responsible for running migrations via
/// [`migrate`] or `sqlx::migrate!()`.
pub async fn open_sqlite(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    if let Some(parent) = path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent).map_err(|e| {
            sqlx::Error::Io(std::io::Error::other(
                format!("failed to create database directory: {e}"),
            ))
        })?;
    }

    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        // A pooled writer must WAIT for the write lock, not fail fast with
        // SQLITE_BUSY ("database is locked"). SQLite permits a single writer, so
        // without a busy timeout two concurrent writes on the pool race and one
        // errors immediately under load. Ten seconds is generous; a real
        // contended write completes in milliseconds.
        .busy_timeout(std::time::Duration::from_secs(10))
        // WAL lets readers proceed alongside the single writer (throughput) and
        // matches the record store's journal mode.
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
        .foreign_keys(true);

    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
}

/// Close `pool`: when this returns, no connection of it is open, and the last
/// one to a WAL database has written its `-wal` back and removed it. It waits
/// for every connection still lent, as `SqlitePool::close` says it does.
///
/// `SqlitePool::close` alone holds neither, for a connection on its way back
/// when it is called. One already past the pool's check that it is closed goes
/// to the idle queue after the close last emptied it, and stays open. And each
/// idle connection the close shuts counts as one handed back twice, so where
/// one lay idle the close returns with another still out, closing on a thread
/// of its own. The pool counts a connection until it has closed, so this
/// closes what has come back until the pool counts none; a closed pool opens
/// and lends no more. It looks again each millisecond because the pool tells
/// nobody when a connection closes.
pub async fn close_sqlite(pool: &SqlitePool) {
    loop {
        pool.close().await;
        if pool.size() == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

/// Run a pre-built [`sqlx::migrate::Migrator`] against `pool`.
///
/// Use this with `sqlx::migrate!("./migrations")` in the consuming crate:
/// ```ignore
/// let pool = kotton_record::open_sqlite(&path).await?;
/// kotton_record::migrate(&pool, &sqlx::migrate!("./migrations")).await?;
/// ```
pub async fn migrate(
    pool: &SqlitePool,
    migrator: &sqlx::migrate::Migrator,
) -> Result<(), sqlx::migrate::MigrateError> {
    migrator.run(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Semaphore;

    /// A pool over a WAL database in `dir` whose every connection, on its way
    /// back and past the pool's check that it is closed, adds a permit to the
    /// first semaphore and waits for one of the second.
    fn held_on_the_way_back(dir: &Path) -> (SqlitePool, Arc<Semaphore>, Arc<Semaphore>) {
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(dir.join("a.db"))
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        let (returning, go_on) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        let (at, on) = (Arc::clone(&returning), Arc::clone(&go_on));
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(5)
            .after_release(move |_, _| {
                let (at, on) = (Arc::clone(&at), Arc::clone(&on));
                Box::pin(async move {
                    at.add_permits(1);
                    on.acquire().await.unwrap().forget();
                    Ok(true)
                })
            })
            .connect_lazy_with(options);
        (pool, returning, go_on)
    }

    /// Close `pool` while one connection of it is held on its way back: the
    /// close waits for it, and leaves none open and no `-wal` in `dir`.
    async fn closes_whole(pool: &SqlitePool, dir: &Path, go_on: &Semaphore) {
        assert!(dir.join("a.db-wal").exists(), "the database is not in WAL mode");
        let mut closed = Box::pin(close_sqlite(pool));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut closed).await.is_err(),
            "the pool was closed while a connection of it was out"
        );
        go_on.add_permits(1);
        closed.await;
        assert_eq!(pool.size(), 0, "a connection of the closed pool is open");
        assert!(!dir.join("a.db-wal").exists(), "a connection to the database is open");
    }

    /// **A closed pool has no connection open**, one that was on its way back
    /// when the close began included.
    #[tokio::test]
    async fn a_closed_pool_has_no_connection_open() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, returning, go_on) = held_on_the_way_back(dir.path());
        let mut one = pool.acquire().await.unwrap();
        sqlx::query("CREATE TABLE t (a INTEGER)").execute(&mut *one).await.unwrap();
        drop(one);
        returning.acquire().await.unwrap().forget();
        closes_whole(&pool, dir.path(), &go_on).await;
    }

    /// **The same where another connection lay idle**: closing the idle one
    /// does not end the wait for the one still out.
    #[tokio::test]
    async fn a_closed_pool_has_no_connection_open_where_another_lay_idle() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, returning, go_on) = held_on_the_way_back(dir.path());
        let mut one = pool.acquire().await.unwrap();
        sqlx::query("CREATE TABLE t (a INTEGER)").execute(&mut *one).await.unwrap();
        let other = pool.acquire().await.unwrap();
        go_on.add_permits(1);
        drop(one);
        returning.acquire().await.unwrap().forget();
        while pool.num_idle() == 0 {
            tokio::task::yield_now().await;
        }
        drop(other);
        returning.acquire().await.unwrap().forget();
        closes_whole(&pool, dir.path(), &go_on).await;
    }
}
