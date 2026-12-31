// SPDX-License-Identifier: AGPL-3.0-or-later
//! **Which drives this device has added** (kottonllc/kotton#1291): the person's answer, on this
//! device, to how it holds a drive a host keeps, as kotton-protocol's *A drive is where things live
//! and a device keeps what its person chose* asks it of them.
//!
//! One row per person and drive, by the drive's id (`added_drives`, migration `0039`), and none for
//! a drive this device has not answered for. The answer is this device's own: it is sent nowhere,
//! and one drive's says nothing of another's. `pin <drive> whole` and `pin <drive> on-demand` give
//! it ([`super::pins::set`]), and so does making the drive here (`super::drive_verbs`): its row is
//! written before its host is asked to make it, so that it is added before any pass can run with it.
//! A make the host refuses leaves the row. The row is this device's alone, and a drive no host keeps
//! gives nothing by being added.
//!
//! **A drive not added** is listed for its person and given to no app. A pass keeps its index,
//! passes changes both ways, and holds none of the person's files that its host holds
//! ([`super::pins::keep_the_index`]).
//!
//! The rows are read once, as the daemon starts ([`read`]), and held on the [`DeviceRuntime`], since
//! an app's every call is asked of them. [`add`] writes the row and then what is held.

use crate::DeviceRuntime;
use sqlx::SqlitePool;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::RwLock;

/// The ids of the drives each person has added here.
pub(crate) type Held = RwLock<BTreeMap<String, BTreeSet<String>>>;

/// Read what everyone on this device has added into `runtime`, before any door is served and any
/// pass is run.
pub async fn read(runtime: &DeviceRuntime, db: &SqlitePool) -> io::Result<()> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT user_id, drive_id FROM added_drives").fetch_all(db).await.map_err(io::Error::other)?;
    let mut held = BTreeMap::<String, BTreeSet<String>>::new();
    for (person, drive) in rows {
        held.entry(person).or_default().insert(drive);
    }
    *runtime.drives_added.write().unwrap() = held;
    Ok(())
}

/// The ids of the drives `user_id` has added on this device.
pub fn all(runtime: &DeviceRuntime, user_id: &str) -> BTreeSet<String> {
    runtime.drives_added.read().unwrap().get(user_id).cloned().unwrap_or_default()
}

/// Whether `user_id` has added the drive whose id is `drive` on this device.
pub fn is_added(runtime: &DeviceRuntime, user_id: &str, drive: &str) -> bool {
    runtime.drives_added.read().unwrap().get(user_id).is_some_and(|added| added.contains(drive))
}

/// Add the drive whose id is `drive` for `user_id` on this device. One added stays as it is.
pub async fn add(runtime: &DeviceRuntime, db: &SqlitePool, user_id: &str, drive: &str) -> io::Result<()> {
    let row = sqlx::query("INSERT OR IGNORE INTO added_drives (user_id, drive_id, added_at) VALUES (?, ?, ?)");
    let row = row.bind(user_id).bind(drive).bind(kotton_common::time::now_secs());
    row.execute(db).await.map_err(io::Error::other)?;
    runtime.drives_added.write().unwrap().entry(user_id.to_owned()).or_default().insert(drive.to_owned());
    Ok(())
}

/// Let go of what is held of `user_id`, before their rows on this device are removed.
pub fn forget(runtime: &DeviceRuntime, user_id: &str) {
    runtime.drives_added.write().unwrap().remove(user_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn runtime() -> (tempfile::TempDir, DeviceRuntime) {
        let dir = tempfile::tempdir().unwrap();
        let secrets = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let config = crate::config::RuntimeConfig::default();
        let runtime = DeviceRuntime::new_with_secrets(dir.path().to_owned(), config, secrets).await.unwrap();
        (dir, runtime)
    }

    /// **Two drives' ids are two rows**: adding one says nothing of the other, nor of another
    /// person's, and a daemon that starts again reads what was added and no more.
    #[tokio::test]
    async fn two_ids_are_two_rows() {
        let (dir, rt) = runtime().await;
        let db = crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap();
        add(&rt, &db, "alice", "one").await.unwrap();
        add(&rt, &db, "alice", "one").await.unwrap();
        let (_dir, started_again) = runtime().await;
        assert!(all(&started_again, "alice").is_empty());
        read(&started_again, &db).await.unwrap();
        for rt in [&rt, &started_again] {
            assert!(is_added(rt, "alice", "one"));
            assert!(!is_added(rt, "alice", "two"), "adding one drive added another");
            assert!(!is_added(rt, "bob", "one"), "alice's answer is bob's");
        }
        add(&rt, &db, "alice", "two").await.unwrap();
        assert_eq!(all(&rt, "alice"), BTreeSet::from(["one".to_owned(), "two".to_owned()]));
        forget(&rt, "alice");
        assert!(all(&rt, "alice").is_empty());
    }

    /// **A device that kept a drive before it was asked has it added**, once, wherever hosts list
    /// it, and has added no other drive its hosts keep.
    #[tokio::test]
    async fn a_drive_kept_before_this_is_added() {
        let dir = tempfile::tempdir().unwrap();
        let db = kotton_record::open_sqlite(&dir.path().join("agent.db")).await.unwrap();
        let (before, this): (Vec<_>, Vec<_>) = crate::db::MIGRATOR.iter().partition(|m| m.version < 39);
        for m in before {
            sqlx::raw_sql(&m.sql[..]).execute(&db).await.unwrap();
        }
        for (person, tree, id) in [("alice", "d1", Some("first")), ("alice", "d2", Some("first")), ("alice", "d3", Some("photos")), ("bob", "local", None)] {
            let row = sqlx::query("INSERT INTO drives (user_id, vault_key, tenancy, tree, name, node_id, recorded_at, drive_id) VALUES (?, x'07', ?, ?, 'a', 'host', 5, ?)");
            row.bind(person).bind(person).bind(tree).bind(id).execute(&db).await.unwrap();
        }
        for m in this {
            sqlx::raw_sql(&m.sql[..]).execute(&db).await.unwrap();
        }
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT user_id, drive_id FROM added_drives").fetch_all(&db).await.unwrap();
        assert_eq!(rows, [("alice".to_owned(), "first".to_owned())]);
    }
}
