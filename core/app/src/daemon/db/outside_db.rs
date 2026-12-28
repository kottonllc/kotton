// SPDX-License-Identifier: AGPL-3.0-or-later
//! The files apps have open in other programs of the computer's, one row an open
//! (`migrations_user/0017_outside_open.sql`): which app, and nothing of the file.

use super::db_err;
use sqlx::SqlitePool;
use std::io;

/// Record that `app_id` has a file open. The row it is, for [`forget`].
pub async fn begin(db: &SqlitePool, app_id: &str) -> io::Result<i64> {
    let row = sqlx::query("INSERT INTO outside_open (app_id) VALUES (?)").bind(app_id).execute(db).await.map_err(db_err)?;
    Ok(row.last_insert_rowid())
}

/// The rows recorded for `app_id`.
pub async fn recorded(db: &SqlitePool, app_id: &str) -> io::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT id FROM outside_open WHERE app_id = ? ORDER BY id").bind(app_id).fetch_all(db).await.map_err(db_err)
}

/// Remove `rows`.
pub async fn forget(db: &SqlitePool, rows: &[i64]) -> io::Result<()> {
    for row in rows {
        sqlx::query("DELETE FROM outside_open WHERE id = ?").bind(row).execute(db).await.map_err(db_err)?;
    }
    Ok(())
}

/// Remove every row recorded for `app_id`.
pub async fn forget_app(db: impl sqlx::SqliteExecutor<'_>, app_id: &str) -> io::Result<()> {
    sqlx::query("DELETE FROM outside_open WHERE app_id = ?").bind(app_id).execute(db).await.map_err(db_err)?;
    Ok(())
}
