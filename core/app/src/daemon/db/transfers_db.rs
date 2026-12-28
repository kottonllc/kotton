// SPDX-License-Identifier: AGPL-3.0-or-later
//! The copies under way of a person's files, one row an app
//! (`migrations_user/0016_transfers_under_way.sql`): which app, and which way.

use super::db_err;
use kotton_wire::runner::TransferDirection;
use sqlx::SqlitePool;
use std::io;

fn word(direction: TransferDirection) -> &'static str {
    match direction {
        TransferDirection::BringingIn => "bringing-in",
        TransferDirection::SavingOut => "saving-out",
        TransferDirection::CopyingAcross => "copying-across",
        TransferDirection::MovingAcross => "moving-across",
    }
}

/// Record that `app_id` has a copy under way.
pub async fn begin(db: &SqlitePool, app_id: &str, direction: TransferDirection) -> io::Result<()> {
    sqlx::query("INSERT OR REPLACE INTO transfers_under_way (app_id, direction) VALUES (?, ?)")
        .bind(app_id)
        .bind(word(direction))
        .execute(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Which way the copy recorded for `app_id` was going, or `None` where none is.
pub async fn recorded(db: &SqlitePool, app_id: &str) -> io::Result<Option<TransferDirection>> {
    let direction = sqlx::query_scalar::<_, String>("SELECT direction FROM transfers_under_way WHERE app_id = ?")
        .bind(app_id)
        .fetch_optional(db)
        .await
        .map_err(db_err)?;
    Ok(direction.and_then(|said| {
        use TransferDirection::{BringingIn, CopyingAcross, MovingAcross, SavingOut};
        [BringingIn, SavingOut, CopyingAcross, MovingAcross].into_iter().find(|one| word(*one) == said)
    }))
}

/// Remove what is recorded for `app_id`.
pub async fn forget(db: impl sqlx::SqliteExecutor<'_>, app_id: &str) -> io::Result<()> {
    sqlx::query("DELETE FROM transfers_under_way WHERE app_id = ?")
        .bind(app_id)
        .execute(db)
        .await
        .map_err(db_err)?;
    Ok(())
}
