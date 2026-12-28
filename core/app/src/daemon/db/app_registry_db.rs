// SPDX-License-Identifier: AGPL-3.0-or-later
//! DB access for the `app_registry` table.
//!
//! The table is created by `migrations/0006_v0_6_app_registry.sql`.

use super::{db_err, handler_registry_db, outside_db, role_db, transfers_db};
use kotton_grant::daemon::db::{grant_db, schema_grants_db};
use kotton_schemas::{CapabilityGrant, NamedDrive};
use kotton_wire::ipc::InstalledApp;
use kotton_wire::GrantEnvelope;
use sqlx::{Row, SqlitePool};
use std::io;
use std::sync::Arc;
// ── Queries ───────────────────────────────────────────────────────────────────

/// Insert a new app row.
///
/// `capabilities` should be a JSON-encoded `Vec<String>` like
/// `["schema.read:<publisher>/<name>", "schema.write:<publisher>/<name>"]`.
/// `wasm_hash` is a BLAKE3 hex digest of the WASM bytes, used by
/// `app verify` to confirm the on-disk binary matches the stored hash.
// Allowed: one argument per `app_registry` column it writes, as `insert_paired_node` does for its table.
#[allow(clippy::too_many_arguments)]
pub async fn insert_app(
    db: &Arc<SqlitePool>,
    app_id: &str,
    name: &str,
    version: &str,
    capabilities_json: &str,
    wasm_path: &str,
    installed_at: &str,
    wasm_hash: &str,
    approved_json: &str,
    bindings_json: Option<&str>,
) -> io::Result<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO app_registry \
         (app_id, name, version, capabilities, wasm_path, installed_at, wasm_hash, approved_json, \
          bindings_json) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(app_id)
    .bind(name)
    .bind(version)
    .bind(capabilities_json)
    .bind(wasm_path)
    .bind(installed_at)
    .bind(wasm_hash)
    .bind(approved_json)
    .bind(bindings_json)
    .execute(db.as_ref())
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Return the stored `wasm_hash` for an app. Returns `None` if not found.
pub async fn get_wasm_hash(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Option<String>> {
    sqlx::query_scalar("SELECT wasm_hash FROM app_registry WHERE app_id = ?")
        .bind(app_id)
        .fetch_optional(db.as_ref())
        .await
        .map_err(db_err)
}

/// Delete an app's row and everything else recorded under its id, all or none: its grants and
/// how long each lasts, its schema grants, the schemas it handles, its roles, that a copy of
/// its was under way, and that it had a file open outside.
///
/// What stays is that the person was given grants for an app that ships under the id
/// ([`shipped_was_given`]): that is of the body beside the daemon, which an uninstall does not
/// remove, and without it a later opening would give again what the person took back.
pub async fn delete_app(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<()> {
    let mut tx = db.begin().await.map_err(db_err)?;
    grant_db::delete_envelopes_for_app(&mut *tx, app_id).await?;
    grant_db::delete_lifetimes_for_app(&mut *tx, app_id).await?;
    schema_grants_db::delete_all_for_app(&mut *tx, app_id).await?;
    handler_registry_db::delete_all_for_app(&mut *tx, app_id).await?;
    role_db::delete_all_for_app(&mut *tx, app_id).await?;
    transfers_db::forget(&mut *tx, app_id).await?;
    outside_db::forget_app(&mut *tx, app_id).await?;
    sqlx::query("DELETE FROM app_registry WHERE app_id = ?")
        .bind(app_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

/// Remove what `app_id` may reach: the grants stored for it and the approval its row records,
/// both or neither. An app whose row stays has no reach until an approval is recorded again.
pub async fn clear_reach(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<()> {
    let mut tx = db.begin().await.map_err(db_err)?;
    grant_db::delete_envelopes_for_app(&mut *tx, app_id).await?;
    sqlx::query(
        "UPDATE app_registry SET approved_json = '', bindings_json = NULL, capabilities = '[]' WHERE app_id = ?",
    )
    .bind(app_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

/// Record `envelope` as what the app that ships as `app_id` holds, in place of any before it, and
/// that the app was given it ([`shipped_was_given`]): all or none.
pub async fn give_shipped(db: &Arc<SqlitePool>, app_id: &str, envelope: &GrantEnvelope) -> io::Result<()> {
    let mut tx = db.begin().await.map_err(db_err)?;
    grant_db::delete_envelopes_for_app(&mut *tx, app_id).await?;
    grant_db::store_envelope(&mut *tx, app_id, envelope).await?;
    sqlx::query("INSERT OR IGNORE INTO shipped_apps_given (app_id) VALUES (?)")
        .bind(app_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

/// Whether the person was ever given grants for the app that ships as `app_id`, whatever has
/// become of them since and whatever was installed and uninstalled under the id.
pub async fn shipped_was_given(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM shipped_apps_given WHERE app_id = ?)")
        .bind(app_id)
        .fetch_one(db.as_ref())
        .await
        .map_err(db_err)
}

/// Retrieve a single app. Returns `None` if not found.
pub async fn get_app(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Option<InstalledApp>> {
    let row = sqlx::query(
        "SELECT app_id, name, version, capabilities, installed_at, bundle_path, dev \
         FROM app_registry WHERE app_id = ?",
    )
    .bind(app_id)
    .fetch_optional(db.as_ref())
    .await
    .map_err(db_err)?;

    Ok(row.map(|r| {
        let caps_json: String = r.get("capabilities");
        let caps: Vec<String> = serde_json::from_str(&caps_json).unwrap_or_default();
        let dev_flag: i64 = r.try_get("dev").unwrap_or(0);
        InstalledApp {
            app_id: r.get("app_id"),
            name: r.get("name"),
            version: r.get("version"),
            capabilities: caps,
            installed_at: r.get("installed_at"),
            bundle_path: r.get("bundle_path"),
            dev: dev_flag != 0,
            running: false,
        }
    }))
}

/// Return the `wasm_path` for an app. Returns `None` if not found.
pub async fn get_wasm_path(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Option<String>> {
    sqlx::query_scalar("SELECT wasm_path FROM app_registry WHERE app_id = ?")
        .bind(app_id)
        .fetch_optional(db.as_ref())
        .await
        .map_err(db_err)
}

/// Count all installed apps.
pub async fn count_apps(db: &SqlitePool) -> io::Result<u32> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_registry")
        .fetch_one(db)
        .await
        .map_err(db_err)?;
    Ok(count as u32)
}

/// List all installed apps, ordered by `installed_at` descending. What each holds is said with a
/// drive by the name it has in `drives`, so by its name now and never by its id: the list is
/// answered beyond this device.
pub async fn list_apps(db: &Arc<SqlitePool>, drives: &[NamedDrive]) -> io::Result<Vec<InstalledApp>> {
    let rows = sqlx::query(
        "SELECT app_id, name, version, capabilities, approved_json, installed_at, bundle_path, dev \
         FROM app_registry ORDER BY installed_at DESC",
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(db_err)?;

    Ok(rows
        .into_iter()
        .map(|r| {
            // The approval where there is one; a bundle has none, and what it asks is kept as the
            // grants spell themselves.
            let approved: String = r.get("approved_json");
            let caps = match serde_json::from_str::<Vec<CapabilityGrant>>(&approved) {
                Ok(held) => held.iter().map(|grant| grant.named_string(drives)).collect(),
                Err(_) => serde_json::from_str::<Vec<String>>(&r.get::<String, _>("capabilities"))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|spelled| match CapabilityGrant::from_display_string(&spelled) {
                        Some(grant) => grant.named_string(drives),
                        None => spelled,
                    })
                    .collect(),
            };
            let dev_flag: i64 = r.try_get("dev").unwrap_or(0);
            InstalledApp {
                app_id: r.get("app_id"),
                name: r.get("name"),
                version: r.get("version"),
                capabilities: caps,
                installed_at: r.get("installed_at"),
                bundle_path: r.get("bundle_path"),
                dev: dev_flag != 0,
                running: false,
            }
        })
        .collect())
}

/// Insert or replace a web-bundle app (no WASM bytes).
///
/// Used by `AppRegisterBundle` — bundle-only apps that have no `.wasm` file.
/// `wasm_path` is stored as an empty string (schema NOT NULL constraint).
// Allowed: one argument per `app_registry` column it writes, as `insert_paired_node` does for its table.
#[allow(clippy::too_many_arguments)]
pub async fn insert_bundle_app(
    db: &Arc<SqlitePool>,
    app_id: &str,
    name: &str,
    version: &str,
    capabilities_json: &str,
    bundle_path: &str,
    installed_at: &str,
    dev: bool,
) -> io::Result<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO app_registry \
         (app_id, name, version, capabilities, wasm_path, wasm_hash, installed_at, bundle_path, dev) \
         VALUES (?, ?, ?, ?, '', '', ?, ?, ?)",
    )
    .bind(app_id)
    .bind(name)
    .bind(version)
    .bind(capabilities_json)
    .bind(installed_at)
    .bind(bundle_path)
    .bind(if dev { 1i32 } else { 0i32 })
    .execute(db.as_ref())
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Return the `bundle_path` for an app. Returns `None` if not found or no bundle.
pub async fn get_bundle_path(db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Option<String>> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT bundle_path FROM app_registry WHERE app_id = ?")
            .bind(app_id)
            .fetch_optional(db.as_ref())
            .await
            .map_err(db_err)?;
    Ok(row.and_then(|(path,)| path))
}

/// What the user approved for `app_id`, as a `CapabilitySet`.
///
/// `Ok(None)` means **never approved** — a row written before the consent gate
/// existed, or one whose approval was not recorded. That is deliberately not the
/// same as `Ok(Some(empty))`, which means the user was asked and said no to
/// everything. The sandbox treats both as "grants nothing", but only the first
/// is a reason to re-run the ceremony.
///
/// The manifest is **not** consulted here, and that is the entire point of this
/// function: `manifest.capabilities` is what the app asked for, and reading it
/// as what it may have is the defect
/// `TASK-the-approval-is-signed-but-not-enforced` was filed for.
pub async fn get_approved(
    db: &Arc<SqlitePool>,
    app_id: &str,
) -> io::Result<Option<kotton_schemas::CapabilitySet>> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT approved_json FROM app_registry WHERE app_id = ?")
            .bind(app_id)
            .fetch_optional(db.as_ref())
            .await
            .map_err(db_err)?;

    let Some((json,)) = row else {
        return Ok(None);
    };
    if json.is_empty() {
        return Ok(None);
    }
    let grants: Vec<kotton_schemas::CapabilityGrant> = serde_json::from_str(&json)
        .map_err(|e| io::Error::other(kotton_schemas::words_for_unread_grant(&e)))?;
    Ok(Some(kotton_schemas::CapabilitySet::new(grants)))
}

/// The bindings the person gave when they approved `app_id`, `(shape id, path)` as given:
/// the record of which paths they chose (`migrations_user/0013_app_bindings.sql`).
///
/// `Ok(None)` means **no record**: no row, an approval written before the record was kept,
/// a bundled app, an approval made without binding, or a record that does not parse, which
/// says no more of whose a path is than an absent one does. That is not the same as a record
/// of no bindings, and nothing reads it as one.
pub async fn get_bindings(
    db: &Arc<SqlitePool>,
    app_id: &str,
) -> io::Result<Option<Vec<(String, String)>>> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT bindings_json FROM app_registry WHERE app_id = ?")
            .bind(app_id)
            .fetch_optional(db.as_ref())
            .await
            .map_err(db_err)?;
    let Some((Some(json),)) = row else {
        return Ok(None);
    };
    match serde_json::from_str(&json) {
        Ok(record) => Ok(Some(record)),
        Err(e) => {
            tracing::warn!(%app_id, "bindings_json does not parse, read as no record: {e}");
            Ok(None)
        }
    }
}
