// SPDX-License-Identifier: AGPL-3.0-or-later
//! The device an identity is made or recovered on names itself among its person's devices
//! (kotton #1243).
//!
//! The person's membership set travels with their data, so a device that reads it knows every
//! device in it. A device that admits another writes that one's entry
//! ([`kotton_peer::daemon::nodes::record_own_device_member`]); a device that nobody admitted,
//! because the identity was made on it or recovered on it, writes its own, so it is in the set as
//! the others are.
//!
//! The device it runs on is one of the person's and never one of the *others*: the projection
//! of the set into rows passes over it
//! ([`kotton_peer::daemon::nodes::project_membership_into_allowlist`]).

use crate::DeviceRuntime;
use kotton_peer::membership::{MemberStore as _, Membership as _};
use kotton_schemas::membership::{member_path, Posture};
use kotton_store::runtime::user::UserStore;
use sqlx::SqlitePool;

/// Write this device's entry into `user_id`'s membership set where the set holds none under
/// its key: under the device's own name, and [`Posture::Full`], since a device that opens the person's store holds their data keys.
/// Nothing where their keys are not open here. An entry that is there is left as it is, whoever
/// wrote it.
///
/// Called at a create and at a recovery and by nothing else. A join writes none, since the
/// device that admits this one names it, and an unlock writes none, so a device removed from the
/// set stays removed. Best-effort: one that could not be written waits for the next recovery.
pub async fn write_where_missing(runtime: &DeviceRuntime, store: &UserStore, device_db: &SqlitePool, user_id: &str) {
    let Some(key) = runtime.device_public_key(user_id).filter(|_| store.history_writer().is_some()) else { return };
    let did = kotton_crypto::DidKeyMethod::from_public_key(&key);
    match store.member_exists(&member_path(&did.to_string())).await {
        Ok(false) => {}
        Ok(true) => return,
        Err(e) => {
            tracing::warn!(user_id, "this device's own entry could not be looked for: {e:#}");
            return;
        }
    }
    let name = crate::config::ops::resolve_device_name(device_db).await;
    let this = kotton_wire::peer::PairedNode {
        id: kotton_peer::pairing::clean_device_name(&name),
        device_did: did,
        public_key: *key.as_bytes(),
        paired_at: 0,
        addresses: Vec::new(),
        relay_url: None,
        posture: None,
    };
    if let Err(e) = kotton_peer::daemon::nodes::record_own_device_member(store, &this, Posture::Full).await {
        tracing::warn!(user_id, "this device's own entry was not written: {e}");
    }
}

/// Remove this device's entry under `former`, the `did:key` it was named by before a recovery on
/// it gave it another, so the set does not name the one device twice. Best-effort.
pub async fn remove_former(store: &UserStore, former: &str) {
    let removed = async {
        for found in store.list_found().await?.iter().filter(|f| f.member.is_own_device() && f.member.did == former) {
            store.remove_found(found).await?;
        }
        anyhow::Ok(())
    };
    if let Err(e) = removed.await {
        tracing::warn!("this device's entry under its former key was not removed: {e:#}");
    }
}
