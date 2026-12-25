// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's own operator key, made known to `kdeviced` from their own daemon.
//!
//! One machine, as `kdeviced` runs it: a daemon built for its principal over one
//! base directory, as `kdeviced` spawns it, and the socket it was told, or was not.
//!
//! Unix only: the machine stood up here is sockets in a base directory, and
//! a Windows machine's `kdeviced` is a named pipe this harness does not stand
//! up yet.
#![cfg(unix)]

use std::sync::Arc;

use kotton_app::daemon::apps::OccupantHost;
use kotton_device::config::db::RelayChoice;
use kuserd::agent::Supervision;
use kuserd::DeviceDaemon;

use crate::common::{TestEnv, TEST_PASSPHRASE};

/// Whether `user`'s own operator key has been minted into their sealed store on
/// `daemon` — the first thing `device_operator::keep` does, before it dials.
fn holds_an_operator_key(daemon: &DeviceDaemon, user: &str) -> bool {
    let store = daemon.users().get(user).expect("the person is resident");
    kotton_store::runtime::private::read(&store, "device-operator")
        .expect("their private objects open")
        .is_some()
}

/// **Only a daemon told its supervisor reaches for `kdeviced` when a person
/// unlocks** (`TASK-this-devices-operators-box-speaks-to-kdeviced-under-the-persons-own-key`,
/// the assessor's ground of 2026-09-25).
///
/// A daemon told neither a principal nor a `kdeviced` socket would otherwise
/// dial the machine's own `kdeviced`, and on a machine whose `kdeviced` has
/// nobody enrolled, its key would become the first operator. The unlock's
/// `keep` mints the person's key before it dials, so a key minted is the trace
/// of a reach: unlocked at a daemon told nothing, none is minted; unlocked at
/// one told a `kdeviced` socket (here, one nobody listens on), one is.
/// Deleting the `supervised` filter in `open_session` turns the first half red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlock_reaches_for_kdeviced_only_at_a_daemon_told_its_supervisor() {
    let mut env = TestEnv::spawn_without_relay().await;
    env.client.create_user("austin", TEST_PASSPHRASE).await.expect("austin");

    // Told neither: no principal, no kdeviced.
    let untold = DeviceDaemon::new_supervised(
        env.base_dir.clone(),
        env.door(&format!("kuserd-{}.sock", uuid::Uuid::new_v4().simple())),
        Arc::clone(&env.secrets),
        RelayChoice::None,
        Supervision::default(),
    )
    .await
    .expect("an unsupervised daemon");
    untold.occupant_host().unlock_with_pin("austin", TEST_PASSPHRASE).await.expect("austin unlocks");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!holds_an_operator_key(&untold, "austin"), "an unsupervised unlock reached for kdeviced");

    // Told a kdeviced (nobody listening): the unlock reaches, and mints first.
    let told = DeviceDaemon::new_supervised(
        env.base_dir.clone(),
        env.door(&format!("kuserd-{}.sock", uuid::Uuid::new_v4().simple())),
        Arc::clone(&env.secrets),
        RelayChoice::None,
        Supervision { principal: None, kdeviced: Some(env.door("nobody.sock")) },
    )
    .await
    .expect("a daemon told its kdeviced");
    told.occupant_host().unlock_with_pin("austin", TEST_PASSPHRASE).await.expect("austin unlocks");
    let mut minted = false;
    for _ in 0..100 {
        if holds_an_operator_key(&told, "austin") {
            minted = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(minted, "a daemon told its kdeviced did not reach for it at unlock");
    drop(env);
}
