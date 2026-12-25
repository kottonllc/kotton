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
use kotton_sys::ipc::IpcEndpoint;
use kuserd::agent::Supervision;
use kuserd::DeviceDaemon;

use crate::common::{TestEnv, TEST_PASSPHRASE};

/// A daemon for one person on `env`'s machine, as `kdeviced` would spawn it:
/// the same base and keychain, its own socket, its principal named, and
/// `kdeviced` where the test put it.
async fn daemon_for(env: &TestEnv, principal: &str, kdeviced: &IpcEndpoint) -> DeviceDaemon {
    DeviceDaemon::new_supervised(
        env.base_dir.clone(),
        env.door(&format!("kuserd-{}.sock", uuid::Uuid::new_v4().simple())),
        Arc::clone(&env.secrets),
        RelayChoice::None,
        Supervision {
            principal: Some(principal.to_owned()),
            kdeviced: Some(kdeviced.clone()),
        },
    )
    .await
    .expect("a person's daemon")
}

/// The `did:key` of the operator key kept sealed in `user`'s own store on `daemon`.
fn own_operator_key(daemon: &DeviceDaemon, user: &str) -> String {
    let store = daemon.users().get(user).expect("the person is resident");
    let seed = kotton_store::runtime::private::read(&store, "device-operator")
        .expect("their private objects open")
        .expect("their own operator key is kept in their store");
    let seed: [u8; 32] = seed.as_slice().try_into().expect("a 32-byte seed");
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    kotton_crypto::DidKeyMethod::from_public_key(&kotton_crypto::ed25519::verifying_key(&key)).to_string()
}

/// **`kdeviced` accepts the key a person's own daemon proves when they unlock.**
///
/// Two people on one machine, a real `kdeviced` over its base, and a daemon for
/// each. Austin unlocks first: the machine has no operator, so his key becomes its
/// first and answers for him. Ana unlocks after: her key is kept as hers and is no
/// operator's. Each is the key sealed in that person's own store, and the machine
/// keychain's shared operator key is never minted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlock_proves_the_persons_own_key_to_kdeviced() {
    let mut env = TestEnv::spawn_without_relay().await;
    let (austin_did, _) = env.client.create_user("austin", TEST_PASSPHRASE).await.expect("austin");
    let (ana_did, _) = env.client.create_user("ana", TEST_PASSPHRASE).await.expect("ana");

    // It spawns a kuserd per account at boot. The binary named here does not exist, so it
    // spawns none, and the daemons below stand in for them.
    let endpoint = env.kdeviced.clone();
    let kdeviced = kdeviced::system::SystemDaemon::with_base(
        endpoint.clone(),
        env.base_dir.clone(),
        env.base_dir.join("no-kuserd-here"),
    );
    tokio::spawn(kdeviced.run());
    let IpcEndpoint::UnixSocket(socket) = &endpoint;
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let db = kdeviced::db::operators_db::open(&env.base_dir.join("system").join("device.db"))
        .await
        .expect("device.db");

    // The unlock proves the key off its own path, so each is waited for.
    let at_austin = daemon_for(&env, &austin_did, &endpoint).await;
    at_austin.occupant_host().unlock_with_pin("austin", TEST_PASSPHRASE).await.expect("austin unlocks");
    let mut operators = Vec::new();
    for _ in 0..200 {
        operators = kdeviced::db::operators_db::list(&db).await.unwrap();
        if !operators.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let austins = own_operator_key(&at_austin, "austin");
    assert_eq!(operators.len(), 1, "{operators:?}");
    assert_eq!((operators[0].did.as_str(), operators[0].person.as_deref()), (austins.as_str(), Some(austin_did.as_str())));

    let at_ana = daemon_for(&env, &ana_did, &endpoint).await;
    at_ana.occupant_host().unlock_with_pin("ana", TEST_PASSPHRASE).await.expect("ana unlocks");
    let mut kept = None;
    for _ in 0..200 {
        kept = kdeviced::db::operators_db::kept_key(&db, &ana_did).await.unwrap();
        if kept.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let anas = own_operator_key(&at_ana, "ana");
    assert_eq!(kept.as_deref(), Some(anas.as_str()), "the key kept for Ana is the one in her store");
    assert_ne!(anas, austins);
    assert!(!kdeviced::db::operators_db::is_operator(&db, &anas).await.unwrap(), "a kept key stands for nothing");

    let shared = env.secrets.get_secret(&kotton_common::crypto::kdf_labels::device_operator_key()).unwrap();
    assert!(shared.is_none(), "the shared machine key was minted");
    drop(env);
}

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
