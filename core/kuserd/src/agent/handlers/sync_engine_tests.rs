// SPDX-License-Identifier: AGPL-3.0-or-later
//! The sync engine's tests, exercised against the daemon's real host.
//!
//! The engine is `core/sync`'s; these tests are here. They build a real `DeviceRuntime`, create real users, open real sqlite and write real
//! files — they are integration tests, and the host they integrate with
//! (`residency::DaemonUserResources`) is this crate's. Moving them would mean
//! writing a second `SyncHost` in `core/sync` that could drift from the one that
//! ships, which is a weaker test, not a better-placed one.

#![cfg(test)]

use kotton_sync::engine::*;
/// The unlock credential these fixtures create identities with — five BIP-39
/// words, 55.00 bits by the wordlist path. Mirrors the integration suite's
/// `TEST_PASSPHRASE`; a literal rather than a shared import because this crate
/// does not depend on the test harness.
const TEST_PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

// Previously inherited through `use super::*` from the engine file; named here now
// that the engine lives in another crate.
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_peer::membership::Membership as _;
use kotton_wire::remote::{RemoteBackend, RemoteConfig};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
mod b3_tests {
    use super::*;
    // `resources` is an `Arc<DaemonUserResources>`; the methods are the trait's.
    use kotton_sync::UserResources as _;
    // Only the tests need this now: they build the daemon's host, so they name
    // daemon types on purpose. The engine's own body no longer names any.
    use kotton_schemas::membership::{Ceremony, Member, Posture, Role};

    /// An own device, named by its key's derivation as every writer of an
    /// own-device member names it (kottonllc/kotton#597, 27A).
    fn member(posture: Option<Posture>) -> Member {
        let public_key = ed25519_dalek::SigningKey::from_bytes(&[0u8; 32]).verifying_key().to_bytes();
        Member {
            did: kotton_crypto::DidKeyMethod::from_public_key_bytes(&public_key).unwrap().to_string(),
            public_key,
            role: Role::OwnDevice,
            admitted_by: Ceremony::DeviceEnroll,
            added_at: "2026-07-23T00:00:00Z".to_string(),
            posture,
            label: None,
            reach: None,
        }
    }

    /// Returns the registry as well: residency is the daemon's, so a test that
    /// wants a resident user must hold the registry it registered into.
    async fn env() -> (
        tempfile::TempDir,
        Arc<DeviceRuntime>,
        Arc<crate::residency::DaemonUserResources>,
    ) {
        let users = crate::residency::UserRegistry::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> =
            Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(
            dir.path().to_owned(),
            kotton_device::config::RuntimeConfig::default(),
            secrets,
        )
        .await
        .expect("DeviceRuntime");
        let (_, alice_rt) = rt
            .create_user("alice", TEST_PASSPHRASE)
            .await
            .expect("create_user");
        users.install_for_a_case("alice".to_string(), alice_rt);
        let rt = Arc::new(rt);
        let resources = crate::residency::DaemonUserResources::new(
            users,
            crate::residency::RecordStores::new(),
            Arc::new(RwLock::new(HashMap::new())),
            Arc::clone(&rt),
            None,
        );
        (dir, rt, resources)
    }

    /// A mount with no pack layer, and beside it a remote reaching `peer_did`.
    ///
    /// A plain store answers `pack_loose()` with `None`, so a pass that tries to
    /// pack it toward a keyless peer is refused, and one that never tries goes
    /// through. Both remotes are memory stores; what is under test is which
    /// passes reach the pack, not what a pack holds.
    fn a_plain_mount_and_a_peer(
        user_rt: &kotton_store::runtime::user::UserStore,
        peer_did: &str,
    ) {
        let plain: Arc<dyn kotton_sys::store::SyncableStore> =
            Arc::new(kotton_store::MemoryObjectStorage::new());
        user_rt
            .add_remote(
                "plain".to_string(),
                plain,
                RemoteConfig {
                    backend: RemoteBackend::Local {
                        path: std::path::PathBuf::from("/dev/null"),
                    },
                    cache_dir: None,
                    key_format: kotton_wire::remote::KeyFormat::default(),
                },
            )
            .expect("add_remote plain");
        let peer: Arc<dyn kotton_sys::store::SyncableStore> =
            Arc::new(kotton_store::MemoryObjectStorage::new());
        user_rt
            .add_remote(
                "peer".to_string(),
                peer,
                RemoteConfig {
                    backend: RemoteBackend::Kotton {
                        peer_did: peer_did.to_string(),
                        label: "peer".to_string(),
                    },
                    cache_dir: None,
                    key_format: kotton_wire::remote::KeyFormat::default(),
                },
            )
            .expect("add_remote peer");
    }

    /// **A peer is held to packs whatever its posture** (#80). A `Full` peer was
    /// once let through without a pack pass, because one of the person's own
    /// devices could be a sync target; since no writer of the drive record can
    /// make a device a drive, that branch went, and a mount that cannot pack is
    /// refused toward a `Full` member as toward any peer. Asked through
    /// `sync_mount_with_records`, the one function both entry points sync by.
    #[tokio::test]
    async fn a_full_peer_is_held_to_packs_as_any_peer_is() {
        let (_dir, runtime, resources) = env().await;
        let user_rt = resources.user_store("alice").expect("user runtime");
        let peer = member(Some(Posture::Full));
        user_rt.write_member(&peer).await.expect("write_member");
        a_plain_mount_and_a_peer(&user_rt, &peer.did);

        let err = sync_mount_with_records(
            &runtime,
            &*resources,
            "alice",
            "plain",
            "peer",
            Some(kotton_wire::ipc::SyncDirection::Push),
            None,
        )
        .await
        .expect_err("a full peer was pushed loose objects");
        assert!(err.to_string().contains("no pack layer"), "unexpected reason: {err}");
    }

    /// The packing boundary: a peer holding no data keys must not be sent
    /// loose objects, because their sizes are the channel packing closes. A
    /// mount with no pack layer therefore fails closed — on the function the
    /// `SyncMount` request and the background engine both sync by, so neither
    /// can push around it. A pull sends the peer nothing and is not refused.
    #[tokio::test]
    async fn a_keyless_peer_is_refused_a_mount_that_cannot_pack() {
        let (_dir, runtime, resources) = env().await;
        let user_rt = resources.user_store("alice").expect("user runtime");
        let peer = member(Some(Posture::BlindStorage));
        user_rt.write_member(&peer).await.expect("write_member");
        a_plain_mount_and_a_peer(&user_rt, &peer.did);

        for direction in [Some(kotton_wire::ipc::SyncDirection::Push), None] {
            let err = sync_mount_with_records(&runtime, &*resources, "alice", "plain", "peer", direction.clone(), None)
                .await
                .expect_err("a keyless peer must not receive loose objects");
            assert!(err.to_string().contains("no pack layer"), "unexpected reason ({direction:?}): {err}");
        }
        sync_mount_with_records(
            &runtime,
            &*resources,
            "alice",
            "plain",
            "peer",
            Some(kotton_wire::ipc::SyncDirection::Pull),
            None,
        )
        .await
        .expect("a pull hands the peer nothing, so it needs no pack");
    }

    /// **A pass with a drive not added notes no shortage of room**: over the room its person's mount
    /// gives it, a device that has added the drive says so, and the same device, where the drive is
    /// not added, has nothing to say and says none of what it said before. Where no host is recorded
    /// as keeping the drive there is nothing to answer for, and a pass with a remote her caller named
    /// brings its files back.
    #[tokio::test]
    async fn a_pass_with_a_drive_not_added_notes_no_room() {
        use kotton_device::users::added;
        let (dir, runtime, resources) = env().await;
        let store = resources.user_store("alice").expect("user runtime");
        let db = Arc::new(kotton_device::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case("alice".to_string(), Arc::clone(&store));
        let dbs = Arc::new(RwLock::new(HashMap::new()));
        let stores = crate::residency::RecordStores::new();
        let resources = crate::residency::DaemonUserResources::new(users, stores, dbs, Arc::clone(&runtime), Some(Arc::clone(&db)));

        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let key = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key).unwrap();
        kotton_peer::daemon::db::insert_paired_node(&db, "host", "alice", &key, "[]", 0, None).await.unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", key.as_bytes()).await.unwrap();
        a_plain_mount_and_a_peer(&store, &kotton_crypto::DidKeyMethod::from_public_key(&key).to_string());
        let hers = resources.agent_db("alice").await.expect("her own database");
        let room = "INSERT INTO mount_configs (user_id, node_id, remote_path, local_path, cache_budget_bytes, mounted_at) \
                    VALUES ('alice', 'host', '/', '/', 1, 5)";
        sqlx::query(room).execute(hers.as_ref()).await.unwrap();
        store.write_file("/notes/a.md", b"a note").await.unwrap();

        let first = kotton_wire::ipc::FIRST_DRIVE_ID;
        let noted = || async {
            sync_mount_with_records(&runtime, &*resources, "alice", "local", "peer", None, Some(first)).await.expect("a pass");
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pin_room").fetch_one(db.as_ref()).await.unwrap()
        };
        added::add(&runtime, &db, "alice", first).await.unwrap();
        assert_eq!(noted().await, 1, "the premise: over its room, and the drive is added");
        added::forget(&runtime, "alice");
        assert_eq!(noted().await, 0);
        assert!(!store.kept_here("local", "/notes/a.md").await.unwrap(), "a file the host holds was kept");

        sqlx::query("DELETE FROM mount_configs").execute(hers.as_ref()).await.unwrap();
        sync_mount_with_records(&runtime, &*resources, "alice", "local", "peer", None, None).await.expect("a pass");
        assert!(store.kept_here("local", "/notes/a.md").await.unwrap(), "a file no host is known to keep was not fetched");
    }

    /// **A pass with a drive notes what it kept back until one keeps nothing back**: files this device
    /// has not sent are not at the host, and a pass that only reads says so by the drive's id. A pass
    /// with a remote her caller named says nothing of the drive's host, and the pass that sends them
    /// leaves nothing noted, whether it only sends or reads too.
    #[tokio::test]
    async fn a_pass_notes_what_it_kept_back_until_one_keeps_nothing_back() {
        use kotton_device::users::pins::{is_marked_unsent, kept_back, mark_unsent};
        use kotton_wire::ipc::{KeptBack, SyncDirection::{Pull, Push}};
        let (dir, runtime, resources) = env().await;
        let store = resources.user_store("alice").expect("user runtime");
        let db = Arc::new(kotton_device::db::open_machine_db(dir.path().join("agent.db")).await.unwrap());
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case("alice".to_string(), Arc::clone(&store));
        let (dbs, stores) = (Arc::new(RwLock::new(HashMap::new())), crate::residency::RecordStores::new());
        let resources = crate::residency::DaemonUserResources::new(users, stores, dbs, Arc::clone(&runtime), Some(Arc::clone(&db)));
        a_plain_mount_and_a_peer(&store, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
        store.write_file("/notes/a.md", b"a note").await.unwrap();
        kotton_store::runtime::maintenance::pack_mount(&*store.get_remote("local").unwrap(), "local").await.unwrap().expect("a pack");

        // The drive is not added here, so a pass with it lets go of all its host holds.
        let first = kotton_wire::ipc::FIRST_DRIVE_ID;
        let noted = |direction, drive| {
            let (runtime, resources, db) = (&runtime, &resources, &db);
            async move {
                sync_mount_with_records(runtime, &**resources, "alice", "local", "peer", direction, drive).await.expect("a pass");
                kept_back(db, "alice", first).await.unwrap()
            }
        };
        let away = KeptBack { not_at_host: 1, not_shown: 0 };
        assert_eq!(noted(Some(Pull), Some(first)).await, away);
        assert_eq!(noted(Some(Pull), None).await, away);
        assert_eq!(noted(Some(Push), None).await, away);
        assert_eq!(noted(Some(Push), Some(first)).await, KeptBack::default());
        kotton_device::users::pins::note_kept_back(&db, "alice", first, away).await.unwrap();
        assert_eq!(noted(None, Some(first)).await, KeptBack::default());

        // The mark that something is unsent goes only with a pass with the drive that sends.
        for (direction, drive, stands) in [
            (Some(Pull), Some(first), true),
            (None, None, true),
            (Some(Push), Some(first), false),
            (None, Some(first), false),
        ] {
            mark_unsent(&db, "alice", first, true).await.unwrap();
            assert_eq!(noted(direction.clone(), drive).await, KeptBack::default());
            assert_eq!(is_marked_unsent(&db, "alice", first).await.unwrap(), stands, "{direction:?} {drive:?}");
        }
        // Nor with one that keeps something back.
        store.write_file("/notes/b.md", b"another").await.unwrap();
        kotton_store::runtime::maintenance::pack_mount(&*store.get_remote("local").unwrap(), "local").await.unwrap().expect("a pack");
        mark_unsent(&db, "alice", first, true).await.unwrap();
        assert_eq!(noted(Some(Pull), Some(first)).await, away);
        assert!(is_marked_unsent(&db, "alice", first).await.unwrap());
    }
}
