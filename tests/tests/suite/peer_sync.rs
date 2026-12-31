// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests — M28 peer sync wiring
//!
//! These tests exercise the M28 additions:
//!
//! * `RemoteBackend::Kotton` protocol variant (serde roundtrip)
//! * Error path: adding a Kotton remote with an unknown peer DID
//! * Sync over a local remote (validates `SyncMount` end-to-end without QUIC)
//! * Full loopback QUIC sync (marked `#[ignore]` until the peer-listener accept
//!   loop routing pipeline is wired — v0.4 deliverable)

use crate::common::{connect_when_ready, TestEnv};
use kotton_wire::remote::RemoteBackend;
use kotton::SyncDirection;
use std::collections::BTreeSet;
use std::path::PathBuf;

// ── Protocol serde ────────────────────────────────────────────────────────────

/// `RemoteBackend::Kotton` must survive a JSON round-trip via the IPC protocol.
#[test]
fn kotton_backend_serde_roundtrip() {
    let backend = RemoteBackend::Kotton {
        peer_did: "did:test:peer".to_string(),
        label: "my-vps".to_string(),
    };

    let json = serde_json::to_string(&backend).expect("serialize");
    let back: RemoteBackend = serde_json::from_str(&json).expect("deserialize");

    match back {
        RemoteBackend::Kotton { peer_did, label } => {
            assert_eq!(peer_did, "did:test:peer");
            assert_eq!(label, "my-vps");
        }
        other => panic!("expected Kotton variant, got {other:?}"),
    }
}

/// The `"type"` tag must be `"kotton"` (snake_case) in the serialised form.
#[test]
fn kotton_backend_type_tag() {
    let backend = RemoteBackend::Kotton {
        peer_did: "did:key:z6Mk1234".to_string(),
        label: "test".to_string(),
    };
    let json = serde_json::to_value(&backend).expect("serialize");
    assert_eq!(json["type"], "kotton", "type tag must be 'kotton'");
}

// ── Error path: unknown peer DID ─────────────────────────────────────────────

/// Adding a `Kotton` remote for a peer that has not been paired must return
/// an error indicating the node was not found.
#[tokio::test]
async fn remote_add_kotton_unknown_peer_returns_error() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user");

    let result = env
        .client
        .remote_add(
            "alice",
            "peer-remote",
            RemoteBackend::Kotton {
                peer_did: "did:key:z6MkUnknownPeer".to_string(),
                label: "ghost".to_string(),
            },
        )
        .await;

    assert!(
        result.is_err(),
        "adding Kotton remote with unknown DID should fail"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("paired") || msg.contains("node") || msg.contains("DID"),
        "error should mention pairing or node: got '{msg}'"
    );
}

// ── What a pass pushes ────────────────────────────────────────────────────────

/// The objects a pass pushed, by what each one is.
///
/// A pass carries more than the person's files. Before it moves anything it
/// makes this device's whole-keeper claims say what the device keeps
/// (`kotton_device::users::pins::claim`, kotton #189; #155 wrote a default pin
/// record at the same point), and the first device's default is whole, so its
/// first pass writes one claim: a `keeps-whole` record naming this
/// device and the first drive. `log_records` then seals that record into the
/// history log, which commits one **index pack** (`_pack/…`, not a content pack)
/// and one **superblock** generation. Both are in the person's local mount by
/// the time the transfer loop lists it, so a push to a remote that does not hold
/// them moves them beside the files. A pass whose claim is already logged writes
/// no new segment.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pushed {
    /// The person's files and folders, as the loose objects that hold them.
    files: usize,
    /// Index packs: the history log's segments, here the one carrying the claim.
    index_packs: BTreeSet<String>,
    /// Content packs: none here, since nothing ran a packing pass over the files.
    content_packs: usize,
    /// Superblock generations committed with the index packs.
    superblocks: BTreeSet<String>,
    /// Any other `_`-prefixed key (e.g. the tombstone set, `_tombstones`), as
    /// `kotton_store::packed::kind` reads it.
    /// Blinded keys are base32 and never carry `_`, so a key here is a sealed
    /// object kind this accounting does not know, not a person's file.
    reserved: BTreeSet<String>,
}

fn pushed(result: &kotton_wire::remote::SyncResult) -> Pushed {
    use kotton_store::packed::{kind, ObjectKind};
    let mut out = Pushed::default();
    for (dir, key, _) in &result.transfers {
        if !matches!(dir, SyncDirection::Push) {
            continue;
        }
        match kind(key) {
            ObjectKind::Superblock => {
                out.superblocks.insert(key.clone());
            }
            ObjectKind::ContentPack => out.content_packs += 1,
            ObjectKind::IndexPack => {
                out.index_packs.insert(key.clone());
            }
            ObjectKind::Reserved => {
                out.reserved.insert(key.clone());
            }
            ObjectKind::File => out.files += 1,
        }
    }
    assert_eq!(
        out.files + out.index_packs.len() + out.content_packs + out.superblocks.len() + out.reserved.len(),
        result.pushed as usize,
        "`pushed` counts the transfers it lists: {result:?}"
    );
    out
}

/// The whole-keeper claims in alice's record store.
async fn claims(env: &mut TestEnv) -> Vec<serde_json::Value> {
    env.client
        .record_query("alice", kotton_common::namespace::NSID_KEEPS_WHOLE, vec![], None, None)
        .await
        .expect("query whole-keeper claims")
}

/// A first pass pushed `files` files, none of the folders a new identity starts with, which are in
/// the device's own drive, and beside them the entry this device wrote of itself among alice's
/// devices, which is an object as a file is, and exactly the history log
/// segment that carries this device's claim: one index pack, one superblock, no
/// content pack; and alice's store holds that one claim.
async fn assert_first_pass(env: &mut TestEnv, result: &kotton_wire::remote::SyncResult, files: usize) {
    let p = pushed(result);
    assert_eq!(p.files, files + 1, "the files pushed, and this device's own entry: {result:?}");
    assert_eq!(p.index_packs.len(), 1, "one index pack, the segment carrying the claim: {result:?}");
    assert_eq!(p.superblocks.len(), 1, "one superblock, the generation that committed it: {result:?}");
    assert_eq!(p.content_packs, 0, "no content pack: nothing packed the files: {result:?}");
    assert!(p.reserved.is_empty(), "no reserved object (e.g. the tombstone set): {:?}: {result:?}", p.reserved);
    let claims = claims(env).await;
    assert_eq!(claims.len(), 1, "the pass wrote this device's one claim: {claims:?}");
}

/// A device of alice's that has added the drive, as the one that made it has: it claims what it keeps.
async fn alice_with_the_drive_added() -> TestEnv {
    let mut env = TestEnv::spawn().await;
    env.client.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let first = kotton_wire::ipc::FIRST_DRIVE_ID;
    kotton_device::users::added::add(&env.runtime, &env.daemon.machine_db(), "alice", first).await.expect("it is added");
    env
}

// ── SyncMount over a local remote ─────────────────────────────────────────────

/// Validate `SyncMount` end-to-end using a local-directory remote so the test
/// does not require live QUIC connectivity.
///
/// Sequence:
/// 1. Create & log in user.
/// 2. Write three objects to the "local" mount.
/// 3. Add a "backup" remote that points at a second temp directory.
/// 4. Push local → backup.
/// 5. Verify the objects are readable from the "backup" mount (not yet
///    mounted, so we use the SDK write/read APIs against the raw path once
///    synced). We verify the push moved the three files and, beside them, this
///    device's own entry and the history log segment carrying its whole-keeper
///    claim (one index pack, one superblock) — six objects, named in
///    [`assert_first_pass`].
#[tokio::test]
async fn sync_mount_push_to_local_remote() {
    let backup_dir = tempfile::tempdir().expect("backup tempdir");
    let backup_path: PathBuf = backup_dir.path().to_owned();

    let mut env = alice_with_the_drive_added().await;

    // Write three objects to the default "local" mount.
    for i in 1..=3u8 {
        env.client
            .write_file("alice", &format!("obj{i}.bin"), &[i; 64])
            .await
            .expect("write_file");
    }

    // Add a local-directory remote called "backup".
    env.client
        .remote_add(
            "alice",
            "backup",
            RemoteBackend::Local {
                path: backup_path.clone(),
            },
        )
        .await
        .expect("remote_add backup");

    assert!(claims(&mut env).await.is_empty(), "no claim before the first pass");

    // Push local → backup.
    let result = env
        .client
        .sync_mount("alice", "local", "backup", Some(SyncDirection::Push))
        .await
        .expect("sync_mount push");

    assert_first_pass(&mut env, &result, 3).await;
    assert_eq!(result.pulled, 0, "push-only: pulled should be 0");
}

/// A file in a **subdirectory** must sync — the case a flat, non-recursive
/// listing silently dropped. `list_sealed` on a filesystem backend returns one
/// level with `is_dir` entries, so `notes/2026/trip.md` was invisible to sync
/// until it learned to recurse.
///
/// The pass also pushes the history log segment carrying this device's
/// whole-keeper claim ([`assert_first_pass`]), so six objects move: the three
/// files, this device's own entry, one index pack, one superblock.
#[tokio::test]
async fn sync_pushes_files_in_subdirectories() {
    let backup_dir = tempfile::tempdir().expect("backup tempdir");
    let backup_path: PathBuf = backup_dir.path().to_owned();

    let mut env = alice_with_the_drive_added().await;

    // A root file and two nested ones, at different depths.
    let files = [
        ("root.txt", &b"top"[..]),
        ("notes/a.md", &b"one"[..]),
        ("notes/2026/trip.md", &b"deep"[..]),
    ];
    for (path, body) in &files {
        env.client
            .write_file("alice", path, body)
            .await
            .expect("write_file");
    }

    env.client
        .remote_add(
            "alice",
            "backup",
            RemoteBackend::Local {
                path: backup_path.clone(),
            },
        )
        .await
        .expect("remote_add backup");

    let result = env
        .client
        .sync_mount("alice", "local", "backup", Some(SyncDirection::Push))
        .await
        .expect("sync_mount push");
    // All three files, nested included, beside the claim's segment.
    assert_first_pass(&mut env, &result, files.len()).await;

    // Each reads back from the backup *store* — nested paths intact.
    //
    // Store-addressed access has no protocol verb by design (RFC-0058): the IPC
    // surface holds that anything naming a store sees only ciphertext. Tests
    // reach the runtime, which already holds every key and store.
    let user_rt = env
        .users
        .get("alice")
        .expect("alice runtime");
    for (path, body) in &files {
        let got = user_rt
            .read_file_from("backup", path)
            .await
            .unwrap_or_else(|e| panic!("read {path} from backup: {e}"));
        assert_eq!(&got, body, "{path} content mismatch on backup");
    }
}

/// Push twice: the second pass pushes every object the first did but the pack
/// the remote now lists, which is immutable and is never pushed again. The file
/// and the superblock are pushed again: a push does not compare content (it
/// overwrites remote with local). The `skipped` count is 2, that
/// pack and the floor record the device's store keeps to itself (`kotton_store::packed`).
///
/// What is pushed is the file, the two folders and, from the first pass on, the history log
/// segment carrying this device's whole-keeper claim (one index pack, one
/// superblock; [`assert_first_pass`]). The claim is written once, so the second
/// pass writes no new segment: it pushes no index pack, and the one superblock
/// the first did. That proves no new segment because pack ids and superblock
/// suffixes are random (`kotton_store::packed`), so a new segment could not
/// reuse a key, and one the remote does not list is pushed.
///
/// Note: content-equality deduplication (ETags / SHA-256) is a performance
/// optimisation deferred to a later sprint. M28 uses simple LWW by key presence.
#[tokio::test]
async fn sync_mount_push_is_repeatable() {
    let backup_dir = tempfile::tempdir().expect("backup tempdir");
    let backup_path: PathBuf = backup_dir.path().to_owned();

    let mut env = alice_with_the_drive_added().await;

    env.client
        .write_file("alice", "file.txt", b"hello")
        .await
        .expect("write_file");

    env.client
        .remote_add(
            "alice",
            "backup",
            RemoteBackend::Local { path: backup_path },
        )
        .await
        .expect("remote_add");

    // First push.
    let r1 = env
        .client
        .sync_mount("alice", "local", "backup", Some(SyncDirection::Push))
        .await
        .expect("first sync");
    assert_first_pass(&mut env, &r1, 1).await;

    // Second push: all of it again (no content-equality check) but the pack.
    let r2 = env
        .client
        .sync_mount("alice", "local", "backup", Some(SyncDirection::Push))
        .await
        .expect("second sync");
    assert_eq!(
        pushed(&r2),
        Pushed { index_packs: BTreeSet::new(), ..pushed(&r1) },
        "second sync re-pushes what the first did but the pack the remote lists, and no new segment"
    );
    assert_eq!(r2.skipped, 2, "the pack the remote lists, and the store's own floor record, are skipped: {r2:?}");
    assert_eq!(r2.pulled, 0, "push-only: no pulls");
}

// ── Last-write-wins conflict resolution ───────────────────────────────────────

/// Bidirectional sync where the same key exists on both sides.
///
/// The local side is written AFTER the backup side (ensuring `local_ts >=
/// backup_ts`).  In bidirectional LWW mode the local copy wins (pushed to
/// backup) because `lts >= rts` — ties resolve to local.
#[tokio::test]
async fn sync_lww_local_newer_wins() {
    let backup_dir = tempfile::tempdir().expect("backup tempdir");
    let backup_path: PathBuf = backup_dir.path().to_owned();

    let mut env = alice_with_the_drive_added().await;

    // Add backup remote first so we can write to it via the SDK.
    env.client
        .remote_add(
            "alice",
            "backup",
            RemoteBackend::Local { path: backup_path },
        )
        .await
        .expect("remote_add backup");

    // Write the "older" version to backup, then the "local" version immediately
    // after.  Both writes may land in the same filesystem second; the LWW
    // tie-break rule (`lts >= rts`) ensures the local copy still wins.
    env.users
        .get("alice")
        .expect("alice runtime")
        .write_file_to("backup", "conflict.txt", b"backup-version")
        .await
        .expect("write backup side");

    env.client
        .write_file("alice", "conflict.txt", b"local-version")
        .await
        .expect("write local side");

    // Bidirectional sync — local should win and be pushed to backup.
    let result = env
        .client
        .sync_mount("alice", "local", "backup", None)
        .await
        .expect("sync_mount bidirectional");

    assert_first_pass(&mut env, &result, 1).await;
    assert_eq!(result.pulled, 0, "local is newer: nothing should be pulled");

    // Verify backup now holds the local version.
    let content = env
        .users
        .get("alice")
        .expect("alice runtime")
        .read_file_from("backup", "conflict.txt")
        .await
        .expect("read conflict.txt from backup");
    assert_eq!(
        content, b"local-version",
        "backup should hold the local (winning) version after LWW sync"
    );
}

/// Bidirectional sync where the remote side is demonstrably newer.
///
/// The local side is written first, then we sleep 1.1 s to ensure a different
/// filesystem second, then write to backup.  LWW picks backup (remote) because
/// `remote_ts > local_ts`, and the backing store is updated on both sides.
///
/// No file is pushed. The pass does push the two folders and the history log segment carrying this
/// device's whole-keeper claim (one index pack, one superblock;
/// [`assert_first_pass`]), which the backup does not hold: one index pack,
/// carrying one row to a remote where no file moves. Its fixed 1 MiB is
/// `INDEX_PACK_SIZE`'s design; how many such packs a drive's records add up to
/// is #144's concession.
#[tokio::test]
async fn sync_lww_remote_newer_wins() {
    let backup_dir = tempfile::tempdir().expect("backup tempdir");
    let backup_path: PathBuf = backup_dir.path().to_owned();

    let mut env = alice_with_the_drive_added().await;

    env.client
        .remote_add(
            "alice",
            "backup",
            RemoteBackend::Local { path: backup_path },
        )
        .await
        .expect("remote_add backup");

    // Write local copy first (older).
    env.client
        .write_file("alice", "conflict.txt", b"local-version")
        .await
        .expect("write local side");

    // Ensure remote write lands in a later filesystem second.
    tokio::time::sleep(tokio::time::Duration::from_millis(1100)).await;

    // Write remote (backup) copy — this is now strictly newer.
    env.users
        .get("alice")
        .expect("alice runtime")
        .write_file_to("backup", "conflict.txt", b"remote-version")
        .await
        .expect("write backup side");

    // Bidirectional sync — backup should win and be pulled to local.
    let result = env
        .client
        .sync_mount("alice", "local", "backup", None)
        .await
        .expect("sync_mount bidirectional");

    assert!(
        result.pulled >= 1,
        "remote (backup) should have been pulled to local (pulled={})",
        result.pulled
    );
    // Remote is newer: no file is pushed, only the claim's segment.
    assert_first_pass(&mut env, &result, 0).await;

    // Verify local now holds the remote version.
    let content = env
        .client
        .read_file("alice", "conflict.txt")
        .await
        .expect("read conflict.txt from local");
    assert_eq!(
        content, b"remote-version",
        "local should hold the remote (winning) version after LWW sync"
    );
}

// ── Full loopback QUIC peer sync ──────────────────────────────────────────────

/// Initialise the rustls ring crypto provider exactly once per process.
///
/// Quinn requires a CryptoProvider; without this the TLS handshake panics.
fn init_crypto() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
    });
}

/// A drive serving **another key domain's** packs is refused, over real
/// loopback QUIC.
///
/// This test used to pull from another *device* in an unrelated key domain,
/// and before that it asserted the pull worked — the defect the key-domain
/// gate exists to fix: data moved between two key domains by passing through
/// plaintext. A device now syncs only with a drive, so the gate's subject is a
/// drive: two people both named `alice`, each with a real vault enrolled as
/// their own drive and a file kept on it, and the second's vault made to serve
/// the first's pool whole — its packs and the key domain recorded for them (a
/// landlord's mistake or malice, which a vault that cannot open what it holds
/// cannot notice). The pull is refused at the boundary, in words naming both
/// domains, and nothing crosses. No test records a device as a drive.
///
/// The positive case — one key domain, sync by way of a drive — is covered by
/// `joined_device::file_written_on_one_device_syncs_to_a_joined_device`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_serving_another_key_domain_is_refused() {
    init_crypto();
    let a = crate::vault::spawn_device("device A").await;
    let b = crate::vault::spawn_device("device B").await;
    let mut client_a = connect_when_ready(&a.ipc, "client_a").await;
    let mut client_b = connect_when_ready(&b.ipc, "client_b").await;
    client_a.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user A");
    client_b.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user B");

    let (mut client_a, mut client_b, files, (a_domain, b_domain), _vaults) =
        crate::drive_sync::a_drive_serving_another_domains_packs(client_a, client_b, "alice").await;

    let err = client_b
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Pull))
        .await
        .expect_err("a pull across unrelated key domains must be refused, not silently succeed");
    // The boundary's own refusal, naming both domains: the object's (A's) and
    // the one this node holds (B's) — not any earlier failure. The object's is
    // the peer's word, printed as data (kottonllc/kotton#597, 77A).
    let msg = err.to_string();
    assert!(
        msg.contains(&format!("belongs to key domain `{a_domain}`, this node holds {b_domain}")),
        "the refusal is not the key-domain boundary naming both domains, got: {msg}"
    );

    // Nothing crossed. B holds no object A wrote — not a re-sealed copy, not an
    // envelope it cannot open, nothing — and A still reads its own.
    for (name, body) in &files {
        assert!(client_b.read_file("alice", name).await.is_err(), "{name} must not exist on B");
        assert_eq!(&client_a.read_file("alice", name).await.expect("A reads its own"), body);
    }
}

// ── The device's peer acceptor decodes a peer's bytes as `PeerRequest`, and only that

/// **A retired verb is refused at kuserd's decoder.** kuserd's peer acceptor
/// decodes a peer's bytes as `PeerRequest` (kotton #231) and kvaultd's as
/// `VaultPeerRequest` (kotton #239), each with no fallback, so a verb that left the door's type
/// (`ApplyRecordChangeset`, kotton #173/#219) is an unknown variant on the
/// device as on the vault. `vault::a_vault_answers_its_verbs_and_nothing_else`
/// holds the vault's half; this holds the device's: B, paired with A, dials A's
/// peer acceptor under its own operational key and sends the bytes of the
/// retired verb with a plausible row. The type no longer has the variant, so
/// the request is written as the bytes such a peer would send. A `RemoteRequest`
/// fallback or an alias table in the acceptor would answer something other than
/// the decoder's refusal, and fail here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paired_device_sending_a_retired_verb_is_refused_at_kuserds_decoder() {
    use crate::common::{enroll_streamed_as, init_crypto, peer_port};
    use crate::vault::spawn_device;
    use kotton_net::transport::CircuitOffer;
    use kotton_peer::nat::DirectDial;
    use kotton_peer::{DirectChannel, PeerChannel as _};
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::UserResponse;

    init_crypto();
    let a = spawn_device("device A").await;
    let b = spawn_device("device B").await;
    // A's peer acceptor, on a port the OS gives it, as the other two-device
    // cases start theirs (`joined_device`).
    a.daemon.start_peer_listener_background(0).await.expect("start A's peer listener");
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    client_a
        .create_user("alice", crate::common::TEST_PASSPHRASE)
        .await
        .expect("create_user on A");
    let (mut client_a, _client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, "alice", "device-a", "device-b", Posture::Full).await;
    let (_, a_key_hex) = client_a.get_node_identity().await.expect("A's identity");
    let a_pub: [u8; 32] = hex::decode(a_key_hex).unwrap().try_into().unwrap();
    let a_addr: std::net::SocketAddr = format!("127.0.0.1:{}", peer_port(&a.daemon.runtime())).parse().unwrap();

    // B dials as alice's device: her key on B, A's direct address.
    let offer = CircuitOffer::default();
    let conn = match b.daemon.runtime().dial_directly_as("alice", &offer, a_pub, a_addr).await.expect("alice's key reads on B") {
        DirectDial::Direct(c) => *c,
        other => panic!("the paired device's key opens A's peer acceptor directly: {other:?}"),
    };
    let channel = DirectChannel::new(conn);

    let retired = serde_json::json!({
        "ApplyRecordChangeset": {
            "user_id": "alice",
            "nsid": "com.test.notes",
            "rows": [{
                "id": "00000000-0000-4000-8000-000000000000",
                "schema_nsid": "com.test.notes",
                "body": { "text": "planted" },
                "updated_at": 1,
                "deleted_at": null
            }]
        }
    });
    let raw = channel
        .request(&serde_json::to_vec(&retired).unwrap())
        .await
        .expect("A's peer acceptor answers");
    match serde_json::from_slice::<UserResponse>(&raw).unwrap() {
        UserResponse::Error { message } => assert!(
            message.contains("invalid peer request") && message.contains("unknown variant `ApplyRecordChangeset`"),
            "a retired verb is no request on the device's peer wire: {message}"
        ),
        other => panic!("a peer request carrying a retired verb was taken: {other:?}"),
    }
}

/// **A live write verb from a paired peer leaves no state on the device**
/// (kotton #230). The retired name above is unknown to every request type, so
/// a fallback in the acceptor (`UserRequest`, then `RemoteRequest`) would
/// refuse it with the same words; a *live* `RecordInsert` — the shape the
/// door's `UserRequest` and the gateway's `RemoteRequest` share — is what such a
/// fallback would take. B, paired with A as a full device, sends A's peer
/// acceptor the raw bytes of one. A answers the decoder's refusal by name,
/// nothing comes back `RecordInserted`, and A's own door then reads only the
/// note A wrote itself: the planted one is not on the device. The property is
/// the last assertion; the wording before it says where the refusal happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_record_insert_from_a_paired_peer_leaves_no_record_on_the_device() {
    use crate::common::{enroll_streamed_as, init_crypto, peer_port};
    use crate::vault::spawn_device;
    use kotton_net::transport::CircuitOffer;
    use kotton_peer::nat::DirectDial;
    use kotton_peer::{DirectChannel, PeerChannel as _};
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::{UserRequest, UserResponse};

    const NOTES: &str = kotton_common::namespace::NSID_NOTES;
    init_crypto();
    let a = spawn_device("device A").await;
    let b = spawn_device("device B").await;
    a.daemon.start_peer_listener_background(0).await.expect("start A's peer listener");
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    client_a
        .create_user("alice", crate::common::TEST_PASSPHRASE)
        .await
        .expect("create_user on A");
    let (mut client_a, _client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, "alice", "device-a", "device-b", Posture::Full).await;
    // A writes one note through its own door, so the read at the end is a
    // read that sees records, not one that would read empty whatever happened.
    client_a
        .record_insert("alice", NOTES, serde_json::json!({ "title": "A's own", "body": "written at A's door" }))
        .await
        .expect("A writes its own note");
    let (_, a_key_hex) = client_a.get_node_identity().await.expect("A's identity");
    let a_pub: [u8; 32] = hex::decode(a_key_hex).unwrap().try_into().unwrap();
    let a_addr: std::net::SocketAddr = format!("127.0.0.1:{}", peer_port(&a.daemon.runtime())).parse().unwrap();

    let offer = CircuitOffer::default();
    let conn = match b.daemon.runtime().dial_directly_as("alice", &offer, a_pub, a_addr).await.expect("alice's key reads on B") {
        DirectDial::Direct(c) => *c,
        other => panic!("the paired device's key opens A's peer acceptor directly: {other:?}"),
    };
    let channel = DirectChannel::new(conn);

    // The door's own spelling of the verb, every field filled.
    let insert = UserRequest::RecordInsert {
        user_id: "alice".into(),
        schema_nsid: NOTES.into(),
        record: serde_json::json!({ "title": "planted", "body": "sent over the peer wire" }),
        root: None,
        app_id: None,
    };
    let raw = channel
        .request(&serde_json::to_vec(&insert).unwrap())
        .await
        .expect("A's peer acceptor answers");
    match serde_json::from_slice::<UserResponse>(&raw).unwrap() {
        UserResponse::Error { message } => assert!(
            message.contains("invalid peer request") && message.contains("unknown variant `RecordInsert`"),
            "a record insert is no request on the device's peer wire: {message}"
        ),
        other => panic!("a record insert over the peer wire was taken: {other:?}"),
    }

    let notes = client_a
        .record_query("alice", NOTES, vec![], None, None)
        .await
        .expect("A reads its notes at its own door");
    let titles: Vec<&str> = notes.iter().filter_map(|n| n["title"].as_str()).collect();
    assert_eq!(titles, ["A's own"], "the device holds only the note written at its door: {notes:?}");
}

/// **A peer naming a user it has no standing with makes the device open,
/// create or remember nothing for that name** (kotton #262). B is paired to
/// alice on A; it sends A's peer acceptor a file request naming a `user_id`
/// that climbs out of `users/` (`../../…`), and another naming an unknown but
/// well-formed id. Each is refused, and afterwards no directory exists where
/// either name would have put one (outside `users/` for the first, at
/// `users/<id>` for the second), and A's agent-database map holds no slot it
/// did not hold before. The guest lookup reads only a database the daemon
/// already has open; a peer's request is not a reason to open one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_naming_a_user_it_has_no_standing_with_leaves_no_directory_and_no_slot() {
    use crate::common::{enroll_streamed_as, init_crypto, peer_port};
    use crate::vault::spawn_device;
    use kotton_net::transport::CircuitOffer;
    use kotton_peer::nat::DirectDial;
    use kotton_peer::{DirectChannel, PeerChannel as _};
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::{PeerRequest, UserResponse};

    init_crypto();
    let a = spawn_device("device A").await;
    let b = spawn_device("device B").await;
    a.daemon.start_peer_listener_background(0).await.expect("start A's peer listener");
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    client_a
        .create_user("alice", crate::common::TEST_PASSPHRASE)
        .await
        .expect("create_user on A");
    let (mut client_a, _client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, "alice", "device-a", "device-b", Posture::Full).await;
    let (_, a_key_hex) = client_a.get_node_identity().await.expect("A's identity");
    let a_pub: [u8; 32] = hex::decode(a_key_hex).unwrap().try_into().unwrap();
    let a_addr: std::net::SocketAddr = format!("127.0.0.1:{}", peer_port(&a.daemon.runtime())).parse().unwrap();

    let offer = CircuitOffer::default();
    let conn = match b.daemon.runtime().dial_directly_as("alice", &offer, a_pub, a_addr).await.expect("alice's key reads on B") {
        DirectDial::Direct(c) => *c,
        other => panic!("the paired device's key opens A's peer acceptor directly: {other:?}"),
    };
    let channel = DirectChannel::new(conn);

    let base = a.daemon.runtime().base_dir().to_path_buf();
    let users = base.join("users");
    // Unique per run, so a directory an earlier run left cannot pass or fail
    // this one; `../../` from `users/` is the base directory's parent.
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let escaping = format!("../../x-{unique}");
    let escaped_to = base.parent().expect("the base has a parent").join(format!("x-{unique}"));
    let unknown = format!("nobody{}", &unique[..8]);
    let slots_before = a.daemon.agent_db_slots();
    assert!(!escaped_to.exists(), "nothing at {} before the request", escaped_to.display());

    for named in [escaping.as_str(), unknown.as_str()] {
        let ask = PeerRequest::ListFiles {
            user_id: named.to_string(),
            prefix: "/".to_string(),
        };
        let raw = channel
            .request(&serde_json::to_vec(&ask).unwrap())
            .await
            .expect("A's peer acceptor answers");
        match serde_json::from_slice::<UserResponse>(&raw).unwrap() {
            UserResponse::Error { .. } => {}
            other => panic!("a request naming '{named}', for whom B has no standing, was served: {other:?}"),
        }
    }

    // Every effect is gathered before one assertion, so a failure names all
    // that happened, not only the first.
    let mut left = Vec::new();
    if escaped_to.exists() {
        left.push(format!("a request naming '{escaping}' created {} outside users/", escaped_to.display()));
        // Ours to remove: the test's own unique name, outside its tempdir.
        let _ = std::fs::remove_dir_all(&escaped_to);
    }
    if users.join(&unknown).exists() {
        left.push(format!("a request naming '{unknown}' created users/{unknown}"));
    }
    let slots_after = a.daemon.agent_db_slots();
    if slots_after != slots_before {
        left.push(format!("the agent-database map went from {slots_before:?} to {slots_after:?}"));
    }
    assert!(left.is_empty(), "a peer's request with no standing left state behind: {left:#?}");
    // A leaves the user it does serve as it was.
    assert!(slots_before.iter().any(|id| id == "alice"), "alice's database is open: {slots_before:?}");
}

// ── A served key is admitted before any path is built from it ────────────────

/// Every entry under `dir`, as paths relative to it, leaving out `skip` and
/// everything beneath it.
fn names_under(dir: &std::path::Path, skip: &std::path::Path) -> BTreeSet<PathBuf> {
    fn walk(base: &std::path::Path, dir: &std::path::Path, skip: &std::path::Path, out: &mut BTreeSet<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read a directory of the puller's tree") {
            let path = entry.expect("a directory entry").path();
            if path == skip {
                continue;
            }
            out.insert(path.strip_prefix(base).unwrap().to_path_buf());
            if path.is_dir() {
                walk(base, &path, skip, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, skip, &mut out);
    out
}

/// **A key the serving side lists that is not canonical is refused, and no
/// path is built from it** (kotton #265). A sync pass takes the remote's
/// listing as the keys it reads and writes, so the listing is what a hostile
/// drive controls. A local-directory remote stands in for the drive, and its
/// files are named so their keys are not canonical. The puller's code is the
/// same whatever the remote is: it lists, then moves what was listed.
///
/// Served: `..\x` and `_pack\i-1`, from files `..%5Cx` and `_pack%5Ci-1`,
/// which the store's encoding writes and a listing decodes to keys holding a
/// `\` — on a host that reads `\` as a separator, a path beside the mount
/// and one under the pack directory. Each is refused at the listing: nothing
/// appears in the puller's tree outside its mount, nothing lands in its pack
/// directory, nothing is pulled, and the pass completes, counting each
/// refused key among those it did not move.
///
/// Not served: `../x`, `./_pack/i-1`, `/_pack/i-1` and `_pack/`, from files
/// whose names hold `%2F`, beside a file at `x` that a read of `../x` would
/// find. Before the admission `../x` was written to the puller's `data/../x`,
/// and the two pack keys named the pack directory under names the namespace
/// rule reads as files. The store's encoding never writes `%2F`, so a local
/// listing no longer names them (kotton #349): the remote's own listing holds
/// none of them, and the pass neither moves nor counts them. A bucket's or a
/// peer's listing can still name them, and the admission stands for those;
/// serving them end to end wants a fixture that does so directly.
#[tokio::test]
async fn a_served_key_that_is_not_canonical_is_refused_before_any_path_is_built() {
    let served = tempfile::tempdir().expect("served tempdir");
    let backup_path: PathBuf = served.path().join("backup");
    std::fs::create_dir_all(&backup_path).expect("the served tree");
    std::fs::write(served.path().join("x"), b"beside the served tree").expect("the bytes ../x reads");

    let mut env = TestEnv::spawn().await;
    env.client.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user");
    env.client
        .remote_add("alice", "backup", RemoteBackend::Local { path: backup_path.clone() })
        .await
        .expect("remote_add backup");
    // A first pass over the empty tree, so what any pass makes of the
    // puller's own (its record database) is there before the one measured.
    env.client
        .sync_mount("alice", "local", "backup", Some(SyncDirection::Pull))
        .await
        .expect("a pass over an empty tree");
    let hostile = ["..\\x", "_pack\\i-1"];
    for key in hostile {
        std::fs::write(backup_path.join(key.replace('\\', "%5C")), b"served").expect("plant a served key");
    }
    let unserved = ["../x", "./_pack/i-1", "/_pack/i-1", "_pack/"];
    for key in unserved {
        std::fs::write(backup_path.join(key.replace('/', "%2F")), b"served").expect("plant a key no listing names");
    }
    {
        use kotton_sys::store::ObjectStorage as _;
        let remote = kotton_store::LocalObjectStorage::new(backup_path.clone(), kotton_fs::OsFilesystem);
        let served: Vec<String> = remote
            .list(std::path::Path::new(""))
            .await
            .expect("the remote lists")
            .into_iter()
            .map(|e| e.key)
            .collect();
        for key in hostile {
            assert!(served.iter().any(|k| k == key), "the remote does not serve {key:?}: {served:?}");
        }
        for key in unserved {
            assert!(!served.iter().any(|k| k == key), "the remote serves {key:?}, a name its store never writes: {served:?}");
        }
    }

    let rt = env.users.get("alice").expect("alice runtime");
    let (_, local) = rt
        .shelf_mounts()
        .into_iter()
        .find(|(name, _)| name == "local")
        .expect("the local mount rests on a directory");
    let outside = local.parent().expect("the mount has a parent").to_path_buf();
    let before = names_under(&outside, &local);

    let result = env.client.sync_mount("alice", "local", "backup", Some(SyncDirection::Pull)).await;

    assert!(!outside.join("x").exists(), "`../x` was written beside the puller's mount: {result:?}");
    let after = names_under(&outside, &local);
    let new: Vec<&PathBuf> = after.difference(&before).collect();
    assert!(new.is_empty(), "the pass changed the puller's tree outside its mount: {new:?}");
    assert!(!local.join("_pack").join("i-1").exists(), "a served key aliased onto the pack directory");

    let result = result.expect("a pass that refuses keys still completes");
    assert_eq!(result.pulled, 0, "nothing the drive listed was canonical: {result:?}");
    assert!(result.transfers.is_empty(), "{result:?}");
    let held = rt.list_sealed("local", None).await.expect("list the local mount").len();
    assert_eq!(
        result.skipped as usize,
        held + hostile.len(),
        "each refused key, and none the remote does not serve, is counted among those the pass did not move: {result:?}"
    );
}

/// **A dial learns an `offer` only where the narrowest of the person's rows
/// for the key says `full`, through the daemon's own dialler.** A, a relay's
/// operator for alice, answers `NodeRelay` with *mine* and an `offer`. B,
/// alice's full device, dials A through its runtime's dialler with the row it
/// keeps for A, which names no posture as a joiner writes the device that
/// enrolled it, and learns both and the relay. With a second
/// row of alice's for A's key that says `blind-storage`, the next connect, to
/// an answer with new keys, learns neither new key and still the relay. For a
/// person B has no row for A under (carol, whom A pairs B for), the same
/// answer, with an `offer` in it, teaches no `offer` and no *mine*, and the
/// relay is learned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_learns_an_offer_only_where_the_persons_rows_say_full() {
    use crate::common::{enroll_streamed_as, init_crypto, peer_port};
    use crate::vault::spawn_device;
    use kotton_net::rendezvous::AdmissionKey;
    use kotton_peer::daemon::db as network_db;
    use kotton_schemas::membership::Posture;
    use kotton_wire::ipc::{SealedVerb, UserResponse};

    init_crypto();
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let relay_url = format!("http://{relay_addr}");
    let relay_id = crate::common::relay::key_in_its_line(&relay_addr).await;
    let a = spawn_device("device A").await;
    let b = spawn_device("device B").await;
    a.daemon.start_peer_listener_background(0).await.expect("start A's peer listener");
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    client_a
        .create_user("alice", crate::common::TEST_PASSPHRASE)
        .await
        .expect("create_user on A");
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, "alice", "device-a", "device-b", Posture::Full).await;
    let (_, a_key_hex) = client_a.get_node_identity().await.expect("A's identity");
    let a_pub: [u8; 32] = hex::decode(a_key_hex).unwrap().try_into().unwrap();
    let a_addr: std::net::SocketAddr = format!("127.0.0.1:{}", peer_port(&a.daemon.runtime())).parse().unwrap();

    // A stands at the relay and holds alice's keys there, as its operator.
    let a_rt = a.daemon.runtime();
    let reach = a_rt.reachability();
    let mut nat = reach.nat();
    nat.relay_url = relay_url.clone();
    nat.relay_key = Some(hex::encode(relay_id));
    reach.reconfigure(nat).await.expect("A stands at the relay");
    let key = |n: u8| AdmissionKey::from_bytes([n; 32]);
    reach.relay_keys().hold_as_operator("alice", &relay_id, Some(&relay_url), key(1), Some(key(2)));

    // B's row for A, as B keeps it, dialled at A's address.
    let b_db = b.daemon.machine_db();
    let row = network_db::list_paired_nodes(&b_db, "alice")
        .await
        .unwrap()
        .into_iter()
        .find(|n| n.public_key == a_pub)
        .expect("B keeps a row for A");
    // The joiner writes the device that enrolled it with no posture: one of
    // the person's own, read as full.
    assert_eq!(row.posture, None, "{row:?}");
    let dial = kotton_wire::peer::PairedNode { addresses: vec![a_addr], ..row.clone() };
    let b_rt = b.daemon.runtime();
    let keys = b_rt.reachability().relay_keys();

    // One row, one of alice's own: the offer and mine are learned, and the relay.
    let conn = b_rt.dialer().connect(dial.clone(), "alice").await.expect("B dials A");
    assert_eq!(keys.present_for("alice", &relay_id), Some(key(1)), "mine from alice's full device");
    assert_eq!(keys.offer_for("alice", &relay_id), Some(key(2)), "the offer from alice's full device");
    assert_eq!(keys.relay_of("alice", &a_pub, &relay_url), Some(relay_id));
    assert_eq!(conn.learned_relay(), Some(relay_url.as_str()));

    // A second row of alice's for A's key, saying blind-storage, as only an
    // earlier build could have stored it: the narrowest is not full.
    let spelled = kotton_crypto::DidKeyMethod::spelled_otherwise(&a_pub).to_string();
    network_db::seed_paired_node_as_stored(&b_db, "a-as-storage", "alice", &spelled, &a_pub, "[]", 1, Some("blind-storage"))
        .await
        .expect("a second row for A's key");
    reach.relay_keys().hold_as_operator("alice", &relay_id, Some(&relay_url), key(3), Some(key(4)));
    let conn = b_rt.dialer().connect(dial.clone(), "alice").await.expect("B dials A again");
    assert_eq!(keys.present_for("alice", &relay_id), Some(key(1)), "mine was learned from a key whose narrowest row is not full");
    assert_eq!(keys.offer_for("alice", &relay_id), Some(key(2)), "an offer was learned from a key whose narrowest row is not full");
    assert_eq!(keys.relay_of("alice", &a_pub, &relay_url), Some(relay_id), "the relay is still learned");
    assert_eq!(conn.learned_relay(), Some(relay_url.as_str()));

    // No row: carol stands on both, A pairs B's key of hers for her, and B keeps no row for A
    // under her.
    client_a.create_user("carol", crate::common::TEST_PASSPHRASE).await.expect("carol on A");
    client_b.create_user("carol", crate::common::TEST_PASSPHRASE).await.expect("carol on B");
    let a_carol = a_rt.person_standing("carol").expect("carol stands on A").public;
    let b_carol = b_rt.person_standing("carol").expect("carol stands on B").public;
    let b_carol = kotton_crypto::ed25519::VerifyingKey::from_bytes(&b_carol).unwrap();
    let a_db = a.daemon.machine_db();
    network_db::insert_paired_node(&a_db, "b-for-carol", "carol", &b_carol, "[]", 0, Some("full"))
        .await
        .expect("A pairs B for carol");
    a_rt.set_for("carol").expect("carol's set on A").write().unwrap().insert(b_carol);
    reach.relay_keys().hold_as_operator("carol", &relay_id, Some(&relay_url), key(5), Some(key(6)));
    let dial = kotton_wire::peer::PairedNode { public_key: a_carol, ..dial };
    let conn = b_rt.dialer().connect(dial.clone(), "carol").await.expect("B dials A for carol");
    // The control: A's answer for carol carries the offer.
    match conn.send_sealed(SealedVerb::NodeRelay { user_id: "carol".into() }).await.expect("A answers") {
        UserResponse::NodeRelayResult { admission: Some(a), .. } => assert!(a.offer.is_some(), "A handed carol no offer"),
        other => panic!("A handed carol nothing: {other:?}"),
    }
    assert_eq!(keys.present_for("carol", &relay_id), None, "mine was learned from a node carol has no row for");
    assert_eq!(keys.offer_for("carol", &relay_id), None, "an offer was learned from a node carol has no row for");
    assert_eq!(keys.relay_of("carol", &a_carol, &relay_url), Some(relay_id), "the relay is learned with no row");
    assert_eq!(conn.learned_relay(), Some(relay_url.as_str()));
}
