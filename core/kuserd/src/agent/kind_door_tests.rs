// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a key the person's rows pair as a blind storage is answered at the
//! person's peer door: nothing. Through a booted daemon's own peer door
//! ([`DeviceDaemon::peer_handler_for`]), handed a [`Peer::Key`] as a listener's
//! door hands one.

use super::*;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";
const NOTE: &[u8] = b"what alice keeps";

/// A daemon booted at `base` with alice created, unlocked and registered.
async fn alice_at(base: &Path) -> DeviceDaemon {
    let keychain: Arc<dyn SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
    let runtime = DeviceRuntime::new_with_secrets(
        base.to_path_buf(),
        kotton_device::config::RuntimeConfig::default(),
        keychain.clone(),
    )
    .await
    .unwrap();
    runtime.create_user("alice", PASSPHRASE).await.unwrap();
    drop(runtime);
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    let daemon = DeviceDaemon::new_with_base_secrets_and_relay(base.to_path_buf(), endpoint, keychain, RelayChoice::None)
        .await
        .expect("the daemon boots");
    let resp = dispatch::handle_request(
        &daemon.agent_context(),
        UserRequest::UnlockWithPin { user_id: "alice".into(), pin: kotton_wire::ipc::SecretText::new(PASSPHRASE), repair: false },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .unwrap();
    assert!(matches!(resp, UserResponse::UnlockOk { .. }), "alice unlocks: {resp:?}");
    let aid = daemon.agent_context().users.get("alice").expect("alice resident").did().to_string();
    crate::device_users::register(base, "alice", &aid, None).unwrap();
    daemon
}

/// The daemon's base, which holds its door. On Unix a directory under `/tmp` the case owns,
/// so the socket's path fits whatever the system's temporary directory is; on Windows the
/// door is a named pipe, and no socket joins the base.
fn a_base() -> tempfile::TempDir {
    #[cfg(unix)]
    let base = tempfile::tempdir_in("/tmp");
    #[cfg(windows)]
    let base = tempfile::TempDir::new();
    base.expect("the case's base is made")
}

/// `request` served at the door as `from`.
async fn served(handler: &kotton_peer::PeerHandler, from: &Peer, request: &PeerRequest) -> UserResponse {
    let answer = handler.serve(from.clone(), serde_json::to_vec(request).unwrap()).await;
    serde_json::from_slice(&answer).expect("the door answers a response")
}

/// A key, and the peer the handshake names for it.
fn a_key(seed: u8) -> (VerifyingKey, Peer) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes();
    let key = VerifyingKey::from_bytes(&key).unwrap();
    let did = kotton_crypto::did::DidKeyMethod::from_public_key(&key).to_string();
    (key, Peer::Key(did))
}

/// One request of each verb a peer may ask of alice. An exhaustive match over
/// the type picks each, so a verb this list does not hold does not compile.
fn every_verb() -> Vec<PeerRequest> {
    let user_id = || "alice".to_string();
    let verbs = vec![
        PeerRequest::ReadFile { user_id: user_id(), path: "/note.txt".into(), offset: 0, length: 64 },
        PeerRequest::WriteFile {
            user_id: user_id(),
            path: "/note.txt".into(),
            data: b"written over".to_vec(),
            offset: 0,
            total_size: 12,
            content_hash: blake3::hash(b"written over").to_hex().to_string(),
        },
        PeerRequest::ListFiles { user_id: user_id(), prefix: "/".into() },
        PeerRequest::DeleteFile { user_id: user_id(), path: "/note.txt".into() },
        PeerRequest::ReadSealed { user_id: user_id(), mount: "local".into(), path: "note.txt".into(), offset: 0, length: 64 },
        PeerRequest::ListSealed { user_id: user_id(), mount: "local".into(), prefix: String::new() },
        PeerRequest::WriteSealed {
            user_id: user_id(),
            mount: "local".into(),
            path: "sealed.bin".into(),
            blob: vec![7; 8],
            domain_id: "domain".into(),
            offset: 0,
            total_size: 8,
            content_hash: blake3::hash(&[7; 8]).to_hex().to_string(),
        },
        PeerRequest::SyncAvailable { user_id: user_id(), paths: vec!["/note.txt".into()] },
        PeerRequest::RecordSyncAvailable { user_id: user_id(), nsids: vec!["com.test.notes".into()] },
        PeerRequest::RecoveryFetch { user_id: user_id() },
        PeerRequest::RecoveryStore { user_id: user_id(), bundle: "a copy of someone's".into(), kel: vec![] },
        PeerRequest::NodeRelay { user_id: user_id() },
        PeerRequest::Introduce {
            user_id: user_id(),
            addr: "127.0.0.1:9".into(),
            token: kotton_wire::ipc::SecretText::new(hex::encode([9u8; 16])),
            router: None,
        },
        PeerRequest::BrowserFrame { bytes: vec![1, 2, 3], user_id: Some(user_id()), channel: Some("tab".into()) },
    ];
    let mut held = [false; 14];
    for verb in &verbs {
        let at = match verb {
            PeerRequest::ReadFile { .. } => 0,
            PeerRequest::WriteFile { .. } => 1,
            PeerRequest::ListFiles { .. } => 2,
            PeerRequest::DeleteFile { .. } => 3,
            PeerRequest::ReadSealed { .. } => 4,
            PeerRequest::ListSealed { .. } => 5,
            PeerRequest::WriteSealed { .. } => 6,
            PeerRequest::SyncAvailable { .. } => 7,
            PeerRequest::RecordSyncAvailable { .. } => 8,
            PeerRequest::RecoveryFetch { .. } => 9,
            PeerRequest::RecoveryStore { .. } => 10,
            PeerRequest::NodeRelay { .. } => 11,
            PeerRequest::Introduce { .. } => 12,
            PeerRequest::BrowserFrame { .. } => 13,
        };
        held[at] = true;
    }
    assert!(held.iter().all(|h| *h), "every verb once");
    verbs
}

/// What alice's own device reads of her through the door: her file, her
/// listing, and her recovery material.
async fn what_her_device_reads(handler: &kotton_peer::PeerHandler, own: &Peer) -> Vec<UserResponse> {
    let mut read = Vec::new();
    for request in [
        PeerRequest::ReadFile { user_id: "alice".into(), path: "/note.txt".into(), offset: 0, length: 64 },
        PeerRequest::ListFiles { user_id: "alice".into(), prefix: "/".into() },
        PeerRequest::RecoveryFetch { user_id: "alice".into() },
    ] {
        read.push(served(handler, own, &request).await);
    }
    read
}

/// **A key alice's row pairs as a blind storage is answered nothing.** Alice
/// stands and keeps a file, written through the door by her own device's key.
/// A key with one `blind-storage` row of hers asks every verb a peer may ask:
/// each is refused in one sentence that names a blind storage, and afterwards
/// her file, her listing and her recovery copy read as they did, and no
/// introduced listener is open. Her own device's key is served throughout.
#[tokio::test]
async fn a_blind_storage_is_answered_nothing_at_the_peer_door() {
    let temp = a_base();
    let daemon = alice_at(temp.path()).await;
    let handler = daemon.peer_handler_for("alice").expect("alice stands once unlocked");

    let (device, own) = a_key(71);
    daemon.insert_paired_node("alice", device, "127.0.0.1:9".parse().unwrap()).await.unwrap();
    let write = PeerRequest::WriteFile {
        user_id: "alice".into(),
        path: "/note.txt".into(),
        data: NOTE.to_vec(),
        offset: 0,
        total_size: NOTE.len() as u64,
        content_hash: blake3::hash(NOTE).to_hex().to_string(),
    };
    let wrote = served(&handler, &own, &write).await;
    assert!(!matches!(wrote, UserResponse::Error { .. }), "her own device writes her file: {wrote:?}");
    let before = what_her_device_reads(&handler, &own).await;
    assert!(
        matches!(&before[0], UserResponse::FileData { data, .. } if data.as_slice() == NOTE),
        "the premise, her file reads: {:?}",
        before[0]
    );
    let copy_before = kotton_identity::provisioning::read_recovery_bundle_raw(temp.path(), "alice").unwrap();

    let (vault, blind) = a_key(72);
    kotton_peer::daemon::db::insert_paired_node(&daemon.db, "a-vault", "alice", &vault, "[]", 0, Some("blind-storage"))
        .await
        .unwrap();
    for request in every_verb() {
        let verb = request.variant_name();
        let answer = served(&handler, &blind, &request).await;
        assert!(
            matches!(&answer, UserResponse::Error { message } if message.contains("a blind storage is answered nothing")),
            "a blind storage asking {verb} was answered: {answer:?}"
        );
    }

    let after = what_her_device_reads(&handler, &own).await;
    assert_eq!(format!("{after:?}"), format!("{before:?}"), "her file, listing or recovery material changed");
    assert_eq!(
        kotton_identity::provisioning::read_recovery_bundle_raw(temp.path(), "alice").unwrap(),
        copy_before,
        "her recovery copy changed"
    );
    assert!(daemon.runtime().introductions_open().is_empty(), "a listener was opened for a blind storage");
}
