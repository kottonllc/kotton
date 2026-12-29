// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a peer admitted on a recovery claim is served: the recovery fetch of
//! the identity it claimed, and nothing else (`serve_claim_request`).
//!
//! Through a booted daemon's own peer door ([`DeviceDaemon::build_peer_handler`]),
//! handed a [`Peer::Claim`] as a listener's door hands one: no key names it.

use super::*;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// A daemon booted at `base` with alice created and registered, and her identifier.
async fn alice_at(base: &Path) -> (DeviceDaemon, String) {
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
    (daemon, aid)
}

/// `request` served at the door as `from`.
async fn served(handler: &kotton_peer::PeerHandler, from: &Peer, request: &PeerRequest) -> UserResponse {
    let answer = handler.serve(from.clone(), serde_json::to_vec(request).unwrap()).await;
    serde_json::from_slice(&answer).expect("the door answers a response")
}

fn is_claim_refusal(response: &UserResponse) -> bool {
    matches!(response, UserResponse::Error { message } if *message == match claim_refusal() {
        UserResponse::Error { message } => message,
        _ => unreachable!(),
    })
}

/// **A claimant is served its identity's recovery fetch, and nothing else.**
/// A claim for alice's identifier fetches alice's recovery material, and the
/// fetch served whatever name it carries is hers, by the name she is kept under. A
/// fetch under a claim for another identifier, and any other verb for alice
/// under her own, is refused with the one refusal, and the material is not
/// handed out.
#[tokio::test]
async fn a_claimant_is_served_its_own_recovery_fetch_and_nothing_else() {
    let temp = tempfile::tempdir().unwrap();
    let (daemon, aid) = alice_at(temp.path()).await;
    let handler = daemon.peer_handler_for("alice").expect("alice stands once unlocked");
    let fetch = PeerRequest::RecoveryFetch { user_id: "alice".into() };

    let own = Peer::Claim { aid: aid.clone() };
    let answer = served(&handler, &own, &fetch).await;
    assert!(matches!(answer, UserResponse::RecoveryMaterial { .. }), "the claimed identity's fetch is served: {answer:?}");

    for name in ["", "Ana", "bob"] {
        let answer = served(&handler, &own, &PeerRequest::RecoveryFetch { user_id: name.into() }).await;
        assert!(
            matches!(&answer, UserResponse::RecoveryMaterial { user_id: Some(kept), .. } if kept == "alice"),
            "{name:?}: {answer:?}"
        );
    }

    let other = Peer::Claim { aid: "did:kel:someone-else".into() };
    let answer = served(&handler, &other, &fetch).await;
    assert!(is_claim_refusal(&answer), "a claim for another identity fetched alice's material: {answer:?}");

    let list = PeerRequest::ListFiles { user_id: "alice".into(), prefix: String::new() };
    let answer = served(&handler, &own, &list).await;
    assert!(is_claim_refusal(&answer), "a claimant was served a verb other than the fetch: {answer:?}");
}
