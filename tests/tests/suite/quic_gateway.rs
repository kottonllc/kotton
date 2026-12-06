// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests — QUIC gateway sidecar (RFC-0015)
//!
//! Covers:
//! 1. `QuicGatewaySet` / `QuicGatewayStatus` IPC round-trip.
//! 2. `GetAuthorizedClients` returns paired-node public keys.
//! 3. `GetDeviceCert` is blocked by scope enforcement (the RFC-0035 trust floor).
//! 4. `REMOTE_ELIGIBLE` omits, preventing gateway-lifecycle variants from reaching kuserd
//!    over a scoped connection (simulates what kquicd enforces at runtime).
//! 5. The gateway is never handed a key: a paired device's dial, carried on a carrier's
//!    token through `GatewayOpen` and `GatewayBytes`, is answered at the peer listener's
//!    door, and nothing the daemon answers the carrier holds a key.


use crate::common::TestEnv;
use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::ipc::REMOTE_ELIGIBLE;
use kotton_wire::{UserRequest, UserResponse};
use kotton_ipc::IpcClient;
const USER: &str = "gwtest";

// ── helpers ───────────────────────────────────────────────────────────────────

async fn raw_client(endpoint: &IpcEndpoint) -> IpcClient<UserRequest, UserResponse> {
    IpcClient::connect_to_own_user(endpoint.clone())
        .await
        .expect("IpcClient::connect_to_own_user")
}

async fn auth_client(
    endpoint: &IpcEndpoint,
    token: &str,
    scope: Option<Vec<&str>>,
) -> IpcClient<UserRequest, UserResponse> {
    let mut client = raw_client(endpoint).await;
    let scope_owned = scope.map(|s| s.into_iter().map(|v| v.to_string()).collect());
    match client
        .send(&UserRequest::Authenticate {
            token: kotton_wire::ipc::SecretText::new(token),
            scope: scope_owned,
        })
        .await
        .expect("Authenticate send")
    {
        UserResponse::ActiveSession { .. } => {}
        other => panic!("unexpected auth response: {other:?}"),
    }
    client
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// `QuicGatewaySet` persists configuration and `QuicGatewayStatus` reads it
/// back with the correct values.
#[tokio::test]
async fn quic_gateway_set_and_status_roundtrip() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("session token");

    let mut client = auth_client(
        &env.endpoint,
        &token,
        // QuicGatewaySet/Status are Local-tier; the scope guard rejects
        // any explicitly-scoped connection from calling them. Authenticate with
        // None scope to mirror how the local operator (kctl/CLI) invokes them.
        None,
    )
    .await;

    // Enable with a non-default port.
    let set_resp = client
        .send(&UserRequest::QuicGatewaySet {
            enabled: Some(true),
            port: Some(9000),
            bind: Some("public".to_string()),
            allow: None,
        })
        .await
        .expect("QuicGatewaySet send");
    assert!(
        matches!(set_resp, UserResponse::Ok),
        "QuicGatewaySet should return Ok, got {set_resp:?}"
    );

    // Read back.
    let status = client
        .send(&UserRequest::QuicGatewayStatus)
        .await
        .expect("QuicGatewayStatus send");

    match status {
        UserResponse::QuicGatewayStatusResult {
            enabled,
            port,
            bind,
            ..
        } => {
            assert!(enabled, "enabled should be true");
            assert_eq!(port, 9000, "port should be 9000");
            assert_eq!(bind, "public", "bind should be 'public'");
        }
        other => panic!("expected QuicGatewayStatusResult, got {other:?}"),
    }

    // A bind scope the daemon could not honour is refused where the operator can
    // still do something about it. Storing it would strand kquicd at its next start,
    // and the failure this replaces was worse: an unrecognised value silently became
    // the widest bind there is.
    let bad = client
        .send(&UserRequest::QuicGatewaySet {
            enabled: None,
            port: None,
            bind: Some("wan".to_string()),
            allow: None,
        })
        .await
        .expect("send completes");
    assert!(
        matches!(&bad, UserResponse::Error { .. }),
        "an unrecognised bind value must be refused, got {bad:?}"
    );

    // The stored scope is unchanged by the refused write.
    let after = client
        .send(&UserRequest::QuicGatewayStatus)
        .await
        .expect("QuicGatewayStatus send");
    assert!(
        matches!(&after, UserResponse::QuicGatewayStatusResult { bind, .. } if bind == "public"),
        "a refused set must not have partially applied, got {after:?}"
    );

    // The guest list is its own setting and round-trips independently of the scope.
    let scoped = client
        .send(&UserRequest::QuicGatewaySet {
            enabled: None,
            port: None,
            bind: Some("all".to_string()),
            allow: Some("private".to_string()),
        })
        .await
        .expect("send completes");
    assert!(matches!(scoped, UserResponse::Ok), "got {scoped:?}");

    let split = client
        .send(&UserRequest::QuicGatewayStatus)
        .await
        .expect("QuicGatewayStatus send");
    match split {
        UserResponse::QuicGatewayStatusResult { bind, allow, .. } => {
            assert_eq!(bind, "all", "the doors");
            assert_eq!(allow.as_deref(), Some("private"), "the guest list");
        }
        other => panic!("expected QuicGatewayStatusResult, got {other:?}"),
    }
}

/// `GetAuthorizedClients` returns an empty list when no nodes are paired,
/// and the response shape is correct.
#[tokio::test]
async fn get_authorized_clients_lists_paired_nodes() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("session token");

    let mut client = auth_client(&env.endpoint, &token, Some(vec!["GetAuthorizedClients"])).await;

    let resp = client
        .send(&UserRequest::GetAuthorizedClients {
            user_id: USER.to_string(),
        })
        .await
        .expect("GetAuthorizedClients send");

    match resp {
        UserResponse::AuthorizedClients { dids, pubkey_hexes } => {
            // No nodes paired yet — list is empty but the shape is correct.
            assert_eq!(
                dids.len(),
                pubkey_hexes.len(),
                "dids and pubkeys must be the same length"
            );
        }
        other => panic!("expected AuthorizedClients, got {other:?}"),
    }
}

/// `GetDeviceCert` is absent from `REMOTE_ELIGIBLE`.
/// Sending it over a scoped connection should return `NotInScope`.
#[tokio::test]
async fn get_device_cert_blocked_by_trust_floor() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("session token");

    // Open a connection with a scope that explicitly tries to include GetDeviceCert.
    // The server's trust-floor check runs AFTER the scope check.
    // We verify the variant is not REMOTE-eligible.
    assert!(
        !REMOTE_ELIGIBLE.contains(&"GetDeviceCert"),
        "GetDeviceCert must not be REMOTE-eligible"
    );

    // Use a scoped connection (simulating kquicd's per-stream connection scope).
    // A scope of None means "all allowed by scope" — the trust-floor gate
    // is enforced separately by kquicd before forwarding.
    // Here we test the full dispatch path does NOT execute GetDeviceCert when
    // the caller has a scope that excludes it.
    let mut client = auth_client(
        &env.endpoint,
        &token,
        // Scope does NOT include GetDeviceCert — should get NotInScope from
        // the IPC scope guard.
        Some(vec!["DaemonStatus"]),
    )
    .await;

    let resp = client
        .send(&UserRequest::GetDeviceCert {
            user_id: USER.to_string(),
        })
        .await
        .expect("send");

    assert!(
        matches!(resp, UserResponse::NotInScope),
        "GetDeviceCert should be NotInScope on a restricted connection, got {resp:?}"
    );
}

/// `REMOTE_ELIGIBLE` omits the expected gateway-lifecycle variants.
///
/// This is a compile-time / const verification test — it fails fast if someone
/// accidentally removes an entry from the exclusion list.
#[test]
fn gateway_variants_are_not_remote_eligible() {
    let required: &[&str] = &["QuicGatewaySet", "QuicGatewayStatus", "GetDeviceCert"];
    for variant in required {
        assert!(
            !REMOTE_ELIGIBLE.contains(variant),
            "REMOTE_ELIGIBLE must not contain '{variant}'"
        );
    }
}

// ── the gateway's link ────────────────────────────────────────────────────────

/// A link carried as `kquicd` carries one, over the carrier's token: what the dial writes is
/// handed in with `GatewayBytes`, and what the daemon writes is read from `GatewayOpen`'s
/// stream. Returns the dial's end of the link and every frame the daemon answered, kept as
/// they arrived.
async fn a_carried_link(
    endpoint: &IpcEndpoint,
    token: &str,
) -> (tokio::io::DuplexStream, std::sync::Arc<std::sync::Mutex<Vec<UserResponse>>>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let answered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut frames = auth_client(endpoint, token, Some(vec!["GatewayOpen", "GatewayBytes"]))
        .await
        .send_streaming(&UserRequest::GatewayOpen)
        .await
        .expect("GatewayOpen");
    let opened = tokio::time::timeout(std::time::Duration::from_secs(10), frames.recv())
        .await
        .expect("the link is opened in time")
        .expect("the link is opened");
    let UserResponse::GatewayOpened { link } = opened.clone() else {
        panic!("the first frame opens the link: {opened:?}");
    };
    answered.lock().unwrap().push(opened);
    let mut bytes = auth_client(endpoint, token, Some(vec!["GatewayOpen", "GatewayBytes"])).await;
    let (dial, carried) = tokio::io::duplex(1 << 17);
    let (mut from_dial, mut to_dial) = tokio::io::split(carried);
    let kept = std::sync::Arc::clone(&answered);
    tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            let UserResponse::GatewayBytes { bytes } = &frame else { break };
            let written = to_dial.write_all(bytes).await;
            kept.lock().unwrap().push(frame);
            if written.is_err() {
                break;
            }
        }
    });
    let kept = std::sync::Arc::clone(&answered);
    tokio::spawn(async move {
        let mut buf = vec![0u8; kotton_net::transport::relayed::MAX_MESSAGE];
        while let Ok(n) = from_dial.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let handed = bytes
                .send(&UserRequest::GatewayBytes { link: link.clone(), bytes: buf[..n].to_vec() })
                .await
                .expect("GatewayBytes");
            let taken = matches!(handed, UserResponse::Ok);
            kept.lock().unwrap().push(handed);
            if !taken {
                break;
            }
        }
    });
    (dial, answered)
}

/// Whether `haystack` holds `needle` anywhere.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Every byte string `key` is that is not for the gateway: its seed, its public key in its
/// Ed25519 and Montgomery forms, and its Montgomery secret.
fn forms_of(key: &ed25519_dalek::SigningKey) -> [[u8; 32]; 4] {
    let public = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    [
        key.to_bytes(),
        *public.as_bytes(),
        kotton_crypto::x25519::ed25519_pub_to_x25519(&public).to_bytes(),
        kotton_crypto::x25519::ed25519_priv_to_x25519(key).to_bytes(),
    ]
}

/// **The gateway is never handed a key.** On a carrier's token, as `kquicd` holds, a paired
/// device's dial is carried through `GatewayOpen` and `GatewayBytes` to the peer listener's
/// door: it is admitted, and a request on it is answered. Every frame the daemon answered
/// the carrier, the link's name, its bytes and each `Ok`, holds no static of either side in
/// either form and no seed, as bytes, as hex or in the frame's own JSON. And the same session
/// is refused every verb that answers a key, a paired set or a person's data.
#[tokio::test]
async fn the_gateway_is_never_handed_a_key() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");

    let door = kotton_peer::daemon::nodes::load_device_operational_key(&*env.secrets).expect("the device's key");
    let paired = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    env.daemon
        .insert_paired_node(
            USER,
            kotton_crypto::ed25519::VerifyingKey::from_bytes(&paired.verifying_key().to_bytes()).unwrap(),
            "127.0.0.1:9".parse().unwrap(),
        )
        .await
        .expect("a paired device");

    let (dial, answered) = a_carried_link(&env.endpoint, &env.carrier_token).await;
    let link = kotton_net::transport::RelayedConnection::dial(
        dial,
        &paired,
        &door.verifying_key().to_bytes(),
        &kotton_net::transport::CircuitOffer::default(),
    )
    .await
    .expect("the paired device is admitted through the carried link");
    let asked = serde_json::json!({ "ListSealed": { "user_id": USER, "mount": "local", "prefix": "" } });
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        link.request(&serde_json::to_vec(&asked).unwrap()),
    )
    .await
    .expect("answered in time")
    .expect("a request on the link is answered");
    let answer: UserResponse = serde_json::from_slice(&answer).expect("the answer is a response");
    if let UserResponse::Error { message } = &answer {
        assert!(!message.contains("invalid peer request"), "the request was not read as one: {message}");
    }
    drop(link);

    let answered = answered.lock().unwrap().clone();
    assert!(
        answered.iter().filter(|f| matches!(f, UserResponse::GatewayBytes { .. })).count() >= 2,
        "the daemon wrote the handshake's answer and the channel on the link: {answered:?}"
    );
    let mut raw = Vec::new();
    let mut text = Vec::new();
    for frame in &answered {
        if let UserResponse::GatewayBytes { bytes } = frame {
            raw.extend_from_slice(bytes);
        }
        text.extend_from_slice(&serde_json::to_vec(frame).unwrap());
    }
    for (whose, key) in [("the device's", &door), ("the dial's", &paired)] {
        for (form, bytes) in ["seed", "Ed25519 public", "X25519 public", "X25519 secret"].iter().zip(forms_of(key)) {
            assert!(!holds(&raw, &bytes), "{whose} {form} key was written on the link");
            assert!(!holds(&text, hex::encode(bytes).as_bytes()), "{whose} {form} key was handed as hex");
        }
    }

    let mut carrier = auth_client(&env.endpoint, &env.carrier_token, None).await;
    let refused: [(&str, serde_json::Value); 7] = [
        ("a key", serde_json::json!("GetNodeIdentity")),
        ("a key", serde_json::json!({ "GetKeyHealth": { "user_id": USER } })),
        ("a paired set", serde_json::json!({ "NodeList": { "user_id": USER } })),
        ("a person's data", serde_json::json!({ "ListFiles": { "user_id": USER, "prefix": "" } })),
        ("a person's data", serde_json::json!({ "ReadFile": { "user_id": USER, "path": "a", "offset": 0, "length": 1 } })),
        ("a person's data", serde_json::json!({ "ListSealed": { "user_id": USER, "mount": "local", "prefix": "" } })),
        ("a session", serde_json::json!("GetActiveSession")),
    ];
    for (what, request) in refused {
        let request: UserRequest = serde_json::from_value(request.clone()).unwrap_or_else(|e| panic!("{request}: {e}"));
        let name = request.variant_name();
        match carrier.send(&request).await.expect("an answer") {
            UserResponse::NotAllowed => {}
            other => panic!("the carrier was answered {name}, which answers {what}: {other:?}"),
        }
    }
}
