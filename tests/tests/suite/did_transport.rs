// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests — RFC-0004: DID-Addressed Transport
//!
//! All tests are pure in-process (no external services), so `cargo test` works
//! with zero external infrastructure.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use ed25519_dalek::SigningKey;
use kotton_sys::net::{Address, Discovery, Transport};
use kotton_net::{Ed25519DeviceCert, QuicTransport};
use kotton_schemas::AppManifest;
use rand::rngs::OsRng;

// ---------------------------------------------------------------------------
// Task 1 — Ed25519DeviceCert pubkey invariant
// ---------------------------------------------------------------------------

#[test]
fn cert_pubkey_matches_signing_key() {
    let key = SigningKey::generate(&mut OsRng);
    let cert =
        Ed25519DeviceCert::from_signing_key(&key).expect("Ed25519DeviceCert::from_signing_key");
    assert_eq!(
        cert.public_key_bytes,
        key.verifying_key().to_bytes(),
        "cert.public_key_bytes must equal key.verifying_key().to_bytes()"
    );
}

// ---------------------------------------------------------------------------
// Task 2 — QUIC mTLS bidirectional data
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quic_mtls_bidirectional_data() {
    let key_a = SigningKey::generate(&mut OsRng);
    let key_b = SigningKey::generate(&mut OsRng);
    let pub_a = key_a.verifying_key().to_bytes();
    let pub_b = key_b.verifying_key().to_bytes();

    let allowlist_a = Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_b).unwrap()])));
    let allowlist_b = Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_a).unwrap()])));

    let transport_a = QuicTransport::new_peer(&key_a, allowlist_a).unwrap();
    let transport_b = QuicTransport::new_peer(&key_b, allowlist_b).unwrap();

    let listener = transport_a
        .listen(&Address::Quic("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let server_addr = listener.local_addr().clone();

    // One-shot channel: client signals server once it has received the echo,
    // so the server keeps its Quinn connection alive until delivery is certain.
    let (echo_received_tx, echo_received_rx) = tokio::sync::oneshot::channel::<()>();

    // Server: accept one connection, receive a message, echo it back.
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server accept");
        let data = conn.receive().await.expect("server receive");
        conn.send(&data).await.expect("server echo");
        // Hold connection alive until client confirms receipt.
        let _ = echo_received_rx.await;
        data
    });

    let conn_b = transport_b
        .connect(&server_addr)
        .await
        .expect("client connect");
    let msg = b"hello quic mTLS";
    conn_b.send(msg).await.expect("client send");
    let echo = conn_b.receive().await.expect("client receive");
    // Signal server it may now drop the connection.
    let _ = echo_received_tx.send(());

    assert_eq!(echo, msg, "echo must match sent payload");

    let server_received = server.await.expect("server task");
    assert_eq!(server_received, msg, "server received the same payload");
}

// ---------------------------------------------------------------------------
// Task 3 — Allowlist rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quic_mtls_rejects_unpaired_device() {
    let key_a = SigningKey::generate(&mut OsRng);
    let key_b = SigningKey::generate(&mut OsRng);
    let key_c = SigningKey::generate(&mut OsRng);
    let pub_a = key_a.verifying_key().to_bytes();
    let pub_b = key_b.verifying_key().to_bytes();

    // A allows only B; C is unknown to A.
    let allowlist_a = Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_b).unwrap()])));
    // C trusts A so C's TLS verifier accepts A's server cert — only A's
    // verifier of C's client cert matters for the rejection.
    let allowlist_c = Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_a).unwrap()])));

    let transport_a = QuicTransport::new_peer(&key_a, allowlist_a).unwrap();
    let transport_c = QuicTransport::new_peer(&key_c, allowlist_c).unwrap();

    let listener = transport_a
        .listen(&Address::Quic("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let server_addr = listener.local_addr().clone();

    // C attempts to connect; A rejects C's client cert at the TLS handshake.
    let result = transport_c.connect(&server_addr).await;
    assert!(
        result.is_err(),
        "unpaired device must be rejected at TLS handshake"
    );
}

// ---------------------------------------------------------------------------
// Task 4 — Revocation (live allowlist update)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quic_mtls_revocation_live() {
    let key_a = SigningKey::generate(&mut OsRng);
    let key_b = SigningKey::generate(&mut OsRng);
    let pub_a = key_a.verifying_key().to_bytes();
    let pub_b = key_b.verifying_key().to_bytes();

    let allowlist_a = Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_b).unwrap()])));
    let allowlist_b = Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_a).unwrap()])));

    // Keep a clone of allowlist_a to modify after transport creation.
    let transport_a = QuicTransport::new_peer(&key_a, Arc::clone(&allowlist_a)).unwrap();
    let transport_b = QuicTransport::new_peer(&key_b, allowlist_b).unwrap();

    let listener = transport_a
        .listen(&Address::Quic("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let server_addr = listener.local_addr().clone();

    // Pre-revocation: connection from B must succeed.
    let (conn_result, _server_conn) =
        tokio::join!(transport_b.connect(&server_addr), listener.accept());
    assert!(
        conn_result.is_ok(),
        "pre-revocation connection must succeed; error: {:?}",
        conn_result.err()
    );

    // Revoke B — write to the shared allowlist without restarting any process.
    allowlist_a.write().unwrap().remove(&kotton_crypto::ed25519::VerifyingKey::from_bytes(&pub_b).unwrap());

    // Post-revocation: B's next connection must be rejected.
    let result = transport_b.connect(&server_addr).await;
    assert!(
        result.is_err(),
        "post-revocation connection must fail without daemon restart"
    );
}

// ---------------------------------------------------------------------------
// Task 7 — a relay keeps no address for a label and answers none, so there is no
// push and no lookup to stand in for.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Task 8 — the relay inbox — was deleted 2026-09-04 (RFC-0083 R1): the relay
// carries and keeps nothing, so there is no inbox to be opaque about.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Task 9 — TURN fallback — left the tree with the dial's TURN rung: the dial makes no
// allocation, so there is no fallback to hold.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Task 10 — mDNS loopback peer discovery
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires mDNS multicast on loopback; may not be available in all CI environments"]
fn mdns_loopback_peer_discovery() {
    use kotton_net::MdnsDiscovery;

    let did_a = "did:key:z6MkTestNodeA".to_string();
    let did_b = "did:key:z6MkTestNodeB".to_string();

    let mut meta_a = HashMap::new();
    meta_a.insert("did".to_string(), did_a.clone());
    let mut meta_b = HashMap::new();
    meta_b.insert("did".to_string(), did_b.clone());

    let _discovery_a = MdnsDiscovery::new("kotton-test-peer-a".to_string(), 51824, meta_a)
        .expect("create mDNS discovery A");
    let discovery_b = MdnsDiscovery::new("kotton-test-peer-b".to_string(), 51825, meta_b)
        .expect("create mDNS discovery B");

    // Allow time for mDNS advertisement to propagate on the local network.
    std::thread::sleep(std::time::Duration::from_secs(3));

    let peers = discovery_b.discover_peers().expect("discover peers");
    let found = peers
        .iter()
        .any(|p| p.metadata.get("did").map(|d| d == &did_a).unwrap_or(false));
    assert!(found, "peer A should be discoverable via mDNS on loopback");
}

// ---------------------------------------------------------------------------
// Task 11 — WASM network capability: defaults to false when not declared
// ---------------------------------------------------------------------------

const MANIFEST_NO_NETWORK_CAPS: &str = r#"
[app]
id = "test.kotton.app.no-net"
name = "No-network test app"
version = "0.1.0"

[[permissions]]
type = "storage:read"
path = "/test"
"#;

#[test]
fn wasm_network_cap_not_set_defaults_false() {
    let manifest = AppManifest::from_toml(MANIFEST_NO_NETWORK_CAPS).expect("manifest must parse");
    assert!(
        !manifest.call_initiate,
        "call_initiate must default to false when not declared in manifest"
    );
    assert!(
        !manifest.call_receive,
        "call_receive must default to false when not declared in manifest"
    );
}
