// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pair handles, against a real relay: a reservation labelled by a pair handle is stood at,
//! dialled and served as any reservation is, and the handshake inside is under the devices' keys.
//! A relay keeps no address for a label and answers none, so a handle is shown a relay only where
//! a door stands and a circuit is opened.
//!
//! Starts a `kotton-relay` of its own (`common::relay::spawn`, which asks `common::bins`
//! for the built binary and fails naming it when it is not). `KOTTON_RELAY_ADDR` names a
//! relay already running to use in its place (`just dev_services` provides one).

use ed25519_dalek::SigningKey;
use kotton_peer::rendezvous;

use crate::common::relay;

async fn relay_url() -> (relay::Relay, String) {
    let (relay, addr) = relay::spawn().await;
    (relay, format!("http://{addr}"))
}

/// Step 6's claim, measured the way step 3's was: a reservation labelled by a
/// pair handle is reserved, dialed, and served by the relay exactly as a durable
/// one — the reserve auth verifies against the handle's own key, the dial names
/// the handle, and the handshake inside is still under the devices' keys. No
/// relay change.
#[tokio::test]
async fn a_relayed_circuit_connects_under_pair_handles() {
    use kotton_net::transport::{CircuitOffer, Door, HeldKeys, RelayClient};
    use std::collections::HashSet;
    use std::sync::{Arc, RwLock};

    let (_relay, url) = relay_url().await;
    let (a, b) = (
        SigningKey::generate(&mut rand::rngs::OsRng),
        SigningKey::generate(&mut rand::rngs::OsRng),
    );
    let (a_pub, b_pub) = (a.verifying_key().to_bytes(), b.verifying_key().to_bytes());

    // A (target): hold a reservation under the handle only B derives, and serve
    // one echo request off it.
    let handle = rendezvous::reservation_handles(&a, &b_pub, rendezvous::unix_now())
        .into_iter()
        .next()
        .expect("a current-epoch reservation handle derives");
    let a_client = RelayClient::new(&url, handle.signing_key);
    let door = Door::new(
        std::slice::from_ref(&a),
        Arc::new(HeldKeys::only(Arc::new(RwLock::new(HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&b_pub).unwrap()]))))),
    )
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let reservation = tokio::spawn(async move {
        let _ = a_client.run_reservation(door, tx).await;
    });
    let server = tokio::spawn(async move {
        let conn = rx.recv().await.expect("an inbound circuit arrives");
        conn.serve_one_request(|req| async move {
            let mut resp = b"echo:".to_vec();
            resp.extend_from_slice(&req);
            resp
        })
        .await
        .expect("the inbound circuit serves a request");
    });

    // B (dialer): the policy's first attempt is (own handle) → (A's handle).
    // Retry briefly — the reservation above lands asynchronously.
    let attempt = rendezvous::circuit_attempts(&b, &a_pub, rendezvous::unix_now())
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let b_client = RelayClient::new(&url, attempt.auth_key);
    let mut conn = None;
    for _ in 0..20 {
        match b_client
            .dial(&attempt.target, &b, &a_pub, &CircuitOffer::default())
            .await
        {
            Ok(c) => {
                conn = Some(c);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
        }
    }
    let conn = conn.expect("a dial naming the pair handle reaches the reservation");

    let resp = conn.request(b"ping").await.expect("request over the circuit");
    assert_eq!(resp, b"echo:ping");

    server.await.expect("the serve side completed");
    reservation.abort();
}
