// SPDX-License-Identifier: AGPL-3.0-or-later
//! The accept loop for a door's QUIC listener.
//!
//! `spawn_door_accept_loop` serves a [`QuicDoorListener`], where the handshake has
//! already admitted each connection before it is handed here: every request on it is
//! served as the [`Peer`](kotton_peer::door::Peer) the handshake named, through the
//! [`PeerHandler`] its [`Serving`] names: the handler of the standing that answered it, at
//! a door built from the device's standings, or the one handler of a contact's door. A
//! connection the door refused never reaches this loop, and nothing here writes a line
//! naming the peer. The loop ends when its listener closes or its handle is aborted.

use crate::runtime::DeviceRuntime;
use kotton_net::transport::quic::QuicDoorListener;
use kotton_peer::PeerHandler;
use std::sync::Arc;

/// What serves a connection a door listener admitted.
#[derive(Clone)]
pub(crate) enum Serving {
    /// The handler of the standing that admitted it ([`kotton_peer::Reachability::handler_for`]):
    /// the peer listener. A connection whose standing is not the one registered now under its
    /// key, or has no handler, is let go.
    ByStanding,
    /// This one handler: a contact's door, a door of one standing that is not the device's.
    Handler(PeerHandler),
}

impl DeviceRuntime {
    /// Spawn the accept loop for a door listener: the peer listener, or a contact's door
    /// behind its front on the local network.
    ///
    /// Each admitted connection is served on its own task, request by request, as the
    /// peer the handshake named, until it closes or a request fails. The loop ends when
    /// the listener closes or the returned handle is aborted.
    pub(crate) fn spawn_door_accept_loop(
        self: &Arc<Self>,
        listener: Arc<QuicDoorListener>,
        serving: Serving,
    ) -> tokio::task::JoinHandle<()> {
        let reachability = Arc::clone(&self.reachability);
        tokio::spawn(async move {
            tracing::info!("door accept loop started");
            while let Some(conn) = listener.accept().await {
                let handler = match &serving {
                    Serving::ByStanding => match reachability.handler_for(&conn.answered_under(), conn.answered_by()) {
                        Some(handler) => handler,
                        None => continue,
                    },
                    Serving::Handler(handler) => handler.clone(),
                };
                tokio::spawn(async move {
                    loop {
                        let h = handler.clone();
                        let peer = conn.peer().clone();
                        match conn
                            .serve_one_request(move |req| async move { h.serve(peer, req).await })
                            .await
                        {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(e) => {
                                tracing::debug!(error = %e, "door connection ended");
                                break;
                            }
                        }
                    }
                });
            }
            tracing::info!("door accept loop stopped");
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeConfig;
    use kotton_net::transport::{Door, HeldKeys};

    /// **A device holds one standing, under its key, from its start**: so the node's own reads
    /// (`node_set`, `node_admission`) answer that standing's set and admission, the ones its
    /// doors admit from, and not a set of their own.
    #[tokio::test]
    async fn a_device_holds_one_standing_under_its_key_from_its_start() {
        let temp = tempfile::tempdir().unwrap();
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let key = rt.machine_key().verifying_key().to_bytes();
        assert_eq!(rt.reachability.standing_keys(), vec![key]);
        let set = rt.reachability.set_of(&key).expect("the device's standing");
        assert!(Arc::ptr_eq(&set, &rt.node_set()), "the node's set is its standing's");
        let tip = kotton_crypto::kel_verify::build_inception(&ed25519_dalek::SigningKey::from_bytes(&[122; 32]), &[]);
        rt.node_admission().tips.write().unwrap().insert("an identity".into(), tip);
        let held = rt.reachability.admission_of(&key).expect("the device's standing");
        assert_eq!(held.tips.read().unwrap().len(), 1, "the node's admission is its standing's");
        assert!(!rt.node_is_served(), "served once a handler is given");
        rt.stand_node(kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ()));
        assert!(rt.node_is_served());
        assert_eq!(rt.reachability.standing_keys(), vec![key], "the node's standing, and no other");
        // The source the device's dialer asks answers the machine's key for any person named,
        // with no sealed copy.
        let source = crate::runtime::people::MachineKeyForEveryone::new(rt.machine_key().clone());
        for person in ["alice", "bob"] {
            let held = kotton_peer::DeviceKeys::device_key_of(&source, person).expect("a key for any person");
            assert_eq!(held.key.public_bytes(), key, "{person}");
            assert_eq!(held.ends, kotton_device_key::Ends::NoSealedCopy, "{person}");
        }
    }

    /// **Each connection is served by the handler of the standing that answered it, as the peer
    /// the handshake named**, through the accept loop that serves by standing: of two
    /// standings, each with a handler of its own, a request made under each key is answered by
    /// that key's handler, which is handed the dialer's key.
    #[tokio::test]
    async fn the_accept_loop_serves_each_connection_by_the_standing_that_answered() {
        use kotton_net::transport::{CircuitOffer, DialEnded};
        let temp = tempfile::tempdir().unwrap();
        let rt = Arc::new(
            DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap(),
        );
        let tagged = |tag: &'static str| {
            kotton_peer::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
                move |peer: kotton_peer::door::Peer, _| async move {
                    serde_json::json!([tag, peer.did().unwrap_or("no key")])
                },
                serde_json::Value::String,
            )
        };
        let device = rt.machine_key().clone();
        let other = ed25519_dalek::SigningKey::from_bytes(&[120; 32]);
        let dialer = ed25519_dalek::SigningKey::from_bytes(&[121; 32]);
        rt.reachability.stand_node(other.clone()).unwrap();
        for (key, tag) in [(&device, "device"), (&other, "other")] {
            let public = key.verifying_key().to_bytes();
            assert!(rt.reachability.serve_standing(&public, tagged(tag)));
            rt.reachability
                .set_of(&public)
                .unwrap()
                .write()
                .unwrap()
                .insert(kotton_crypto::ed25519::VerifyingKey::from_bytes(&dialer.verifying_key().to_bytes()).unwrap());
        }
        let listener = Arc::new(rt.reachability.bind_peer_listener(0).await.unwrap());
        let at = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listener.local_addr().port());
        let accept = rt.spawn_door_accept_loop(Arc::clone(&listener), Serving::ByStanding);
        let named = kotton_crypto::DidKeyMethod::from_public_key_bytes(&dialer.verifying_key().to_bytes())
            .unwrap()
            .to_string();
        for (key, tag) in [(&other, "other"), (&device, "device"), (&other, "other")] {
            let responder = key.verifying_key().to_bytes();
            let conn = kotton_net::transport::quic::connection::dial(
                at,
                &dialer,
                &responder,
                &CircuitOffer::default(),
                None,
                std::time::Duration::from_secs(5),
            )
            .await
            .map_err(DialEnded::into_error)
            .expect("admitted under its standing");
            let answer = conn.request(b"null").await.expect("an answer");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&answer).unwrap(),
                serde_json::json!([tag, named]),
                "served by {tag}'s handler, as the peer the handshake named"
            );
        }
        listener.close();
        accept.abort();
    }

    /// The loop's lifetime is its listener's and its handle's, not the runtime's:
    /// on a runtime nobody started, a closed listener ends it.
    #[tokio::test]
    async fn an_accept_loop_ends_when_its_listener_closes() {
        let temp = tempfile::tempdir().unwrap();
        let rt = Arc::new(
            DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap(),
        );
        let door = Door::one(&ed25519_dalek::SigningKey::from_bytes(&[1; 32]), Arc::new(HeldKeys::only(Default::default())));
        let listener = Arc::new(QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), kotton_net::transport::quic::connection::fixed(door)).unwrap());
        listener.close();
        let handler: PeerHandler = kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ());
        let accept = rt.spawn_door_accept_loop(listener, Serving::Handler(handler));
        tokio::time::timeout(std::time::Duration::from_secs(2), accept)
            .await
            .expect("the loop kept waiting on a closed listener")
            .unwrap();
    }
}
