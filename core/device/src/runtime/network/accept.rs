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
    /// The handler of the standing that answered it ([`kotton_peer::Reachability::handler_for`]):
    /// the peer listener and the door for this person's own devices. A connection under a
    /// standing that has no handler now is let go.
    ByStanding,
    /// This one handler: a contact's door, a door of one standing that is not the device's.
    Handler(PeerHandler),
}

impl DeviceRuntime {
    /// Spawn the accept loop for a door listener: the peer listener, the door for a
    /// person's own devices on the local network, or a contact's door behind its front.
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
                    Serving::ByStanding => match reachability.handler_for(&conn.answered_under()) {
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

    /// **A device holds one standing, under its key, from its start**: so the reads that
    /// answer for the one standing (`paired_keys`, `admission`) never meet none or more than
    /// one on a device's path, and the set they hand out is that standing's.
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
        let key = rt.device_signing_key().verifying_key().to_bytes();
        assert_eq!(rt.reachability.standing_keys(), vec![key]);
        let set = rt.reachability.set_of(&key).expect("the device's standing");
        assert!(Arc::ptr_eq(&set, &rt.paired_keys()), "the one standing's set is the one handed out");
        assert!(rt.reachability.handler_for(&key).is_none(), "served once a handler is given");
        rt.serve_standing(kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ()));
        assert!(rt.reachability.handler_for(&key).is_some());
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
