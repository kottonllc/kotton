// SPDX-License-Identifier: AGPL-3.0-or-later
//! The accept loop for a door's QUIC listener.
//!
//! `spawn_door_accept_loop` serves a [`QuicDoorListener`], where the handshake has
//! already admitted each connection before it is handed here: every request on it is
//! served as the [`Peer`](kotton_peer::door::Peer) the handshake named, through the
//! caller-supplied [`PeerHandler`]. A connection the door refused never reaches this
//! loop, and nothing here writes a line naming the peer. The loop ends when its
//! listener closes or its handle is aborted.

use crate::runtime::DeviceRuntime;
use kotton_net::transport::quic::QuicDoorListener;
use kotton_peer::PeerHandler;
use std::sync::Arc;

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
        handler: PeerHandler,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            tracing::info!("door accept loop started");
            while let Some(conn) = listener.accept().await {
                let handler = handler.clone();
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
        let door = Door::new(
            &[ed25519_dalek::SigningKey::from_bytes(&[1; 32])],
            Arc::new(HeldKeys::only(Default::default())),
        )
        .unwrap();
        let listener = Arc::new(QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), door).unwrap());
        listener.close();
        let handler: PeerHandler = kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ());
        let accept = rt.spawn_door_accept_loop(listener, handler);
        tokio::time::timeout(std::time::Duration::from_secs(2), accept)
            .await
            .expect("the loop kept waiting on a closed listener")
            .unwrap();
    }
}
