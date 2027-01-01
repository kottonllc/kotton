// SPDX-License-Identifier: AGPL-3.0-or-later
//! Asking the network this device is on where one of its person's hosts is (kotton-protocol's *A
//! device asks the network it is on where its host is*).
//!
//! An ask is one [`Beacon`], in the form an open door is announced in, and a socket
//! that hears what answers it and nothing else
//! ([`KnockFront`](kotton_net::transport::quic::knocked::KnockFront)). Its name is made from this
//! device's key for the person and the host's ([`FindKey`]), so that host alone can tell it from
//! noise. The host answers by calling, and what it says is where it listens. Both end as the future
//! that holds them does. When to ask, and on which network, is the caller's.

use std::future::Future;
use std::net::SocketAddr;

use anyhow::Context as _;
use kotton_crypto::{epoch_at, FindKey};
use kotton_net::transport::quic::knocked::KnockFront;
use kotton_net::transport::quic::OnLink;
use kotton_peer::home_network::is_at_home;
use kotton_peer::local_network::Beacon;

use crate::runtime::DeviceRuntime;

impl DeviceRuntime {
    /// Ask the network of `on` where `user_id`'s host whose key is `host` is, until it answers with
    /// an address on that link or `ended` comes, which answers none. An error is an ask that was
    /// not made: among them, that of a person who is locked.
    pub async fn ask_for_a_host(
        &self,
        user_id: &str,
        host: &[u8; 32],
        on: OnLink,
        ended: impl Future<Output = ()>,
    ) -> anyhow::Result<Option<SocketAddr>> {
        let front = KnockFront::bind((on.ip(), 0).into())?;
        let (at, hour) = (front.local_addr(), epoch_at(kotton_peer::rendezvous::unix_now()));
        let (name, mut answers) = {
            let key = self.live_key_of(user_id).context("this person is locked")?;
            let find = FindKey::of_device(key.signing_key(), host).context("the host's key makes no ask")?;
            let ask = find.ask(rand::random(), hour, at);
            (hex::encode(ask.name), front.hear_answers(ask.front, key.signing_key(), Some(*host))?)
        };
        let _beacon = self.local_network().announce(Beacon { name, addr: at })?;
        let answered = async {
            loop {
                match answers.next().await {
                    Some(answer) if is_at_home(on, answer.at.ip()) => return Some(answer.at),
                    Some(_) => {}
                    None => return None,
                }
            }
        };
        tokio::select! {
            answered = answered => Ok(answered),
            () = ended => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::DeviceUsers as _;
    use kotton_net::transport::quic::answered::answer_ask;
    use kotton_net::transport::quic::introduced::IntroducedPeer;
    use kotton_peer::local_network::{beacon_nonce, LocalNetwork as _, Room};
    use std::sync::Arc;

    /// **An answer off the device's link changes nothing**: under the host's own key it is read and
    /// the ask stays up, until one that is on the link, which is what the ask comes to. Nor does one
    /// under another key. No ask is made for a person who is not here.
    #[tokio::test]
    async fn an_answer_off_the_devices_link_changes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), Default::default(), secrets).await.unwrap();
        let room = Room::new();
        rt.use_local_network(Arc::new(room.clone()));
        rt.create_user("alice", "a passphrase of hers").await.unwrap();
        let device = *rt.device_public_key("alice").expect("alice is unlocked").as_bytes();
        let host = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let on: OnLink = "127.0.0.1/8".parse().unwrap();
        let mut heard = room.hear(on);

        let key = host.verifying_key().to_bytes();
        let answers = async {
            let beacon = heard.next().await.unwrap();
            let hour = epoch_at(kotton_peer::rendezvous::unix_now());
            let find = FindKey::of_device(&host, &device).unwrap();
            let token = find.answers(&beacon_nonce(&beacon).unwrap(), hour, beacon.addr).expect("it asks for this host");
            let says = |at: &str| {
                let ask = IntroducedPeer { addr: beacon.addr, token };
                answer_ask(&host, &device, on.ip().into(), ask, at.parse().unwrap())
            };
            let other = ed25519_dalek::SigningKey::from_bytes(&[32; 32]);
            let ask = IntroducedPeer { addr: beacon.addr, token };
            answer_ask(&other, &device, on.ip().into(), ask, "127.0.0.3:7710".parse().unwrap()).await.unwrap();
            assert_eq!(room.heard().len(), 1, "an answer under another key was taken");
            for off in ["192.168.4.7:7710", "203.0.113.9:7710"] {
                says(off).await.unwrap();
                assert_eq!(room.heard().len(), 1, "{off} was taken");
            }
            says("127.0.0.2:7710").await
        };
        let (found, _) = tokio::join!(rt.ask_for_a_host("alice", &key, on, std::future::pending()), answers);
        assert_eq!(found.unwrap(), Some("127.0.0.2:7710".parse().unwrap()));
        assert!(room.heard().is_empty());

        assert!(rt.ask_for_a_host("bob", &key, on, std::future::pending()).await.is_err());
        assert!(room.heard().is_empty());
    }
}
