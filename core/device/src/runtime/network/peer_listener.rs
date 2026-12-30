// SPDX-License-Identifier: AGPL-3.0-or-later
//! Starting the peer listener — the device's half of being reachable.
//!
//! The reachability assembly itself lives in
//! [`kotton_peer::Reachability`](kotton_peer::reachability::Reachability): it
//! binds the QUIC socket and holds the relay reservation. What is left here is the device's part — driving the
//! accept loop and owning its task handle, because that loop ends when the
//! device shuts down.

use crate::config::NatNetworkConfig;
use crate::runtime::network::accept::Serving;
use crate::runtime::DeviceRuntime;
use anyhow::Result;
use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use kotton_crypto::ed25519::VerifyingKey;

impl DeviceRuntime {
    /// Bind the QUIC peer listener on `port` and start its accept loop. Each connection
    /// runs the handshake on its one stream, under the device's standing, before it is
    /// served by the handler of the standing that answered it
    /// ([`stand_node`](Self::stand_node) gives the node's).
    ///
    /// `port` is the UDP port to bind on. The address is the configuration's `peer_listen_on`
    /// where it names one, and otherwise comes from [`kotton_peer::scope`]: all interfaces
    /// normally, loopback when the run declared itself same-machine.
    ///
    /// Who is admitted comes from [`node_set`](Self::node_set), which the
    /// daemon seeds and keeps current, and [`node_admission`](Self::node_admission).
    pub async fn start_peer_listener(self: &Arc<Self>, port: u16) -> Result<()> {
        let listener = match self.config.peer_listen_on {
            Some(on) => self.reachability.bind_peer_listener_on(on, port).await?,
            None => self.reachability.bind_peer_listener(port).await?,
        };

        let handle = self.spawn_door_accept_loop(Arc::new(listener), Serving::ByStanding);
        self.accept_tasks.lock().await.push(handle);

        Ok(())
    }

    /// Hold this node's relay reservations and serve what arrives on them — the
    /// inbound path for when no direct path answers, and the only one
    /// for a node that binds no port at all.
    ///
    /// **Separate from [`Self::start_peer_listener`], and that is the point.**
    /// It used to be the last line of that function, so a node with no
    /// `peer_listen_port` held no reservations — which is exactly backwards: a
    /// machine that cannot be dialled is the one the relay exists for. A laptop
    /// behind NAT would have been unreachable by the path built for it, and a
    /// contact's message would have had no mailbox to arrive at.
    ///
    /// Started unconditionally: it idles until a relay is configured, which is
    /// what lets a device boot relay-less and become reachable from a
    /// `relay set` without a restart. What arrives is served by the handler of the
    /// device's standing ([`stand_node`](Self::stand_node)).
    pub fn start_relay_reservations(self: &Arc<Self>) {
        self.reachability.spawn_relay_listener();
    }

    /// Where this device's peer listener bound, once it has — the address a
    /// peer must dial to reach this node's protocol.
    ///
    /// Read back off the socket
    /// ([`Reachability::peer_listen_addr`](kotton_peer::Reachability::peer_listen_addr)),
    /// never from the config that asked for it: a node whose listener was started
    /// by an explicit call has no configured port, and a bind on port 0 has none
    /// to have. A pairing ceremony announces this so the other side records where
    /// to dial rather than the bootstrap socket the ceremony ran over.
    pub fn peer_listen_addr(&self) -> Option<std::net::SocketAddr> {
        self.reachability.peer_listen_addr()
    }

    /// What a ceremony that observes no address should announce for this
    /// node's peer listener: the host's configured public address
    /// ([`RuntimeConfig::public_ip`](crate::config::RuntimeConfig::public_ip))
    /// with the port the listener actually bound, or the bound address itself
    /// when the host has none. A ceremony over QUIC does not need this — the
    /// other side completes an announced port with the address it reached this
    /// node on, which is known to work — but a ceremony met at a relay observes
    /// nothing, and a vault at a public address would otherwise be recorded
    /// with no address at all and reached only through the relay.
    pub fn announced_peer_addr(&self) -> Option<std::net::SocketAddr> {
        let bound = self.reachability.peer_listen_addr()?;
        Some(match self.config.public_ip {
            Some(ip) => std::net::SocketAddr::new(ip, bound.port()),
            None => bound,
        })
    }

    /// The live set of the node's own standing, under its operational key: the paired device
    /// keys, for the daemon to seed from its records and keep current as devices are paired and
    /// revoked.
    ///
    /// The same set the peer listener's door and each reservation's door admit from under that
    /// standing ([`Reachability::set_of`](kotton_peer::Reachability::set_of)). The node stands
    /// from its start until it is told it holds people
    /// ([`Reachability::holds_people`](kotton_peer::Reachability::holds_people)), which withdraws
    /// it; where it does not stand, this is a set of its own, shared with no standing, which
    /// admits nobody.
    pub fn node_set(&self) -> Arc<RwLock<HashSet<VerifyingKey>>> {
        self.reachability.set_of(&self.machine_key.verifying_key().to_bytes()).unwrap_or_default()
    }

    /// The live admission of the node's own standing: identity tips, committed recovery
    /// authorities, and handshake verdicts awaiting persistence
    /// ([`Reachability::admission_of`](kotton_peer::Reachability::admission_of)). Cloning
    /// shares. As [`node_set`](Self::node_set), an admission of its own were the node ever not
    /// to stand.
    pub fn node_admission(&self) -> kotton_net::transport::Admission {
        self.reachability.admission_of(&self.machine_key.verifying_key().to_bytes()).unwrap_or_default()
    }

    /// The live set of `user_id`'s standing, for the daemon to seed from that person's records
    /// and keep current. At a node told it holds people
    /// ([`Reachability::holds_people`](kotton_peer::Reachability::holds_people)), the set of their
    /// standing, registered or served, and `None` where they do not stand; at a node not told, the
    /// node's own ([`node_set`](Self::node_set)), whoever is named.
    pub fn set_for(&self, user_id: &str) -> Option<Arc<RwLock<HashSet<VerifyingKey>>>> {
        if self.reachability.is_told_it_holds_people() {
            self.reachability.set_of_person(user_id)
        } else {
            Some(self.node_set())
        }
    }

    /// The live admission of `user_id`'s standing, as [`set_for`](Self::set_for) answers their
    /// set: theirs at a node told it holds people, `None` where they do not stand there, and the
    /// node's own ([`node_admission`](Self::node_admission)) at a node not told. Cloning shares.
    pub fn admission_for(&self, user_id: &str) -> Option<kotton_net::transport::Admission> {
        if self.reachability.is_told_it_holds_people() {
            self.reachability.admission_of_person(user_id)
        } else {
            Some(self.node_admission())
        }
    }

    /// The live admission of the pool `user_id` names: [`admission_for`](Self::admission_for)
    /// the person named, and for a request to the node as a whole (`None`) the node's own at
    /// a node not told it holds people and none at one told.
    pub fn admission_of_pool(&self, user_id: Option<&str>) -> Option<kotton_net::transport::Admission> {
        match user_id {
            Some(user_id) => self.admission_for(user_id),
            None if self.reachability.is_told_it_holds_people() => None,
            None => Some(self.node_admission()),
        }
    }

    /// Live-apply a reachability config change (e.g. a runtime `relay set`) — no
    /// restart. See [`Reachability::reconfigure`](kotton_peer::Reachability::reconfigure).
    ///
    /// The relays a person can be reached at are part of what changed, so each
    /// person's reach note is due too ([`Self::reach_changed`]).
    pub async fn reconfigure_network(&self, nat: NatNetworkConfig) -> Result<()> {
        let applied = self.reachability.reconfigure(nat).await;
        self.reach_changed.notify_one();
        applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_peer::reachability::Whom;

    fn key(n: u8) -> VerifyingKey {
        VerifyingKey::from_bytes(&ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()).unwrap()
    }

    fn handler() -> kotton_peer::PeerHandler {
        kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ())
    }

    async fn runtime(temp: &tempfile::TempDir) -> DeviceRuntime {
        DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap()
    }

    /// **A person's set is their standing's, and nobody else's.** At a runtime told it holds
    /// people, where alice stands served and bob registered and not served: a key put in alice's
    /// set is in neither bob's nor the node's; bob's set and admission are his standing's; carol,
    /// who does not stand, has none, and is lent no introducer. At a runtime not told, each read
    /// answers the node's, whoever is named.
    #[tokio::test]
    async fn a_persons_set_is_their_standings_and_nobody_elses() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.reachability.holds_people();
        assert!(rt.person_stands_under_a_new_key("alice", None, handler()).await.unwrap());
        kotton_identity::provisioning::hold_device_key_for_cases(&rt, "bob", &kotton_identity::provisioning::make_device_key()).unwrap();
        assert!(rt.person_registers("bob").unwrap());

        let alices = rt.set_for("alice").expect("alice stands");
        alices.write().unwrap().insert(key(1));
        assert!(Arc::ptr_eq(&alices, &rt.reachability.set_of_person("alice").unwrap()), "alice's standing's set");
        let bobs = rt.set_for("bob").expect("bob is registered");
        assert!(Arc::ptr_eq(&bobs, &rt.reachability.set_of_person("bob").unwrap()), "bob's standing's set");
        assert!(!bobs.read().unwrap().contains(&key(1)), "alice's key is in bob's set");
        assert!(!rt.node_set().read().unwrap().contains(&key(1)), "alice's key is in the node's set");
        assert!(rt.set_for("carol").is_none(), "carol does not stand");

        rt.admission_for("alice").unwrap().tips.write().unwrap().insert("alice's".into(), kotton_crypto::kel_verify::build_inception(&ed25519_dalek::SigningKey::from_bytes(&[2; 32]), &[]));
        assert_eq!(rt.reachability.admission_of_person("alice").unwrap().tips.read().unwrap().len(), 1, "alice's standing's admission");
        assert!(rt.admission_for("bob").unwrap().tips.read().unwrap().is_empty(), "alice's admission is bob's");
        assert!(rt.node_admission().tips.read().unwrap().is_empty(), "alice's admission is the node's");
        assert!(rt.admission_for("carol").is_none(), "carol does not stand");

        assert_eq!(rt.introducer_for("alice").map(|i| i.whom().clone()), Some(Whom::Person("alice".into())));
        assert_eq!(rt.introducer_for("bob").map(|i| i.whom().clone()), Some(Whom::Person("bob".into())));
        assert!(rt.introducer_for("carol").is_none(), "carol does not stand");

        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        let node = rt.introducer().whom().clone();
        assert!(matches!(node, Whom::Node(_)), "the node's introducer");
        for person in ["alice", "carol"] {
            assert!(Arc::ptr_eq(&rt.set_for(person).unwrap(), &rt.node_set()), "{person}: the node's set");
            rt.admission_for(person).unwrap().tips.write().unwrap().insert(person.into(), kotton_crypto::kel_verify::build_inception(&ed25519_dalek::SigningKey::from_bytes(&[3; 32]), &[]));
            assert!(rt.node_admission().tips.read().unwrap().contains_key(person), "{person}: the node's admission");
            assert_eq!(rt.introducer_for(person).map(|i| i.whom().clone()), Some(node.clone()), "{person}: the node's introducer");
        }
    }
}
