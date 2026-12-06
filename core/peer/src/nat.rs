// SPDX-License-Identifier: AGPL-3.0-or-later
//! The direct rung of a dial to a paired node: QUIC to the address this device already holds
//! for it.
//!
//! # Where this sits
//!
//! [`direct_dial`]'s caller is `crate::dialer`. It tries the address held for the node, where
//! one is held; where that fails, or none is held, the dialer opens a circuit through the relay
//! the node stands at, and inside it the two may be introduced on a local network
//! (`crate::introduction`).
//!
//! # What crosses
//!
//! The dial carries the one handshake on one QUIC stream, under TLS that carries no identity
//! (`kotton_net::transport::quic::connection::dial`): the same handshake, the same ask and the
//! same offer as a circuit's. Where no second message opened under the key held for the node,
//! the rung failed (nothing there, or another machine at that address) and the dial goes on to
//! the circuit. Where it opened, the node is there, and what follows is its answer: an ask that
//! is not satisfied, or a close, ends the dial ([`DirectDial::Answered`]) and the circuit is
//! not tried, since the same door would answer the same.
//!
//! A relay keeps no address for a label and answers none (the decision kotton-protocol records as
//! *a relay keeps no address for a label and answers none; the addresses of a direct path cross
//! inside the circuit the two ends already have*). So there is no rung that publishes an address
//! or looks one up, and none that punches a hole or allocates a TURN relay between two networks
//! by an address so exchanged: a direct path across networks is made through the circuit, and is
//! not built here.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use kotton_net::transport::quic::connection::{self as quic, QuicChannel};
use kotton_net::transport::{CircuitOffer, DialEnded};
use kotton_sys::net::TransportError;
use kotton_diag::{Event, EventBus, EventCategory, EventLevel};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, info};

// ── Config ────────────────────────────────────────────────────────────────────

/// A dial's parameters, derived from the device's persisted ones.
#[derive(Debug, Clone)]
pub struct NatConfig {
    /// The relay this device stands at, by the address it dials: where a dial goes through a
    /// circuit when the node named none.
    pub relay_url: String,

    /// Deadline for the direct QUIC connect.
    pub direct_timeout: Duration,

    /// QUIC keep-alive ping interval for peer connections (seconds).
    ///
    /// Sent periodically to keep NAT bindings open.  0 disables keepalive.
    /// Loaded from `RuntimeConfig::nat.keepalive_interval_secs`.
    pub keepalive_interval_secs: u64,
}

impl NatConfig {
    /// The keep-alive every QUIC path a dial opens carries — direct, and introduced inside a
    /// circuit, alike — or `None` when `keepalive_interval_secs` is 0.
    ///
    /// **One answer for every rung.** A path built with none — a direct
    /// connection, the one on a LAN and on loopback — would be closed by quinn's
    /// idle timeout (30 s) after any quiet half-minute. A remote holds its
    /// connection for the session, so that would be every remote left alone that
    /// long, and the next request on it would fail with `open_bi failed: timed
    /// out`.
    /// quinn restarts the idle clock on a packet *received*, never on one sent,
    /// so no check before a request can close that race; only traffic can.
    pub fn keepalive(&self) -> Option<Duration> {
        (self.keepalive_interval_secs > 0).then(|| Duration::from_secs(self.keepalive_interval_secs))
    }
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            relay_url: String::new(),
            direct_timeout: Duration::from_secs(2),
            keepalive_interval_secs: 20,
        }
    }
}

/// The persisted form of the same parameters.
///
/// [`NatConfig`] is what one dial attempt is handed; this is what a device
/// stores: the relay it stands at, the one it left, and the keep-alive. The
/// per-attempt timeouts are not persisted at all.
///
/// It is `peer`'s, not the runtime's config: "how do I reach my own devices"
/// is peer authority, and the configuration of it is not a different
/// question from the code that acts on it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatNetworkConfig {
    /// The relay this device stands at, by the address it keeps for it: where its stands there
    /// begin, and, where its key on record is a key, where its opens through it are made until
    /// the stands move to another address of its list. Empty where there is none.
    #[serde(default)]
    pub relay_url: String,

    /// The relay this device held reservations at before the current one, kept
    /// for a forwarding window after a change so a peer that still names it
    /// lands and learns the new one. Empty when there is none.
    #[serde(default)]
    pub relay_url_previous: String,

    /// Unix time the forwarding window closes; the previous relay is ignored
    /// after it.
    #[serde(default)]
    pub relay_url_previous_until: i64,

    /// The key the relay at `relay_url` proved when this device learned it, hex
    /// ([`crate::relay_key::prove_relay`]). `None` when it showed none — a relay
    /// that keeps no key, or did not answer when it was named. The key is what
    /// the relay is; the URL is where it was last found.
    #[serde(default)]
    pub relay_key: Option<String>,

    /// The key of `relay_url_previous`, moved beside it when the device left it.
    #[serde(default)]
    pub relay_key_previous: Option<String>,

    /// The relay's list of addresses as the code that stood this device there wrote it,
    /// hexadecimal (kotton-protocol, "An address says its kind, and a key may have more than one");
    /// empty where the relay was named by a URL a person typed, whose one address is its list
    /// ([`NatNetworkConfig::relay_list`]). `relay_url` is the address of it this device keeps:
    /// its stands begin there. Where a stand finds no channel there under the relay's key, the
    /// device tries the list's other addresses, and the one its stands go to then is held in
    /// memory and written nowhere. An open through the relay, at any address of its list where
    /// the relay's key is on record, is made where the stands are, in a channel held to that key;
    /// where the key on record is no key, no open is made through it
    /// ([`crate::Reachability::open_at`]). `status`, a paired node's row and the answer to
    /// where this device stands give the address kept.
    #[serde(default)]
    pub relay_addresses: String,

    /// The list of `relay_url_previous`, moved beside it when the device left it.
    #[serde(default)]
    pub relay_addresses_previous: String,

    /// QUIC keep-alive ping interval in seconds.
    /// 0 means disabled (use the transport default).
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_interval_secs: u64,
}

const fn default_keepalive_secs() -> u64 {
    20
}

impl Default for NatNetworkConfig {
    fn default() -> Self {
        Self {
            relay_url: String::new(),
            relay_url_previous: String::new(),
            relay_url_previous_until: 0,
            relay_key: None,
            relay_key_previous: None,
            relay_addresses: String::new(),
            relay_addresses_previous: String::new(),
            keepalive_interval_secs: default_keepalive_secs(),
        }
    }
}

impl NatNetworkConfig {
    /// The relay still worth holding reservations at besides the current one:
    /// the previous relay, while its forwarding window is open and it differs
    /// from the current. A relay change is a forwarding address,
    /// not a disappearance.
    pub fn forwarding_relay(&self, now: i64) -> Option<&str> {
        if self.relay_url_previous.is_empty()
            || kotton_schemas::membership::same_relay_address(&self.relay_url_previous, &self.relay_url)
            || now >= self.relay_url_previous_until
        {
            return None;
        }
        Some(self.relay_url_previous.as_str())
    }

    /// The list of addresses of the relay this device stands at, as written: the one its code
    /// gave, or, for a relay named by a URL a person typed, the list of that one address.
    /// `None` where there is no relay, or the URL is no relay's address.
    pub fn relay_list(&self) -> Option<kotton_schemas::address::AddressList> {
        list_of(&self.relay_addresses, &self.relay_url)
    }

    /// [`NatNetworkConfig::relay_list`] for the relay being left, while
    /// [`NatNetworkConfig::forwarding_relay`] names it.
    pub fn previous_relay_list(&self, now: i64) -> Option<kotton_schemas::address::AddressList> {
        self.forwarding_relay(now)?;
        list_of(&self.relay_addresses_previous, &self.relay_url_previous)
    }
}

fn list_of(written: &str, url: &str) -> Option<kotton_schemas::address::AddressList> {
    use kotton_schemas::address::AddressList;
    if url.trim().is_empty() {
        return None;
    }
    match written.trim() {
        "" => AddressList::of_relay_url(url).ok(),
        hex => AddressList::from_hex(hex),
    }
}

impl From<&NatNetworkConfig> for NatConfig {
    /// Per-attempt parameters from the persisted ones, and [`NatConfig::default`]'s timeouts
    /// for the fields a device does not persist.
    fn from(nat: &NatNetworkConfig) -> Self {
        let defaults = Self::default();
        Self {
            relay_url: nat.relay_url.clone(),
            keepalive_interval_secs: nat.keepalive_interval_secs,
            ..defaults
        }
    }
}

// ── Error ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum NatError {
    /// No address is held for the node, or the one held did not answer.
    #[error("no direct path to the peer")]
    AllPathsFailed,
}

// ── Result ────────────────────────────────────────────────────────────────────

/// Outcome of a [`direct_dial`] attempt.
#[derive(Debug)]
pub enum DirectDial {
    /// The direct QUIC path succeeded (a local network, or an open firewall), and the node
    /// admitted this dial.
    Direct(Box<QuicChannel>),

    /// The node answered at the address held, under the key held for it, and did not admit
    /// this dial: [`TransportError::NotAdmitted`] where it asked and nothing was offered. The
    /// circuit is not tried.
    Answered(TransportError),

    /// No direct path: the dialer goes through the relay's circuit.
    Failed(NatError),
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Attempt a direct QUIC connection to `peer_pubkey` at the address held for it.
///
/// * `device_signing_key` — local Ed25519 signing key, whose Montgomery form is the dial's
///   static in the handshake.
/// * `offer` — what the dial offers if the node asks for its events.
/// * `peer_pubkey` — remote device's 32-byte Ed25519 public key.
/// * `direct_addr` — peer's last-known IP:port; `None` is no direct path.
/// * `config` — the dial's parameters.
/// * `event_bus` — optional structured event sink.
pub async fn direct_dial(
    device_signing_key: &ed25519_dalek::SigningKey,
    offer: &CircuitOffer,
    peer_pubkey: [u8; 32],
    direct_addr: Option<SocketAddr>,
    config: &NatConfig,
    event_bus: Option<Arc<EventBus>>,
) -> DirectDial {
    let emit = |level: EventLevel, msg: String| {
        if let Some(eb) = &event_bus {
            let _ = eb.publish(Event::new(EventCategory::Network, level, msg));
        }
    };

    // The direct QUIC path, to the address held.
    if let Some(addr) = direct_addr {
        debug!(peer = %addr, "NAT: trying direct QUIC");
        match try_direct_quic(device_signing_key, offer, peer_pubkey, addr, config).await {
            Ok(conn) => {
                info!(peer = %addr, "NAT: direct path succeeded");
                emit(EventLevel::Info, format!("Direct QUIC to {addr}"));
                return DirectDial::Direct(Box::new(conn));
            }
            Err(DialEnded::Answered(e)) => return DirectDial::Answered(e),
            Err(DialEnded::Unanswered(e)) => debug!(peer = %addr, err = %e, "NAT: direct failed"),
        }
    }

    emit(EventLevel::Info, "No direct path; the dial goes through the relay's circuit".into());
    DirectDial::Failed(NatError::AllPathsFailed)
}

// ── Private helpers ───────────────────────────────────────────────────────────

async fn try_direct_quic(
    device_signing_key: &ed25519_dalek::SigningKey,
    offer: &CircuitOffer,
    peer_pubkey: [u8; 32],
    peer_addr: SocketAddr,
    config: &NatConfig,
) -> Result<QuicChannel, DialEnded> {
    quic::dial(
        peer_addr,
        device_signing_key,
        &peer_pubkey,
        offer,
        config.keepalive(),
        config.direct_timeout,
    )
    .await
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_config_defaults_are_sensible() {
        let cfg = NatConfig::default();
        // The relay has no safe default: it is configured.
        assert!(cfg.relay_url.is_empty());
        assert!(cfg.direct_timeout <= Duration::from_secs(2));
    }

    #[test]
    fn nat_result_debug() {
        let err = DirectDial::Failed(NatError::AllPathsFailed);
        assert!(format!("{:?}", err).contains("AllPathsFailed"));
    }

    /// A peer listener on loopback under `server`'s key admitting `client`'s, answering every
    /// request with its own bytes, its connections timed out after `idle` with nothing
    /// received.
    pub(crate) fn echo_listener(
        server: &ed25519_dalek::SigningKey,
        client: &ed25519_dalek::SigningKey,
        idle: Duration,
    ) -> SocketAddr {
        listener_answering_late(server, client, idle, Duration::ZERO)
    }

    /// [`echo_listener`], answering the request `slow` only after `late`.
    fn listener_answering_late(
        server: &ed25519_dalek::SigningKey,
        client: &ed25519_dalek::SigningKey,
        idle: Duration,
        late: Duration,
    ) -> SocketAddr {
        use kotton_net::transport::quic::beneath;
        use kotton_net::transport::{Door, HeldKeys};
        let mut transport = beneath::listener_transport();
        transport.max_idle_timeout(Some(idle.try_into().unwrap()));
        let config = beneath::listener_config_with(beneath::listener_tls().unwrap(), transport).unwrap();
        let admitted = kotton_crypto::ed25519::VerifyingKey::from_bytes(&client.verifying_key().to_bytes()).unwrap();
        let door = Door::new(
            std::slice::from_ref(server),
            Arc::new(HeldKeys::only(Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([admitted]))))),
        )
        .unwrap();
        let listener = quic::QuicDoorListener::bind_with(config, "127.0.0.1:0".parse().unwrap(), door).unwrap();
        let addr = listener.local_addr();
        tokio::spawn(async move {
            while let Some(conn) = listener.accept().await {
                tokio::spawn(async move {
                    let answer = |req: Vec<u8>| async move {
                        if req == b"slow" {
                            tokio::time::sleep(late).await;
                        }
                        req
                    };
                    while let Ok(true) = conn.serve_one_request(answer).await {}
                });
            }
        });
        addr
    }

    /// The direct rung carries the configured keep-alive, so a connection a
    /// remote holds outlives a quiet spell longer than the idle timeout. Red
    /// while `try_direct_quic` built its client with no keep-alive — the
    /// landlord-drop tests' `open_bi failed: timed out`.
    #[tokio::test]
    async fn a_direct_connection_outlives_a_quiet_spell_longer_than_its_idle_timeout() {
        use crate::channel::PeerChannel;
        let (server, client) = (ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]), ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]));
        let idle = Duration::from_millis(2500);
        let addr = echo_listener(&server, &client, idle);
        let config = NatConfig {
            keepalive_interval_secs: 1,
            ..NatConfig::default()
        };
        let conn = try_direct_quic(&client, &CircuitOffer::default(), server.verifying_key().to_bytes(), addr, &config)
            .await
            .expect("a direct dial on loopback");

        tokio::time::sleep(idle + Duration::from_millis(1500)).await;

        assert!(!conn.is_closed(), "kept alive: {:?}", conn.connection().close_reason());
        let link = crate::DirectChannel::new(conn);
        assert_eq!(link.request(b"still here").await.unwrap(), b"still here");
    }

    /// Over the direct rung, through the keeper: a request given up on before its answer is
    /// read ends its link, and the keeper's next request is answered over a new dial with its
    /// own answer. The request given up on is not sent again.
    #[tokio::test]
    async fn after_a_request_given_up_on_the_keeper_dials_again_and_is_answered_its_own_answer() {
        use crate::channel::{PeerChannel, Redial, RedialingChannel};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (server, client) = (ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]), ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]));
        let addr = listener_answering_late(&server, &client, Duration::from_secs(10), Duration::from_millis(300));
        let to = server.verifying_key().to_bytes();
        let config = NatConfig::default();
        let first = try_direct_quic(&client, &CircuitOffer::default(), to, addr, &config)
            .await
            .expect("a direct dial on loopback");
        let first_conn = first.connection().clone();
        let dials = Arc::new(AtomicUsize::new(0));
        let redial: Redial = {
            let (client, dials) = (client.clone(), Arc::clone(&dials));
            Box::new(move || {
                let (client, dials, config) = (client.clone(), Arc::clone(&dials), NatConfig::default());
                Box::pin(async move {
                    dials.fetch_add(1, Ordering::SeqCst);
                    let conn = try_direct_quic(&client, &CircuitOffer::default(), to, addr, &config)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                    Ok(Arc::new(crate::DirectChannel::new(conn)) as Arc<dyn PeerChannel>)
                })
            })
        };
        let link = RedialingChannel::new(Arc::new(crate::DirectChannel::new(first)), redial);

        let given_up = tokio::time::timeout(Duration::from_millis(50), link.request(b"slow")).await;
        assert!(given_up.is_err(), "the answer comes late: {given_up:?}");

        assert_eq!(link.request(b"next").await.unwrap(), b"next");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "one new dial, for the ended link");
        assert!(first_conn.close_reason().is_some(), "the ended link's connection is closed");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(link.request(b"after").await.unwrap(), b"after");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "the new link is kept");
    }

    #[test]
    fn a_keepalive_of_zero_is_none_and_any_other_is_that_many_seconds() {
        let off = NatConfig {
            keepalive_interval_secs: 0,
            ..NatConfig::default()
        };
        assert_eq!(off.keepalive(), None);
        assert_eq!(NatConfig::default().keepalive(), Some(Duration::from_secs(20)));
    }

    /// **The relay being left is held apart from the current one by the one comparison of a
    /// relay's address**: two spellings of one address are one relay, and no forwarding relay.
    #[test]
    fn a_relay_left_that_is_the_current_one_by_the_one_comparison_is_no_forwarding_relay() {
        let nat = |previous: &str| NatNetworkConfig {
            relay_url: "http://relay.example:80".into(),
            relay_url_previous: previous.into(),
            relay_url_previous_until: 100,
            ..Default::default()
        };
        assert_eq!(nat("http://Relay.Example/").forwarding_relay(0), None);
        assert_eq!(nat("http://relay.example").forwarding_relay(0), None);
        assert_eq!(nat("http://relay.other:80").forwarding_relay(0), Some("http://relay.other:80"));
        assert_eq!(nat("http://relay.other:80").forwarding_relay(100), None, "the window closed");
    }
}
