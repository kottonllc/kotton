// SPDX-License-Identifier: AGPL-3.0-or-later
//! Dialing a paired peer — the direct path to the address held, and the relayed fallback.
//!
//! Wires the direct rung ([`direct_dial`]) and the relay's circuit to
//! [`KottonPeerObjectStorage`] so that any caller can obtain a live
//! `ObjectStorage` backed by a paired peer.
//!
//! It bridges two tier-03 providers that may not depend on one another, from
//! inside `peer`, which has `kotton-net` as a real dependency.
//!
//! That matters beyond tidiness: as a method on `DeviceRuntime`, every caller
//! would name the machine, and so could not live in `peer` (`peer ->
//! kotton-runtime -> kotton-device -> kotton-peer` is a cycle). Naming what
//! dialing actually needs is what breaks that.
//!
//! # Layer split
//!
//! Resolving a `peer_did` to a [`PairedNode`] happens in the caller, which has
//! the database. This receives an already-resolved node.

use crate::nat::{direct_dial, DirectDial, NatConfig};
use kotton_wire::peer::PairedNode;
use kotton_wire::ipc::SealedVerb;
use kotton_wire::{UserRequest, UserResponse};
use kotton_net::transport::{CircuitOffer, DialEnded, MakesClaim, RelayClient, RelayedDial};
use crate::channel::PeerChannel;
use crate::KottonPeerObjectStorage;
use std::sync::Arc;

/// What a key is to a person, by that person's rows: whether an `offer` is
/// learned from the node holding it, or that the rows could not be read. The
/// question the dialling end asks, answered by the daemon that holds the rows
/// from the store it holds, which is never handed here: the dialler is handed
/// the question and nothing it is read from, as it is handed [`MakesClaim`]
/// and not the authority behind it.
///
/// The answer is the narrowest of the person's rows for the key, the rule the
/// listening end answers `NodeRelay` by ([`crate::relay_keys::offers_from`]
/// over [`crate::daemon::db::paired_posture_for_user`]), so both ends read one
/// answer for a key.
#[async_trait::async_trait]
pub trait WhatKeyIs: Send + Sync {
    /// What `key` is to `user`, by `user`'s rows alone.
    async fn to_person(&self, key: &[u8; 32], user: &str) -> RowsSay;
}

/// What a person's rows say of a key, as [`WhatKeyIs`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowsSay {
    /// An `offer` is learned from it: the narrowest row says `full`, or names
    /// no posture.
    Offer,
    /// No `offer` is learned from it: no row, or a narrowest row that is not
    /// `full`. Its relay, and a key handed with no `offer`, still are.
    NoOffer,
    /// The rows could not be read. Nothing is learned from the answer.
    Unreadable,
}

/// The key log a dial for a person offers a door that asks: answered by the device that holds
/// it, and read at the dial.
pub trait KeyLogOf: Send + Sync {
    /// `person`'s key log, oldest first; empty where the device holds none, or none that reads.
    fn key_log_of(&self, person: &str) -> Vec<kotton_wire::kel::KelEvent>;
}

/// A dial that ended with nothing having answered as the peer: not at an address held, and not
/// through a relay, where one is known to reach it through.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NotReached(String);

/// A dial the peer answered, under the key held for it, and did not admit. A door says no more
/// than that to a dial that offered it something: a refusal and an end of the connection after
/// the door had answered read as one.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct AnsweredNotAdmitted(String);

/// Open a live [`KottonPeerObjectStorage`] to a paired peer.
///
/// Steps performed:
/// 1. Build [`NatConfig`] from `rt.config.nat`.
/// 2. Run [`direct_dial`] — the handshake over direct QUIC to the address held, then over
///    the relay's circuit.
/// 3. Wrap the handshake's channel in a [`PeerChannel`].
/// 4. Wrap the channel in a [`KottonPeerObjectStorage`] targeting `user_id`'s
///    `"local"` mount on the remote daemon.
///
/// Returns an error when the node is reached neither at the address held for it
/// nor through its relay's circuit, or when it answered at the address held and did not
/// admit the dial.
#[derive(Clone)]
pub struct Dialer {
    /// What each dial proves: a person's device key read at the dial, or one key in hand.
    proves: Proves,
    reachability: Arc<crate::Reachability>,
    events: Arc<kotton_diag::EventBus>,
    /// Where a dial reads the key log it offers a door that asks: the log of the person the
    /// connect names, on every dial for a person. `None`, as for an operator's dials, offers
    /// nothing.
    key_logs: Option<Arc<dyn KeyLogOf>>,
    /// What makes a recovery claim, for a dial whose offer is one: answered by the caller
    /// that holds the authority, which is never handed here. A door that asks is answered
    /// with one claim, inside the handshake's channel, for that one connection.
    claim: Option<Arc<dyn MakesClaim>>,
    /// What a key is to the person a connect names, asked once a peer's answer
    /// names where it reserves. `None` reads as no row: no `offer` is learned
    /// from any node, and its relay, and a key handed with no `offer`, are.
    what_key_is: Option<Arc<dyn WhatKeyIs>>,
}

/// What a dialer's dials prove.
#[derive(Clone)]
enum Proves {
    /// For people: the device key of the person a connect names, asked of the source at each
    /// dial and each redial, and held for that dial alone.
    People(Arc<dyn crate::DeviceKeys>),
    /// One key in hand, for every dial: the operator's credential, and `operator`, the person
    /// whose store keeps it, whose relay keys as that relay's operator its dials present.
    KeyInHand { key: Box<ed25519_dalek::SigningKey>, operator: String },
    /// One key in hand, for `person`'s dials alone: the device key of `person`, shared with its
    /// holder, whose relay keys its dials present, as a dial for that person does. Every clone of
    /// the dialer holds the one copy, and none holds bytes of its own.
    PersonKeyInHand { key: Arc<kotton_device_key::DeviceKey>, person: String },
}

impl Dialer {
    /// A dialer for people: each dial and each redial asks `keys` for the device key of the
    /// person the connect names, and proves what it read for that dial alone; a dial for a
    /// person whose read answers nothing, or whose time is at or before now, is refused before
    /// any address is dialled. With it, the live reachability config the NAT stack reads and
    /// the bus the attempt reports to.
    pub fn for_people(
        keys: Arc<dyn crate::DeviceKeys>,
        reachability: Arc<crate::Reachability>,
        events: Arc<kotton_diag::EventBus>,
    ) -> Self {
        Self::proving(Proves::People(keys), reachability, events)
    }

    /// A dialer with one key in hand, which every dial proves and which asks no source: the
    /// operator's credential's, kept in `operator`'s store. Where a relay carries its dial, it
    /// presents the key `operator` keeps as the operator of a relay their credential names at
    /// that address, and what was handed anywhere else
    /// ([`crate::relay_keys::RelayKeyring::dialing_supplied_address`]).
    pub fn with_key_in_hand(
        key: ed25519_dalek::SigningKey,
        operator: &str,
        reachability: Arc<crate::Reachability>,
        events: Arc<kotton_diag::EventBus>,
    ) -> Self {
        Self::proving(Proves::KeyInHand { key: Box::new(key), operator: operator.to_string() }, reachability, events)
    }

    /// A dialer with `person`'s device key in hand, shared with its holder, which every dial
    /// proves and which asks no source. It dials for `person` alone: a dial for anyone else is
    /// refused before any address is dialled. Where a relay carries its dial, it presents what a
    /// dial for `person` presents ([`Self::for_people`]), never what an operator's dial does. It
    /// is bound by no time: it proves the key until its holder lets it go.
    pub fn for_person_with_key_in_hand(
        key: Arc<kotton_device_key::DeviceKey>,
        person: &str,
        reachability: Arc<crate::Reachability>,
        events: Arc<kotton_diag::EventBus>,
    ) -> Self {
        Self::proving(Proves::PersonKeyInHand { key, person: person.to_string() }, reachability, events)
    }

    /// The public half of the key a dial for `user_id` proves, read as a dial reads it, and
    /// `None` where the dial is refused before any address is dialled. Compiled for cases alone,
    /// which ask what a dialer some caller built proves.
    #[cfg(any(test, feature = "test-support"))]
    pub fn proves_for(&self, user_id: &str) -> Option<[u8; 32]> {
        dial_key(self, user_id).ok().map(|key| key.key().verifying_key().to_bytes())
    }

    /// The relay key a dial for `user_id` to `node` presents where a relay carries it
    /// ([`presenting_on_a_relayed_dial`]), under the live reachability config. Compiled for
    /// cases alone.
    #[cfg(any(test, feature = "test-support"))]
    pub fn presents_on_a_relayed_dial_to(&self, node: &PairedNode, user_id: &str) -> Option<kotton_net::rendezvous::AdmissionKey> {
        let nat = self.reachability.nat();
        presenting_on_a_relayed_dial(self, node, user_id, &nat, &NatConfig::from(&nat))
    }

    fn proving(proves: Proves, reachability: Arc<crate::Reachability>, events: Arc<kotton_diag::EventBus>) -> Self {
        Self {
            proves,
            reachability,
            events,
            key_logs: None,
            claim: None,
            what_key_is: None,
        }
    }

    /// Weigh what a peer answers by what its key is to the person, asked of
    /// `what_key_is`. A dialer built without it (the operator's) reads every
    /// node as one the person has no row for.
    #[must_use]
    pub fn asking(mut self, what_key_is: Arc<dyn WhatKeyIs>) -> Self {
        self.what_key_is = Some(what_key_is);
        self
    }

    /// Whether this dialer asks what a key is to the person, for a test that
    /// holds a dialer some caller built.
    #[cfg(test)]
    pub(crate) fn asks(&self) -> bool {
        self.what_key_is.is_some()
    }

    /// Offer a door that asks the latest events of the key log `key_logs` answers for the
    /// person a connect names, on every path the dial can take.
    #[must_use]
    pub fn offering(mut self, key_logs: Arc<dyn KeyLogOf>) -> Self {
        self.key_logs = Some(key_logs);
        self
    }

    /// Claim a recovery authority, in place of events, on every path the dial can take: a
    /// door that asks is answered with the claim `maker` makes for that connection, inside
    /// the handshake's channel. The authority's key stays with its holder.
    #[must_use]
    pub fn with_recovery_claim(mut self, maker: Arc<dyn MakesClaim>) -> Self {
        self.claim = Some(maker);
        self
    }

    /// What a dial for `user_id` offers a door that asks, on the direct rung and on a circuit
    /// alike: the claim, or their key log.
    fn circuit_offer(&self, user_id: &str) -> CircuitOffer {
        let key_logs = self.key_logs.as_ref().filter(|_| self.claim.is_none());
        CircuitOffer {
            events: key_logs.map(|logs| logs.key_log_of(user_id)).unwrap_or_default(),
            claim: self.claim.clone(),
        }
    }

    /// Open a live [`KottonPeerObjectStorage`] to a paired peer.
    pub async fn connect(
        &self,
        node: PairedNode,
        user_id: &str,
    ) -> anyhow::Result<KottonPeerObjectStorage> {
        connect_peer(self, node, user_id).await
    }

    /// Open a connection of its own to `node` for `user_id`, to the address held and no other way:
    /// no relay is asked, for a circuit or an introduction, and where the node does not answer
    /// there nothing is opened. Nothing is asked on it, and it is not dialled again when it closes.
    pub async fn connect_itself(
        &self,
        node: &PairedNode,
        user_id: &str,
    ) -> anyhow::Result<Arc<dyn crate::channel::PeerChannel>> {
        let proving = dial_key(self, user_id)?;
        let config = NatConfig::from(&self.reachability.nat());
        let offer = self.circuit_offer(user_id);
        match direct_dial(proving.key(), &offer, node.public_key, node.addresses.first().copied(), &config, None).await {
            DirectDial::Direct(conn) => Ok(Arc::new(crate::DirectChannel::new(*conn))),
            DirectDial::Answered(e) => Err(e.into()),
            DirectDial::Failed(e) => Err(e.into()),
        }
    }
}

async fn connect_peer(
    rt: &Dialer,
    node: PairedNode,
    user_id: &str,
) -> anyhow::Result<KottonPeerObjectStorage> {
    let (link, observed_direct_addr) = open_channel(rt, &node, user_id).await?;

    // The storage outlives this connection: a remote is used for the rest of
    // the session, and a connection can die under it however well it is kept
    // alive — the peer restarts, the path changes. What it holds is the dial,
    // so a dead connection is replaced by the same dial — a full handshake
    // against the same pinned key — rather than failing every request after it
    // (`RedialingChannel`). The redial holds the dialer and the person, never a
    // key: each redial reads the person's key again, as the first dial did.
    let redial: crate::channel::Redial = {
        let dialer = rt.clone();
        let node = node.clone();
        let user_id = user_id.to_owned();
        Box::new(move || {
            let dialer = dialer.clone();
            let node = node.clone();
            let user_id = user_id.clone();
            Box::pin(async move {
                open_channel(&dialer, &node, &user_id).await.map(|(link, _)| link)
            })
        })
    };
    let channel: Arc<dyn crate::channel::PeerChannel> =
        Arc::new(crate::channel::RedialingChannel::new(link, redial));
    Ok(connected(rt, channel, observed_direct_addr, node, user_id).await)
}

/// The storage over `channel`, a connection to `node` for `user_id`, once the
/// peer has been asked where it reserves and its answer weighed.
async fn connected(
    rt: &Dialer,
    channel: Arc<dyn crate::channel::PeerChannel>,
    observed_direct_addr: Option<std::net::SocketAddr>,
    node: PairedNode,
    user_id: &str,
) -> KottonPeerObjectStorage {
    // The key the answer is weighed by. What the key is to the person is read
    // from the person's rows when the answer comes, never from the node the
    // caller handed in.
    let key = node.public_key;
    let storage =
        KottonPeerObjectStorage::new(channel, node, user_id.to_owned(), kotton_common::LOCAL_MOUNT)
            .with_observed_direct_addr(observed_direct_addr);

    let learned = learn_where_it_reserves(rt, &storage, &key, user_id).await;
    storage.with_learned_relay(learned)
}

/// Ask the peer behind `storage`, whose key is `key`, where it reserves, and
/// learn what it answers for `user_id`. Returns the relay to record for it.
///
/// The pair is the resolver. Every connect asks the peer where it reserves, so
/// a relay change follows the pair without a re-pairing and without any public
/// identity→relay record. A peer that does not answer (older, or refusing)
/// teaches nothing, and the row keeps what it had.
async fn learn_where_it_reserves(
    rt: &Dialer,
    storage: &KottonPeerObjectStorage,
    key: &[u8; 32],
    user_id: &str,
) -> Option<String> {
    match storage
        .send_sealed(SealedVerb::NodeRelay {
            user_id: user_id.to_owned(),
        })
        .await
    {
        Ok(UserResponse::NodeRelayResult { relay_url, relay_key, admission, .. }) => {
            let relay_url = relay_url.filter(|u| !u.is_empty());
            // The key to present there, when the peer handed one: a vault to
            // its tenant, one of this person's devices to another. Held in
            // memory under the relay's key the peer named — never its address —
            // and learned again at the next connect, and only once the relay at
            // the address the peer named proves that key: a peer's word alone
            // would let it name this device's own relay beside an address it
            // runs, and be sent *mine* (`RelayKeyring::learn_proven`). A peer
            // that names no key teaches no key.
            if let (Some(url), Some(relay), Proves::KeyInHand { operator, .. }) =
                (&relay_url, crate::relay_keys::relay_id(relay_key.as_deref()), &rt.proves)
            {
                // A dial with an operator's credential in hand names the empty pool on the
                // wire; what it is handed is kept for that operator's dials with the
                // credential alone, apart from what the node told that person's dials for
                // people, and no key is held from it.
                rt.reachability.relay_keys().learn_proven_on_a_dial_in_hand(operator, key, url, &relay, admission.as_ref()).await;
            } else if let (Some(url), Some(relay)) = (&relay_url, crate::relay_keys::relay_id(relay_key.as_deref())) {
                // Whether an `offer` is learned from it is what the key is to
                // this person by the narrowest of their rows, asked once, here,
                // before the relay is asked to prove its key: the same answer
                // the listening end gives. No row, or no question to ask, is no
                // `offer`. Rows that cannot be read teach nothing: no key is
                // held under the relay the peer named, no relay is recorded for
                // the node, and the connect records no relay for it.
                let offers = match &rt.what_key_is {
                    None => {
                        tracing::debug!("this dialler holds no question what a paired node's key is to the person; no offer learned from its answer");
                        false
                    }
                    Some(asked) => match asked.to_person(key, user_id).await {
                        RowsSay::Offer => true,
                        RowsSay::NoOffer => false,
                        RowsSay::Unreadable => {
                            tracing::warn!("what a paired node's key is to the person could not be read; nothing learned from its answer");
                            return None;
                        }
                    },
                };
                rt.reachability.relay_keys().learn_proven(user_id, key, offers, url, &relay, admission.as_ref()).await;
            }
            relay_url
        }
        _ => None,
    }
}

/// The key one dial for `user_id` proves, read at the dial: a dialer for people asks its source,
/// once the standings past their time have left, and is refused where the read answers nothing
/// or is past its time; a dialer with a key in hand proves that key. Held for the dial alone.
enum DialKey<'a> {
    Read(Box<kotton_device_key::Held>),
    InHand(&'a ed25519_dalek::SigningKey),
}

impl DialKey<'_> {
    fn key(&self) -> &ed25519_dalek::SigningKey {
        match self {
            DialKey::Read(held) => held.key.signing_key(),
            DialKey::InHand(key) => key,
        }
    }
}

fn dial_key<'a>(rt: &'a Dialer, user_id: &str) -> anyhow::Result<DialKey<'a>> {
    match &rt.proves {
        Proves::KeyInHand { key, .. } => Ok(DialKey::InHand(key)),
        Proves::PersonKeyInHand { key, person } => {
            if person != user_id {
                anyhow::bail!("this dialer holds the device key of another person, so nothing is dialled");
            }
            Ok(DialKey::InHand(key.signing_key()))
        }
        Proves::People(keys) => {
            let now = rt.reachability.now();
            rt.reachability.drop_ended(now);
            let Some(held) = keys.device_key_of(user_id) else {
                anyhow::bail!("no device key is read for this person on this device, so nothing is dialled");
            };
            if !held.live_at(now) {
                anyhow::bail!("this person's device key is past its time on this device, so nothing is dialled");
            }
            Ok(DialKey::Read(Box::new(held)))
        }
    }
}

/// The relay key a relayed dial to `node` for `user_id` presents where a relay carries it. The
/// keys to present are held under the relay's key, never its address: this device's own relay by
/// the key it recorded; a peer's relay gets only what that peer handed over.
///
/// At the relay a peer named, the key that peer handed `user_id` over and nothing else — never a
/// key this device holds, whatever relay key the peer named beside the address
/// ([`crate::relay_keys::RelayKeyring::present_for_peer`]); none where it handed none. A dial for a
/// person, at this device's own relay by its own record however the peer spelled it, or at a relay
/// that person operates by their own credential, presents the key that person holds there, at any
/// tier, the key that opens included, since a dial opens and does not stand, and what the peer
/// handed them only where they hold none: that person's key, and no other's
/// ([`crate::relay_keys::RelayKeyring::at_supplied_address`]); a dial with that person's key in
/// hand presents as a dial for them does. A dial with an operator's credential in hand presents the
/// key its operator keeps for a relay their credential names, at the address it names, and what was
/// handed anywhere else, the relay this device stands at included
/// ([`crate::relay_keys::RelayKeyring::dialing_supplied_address`]); what it was handed is what that
/// operator's own dials with the credential were handed, kept under the operator apart from what
/// their dials for people were handed, and not under the empty pool the dial names on the wire
/// ([`crate::relay_keys::RelayKeyring::handed_on_a_dial_in_hand`]). No dial presents a key chosen
/// across the people this device holds.
fn presenting_on_a_relayed_dial(
    rt: &Dialer,
    node: &PairedNode,
    user_id: &str,
    nat: &crate::nat::NatNetworkConfig,
    config: &NatConfig,
) -> Option<kotton_net::rendezvous::AdmissionKey> {
    let keys = rt.reachability.relay_keys();
    // What the peer handed is read from the record of the dial's own kind: the person's dials for
    // people, or the operator's dials with the credential in hand, never the empty pool the
    // latter names on the wire.
    let handed = node.relay_url.as_deref().and_then(|url| match &rt.proves {
        Proves::People(_) | Proves::PersonKeyInHand { .. } => keys.present_for_peer(user_id, &node.public_key, url),
        Proves::KeyInHand { operator, .. } => keys.handed_on_a_dial_in_hand(operator, &node.public_key, url),
    });
    let dialing = peer_relay(node, config);
    match &rt.proves {
        Proves::People(_) | Proves::PersonKeyInHand { .. } => {
            let own = crate::relay_keys::relay_id(nat.relay_key.as_deref());
            keys.at_supplied_address(user_id, dialing, handed, &nat.relay_url, own.as_ref())
        }
        Proves::KeyInHand { operator, .. } => keys.dialing_supplied_address(operator, dialing, handed),
    }
}

/// One connection to `node` — direct to the address held, then through the relay's
/// circuit — and, on the direct path, the address it was reached at. The key it proves is read
/// first ([`dial_key`]), and nothing is dialled where none is.
async fn open_channel(
    rt: &Dialer,
    node: &PairedNode,
    // Whose introduction a relayed fallback asks for (`introduced`), and whose key the dial
    // proves.
    user_id: &str,
) -> anyhow::Result<(Arc<dyn crate::channel::PeerChannel>, Option<std::net::SocketAddr>)> {
    let proving = dial_key(rt, user_id)?;
    let key = proving.key();
    // Read the LIVE reachability config (a `relay set` at runtime updates this
    // without a restart), not the immutable boot config.
    let nat = rt.reachability.nat();
    let config = NatConfig::from(&nat);
    let peer_admission = presenting_on_a_relayed_dial(rt, node, user_id, &nat, &config);

    let direct_addr = node.addresses.first().copied();
    let offer = rt.circuit_offer(user_id);

    let result = direct_dial(
        key,
        &offer,
        node.public_key,
        direct_addr,
        &config,
        Some(Arc::clone(&rt.events)),
    )
    .await;

    // The peer's directly-dialable address, captured only on the direct path,
    // where `remote_address()` is the peer itself (not a relay hop).
    // The daemon persists this to refresh the stale enrollment-bootstrap address.
    let mut observed_direct_addr: Option<std::net::SocketAddr> = None;

    let channel: Arc<dyn crate::channel::PeerChannel> = match result {
        DirectDial::Direct(conn) => {
            observed_direct_addr = Some(conn.remote_address());
            Arc::new(crate::DirectChannel::new(*conn))
        }
        // The node answered at the address held, under its key, and did not admit this dial.
        // The circuit is not tried: the same door would answer the same.
        DirectDial::Answered(e) => {
            let said = format!(
                "peer '{}' answered at the address held and did not admit this dial: {e}",
                node.device_did
            );
            return Err(anyhow::Error::new(e).context(AnsweredNotAdmitted(said)));
        }
        DirectDial::Failed(e) => {
            // No direct path: the relay's circuit. The relay bridges a WebSocket;
            // the handshake runs end to end inside it, to the peer's key.
            if peer_relay(node, &config).is_empty() {
                return Err(anyhow::Error::new(NotReached(format!(
                    "peer '{}' was not reached at an address held ({}), and no relay is known to reach it through",
                    node.device_did, e
                ))));
            }
            tracing::info!(
                peer = %node.device_did,
                "no direct path; trying the relay's circuit",
            );
            match relayed_dial(rt, key, node, &offer, &config, peer_admission).await {
                Ok(conn) => {
                    tracing::info!(
                        peer = %node.device_did,
                        "NAT: relayed fallback connection established",
                    );
                    let relayed = Arc::new(RelayedPeerChannel::new(conn))
                        as Arc<dyn crate::channel::PeerChannel>;
                    // The relay both are on introduces them, and the pair goes
                    // direct whenever it can. The introduced address is good for
                    // one session, so it is never `observed_direct_addr`: that
                    // would write a door that has already shut into the node's row.
                    match introduced(key, &relayed, node.public_key, user_id).await {
                        Ok(conn) => {
                            tracing::info!(
                                peer = %node.device_did,
                                "introduced by the relay; the pair is direct",
                            );
                            Arc::new(crate::DirectChannel::new(conn))
                                as Arc<dyn crate::channel::PeerChannel>
                        }
                        Err(e) => {
                            tracing::debug!(
                                peer = %node.device_did,
                                error = %e,
                                "no introduction; the relay carries this connection",
                            );
                            relayed
                        }
                    }
                }
                Err(relay_err) => {
                    let said = format!(
                        "peer '{}' was not reached at an address held ({}) nor through its relay's circuit ({})",
                        node.device_did, e, relay_err
                    );
                    // The circuit's error is kept beneath, so the door's word that this key is
                    // not admitted is read by its type ([`crate::refused_this_key`]).
                    return Err(match relay_err.is::<AnsweredNotAdmitted>() {
                        true => relay_err.context(AnsweredNotAdmitted(said)),
                        false => relay_err.context(NotReached(said)),
                    });
                }
            }
        }
    };

    Ok((channel, observed_direct_addr))
}

/// Where the far device's answer to `Introduce` says it is, or why not. What
/// the answer did not read as, and the far device's `Error`, are printed as
/// data to a bounded length ([`kotton_wire::note::quoted_cut`]; how another
/// node's text is printed); an answer not asked for by its name and no field of
/// it ([`kotton_wire::ipc::unasked`]).
fn introduced_at(answer: &[u8]) -> anyhow::Result<std::net::SocketAddr> {
    let answer = serde_json::from_slice::<UserResponse>(answer).map_err(|e| {
        anyhow::anyhow!("the introduction's answer did not read: {}", kotton_wire::note::quoted_cut(&e.to_string()))
    })?;
    match answer {
        UserResponse::Introduced { addr } => Ok(addr.parse()?),
        UserResponse::Error { message } => anyhow::bail!("introduction refused: {}", kotton_wire::note::quoted_cut(&message)),
        other => anyhow::bail!("introduction answered {}", kotton_wire::ipc::unasked(&other)),
    }
}

/// Ask the device at the far end of `relayed` for an introduction, and dial it.
///
/// Binds this end's socket first, on this device's own address on the local network
/// ([`introduced_bind_ip`](crate::introduction::introduced_bind_ip)), because that
/// address is what the far listener will hear and nothing else. The ask and its
/// answer travel inside the handshake's sealed channel, which the relay carries and
/// cannot open. The whole of it — ask, answer,
/// handshake — gets [`DIRECT_WITHIN`](crate::introduction::DIRECT_WITHIN); a pair
/// on two networks never answers, and the relayed connection stands.
async fn introduced(
    key: &ed25519_dalek::SigningKey,
    relayed: &Arc<dyn crate::channel::PeerChannel>,
    peer_key: [u8; 32],
    user_id: &str,
) -> anyhow::Result<kotton_net::transport::quic::QuicChannel> {
    use kotton_net::transport::quic::introduced::{dial_introduced, IntroducedPeer};
    // The network this device is on, which the far device must share. One that cannot
    // be named is no introduction, and nothing is bound or sent.
    let router = crate::local_door::network_here().router;
    if router.is_none() && !crate::scope::local_only() {
        anyhow::bail!("this device cannot name the network it is on");
    }
    let ip = crate::introduction::introduced_bind_ip()
        .ok_or_else(|| anyhow::anyhow!("this device is on no local network it can name"))?;
    let socket = std::net::UdpSocket::bind((ip, 0))?;
    let here = socket.local_addr()?;
    let token = crate::introduction::new_token();
    let ask = UserRequest::Introduce {
        user_id: user_id.to_owned(),
        addr: here.to_string(),
        token: kotton_wire::ipc::SecretText::new(hex::encode(token)),
        router: router.map(|r| r.to_hex()),
    };
    let attempt = async {
        let answer = relayed.request(&serde_json::to_vec(&ask)?).await?;
        let there = introduced_at(&answer)?;
        // The introduced dial offers nothing: the far listener admits one key, the key of
        // the relayed connection the introduction was asked over, which is this device's.
        let (conn, _) = dial_introduced(
            key,
            peer_key,
            socket,
            IntroducedPeer { addr: there, token },
            crate::introduction::DIRECT_WITHIN,
        )
        .await
        .map_err(|e| anyhow::Error::new(e.into_error()).context("the introduced dial ended"))?;
        Ok(conn)
    };
    tokio::time::timeout(crate::introduction::DIRECT_WITHIN, attempt)
        .await
        .map_err(|_| anyhow::anyhow!("no direct answer within {:?}", crate::introduction::DIRECT_WITHIN))?
}

/// The relay to reach `node` through: the one it told us it reserves at, else
/// this device's own (the two are one relay in the cheapest configuration).
fn peer_relay<'a>(node: &'a PairedNode, config: &'a NatConfig) -> &'a str {
    match node.relay_url.as_deref() {
        Some(url) if !url.is_empty() => url,
        _ => config.relay_url.as_str(),
    }
}

/// Dial a paired peer through the relay's circuit, where the direct path failed.
///
/// The circuit is named at both ends by **per-pair, per-epoch handles**
/// (ROTATING-RENDEZVOUS-HANDLES step 6): the dial authenticates as this
/// device's own handle for the pair and names the target by the handle the
/// peer reserves under — current epoch first, then previous, which covers a
/// clock running ahead of the target's. While the coexistence window holds, a
/// final attempt uses the durable DIDs at both ends, so an un-upgraded peer
/// (or a membership-mode relay, which cannot admit a rotating identifier) is
/// still reachable. The handshake inside the circuit is under this device's key, to the
/// peer's key, either way — the label is how the relay routes, never who answers.
///
/// Each attempt is made where [`crate::Reachability::open_at`] says, read afresh. While the
/// stands at that relay are trying the other addresses of its list, an attempt waits for that
/// to end. Nothing here adds a deadline to that wait: it is bounded by the walk, in which each
/// address is left within a known time (`relay_channel::PROVE_WAIT` for its channel, and the
/// wait for the relay's answer inside one), and by the caller's own deadline where it has one.
/// Where the relay's key on record is no key, no attempt is made, and the error says so.
async fn relayed_dial(
    rt: &Dialer,
    key: &ed25519_dalek::SigningKey,
    node: &PairedNode,
    offer: &CircuitOffer,
    config: &NatConfig,
    admission: Option<kotton_net::rendezvous::AdmissionKey>,
) -> anyhow::Result<RelayedDial> {
    // The attempt order — (handle, handle) current then previous epoch, then
    // durable at both ends while the coexistence window holds — is
    // `kotton_peer::rendezvous`'s policy, kept there so step 5 deletes it in
    // one place.
    let attempts = crate::rendezvous::circuit_attempts(
        key,
        &node.public_key,
        crate::rendezvous::unix_now(),
    )?;

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in attempts {
        // At a relay this device stands at, where its stands are, in a channel held to its key;
        // anywhere else, at the address as named. Read at each attempt. The key presented was
        // chosen on the address as named.
        let open = match rt.reachability.open_at(peer_relay(node, config)).await {
            Ok(open) => open,
            Err(no_key) => {
                last_err = last_err.or_else(|| Some(anyhow::anyhow!("relay dial: {no_key}")));
                continue;
            }
        };
        let client = RelayClient::new(&open.address, attempt.auth_key)
            .with_admission(admission.clone())
            .holding(open.holding);
        match client
            .dial(&attempt.target, key, &node.public_key, offer)
            .await
        {
            Ok(conn) => return Ok(conn),
            Err(e) => {
                let answered = matches!(e, DialEnded::Answered(_));
                let e = e.into_error();
                let said = format!("relay dial: {e}");
                // Once the peer has answered an attempt, no attempt after it that nothing
                // answered takes the place of its answer.
                if answered {
                    last_err = Some(anyhow::Error::new(e).context(AnsweredNotAdmitted(said)));
                } else if !last_err.as_ref().is_some_and(|last| last.is::<AnsweredNotAdmitted>()) {
                    last_err = Some(anyhow::Error::new(e).context(said));
                }
            }
        }
    }
    Err(last_err.expect("circuit_attempts is never empty"))
}

/// A [`PeerChannel`] backed by a relayed connection — the relay's circuit, where
/// the direct path failed. Defined here, in `peer`, because it bridges two tier-03 providers (the `PeerChannel` trait from peer-storage and the
/// `RelayedDial` transport from network) that may not depend on one another.
///
/// The relayed channel is one handshake's channel over one byte stream, as a direct QUIC
/// channel is over its one stream, so its requests serialise on the connection's internal mutex; the blind relay only
/// forwards sealed frames.
struct RelayedPeerChannel {
    conn: Arc<RelayedDial>,
}

impl RelayedPeerChannel {
    fn new(conn: RelayedDial) -> Self {
        Self {
            conn: Arc::new(conn),
        }
    }
}

#[async_trait::async_trait]
impl PeerChannel for RelayedPeerChannel {
    async fn request(&self, req_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.conn
            .request(req_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("relayed request failed: {e}"))
    }

    /// An ended link reads as closed: a request on it ended before its whole answer was read,
    /// and its circuit stream was dropped then, which closed it. The keeper dials again.
    fn is_closed(&self) -> bool {
        self.conn.is_broken()
    }
}

#[cfg(test)]
mod tests {
    //! The dialler's half of an introduction, over the relayed handshake it really runs
    //! on, with a relay in the middle that keeps every byte it carries.

    use super::*;
    use kotton_crypto::ed25519::VerifyingKey;
    use std::sync::RwLock;
    use kotton_net::transport::quic::introduced::{listen_introduced, IntroducedPeer};
    use kotton_net::transport::relayed::RelayedConnection;
    use std::collections::HashSet;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn key(n: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32])
    }

    fn dialer(k: &ed25519_dalek::SigningKey) -> Dialer {
        Dialer::with_key_in_hand(
            k.clone(),
            "lee",
            Arc::new(crate::reachability::tests::standing(Default::default(), k.clone())),
            Arc::new(kotton_diag::EventBus::with_default_capacity()),
        )
    }

    /// A source that reads no key: the answers these cases weigh ask it nothing.
    struct NoKeys;

    impl crate::DeviceKeys for NoKeys {
        fn device_key_of(&self, _: &str) -> Option<kotton_device_key::Held> {
            None
        }
    }

    /// A dialer for people, on a node standing under `k`.
    fn for_people(k: &ed25519_dalek::SigningKey) -> Dialer {
        Dialer::for_people(
            Arc::new(NoKeys),
            Arc::new(crate::reachability::tests::standing(Default::default(), k.clone())),
            Arc::new(kotton_diag::EventBus::with_default_capacity()),
        )
    }

    /// A peer that answers every request with `answer`, as a device asked
    /// `NodeRelay` over a connection already open.
    struct Answers(UserResponse);

    #[async_trait::async_trait]
    impl crate::channel::PeerChannel for Answers {
        async fn request(&self, _: &[u8]) -> anyhow::Result<Vec<u8>> {
            Ok(serde_json::to_vec(&self.0)?)
        }
    }

    /// The person's rows for one key, each what a row says of its posture,
    /// answered by the rule the listening end answers by: the narrowest of
    /// them ([`crate::daemon::db::narrowest`]), read by
    /// [`crate::relay_keys::offers_from`].
    struct Rows(Vec<Option<&'static str>>);

    #[async_trait::async_trait]
    impl WhatKeyIs for Rows {
        async fn to_person(&self, _: &[u8; 32], _: &str) -> RowsSay {
            match crate::relay_keys::offers_from(crate::daemon::db::narrowest(self.0.iter().copied())) {
                true => RowsSay::Offer,
                false => RowsSay::NoOffer,
            }
        }
    }

    /// Rows that cannot be read.
    struct Unread;

    #[async_trait::async_trait]
    impl WhatKeyIs for Unread {
        async fn to_person(&self, _: &[u8; 32], _: &str) -> RowsSay {
            RowsSay::Unreadable
        }
    }

    /// A full device's answer to `NodeRelay`: the relay at `url`, by its key
    /// `relay`, and *mine* with an `offer`.
    fn full_answer(url: &str, relay: &[u8; 32]) -> UserResponse {
        UserResponse::NodeRelayResult {
            relay_url: Some(url.to_owned()),
            relay_key: Some(hex::encode(relay)),
            admission: Some(kotton_wire::rendezvous::RelayAdmission {
                present: kotton_wire::ipc::SecretText::new(kotton_net::rendezvous::AdmissionKey::from_bytes([9; 32]).to_text()),
                offer: Some(kotton_wire::ipc::SecretText::new(kotton_net::rendezvous::AdmissionKey::from_bytes([8; 32]).to_text())),
            }),
            opens_held: false,
        }
    }

    /// A vault's answer to `NodeRelay`: the relay at `url`, by its key `relay`,
    /// and the key that opens there, with no `offer`.
    fn opens_answer(url: &str, relay: &[u8; 32]) -> UserResponse {
        UserResponse::NodeRelayResult {
            relay_url: Some(url.to_owned()),
            relay_key: Some(hex::encode(relay)),
            admission: Some(kotton_wire::rendezvous::RelayAdmission {
                present: kotton_wire::ipc::SecretText::new(kotton_net::rendezvous::AdmissionKey::from_bytes([7; 32]).to_text()),
                offer: None,
            }),
            opens_held: false,
        }
    }

    /// The peer the connect dialled, handed in as the caller read it: a row
    /// that says `full`.
    fn dialled_as_full() -> PairedNode {
        PairedNode {
            id: "desktop".into(),
            device_did: kotton_wire::did::Did::new("key", "desktop"),
            public_key: key(1).verifying_key().to_bytes(),
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: Some("full".into()),
        }
    }

    /// A relay proving its key at a loopback address, and the two.
    async fn a_relay() -> (String, [u8; 32]) {
        let relay = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let id = relay.verifying_key().to_bytes();
        (crate::relay_keys::tests::proving(relay).await, id)
    }

    /// **The dialling end reads the narrowest of the person's rows for the
    /// key, not the node it was handed.** A node answers `NodeRelay` with an
    /// `offer`. Dialled through a row that says `full` while another of the
    /// person's rows for the same key says `blind-storage`, no `offer` and no
    /// *mine* is held, and its relay is still learned. Where every row says
    /// `full` or nothing, both are held.
    #[tokio::test]
    async fn the_dialling_end_weighs_an_answer_by_the_narrowest_of_the_persons_rows() {
        let (url, relay) = a_relay().await;
        for (rows, offers) in [
            (vec![Some("full"), Some("blind-storage")], false),
            (vec![Some("blind-storage"), Some("full")], false),
            (vec![Some("full"), None], true),
        ] {
            let what = format!("rows {rows:?}");
            let dialer = for_people(&key(2)).asking(Arc::new(Rows(rows)));
            let storage = connected(&dialer, Arc::new(Answers(full_answer(&url, &relay))), None, dialled_as_full(), "alice").await;
            let keys = dialer.reachability.relay_keys();
            let node = key(1).verifying_key().to_bytes();
            assert_eq!(keys.offer_for("alice", &relay).is_some(), offers, "{what}: the offer");
            assert_eq!(keys.present_for("alice", &relay).is_some(), offers, "{what}: mine");
            assert_eq!(keys.relay_of("alice", &node, &url), Some(relay), "{what}: the relay was not learned");
            assert_eq!(storage.learned_relay(), Some(url.as_str()), "{what}");
        }
    }

    /// **Rows that cannot be read teach nothing.** The same answer, and the
    /// question fails: no key is held under the relay the node named, no relay
    /// is recorded for the node, and the connect records no relay for it.
    #[tokio::test]
    async fn rows_that_cannot_be_read_learn_nothing_from_the_answer() {
        let (url, relay) = a_relay().await;
        let dialer = for_people(&key(2)).asking(Arc::new(Unread));
        let storage = connected(&dialer, Arc::new(Answers(full_answer(&url, &relay))), None, dialled_as_full(), "alice").await;
        let keys = dialer.reachability.relay_keys();
        let node = key(1).verifying_key().to_bytes();
        assert_eq!(keys.present_for("alice", &relay), None, "a key was held");
        assert_eq!(keys.offer_for("alice", &relay), None, "an offer was held");
        assert_eq!(keys.relay_of("alice", &node, &url), None, "a relay was recorded for the node");
        assert_eq!(keys.told_relay("alice", &node), None, "a relay was recorded for the node");
        assert_eq!(storage.learned_relay(), None, "the connect recorded a relay");
    }

    /// **A dialler built with no question reads every node as one the person
    /// has no row for.** The same answer teaches a dialer for people with no question no
    /// `offer` and no *mine*, and the relay it named, as from an answer with no `offer`, is
    /// learned. The operator's dialler, `Dialer::with_key_in_hand`, which asks none and names the
    /// empty pool, records the relay for its connect and holds no key for anyone: not under the
    /// operator's name, and nothing under the node's; and its operator's dials for people read no
    /// relay from it. Answered with the key that opens and no `offer`, the operator's dial keeps
    /// that key for its operator's next dial in hand to the node, and nothing under the node's
    /// name, for a dial for people, or as a key held.
    #[tokio::test]
    async fn a_dialler_with_no_question_learns_no_offer_and_learns_the_relay() {
        let (url, relay) = a_relay().await;
        let node = key(1).verifying_key().to_bytes();
        let people = for_people(&key(2));
        let storage = connected(&people, Arc::new(Answers(full_answer(&url, &relay))), None, dialled_as_full(), "alice").await;
        let keys = people.reachability.relay_keys();
        assert_eq!(keys.offer_for("alice", &relay), None, "an offer was learned with no question");
        assert_eq!(keys.present_for("alice", &relay), None, "mine was learned with no question");
        assert_eq!(keys.relay_of("alice", &node, &url), Some(relay), "the relay was not learned");
        assert_eq!(storage.learned_relay(), Some(url.as_str()));

        let operators = dialer(&key(3));
        let storage = connected(&operators, Arc::new(Answers(full_answer(&url, &relay))), None, dialled_as_full(), "").await;
        let keys = operators.reachability.relay_keys();
        for name in ["lee", crate::relay_keys::THE_NODE] {
            assert_eq!(keys.offer_for(name, &relay), None, "an offer was learned under {name:?}");
            assert_eq!(keys.present_for(name, &relay), None, "a key was held under {name:?}");
        }
        for name in ["lee", crate::relay_keys::THE_NODE] {
            assert_eq!(keys.relay_of(name, &node, &url), None, "a dial for people under {name:?} reads the relay a dial in hand learned");
        }
        assert_eq!(storage.learned_relay(), Some(url.as_str()));

        let operators = dialer(&key(4));
        connected(&operators, Arc::new(Answers(opens_answer(&url, &relay))), None, dialled_as_full(), "").await;
        let keys = operators.reachability.relay_keys();
        let opens = kotton_net::rendezvous::AdmissionKey::from_bytes([7; 32]);
        assert_eq!(keys.handed_on_a_dial_in_hand("lee", &node, &url), Some(opens), "the key handed was not kept for the operator's dial in hand");
        for name in ["lee", crate::relay_keys::THE_NODE] {
            assert_eq!(keys.present_for(name, &relay), None, "a key was held under {name:?}");
            assert_eq!(keys.present_for_peer(name, &node, &url), None, "a dial for people under {name:?} reads what a dial in hand was handed");
        }
        assert_eq!(keys.handed_on_a_dial_in_hand(crate::relay_keys::THE_NODE, &node, &url), None, "the key handed was kept under the node's name");
    }

    /// A relay that forwards both ways and keeps a copy of everything.
    fn tapping_relay(
        left: tokio::io::DuplexStream,
        right: tokio::io::DuplexStream,
    ) -> Arc<std::sync::Mutex<Vec<u8>>> {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (lr, lw) = tokio::io::split(left);
        let (rr, rw) = tokio::io::split(right);
        for (mut from, mut to, seen) in [
            (Box::new(lr) as Box<dyn tokio::io::AsyncRead + Unpin + Send>, Box::new(rw) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>, Arc::clone(&seen)),
            (Box::new(rr) as Box<dyn tokio::io::AsyncRead + Unpin + Send>, Box::new(lw) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>, Arc::clone(&seen)),
        ] {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match from.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    seen.lock().unwrap().extend_from_slice(&buf[..n]);
                    if to.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
        seen
    }

    /// The far device, answering the one request it is sent with `answer`.
    type Answer = Box<dyn FnOnce(UserRequest) -> UserResponse + Send>;

    /// A relayed channel from device 2 to device 1 through a tapping relay, device 1
    /// answering with `answer`. Returns the channel and what the relay saw.
    async fn relayed_to(answer: Answer) -> (Arc<dyn crate::channel::PeerChannel>, Arc<std::sync::Mutex<Vec<u8>>>) {
        let (near, relay_left) = tokio::io::duplex(64 * 1024);
        let (relay_right, far) = tokio::io::duplex(64 * 1024);
        let seen = tapping_relay(relay_left, relay_right);

        let far_door = kotton_net::transport::Door::one(
            &key(1),
            Arc::new(kotton_net::transport::HeldKeys::only(Arc::new(RwLock::new(
                HashSet::from([VerifyingKey::from_bytes(&key(2).verifying_key().to_bytes()).unwrap()]),
            )))),
        );
        tokio::spawn(async move {
            let opening = kotton_net::transport::relayed::Openings::default().admit().unwrap();
            let conn = RelayedConnection::accept(far, &far_door, opening)
                .await
                .expect("far handshake");
            let _ = conn
                .serve_one_request(|bytes| async move {
                    let req: UserRequest = serde_json::from_slice(&bytes).unwrap();
                    serde_json::to_vec(&answer(req)).unwrap()
                })
                .await;
            // The session stands after the ask: anything more is echoed back.
            while let Ok(true) = conn.serve_one_request(|bytes| async move { bytes }).await {}
            // Held open, as a relayed session is, until the test ends.
            std::future::pending::<()>().await;
        });

        let conn = RelayedConnection::connect(
            near,
            &key(2),
            &key(1).verifying_key().to_bytes(),
            &CircuitOffer::default(),
        )
        .await
        .expect("near handshake");
        struct Relayed<T>(T);
        #[async_trait::async_trait]
        impl<T: Send + Sync> crate::channel::PeerChannel for Relayed<RelayedConnection<T>>
        where
            T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
        {
            async fn request(&self, req: &[u8]) -> anyhow::Result<Vec<u8>> {
                Ok(self.0.request(req).await?)
            }
        }
        (Arc::new(Relayed(conn)), seen)
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// The introduction crosses the relay and the relay learns neither address nor
    /// token: every byte it carried is searched for both, in every form they take on
    /// the wire. The pair then goes direct.
    #[tokio::test]
    async fn the_relay_carries_the_introduction_and_sees_no_address_and_no_token() {
        let seen_request: Arc<std::sync::Mutex<Option<(std::net::SocketAddr, String, std::net::SocketAddr)>>> =
            Arc::default();
        let keep = Arc::clone(&seen_request);
        let (channel, relay_saw) = relayed_to(Box::new(move |req| {
            let UserRequest::Introduce { addr, token, .. } = req else {
                return UserResponse::Error { message: "not an introduction".into() };
            };
            let from: std::net::SocketAddr = addr.parse().unwrap();
            let expect = IntroducedPeer {
                addr: from,
                token: crate::introduction::parse_token(token.expose()).unwrap(),
            };
            let (listener, _) = listen_introduced(
                &key(1),
                key(2).verifying_key().to_bytes(),
                std::net::SocketAddr::new(from.ip(), 0),
                expect,
            )
            .unwrap();
            let at = listener.local_addr();
            *keep.lock().unwrap() = Some((from, token.expose().to_owned(), at));
            tokio::spawn(async move {
                let conn = listener.accept().await.expect("the introduced dial");
                let _ = conn.serve_one_request(|_| async { Vec::new() }).await;
            });
            UserResponse::Introduced { addr: at.to_string() }
        }))
        .await;

        let direct = introduced(&key(2), &channel, key(1).verifying_key().to_bytes(), "alice")
            .await
            .expect("the pair goes direct");
        let (from, token, at) = seen_request.lock().unwrap().clone().expect("asked");
        assert_eq!(direct.remote_address(), at);

        let saw = relay_saw.lock().unwrap().clone();
        assert!(saw.len() > 200, "the relay carried the handshake and the ask");
        // The control: in the bytes of the ask and its answer as they would travel
        // unsealed, every needle below is found. The search can see what it looks for.
        let plain = [
            serde_json::to_vec(&UserRequest::Introduce {
                user_id: "alice".into(),
                addr: from.to_string(),
                token: kotton_wire::ipc::SecretText::new(token.clone()),
                router: None,
            })
            .unwrap(),
            serde_json::to_vec(&UserResponse::Introduced { addr: at.to_string() }).unwrap(),
        ]
        .concat();
        for (what, needle) in [
            ("the dialler's address", from.to_string().into_bytes()),
            ("the listener's address", at.to_string().into_bytes()),
            ("the dialler's port", from.port().to_string().into_bytes()),
            ("the listener's port", at.port().to_string().into_bytes()),
            ("the token, hex", token.clone().into_bytes()),
            ("the token", hex::decode(&token).unwrap()),
        ] {
            // A port's decimal digits are short enough to occur by chance in a few
            // KB of ciphertext; they are checked as the JSON field that would carry
            // them, which is how they would appear if the channel were readable.
            let needle = if what.ends_with("port") {
                [b":".as_slice(), &needle, b"\"".as_slice()].concat()
            } else {
                needle
            };
            if what != "the token" {
                assert!(contains(&plain, &needle), "the control does not find {what}");
            }
            assert!(!contains(&saw, &needle), "the relay saw {what}");
        }
    }

    /// **An introduced dial that is asked ends in the typed refusal, and the relayed
    /// connection stands.** The far listener answers under the key the dial expects but holds
    /// another key than this device's: the handshake completes, this device is asked, and the
    /// error reads as the door's word that this key is not admitted. The relayed connection
    /// the introduction rode on still answers.
    #[tokio::test]
    async fn an_introduced_dial_that_is_asked_ends_in_the_typed_refusal_and_the_relay_stands() {
        let (channel, _) = relayed_to(Box::new(move |req| {
            let UserRequest::Introduce { addr, token, .. } = req else {
                return UserResponse::Error { message: "not an introduction".into() };
            };
            let from: std::net::SocketAddr = addr.parse().unwrap();
            let expect = IntroducedPeer {
                addr: from,
                token: crate::introduction::parse_token(token.expose()).unwrap(),
            };
            let (listener, _) = listen_introduced(
                &key(1),
                key(3).verifying_key().to_bytes(),
                std::net::SocketAddr::new(from.ip(), 0),
                expect,
            )
            .unwrap();
            let at = listener.local_addr();
            tokio::spawn(async move {
                let _ = listener.accept().await;
            });
            UserResponse::Introduced { addr: at.to_string() }
        }))
        .await;
        let asked = introduced(&key(2), &channel, key(1).verifying_key().to_bytes(), "alice")
            .await
            .expect_err("a listener that holds another key admitted this one");
        assert!(crate::refused_this_key(&asked), "the refusal is not typed: {asked:#}");
        assert_eq!(
            channel.request(b"still there").await.expect("the relayed connection stands"),
            b"still there"
        );
    }

    /// A far device that refuses the introduction — a vault, an older device — leaves
    /// the relayed connection standing, at once.
    #[tokio::test]
    async fn a_refused_introduction_is_an_error_and_the_relay_stands() {
        let (channel, _) = relayed_to(Box::new(|_| UserResponse::Error {
            message: "request type not permitted".into(),
        }))
        .await;
        let started = std::time::Instant::now();
        let refused =
            introduced(&key(2), &channel, key(1).verifying_key().to_bytes(), "alice").await;
        assert!(refused.is_err());
        assert!(started.elapsed() < crate::introduction::DIRECT_WITHIN);
    }

    /// A far device on another network answers with an address this one cannot reach;
    /// the dial gives up within its budget and the relayed connection stands.
    #[tokio::test]
    async fn an_introduction_that_does_not_answer_gives_up_within_its_budget() {
        let unanswered = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = unanswered.local_addr().unwrap();
        let (channel, _) = relayed_to(Box::new(move |_| UserResponse::Introduced {
            addr: at.to_string(),
        }))
        .await;
        let started = std::time::Instant::now();
        let gave_up =
            introduced(&key(2), &channel, key(1).verifying_key().to_bytes(), "alice").await;
        assert!(gave_up.is_err());
        assert!(started.elapsed() < crate::introduction::DIRECT_WITHIN + Duration::from_millis(500));
        drop(unanswered);
    }
    use crate::reachability::tests::{key_of, move_stands, holding_its_relays, silent, standing_at, walk_at};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A relay at a loopback address under the key `key_of(n)` names, answering every open that
    /// nobody holds that door, and how many asks it has read.
    async fn relay_under(n: u8) -> (String, Arc<AtomicUsize>) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
        let (url, _, asked) =
            crate::relay_answering_tests::answering_under(&sk, |_, _| kotton_wire::relay::Answer::NobodyHolds).await;
        (url, asked)
    }

    /// A device standing as `nat` says, with its relays held as the reservation loop holds them.
    fn device_at(nat: crate::nat::NatNetworkConfig) -> Dialer {
        let reach = Arc::new(crate::reachability::tests::standing(nat, key(1)));
        holding_its_relays(&reach);
        Dialer::with_key_in_hand(key(1), "lee", reach, Arc::new(kotton_diag::EventBus::with_default_capacity()))
    }

    /// A paired node that named `relay` as where it stands.
    fn naming(relay: &str) -> PairedNode {
        PairedNode { relay_url: Some(relay.to_owned()), ..dialled_as_full() }
    }

    /// An open to `node` through the relay's circuit, as a connect makes it where the direct
    /// path failed.
    async fn open(rt: &Dialer, node: &PairedNode) -> anyhow::Result<RelayedDial> {
        let config = NatConfig::from(&rt.reachability.nat());
        relayed_dial(rt, &key(1), node, &CircuitOffer::default(), &config, None).await
    }

    /// **A peer nobody holds a door for at the relay was not reached**, as one with no relay is
    /// not.
    #[tokio::test]
    async fn a_peer_nobody_holds_a_door_for_at_the_relay_was_not_reached() {
        let (relay, asked) = relay_under(11).await;
        for node in [naming(&relay), dialled_as_full()] {
            let ended = device_at(Default::default()).connect(node, "").await.map(drop).expect_err("nobody answers");
            assert!(ended.is::<NotReached>() && !ended.is::<AnsweredNotAdmitted>(), "{ended:#}");
        }
        assert!(asks(&asked) > 0, "the relay was not asked");
    }

    fn asks(asked: &AtomicUsize) -> usize {
        asked.load(Ordering::SeqCst)
    }

    /// **After the stands move, an open to a paired node through this device's relay is made at
    /// the address the stands are at and at no other; before any move, at the address kept.**
    /// The relay answers at both addresses of its list. Before the stands move, every ask of the
    /// open is read at the address kept, whichever of the two the node named; once they moved,
    /// every ask is read at the other, and none at the address kept.
    #[tokio::test]
    async fn after_the_stands_move_an_open_to_a_paired_node_goes_to_the_address_they_are_at() {
        let ((kept, at_kept), (other, at_other)) = (relay_under(11).await, relay_under(11).await);
        let rt = device_at(standing_at(&kept, &key_of(11), &[&kept, &other]));

        for named in [&kept, &other] {
            assert!(open(&rt, &naming(named)).await.is_err(), "nobody holds the door");
        }
        assert!(asks(&at_kept) > 0, "before any move, no open was made at the address kept");
        assert_eq!(asks(&at_other), 0, "before any move, an open was made at the other address");

        move_stands(&rt.reachability, &kept, &other).await;
        let before = asks(&at_kept);
        for named in [&kept, &other] {
            assert!(open(&rt, &naming(named)).await.is_err());
        }
        assert!(asks(&at_other) > 0, "no open was made where the stands are");
        assert_eq!(asks(&at_kept), before, "an open was made at the address kept after the stands moved");
        // A node that named no relay is reached through this device's own, as it is.
        assert!(open(&rt, &dialled_as_full()).await.is_err());
        assert_eq!(asks(&at_kept), before, "an open through this device's own relay went to the address kept");
    }

    /// **An open begun while the stands try the list's other addresses waits for that to end,
    /// and is made only where it ended.**
    #[tokio::test]
    async fn an_open_begun_mid_walk_dials_only_the_address_the_walk_ends_at() {
        let ((kept, at_kept), (other, at_other)) = (relay_under(11).await, relay_under(11).await);
        let rt = device_at(standing_at(&kept, &key_of(11), &[&kept, &other]));
        let (walking, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
        let walk = {
            let (reach, kept, other) = (Arc::clone(&rt.reachability), kept.clone(), other.clone());
            let (walking, release) = (Arc::clone(&walking), Arc::clone(&release));
            tokio::spawn(async move {
                walk_at(&reach, &kept, |u| {
                    let ends_here = kotton_schemas::membership::same_relay_address(&u, &other);
                    let (walking, release) = (Arc::clone(&walking), Arc::clone(&release));
                    async move {
                        if !ends_here {
                            return Err(silent());
                        }
                        walking.notify_one();
                        release.notified().await;
                        Ok(())
                    }
                })
                .await
            })
        };
        walking.notified().await;
        let node = naming(&kept);
        let dial = open(&rt, &node);
        tokio::pin!(dial);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), &mut dial).await.is_err(),
            "the open did not wait for the walk"
        );
        assert_eq!((asks(&at_kept), asks(&at_other)), (0, 0), "an open was made while the stands walked");
        release.notify_one();
        walk.await.unwrap();
        assert!(dial.await.is_err());
        assert!(asks(&at_other) > 0, "the open was not made where the walk ended");
        assert_eq!(asks(&at_kept), 0, "an open was made at the address the walk left");
    }

    /// **Two opens through one relay do not wait on one another.** The address the stands are
    /// at takes each connection and never answers: both opens are there at once.
    #[tokio::test]
    async fn two_opens_through_one_relay_do_not_wait_on_one_another() {
        let silent_relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = format!("http://{}", silent_relay.local_addr().unwrap());
        let taken = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let (taken, held) = (Arc::clone(&taken), Arc::clone(&held));
            tokio::spawn(async move {
                while let Ok((tcp, _)) = silent_relay.accept().await {
                    taken.fetch_add(1, Ordering::SeqCst);
                    held.lock().unwrap().push(tcp);
                }
            });
        }
        let (kept, _) = relay_under(11).await;
        let rt = device_at(standing_at(&kept, &key_of(11), &[&kept, &other]));
        move_stands(&rt.reachability, &kept, &other).await;
        let (one, two) = (naming(&kept), naming(&kept));
        let both = async { tokio::join!(open(&rt, &one), open(&rt, &two)) };
        let waited = tokio::time::timeout(std::time::Duration::from_secs(1), both).await;
        assert!(waited.is_err(), "the opens ended at an address that never answers");
        assert_eq!(asks(&taken), 2, "one open waited on the other");
    }

    /// **A machine at the address the stands are at, under another key than the relay's, reads
    /// no ask:** the open's channel there is held to the relay's key on record, and closed when
    /// it completes under another.
    #[tokio::test]
    async fn a_machine_under_another_key_where_the_stands_are_reads_no_ask() {
        let ((kept, at_kept), (other, at_other)) = (relay_under(11).await, relay_under(12).await);
        let rt = device_at(standing_at(&kept, &key_of(11), &[&kept, &other]));
        move_stands(&rt.reachability, &kept, &other).await;
        assert!(open(&rt, &naming(&kept)).await.is_err(), "an open was made under another key");
        assert_eq!(asks(&at_other), 0, "a machine under another key read an ask");
        assert_eq!(asks(&at_kept), 0);
    }

    /// **An address outside the relay's list is dialled as named, holding nothing:** a relay a
    /// node named that this device does not stand at reads the open under its own key.
    #[tokio::test]
    async fn an_address_outside_the_relays_list_is_dialled_as_named_holding_nothing() {
        let ((kept, at_kept), (elsewhere, at_elsewhere)) = (relay_under(11).await, relay_under(12).await);
        let rt = device_at(standing_at(&kept, &key_of(11), &[&kept]));
        assert!(open(&rt, &naming(&elsewhere)).await.is_err());
        assert!(asks(&at_elsewhere) > 0, "the address named was not dialled, or not holding nothing");
        assert_eq!(asks(&at_kept), 0);
    }

    /// **An open through the relay being left goes where its stands are, holding its key,**
    /// while the forwarding window is open.
    #[tokio::test]
    async fn an_open_through_the_relay_being_left_goes_where_its_stands_are() {
        let (now, _) = relay_under(11).await;
        let ((left, at_left), (other, at_other)) = (relay_under(13).await, relay_under(13).await);
        let nat = crate::nat::NatNetworkConfig {
            relay_url_previous: left.clone(),
            relay_url_previous_until: i64::MAX,
            relay_key_previous: Some(hex::encode(key_of(13))),
            relay_addresses_previous: crate::reachability::tests::listed(&[&left, &other]),
            ..standing_at(&now, &key_of(11), &[&now])
        };
        let rt = device_at(nat);
        move_stands(&rt.reachability, &left, &other).await;
        assert!(open(&rt, &naming(&left)).await.is_err());
        assert!(asks(&at_other) > 0, "the open was not made where the stands at the relay being left are");
        assert_eq!(asks(&at_left), 0);
    }


    /// A listener at a loopback address that takes each connection, and how many it took.
    async fn counting() -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let taken = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&taken);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        (url, taken)
    }

    /// **No open to a paired node is made through a relay this device stands at whose key on
    /// record is no key,** either way it fails to be a key: the open fails saying so, and no
    /// connection is made at either address of the relay's list.
    #[tokio::test]
    async fn no_open_to_a_paired_node_is_made_through_a_relay_whose_key_on_record_is_no_key() {
        let mut point_less = [0u8; 32];
        point_less[0] = 2;
        for text in ["not a key".to_string(), hex::encode(point_less)] {
            let ((kept, at_kept), (other, at_other)) = (counting().await, counting().await);
            let nat = crate::nat::NatNetworkConfig {
                relay_key: Some(text.clone()),
                ..standing_at(&kept, &key_of(11), &[&kept, &other])
            };
            let rt = device_at(nat);
            let mut failures = Vec::new();
            for named in [&kept, &other] {
                failures.push(open(&rt, &naming(named)).await.err());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert_eq!((asks(&at_kept), asks(&at_other)), (0, 0), "{text}: a connection was made");
            for failed in failures {
                let failed = failed.expect("no error").to_string();
                assert!(failed.contains("is no key") && failed.contains("add the relay again"), "{failed}");
            }
        }
    }

    /// A door on loopback answering over a WebSocket stream, as a circuit's far end does, with
    /// no relay between: under `server`'s key, admitting `client`'s, answering each request
    /// with its own bytes and the request `slow` only after `late`.
    async fn door_over_a_websocket(
        server: &ed25519_dalek::SigningKey,
        client: &ed25519_dalek::SigningKey,
        late: Duration,
    ) -> std::net::SocketAddr {
        use kotton_net::transport::relayed::WsByteStream;
        use kotton_net::transport::{Door, HeldKeys, Openings};
        let admitted = VerifyingKey::from_bytes(&client.verifying_key().to_bytes()).unwrap();
        let door = Door::one(server, Arc::new(HeldKeys::only(Arc::new(RwLock::new(HashSet::from([admitted]))))));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let place = Openings::default().admit().unwrap();
                let conn = RelayedConnection::accept(WsByteStream::new(ws), &door, place).await.unwrap();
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

    async fn dial_over_a_websocket(
        client: &ed25519_dalek::SigningKey,
        server: [u8; 32],
        addr: std::net::SocketAddr,
    ) -> Arc<dyn crate::channel::PeerChannel> {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}")).await.unwrap();
        let conn = RelayedConnection::connect(
            kotton_net::transport::relayed::WsByteStream::new(ws),
            client,
            &server,
            &CircuitOffer::default(),
        )
        .await
        .unwrap();
        Arc::new(RelayedPeerChannel::new(conn))
    }

    /// Over a circuit's channel, through the keeper: a request given up on before its answer
    /// is read ends its link, which reads as closed, and the keeper's next request is answered
    /// over a new dial with its own answer. The request given up on is not sent again.
    #[tokio::test]
    async fn after_a_request_given_up_on_a_circuit_the_keeper_dials_again_and_is_answered_its_own_answer() {
        use crate::channel::{PeerChannel, Redial, RedialingChannel};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (server, client) = (key(41), key(42));
        let addr = door_over_a_websocket(&server, &client, Duration::from_millis(300)).await;
        let to = server.verifying_key().to_bytes();
        let first = dial_over_a_websocket(&client, to, addr).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let redial: Redial = {
            let (client, dials) = (client.clone(), Arc::clone(&dials));
            Box::new(move || {
                let (client, dials) = (client.clone(), Arc::clone(&dials));
                Box::pin(async move {
                    dials.fetch_add(1, Ordering::SeqCst);
                    Ok(dial_over_a_websocket(&client, to, addr).await)
                })
            })
        };
        let link = RedialingChannel::new(Arc::clone(&first), redial);

        let given_up = tokio::time::timeout(Duration::from_millis(50), link.request(b"slow")).await;
        assert!(given_up.is_err(), "the answer comes late: {given_up:?}");
        assert!(first.is_closed(), "the ended link reads as closed");

        assert_eq!(link.request(b"next").await.unwrap(), b"next");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "one new dial, for the ended link");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(link.request(b"after").await.unwrap(), b"after");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "the new link is kept");
    }
}

#[cfg(test)]
mod a_dial_reads_its_key {
    //! A dialer for people reads the person's key at each dial; a dialer with a key in hand
    //! proves that key.

    use super::*;
    use kotton_crypto::ed25519::VerifyingKey;
    use kotton_device_key::{DeviceKey, Held};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    /// A source the test sets: the key `[n; 32]` and its end, or nothing; and how often it was
    /// asked, and for whom.
    #[derive(Default)]
    struct Source {
        answers: Mutex<Option<(u8, i64)>>,
        asked: Mutex<Vec<String>>,
    }

    impl crate::DeviceKeys for Source {
        fn device_key_of(&self, person: &str) -> Option<Held> {
            self.asked.lock().unwrap().push(person.to_string());
            self.answers.lock().unwrap().map(|(n, until)| Held { key: DeviceKey::from_bytes(&[n; 32]), until })
        }
    }

    fn key(n: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32])
    }

    /// A peer listener on loopback under `server`, admitting `admitted`, answering each request
    /// with the `did:key` it was served as; how many connections it admitted; and a cut, which
    /// ends every connection it holds when notified.
    async fn a_peer(
        server: &ed25519_dalek::SigningKey,
        admitted: &ed25519_dalek::SigningKey,
    ) -> (PairedNode, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
        let reach = Arc::new(crate::Reachability::new(Default::default()));
        reach.stand_node(server.clone()).unwrap();
        let door = server.verifying_key().to_bytes();
        reach.serve_standing(
            &door,
            crate::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
                |peer: crate::door::Peer, _| async move { serde_json::json!(peer.did().unwrap_or("no key")) },
                serde_json::Value::String,
            ),
        );
        reach.set_of(&door).unwrap().write().unwrap().insert(VerifyingKey::from_bytes(&admitted.verifying_key().to_bytes()).unwrap());
        let listener = reach.bind_peer_listener(0).await.unwrap();
        let at = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listener.local_addr().port());
        let admitted = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&admitted);
        let cut = Arc::new(tokio::sync::Notify::new());
        let cutting = Arc::clone(&cut);
        tokio::spawn(async move {
            let _reach = reach;
            while let Some(conn) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let cutting = Arc::clone(&cutting);
                tokio::spawn(async move {
                    let peer = conn.peer().clone();
                    loop {
                        let served = conn.serve_one_request({
                            let peer = peer.clone();
                            move |_| async move { serde_json::to_vec(&peer.did().unwrap_or("no key")).unwrap() }
                        });
                        tokio::select! {
                            more = served => if !matches!(more, Ok(true)) { break },
                            _ = cutting.notified() => {
                                conn.connection().close(0u32.into(), b"cut");
                                break;
                            }
                        }
                    }
                });
            }
        });
        let node = PairedNode {
            id: "desk".into(),
            device_did: kotton_wire::did::Did::new("key", "desk"),
            public_key: door,
            paired_at: 0,
            addresses: vec![at],
            relay_url: None,
            posture: Some("full".into()),
        };
        (node, admitted, cut)
    }

    /// A node held at an address where a datagram is counted, and named at a relay address
    /// where a connection is counted: anything dialled for it is seen.
    async fn watched() -> (PairedNode, Arc<AtomicUsize>, std::net::UdpSocket) {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", tcp.local_addr().unwrap());
        let taken = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&taken);
        tokio::spawn(async move {
            while tcp.accept().await.is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let node = PairedNode {
            id: "watched".into(),
            device_did: kotton_wire::did::Did::new("key", "watched"),
            public_key: key(9).verifying_key().to_bytes(),
            paired_at: 0,
            addresses: vec![udp.local_addr().unwrap()],
            relay_url: Some(url),
            posture: Some("full".into()),
        };
        (node, taken, udp)
    }

    fn nothing_dialled(taken: &AtomicUsize, udp: &std::net::UdpSocket) -> bool {
        let mut buf = [0u8; 2048];
        udp.recv_from(&mut buf).is_err() && taken.load(Ordering::SeqCst) == 0
    }

    fn events() -> Arc<kotton_diag::EventBus> {
        Arc::new(kotton_diag::EventBus::with_default_capacity())
    }

    /// **A connection a device opens itself goes to the address held and through no relay.** To a
    /// node that answers there it is opened under the person's key; to one that does not, whose
    /// relay is known, nothing is opened and the relay hears nothing; and with no key read for the
    /// person nothing is dialled anywhere.
    #[tokio::test]
    async fn a_connection_opened_itself_is_direct_or_is_none() {
        let (person, server) = (key(3), key(4));
        let (node, admitted, _cut) = a_peer(&server, &person).await;
        let source = Arc::new(Source::default());
        *source.answers.lock().unwrap() = Some((3, i64::MAX));
        let reach = Arc::new(crate::Reachability::new(Default::default()));
        let dialer = Dialer::for_people(Arc::clone(&source) as Arc<dyn crate::DeviceKeys>, reach, events());
        dialer.connect_itself(&node, "avery").await.expect("the node answers at its address");
        assert_eq!(admitted.load(Ordering::SeqCst), 1);

        let (away, relayed, udp) = watched().await;
        assert!(away.relay_url.is_some(), "the premise: a relay is known to reach it through");
        assert!(dialer.connect_itself(&away, "avery").await.is_err());
        assert_eq!(relayed.load(Ordering::SeqCst), 0, "the relay was asked");
        let mut buf = [0u8; 2048];
        assert!(udp.recv_from(&mut buf).is_ok(), "the premise: the address held was dialled");

        let (locked, relayed, udp) = watched().await;
        *source.answers.lock().unwrap() = None;
        assert!(dialer.connect_itself(&locked, "avery").await.is_err());
        assert!(nothing_dialled(&relayed, &udp), "a dial was made with no key read");
    }

    /// **A dial reads at the dial.** A remote opened with `connect` while its person's key
    /// could be read proves that key; once the source answers nothing and the peer has ended
    /// the connection, a request on the remote is refused by its redial, which reads again and
    /// finds nothing, and the peer admits no second connection. A dial for a node nothing has
    /// been dialled to is refused before any address is dialled, with nothing read and at or
    /// after the time the read gives. Each dial asks the source again, for the person the
    /// connect names.
    #[tokio::test]
    async fn a_dial_for_a_person_reads_the_key_at_the_dial() {
        let (person, server) = (key(3), key(4));
        let (node, admitted, cut) = a_peer(&server, &person).await;
        let source = Arc::new(Source::default());
        *source.answers.lock().unwrap() = Some((3, i64::MAX));
        let dialer = Dialer::for_people(
            Arc::clone(&source) as Arc<dyn crate::DeviceKeys>,
            Arc::new(crate::Reachability::new(Default::default())),
            events(),
        );

        let remote = dialer.connect(node.clone(), "avery").await.expect("connected while the key is read");
        assert_eq!(admitted.load(Ordering::SeqCst), 1, "the connect's one connection");
        assert_eq!(*source.asked.lock().unwrap(), vec!["avery"], "the connect read the person's key");

        *source.answers.lock().unwrap() = None;
        cut.notify_waiters();
        let mut refused = None;
        for _ in 0..100 {
            match remote.send_sealed(kotton_wire::ipc::SealedVerb::NodeRelay { user_id: "avery".into() }).await {
                Err(e) if format!("{e:#}").contains("no device key is read") => {
                    refused = Some(e);
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        assert!(refused.is_some(), "a request on the remote was not refused by its redial");
        assert_eq!(admitted.load(Ordering::SeqCst), 1, "the redial reached the peer with nothing read");
        assert!(source.asked.lock().unwrap().len() >= 2, "the redial asked the source again");

        let (watched, taken, udp) = watched().await;
        let asked = source.asked.lock().unwrap().len();
        assert!(open_channel(&dialer, &watched, "avery").await.is_err());
        assert!(nothing_dialled(&taken, &udp), "an address was dialled with nothing read");
        let now = kotton_common::time::now_secs();
        *source.answers.lock().unwrap() = Some((3, now));
        let ended = open_channel(&dialer, &watched, "avery").await.err().expect("a dial at the time");
        assert!(ended.to_string().contains("past its time"), "{ended}");
        assert!(nothing_dialled(&taken, &udp), "an address was dialled with the key past its time");
        let asked = source.asked.lock().unwrap()[asked..].to_vec();
        assert_eq!(asked, vec!["avery"; 2], "each dial asked the source for the person named");
    }

    /// **A dialer with a key in hand proves that key and asks no source.**
    #[tokio::test]
    async fn a_dialer_with_a_key_in_hand_proves_that_key() {
        let (operator, server) = (key(5), key(6));
        let (node, _, _) = a_peer(&server, &operator).await;
        let dialer = Dialer::with_key_in_hand(operator.clone(), "lee", Arc::new(crate::Reachability::new(Default::default())), events());
        let (opened, _) = open_channel(&dialer, &node, "a-pool").await.expect("admitted under the key in hand");
        let named = kotton_crypto::DidKeyMethod::from_public_key_bytes(&operator.verifying_key().to_bytes()).unwrap().to_string();
        assert_eq!(opened.request(b"null").await.unwrap(), serde_json::to_vec(&named).unwrap());
        assert!(matches!(dialer.proves, Proves::KeyInHand { .. }), "a dialer with a key in hand holds no source");
    }
}

#[cfg(test)]
mod an_introductions_answer {
    use super::*;
    use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};

    fn said(answer: &UserResponse) -> String {
        introduced_at(&serde_json::to_vec(answer).unwrap()).expect_err("a refusal was read as an address").to_string()
    }

    /// **The far device's `Error` to `Introduce` is printed as data and to the
    /// bound, what did not read as an answer too, and an answer not asked for
    /// by its name and no field** (how another node's text is printed; how an
    /// answer not asked for is said).
    #[test]
    fn a_refused_introduction_is_printed_as_data_and_to_the_bound() {
        let long = "i".repeat(MAX_SAID_CHARS + 5);
        for text in ["no `door`\nhere", long.as_str()] {
            let refused = said(&UserResponse::Error { message: text.to_string() });
            assert_eq!(refused, format!("introduction refused: {}", quoted_cut(text)));
            assert!(!refused.contains('\n') && !refused.contains(text), "{refused}");
        }
        assert_eq!(said(&UserResponse::Error { message: "no `door`\nhere".into() }), "introduction refused: `no \\u{60}door\\u{60}\\nhere`");
        assert_eq!(said(&UserResponse::VaultFull { held: 17, quota: 9 }), "introduction answered `VaultFull`");
        let unread = introduced_at(b"{\"no `door`\": 1}").expect_err("no answer was read").to_string();
        assert!(unread.starts_with("the introduction's answer did not read: `"), "{unread}");
        assert!(!unread.contains("no `door`"), "{unread}");
        let at = introduced_at(&serde_json::to_vec(&UserResponse::Introduced { addr: "127.0.0.1:9".into() }).unwrap());
        assert_eq!(at.unwrap(), "127.0.0.1:9".parse::<std::net::SocketAddr>().unwrap());
    }
}

#[cfg(test)]
mod whose_relay_key_a_dial_presents {
    //! The relay key a relayed dial presents: a dial for a person presents that person's, and a
    //! dial with a key in hand its operator's; none presents a key chosen across the people this
    //! device holds.

    use super::*;
    use crate::relay_keys::RelayId;
    use kotton_net::rendezvous::AdmissionKey;
    use kotton_wire::rendezvous::RelayAdmission;

    const R: RelayId = [1u8; 32];
    const Q: RelayId = [2u8; 32];
    const OWN: &str = "http://own.relay:7700";
    const THEIRS: &str = "http://their.relay:7700";

    fn k(b: u8) -> AdmissionKey {
        AdmissionKey::from_bytes([b; 32])
    }

    /// A source that reads no key: the choice of what a dial presents asks it nothing.
    struct NoKeys;

    impl crate::DeviceKeys for NoKeys {
        fn device_key_of(&self, _: &str) -> Option<kotton_device_key::Held> {
            None
        }
    }

    /// A paired node, under `[n; 32]`, that named `relay` as where it reserves.
    fn naming(n: u8, relay: &str) -> PairedNode {
        let key = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        PairedNode {
            id: format!("node-{n}"),
            device_did: kotton_crypto::DidKeyMethod::from_public_key_bytes(&key).unwrap(),
            public_key: key,
            paired_at: 0,
            addresses: vec![],
            relay_url: Some(relay.to_string()),
            posture: None,
        }
    }

    /// What `node` handed `user` for its relay `relay` at `url`: the key that opens, as a vault
    /// hands its tenant.
    fn handed(reach: &crate::Reachability, user: &str, node: &PairedNode, url: &str, relay: &RelayId, key: u8) {
        let admission = RelayAdmission { present: kotton_wire::ipc::SecretText::new(k(key).to_text()), offer: None };
        reach.relay_keys().learn(user, &node.public_key, false, url, relay, Some(&admission));
    }

    /// **Two people's dials each present their own relay key.** This device stands at relay `R`.
    /// Sam holds an invite there and Jo *mine*, which ranks above it and is the machine's pick;
    /// Al holds only the key that opens, which a vault handed; Cy holds nothing and was handed
    /// nothing. Each dials a node that names this device's own relay: Sam's dial presents Sam's
    /// key and Jo's Jo's, Al's the key that opens, Cy's none. At a relay another node named, Dee's
    /// dial presents what that node handed Dee, and Sam's, handed nothing there, presents none.
    /// A dial with Lee's credential in hand, at this device's own relay, which Lee does not
    /// operate, presents none of theirs.
    #[test]
    fn two_peoples_dials_each_present_their_own_relay_key() {
        let nat = crate::nat::NatNetworkConfig { relay_url: OWN.into(), relay_key: Some(hex::encode(R)), ..Default::default() };
        let reach = Arc::new(crate::Reachability::new(nat.clone()));
        let config = NatConfig::from(&nat);
        let ring = reach.relay_keys();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.hold_as_operator("jo", &R, None, k(3), Some(k(4)));
        let vault = naming(7, OWN);
        handed(&reach, "al", &vault, OWN, &R, 5);
        assert!(ring.standing_key("jo", &R).is_some_and(|(_, tier)| tier > ring.standing_key("sam", &R).unwrap().1), "jo's key does not rank above sam's");

        let dialer = Dialer::for_people(Arc::new(NoKeys), Arc::clone(&reach), Arc::new(kotton_diag::EventBus::with_default_capacity()));
        let at_own = naming(8, OWN);
        for (person, key) in [("sam", Some(k(1))), ("jo", Some(k(3))), ("al", Some(k(5))), ("cy", None)] {
            assert_eq!(presenting_on_a_relayed_dial(&dialer, &at_own, person, &nat, &config), key, "{person}'s dial at this device's own relay");
        }
        assert_eq!(presenting_on_a_relayed_dial(&dialer, &vault, "al", &nat, &config), Some(k(5)), "al's dial to the vault that handed the key");

        let elsewhere = naming(9, THEIRS);
        handed(&reach, "dee", &elsewhere, THEIRS, &Q, 9);
        assert_eq!(presenting_on_a_relayed_dial(&dialer, &elsewhere, "dee", &nat, &config), Some(k(9)), "dee's dial did not present what the node handed dee");
        assert_eq!(presenting_on_a_relayed_dial(&dialer, &elsewhere, "sam", &nat, &config), None, "sam's dial at a relay a node named presented a key sam was not handed");

        let lees = Dialer::with_key_in_hand(
            ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
            "lee",
            Arc::clone(&reach),
            Arc::new(kotton_diag::EventBus::with_default_capacity()),
        );
        assert_eq!(presenting_on_a_relayed_dial(&lees, &at_own, "", &nat, &config), None, "a dial with a key in hand presented a key another person holds");
    }

    /// **A dial with a key in hand for a person presents that person's relay key.** This device
    /// stands at relay `R`, where Sam holds an invite; a node that names this relay handed a dial
    /// with Sam's credential in hand another key there. A dial with Sam's device key in hand, at
    /// this device's own relay, presents the key Sam holds, as Sam's dial for people does; an
    /// operator's dial with Sam's credential there presents what it was handed. It dials for Sam
    /// alone, and proves the one copy of the key its holder shares: so does each clone of it,
    /// and none holds the key once let go.
    #[test]
    fn a_dial_with_a_key_in_hand_for_a_person_presents_that_persons_relay_key() {
        let nat = crate::nat::NatNetworkConfig { relay_url: OWN.into(), relay_key: Some(hex::encode(R)), ..Default::default() };
        let reach = Arc::new(crate::Reachability::new(nat.clone()));
        let config = NatConfig::from(&nat);
        let ring = reach.relay_keys();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        let at_own = naming(8, OWN);
        let admission = RelayAdmission { present: kotton_wire::ipc::SecretText::new(k(5).to_text()), offer: None };
        ring.learn_on_a_dial_in_hand("sam", &at_own.public_key, OWN, &R, Some(&admission));

        let key = Arc::new(kotton_device_key::DeviceKey::from_bytes(&[14; 32]));
        let sams = Dialer::for_person_with_key_in_hand(
            Arc::clone(&key),
            "sam",
            Arc::clone(&reach),
            Arc::new(kotton_diag::EventBus::with_default_capacity()),
        );
        let for_people = Dialer::for_people(Arc::new(NoKeys), Arc::clone(&reach), Arc::new(kotton_diag::EventBus::with_default_capacity()));
        assert_eq!(presenting_on_a_relayed_dial(&for_people, &at_own, "sam", &nat, &config), Some(k(1)), "the control: sam's dial for people");
        assert_eq!(presenting_on_a_relayed_dial(&in_hand(&reach, "sam", 11), &at_own, "", &nat, &config), Some(k(5)), "the control: an operator's dial with sam's credential");
        assert_eq!(
            presenting_on_a_relayed_dial(&sams, &at_own, "sam", &nat, &config),
            Some(k(1)),
            "a dial with sam's key in hand did not present the key sam holds at this device's own relay"
        );
        assert!(
            std::ptr::eq(dial_key(&sams, "sam").unwrap().key(), key.signing_key()),
            "the dial did not prove the one copy of the key its holder shares"
        );
        assert!(dial_key(&sams, "jo").is_err(), "a dial for another person was not refused");

        assert_eq!(Arc::strong_count(&key), 2, "the dialer does not hold the key its holder shares");
        let redial = sams.clone();
        assert_eq!(Arc::strong_count(&key), 3, "a clone of the dialer does not hold the one copy");
        assert!(
            std::ptr::eq(dial_key(&redial, "sam").unwrap().key(), key.signing_key()),
            "a clone's dial proved a copy of its own"
        );
        drop((sams, redial));
        assert_eq!(Arc::strong_count(&key), 1, "a dialer let go still holds the key");
    }

    /// A dialer with `operator`'s credential in hand.
    fn in_hand(reach: &Arc<crate::Reachability>, operator: &str, seed: u8) -> Dialer {
        Dialer::with_key_in_hand(
            ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
            operator,
            Arc::clone(reach),
            Arc::new(kotton_diag::EventBus::with_default_capacity()),
        )
    }

    /// **Each operator's dial presents what that operator's dial was handed, and nothing is kept
    /// under the empty name.** Lee and Jo each keep an operator's credential on this device. Each
    /// dials, with the credential in hand and naming the empty pool, a vault that reserves at
    /// relay `Q` and hands each a different key that opens. Each one's next dial there presents
    /// what that one was handed; Mo, who dialled it with no answer kept, presents none. Nothing is
    /// held under the node's name, nothing is read there, and neither operator holds a key at `Q`
    /// from the answer. The two kinds of dial keep apart: Lee's dial for people to that vault
    /// presents none of what Lee's dial in hand was handed, and learns no relay for it; and where
    /// another node hands Lee's dial for people a key, Lee's dial in hand to it presents none.
    #[test]
    fn each_operators_dial_presents_what_that_operator_was_handed() {
        let nat = crate::nat::NatNetworkConfig { relay_url: OWN.into(), relay_key: Some(hex::encode(R)), ..Default::default() };
        let reach = Arc::new(crate::Reachability::new(nat.clone()));
        let config = NatConfig::from(&nat);
        let ring = reach.relay_keys();
        let vault = naming(7, THEIRS);
        for (operator, key) in [("lee", 5), ("jo", 6)] {
            let admission = RelayAdmission { present: kotton_wire::ipc::SecretText::new(k(key).to_text()), offer: None };
            ring.learn_on_a_dial_in_hand(operator, &vault.public_key, THEIRS, &Q, Some(&admission));
        }

        for (operator, seed, key) in [("lee", 11, Some(k(5))), ("jo", 12, Some(k(6))), ("mo", 13, None)] {
            let dialer = in_hand(&reach, operator, seed);
            assert_eq!(presenting_on_a_relayed_dial(&dialer, &vault, "", &nat, &config), key, "{operator}'s dial with the credential in hand");
        }
        let node = crate::relay_keys::THE_NODE;
        assert_eq!(ring.at(node, &Q).present, None, "a key was held under the node's name");
        assert_eq!(ring.present_for_peer(node, &vault.public_key, THEIRS), None, "what an operator's dial was handed was kept under the node's name");
        for operator in ["lee", "jo"] {
            assert_eq!(ring.at(operator, &Q).present, None, "{operator} holds a key from a dial with the credential in hand");
        }

        let for_people = Dialer::for_people(Arc::new(NoKeys), Arc::clone(&reach), Arc::new(kotton_diag::EventBus::with_default_capacity()));
        assert_eq!(presenting_on_a_relayed_dial(&for_people, &vault, "lee", &nat, &config), None, "lee's dial for people presented what lee's dial in hand was handed");
        assert_eq!(ring.relay_of("lee", &vault.public_key, THEIRS), None, "lee's dial for people reads the relay lee's dial in hand learned");
        assert_eq!(ring.told_relay("lee", &vault.public_key), None, "lee's dial for people reads the relay lee's dial in hand learned");
        let other = naming(10, THEIRS);
        handed(&reach, "lee", &other, THEIRS, &Q, 8);
        assert_eq!(presenting_on_a_relayed_dial(&for_people, &other, "lee", &nat, &config), Some(k(8)), "the control");
        assert_eq!(presenting_on_a_relayed_dial(&in_hand(&reach, "lee", 11), &other, "", &nat, &config), None, "lee's dial in hand presented what lee's dial for people was handed");
    }
}
