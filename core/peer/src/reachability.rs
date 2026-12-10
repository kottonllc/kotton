// SPDX-License-Identifier: AGPL-3.0-or-later
//! Being reachable: the inbound half of the mesh.
//!
//! [`nat`](crate::nat) is how this device reaches another one. This is how it
//! arranges to *be* reached — the QUIC socket peers dial, and the relay
//! reservation that carries a circuit when nothing direct works.
//!
//! Two pieces of state — the live NAT config and the relay-changed signal — are
//! here and not on `DeviceRuntime`, where every method could reach them though
//! only these tasks use them. They are one
//! piece of state with one lifetime, and it is peer authority: reachability is
//! about which of a user's devices can find this one, not about the machine.
//!
//! # What stays behind
//!
//! The accept loop for the directly-bound socket is still
//! `DeviceRuntime::spawn_accept_loop`: it ends the loop on device shutdown and
//! publishes to the device's event bus, so it is device lifecycle. This module
//! hands back a bound [`Listener`] and lets the device drive it. The relayed
//! circuits are served here because their loop is the reservation's — it
//! reconnects when the relay changes, and there is no reservation to serve
//! without one.
//!
//! # Standings
//!
//! A node's doors answer under a table of standings: each a key, its own live set, its own
//! admission, the handler that serves it, and an identity the table gives it when it is
//! registered and again when it is given a handler. The door the peer listener and a link a
//! carrier hands in are answered at is built when the table changes and kept, so a connection
//! costs no work that grows with the count of standings. A connection names the standing that
//! admitted it by its key and its identity, and is served only where that standing is the one
//! registered now. Each reservation is made for one standing and is known by its identity: a
//! standing registered again, or given another handler, has its reservations made again, and
//! one a change did not touch keeps its own. A table change wakes the reservation loop by a
//! wake of its own, which ends no reservation; only a change of relay ends them all. A
//! standing is in a door and holds reservations only once it is served: until then a caller
//! under its key reads what a caller under a key no door holds reads.
//!
//! The table holds more standings than a door does. The kept door holds the first
//! [`MAX_DOOR_KEYS`] served standings in the order they came to stand
//! ([`Reachability::stand_node`], [`Reachability::stand_person`]),
//! not the order they were served; one past the bound holds its reservations, and takes a place
//! in the door when one leaves, or gives its place up to one that stood before it and is served
//! after it. At a node that holds people
//! the kept door is padded ([`Door::padded`]), so a first frame there costs [`MAX_DOOR_KEYS`]
//! trials whatever the table holds. A node that holds no people (a vault) holds one standing,
//! its own, under its operational key; a node told it holds people
//! ([`Reachability::holds_people`]) holds none of its own, and one standing for each person
//! who stands there, under that person's device key.
//!
//! A standing is of one of two kinds, by type. A node's own stands under its bare key, with no
//! person and no time ([`Reachability::stand_node`]); it is asked for by its key. A person's
//! stands under their device key, with the time the read gave ([`Reachability::stand_person`]);
//! it is asked for by its person, and a person holds one standing at a time. A person's key is
//! held here only inside that person's standing: the standing's one copy, shared with the kept
//! door, its reservations and their tasks, and let go of when the standing leaves. A standing
//! past its time leaves ([`Reachability::drop_ended`]): at a timer of the listener's own, at
//! each hand-out of the kept door, at each reconcile and at each dial for a person, whichever
//! meets the time first; and nothing past its time is served in the meantime.
//!
//! # What a relay learns
//!
//! A reservation stands **per paired peer**, under the handle only that peer
//! derives — see [`crate::rendezvous`]. A relay keeps no address for a label and
//! answers none, so nothing here publishes where this device is.

use kotton_wire::ipc::{RelayReadout, RelayState};
use crate::door::PeerHandler;
use crate::nat::NatNetworkConfig;
use crate::rendezvous;
use crate::relay_keys::{relay_id, RelayId, RelayKeyring, StandsAs};
use anyhow::Result;
use ed25519_dalek::SigningKey;
use kotton_net::transport::relay_channel::NotStood;
use kotton_net::transport::quic::{Doors, QuicDoorListener};
use kotton_net::transport::relayed::MAX_DOOR_KEYS;
use kotton_net::transport::{
    Admission, Door, DoorStanding, HeldKeys, Openings, Pads, Place, RelayClient, RelayedConnection, RelayedInbound,
};
use kotton_sys::net::TransportError;
use kotton_net::rendezvous::AdmissionKey;
use kotton_device_key::{DeviceKey, Ends, Held};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use kotton_crypto::ed25519::VerifyingKey;
use std::time::Duration;

/// Reconnect interval after a relay reservation drops (e.g. the relay restarts).
const RELAY_RECONNECT_INTERVAL: Duration = Duration::from_secs(5);

/// How often the reservation set is reconciled against the paired-peer set and
/// the current epoch.
///
/// One second, because a newly paired peer must be able to dial straight away:
/// the reservation under its handle is the *only* way in — there is no durable
/// one — and it did not exist a moment ago. Thirty seconds would leave a gap a
/// durable reservation would quietly cover. The check is a set comparison and a few key derivations; the network
/// is touched only when something changed. Well under the two-epoch window, so
/// an epoch boundary crossed between checks never leaves the device undialable.
const RESERVATION_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

/// The longest the listener's timer sleeps between looks at the table, in seconds, so a wall
/// clock set back or forward is met within it.
const TIMER_LOOKS_WITHIN_SECS: i64 = 60;

/// This device's reachability: the state and the tasks that keep its paired
/// peers able to open a connection to it.
///
/// Configuration is live rather than boot-time. A runtime `relay set` calls
/// [`reconfigure`](Self::reconfigure) and the inbound reservation moves to the new relay without a restart — which is what
/// lets a device boot with no relay at all and become reachable afterwards.
/// One contact pair's mailbox: where a message from them lands, and who may
/// land it.
///
/// The identity keys are the user's and the contact's — the same pair
/// `dm_encrypt` runs its ECDH over — because a message is between *people*.
/// What the circuit's handshake is under, on both ends, is the pair's key for the
/// epoch (`dm_door`), derived from those two and opening nothing: that is what
/// lets a vault handed the same keys answer this door identically
/// ([`DmDoor`]), while *who wrote* is proved inside the seal.
pub struct DmInbox {
    /// The person whose contact the door is for: its reservation stands as them, and
    /// presents the relay key they hold ([`crate::relay_keys::StandsAs::Person`]).
    pub person: String,
    /// The user's identity signing key: derives the door for each epoch. Never
    /// presented inside the circuit.
    pub own_identity: SigningKey,
    /// The contact's identity key: derives the one key each epoch's door
    /// admits, and is what the handler holds the message's signature to.
    pub contact_pub: [u8; 32],
    /// Serves what arrives. One pair, one handler, one verb.
    pub handler: PeerHandler,
}

/// One door held on someone's behalf: a pair handle for one
/// epoch, handed to this node by a device that derived it. A vault holds these
/// for a person whose devices may all be asleep; it can answer the door and
/// open nothing behind it. Its reservation stands as the node
/// ([`crate::relay_keys::StandsAs::Node`]): it presents the key held under the node's
/// name and no person's.
pub struct DmDoor {
    pub epoch: u64,
    /// Reserves the label, and is the key a served circuit's handshake answers under.
    pub handle: kotton_crypto::PairHandle,
    /// The one key the door admits: the contact's handle for the same epoch.
    pub admit: [u8; 32],
    pub handler: PeerHandler,
}

/// One standing of this node's doors: a key they answer under, whom they admit under it, what
/// serves a connection admitted under it, and the identity the table gave it. Registered,
/// replaced and removed by calls ([`Reachability::stand_node`], [`Reachability::stand_person`],
/// [`Reachability::replace`], [`Reachability::withdraw`], [`Reachability::withdraw_person`]).
#[derive(Clone)]
struct Standing {
    /// Given by the table when the standing is registered and again when it is given a
    /// handler, and never given twice: a connection names the standing that admitted it by
    /// this beyond its key, and each of its reservations is known by it.
    id: u64,
    /// The Ed25519 key whose Montgomery form a door answers under, on a circuit and at the peer
    /// listener alike, and whose it is.
    holds: Holds,
    /// The live set of keys admitted under this standing: raw Ed25519 public keys, consulted
    /// at every handshake that opens under its key, so removing one refuses it at its next
    /// connection without a restart. It answers two questions that must not diverge: who may
    /// connect under this key, and who this node announces itself to under it.
    set: Arc<RwLock<HashSet<VerifyingKey>>>,
    /// What lets a door admit, under this key, a device it was never told about: the identity
    /// tips hosted, the recovery authorities they committed, and the verdicts the handshake
    /// hands the request handler to persist.
    admission: Admission,
    /// Whom a door admits under this key: `set` and `admission`, asked at every connection.
    admits: Arc<HeldKeys>,
    /// What serves a connection admitted under this key; none until one is given
    /// ([`Reachability::serve_standing`], [`Reachability::serve_person`]).
    handler: Option<PeerHandler>,
}

/// The key a standing answers under, and whose it is.
#[derive(Clone)]
enum Holds {
    /// A node's own bare key: no person and no time.
    Node(SigningKey),
    /// A person's device key and the time the read gave with it. The key is the standing's
    /// one copy: what is made from the standing shares it, and it is let go of when the
    /// standing and all that was made from it end.
    Person { person: String, key: Arc<DeviceKey>, ends: Ends },
}

impl Holds {
    fn signing(&self) -> &SigningKey {
        match self {
            Holds::Node(key) => key,
            Holds::Person { key, .. } => key.signing_key(),
        }
    }

    /// What a reservation made from the standing answers under: the node's key, or the
    /// person's one copy shared.
    fn responder(&self) -> Responder {
        match self {
            Holds::Node(key) => Responder::Bare(Box::new(key.clone())),
            Holds::Person { key, .. } => Responder::Person(Arc::clone(key)),
        }
    }

    fn person(&self) -> Option<&str> {
        match self {
            Holds::Node(_) => None,
            Holds::Person { person, .. } => Some(person),
        }
    }

    /// The time a person's standing ends, where it has one.
    fn until(&self) -> Option<i64> {
        match self {
            Holds::Person { ends: Ends::Until(until), .. } => Some(*until),
            _ => None,
        }
    }

    /// Whether the standing serves at `now`: a node's and a person's with no sealed copy always,
    /// a person's with a time only before it.
    fn live_at(&self, now: i64) -> bool {
        match self {
            Holds::Node(_) => true,
            Holds::Person { ends, .. } => ends.live_at(now),
        }
    }
}

/// The key a reservation's door answers under: a bare key (a node's own, or a contact door's
/// pair key), or a person's device key, shared with the standing it was made from.
#[derive(Clone)]
enum Responder {
    Bare(Box<SigningKey>),
    Person(Arc<DeviceKey>),
}

impl Responder {
    fn key(&self) -> &SigningKey {
        match self {
            Responder::Bare(key) => key,
            Responder::Person(key) => key.signing_key(),
        }
    }
}

impl Standing {
    fn public(&self) -> [u8; 32] {
        self.holds.signing().verifying_key().to_bytes()
    }

    /// Whether this is a node's own standing under `key`: what every by-key function matches. A
    /// person's standing is asked for by its person, never by its key.
    fn is_node_under(&self, key: &[u8; 32]) -> bool {
        self.holds.person().is_none() && &self.public() == key
    }
}

/// The standing an introduction is asked under: the node's own, by its key, or a person's, by
/// the person ([`Reachability::listen_introduced_for`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whom {
    Node([u8; 32]),
    Person(String),
}

impl Whom {
    fn is(&self, standing: &Standing) -> bool {
        match self {
            Whom::Node(key) => standing.is_node_under(key),
            Whom::Person(person) => standing.holds.person() == Some(person.as_str()),
        }
    }
}

/// What a person's standing is now ([`Reachability::person_standing`]): the identity the table
/// gave it, the Ed25519 public key its doors answer under, and its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersonStanding {
    pub id: u64,
    pub public: [u8; 32],
    pub ends: Ends,
}

impl PersonStanding {
    /// The time the standing leaves at, where it has one: `None` for a person with no sealed
    /// copy, whose standing has no time.
    pub fn until(&self) -> Option<i64> {
        match self.ends {
            Ends::Until(until) => Some(until),
            Ends::NoSealedCopy => None,
        }
    }
}

/// The standings of a node's doors and the door built from them, under one lock, shared with
/// every source of doors it hands a listener.
struct Table {
    /// In the order they came to stand.
    standings: Vec<Standing>,
    /// The door the peer listener and a link a carrier hands in are answered at: built from
    /// `standings` at each change of the table and kept ([`door_of`]).
    door: Arc<Door>,
    /// The earliest time among the standings, kept beside the door so a hand-out of it
    /// compares once.
    earliest: Option<i64>,
    /// Made once, when the node is told it holds people ([`Reachability::holds_people`]); in
    /// every door built from the table after that.
    pads: Option<Pads>,
    /// Whether the node has said the listener is full since it last had room.
    said_full: bool,
}

impl Table {
    /// Build the kept door again from the standings, and say once that the listener is full
    /// where a served standing has no place in it.
    fn rebuild(&mut self) {
        self.door = Arc::new(door_of(&self.standings, self.pads.as_ref()));
        self.reckon();
        let served = self.standings.iter().filter(|s| s.handler.is_some()).count();
        if served > MAX_DOOR_KEYS {
            if !self.said_full {
                tracing::info!(served, bound = MAX_DOOR_KEYS, "the peer listener is full; a standing past its bound waits for a place");
                self.said_full = true;
            }
        } else {
            self.said_full = false;
        }
    }

    /// Read the earliest time among the standings again.
    fn reckon(&mut self) {
        self.earliest = self.standings.iter().filter_map(|s| s.holds.until()).min();
    }
}

/// The time a standing's end is compared with, in Unix seconds.
type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The table, and what a change of it wakes, shared with each source of doors, each
/// reservation that is a standing's, the listener's timer and each introduced listener.
struct Shared {
    table: RwLock<Table>,
    /// One clock: custody's ([`kotton_common::time::now_secs`]).
    clock: Clock,
    /// Wakes the reservation loop to reconcile at a change of the table. It ends no
    /// reservation: those of a standing the change did not touch keep running.
    standings_changed: tokio::sync::Notify,
    /// Moved at every change of the table and every change of a standing's time: the
    /// listener's timer is set again, and an introduced listener looks whether its standing
    /// is still there.
    moved: tokio::sync::watch::Sender<u64>,
}

impl Shared {
    fn now(&self) -> i64 {
        (self.clock)()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Table> {
        self.table.read().unwrap()
    }

    /// Wake the reservation loop and move the watch: the table changed.
    fn changed(&self) {
        self.standings_changed.notify_one();
        self.moved_only();
    }

    /// Move the watch alone: a standing's time changed and no door did.
    fn moved_only(&self) {
        self.moved.send_modify(|n| *n = n.wrapping_add(1));
    }
}

type Standings = Arc<Shared>;

pub struct Reachability {
    /// The standings this node's doors answer under, each a key, its live set, its admission,
    /// its handler and its identity, and the door built from them. The peer listener and a link
    /// a carrier hands in are answered at the kept door; each reservation is made from a
    /// standing.
    standings: Standings,

    /// Where the identities the table gives come from.
    next_id: AtomicU64,

    /// Whether the listener's timer runs: started at the first [`Self::stand_person`].
    timer_started: AtomicBool,

    /// The reservations held now, by slot (`"<relay> <label> <standing>"`), each the task that
    /// holds it. Written by the reservation loop alone.
    reservations: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,

    /// The live reachability config — the source of truth both the dial side and
    /// the tasks here read, so a change takes effect without a restart.
    nat: RwLock<NatNetworkConfig>,

    /// Where this device's peer listener actually bound — read back off the
    /// socket, never copied from the config that asked for it. `None` until
    /// [`bind_peer_listener`](Self::bind_peer_listener) returns.
    ///
    /// It exists because a device has to be able to *say* where it is reached,
    /// and the two other places that claimed to know were both wrong: the
    /// configured port is `None` on a node whose listener was started by an
    /// explicit call, and a bind on port 0 has no configured port at all. The
    /// socket is the only thing that knows.
    peer_listen_addr: RwLock<Option<SocketAddr>>,

    /// Signals the always-running reservation listener to reconnect: every reservation ends
    /// and is made again at the new relay. This is the load-bearing inbound path: it needs only
    /// the relay URL. A change of the table never uses it ([`Shared::standings_changed`]).
    relay_changed: tokio::sync::Notify,

    /// The reservations whose control socket is open on the relay right now,
    /// by fingerprint — what [`relay_readout`](Self::relay_readout) counts as
    /// *live*. A holder inserts itself once the relay has accepted the
    /// reservation and removes itself when it ends; the reconcile loop drops
    /// whatever it aborts, since an aborted task runs no cleanup.
    relay_live: Arc<RwLock<HashSet<String>>>,

    /// How many reservations the last reconcile wanted held — the denominator
    /// of the readout.
    relay_wanted: std::sync::atomic::AtomicUsize,

    /// The per-pair mailboxes this node answers for its users' contacts.
    ///
    /// A separate door, not a second check on the device door: each entry is
    /// reserved under an address only the two identity keys derive, admits
    /// exactly one key at the handshake, and serves a handler that decodes
    /// `ContactRequest` — one verb. So a contact is not refused a storage verb;
    /// there is no storage verb at the address they can reach.
    ///
    /// The daemon owns what is in here (it knows users and contacts); this crate
    /// owns the epochs and the reservations, exactly as it does for devices.
    dm_inboxes: Arc<RwLock<Vec<DmInbox>>>,
    /// Doors handed to this node to hold for someone else. Held
    /// by epoch: the reconcile reserves the current and previous one, exactly
    /// as it does for a mailbox this node derives itself.
    dm_doors: Arc<RwLock<Vec<DmDoor>>>,

    /// The relay admission keys this device holds, by relay
    /// ([`crate::relay_keys`]). Read at every reservation and circuit this
    /// reachability makes.
    relay_keys: crate::relay_keys::RelayKeyring,

    /// Each relay this device stands at, with where its stands go now: written by the
    /// reservation loop alone, and read by every open made through one of them
    /// ([`open_at`](Self::open_at)), so a device's stands and opens at a relay go to one address.
    /// In memory only, and emptied when the relay changes.
    stands_at: RwLock<Vec<StandsAt>>,

    /// The places a link a carrier hands in is held in before it is admitted
    /// ([`answer_link`](Self::answer_link)): of the peer listener's size, and kept for links
    /// alone, so links and the listener's own connections hold no place of the other's.
    link_openings: Openings,
}

/// One relay this device stands at: the address it keeps for it, the key on record for it, and
/// its addresses with the one its stands go to now.
#[derive(Clone)]
struct StandsAt {
    kept: String,
    key: KeyOnRecord,
    addresses: Arc<RelayAddresses>,
}

/// No open is made through a relay this device stands at whose key on record is no key
/// ([`Reachability::open_at`]): nothing is dialled until the relay is added again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyIsNoKey;

impl std::fmt::Display for KeyIsNoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the relay's key on record is no key, so no open is made through it; add the relay again")
    }
}

impl std::error::Error for KeyIsNoKey {}

/// Where an open through a relay is made, and the relay's key its channel is held to
/// ([`Reachability::open_at`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAt {
    /// The address dialled.
    pub address: String,
    /// The key the channel there completes under, or none where the open is made at the address
    /// as named.
    pub holding: Option<RelayId>,
}

impl Reachability {
    /// Build the handle from the device's boot config. It holds no standing: one is
    /// registered by [`stand_node`](Self::stand_node) or [`stand_person`](Self::stand_person),
    /// and a door built before then answers under no key.
    pub fn new(nat: NatNetworkConfig) -> Self {
        Self::on_clock(nat, Arc::new(kotton_common::time::now_secs))
    }

    /// [`Self::new`], with the standings' ends compared with `clock`.
    #[cfg(test)]
    pub(crate) fn with_clock(nat: NatNetworkConfig, clock: Clock) -> Self {
        Self::on_clock(nat, clock)
    }

    fn on_clock(nat: NatNetworkConfig, clock: Clock) -> Self {
        Self {
            standings: Arc::new(Shared {
                table: RwLock::new(Table {
                    standings: Vec::new(),
                    door: Arc::new(door_of(&[], None)),
                    earliest: None,
                    pads: None,
                    said_full: false,
                }),
                clock,
                standings_changed: tokio::sync::Notify::new(),
                moved: tokio::sync::watch::Sender::new(0),
            }),
            next_id: AtomicU64::new(1),
            timer_started: AtomicBool::new(false),
            reservations: Mutex::new(HashMap::new()),
            nat: RwLock::new(nat),
            peer_listen_addr: RwLock::new(None),
            relay_changed: tokio::sync::Notify::new(),
            relay_live: Arc::new(RwLock::new(HashSet::new())),
            relay_wanted: std::sync::atomic::AtomicUsize::new(0),
            dm_inboxes: Arc::new(RwLock::new(Vec::new())),
            dm_doors: Arc::new(RwLock::new(Vec::new())),
            relay_keys: crate::relay_keys::RelayKeyring::default(),
            stands_at: RwLock::new(Vec::new()),
            link_openings: Openings::for_listener(),
        }
    }

    /// Where an open through the relay at `named`, the address the far side named, is made.
    ///
    /// The relays this device stands at are the ones its live config names ([`held_relays`]):
    /// the relay it stands at now, and the one it is leaving while the forwarding window is
    /// open. Where `named` is the kept address or an address of the list of one of them:
    /// - with its key on record, the open is made at the address that relay's stands go to now,
    ///   in a channel held to that key, so a channel that completes under another key is closed
    ///   before anything is asked (kotton-protocol, "An address says its kind, and a key may have
    ///   more than one": a device that stands at a relay connects to it at one of its addresses at
    ///   a time). Where the reservation loop holds no record of that relay yet, the stands are at
    ///   the kept address, and the open is made there. While the stands are trying the list's
    ///   other addresses, this waits for that to end and answers where they went; it holds nothing
    ///   while the open dials, so opens do not wait on one another;
    /// - with a key on record that is no key, no open is made ([`KeyIsNoKey`]);
    /// - with no key on record, the open is made at `named`, holding nothing.
    ///
    /// Any other address is dialled as named, holding nothing. Read at each attempt; it never
    /// makes a record, and an open that fails tries no other address. The key presented there is
    /// chosen on `named` by the caller, and nothing here is stored.
    pub async fn open_at(&self, named: &str) -> Result<OpenAt, KeyIsNoKey> {
        use kotton_schemas::membership::same_relay_address;
        let as_named = OpenAt { address: named.to_string(), holding: None };
        let relays = held_relays(&self.nat(), rendezvous::unix_now() as i64);
        let Some((kept, key, list)) = relays.into_iter().find(|(kept, _, list)| {
            same_relay_address(named, kept) || list.iter().any(|a| same_relay_address(named, a))
        }) else {
            return Ok(as_named);
        };
        let relay = match key {
            KeyOnRecord::NoKey => return Err(KeyIsNoKey),
            KeyOnRecord::None => return Ok(as_named),
            KeyOnRecord::Held(relay) => relay,
        };
        let recorded = self
            .stands_at
            .read()
            .unwrap()
            .iter()
            .find(|at| at.kept == kept && at.key == key && at.addresses.list == list)
            .map(|at| Arc::clone(&at.addresses));
        let address = match recorded {
            Some(addresses) => addresses.in_use().await,
            None => kept,
        };
        Ok(OpenAt { address, holding: Some(relay) })
    }

    /// Hold `relays` as the relays this device stands at, each keeping where its stands go
    /// where the relay is the one held before (the same kept address, key and list), and give
    /// each with its addresses.
    fn stand_at_relays(&self, relays: Vec<(String, KeyOnRecord, Vec<String>)>) -> Vec<StandsAt> {
        let mut held = self.stands_at.write().unwrap();
        let now: Vec<StandsAt> = relays
            .into_iter()
            .map(|(kept, key, list)| {
                let addresses = held
                    .iter()
                    .find(|at| at.kept == kept && at.key == key && at.addresses.list == list)
                    .map(|at| Arc::clone(&at.addresses))
                    .unwrap_or_else(|| Arc::new(RelayAddresses::new(&kept, list)));
                StandsAt { kept, key, addresses }
            })
            .collect();
        *held = now.clone();
        now
    }

    /// The relay admission keys this device holds — see the field. Cloning
    /// shares.
    pub fn relay_keys(&self) -> crate::relay_keys::RelayKeyring {
        self.relay_keys.clone()
    }

    /// What to present at an address a contact supplied, for `user`'s
    /// delivery: at this device's own relay by its own record, `user`'s own key
    /// there, and what the contact `handed` only when `user` holds none; at any
    /// other address, what the contact handed and nothing of `user`'s
    /// ([`crate::relay_keys::RelayKeyring::at_supplied_address`]), the rule a
    /// relayed dial for `user` reads too (`dialer`).
    pub fn present_at_supplied(
        &self,
        user: &str,
        dialing: &str,
        handed: Option<kotton_net::rendezvous::AdmissionKey>,
    ) -> Option<kotton_net::rendezvous::AdmissionKey> {
        let nat = self.nat.read().unwrap().clone();
        let own = relay_id(nat.relay_key.as_deref());
        self.relay_keys.at_supplied_address(user, dialing, handed, &nat.relay_url, own.as_ref())
    }

    /// What a meeting at this device's own relay presents for `who`, and what it
    /// is: the key that stands `who` holds there, under the key that relay proved
    /// when this device recorded it ([`crate::relay_keys::RelayKeyring::standing_key`])
    /// — a person's for a contact's spoken code and an invite minted for them, the
    /// node's for a vault's invite. Nothing where `who` holds no key that stands
    /// there, or this device recorded no key for its relay (the keyring is by the
    /// relay's key and never its address, `crate::relay_keys`). Said when the relay
    /// refuses it ([`crate::relay_keys::RefusedAtTheRelay`]).
    pub fn presenting_at_own_relay_for(&self, who: &crate::relay_keys::StandsAs) -> crate::relay_keys::Presenting {
        let relay = relay_id(self.nat.read().unwrap().relay_key.as_deref());
        let held = relay.and_then(|r| self.relay_keys.standing_key(who.name(), &r));
        crate::relay_keys::Presenting::held(held)
    }

    /// Where this device's peer listener bound, once it has. The address a
    /// peer must dial to reach this node's protocol — as opposed to the
    /// short-lived bootstrap socket a pairing ceremony runs over.
    ///
    /// The IP may be unspecified (`0.0.0.0`), which is the honest answer for a
    /// wide bind: the port is this node's, and which of its addresses a given
    /// peer should use is that peer's question, not this one's.
    pub fn peer_listen_addr(&self) -> Option<SocketAddr> {
        *self.peer_listen_addr.read().unwrap()
    }

    /// The next identity the table gives: never one given before.
    fn fresh_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// The time a standing's end is compared with now ([`Shared::clock`]).
    pub(crate) fn now(&self) -> i64 {
        self.standings.now()
    }

    /// Change the table under its lock and, where `change` answers that it changed something,
    /// build the kept door again and wake the reservation loop to reconcile, by the wake of the
    /// table's own. Where it changed nothing, the kept door is the one it was and nothing wakes.
    fn change(&self, change: impl FnOnce(&mut Table) -> bool) -> bool {
        let changed = {
            let mut table = self.standings.table.write().unwrap();
            let changed = change(&mut table);
            if changed {
                table.rebuild();
            }
            changed
        };
        if changed {
            self.standings.changed();
        }
        changed
    }

    /// Register a node's own standing: the doors answer under the Montgomery form of `key`, a
    /// bare key with no person and no time, admitting from a live set of its own, empty until
    /// it is seeded ([`set_of`](Self::set_of)), and an admission of its own, under an identity
    /// the table gives it. An empty set admits nobody, which is the safe direction to be wrong
    /// in. Nothing serves a connection admitted under it, and no door answers under it, until a
    /// handler is given ([`serve_standing`](Self::serve_standing)). It is asked for by its key.
    ///
    /// Refused where the node holds a standing whose key has the same Montgomery form: a door
    /// answers under no two such. The table may hold more standings than a door does
    /// ([`MAX_DOOR_KEYS`]); one past the bound is in no listener door until one before it leaves.
    pub fn stand_node(&self, key: SigningKey) -> Result<(), TransportError> {
        let id = self.fresh_id();
        let mut table = self.standings.table.write().unwrap();
        if table.standings.iter().any(|s| same_form(s.holds.signing(), &key)) {
            return Err(one_form());
        }
        table.standings.push(fresh_standing(id, Holds::Node(key)));
        table.rebuild();
        drop(table);
        self.standings.changed();
        Ok(())
    }

    /// Stand `person` under the device key `held` carries, until the time it carries: their
    /// doors answer under its Montgomery form, as a node's do under its own key. The key is the
    /// standing's one copy; what is made from the standing shares it.
    ///
    /// Where `person` stands already under the key `held` carries, their standing is kept: its
    /// identity, its handler, its connections and its reservations, and it takes the time `held`
    /// carries, as [`person_read_again`](Self::person_read_again) moves it; no door is built
    /// again. Where they stand under another key, their standing is replaced in one change of the
    /// table: the later standing takes the earlier one's place in the order, its live set, its
    /// admission and its handler, under an identity of its own; the kept door is built once, so
    /// no read of it holds both or neither; the earlier standing's reservations end at the
    /// reconcile the change wakes, and the later one's are made. Where `person` does not stand,
    /// the standing is new, with a set and an admission of its own and no handler until one is
    /// given ([`serve_person`](Self::serve_person)).
    ///
    /// `Ok(false)`, registering nothing, where the time `held` carries is at or before now.
    /// Refused, changing nothing, where another standing's key has the Montgomery form of this
    /// one, and where `held` carries a time ([`Ends::Until`]) and the listener's timer is not
    /// running and cannot be started (no tokio runtime is current): a standing with a time is
    /// registered only where the timer that lets it go at that time runs. A key with no sealed
    /// copy has no time and needs no timer. The first call starts the timer, which lets a
    /// standing go at its time with nothing else to notice it ([`drop_ended`](Self::drop_ended)).
    pub fn stand_person(&self, person: &str, held: Held) -> Result<bool, TransportError> {
        let Held { key, ends } = held;
        self.timer_for(ends)?;
        if !ends.live_at(self.now()) {
            return Ok(false);
        }
        let id = self.fresh_id();
        let mut table = self.standings.table.write().unwrap();
        let at = table.standings.iter().position(|s| s.holds.person() == Some(person));
        if let Some(at) = at.filter(|&at| table.standings[at].public() == key.public_bytes()) {
            if let Holds::Person { ends: kept, .. } = &mut table.standings[at].holds {
                *kept = ends;
            }
            table.reckon();
            drop(table);
            self.standings.moved_only();
            return Ok(true);
        }
        put_person(&mut table, at, id, person, key, ends)?;
        table.rebuild();
        drop(table);
        self.standings.changed();
        Ok(true)
    }

    /// Read `person`'s device key again: `read` is what the read answered. Where it is the key
    /// `person` stands under, the time it carries is the standing's time, later or earlier, and
    /// the standing keeps its identity and its reservations; where it is another key, the
    /// standing is replaced, as [`stand_person`](Self::stand_person) replaces it; where nothing
    /// was read, or what was read is past its time, the standing leaves. Nothing where `person`
    /// does not stand.
    ///
    /// **One step.** The comparison of the key read with the standing's key and the change it
    /// decides are made in one hold of the table's write lock, so no other change of the table
    /// falls between them. Refused, changing nothing, where another standing's key has the
    /// Montgomery form of the key read, or where what was read carries a time and the
    /// listener's timer cannot run ([`stand_person`](Self::stand_person)).
    pub fn person_read_again(&self, person: &str, read: Option<Held>) -> Result<(), TransportError> {
        if let Some(held) = &read {
            self.timer_for(held.ends)?;
        }
        let now = self.now();
        let id = self.fresh_id();
        let door_changed = {
            let mut table = self.standings.table.write().unwrap();
            let Some(at) = table.standings.iter().position(|s| s.holds.person() == Some(person)) else {
                return Ok(());
            };
            match read {
                Some(Held { key, ends }) if ends.live_at(now) => {
                    if key.public_bytes() == table.standings[at].public() {
                        if let Holds::Person { ends: kept, .. } = &mut table.standings[at].holds {
                            *kept = ends;
                        }
                        table.reckon();
                        false
                    } else {
                        put_person(&mut table, Some(at), id, person, key, ends)?;
                        table.rebuild();
                        true
                    }
                }
                _ => {
                    table.standings.remove(at);
                    table.rebuild();
                    true
                }
            }
        };
        if door_changed {
            self.standings.changed();
        } else {
            self.standings.moved_only();
        }
        Ok(())
    }

    /// Let go of every person's standing whose time is at or before `now`, under the table's
    /// lock: the kept door is built again without them, the reservation loop is woken to end
    /// their reservations, and the listener's timer is set again. Answers who left. A node's
    /// standing and a person's with no sealed copy have no time and never leave here; a
    /// standing that does not leave keeps its identity and its reservations, and where none
    /// leaves the kept door is the one it was.
    pub fn drop_ended(&self, now: i64) -> Vec<String> {
        drop_ended_in(&self.standings, now)
    }

    /// Start the listener's timer where a standing with `ends` needs it: refused where `ends` is
    /// a time and the timer is not running and cannot be started. A key with no sealed copy has
    /// no time; the timer is still started where it can be.
    fn timer_for(&self, ends: Ends) -> Result<(), TransportError> {
        self.start_timer();
        match ends {
            Ends::Until(_) if !self.timer_started.load(Ordering::Acquire) => Err(TransportError::ConfigError(
                "a standing with a time is registered only where the listener's timer runs, and no runtime is here to run it"
                    .into(),
            )),
            _ => Ok(()),
        }
    }

    /// Start the listener's timer, once, where a runtime is running to hold it.
    fn start_timer(&self) {
        if self.timer_started.load(Ordering::Acquire) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.timer_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let watch = self.standings.moved.subscribe();
        runtime.spawn(run_timer(Arc::downgrade(&self.standings), watch));
    }

    /// Replace the standing under `leaving` (an Ed25519 public key) by a node's standing under
    /// `key`, in one change of the table: the later standing takes the earlier one's place in
    /// the order, its live set, its admission and its handler, under an identity of its own.
    /// The kept door is built once, so no read of it holds both or neither; the earlier
    /// standing's reservations end at the reconcile the change wakes, and the later one's are
    /// made.
    ///
    /// Refused, changing nothing, where no node's standing is under `leaving` (a person's
    /// standing under it included: it is replaced by its person, through
    /// [`stand_person`](Self::stand_person)), or where another standing's key has the
    /// Montgomery form of `key`.
    pub fn replace(&self, leaving: &[u8; 32], key: SigningKey) -> Result<(), TransportError> {
        let id = self.fresh_id();
        let mut table = self.standings.table.write().unwrap();
        let Some(at) = table.standings.iter().position(|s| s.is_node_under(leaving)) else {
            return Err(TransportError::ConfigError("no node's standing is under the key to be replaced".into()));
        };
        if table.standings.iter().enumerate().any(|(i, s)| i != at && same_form(s.holds.signing(), &key)) {
            return Err(one_form());
        }
        let later = succeeding(&table.standings[at], id, Holds::Node(key));
        table.standings[at] = later;
        table.rebuild();
        drop(table);
        self.standings.changed();
        Ok(())
    }

    /// Give the node's standing under `key` (an Ed25519 public key) the handler that serves a
    /// connection admitted under it, in place of any it had, and a new identity: a connection
    /// admitted before is not served by it, and its reservations are made again. `false` where
    /// no node's standing is under that key; a person's is served by its person
    /// ([`serve_person`](Self::serve_person)).
    pub fn serve_standing(&self, key: &[u8; 32], handler: PeerHandler) -> bool {
        self.serve_where(|s| s.is_node_under(key), handler)
    }

    /// [`serve_standing`](Self::serve_standing), for `person`'s standing.
    pub fn serve_person(&self, person: &str, handler: PeerHandler) -> bool {
        self.serve_where(|s| s.holds.person() == Some(person), handler)
    }

    fn serve_where(&self, which: impl Fn(&Standing) -> bool, handler: PeerHandler) -> bool {
        let id = self.fresh_id();
        self.change(|table| match table.standings.iter_mut().find(|s| which(s)) {
            Some(standing) => {
                standing.handler = Some(handler);
                standing.id = id;
                true
            }
            None => false,
        })
    }

    /// Remove the node's standing under `key`: the kept door is built again without it, a
    /// connection admitted under it is given no handler at its next request and is let go, and
    /// its reservations end at the reconcile the change wakes, with the tasks answering their
    /// circuits. A request being served when it leaves finishes. `false` where no node's standing
    /// was under it; a person's leaves by its person ([`withdraw_person`](Self::withdraw_person)).
    pub fn withdraw(&self, key: &[u8; 32]) -> bool {
        self.withdraw_where(|s| s.is_node_under(key))
    }

    /// [`withdraw`](Self::withdraw), for `person`'s standing: their key leaves this crate with
    /// it, once what was made from the standing has ended.
    pub fn withdraw_person(&self, person: &str) -> bool {
        self.withdraw_where(|s| s.holds.person() == Some(person))
    }

    fn withdraw_where(&self, which: impl Fn(&Standing) -> bool) -> bool {
        self.change(|table| {
            let before = table.standings.len();
            table.standings.retain(|s| !which(s));
            table.standings.len() != before
        })
    }

    /// Tell the node it holds people: pads are made, once, and every door built from the table
    /// from now on is padded ([`Door::padded`]), so a first frame at the peer listener or a
    /// carrier's link costs [`MAX_DOOR_KEYS`] trials whatever the table holds. A reservation's
    /// door and a contact's are not built from the table and are not padded.
    ///
    /// A node's own standing that has no handler when it is told is withdrawn in the same
    /// change of the table: a node that holds people stands as each of them, and as nobody
    /// where nobody stands. One already served is kept, and is withdrawn by its key.
    pub fn holds_people(&self) {
        let changed = {
            let mut table = self.standings.table.write().unwrap();
            let before = table.standings.len();
            table.standings.retain(|s| s.holds.person().is_some() || s.handler.is_some());
            let withdrew = table.standings.len() != before;
            let padded = table.pads.is_none();
            if padded {
                table.pads = Some(Pads::new());
            }
            if withdrew || padded {
                table.rebuild();
            }
            withdrew
        };
        if changed {
            self.standings.changed();
        }
    }

    /// Whether the node has been told it holds people ([`holds_people`](Self::holds_people)).
    pub fn is_told_it_holds_people(&self) -> bool {
        self.standings.read().pads.is_some()
    }

    /// The Ed25519 key of each standing registered, in the order they were.
    pub fn standing_keys(&self) -> Vec<[u8; 32]> {
        self.standings.read().standings.iter().map(Standing::public).collect()
    }

    /// The people who stand, in the order they came to stand.
    pub fn people(&self) -> Vec<String> {
        self.standings.read().standings.iter().filter_map(|s| s.holds.person().map(str::to_string)).collect()
    }

    /// `person`'s standing as it is now, where they stand: its identity, its public key and
    /// its time. The key itself is not answered.
    pub fn person_standing(&self, person: &str) -> Option<PersonStanding> {
        self.standings.read().standings.iter().find_map(|s| match &s.holds {
            Holds::Person { person: p, ends, .. } if p == person => {
                Some(PersonStanding { id: s.id, public: s.public(), ends: *ends })
            }
            _ => None,
        })
    }

    /// The doors `person`'s standing here dials `peer` at for the hour of `now` and the hour
    /// before it, as a relay reads them: the labels `peer` stands under for this pair. Public
    /// labels alone; the standing's key is not answered. Compiled for cases alone, which read
    /// what a person's device dials against what a relay recorded.
    #[cfg(any(test, feature = "test-support"))]
    pub fn person_dials(&self, person: &str, peer: &[u8; 32], now: u64) -> Vec<[u8; 32]> {
        let table = self.standings.read();
        let Some(standing) = table.standings.iter().find(|s| s.holds.person() == Some(person)) else {
            return Vec::new();
        };
        let epoch = kotton_crypto::epoch_at(now);
        [Some(epoch), epoch.checked_sub(1)]
            .into_iter()
            .flatten()
            .filter_map(|e| kotton_crypto::lookup_handle(standing.holds.signing(), peer, e).ok())
            .filter_map(|did| kotton_crypto::DidKeyMethod::to_public_key(&did).ok())
            .map(|key| *key.as_bytes())
            .collect()
    }

    /// The live set of the node's standing under `key`. Cloning shares: the doors and the
    /// reservations of that standing admit from it, and announce to it. `None` for a person's
    /// standing, whose set is asked for by its person ([`set_of_person`](Self::set_of_person)).
    pub fn set_of(&self, key: &[u8; 32]) -> Option<Arc<RwLock<HashSet<VerifyingKey>>>> {
        self.standings.read().standings.iter().find(|s| s.is_node_under(key)).map(|s| Arc::clone(&s.set))
    }

    /// The admission of the node's standing under `key`. Cloning shares. `None` for a person's
    /// ([`admission_of_person`](Self::admission_of_person)).
    pub fn admission_of(&self, key: &[u8; 32]) -> Option<Admission> {
        self.standings.read().standings.iter().find(|s| s.is_node_under(key)).map(|s| s.admission.clone())
    }

    /// [`set_of`](Self::set_of), for `person`'s standing.
    pub fn set_of_person(&self, person: &str) -> Option<Arc<RwLock<HashSet<VerifyingKey>>>> {
        self.standings.read().standings.iter().find(|s| s.holds.person() == Some(person)).map(|s| Arc::clone(&s.set))
    }

    /// [`admission_of`](Self::admission_of), for `person`'s standing.
    pub fn admission_of_person(&self, person: &str) -> Option<Admission> {
        self.standings.read().standings.iter().find(|s| s.holds.person() == Some(person)).map(|s| s.admission.clone())
    }

    /// The handler of the standing that admitted a connection: `answered` is the key the
    /// connection names ([`kotton_net::transport::quic::QuicChannel::answered_under`]) and `by`
    /// the identity ([`kotton_net::transport::quic::QuicChannel::answered_by`]). `None` where
    /// the standing under that key now is not the one that admitted it (withdrawn, registered
    /// again, given another handler), where none is, where it has no handler, or where its time
    /// is at or before now; the connection is then let go.
    pub fn handler_for(&self, answered: &[u8; 32], by: Option<u64>) -> Option<PeerHandler> {
        handler_in(&self.standings, answered, by)
    }

    /// Whether the node's standing under `key` has a handler. `false` for a person's
    /// ([`is_person_served`](Self::is_person_served)).
    pub fn is_served(&self, key: &[u8; 32]) -> bool {
        self.standings.read().standings.iter().any(|s| s.is_node_under(key) && s.handler.is_some())
    }

    /// Whether `person`'s standing has a handler.
    pub fn is_person_served(&self, person: &str) -> bool {
        self.standings.read().standings.iter().any(|s| s.holds.person() == Some(person) && s.handler.is_some())
    }

    /// Whether any standing has a handler: a link a carrier hands in is answered only then.
    pub fn serves(&self) -> bool {
        self.standings.read().standings.iter().any(|s| s.handler.is_some())
    }

    /// Open the listener an introduction asked for, for the standing `whom` names alone: under
    /// that standing's key, hearing only `expect` on `bind`, admitting `peer_key` alone and
    /// holding one session ([`listen_introduced`](kotton_net::transport::quic::introduced::listen_introduced)).
    /// Answers the listener and the standing it was opened for, which says when that standing
    /// leaves and which handler the table holds for it ([`IntroducedFor`]).
    ///
    /// Refused, opening nothing, where `whom` does not stand, stands with no handler, or is past
    /// its time.
    pub fn listen_introduced_for(
        &self,
        whom: &Whom,
        peer_key: [u8; 32],
        bind: SocketAddr,
        expect: kotton_net::transport::quic::introduced::IntroducedPeer,
    ) -> Result<(QuicDoorListener, IntroducedFor)> {
        let watch = self.standings.moved.subscribe();
        let now = self.now();
        let (id, key) = self
            .standings
            .read()
            .standings
            .iter()
            .find(|s| whom.is(s) && s.handler.is_some() && s.holds.live_at(now))
            .map(|s| (s.id, s.holds.responder()))
            .ok_or_else(|| anyhow::anyhow!("this device answers no introductions under that standing"))?;
        let (listener, _counts) = kotton_net::transport::quic::introduced::listen_introduced(key.key(), peer_key, bind, expect)
            .map_err(|e| anyhow::anyhow!("the introduced listener could not open: {e}"))?;
        Ok((listener, IntroducedFor { id, shared: Arc::clone(&self.standings), watch }))
    }

    /// A snapshot of the live reachability config — what the dial side reads
    /// before each attempt, so it picks up a runtime change.
    pub fn nat(&self) -> NatNetworkConfig {
        self.nat.read().unwrap().clone()
    }

    /// Whether this device can be reached through its relay right now.
    /// Read from the reservation listener's own state: a
    /// reservation is a live control socket on the relay, so *held* is
    /// *reachable*, and the readout never says more than the relay has
    /// accepted. `Down` covers a relay named with nothing held at it — down,
    /// unreachable, or nothing paired to hold for; the counts tell those apart.
    /// During a forwarding window the counts include the relay being left.
    pub fn relay_readout(&self) -> RelayReadout {
        if self.nat.read().unwrap().relay_url.is_empty() {
            return RelayReadout::NONE;
        }
        let reservations_live = self.relay_live.read().unwrap().len() as u32;
        let reservations_wanted =
            self.relay_wanted.load(std::sync::atomic::Ordering::Relaxed) as u32;
        RelayReadout {
            state: if reservations_live > 0 { RelayState::Up } else { RelayState::Down },
            reservations_wanted,
            reservations_live,
        }
    }

    /// The live mailbox registry — see the field. The daemon replaces its
    /// contents when a contact is admitted or removed; the reservation loop
    /// picks the change up on its next reconcile.
    pub fn dm_inboxes(&self) -> Arc<RwLock<Vec<DmInbox>>> {
        Arc::clone(&self.dm_inboxes)
    }

    /// The doors this node holds for others — see the field.
    pub fn dm_doors(&self) -> Arc<RwLock<Vec<DmDoor>>> {
        Arc::clone(&self.dm_doors)
    }

    /// The kept door, wherever one of this person's own devices reaches this node: the peer
    /// listener and a link a carrier hands in. Built when the table changes ([`door_of`]); a
    /// hand-out is the one `Arc`, once the standings past their time have left ([`kept_door`]).
    fn peer_door(&self) -> Arc<Door> {
        kept_door(&self.standings)
    }

    /// The source of doors a listener is handed: the kept door ([`peer_door`](Self::peer_door)),
    /// so a standing registered or withdrawn is seen at the next connection without a new
    /// bind, and a connection costs one read of it and one comparison of the time.
    pub fn doors(&self) -> Doors {
        let standings = Arc::clone(&self.standings);
        Arc::new(move || kept_door(&standings))
    }

    /// Bind the QUIC peer listener on `port`: the handshake on each connection's one stream,
    /// under TLS that carries no identity ([`QuicDoorListener`]).
    ///
    /// Returns the bound listener; the caller owns the accept loop. The listener answers at
    /// [`doors`](Self::doors): under each standing's key, as each reservation's door does, and
    /// admitting whom that standing's set and admission admit, asked at each connection, so
    /// removing a key refuses it at its next connection without a restart. A connection is
    /// served by the handler of the standing that admitted it, where that standing is the one
    /// registered now ([`handler_for`](Self::handler_for)).
    ///
    /// Under [`crate::scope::local_only`] the socket binds `127.0.0.1`: the run has
    /// declared that nothing off this machine will dial it.
    pub async fn bind_peer_listener(&self, port: u16) -> Result<QuicDoorListener> {
        // A same-machine run binds loopback: peers on this host dial 127.0.0.1, so
        // the wide bind reaches nobody it needs to and costs a firewall dialog.
        // See [`crate::scope`] for why the switch is not pairing's to own.
        let local_only = crate::scope::local_only();
        let bind = SocketAddr::from((crate::scope::bind_ip_for(local_only), port));

        let listener = QuicDoorListener::bind(bind, self.doors()).map_err(|e| {
            anyhow::anyhow!("failed to bind QUIC peer listener on port {port}: {e}")
        })?;
        // Read back off the socket: the only source that is right for a port-0 bind.
        *self.peer_listen_addr.write().unwrap() = Some(listener.local_addr());
        tracing::info!(%bind, "QUIC peer listener bound");
        Ok(listener)
    }

    /// A place for one more link at the peer listener's door, or `None` where every place kept
    /// for links is held: a link with no place is answered nothing.
    pub fn link_place(&self) -> Option<Place> {
        self.link_openings.admit()
    }

    /// Answer a link a carrier hands in, on `stream`, at the peer listener's door: the kept
    /// door, as at each of the listener's connections. `place` is the link's place
    /// ([`link_place`](Self::link_place)); the first frame has
    /// [`FIRST_FRAME_WAIT`](kotton_net::transport::relayed::FIRST_FRAME_WAIT) and the whole
    /// handshake [`ADMIT_WAIT`](kotton_net::transport::relayed::ADMIT_WAIT), both from now.
    /// Admitted, its requests are served by the handler of the standing that admitted it, as
    /// the peer the handshake named, until the stream ends; refused, expired or ended, or where
    /// that standing is not the one registered now or has no handler, the stream is dropped.
    /// The handler is asked of the table again at each request, once it is read and before any
    /// of it is served; where none is answered, nothing is written and the stream is dropped. A
    /// request already being served finishes.
    /// Nothing is written down either way: a link is bytes, and the carrier is no one.
    pub async fn answer_link<S>(&self, stream: S, place: Place)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let door = self.peer_door();
        let Ok(link) = RelayedConnection::accept(stream, &door, place).await else {
            return;
        };
        let (answered, by) = (link.answered_under(), link.answered_by());
        if self.handler_for(&answered, by).is_none() {
            return;
        }
        let peer = link.peer().clone();
        loop {
            let p = peer.clone();
            // Asked once the request is read and before any of it is served.
            let served = link
                .serve_one_request_or_end(|req| {
                    let handler = self.handler_for(&answered, by);
                    async move {
                        match handler {
                            Some(h) => Some(h.serve(p, req).await),
                            None => None,
                        }
                    }
                })
                .await;
            match served {
                Ok(true) => {}
                Ok(false) | Err(_) => return,
            }
        }
    }

    /// Hold a reservation on the relay and serve the circuits that arrive on it
    /// — the inbound path for when no direct path answers. Each circuit carries the handshake, answered under this
    /// device's key.
    ///
    /// Always started, whether or not a relay is configured: it idles until one is
    /// and reconnects live when [`reconfigure`](Self::reconfigure) changes it,
    /// which is what makes a relay-less boot recoverable at runtime. Each standing that has a
    /// handler stands for the keys of its own set, admits from that set, so revocation applies
    /// here too, and is served by its own handler.
    pub fn spawn_relay_listener(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.run_relay_listener().await });
        tracing::info!("relay reservation listener started");
    }

    /// Apply a reachability config change (e.g. a runtime `relay set`) to the
    /// running device: update the live cell the dial side reads, move the inbound
    /// reservation to the new relay. No restart.
    pub async fn reconfigure(&self, nat: NatNetworkConfig) -> Result<()> {
        *self.nat.write().unwrap() = nat;

        // Inbound reachability: the reservation listener needs only the URL, so it
        // works even from a relay-less boot. This is the load-bearing path.
        self.relay_changed.notify_one();
        Ok(())
    }

    /// The reservation manager: keep one live reservation per identity this
    /// device should be dialable under, reconciled as epochs roll and peers are
    /// paired or revoked.
    ///
    /// The identities are per-pair, per-epoch handles ([`crate::rendezvous`],
    /// step 6): each paired peer gets a reservation under the handle only it
    /// derives, held for the **current and previous** epoch — a reservation is a
    /// live connection, so it cannot absorb clock skew after the fact. While [`rendezvous::ANNOUNCE_DURABLE_DID`] holds, the durable
    /// reservation stays beside them so an un-upgraded peer's dial still lands.
    ///
    /// `2N + 1` held connections during coexistence. The set is re-reconciled
    /// every [`RESERVATION_RECHECK_INTERVAL`]; an epoch boundary is therefore
    /// picked up within that interval, which the two-epoch window covers — a
    /// dialer that names the new epoch before this device reserved it falls back
    /// to the previous epoch's reservation, which is still held.
    async fn run_relay_listener(self: Arc<Self>) {
        loop {
            // Re-read the live relay each cycle — and the one being left, while
            // its forwarding window is open: a peer that still
            // names it lands there and learns the current one.
            let now = rendezvous::unix_now();
            // Each with the key it proved, which is what the keys to present
            // there are held under.
            let relays = held_relays(&self.nat.read().unwrap(), now as i64);
            if relays.is_empty() {
                // No relay configured — drop everything and idle until one is set. A change of
                // the table wakes it too, and finds no relay to reconcile at.
                self.end_every_reservation();
                self.relay_wanted.store(0, std::sync::atomic::Ordering::Relaxed);
                tokio::select! {
                    _ = self.relay_changed.notified() => {}
                    _ = self.standings.standings_changed.notified() => {}
                }
                continue;
            }
            // Where each relay's stands go: one place per relay held, kept while the relay is,
            // so every stand there, and every open through it, is at the one address its walk
            // last proved.
            let relays: Vec<(String, KeyOnRecord, Arc<RelayAddresses>)> = self
                .stand_at_relays(relays)
                .into_iter()
                .map(|at| (at.kept, at.key, at.addresses))
                .collect();

            // The identities this device should currently be dialable under, at each relay it
            // holds ([`wanted_of`]), once the standings past their time have left; and the
            // mailboxes, on the same epochs and the same relays.
            self.drop_ended(self.now());
            let mut desired = self.standings_wanted(&relays, now);
            desired.extend(self.doors_wanted(&relays, now));
            // Coexistence (step 4/6): deleting this block is part of step 5, and
            // until then the relay still holds a durable identifier → live socket.

            // Reconcile: drop reservations no longer wanted (a revoked peer, an
            // aged-out epoch — aborting the task drops its control socket, which
            // is how the relay learns), keep the ones still wanted, start the new.
            let wanted: std::collections::HashSet<&String> =
                desired.iter().map(|w| &w.slot).collect();
            self.relay_wanted
                .store(desired.len(), std::sync::atomic::Ordering::Relaxed);
            {
                let mut held = self.reservations.lock().unwrap();
                held.retain(|slot, task| {
                    let keep = wanted.contains(slot) && !task.is_finished();
                    if !keep {
                        task.abort();
                        self.relay_live.write().unwrap().remove(slot);
                    }
                    keep
                });
                for w in desired {
                    if held.contains_key(&w.slot) {
                        continue;
                    }
                    let slot = w.slot.clone();
                    let task = tokio::spawn(hold_reservation(
                        w.relay_key,
                        w.addresses,
                        w.reservation_key,
                        w.responder,
                        w.admit,
                        w.admission,
                        w.serves,
                        w.standing,
                        w.stands_as,
                        Arc::clone(&self.relay_live),
                        slot.clone(),
                        self.relay_keys(),
                    ));
                    held.insert(slot, task);
                }
            }

            // Wake early on a relay change — everything must move to the new relay — and on a
            // change of the table, which ends nothing and reconciles: a standing the change did
            // not touch keeps its reservations. Otherwise re-reconcile on the interval.
            tokio::select! {
                _ = self.relay_changed.notified() => {
                    tracing::info!("relay changed; moving reservations to the new relay");
                    self.end_every_reservation();
                }
                _ = self.standings.standings_changed.notified() => {}
                _ = tokio::time::sleep(RESERVATION_RECHECK_INTERVAL) => {}
            }
        }
    }

    /// The reservations the table's standings want held at `relays` at `now` ([`wanted_of`]),
    /// each standing as whose standing it is, read under one read of the table. The copy of
    /// the table is not kept past it.
    fn standings_wanted(&self, relays: &[(String, KeyOnRecord, Arc<RelayAddresses>)], now: u64) -> Vec<Wanted> {
        let standings: Vec<Standing> = self.standings.read().standings.clone();
        wanted_of(&standings, relays, now, &self.standings)
    }

    /// The reservations the contacts' doors and the doors held for another want held at
    /// `relays` at `now`.
    fn doors_wanted(&self, relays: &[(String, KeyOnRecord, Arc<RelayAddresses>)], now: u64) -> Vec<Wanted> {
        let mut desired = Vec::new();
        // The mailboxes, on the same epochs and the same relays. Each is its
        // own door: its own address, admitting one key, and a
        // handler that can serve one verb. Both ends of a
        // served circuit prove the pair's key for the epoch, never an
        // identity — so a vault handed the same keys answers identically,
        // and who wrote is settled inside the seal. A contact's door stands as the
        // person it is for, and presents their relay key; a door held for another
        // stands as the node.
        let inboxes: Vec<(StandsAs, SigningKey, [u8; 32], PeerHandler)> = self
            .dm_inboxes
            .read()
            .unwrap()
            .iter()
            .map(|i| (StandsAs::Person(i.person.clone()), i.own_identity.clone(), i.contact_pub, i.handler.clone()))
            .collect();
        let epoch = kotton_crypto::epoch_at(now);
        let live_epochs = [Some(epoch), epoch.checked_sub(1)];
        let mut doors: Vec<(StandsAs, u64, kotton_crypto::PairHandle, [u8; 32], PeerHandler)> = Vec::new();
        for (person, own_identity, contact_pub, inbox_handler) in &inboxes {
            for e in live_epochs.iter().flatten() {
                match rendezvous::dm_door(own_identity, contact_pub, *e) {
                    Ok(k) => doors.push((person.clone(), *e, k.handle, k.admit, inbox_handler.clone())),
                    Err(err) => tracing::warn!(error = %err, "mailbox: no handle for a contact"),
                }
            }
        }
        for d in self.dm_doors.read().unwrap().iter() {
            if live_epochs.contains(&Some(d.epoch)) {
                doors.push((
                    StandsAs::Node,
                    d.epoch,
                    kotton_crypto::PairHandle {
                        did: d.handle.did.clone(),
                        signing_key: d.handle.signing_key.clone(),
                    },
                    d.admit,
                    d.handler.clone(),
                ));
            }
        }
        for (relay, relay_key, addresses) in relays {
            for (stands_as, epoch, handle, admit_key, door_handler) in &doors {
                let fingerprint = handle.did.to_string();
                // The one thing that could not be seen from outside. A relay
                // reports a truncated device id per reservation and nothing
                // maps it back to a handle, so "reservations are open" and "a
                // reservation for *this* door is open" read identically —
                // which is how a vault holding a person's doors and a sender
                // getting 404 from the same relay would stay indistinguishable.
                // The sender logs the address it dials; this is the other half
                // of that comparison.
                tracing::debug!(
                    epoch,
                    relay = %relay,
                    door = %fingerprint,
                    "reserving a pair door"
                );
                // Bytes the Ed25519 rule refuses are no key, and the door admits nothing.
                let admit: HashSet<_> = VerifyingKey::from_bytes(admit_key).into_iter().collect();
                desired.push(Wanted {
                    slot: format!("{relay} {fingerprint}"),
                    relay_key: *relay_key,
                    addresses: Arc::clone(addresses),
                    reservation_key: handle.signing_key.clone(),
                    // The pair's key for this epoch, not the device's and
                    // not the identity's: the contact knows the pair and
                    // nothing about the machine answering for it. The door
                    // is known by this key, and admits the one key below.
                    responder: Responder::Bare(Box::new(handle.signing_key.clone())),
                    admit: Arc::new(RwLock::new(admit)),
                    // No admission-by-proof at a mailbox: the one key
                    // above is the whole of who may arrive.
                    admission: Admission::default(),
                    serves: Serves::Handler(door_handler.clone()),
                    standing: None,
                    stands_as: stands_as.clone(),
                });
            }
        }
        desired
    }

    /// End every reservation held, and forget where each relay's stands went and what was
    /// live: a change of relay, or no relay at all.
    fn end_every_reservation(&self) {
        for (_, task) in self.reservations.lock().unwrap().drain() {
            task.abort();
        }
        self.stands_at.write().unwrap().clear();
        self.relay_live.write().unwrap().clear();
    }
}

/// The reservations each standing that is served wants held at each of `relays` at `now`: for
/// each, the handles its own key derives with each key of its own set, each answering under
/// that standing's key, admitting from its set and admission, and served by the handler `table`
/// holds for it when a circuit arrives. The slot is the relay, the label and the standing's
/// identity, so a standing registered again, or given another handler, wants reservations of its
/// own, and one the change did not touch wants the ones it held.
///
/// Each stands as whose standing it is ([`StandsAs`]): a person's as that person, and the
/// node's own as the node, wherever it stands.
fn wanted_of(
    standings: &[Standing],
    relays: &[(String, KeyOnRecord, Arc<RelayAddresses>)],
    now: u64,
    table: &Standings,
) -> Vec<Wanted> {
    let mut desired = Vec::new();
    for standing in standings {
        if standing.handler.is_none() {
            continue;
        }
        let stands_as = match &standing.holds {
            Holds::Person { person, .. } => StandsAs::Person(person.clone()),
            Holds::Node(_) => StandsAs::Node,
        };
        let peers: Vec<[u8; 32]> = standing.set.read().unwrap().iter().map(|k| *k.as_bytes()).collect();
        for (relay, relay_key, addresses) in relays {
            for peer in &peers {
                for handle in rendezvous::reservation_handles(standing.holds.signing(), peer, now) {
                    let fingerprint = handle.did.to_string();
                    desired.push(Wanted {
                        slot: format!("{relay} {fingerprint} {}", standing.id),
                        relay_key: *relay_key,
                        addresses: Arc::clone(addresses),
                        reservation_key: handle.signing_key,
                        responder: standing.holds.responder(),
                        admit: Arc::clone(&standing.set),
                        admission: standing.admission.clone(),
                        serves: Serves::Standing(Arc::clone(table)),
                        standing: Some(standing.id),
                        stands_as: stands_as.clone(),
                    });
                }
            }
        }
    }
    desired
}

/// One reservation the reconcile wants held: where, under what label, and what
/// is behind it.
///
/// Both kinds of door are described by this — a device reservation and a
/// contact's mailbox differ only in the values, which is the point: the loop
/// holds reservations and has no opinion about who is on the other end.
struct Wanted {
    slot: String,
    /// The key on record for `relay`, which the keys presented there are held under.
    relay_key: KeyOnRecord,
    /// The relay's addresses, and the one its stands go to now.
    addresses: Arc<RelayAddresses>,
    /// Proves the label to the relay.
    reservation_key: SigningKey,
    /// The key a served circuit's handshake answers under: for a standing's reservation, the
    /// standing's own, shared with it.
    responder: Responder,
    /// Whose keys the door admits there.
    admit: Arc<RwLock<HashSet<VerifyingKey>>>,
    admission: Admission,
    /// What serves a circuit admitted there.
    serves: Serves,
    /// The identity of the standing the reservation is made for, which its door names to each
    /// circuit it admits; none for a contact's door, which is no standing's.
    standing: Option<u64>,
    /// Whose relay key its stand presents ([`stand_at`]).
    stands_as: StandsAs,
}

/// What serves a circuit admitted at one reservation.
#[derive(Clone)]
enum Serves {
    /// A standing's reservation: the handler of the standing that admitted the circuit, where
    /// it is the one registered now and its time has not come ([`handler_in`]), asked of the
    /// table at each circuit.
    Standing(Standings),
    /// A contact's door: this one handler.
    Handler(PeerHandler),
}

impl Serves {
    fn handler_for<S>(&self, conn: &RelayedConnection<S>) -> Option<PeerHandler> {
        match self {
            Self::Standing(table) => handler_in(table, &conn.answered_under(), conn.answered_by()),
            Self::Handler(handler) => Some(handler.clone()),
        }
    }
}

/// Serve each circuit admitted at one reservation, as it arrives on `rx`, by what `serves`
/// names, asked at each of its requests ([`serve_relayed_conn`]); a circuit nothing serves is
/// dropped. Ends when every sender is gone.
async fn drain_circuits<S>(mut rx: tokio::sync::mpsc::Receiver<RelayedConnection<S>>, serves: Serves)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    while let Some(conn) = rx.recv().await {
        if serves.handler_for(&conn).is_none() {
            continue;
        }
        tokio::spawn(serve_relayed_conn(conn, serves.clone()));
    }
}

/// Hold one reservation under `reservation_key`'s label, reconnecting until aborted.
///
/// The reservation *label* is that key's (a pair handle); the
/// handshake inside a served circuit answers under `responder`, the key of the one standing
/// the reservation is made for (shared with it), and admits whom that standing's live `set` and
/// `admission` admit, asked at every circuit — the label is how a dial finds this door, never
/// who answers there. A circuit it admits is served by what `serves` names: for a standing's
/// reservation, whose door names the standing's identity, only where that standing is the one
/// registered now and its time has not come. The drain and the tasks answering its circuits are
/// this task's, and end with it, and so does its share of the key. Each stand presents the relay
/// key of `stands_as` ([`stand_at`]).
#[allow(clippy::too_many_arguments)]
async fn hold_reservation(
    key: KeyOnRecord,
    addresses: Arc<RelayAddresses>,
    reservation_key: SigningKey,
    responder: Responder,
    set: Arc<RwLock<HashSet<VerifyingKey>>>,
    admission: Admission,
    serves: Serves,
    standing: Option<u64>,
    stands_as: StandsAs,
    live: Arc<RwLock<HashSet<String>>>,
    slot: String,
    keys: crate::relay_keys::RelayKeyring,
) {
    // Drain inbound circuits onto per-connection serve tasks. One consumer, held by this task:
    // it ends with the reservation, as the tasks answering its circuits do.
    let (tx, rx) = tokio::sync::mpsc::channel::<RelayedInbound>(16);
    let mut drain = tokio::task::JoinSet::new();
    drain.spawn(drain_circuits(rx, serves));

    let door = reservation_door(&responder, set, admission, standing);
    loop {
        // Each stand in a channel of its own at this relay, held to its key: the relay's key
        // from its line, so a channel that delivers another is closed. A door at a relay whose
        // key is not on record takes the key delivered and keeps nothing; a relay named in this
        // build is recorded with its key.
        // At the relay's address its stands go to now, and where that one does not answer, at
        // each other address of its list ([`stand_at_an_address`]).
        let relay = key.held();
        let stand = |url: String| {
            let (keys, reservation_key, stands_as) = (keys.clone(), reservation_key.clone(), stands_as.clone());
            async move {
                let stand = |key: Option<AdmissionKey>| {
                    let client = RelayClient::new(&url, reservation_key.clone()).with_admission(key).holding(relay);
                    async move { client.reserve().await }
                };
                stand_at(&keys, relay, &stands_as, stand).await
            }
        };
        // Held only once the relay has accepted the reservation: that is the
        // moment a dial by this handle lands, and the moment the readout counts.
        match stand_at_an_address(&addresses, key, stand).await {
            Ok(reservation) => {
                live.write().unwrap().insert(slot.clone());
                if let Err(e) = reservation.serve(Arc::clone(&door), tx.clone()).await {
                    tracing::warn!(error = %e, "relay reservation ended; reconnecting");
                }
                live.write().unwrap().remove(&slot);
            }
            Err(NotStood::NoKey(e)) => tracing::warn!(
                error = %e,
                "the relay's key on record is no key, so this device stands nowhere there; add the relay again"
            ),
            Err(e) if e.refused() => tracing::warn!(
                "the relay did not admit this device's stand, under the key it holds there or any key its person's own \
                 devices handed it; retrying"
            ),
            Err(e) => tracing::warn!(error = %e, "relay reservation not held; retrying"),
        }
        tokio::time::sleep(RELAY_RECONNECT_INTERVAL).await;
    }
}

/// The door one reservation answers at: under `responder` alone, admitting whom `set` and
/// `admission` admit, and naming `standing`'s identity to each circuit it admits (a contact's
/// door, which is no standing's, names none). Not padded: a reservation's label is one
/// standing's.
fn reservation_door(
    responder: &Responder,
    set: Arc<RwLock<HashSet<VerifyingKey>>>,
    admission: Admission,
    standing: Option<u64>,
) -> Arc<Door> {
    let admits: Arc<dyn kotton_net::transport::Admits> = Arc::new(HeldKeys::new(set, admission));
    match standing {
        Some(id) => Arc::new(Door::new(vec![DoorStanding::numbered(responder.key(), admits, id)]).expect("a door of one standing")),
        None => Arc::new(Door::one(responder.key(), admits)),
    }
}

/// The handler of the standing in `table` under `answered` whose identity is `by`, where it is
/// the one registered now, has a handler, and its time has not come ([`Reachability::handler_for`]):
/// a standing past its time serves nothing, whether or not anything has let it go yet.
fn handler_in(table: &Standings, answered: &[u8; 32], by: Option<u64>) -> Option<PeerHandler> {
    let by = by?;
    let now = table.now();
    table
        .read()
        .standings
        .iter()
        .find(|s| &s.public() == answered && s.id == by && s.holds.live_at(now))
        .and_then(|s| s.handler.clone())
}

/// The handler of the standing whose identity is `id`, where it is registered now and its time
/// has not come.
fn handler_of(table: &Shared, id: u64) -> Option<PeerHandler> {
    let now = table.now();
    table.read().standings.iter().find(|s| s.id == id && s.holds.live_at(now)).and_then(|s| s.handler.clone())
}

/// The kept door, once the standings past their time have left: one comparison of now with the
/// earliest time kept beside the door, and the door as it is where none has come.
fn kept_door(shared: &Shared) -> Arc<Door> {
    let now = shared.now();
    {
        let table = shared.read();
        if table.earliest.is_none_or(|earliest| earliest > now) {
            return Arc::clone(&table.door);
        }
    }
    drop_ended_in(shared, now);
    Arc::clone(&shared.read().door)
}

/// [`Reachability::drop_ended`], on the shared table.
fn drop_ended_in(shared: &Shared, now: i64) -> Vec<String> {
    let mut left = Vec::new();
    {
        let mut table = shared.table.write().unwrap();
        table.standings.retain(|s| match &s.holds {
            Holds::Person { person, ends, .. } if !ends.live_at(now) => {
                left.push(person.clone());
                false
            }
            _ => true,
        });
        if left.is_empty() {
            return left;
        }
        table.rebuild();
    }
    shared.changed();
    tracing::info!(count = left.len(), "standings past their time let go");
    left
}

/// The listener's timer: sleeps to the earliest time among the standings, and at most
/// [`TIMER_LOOKS_WITHIN_SECS`], then lets go of what has ended; set again at every change of the
/// table. It rests on no relay, no connection and no call from outside, and ends with the table.
async fn run_timer(shared: Weak<Shared>, mut moved: tokio::sync::watch::Receiver<u64>) {
    loop {
        let wait = {
            let Some(shared) = shared.upgrade() else { return };
            let now = shared.now();
            let until = shared.read().earliest.map_or(TIMER_LOOKS_WITHIN_SECS, |earliest| earliest - now);
            Duration::from_secs(until.clamp(0, TIMER_LOOKS_WITHIN_SECS) as u64)
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {
                let Some(shared) = shared.upgrade() else { return };
                let now = shared.now();
                drop_ended_in(&shared, now);
            }
            changed = moved.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// A standing an introduced listener was opened for ([`Reachability::listen_introduced_for`]):
/// what serves its session, and when it leaves.
pub struct IntroducedFor {
    id: u64,
    shared: Arc<Shared>,
    watch: tokio::sync::watch::Receiver<u64>,
}

impl IntroducedFor {
    /// The handler the table holds for the standing now; none once it has left, been given
    /// another handler, or come to its time.
    pub fn handler(&self) -> Option<PeerHandler> {
        handler_of(&self.shared, self.id)
    }

    /// Returns once the standing is no longer the one registered: withdrawn, replaced, given
    /// another handler, or let go at its time.
    pub async fn left(&mut self) {
        loop {
            if self.handler().is_none() {
                return;
            }
            if self.watch.changed().await.is_err() {
                return;
            }
        }
    }
}

/// A standing of `holds` under identity `id`, with a set and an admission of its own and no
/// handler.
fn fresh_standing(id: u64, holds: Holds) -> Standing {
    let (set, admission) = (Arc::new(RwLock::new(HashSet::new())), Admission::default());
    let admits = Arc::new(HeldKeys::new(Arc::clone(&set), admission.clone()));
    Standing { id, holds, set, admission, admits, handler: None }
}

/// Put `person`'s standing under `key` until `ends` into `table`, in place of the one at `at`
/// (which takes its set, its admission and its handler) or as a new one, under identity `id`.
/// Refused, changing nothing, where another standing's key has the same Montgomery form. The
/// caller rebuilds the door.
fn put_person(
    table: &mut Table,
    at: Option<usize>,
    id: u64,
    person: &str,
    key: DeviceKey,
    ends: Ends,
) -> Result<(), TransportError> {
    if table
        .standings
        .iter()
        .enumerate()
        .any(|(i, s)| Some(i) != at && same_form(s.holds.signing(), key.signing_key()))
    {
        return Err(one_form());
    }
    let holds = Holds::Person { person: person.to_string(), key: Arc::new(key), ends };
    match at {
        Some(at) => {
            let later = succeeding(&table.standings[at], id, holds);
            table.standings[at] = later;
        }
        None => table.standings.push(fresh_standing(id, holds)),
    }
    Ok(())
}

/// The standing that takes `earlier`'s place: its live set, its admission and its handler, under
/// `holds` and identity `id`.
fn succeeding(earlier: &Standing, id: u64, holds: Holds) -> Standing {
    Standing {
        id,
        holds,
        set: Arc::clone(&earlier.set),
        admission: earlier.admission.clone(),
        admits: Arc::clone(&earlier.admits),
        handler: earlier.handler.clone(),
    }
}

fn one_form() -> TransportError {
    TransportError::ConfigError("a node holds no two standings of one Montgomery form".into())
}

/// Whether two keys have one Montgomery form: a door answers under no two such.
fn same_form(a: &SigningKey, b: &SigningKey) -> bool {
    let form = |k: &SigningKey| kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(k));
    form(a) == form(b)
}

/// The door of the first [`MAX_DOOR_KEYS`] standings of `standings` that are served, in their
/// order: each answering under its key, admitting whom its own set and admission admit, and
/// naming its identity to a connection it admits. Padded where `pads` are given
/// ([`Door::padded`]). A standing with no handler is in no door, so a caller under its key
/// reads what a caller under a key the door does not hold reads; nor is a served standing past
/// the bound, which holds its reservations until one before it leaves. Were the door ever
/// refused, it is one of no standing, which admits nobody, padded where `pads` are given.
fn door_of(standings: &[Standing], pads: Option<&Pads>) -> Door {
    let standings: Vec<DoorStanding> = standings
        .iter()
        .filter(|s| s.handler.is_some())
        .take(MAX_DOOR_KEYS)
        .map(|s| {
            let admits: Arc<dyn kotton_net::transport::Admits> = s.admits.clone();
            DoorStanding::numbered(s.holds.signing(), admits, s.id)
        })
        .collect();
    let built = match pads {
        Some(pads) => Door::padded(standings, pads),
        None => Door::new(standings),
    };
    built.unwrap_or_else(|_| {
        match pads {
            Some(pads) => Door::padded(Vec::new(), pads),
            None => Door::new(Vec::new()),
        }
        .expect("a door of no standing")
    })
}

/// Each relay this device stands at: the address it keeps for it, the key on record for it
/// ([`KeyOnRecord`]), and the URL of each address of kind 1 of that relay's own list, in the
/// list's order. The relay it stands at now with its list, and the one it is leaving, while the
/// forwarding window is open, with the list kept beside it. Nothing where no relay is set.
fn held_relays(nat: &NatNetworkConfig, now: i64) -> Vec<(String, KeyOnRecord, Vec<String>)> {
    if nat.relay_url.is_empty() {
        return Vec::new();
    }
    let urls = |list: Option<kotton_schemas::address::AddressList>| list.and_then(|l| l.relay_urls().ok()).unwrap_or_default();
    let now_at = (nat.relay_url.clone(), KeyOnRecord::read(nat.relay_key.as_deref()), urls(nat.relay_list()));
    let leaving = nat.forwarding_relay(now).map(|u| {
        (u.to_string(), KeyOnRecord::read(nat.relay_key_previous.as_deref()), urls(nat.previous_relay_list(now)))
    });
    std::iter::once(now_at).chain(leaving).collect()
}

/// The key on record for a relay this device stands at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyOnRecord {
    /// No key is on record: a relay named by its address alone.
    None,
    /// The relay's Ed25519 key, which every channel to it is held to.
    Held(RelayId),
    /// Text is on record that is no key: not 32 bytes of hex, or 32 bytes that are not an Ed25519
    /// key. Nothing is dialled for a stand there ([`NotStood::NoKey`]).
    NoKey,
}

impl KeyOnRecord {
    /// The key on record as the config holds it, hex.
    fn read(text: Option<&str>) -> Self {
        match text.map(str::trim).filter(|t| !t.is_empty()) {
            None => Self::None,
            Some(t) => match relay_id(Some(t)) {
                Some(id) if kotton_net::transport::relay_channel::held_key(&id).is_ok() => Self::Held(id),
                _ => Self::NoKey,
            },
        }
    }

    /// The key a channel to the relay is held to, where one is on record.
    pub(crate) fn held(self) -> Option<RelayId> {
        match self {
            Self::Held(id) => Some(id),
            Self::None | Self::NoKey => None,
        }
    }
}

/// One relay's addresses, as a device that stands there dials them: the list's addresses of
/// kind 1, and the one address every stand at that relay goes to now (kotton-protocol, "An
/// address says its kind, and a key may have more than one": a device that stands at a relay
/// connects to it at one of its addresses at a time, and tries another where that one does not
/// answer). The address the device keeps is where its stands begin; the one a walk of the list
/// moves them to is held here, in memory, for as long as the device stands at that relay, and
/// nothing about it is written. It is the one answer to where this device is at that relay: its
/// stands read it ([`stand_at_an_address`]) and so do its opens ([`Reachability::open_at`]).
pub(crate) struct RelayAddresses {
    /// The URL of each address of kind 1 of the relay's list, in the list's order.
    list: Vec<String>,
    /// Where every stand at the relay goes now, and how many walks of the list have been made.
    /// Held across a walk, so the device's stands there are at one address at a time and one
    /// walk serves every stand that met the same failure.
    in_use: tokio::sync::Mutex<InUse>,
}

/// Where a relay's stands go now, and the walks made so far.
struct InUse {
    at: String,
    walks: u64,
}

impl RelayAddresses {
    fn new(kept: &str, list: Vec<String>) -> Self {
        Self { list, in_use: tokio::sync::Mutex::new(InUse { at: kept.to_string(), walks: 0 }) }
    }

    /// The address the stands go to now, read once any walk being made has ended. The lock is
    /// taken only to copy it.
    async fn in_use(&self) -> String {
        self.in_use.lock().await.at.clone()
    }
}

/// What a stand that was not held says of the relay: whether it is the relay's refusal, not
/// admitted, read inside a channel completed under its key.
trait Refusal: std::fmt::Display {
    fn refused(&self) -> bool;
}

impl Refusal for TransportError {
    fn refused(&self) -> bool {
        crate::relay_keys::not_admitted(self)
    }
}

impl Refusal for NotStood {
    fn refused(&self) -> bool {
        matches!(self, NotStood::InChannel(e) if crate::relay_keys::not_admitted(e))
    }
}

/// Stand at the relay through `stand`, which makes a stand at the address it is given
/// ([`stand_at`] there), each waiting a known time for its channel
/// ([`kotton_net::transport::relay_channel::PROVE_WAIT`]). First at the address the relay's
/// stands go to now. Where no channel completed there under the relay's key
/// ([`NotStood::NoChannel`]), which is a machine there that does not answer and one that answers
/// under another key alike, at each other address of the relay's own list, in the list's order,
/// stopping at the first where a channel completes under its key; that address is then where
/// every stand at the relay goes. What is read inside such a channel is the relay's answer at
/// that address, a stand held, not admitted or full alike: at the address in use it starts no
/// walk, and at a walked address it ends the walk there. An address that answers so has proved
/// the relay's key, and one that does not is never stood at.
///
/// A walk is made under one lock with the address the stands go to, and is counted whatever it
/// found. A stand that failed where no walk has been made since it read the address walks; one
/// that finds a walk made since takes that walk's outcome and makes none: where the walk moved
/// the stands it stands there once, and where it found nothing its own failure is the answer. So
/// the stands that met one failure make one walk. Where no address answers, the stands stay
/// where they were and the first failure is the answer. A relay whose key is not on record has
/// nothing that proves an address, and is stood at at the one address alone. A relay whose key on
/// record is no key is stood at nowhere: nothing is dialled, no walk is made or counted, and the
/// answer is [`NotStood::NoKey`].
async fn stand_at_an_address<T, F, Fut>(at: &RelayAddresses, key: KeyOnRecord, mut stand: F) -> Result<T, NotStood>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<T, NotStood>>,
{
    let relay = match key {
        KeyOnRecord::NoKey => {
            return Err(NotStood::NoKey(TransportError::ConfigError(
                "the relay's key on record is no key; add the relay again".into(),
            )))
        }
        key => key.held(),
    };
    let (tried, walks) = {
        let in_use = at.in_use.lock().await;
        (in_use.at.clone(), in_use.walks)
    };
    let unanswered = match stand(tried.clone()).await {
        Err(e @ NotStood::NoChannel(_)) => e,
        answered => return answered,
    };
    if relay.is_none() {
        return Err(unanswered);
    }
    let mut in_use = at.in_use.lock().await;
    if in_use.walks != walks {
        // `tried` is a copy of `in_use.at` as it was read, so the text is the same where the
        // walk made since moved nothing.
        if in_use.at == tried {
            return Err(unanswered);
        }
        let moved = in_use.at.clone();
        drop(in_use);
        return stand(moved).await;
    }
    in_use.walks += 1;
    // Passed over by the address's form, as the list holds it: `tried` is the address in use.
    for next in at.list.iter().filter(|a| !kotton_schemas::membership::same_relay_address(a, &tried)) {
        match stand(next.clone()).await {
            Err(NotStood::NoChannel(e)) => {
                tracing::info!(error = %e, "another address of the relay's list did not answer either");
            }
            answered => {
                tracing::info!("the relay answered at another address of its list; its stands go there now");
                in_use.at = next.clone();
                return answered;
            }
        }
    }
    Err(unanswered)
}

/// Stand at the relay whose key is `relay` through `stand`, which makes one stand in a channel
/// of its own completed under that key, presenting the key given. First under the key `who`
/// holds there that stands, read at every attempt, so a key held or rotated while the loop waited
/// is the one presented: a person's own ([`RelayKeyring::standing_key`]), and none where they
/// hold none, which a relay that admits anyone admits and a narrowed relay refuses, so they do
/// not stand there; and the node's, held under [`crate::relay_keys::THE_NODE`], and no
/// person's. Never the key that opens, and never a key chosen across the people a node holds.
///
/// Where the relay answers that stand not admitted — inside its channel, and no other failure —
/// once more under each other key a device last handed `who` for that relay, where `who` held
/// the key refused, and nothing handed to anyone else ([`RelayKeyring::to_try_at`]), newest
/// handed first, one stand
/// for each key however many were handed it, stopping at the first it admits, which is then
/// held in place of the key refused by the one it was handed to, where they still hold that key
/// ([`RelayKeyring::admitted`]). A stand that fails short of the relay's answer ends the stands
/// for that refusal. So a refusal of the key held costs at most one stand for each such key,
/// and a key held that is admitted costs none. Where none is admitted, nothing held changes and
/// the relay's refusal of the key held is the answer. A stand that presented nothing tries
/// nothing. A relay whose key is not on record has no keys held for it, and is stood at once.
async fn stand_at<T, E, F, Fut>(keys: &RelayKeyring, relay: Option<RelayId>, who: &StandsAs, mut stand: F) -> Result<T, E>
where
    E: Refusal,
    F: FnMut(Option<AdmissionKey>) -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let held = relay.and_then(|r| keys.standing_key(who.name(), &r).map(|(key, _)| key));
    let refused = match stand(held.clone()).await {
        Err(e) if e.refused() => e,
        other => return other,
    };
    let Some(relay) = relay else { return Err(refused) };
    for trial in keys.to_try_at(&relay, who, held.as_ref()) {
        match stand(Some(trial.key().clone())).await {
            Ok(standing) => {
                if keys.admitted(&relay, &trial) {
                    tracing::info!("the relay admitted a key this person's own device handed, in place of the key it refused");
                } else {
                    tracing::info!("the relay admitted a key this person's own device handed; the key held changed meanwhile, and stays");
                }
                return Ok(standing);
            }
            Err(e) if e.refused() => {}
            Err(e) => {
                tracing::info!(error = %e, "a stand under a key this person's own device handed failed short of an answer; no more are made for this refusal");
                break;
            }
        }
    }
    Err(refused)
}

/// Serve requests from one inbound relayed circuit until the peer closes it, or until what
/// `serves` names answers no handler.
///
/// The handler is asked of `serves` at each request, once it is read and before any of it is
/// served: a standing's reservation asks the table, by the key and the identity the circuit
/// names ([`handler_in`]), and where it answers none nothing is written and the circuit is let
/// go; a contact's door serves its one handler. A request already being served finishes. The
/// handler is handed who the circuit is from as the door admitted it: a
/// key, or a recovery claim's standing, which names no key (#511). A claim's
/// circuit is written down by no line that names a key or the identity.
async fn serve_relayed_conn<S>(conn: RelayedConnection<S>, serves: Serves)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let peer = conn.peer().clone();
    // What a line may name the peer by: its key, and nothing for a claimant.
    let named = peer.did().unwrap_or_default().to_string();
    loop {
        let p = peer.clone();
        match conn
            .serve_one_request_or_end(|req| {
                let handler = serves.handler_for(&conn);
                async move {
                    match handler {
                        Some(h) => Some(h.serve(p, req).await),
                        None => None,
                    }
                }
            })
            .await
        {
            Ok(true) => {}      // served one request; continue
            Ok(false) => break, // peer closed cleanly, or nothing serves it now
            Err(e) => {
                // A gateway drops its circuit when the browser behind it goes
                // away, and at this layer that is a reset, not a close. It is
                // the ordinary end of a session, not a fault.
                let text = e.to_string();
                if text.contains("reset") || text.contains("closed") {
                    tracing::info!(peer = %named, "relayed circuit ended without a close");
                } else {
                    tracing::warn!(peer = %named, error = %e, "relayed request error");
                }
                break;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::relay_keys::Tier;

    pub(crate) fn reachability(nat: NatNetworkConfig) -> Reachability {
        standing(nat, SigningKey::generate(&mut rand::rngs::OsRng))
    }

    /// A node holding one standing, under `key`.
    pub(crate) fn standing(nat: NatNetworkConfig, key: SigningKey) -> Reachability {
        let reach = Reachability::new(nat);
        reach.stand_node(key).expect("the first standing");
        reach
    }

    /// The config is live, not boot-time: what the dial side reads after a
    /// `relay set` is the new value, with no restart and no rebind.
    #[tokio::test]
    async fn reconfigure_replaces_what_the_dial_side_reads() {
        let device = reachability(NatNetworkConfig::default());
        assert_eq!(device.nat().relay_url, "");

        device
            .reconfigure(NatNetworkConfig {
                relay_url: "https://relay.example".to_string(),
                ..NatNetworkConfig::default()
            })
            .await
            .expect("a relay set takes effect at once");

        assert_eq!(device.nat().relay_url, "https://relay.example");
    }

    /// The readout says `None` with no relay named and `Down` the
    /// moment one is — nothing has been held yet, and the readout never says
    /// more than the relay has accepted.
    #[tokio::test]
    async fn the_readout_never_claims_more_than_the_relay_accepted() {
        let device = reachability(NatNetworkConfig::default());
        assert_eq!(device.relay_readout(), RelayReadout::NONE);

        device
            .reconfigure(NatNetworkConfig {
                relay_url: "https://relay.example".to_string(),
                ..NatNetworkConfig::default()
            })
            .await
            .expect("a relay set takes effect at once");

        let named = device.relay_readout();
        assert_eq!(named.state, RelayState::Down, "{named:?}");
        assert_eq!((named.reservations_wanted, named.reservations_live), (0, 0));
    }

    /// A device with no relay configured still binds and is reachable directly —
    /// the relay is a fallback for when it is not, not a precondition.
    ///
    /// The bound address is asserted against [`crate::scope`] rather than against a
    /// literal, so the listener cannot quietly go back to naming its own address —
    /// which is what made every two-node test raise a firewall dialog.
    #[tokio::test]
    async fn binds_without_a_relay() {
        let device = reachability(NatNetworkConfig::default());

        // Port 0 — the OS picks one, so the test cannot collide with anything.
        let listener = device
            .bind_peer_listener(0)
            .await
            .expect("binding needs no relay and no paired peers");

        let addr = listener.local_addr();
        assert_eq!(device.peer_listen_addr(), Some(addr), "the bound address is kept");
        assert_eq!(
            addr.ip(),
            std::net::IpAddr::V4(crate::scope::inbound_bind_ip()),
            "the peer listener binds the address this run's scope allows"
        );
    }

    /// The allowlist the peer listener's door admits from is the one the caller seeds —
    /// one set, not a copy, or "who may connect" and "who I announce to" drift.
    #[tokio::test]
    async fn the_allowlist_is_shared_not_copied() {
        let device = reachability(NatNetworkConfig::default());
        let key = device.standing_keys()[0];
        let peer = VerifyingKey::from_bytes(&SigningKey::generate(&mut rand::rngs::OsRng).verifying_key().to_bytes())
            .unwrap();

        device.set_of(&key).unwrap().write().unwrap().insert(peer);

        assert!(
            device.set_of(&key).unwrap().read().unwrap().contains(&peer),
            "a second handle sees what the first one wrote"
        );
    }

    /// A relay that admits a stand under the keys in its set and refuses every other with
    /// not admitted, and counts every stand made to it, in order, by the key presented.
    #[derive(Clone, Default)]
    struct ARelay {
        reads: Arc<RwLock<Vec<AdmissionKey>>>,
        stands: Arc<std::sync::Mutex<Vec<Option<AdmissionKey>>>>,
    }

    impl ARelay {
        fn reading(keys: &[AdmissionKey]) -> Self {
            let relay = Self::default();
            relay.read(keys);
            relay
        }

        fn read(&self, keys: &[AdmissionKey]) {
            *self.reads.write().unwrap() = keys.to_vec();
        }

        /// One stand under `key`, in a channel of its own.
        fn stand(&self, key: Option<AdmissionKey>) -> impl std::future::Future<Output = Result<(), TransportError>> {
            let admitted = key.as_ref().is_some_and(|k| self.reads.read().unwrap().contains(k));
            self.stands.lock().unwrap().push(key);
            async move {
                if admitted {
                    Ok(())
                } else {
                    Err(TransportError::AuthenticationFailed("the relay refused: not admitted by this relay's rule".into()))
                }
            }
        }

        /// The stands made since the last asked, by the key each presented.
        fn stands(&self) -> Vec<Option<AdmissionKey>> {
            std::mem::take(&mut *self.stands.lock().unwrap())
        }
    }

    fn k(b: u8) -> AdmissionKey {
        AdmissionKey::from_bytes([b; 32])
    }

    /// Sam, as a stand for Sam names them.
    fn sam() -> StandsAs {
        StandsAs::Person("sam".into())
    }

    fn person(name: &str) -> StandsAs {
        StandsAs::Person(name.into())
    }

    const R: RelayId = [1u8; 32];
    const URL: &str = "http://r:7700";

    /// **A person's reservation presents that person's relay key.** Two people stand at one
    /// relay, each holding a key of their own there; every reservation made for each person's
    /// standing stands as that person, and its stand presents that person's key and never the
    /// other's.
    #[tokio::test]
    async fn a_persons_reservation_presents_that_persons_relay_key() {
        let device = Reachability::new(NatNetworkConfig::default());
        for (person, n, peer) in [("alice", 221u8, 223u8), ("bob", 222, 224)] {
            let held = Held { key: DeviceKey::from_bytes(&[n; 32]), ends: Ends::NoSealedCopy };
            assert!(device.stand_person(person, held).unwrap(), "{person} stands");
            assert!(device.serve_person(person, link_tests::echoing()));
            let peer = SigningKey::from_bytes(&[peer; 32]).verifying_key().to_bytes();
            device.set_of_person(person).unwrap().write().unwrap().insert(VerifyingKey::from_bytes(&peer).unwrap());
        }
        let keys = device.relay_keys();
        keys.hold_as_operator("alice", &R, Some(URL), k(1), Some(k(2)));
        keys.hold_as_operator("bob", &R, Some(URL), k(3), Some(k(4)));
        let standings = device.standings.read().standings.clone();
        let relays = vec![(URL.to_string(), KeyOnRecord::Held(R), Arc::new(RelayAddresses::new(URL, Vec::new())))];
        let wanted = wanted_of(&standings, &relays, rendezvous::unix_now(), &device.standings);
        assert_eq!(wanted.len(), 4, "two handles for each person's one peer");

        let relay = ARelay::reading(&[k(1), k(3)]);
        for (person, theirs) in [("alice", k(1)), ("bob", k(3))] {
            let id = device.person_standing(person).unwrap().id;
            let its: Vec<&Wanted> = wanted.iter().filter(|w| w.standing == Some(id)).collect();
            assert_eq!(its.len(), 2, "{person}: the reservations made for their standing");
            for w in its {
                assert_eq!(w.stands_as, StandsAs::Person(person.into()), "{person}: a reservation of theirs stands as another");
                stand_at(&keys, Some(R), &w.stands_as, |key| relay.stand(key)).await.expect("admitted");
                assert_eq!(relay.stands(), vec![Some(theirs.clone())], "{person}: their reservation presented another key");
            }
        }
    }

    /// What one of the person's own full devices, `node`, hands for `relay`.
    fn handed(ring: &RelayKeyring, node: u8, relay: &RelayId, present: u8, offer: u8) {
        let a = kotton_wire::rendezvous::RelayAdmission {
            present: kotton_wire::ipc::SecretText::new(k(present).to_text()),
            offer: Some(kotton_wire::ipc::SecretText::new(k(offer).to_text())),
        };
        ring.learn("sam", &[node; 32], true, URL, relay, Some(&a));
    }

    /// **A device whose key the relay admits stands once, and presents and passes on what it
    /// did.** It holds an invite the relay reads; its person's own devices hand it an earlier
    /// key the relay also reads, and a key the relay does not read. Each stand is one stand
    /// under the invite, and what it presents and what it hands its own devices are the
    /// invite's pair, round after round.
    #[tokio::test]
    async fn a_device_whose_key_the_relay_admits_makes_no_second_stand() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(7), Some(k(8)));
        handed(&ring, 3, &R, 5, 6);
        handed(&ring, 4, &R, 9, 10);
        let relay = ARelay::reading(&[k(7), k(5)]);
        for round in 0..3 {
            stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("the invite is admitted");
            assert_eq!(relay.stands(), vec![Some(k(7))], "round {round}: a second stand while the key held is admitted");
        }
        assert_eq!((ring.present_for("sam", &R), ring.offer_for("sam", &R)), (Some(k(7)), Some(k(8))));
        let own = ring.for_own_device("sam", &R).expect("handed on");
        assert_eq!((own.present.expose(), own.offer.map(|o| o.expose().to_string())), (k(7).to_text().as_str(), Some(k(8).to_text())));
    }

    /// **A device with no invite, handed an earlier and a later key in either order, presents
    /// one key throughout while the relay admits it.** The relay reads both, as the current
    /// and the one before. Whichever was handed first is held, the other is kept to try, and
    /// every stand is one, under the key held.
    #[tokio::test]
    async fn a_device_with_no_invite_handed_two_keys_in_either_order_presents_one_throughout() {
        for (first, second) in [((5, 6), (9, 10)), ((9, 10), (5, 6))] {
            let ring = RelayKeyring::default();
            let relay = ARelay::reading(&[k(5), k(9)]);
            handed(&ring, 3, &R, first.0, first.1);
            assert_eq!(ring.present_for("sam", &R), Some(k(first.0)));
            stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("admitted");
            handed(&ring, 4, &R, second.0, second.1);
            for _ in 0..3 {
                stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("admitted");
                handed(&ring, 3, &R, first.0, first.1);
                handed(&ring, 4, &R, second.0, second.1);
            }
            assert_eq!(relay.stands(), vec![Some(k(first.0)); 4], "{first:?} then {second:?}: the key presented moved");
            assert_eq!((ring.present_for("sam", &R), ring.offer_for("sam", &R)), (Some(k(first.0)), Some(k(first.1))));
        }
    }

    /// **A refused device handed only keys the relay does not read stands once for each, at
    /// that relay only, keeps what it held and says the relay did not admit it.** Its invite
    /// is refused; two of its person's devices handed it a key each for that relay, and a
    /// third a key for another relay it also holds an invite at. The relay reads none: one
    /// stand under the invite, one under each key for that relay, newest handed first, none
    /// under the other relay's key; the answer is not admitted, and what is held, presented
    /// and passed on is the invite's pair. At each refusal, the same again.
    #[tokio::test]
    async fn a_refused_device_handed_only_keys_the_relay_does_not_read_stands_once_for_each_and_keeps_what_it_held() {
        const OTHER: RelayId = [2u8; 32];
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.hold_invited("sam", &OTHER, k(13), Some(k(14)));
        handed(&ring, 3, &R, 3, 4);
        handed(&ring, 4, &R, 5, 6);
        handed(&ring, 5, &OTHER, 11, 12);
        let relay = ARelay::reading(&[k(20)]);
        for round in 0..2 {
            let refused = stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect_err("nothing was admitted");
            assert!(crate::relay_keys::not_admitted(&refused), "round {round}: {refused}");
            assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5)), Some(k(3))], "round {round}");
            assert_eq!((ring.at("sam", &R).present, ring.offer_for("sam", &R)), (Some((k(1), Tier::Invited)), Some(k(2))));
            assert_eq!(ring.present_for("sam", &OTHER), Some(k(13)), "the other relay's keys changed");
        }
    }

    /// **The stands are counted.** One for each other key handed at each refusal of the key
    /// held: each distinct from the key refused — a key handed that is now the key held is not
    /// tried — and from each other — one key two devices handed is one stand; newest handed
    /// first; stopping at the first the relay admits, which is held in place of the key
    /// refused with the key to pass on handed beside it; and none while the key held is
    /// admitted. A failure that is not the relay's refusal tries nothing.
    #[tokio::test]
    async fn the_stands_are_one_for_each_other_key_at_each_refusal_and_stop_at_the_first_admitted() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 3, 4); // A
        ring.hold_invited("sam", &R, k(3), Some(k(4))); // the person stands an invite with A's key
        handed(&ring, 7, &R, 9, 10); // E
        handed(&ring, 4, &R, 5, 6); // B
        handed(&ring, 5, &R, 5, 6); // C, the key B handed
        handed(&ring, 6, &R, 7, 8); // D
        let relay = ARelay::reading(&[k(5), k(9)]);

        stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("a key handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(3)), Some(k(7)), Some(k(5))], "the first refusal");
        assert_eq!((ring.at("sam", &R).present, ring.offer_for("sam", &R)), (Some((k(5), Tier::Invited)), Some(k(6))));
        for _ in 0..3 {
            stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("admitted");
        }
        assert_eq!(relay.stands(), vec![Some(k(5)); 3], "a second stand while the key held is admitted");

        relay.read(&[k(9), k(3)]);
        stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("a key handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(5)), Some(k(7)), Some(k(9))], "the second refusal");
        assert_eq!((ring.present_for("sam", &R), ring.offer_for("sam", &R)), (Some(k(9)), Some(k(10))));

        let failed = stand_at(&ring, Some(R), &sam(), |key| {
            relay.stands.lock().unwrap().push(key);
            async { Err::<(), _>(TransportError::AnotherKey("another key".into())) }
        })
        .await;
        assert!(matches!(failed, Err(TransportError::AnotherKey(_))));
        assert_eq!(relay.stands(), vec![Some(k(9))], "a failure that is not a refusal was read as one");
        assert_eq!(ring.present_for("sam", &R), Some(k(9)));
    }

    /// **A relay whose key is not on record is stood at once, and nothing is tried.**
    #[tokio::test]
    async fn a_relay_whose_key_is_not_on_record_is_stood_at_once() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 3, 4);
        let relay = ARelay::reading(&[k(3)]);
        assert!(stand_at(&ring, None, &sam(), |key| relay.stand(key)).await.is_err());
        assert_eq!(relay.stands(), vec![None]);
    }

    /// **The key an operator's device keeps is never replaced by a handed key, and its
    /// refusal tries nothing.**
    #[tokio::test]
    async fn a_refusal_of_mine_kept_tries_nothing() {
        let ring = RelayKeyring::default();
        ring.hold_as_operator("sam", &R, Some(URL), k(1), Some(k(2)));
        handed(&ring, 3, &R, 3, 4);
        let relay = ARelay::reading(&[k(3)]);
        assert!(stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.is_err());
        assert_eq!(relay.stands(), vec![Some(k(1))], "a refusal of mine kept tried a handed key");
        assert_eq!(ring.at("sam", &R).present, Some((k(1), Tier::KeptMine)));
    }

    /// What one of `user`'s own full devices, `node`, hands for `relay`.
    fn handed_to(ring: &RelayKeyring, user: &str, node: u8, relay: &RelayId, present: u8, offer: u8) {
        let a = kotton_wire::rendezvous::RelayAdmission {
            present: kotton_wire::ipc::SecretText::new(k(present).to_text()),
            offer: Some(kotton_wire::ipc::SecretText::new(k(offer).to_text())),
        };
        ring.learn(user, &[node; 32], true, URL, relay, Some(&a));
    }

    /// **People at one relay: one's key refused, another's handed key is never stood under,
    /// and each other stands under their own.** Sam holds an invite, Jo a key one of Jo's
    /// devices handed, and Lu the same invite as Sam; each was handed another key, which the
    /// relay reads of Jo's and of Lu's. Sam's stand presents Sam's invite and, refused, tries
    /// only what Sam's own devices handed: two stands, none under Jo's keys or under the key
    /// handed Lu, who holds the key refused, and the answer is the refusal. Jo's stand presents
    /// Jo's key and is admitted under it. Every key held and every record is as it was:
    /// nothing is sealed.
    #[tokio::test]
    async fn one_persons_refusal_never_stands_anothers_handed_key() {
        let ring = RelayKeyring::default();
        let sealed = Arc::new(std::sync::Mutex::new(0));
        ring.seal_admitted_with({
            let sealed = Arc::clone(&sealed);
            Arc::new(move |_, _, _, _, _| *sealed.lock().unwrap() += 1)
        });
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed_to(&ring, "sam", 3, &R, 3, 4);
        handed_to(&ring, "jo", 4, &R, 11, 12);
        handed_to(&ring, "jo", 5, &R, 15, 16);
        ring.hold_invited("lu", &R, k(1), Some(k(2)));
        handed_to(&ring, "lu", 6, &R, 17, 18);
        let relay = ARelay::reading(&[k(15), k(11), k(17)]);
        let answer = stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await;
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(3))], "a key another person's device handed was stood under");
        assert!(matches!(&answer, Err(e) if crate::relay_keys::not_admitted(e)), "sam's keys were not refused");
        stand_at(&ring, Some(R), &person("jo"), |key| relay.stand(key)).await.expect("jo's own key is admitted");
        assert_eq!(relay.stands(), vec![Some(k(11))], "jo's stand did not present jo's key");
        assert_eq!(ring.at("jo", &R).present, Some((k(11), Tier::Learned)), "jo's key held changed");
        assert_eq!(ring.at("sam", &R).present, Some((k(1), Tier::Invited)));
        assert_eq!(ring.at("lu", &R).present, Some((k(1), Tier::Invited)), "lu's key held changed");
        assert_eq!(*sealed.lock().unwrap(), 0, "a record was sealed");
    }

    /// One pair admitted, as `(person, relay, refused, key, offer)`.
    type Sealed = (String, RelayId, AdmissionKey, AdmissionKey, Option<AdmissionKey>);

    /// The keeper of every pair admitted in `ring`.
    fn sealing(ring: &RelayKeyring) -> Arc<std::sync::Mutex<Vec<Sealed>>> {
        let sealed = Arc::new(std::sync::Mutex::new(Vec::new()));
        ring.seal_admitted_with({
            let sealed = Arc::clone(&sealed);
            Arc::new(move |user: &str, relay: &RelayId, refused: &AdmissionKey, key: &AdmissionKey, opens: Option<&AdmissionKey>| {
                sealed.lock().unwrap().push((user.to_string(), *relay, refused.clone(), key.clone(), opens.cloned()));
            })
        });
        sealed
    }

    /// **Two people on this machine who hold one refused key, each handed the key the relay
    /// admits, each take only their own pair.** Sam, Jo and Lu each stood here with the same
    /// invite. One of Sam's devices and one of Jo's each handed the key the relay now reads, each
    /// with its own key to pass on; one of Lu's handed a key the relay does not read. Sam's stand
    /// is refused under the invite and admitted under the key Sam was handed: Sam holds it with
    /// Sam's key to pass on, and the keeper seals Sam's record alone; Jo and Lu hold the invite as
    /// they did. Jo's stand then does the same for Jo alone. Lu's is refused under both, and Lu
    /// keeps the invite, with nothing of Lu's sealed.
    #[tokio::test]
    async fn two_people_who_hold_one_refused_key_each_take_only_their_own_pair() {
        let ring = RelayKeyring::default();
        let sealed = sealing(&ring);
        for user in ["sam", "jo", "lu"] {
            ring.hold_invited(user, &R, k(1), Some(k(2)));
        }
        handed_to(&ring, "sam", 3, &R, 5, 6);
        handed_to(&ring, "jo", 4, &R, 5, 7);
        handed_to(&ring, "lu", 5, &R, 9, 10);
        let relay = ARelay::reading(&[k(5)]);
        let held = |user: &str| (ring.at(user, &R).present, ring.offer_for(user, &R));
        let invite = (Some((k(1), Tier::Invited)), Some(k(2)));

        stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("the key sam was handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5))]);
        assert_eq!(held("sam"), (Some((k(5), Tier::Invited)), Some(k(6))), "sam does not hold sam's pair");
        assert_eq!((held("jo"), held("lu")), (invite.clone(), invite.clone()), "sam's admission changed another's key");
        assert_eq!(*sealed.lock().unwrap(), vec![("sam".to_string(), R, k(1), k(5), Some(k(6)))], "a record other than sam's was sealed");

        stand_at(&ring, Some(R), &person("jo"), |key| relay.stand(key)).await.expect("the key jo was handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5))]);
        assert_eq!(held("jo"), (Some((k(5), Tier::Invited)), Some(k(7))), "jo does not hold jo's pair");
        assert_eq!(held("sam"), (Some((k(5), Tier::Invited)), Some(k(6))), "jo's admission changed sam's");

        let refused = stand_at(&ring, Some(R), &person("lu"), |key| relay.stand(key)).await;
        assert!(matches!(&refused, Err(e) if crate::relay_keys::not_admitted(e)), "lu was admitted");
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(9))], "lu's stand tried a key another was handed");
        assert_eq!(held("lu"), invite, "lu's key changed");
        assert_eq!(sealed.lock().unwrap().len(), 2, "lu's record was sealed");
    }

    /// **Of the pairs one device handed, the last is kept and no earlier one is stood under.**
    /// One of Sam's devices hands a pair and then another; the relay reads only the first. The
    /// refusal of Sam's invite stands under it and under the last pair, and not under the first,
    /// and Sam keeps the invite.
    #[tokio::test]
    async fn of_the_pairs_one_device_handed_only_the_last_is_stood_under() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 3, 4);
        handed(&ring, 3, &R, 5, 6);
        let relay = ARelay::reading(&[k(3)]);
        let refused = stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await;
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5))], "an earlier pair the device handed was stood under");
        assert!(matches!(&refused, Err(e) if crate::relay_keys::not_admitted(e)), "the answer is not the relay's refusal");
        assert_eq!((ring.present_for("sam", &R), ring.offer_for("sam", &R)), (Some(k(1)), Some(k(2))));
    }

    /// **A device that hands the key held hands its last pair.** One of Sam's devices hands a
    /// pair, and then the pair whose key is the invite Sam holds; the relay reads only the
    /// first. The refusal of the invite stands under it alone: the first pair is no longer the
    /// last that device handed, and the pair it handed last is the key refused.
    #[tokio::test]
    async fn a_device_that_hands_the_key_held_is_stood_under_for_no_earlier_pair() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 3, 4);
        handed(&ring, 3, &R, 1, 2);
        let relay = ARelay::reading(&[k(3)]);
        let refused = stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await;
        assert_eq!(relay.stands(), vec![Some(k(1))], "a pair the device handed before the key held was stood under");
        assert!(matches!(&refused, Err(e) if crate::relay_keys::not_admitted(e)), "the answer is not the relay's refusal");
        assert_eq!((ring.present_for("sam", &R), ring.offer_for("sam", &R)), (Some(k(1)), Some(k(2))));
    }

    /// **Two devices that handed one key each keep it as the last they handed.** Two of Sam's
    /// devices hand one pair; the second then hands another key. The relay reads only the
    /// first key. The refusal of Sam's invite stands under the second device's last key and
    /// then under the first device's, which the relay admits.
    #[tokio::test]
    async fn two_devices_that_handed_one_key_each_keep_it_as_their_last() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 5, 6);
        handed(&ring, 4, &R, 5, 6);
        handed(&ring, 4, &R, 7, 8);
        let relay = ARelay::reading(&[k(5)]);
        stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("the key the first device last handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(7)), Some(k(5))], "the key the first device last handed was not stood under");
        assert_eq!((ring.at("sam", &R).present, ring.offer_for("sam", &R)), (Some((k(5), Tier::Invited)), Some(k(6))));
    }

    /// **One key two devices handed with different keys to pass on is one stand, and the pair
    /// handed last of the two is admitted.** Two of Sam's devices hand one key to stand with,
    /// each with its own key to pass on. The refusal of Sam's invite stands under that key
    /// once, and Sam holds it with the key to pass on of the pair handed last.
    #[tokio::test]
    async fn one_key_two_devices_handed_is_one_stand_and_takes_the_last_pairs_key_to_pass_on() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 5, 6);
        handed(&ring, 4, &R, 5, 7);
        let relay = ARelay::reading(&[k(5)]);
        stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("the key handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5))], "not one stand under the key two devices handed");
        assert_eq!(
            (ring.at("sam", &R).present, ring.offer_for("sam", &R)),
            (Some((k(5), Tier::Invited)), Some(k(7))),
            "the key to pass on admitted is not the one in the pair handed last"
        );
    }

    /// **The first pair a device was handed is still the last its device handed once an invite
    /// is stood in its place.** Sam's device holds no key; one of Sam's devices hands it a
    /// pair, which it holds; Sam then stands an invite here. The relay refuses the invite and
    /// reads the first pair: it is stood under, admitted, and held with its key to pass on.
    #[tokio::test]
    async fn the_first_pair_held_is_stood_under_once_an_invite_takes_its_place() {
        let ring = RelayKeyring::default();
        handed(&ring, 3, &R, 5, 6);
        assert_eq!(ring.at("sam", &R).present, Some((k(5), Tier::Learned)));
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        let relay = ARelay::reading(&[k(5)]);
        stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.expect("the first pair handed is admitted");
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5))], "the first pair handed was not stood under");
        assert_eq!((ring.at("sam", &R).present, ring.offer_for("sam", &R)), (Some((k(5), Tier::Invited)), Some(k(6))));
    }

    /// **A trial that fails short of the relay's answer ends the trials for that refusal.**
    /// The held key is refused; the newest key handed meets a channel under another key, and
    /// the key handed before it, which the relay would admit, is not stood under. What was held
    /// stays held, and the answer is the relay's refusal.
    #[tokio::test]
    async fn a_trial_that_fails_short_of_an_answer_ends_the_trials() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed(&ring, 3, &R, 3, 4);
        handed(&ring, 4, &R, 5, 6);
        let relay = ARelay::reading(&[k(3)]);
        let refused = stand_at(&ring, Some(R), &sam(), |key| {
            let short = key == Some(k(5));
            let answer = relay.stand(key);
            async move {
                if short {
                    Err(TransportError::AnotherKey("another key".into()))
                } else {
                    answer.await
                }
            }
        })
        .await;
        assert_eq!(relay.stands(), vec![Some(k(1)), Some(k(5))], "the trials went on past a stand that failed short of an answer");
        assert!(matches!(&refused, Err(e) if crate::relay_keys::not_admitted(e)), "the answer is not the relay's refusal");
        assert_eq!((ring.present_for("sam", &R), ring.offer_for("sam", &R)), (Some(k(1)), Some(k(2))));
    }

    // ── Whose key each stand presents ─────────────────────────────────────────────────

    /// The relay `R`, at `URL`, as the reconcile holds it.
    fn at_r() -> Vec<(String, KeyOnRecord, Arc<RelayAddresses>)> {
        vec![(URL.to_string(), KeyOnRecord::Held(R), Arc::new(RelayAddresses::new(URL, vec![URL.to_string()])))]
    }

    /// The peer a standing in these cases admits, so it wants a reservation.
    fn a_peer() -> VerifyingKey {
        VerifyingKey::from_bytes(&SigningKey::from_bytes(&[201; 32]).verifying_key().to_bytes()).unwrap()
    }

    /// Stand `person` under the device key `[n; 32]`, served, admitting [`a_peer`].
    fn person_stands(device: &Reachability, person: &str, n: u8) {
        let held = Held { key: DeviceKey::from_bytes(&[n; 32]), ends: Ends::NoSealedCopy };
        assert!(device.stand_person(person, held).expect("a person's standing"));
        assert!(device.serve_person(person, super::link_tests::echoing()));
        device.set_of_person(person).unwrap().write().unwrap().insert(a_peer());
    }

    /// Serve the node's own standing, under `key`, admitting [`a_peer`].
    fn node_served(device: &Reachability, key: &SigningKey) {
        let public = key.verifying_key().to_bytes();
        assert!(device.serve_standing(&public, super::link_tests::echoing()));
        device.set_of(&public).unwrap().write().unwrap().insert(a_peer());
    }

    /// A contact's door of `person`'s, under the identity key `[identity; 32]`.
    fn inbox(person: &str, identity: u8, contact: u8) -> DmInbox {
        DmInbox {
            person: person.to_string(),
            own_identity: SigningKey::from_bytes(&[identity; 32]),
            contact_pub: SigningKey::from_bytes(&[contact; 32]).verifying_key().to_bytes(),
            handler: super::link_tests::echoing(),
        }
    }

    /// The pair handles a contact's door of `identity`'s with `contact` reserves under, by epoch.
    fn door_handles(identity: u8, contact: u8, now: u64) -> Vec<[u8; 32]> {
        let epoch = kotton_crypto::epoch_at(now);
        [Some(epoch), epoch.checked_sub(1)]
            .into_iter()
            .flatten()
            .map(|e| {
                let own = SigningKey::from_bytes(&[identity; 32]);
                let theirs = SigningKey::from_bytes(&[contact; 32]).verifying_key().to_bytes();
                rendezvous::dm_door(&own, &theirs, e).unwrap().handle.signing_key.verifying_key().to_bytes()
            })
            .collect()
    }

    /// The key the first stand of `wanted` presents at `relay`, made as the reconcile's task
    /// makes it.
    async fn first_presented(device: &Reachability, wanted: &Wanted, relay: &ARelay) -> Option<AdmissionKey> {
        let _ = stand_at(&device.relay_keys(), Some(R), &wanted.stands_as, |key| relay.stand(key)).await;
        relay.stands().first().cloned().flatten()
    }

    /// **Each stand presents its own person's relay key.** Sam holds an invite at the relay,
    /// and Jo holds *mine* there, which ranks above it and is the machine's pick. Each stands,
    /// and each has a contact's door. The reservation wanted for each one's standing names that
    /// one, and so does each door of theirs; each stand presents that person's key: none of
    /// Sam's presents Jo's key because the device holds it, and none of Jo's presents Sam's.
    #[tokio::test]
    async fn each_stand_presents_its_own_persons_relay_key() {
        let device = Reachability::new(NatNetworkConfig::default());
        device.holds_people();
        let ring = device.relay_keys();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.hold_as_operator("jo", &R, None, k(3), Some(k(4)));
        assert_eq!(ring.present_at(&R), Some(k(3)), "the machine's pick is jo's");
        person_stands(&device, "sam", 31);
        person_stands(&device, "jo", 32);
        device.dm_inboxes().write().unwrap().extend([inbox("sam", 41, 51), inbox("jo", 42, 52)]);
        let relay = ARelay::reading(&[k(1), k(3)]);
        let now = rendezvous::unix_now();
        let keys = |who: &str| if who == "sam" { k(1) } else { k(3) };

        let standings = device.standings_wanted(&at_r(), now);
        let mut stood = Vec::new();
        for w in &standings {
            let whose = ["sam", "jo"].into_iter().find(|p| device.person_standing(p).map(|s| s.id) == w.standing).expect("a standing's reservation");
            assert_eq!(w.stands_as, person(whose), "a reservation of {whose}'s standing names another");
            assert_eq!(first_presented(&device, w, &relay).await, Some(keys(whose)), "{whose}'s standing presented another's key");
            stood.push(whose);
        }
        stood.dedup();
        assert_eq!(stood, ["sam", "jo"], "a standing wants no reservation");

        let doors = device.doors_wanted(&at_r(), now);
        assert_eq!(doors.len(), 4, "two epochs of each contact's door");
        for w in &doors {
            let label = w.reservation_key.verifying_key().to_bytes();
            let whose = if door_handles(41, 51, now).contains(&label) { "sam" } else { "jo" };
            assert!(whose == "sam" || door_handles(42, 52, now).contains(&label), "a door nobody's");
            assert_eq!(w.stands_as, person(whose), "a contact's door of {whose}'s names another");
            assert_eq!(first_presented(&device, w, &relay).await, Some(keys(whose)), "{whose}'s door presented another's key");
        }
    }

    /// **A person with no relay key does not stand at a narrowed relay.** Sam holds an invite the
    /// relay reads; Jo holds no key there. Jo's stand presents none, is refused, and tries
    /// nothing: no stand is made under Sam's key. At a relay that admits anyone, Jo's stand,
    /// presenting none, is admitted.
    #[tokio::test]
    async fn a_person_with_no_relay_key_does_not_stand_at_a_narrowed_relay() {
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        handed_to(&ring, "sam", 3, &R, 5, 6);
        let relay = ARelay::reading(&[k(1), k(5)]);
        let refused = stand_at(&ring, Some(R), &person("jo"), |key| relay.stand(key)).await;
        assert!(matches!(&refused, Err(e) if crate::relay_keys::not_admitted(e)), "jo stood at a narrowed relay");
        assert_eq!(relay.stands(), vec![None], "jo's stand presented a key, or tried one");

        let anyone = Arc::new(std::sync::Mutex::new(Vec::new()));
        stand_at(&ring, Some(R), &person("jo"), |key| {
            anyone.lock().unwrap().push(key);
            async { Ok::<(), TransportError>(()) }
        })
        .await
        .expect("a relay that admits anyone admits jo");
        assert_eq!(*anyone.lock().unwrap(), vec![None]);
    }

    /// **The key that opens is not presented at a person's stand.** Sam's vault handed Sam the key
    /// that opens at its relay, and Sam holds no other there. Sam's stand presents none, though
    /// the relay would read that key, and the refusal tries nothing.
    #[tokio::test]
    async fn a_key_that_opens_is_not_presented_at_a_persons_stand() {
        let ring = RelayKeyring::default();
        let opens = kotton_wire::rendezvous::RelayAdmission { present: kotton_wire::ipc::SecretText::new(k(3).to_text()), offer: None };
        ring.learn("sam", &[9u8; 32], false, URL, &R, Some(&opens));
        assert_eq!(ring.at("sam", &R).present, Some((k(3), Tier::Opens)));
        let relay = ARelay::reading(&[k(3)]);
        assert!(stand_at(&ring, Some(R), &sam(), |key| relay.stand(key)).await.is_err(), "sam stood under the key that opens");
        assert_eq!(relay.stands(), vec![None], "the key that opens was presented at sam's stand");
    }

    /// **A node that holds no people stands as itself.** A key is held under the node's name and
    /// another, ranked above it, under a person's. The node's own standing presents the node's,
    /// and so does a door it holds for that person.
    #[tokio::test]
    async fn a_node_that_holds_no_people_stands_as_itself() {
        let key = SigningKey::from_bytes(&[61; 32]);
        let device = standing(NatNetworkConfig::default(), key.clone());
        node_served(&device, &key);
        let ring = device.relay_keys();
        ring.hold_invited(crate::relay_keys::THE_NODE, &R, k(7), Some(k(8)));
        ring.hold_as_operator("sam", &R, None, k(1), Some(k(2)));
        assert_eq!(ring.present_at(&R), Some(k(1)), "the machine's pick is sam's");
        let now = rendezvous::unix_now();
        let door = rendezvous::dm_door(&SigningKey::from_bytes(&[41; 32]), &SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes(), kotton_crypto::epoch_at(now)).unwrap();
        device.dm_doors().write().unwrap().push(DmDoor { epoch: kotton_crypto::epoch_at(now), handle: door.handle, admit: door.admit, handler: super::link_tests::echoing() });
        let relay = ARelay::reading(&[k(1), k(7)]);

        let wanted: Vec<Wanted> = device.standings_wanted(&at_r(), now).into_iter().chain(device.doors_wanted(&at_r(), now)).collect();
        assert_eq!(wanted.iter().filter(|w| w.standing.is_none()).count(), 1, "the door held for sam is not wanted");
        assert!(wanted.iter().any(|w| w.standing.is_some()), "the node's standing is not wanted");
        for w in &wanted {
            assert_eq!(w.stands_as, StandsAs::Node, "a reservation of a node that holds no people stands as another");
            assert_eq!(first_presented(&device, w, &relay).await, Some(k(7)), "the node presented a key held under a person's name");
        }
    }

    /// **A node's own standing stands as the node at a node told it holds people.** The node is
    /// told it holds people, and then its own standing is registered and served. Sam and Jo each
    /// stood here with a key the relay reads; the node holds one of its own under the node's
    /// name. Every reservation the node's standing wants stands as the node, and its stand
    /// presents the node's key and no person's: the highest-ranked key the people here hold is
    /// presented by no stand of the node's. Refused, it tries nothing handed to Sam or Jo.
    #[tokio::test]
    async fn a_nodes_own_standing_stands_as_the_node_at_a_node_told_it_holds_people() {
        let key = SigningKey::from_bytes(&[62; 32]);
        let device = reachability(NatNetworkConfig::default());
        device.holds_people();
        device.stand_node(key.clone()).unwrap();
        node_served(&device, &key);
        let ring = device.relay_keys();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.hold_as_operator("jo", &R, None, k(3), Some(k(4)));
        handed_to(&ring, "sam", 3, &R, 5, 6);
        ring.hold_invited(crate::relay_keys::THE_NODE, &R, k(7), Some(k(8)));
        assert_eq!(ring.present_at(&R), Some(k(3)), "the highest-ranked key held here is jo's");

        let wanted = device.standings_wanted(&at_r(), rendezvous::unix_now());
        assert!(!wanted.is_empty(), "the node's standing is not wanted");
        let relay = ARelay::reading(&[k(1), k(3), k(7)]);
        for w in &wanted {
            assert_eq!(w.stands_as, StandsAs::Node, "a reservation of the node's own standing stands as another");
            assert_eq!(first_presented(&device, w, &relay).await, Some(k(7)), "the node's standing presented a key held under a person's name");
        }
        let refusing = ARelay::reading(&[k(5)]);
        assert!(stand_at(&ring, Some(R), &StandsAs::Node, |key| refusing.stand(key)).await.is_err(), "the node stood under a key handed to a person");
        assert_eq!(refusing.stands(), vec![Some(k(7))], "the node's refused stand tried a key handed to a person");
    }

    /// **Two people's labels for one hour share none.** Sam and Jo stand on one node, each with
    /// the same paired device in their set. The labels the reservations of Sam's standing are
    /// wanted under and the labels of Jo's, for the same hour at the same relay, share none: each
    /// is derived from the key that person stands under.
    #[tokio::test]
    async fn two_peoples_labels_for_one_hour_share_none() {
        let device = Reachability::new(NatNetworkConfig::default());
        device.holds_people();
        person_stands(&device, "sam", 31);
        person_stands(&device, "jo", 32);
        let now = rendezvous::unix_now();
        let labels = |whose: &str| -> HashSet<[u8; 32]> {
            let id = device.person_standing(whose).expect("stands").id;
            device
                .standings_wanted(&at_r(), now)
                .iter()
                .filter(|w| w.standing == Some(id))
                .map(|w| w.reservation_key.verifying_key().to_bytes())
                .collect()
        };
        let (sams, jos) = (labels("sam"), labels("jo"));
        assert!(!sams.is_empty() && !jos.is_empty(), "a standing wants no reservation");
        assert!(sams.is_disjoint(&jos), "two people's labels for one hour share one");
    }

    /// A relay's addresses as a test dials them: what each answers a stand, and every stand
    /// made, in order, by the address it was made at.
    #[derive(Clone, Default)]
    struct Addresses {
        answers: Arc<std::sync::Mutex<std::collections::HashMap<String, Answer>>>,
        stands: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[derive(Clone, Copy)]
    enum Answer {
        /// The relay, holding the stand.
        Stands,
        /// The relay, refusing it: not admitted.
        Refuses,
        /// Nothing there answers.
        Silent,
        /// A machine that completes its channel under another key than the relay's.
        AnotherKey,
        /// The relay, saying it is full.
        Full,
    }

    impl Addresses {
        fn answering(answers: &[(&str, Answer)]) -> Self {
            let a = Self::default();
            a.set(answers);
            a
        }

        fn set(&self, answers: &[(&str, Answer)]) {
            self.answers.lock().unwrap().extend(answers.iter().map(|(u, a)| (u.to_string(), *a)));
        }

        fn stand(&self, url: String) -> impl std::future::Future<Output = Result<String, NotStood>> {
            let answer = self.answers.lock().unwrap().get(&url).copied().unwrap_or(Answer::Silent);
            self.stands.lock().unwrap().push(url.clone());
            async move {
                match answer {
                    Answer::Stands => Ok(url),
                    Answer::Refuses => Err(NotStood::InChannel(TransportError::AuthenticationFailed("not admitted".into()))),
                    Answer::Silent => Err(NotStood::NoChannel(TransportError::ConnectionFailed("the relay did not answer".into()))),
                    Answer::AnotherKey => Err(NotStood::NoChannel(TransportError::AnotherKey("another key".into()))),
                    Answer::Full => Err(NotStood::InChannel(TransportError::ConnectionFailed("the relay is full; try again".into()))),
                }
            }
        }

        fn stands(&self) -> Vec<String> {
            std::mem::take(&mut *self.stands.lock().unwrap())
        }
    }

    const A: &str = "http://a:7700";
    const B: &str = "http://b:7700";
    const C: &str = "http://c:7700";
    const D: &str = "http://d:7700";

    fn list(urls: &[&str]) -> Vec<String> {
        urls.iter().map(|u| u.to_string()).collect()
    }

    /// **A device whose kept address stops answering tries the other addresses of the relay's
    /// list, in the list's order, and stands at the first that answers; its stands go there
    /// after.** It keeps B of A, B, C, D. B and A do not answer, C does: the stands are at B,
    /// A, C, and the next is at C alone. When C stops answering, the walk is A then B, the list's
    /// order with C passed over, and B, answering again, is where they go.
    #[tokio::test]
    async fn a_kept_address_that_stops_answering_moves_the_stands_to_the_first_other_address_of_the_list_that_answers() {
        let at = RelayAddresses::new(B, list(&[A, B, C, D]));
        let relay = Addresses::answering(&[(A, Answer::Silent), (B, Answer::Silent), (C, Answer::Stands), (D, Answer::Stands)]);
        assert_eq!(stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await.unwrap(), C);
        assert_eq!(relay.stands(), list(&[B, A, C]), "the walk was not the list's order from the address kept");
        assert_eq!(stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await.unwrap(), C);
        assert_eq!(relay.stands(), list(&[C]), "the stand after went somewhere other than where the walk ended");

        relay.set(&[(C, Answer::Silent), (B, Answer::Stands)]);
        assert_eq!(stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await.unwrap(), B);
        assert_eq!(relay.stands(), list(&[C, A, B]));
        assert_eq!(at.in_use.lock().await.at, B);
    }

    /// **An address that does not prove the relay's key is never stood at.** The kept address
    /// does not answer; the next completes its channel under another key, so nothing is asked
    /// there, and the walk goes on to the one after, where the relay stands the device. The
    /// stands go there, not to the machine under another key. Where every other address is
    /// silent or under another key, nothing moves and the answer is the kept address's failure.
    #[tokio::test]
    async fn an_address_that_does_not_prove_the_relays_key_is_never_stood_at() {
        let at = RelayAddresses::new(A, list(&[A, B, C]));
        let relay = Addresses::answering(&[(A, Answer::Silent), (B, Answer::AnotherKey), (C, Answer::Stands)]);
        assert_eq!(stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await.unwrap(), C);
        assert_eq!(relay.stands(), list(&[A, B, C]));
        stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await.unwrap();
        assert_eq!(relay.stands(), list(&[C]), "the stands went to the machine under another key");

        let at = RelayAddresses::new(A, list(&[A, B, C]));
        relay.set(&[(C, Answer::Silent)]);
        let failed = stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await;
        assert!(matches!(failed, Err(NotStood::NoChannel(TransportError::ConnectionFailed(_)))), "{failed:?}");
        assert_eq!(relay.stands(), list(&[A, B, C]));
        assert_eq!(at.in_use.lock().await.at, A, "a walk that found no answer moved the stands");
    }

    /// **No address outside the relay's own list is tried.** Each relay held is walked over its
    /// own list alone: the relay stood at now over the list kept for it, the one being left over
    /// the list kept beside it, and a relay named by its address alone over that one address.
    /// Where the relay's refusal is the answer at the kept address, no other address is tried;
    /// and a relay whose key is not on record, which nothing can prove an address of, is stood
    /// at the kept address alone.
    #[tokio::test]
    async fn no_address_outside_the_relays_own_list_is_tried() {
        use kotton_schemas::address::AddressList;
        let hex = |urls: &[&str]| {
            let addresses: Vec<_> = urls.iter().map(|u| kotton_schemas::address::Address::relay_from_url(u).unwrap()).collect();
            AddressList::write(&addresses).unwrap().to_hex()
        };
        let nat = NatNetworkConfig {
            relay_url: B.into(),
            relay_key: Some(hex::encode(key_of(1))),
            relay_addresses: hex(&[A, B]),
            relay_url_previous: C.into(),
            relay_url_previous_until: 100,
            relay_key_previous: Some(hex::encode(key_of(3))),
            relay_addresses_previous: hex(&[C, D]),
            ..NatNetworkConfig::default()
        };
        assert_eq!(
            held_relays(&nat, 0),
            vec![(B.to_string(), KeyOnRecord::Held(key_of(1)), list(&[A, B])), (C.to_string(), KeyOnRecord::Held(key_of(3)), list(&[C, D]))]
        );
        assert_eq!(held_relays(&nat, 100), vec![(B.to_string(), KeyOnRecord::Held(key_of(1)), list(&[A, B]))], "the window closed");
        let typed = NatNetworkConfig { relay_url: D.into(), ..NatNetworkConfig::default() };
        assert_eq!(held_relays(&typed, 0), vec![(D.to_string(), KeyOnRecord::None, list(&[D]))]);
        assert_eq!(held_relays(&NatNetworkConfig::default(), 0), vec![]);

        let relay = Addresses::answering(&[(A, Answer::Stands), (B, Answer::Refuses)]);
        let at = RelayAddresses::new(B, list(&[A, B]));
        assert!(matches!(stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await, Err(e) if e.refused()));
        assert_eq!(relay.stands(), list(&[B]), "the relay's refusal was read as an address that does not answer");

        relay.set(&[(B, Answer::Silent)]);
        assert!(stand_at_an_address(&at, KeyOnRecord::None, |u| relay.stand(u)).await.is_err());
        assert_eq!(relay.stands(), list(&[B]), "an address was tried with no key on record to prove it");
    }

    /// **A device's stands at a relay are at one address at a time, and one walk is made for
    /// them all.** Two stands meet the kept address silent together. One walks the list, past
    /// a silent address to the one that answers; the other, finding the stands moved
    /// meanwhile, stands there and walks nothing.
    #[tokio::test]
    async fn two_stands_that_meet_a_silent_address_together_make_one_walk() {
        let at = RelayAddresses::new(A, list(&[A, B, C]));
        let relay = Addresses::answering(&[(A, Answer::Silent), (B, Answer::Silent), (C, Answer::Stands)]);
        let both_at_a = Arc::new(tokio::sync::Barrier::new(2));
        let stand = |u: String| {
            let first = u == A;
            let (answer, both_at_a) = (relay.stand(u), Arc::clone(&both_at_a));
            async move {
                if first {
                    both_at_a.wait().await;
                }
                answer.await
            }
        };
        let (one, two) = tokio::join!(stand_at_an_address(&at, KeyOnRecord::Held(R), stand), stand_at_an_address(&at, KeyOnRecord::Held(R), stand));
        assert_eq!((one.unwrap(), two.unwrap()), (C.to_string(), C.to_string()));
        assert_eq!(relay.stands(), list(&[A, A, B, C, C]), "a second walk was made");
    }

    /// **One walk serves every stand that met the same failure, whatever the walk found.** Three
    /// stands meet the kept address silent together, and no other address of the list answers.
    /// One walks the list and finds nothing; the others, finding a walk made since they read
    /// where the stands go, take its outcome and walk nothing.
    #[tokio::test]
    async fn stands_that_meet_a_list_where_nothing_answers_make_one_walk() {
        let at = RelayAddresses::new(A, list(&[A, B, C]));
        let relay = Addresses::answering(&[(A, Answer::Silent), (B, Answer::Silent), (C, Answer::Silent)]);
        let all_at_a = Arc::new(tokio::sync::Barrier::new(3));
        let stand = |u: String| {
            let first = u == A;
            let (answer, all_at_a) = (relay.stand(u), Arc::clone(&all_at_a));
            async move {
                if first {
                    all_at_a.wait().await;
                }
                answer.await
            }
        };
        let (one, two, three) = tokio::join!(
            stand_at_an_address(&at, KeyOnRecord::Held(R), stand),
            stand_at_an_address(&at, KeyOnRecord::Held(R), stand),
            stand_at_an_address(&at, KeyOnRecord::Held(R), stand)
        );
        for failed in [one, two, three] {
            assert!(matches!(failed, Err(NotStood::NoChannel(_))), "{failed:?}");
        }
        assert_eq!(relay.stands(), list(&[A, A, A, B, C]), "a walk that found nothing was made again");
        assert_eq!(at.in_use.lock().await.at, A);
    }

    /// **Full is the relay's answer at that address.** Read inside a channel completed under the
    /// relay's key, it starts no walk at the address in use, and at a walked address it ends the
    /// walk there, as not admitted does: the stands go there.
    #[tokio::test]
    async fn full_is_the_relays_answer_and_starts_no_walk_and_ends_one_where_it_is_read() {
        let at = RelayAddresses::new(A, list(&[A, B, C]));
        let relay = Addresses::answering(&[(A, Answer::Full), (B, Answer::Stands), (C, Answer::Stands)]);
        let full = stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await;
        assert!(matches!(full, Err(NotStood::InChannel(_))), "{full:?}");
        assert_eq!(relay.stands(), list(&[A]), "the relay's full at the address in use started a walk");

        relay.set(&[(A, Answer::Silent), (B, Answer::Full)]);
        let full = stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await;
        assert!(matches!(full, Err(NotStood::InChannel(_))), "{full:?}");
        assert_eq!(relay.stands(), list(&[A, B]), "the walk went on past the relay's full");
        assert_eq!(at.in_use.lock().await.at, B, "the stands did not go where the relay answered");
        let _ = stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await;
        assert_eq!(relay.stands(), list(&[B]));
    }

    /// **A refusal at a walked address moves the stands there.** Not admitted, read inside a
    /// channel completed under the relay's key, has proved the key at that address; the walk ends
    /// there, and the key trials of the next stand run there.
    #[tokio::test]
    async fn a_refusal_at_a_walked_address_moves_the_stands_there() {
        let at = RelayAddresses::new(A, list(&[A, B, C]));
        let relay = Addresses::answering(&[(A, Answer::Silent), (B, Answer::Refuses), (C, Answer::Stands)]);
        let refused = stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await;
        assert!(matches!(&refused, Err(e) if e.refused()), "{refused:?}");
        assert_eq!(relay.stands(), list(&[A, B]), "the walk went on past the relay's refusal");
        assert_eq!(at.in_use.lock().await.at, B);
        let _ = stand_at_an_address(&at, KeyOnRecord::Held(R), |u| relay.stand(u)).await;
        assert_eq!(relay.stands(), list(&[B]), "the stand after the refusal went elsewhere");
    }

    /// The Ed25519 key of a relay, as a line names it.
    pub(crate) fn key_of(n: u8) -> RelayId {
        SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
    }

    /// The relay's list of `urls` as a config holds it, hex, in the one order a list is written.
    pub(crate) fn listed(urls: &[&str]) -> String {
        let addresses: Vec<_> = urls.iter().map(|u| kotton_schemas::address::Address::relay_from_url(u).unwrap()).collect();
        kotton_schemas::address::AddressList::write(&addresses).unwrap().to_hex()
    }

    /// A device's config that stands at the relay whose key is `relay`, keeping `kept` of `urls`.
    pub(crate) fn standing_at(kept: &str, relay: &RelayId, urls: &[&str]) -> NatNetworkConfig {
        NatNetworkConfig {
            relay_url: kept.into(),
            relay_key: Some(hex::encode(relay)),
            relay_addresses: listed(urls),
            ..NatNetworkConfig::default()
        }
    }

    /// Hold the relays `reach`'s config names as the reservation loop holds them.
    pub(crate) fn holding_its_relays(reach: &Reachability) {
        reach.stand_at_relays(held_relays(&reach.nat(), rendezvous::unix_now() as i64));
    }

    /// A walk of the stands at the relay `reach` keeps at `kept`, where `stand` answers each
    /// address, as a stand that met its address silent makes one.
    pub(crate) async fn walk_at<F, Fut>(reach: &Reachability, kept: &str, stand: F)
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = Result<(), NotStood>>,
    {
        let at = reach.stands_at.read().unwrap().iter().find(|a| a.kept == kept).cloned().expect("a relay stood at");
        let _ = stand_at_an_address(&at.addresses, at.key, stand).await;
    }

    /// Nothing there answers.
    pub(crate) fn silent() -> NotStood {
        NotStood::NoChannel(TransportError::ConnectionFailed("the relay did not answer".into()))
    }

    /// Move the stands at the relay `reach` keeps at `kept` to `to`, the one address of its list
    /// that answers.
    pub(crate) async fn move_stands(reach: &Reachability, kept: &str, to: &str) {
        let to = to.to_string();
        walk_at(reach, kept, |u| {
            let answers = kotton_schemas::membership::same_relay_address(&u, &to);
            async move { if answers { Ok(()) } else { Err(silent()) } }
        })
        .await;
        let at = reach.stands_at.read().unwrap().iter().find(|a| a.kept == kept).cloned().expect("a relay stood at");
        assert!(kotton_schemas::membership::same_relay_address(&at.addresses.in_use().await, &to), "the stands did not move");
    }

    /// **An open through a relay this device stands at is made where its stands are, holding
    /// its key, at whichever address of its list the far side named; before any move that is
    /// the address kept.** Any other address, and a relay with no key on record, is dialled as
    /// named, holding nothing.
    #[tokio::test]
    async fn an_open_at_an_address_of_a_relays_list_goes_where_its_stands_are() {
        let reach = reachability(standing_at(A, &key_of(1), &[A, B, C]));
        holding_its_relays(&reach);
        for named in [A, B, C] {
            let open = reach.open_at(named).await.unwrap();
            assert_eq!(open, OpenAt { address: A.into(), holding: Some(key_of(1)) }, "before any move, an open at {named}");
        }
        move_stands(&reach, A, C).await;
        for named in [A, B, C] {
            let open = reach.open_at(named).await.unwrap();
            assert!(kotton_schemas::membership::same_relay_address(&open.address, C), "an open at {named} went to {}", open.address);
            assert_eq!(open.holding, Some(key_of(1)));
        }
        assert_eq!(reach.open_at(D).await.unwrap(), OpenAt { address: D.into(), holding: None }, "an address outside the list");

        let typed = reachability(NatNetworkConfig { relay_url: A.into(), ..NatNetworkConfig::default() });
        holding_its_relays(&typed);
        assert_eq!(typed.open_at(A).await.unwrap(), OpenAt { address: A.into(), holding: None }, "a relay with no key on record");
    }

    /// **An open makes no entry and starts no walk.** Before the reservation loop holds a relay
    /// this device is set to stand at, an open at an address of its list is made at the address
    /// kept, holding the key on record, and the record of where the stands go is still empty
    /// after it. Once it holds the relay, an open walks nothing.
    #[tokio::test]
    async fn an_open_makes_no_entry_and_starts_no_walk() {
        let reach = reachability(standing_at(A, &key_of(1), &[A, B]));
        for named in [A, B] {
            assert_eq!(reach.open_at(named).await.unwrap(), OpenAt { address: A.into(), holding: Some(key_of(1)) }, "{named}");
        }
        assert!(reach.stands_at.read().unwrap().is_empty(), "an open made an entry");
        holding_its_relays(&reach);
        let _ = reach.open_at(A).await.unwrap();
        let at = reach.stands_at.read().unwrap()[0].addresses.clone();
        assert_eq!(at.in_use.lock().await.walks, 0, "an open walked");
    }

    /// **Between a change of relay and the reservation loop's wake, an open is made at the
    /// relay set now, holding its key on record,** not where the record of the relay left says
    /// its stands went; and the record is not written.
    #[tokio::test]
    async fn an_open_before_the_loop_holds_the_relay_set_goes_to_its_kept_address_holding_its_key() {
        let reach = reachability(standing_at(A, &key_of(1), &[A, B]));
        holding_its_relays(&reach);
        move_stands(&reach, A, B).await;
        reach.reconfigure(standing_at(C, &key_of(3), &[A, B, C])).await.unwrap();
        for named in [A, B, C] {
            assert_eq!(reach.open_at(named).await.unwrap(), OpenAt { address: C.into(), holding: Some(key_of(3)) }, "{named}");
        }
        assert_eq!(reach.stands_at.read().unwrap().len(), 1, "an open made an entry");
    }

    /// **No open is made through a relay this device stands at whose key on record is no key,**
    /// either way it fails to be a key, at any address of its list, whether or not the
    /// reservation loop holds it; an address outside the list is dialled as named.
    #[tokio::test]
    async fn no_open_is_made_through_a_relay_whose_key_on_record_is_no_key() {
        let mut point_less = [0u8; 32];
        point_less[0] = 2;
        for text in ["not a key".to_string(), hex::encode(point_less)] {
            let reach = reachability(NatNetworkConfig { relay_key: Some(text.clone()), ..standing_at(A, &key_of(1), &[A, B]) });
            for named in [A, B] {
                assert_eq!(reach.open_at(named).await, Err(KeyIsNoKey), "{text} at {named}");
            }
            holding_its_relays(&reach);
            assert_eq!(reach.open_at(B).await, Err(KeyIsNoKey), "{text}, held");
            assert_eq!(reach.open_at(D).await, Ok(OpenAt { address: D.into(), holding: None }));
        }
    }

    /// **The relay being left is opened through where its stands are, holding its key.** While
    /// the forwarding window is open, an address of its list goes to where its stands went, and
    /// an address of the current relay's list to where the current relay's are.
    #[tokio::test]
    async fn an_open_through_the_relay_being_left_goes_where_its_stands_are() {
        let left = key_of(3);
        let nat = NatNetworkConfig {
            relay_url_previous: C.into(),
            relay_url_previous_until: i64::MAX,
            relay_key_previous: Some(hex::encode(left)),
            relay_addresses_previous: listed(&[C, D]),
            ..standing_at(A, &key_of(1), &[A, B])
        };
        let reach = reachability(nat);
        holding_its_relays(&reach);
        move_stands(&reach, C, D).await;
        let open = reach.open_at(C).await.unwrap();
        assert!(kotton_schemas::membership::same_relay_address(&open.address, D), "{open:?}");
        assert_eq!(open.holding, Some(left));
        assert_eq!(reach.open_at(B).await.unwrap(), OpenAt { address: A.into(), holding: Some(key_of(1)) });
    }

    /// **The key presented at a relay this device stands at is the same before and after its
    /// stands move,** chosen on the address the far side named; and the address the device keeps,
    /// which `status`, a paired node's row and its answer to where it stands give, is unchanged.
    #[tokio::test]
    async fn the_key_presented_and_the_address_kept_are_the_same_after_the_stands_move() {
        let reach = reachability(standing_at(A, &key_of(1), &[A, B]));
        reach.relay_keys().hold_invited("sam", &key_of(1), k(1), Some(k(2)));
        holding_its_relays(&reach);
        let sams = |reach: &Reachability| reach.presenting_at_own_relay_for(&StandsAs::Person("sam".into())).into_key();
        let before = (reach.present_at_supplied("sam", A, Some(k(9))), sams(&reach));
        assert_eq!(before, (Some(k(1)), Some(k(1))));
        move_stands(&reach, A, B).await;
        let after = (reach.present_at_supplied("sam", A, Some(k(9))), sams(&reach));
        assert_eq!(after, before, "the key presented changed when the stands moved");
        assert_eq!((reach.nat().relay_url, reach.nat().relay_addresses), (A.to_string(), listed(&[A, B])));
    }

    /// **A relay key on record that is no key is stood at nowhere, either way it fails to be a
    /// key.** Text that is not 32 bytes of hex, and 32 bytes that are no Ed25519 point (y = 2),
    /// are each read as no key; a stand there is `NoKey`, dials no address and makes no walk.
    /// None on record is not no key.
    #[tokio::test]
    async fn a_relay_key_on_record_that_is_no_key_starts_no_walk() {
        let mut point_less = [0u8; 32];
        point_less[0] = 2;
        for text in ["not a key".to_string(), hex::encode([1u8; 16]), hex::encode(point_less)] {
            let nat = NatNetworkConfig { relay_key: Some(text.clone()), ..standing_at(A, &key_of(1), &[A, B]) };
            let relays = held_relays(&nat, 0);
            assert_eq!(relays[0].1, KeyOnRecord::NoKey, "{text} was not read as no key");
            let at = RelayAddresses::new(A, relays[0].2.clone());
            let relay = Addresses::answering(&[(A, Answer::Silent), (B, Answer::Stands)]);
            let stood = stand_at_an_address(&at, KeyOnRecord::NoKey, |u| relay.stand(u)).await;
            assert!(matches!(&stood, Err(NotStood::NoKey(_))), "{text}: {stood:?}");
            assert!(!stood.unwrap_err().refused());
            assert_eq!(relay.stands(), Vec::<String>::new(), "{text}: an address was dialled");
            assert_eq!(at.in_use.lock().await.walks, 0, "{text}: a walk was counted");
        }
        let none = NatNetworkConfig { relay_key: None, ..standing_at(A, &key_of(1), &[A, B]) };
        assert_eq!(held_relays(&none, 0)[0].1, KeyOnRecord::None);
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;

    /// A handler that answers each request with its own bytes, as JSON. The stand cases
    /// above serve it too.
    pub(super) fn echoing() -> PeerHandler {
        crate::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
            |_, request| async move { request },
            serde_json::Value::String,
        )
    }

    /// **A link handed in is answered at the peer listener's door.** A key the door holds is
    /// admitted on it and its request is served; a key the door does not hold, offering
    /// nothing, is asked and refused, as at the listener.
    #[tokio::test]
    async fn a_link_handed_in_is_answered_at_the_peer_listeners_door() {
        use kotton_net::transport::{CircuitOffer, DialEnded};
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let door = key.verifying_key().to_bytes();
        let device = Arc::new(crate::reachability::tests::standing(NatNetworkConfig::default(), key));
        device.serve_standing(&door, echoing());
        let admitted = SigningKey::generate(&mut rand::rngs::OsRng);
        device
            .set_of(&door)
            .unwrap()
            .write()
            .unwrap()
            .insert(VerifyingKey::from_bytes(&admitted.verifying_key().to_bytes()).unwrap());

        let (theirs, ours) = tokio::io::duplex(1 << 18);
        let place = device.link_place().expect("a place");
        let answering = tokio::spawn({
            let device = Arc::clone(&device);
            async move { device.answer_link(ours, place).await }
        });
        let link = RelayedConnection::dial(theirs, &admitted, &door, &CircuitOffer::default())
            .await
            .map_err(DialEnded::into_error)
            .expect("the held key is admitted on the link");
        let answer = link.request(br#"{"asked":1}"#).await.expect("an answer");
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&answer).unwrap(), serde_json::json!({"asked": 1}));
        drop(link);
        tokio::time::timeout(Duration::from_secs(5), answering)
            .await
            .expect("the link's end ends its answering")
            .unwrap();

        let stranger = SigningKey::generate(&mut rand::rngs::OsRng);
        let (theirs, ours) = tokio::io::duplex(1 << 18);
        let place = device.link_place().expect("a place");
        let answering = tokio::spawn({
            let device = Arc::clone(&device);
            async move { device.answer_link(ours, place).await }
        });
        let refused = RelayedConnection::dial(theirs, &stranger, &door, &CircuitOffer::default()).await;
        assert!(
            matches!(refused, Err(DialEnded::Answered(TransportError::NotAdmitted))),
            "a key the door does not hold: {:?}",
            refused.err()
        );
        tokio::time::timeout(Duration::from_secs(5), answering).await.expect("refused, the answering ends").unwrap();
    }

    /// **The places kept for links are the listener's number, and a link past them has none.**
    #[test]
    fn the_places_kept_for_links_are_the_listeners_number() {
        let device = Reachability::new(NatNetworkConfig::default());
        let held: Vec<_> = (0..kotton_net::transport::relayed::MAX_LISTENER_OPENING)
            .map(|_| device.link_place().expect("a place"))
            .collect();
        assert!(device.link_place().is_none(), "a link past the bound was given a place");
        drop(held);
        assert!(device.link_place().is_some(), "a place given back is given again");
    }

    /// A handler that answers each request with `tag`, the request's own bytes and nothing
    /// else, so an answer says which handler served it.
    fn tagged(tag: &'static str) -> PeerHandler {
        crate::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
            move |_, request| async move { serde_json::json!({ "served_by": tag, "asked": request }) },
            serde_json::Value::String,
        )
    }

    fn the(key: &SigningKey) -> VerifyingKey {
        VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap()
    }

    /// Serve every connection `listener` admits as the device's accept loop does: by the
    /// handler of the standing that answered it ([`Reachability::handler_for`]).
    fn serving(device: Arc<Reachability>, listener: Arc<QuicDoorListener>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(conn) = listener.accept().await {
                let Some(handler) = device.handler_for(&conn.answered_under(), conn.answered_by()) else { continue };
                tokio::spawn(async move {
                    let peer = conn.peer().clone();
                    loop {
                        let (h, p) = (handler.clone(), peer.clone());
                        match conn.serve_one_request(move |req| async move { h.serve(p, req).await }).await {
                            Ok(true) => {}
                            Ok(false) | Err(_) => return,
                        }
                    }
                });
            }
        })
    }

    /// One request from `dialer` to the door under `towards` at the peer listener at `addr`:
    /// the answer, or where the dial ended.
    async fn ask_at_listener(
        addr: SocketAddr,
        dialer: &SigningKey,
        towards: &SigningKey,
    ) -> Result<serde_json::Value, kotton_net::transport::DialEnded> {
        let at = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), addr.port());
        let responder = towards.verifying_key().to_bytes();
        let offer = kotton_net::transport::CircuitOffer::default();
        let conn = kotton_net::transport::quic::connection::dial(at, dialer, &responder, &offer, None, Duration::from_secs(5)).await?;
        let answer = conn.request(br#"{"asked":1}"#).await.expect("an answer");
        Ok(serde_json::from_slice(&answer).unwrap())
    }

    /// One request from `dialer` on a link handed in at `device`, to the door under `towards`.
    async fn ask_on_a_link(
        device: &Arc<Reachability>,
        dialer: &SigningKey,
        towards: &SigningKey,
    ) -> Result<serde_json::Value, kotton_net::transport::DialEnded> {
        let (theirs, ours) = tokio::io::duplex(1 << 18);
        let place = device.link_place().expect("a place");
        let answering = tokio::spawn({
            let device = Arc::clone(device);
            async move { device.answer_link(ours, place).await }
        });
        let responder = towards.verifying_key().to_bytes();
        let dialled =
            RelayedConnection::dial(theirs, dialer, &responder, &kotton_net::transport::CircuitOffer::default()).await;
        let answer = match dialled {
            Ok(link) => {
                let answer = link.request(br#"{"asked":1}"#).await.expect("an answer");
                Ok(serde_json::from_slice(&answer).unwrap())
            }
            Err(e) => Err(e),
        };
        tokio::time::timeout(Duration::from_secs(5), answering).await.ok();
        answer
    }

    /// **A standing added and removed is seen at the next connection**, at the listener and at
    /// a link: a standing registered after the bind is answered under at the next connection,
    /// and one withdrawn is not, with no new bind.
    #[tokio::test]
    async fn a_standing_added_and_removed_is_seen_at_the_next_connection() {
        let (first, second, dialer) = (SigningKey::from_bytes(&[90; 32]), SigningKey::from_bytes(&[91; 32]), SigningKey::from_bytes(&[92; 32]));
        let device = Arc::new(crate::reachability::tests::standing(NatNetworkConfig::default(), first.clone()));
        device.serve_standing(&first.verifying_key().to_bytes(), tagged("first"));
        device.set_of(&first.verifying_key().to_bytes()).unwrap().write().unwrap().insert(the(&dialer));
        let listener = Arc::new(device.bind_peer_listener(0).await.expect("the listener binds"));
        let addr = listener.local_addr();
        let _serving = serving(Arc::clone(&device), Arc::clone(&listener));

        assert!(ask_at_listener(addr, &dialer, &first).await.is_ok(), "the first standing, at the listener");
        assert!(ask_on_a_link(&device, &dialer, &first).await.is_ok(), "the first standing, on a link");
        assert!(
            matches!(ask_at_listener(addr, &dialer, &second).await, Err(kotton_net::transport::DialEnded::Unanswered(_))),
            "a standing not yet registered is unanswered"
        );

        device.stand_node(second.clone()).expect("a second standing");
        device.serve_standing(&second.verifying_key().to_bytes(), tagged("second"));
        device.set_of(&second.verifying_key().to_bytes()).unwrap().write().unwrap().insert(the(&dialer));
        assert!(ask_at_listener(addr, &dialer, &second).await.is_ok(), "added: seen at the listener's next connection");
        assert!(ask_on_a_link(&device, &dialer, &second).await.is_ok(), "added: seen at the next link");

        assert!(device.withdraw(&first.verifying_key().to_bytes()));
        assert!(
            matches!(ask_at_listener(addr, &dialer, &first).await, Err(kotton_net::transport::DialEnded::Unanswered(_))),
            "removed: unanswered at the listener's next connection"
        );
        assert!(
            matches!(ask_on_a_link(&device, &dialer, &first).await, Err(kotton_net::transport::DialEnded::Unanswered(_))),
            "removed: unanswered at the next link"
        );
        assert!(ask_at_listener(addr, &dialer, &second).await.is_ok(), "the standing kept is still answered under");
        listener.close();
    }

    /// **A connection is served by the handler of the standing that answered**, at the listener
    /// and on a link: of two standings, each with a handler of its own, a request made under
    /// each key is answered by that key's handler and no other.
    #[tokio::test]
    async fn a_connection_is_served_by_the_handler_of_the_standing_that_answered() {
        let (first, second, dialer) = (SigningKey::from_bytes(&[93; 32]), SigningKey::from_bytes(&[94; 32]), SigningKey::from_bytes(&[95; 32]));
        let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
        for (key, tag) in [(&first, "first"), (&second, "second")] {
            device.stand_node(key.clone()).expect("a standing");
            device.serve_standing(&key.verifying_key().to_bytes(), tagged(tag));
            device.set_of(&key.verifying_key().to_bytes()).unwrap().write().unwrap().insert(the(&dialer));
        }
        let listener = Arc::new(device.bind_peer_listener(0).await.expect("the listener binds"));
        let addr = listener.local_addr();
        let _serving = serving(Arc::clone(&device), Arc::clone(&listener));
        for (towards, tag) in [(&second, "second"), (&first, "first")] {
            let at_listener = ask_at_listener(addr, &dialer, towards).await.expect("admitted at the listener");
            assert_eq!(at_listener["served_by"], tag, "at the listener: {at_listener}");
            let on_link = ask_on_a_link(&device, &dialer, towards).await.expect("admitted on a link");
            assert_eq!(on_link["served_by"], tag, "on a link: {on_link}");
        }
        listener.close();
    }

    /// **A standing stood and not served is unanswered**, at the listener and on a link: a
    /// caller under its key reads what a caller under a key the door does not hold reads, and it
    /// is answered once a handler is given.
    #[tokio::test]
    async fn a_standing_stood_and_not_served_is_unanswered_until_it_is_served() {
        use kotton_net::transport::DialEnded;
        let (key, dialer) = (SigningKey::from_bytes(&[97; 32]), SigningKey::from_bytes(&[98; 32]));
        let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
        device.stand_node(key.clone()).unwrap();
        device.set_of(&key.verifying_key().to_bytes()).unwrap().write().unwrap().insert(the(&dialer));
        let listener = Arc::new(device.bind_peer_listener(0).await.expect("the listener binds"));
        let addr = listener.local_addr();
        let _serving = serving(Arc::clone(&device), Arc::clone(&listener));

        assert!(
            matches!(ask_at_listener(addr, &dialer, &key).await, Err(DialEnded::Unanswered(_))),
            "not served: unanswered at the listener"
        );
        assert!(
            matches!(ask_on_a_link(&device, &dialer, &key).await, Err(DialEnded::Unanswered(_))),
            "not served: unanswered on a link"
        );

        device.serve_standing(&key.verifying_key().to_bytes(), tagged("served"));
        assert_eq!(ask_at_listener(addr, &dialer, &key).await.expect("served: answered")["served_by"], "served");
        assert_eq!(ask_on_a_link(&device, &dialer, &key).await.expect("served: answered")["served_by"], "served");
        listener.close();
    }

    /// A node with one relay configured, at an address where nothing answers: its reservation
    /// tasks are made and keep trying, so which task holds which slot can be read.
    fn at_a_silent_relay() -> Arc<Reachability> {
        Arc::new(Reachability::new(NatNetworkConfig { relay_url: "ws://127.0.0.1:9".into(), ..NatNetworkConfig::default() }))
    }

    /// The reservations held now: each slot and the task holding it.
    fn tasks(device: &Reachability) -> HashMap<String, tokio::task::Id> {
        device.reservations.lock().unwrap().iter().map(|(slot, task)| (slot.clone(), task.id())).collect()
    }

    /// The identity the table gives the standing under `key` now.
    fn id_of(device: &Reachability, key: &SigningKey) -> u64 {
        let public = key.verifying_key().to_bytes();
        device.standings.read().standings.iter().find(|s| s.public() == public).expect("a standing").id
    }

    /// The tasks holding the standing's reservations under `id`.
    fn tasks_of(device: &Reachability, id: u64) -> HashSet<tokio::task::Id> {
        tasks(device).into_iter().filter(|(slot, _)| slot.ends_with(&format!(" {id}"))).map(|(_, t)| t).collect()
    }

    /// Wait until `what` answers, for some seconds at most.
    async fn until<T>(what: &str, mut answers: impl FnMut() -> Option<T>) -> T {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(answer) = answers() {
                return answer;
            }
            assert!(tokio::time::Instant::now() < deadline, "waited for {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Stand `key`, serve it with a handler tagged `tag`, and admit `peer` under it.
    fn stand_served(device: &Reachability, key: &SigningKey, tag: &'static str, peer: &SigningKey) {
        device.stand_node(key.clone()).expect("a standing");
        assert!(device.serve_standing(&key.verifying_key().to_bytes(), tagged(tag)));
        device.set_of(&key.verifying_key().to_bytes()).unwrap().write().unwrap().insert(the(peer));
    }

    /// **A standing withdrawn and registered again under one key has its reservations made
    /// again**: the tasks that held the earlier standing's end, and others hold the later one's.
    #[tokio::test]
    async fn a_standing_registered_again_under_one_key_has_its_reservations_made_again() {
        let (key, peer) = (SigningKey::from_bytes(&[180; 32]), SigningKey::from_bytes(&[181; 32]));
        let device = at_a_silent_relay();
        stand_served(&device, &key, "earlier", &peer);
        device.spawn_relay_listener();
        let earlier: HashSet<_> = until("the earlier standing's reservations", || {
            let held = tasks(&device);
            (held.len() == 2).then(|| held.into_values().collect())
        })
        .await;

        assert!(device.withdraw(&key.verifying_key().to_bytes()));
        stand_served(&device, &key, "later", &peer);
        let later: HashSet<_> = until("reservations of the later standing", || {
            let held: HashSet<_> = tasks(&device).into_values().collect();
            (held.len() == 2 && held.is_disjoint(&earlier)).then_some(held)
        })
        .await;
        assert_eq!(later, tasks_of(&device, id_of(&device, &key)), "held for the standing registered now");
    }

    /// **A standing given another handler**: a connection admitted before is not served by the
    /// new handler, and one admitted after is; a connection names the standing that admitted
    /// it by its identity beyond its key.
    #[tokio::test]
    async fn a_standing_given_another_handler_serves_only_a_connection_admitted_after() {
        use kotton_net::transport::{quic::connection::dial, CircuitOffer, DialEnded};
        let (key, dialer) = (SigningKey::from_bytes(&[182; 32]), SigningKey::from_bytes(&[183; 32]));
        let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
        stand_served(&device, &key, "before", &dialer);
        let listener = device.bind_peer_listener(0).await.expect("the listener binds");
        let at = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listener.local_addr().port());
        let responder = key.verifying_key().to_bytes();
        let connect = || async {
            let offer = CircuitOffer::default();
            let (dialled, accepted) =
                tokio::join!(dial(at, &dialer, &responder, &offer, None, Duration::from_secs(5)), listener.accept());
            (dialled.map_err(DialEnded::into_error).expect("admitted"), accepted.expect("admitted at the listener"))
        };

        let (_kept, before) = connect().await;
        let served = device.handler_for(&before.answered_under(), before.answered_by()).expect("served by its standing");
        let peer = before.peer().clone();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&served.serve(peer.clone(), b"1".to_vec()).await).unwrap()["served_by"], "before");

        assert!(device.serve_standing(&responder, tagged("after")));
        assert!(
            device.handler_for(&before.answered_under(), before.answered_by()).is_none(),
            "a connection admitted before the handler changed is served by no handler"
        );
        let (_kept, after) = connect().await;
        assert_eq!(after.answered_under(), before.answered_under(), "one key");
        assert_ne!(after.answered_by(), before.answered_by(), "another standing");
        let served = device.handler_for(&after.answered_under(), after.answered_by()).expect("served by its standing");
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&served.serve(peer, b"1".to_vec()).await).unwrap()["served_by"], "after");
        listener.close();
    }

    /// **Two standings: each reservation answers under its own key, admits its own set and is
    /// served by its own handler.** Read off the list of reservations the reconcile wants, and
    /// one reservation's door.
    #[tokio::test]
    async fn two_standings_reserve_each_under_its_own_key_set_and_handler() {
        use kotton_net::transport::{CircuitOffer, DialEnded};
        let (first, second) = (SigningKey::from_bytes(&[184; 32]), SigningKey::from_bytes(&[185; 32]));
        let (first_peer, second_peer) = (SigningKey::from_bytes(&[186; 32]), SigningKey::from_bytes(&[187; 32]));
        let device = Reachability::new(NatNetworkConfig::default());
        stand_served(&device, &first, "first", &first_peer);
        stand_served(&device, &second, "second", &second_peer);
        let standings = device.standings.read().standings.clone();
        let relays = vec![("ws://a-relay".to_string(), KeyOnRecord::None, Arc::new(RelayAddresses::new("ws://a-relay", Vec::new())))];
        let now = rendezvous::unix_now();
        let wanted = wanted_of(&standings, &relays, now, &device.standings);
        assert_eq!(wanted.len(), 4, "two handles for each standing's one peer");

        for (key, peer, other_peer, tag) in [(&first, &first_peer, &second_peer, "first"), (&second, &second_peer, &first_peer, "second")] {
            let standing = standings.iter().find(|s| s.public() == key.verifying_key().to_bytes()).unwrap();
            let labels: HashSet<String> = rendezvous::reservation_handles(key, &peer.verifying_key().to_bytes(), now)
                .into_iter()
                .map(|h| format!("ws://a-relay {} {}", h.did, standing.id))
                .collect();
            let its: Vec<&Wanted> = wanted.iter().filter(|w| labels.contains(&w.slot)).collect();
            assert_eq!(its.len(), 2, "{tag}: its own labels, under its own identity");
            for w in &its {
                assert_eq!(w.responder.key().verifying_key().to_bytes(), key.verifying_key().to_bytes(), "{tag}: answers under its own key");
                assert!(Arc::ptr_eq(&w.admit, &standing.set), "{tag}: admits from its own set");
                assert!(matches!(w.serves, Serves::Standing(_)), "{tag}: served by the table");
            }

            let w = its[0];
            assert!(its.iter().all(|w| w.standing == Some(standing.id)), "{tag}: made for its own standing");
            let door = reservation_door(&w.responder, Arc::clone(&w.admit), w.admission.clone(), w.standing);
            assert_eq!(door.keys(), vec![key.verifying_key().to_bytes()], "{tag}: the reservation's door is its own key's");
            for (dialer, admitted) in [(peer, true), (other_peer, false)] {
                let (theirs, ours) = tokio::io::duplex(1 << 16);
                let at = Arc::clone(&door);
                let answering = tokio::spawn(async move { RelayedConnection::accept(ours, &at, Openings::default().admit().unwrap()).await.is_ok() });
                let dialled = RelayedConnection::dial(theirs, dialer, &key.verifying_key().to_bytes(), &CircuitOffer::default()).await;
                assert_eq!(answering.await.unwrap(), admitted, "{tag}: the reservation's door admits its own set alone");
                if !admitted {
                    assert!(matches!(dialled, Err(DialEnded::Answered(TransportError::NotAdmitted))), "{tag}: the other's peer is refused");
                }
            }
        }
    }

    /// **A standing added, let go or replaced beside another changes no other**: the other's
    /// identity is what it was, and the tasks that hold its reservations are the same tasks.
    #[tokio::test]
    async fn a_change_beside_a_standing_leaves_its_identity_and_its_reservation_tasks() {
        let (kept, added, replacing) = (SigningKey::from_bytes(&[188; 32]), SigningKey::from_bytes(&[189; 32]), SigningKey::from_bytes(&[190; 32]));
        let (kept_peer, added_peer) = (SigningKey::from_bytes(&[191; 32]), SigningKey::from_bytes(&[192; 32]));
        let device = at_a_silent_relay();
        stand_served(&device, &kept, "kept", &kept_peer);
        device.spawn_relay_listener();
        let id = id_of(&device, &kept);
        let held = until("the kept standing's reservations", || {
            let held = tasks_of(&device, id);
            (held.len() == 2).then_some(held)
        })
        .await;
        let unchanged = |change: &str| {
            assert_eq!(id_of(&device, &kept), id, "{change}: the kept standing's identity");
            assert_eq!(tasks_of(&device, id), held, "{change}: the kept standing's reservation tasks");
        };

        stand_served(&device, &added, "added", &added_peer);
        let added_id = id_of(&device, &added);
        until("the added standing's reservations", || (tasks_of(&device, added_id).len() == 2).then_some(())).await;
        unchanged("added");

        device.replace(&added.verifying_key().to_bytes(), replacing.clone()).expect("replaced");
        let replacing_id = id_of(&device, &replacing);
        until("the replaced standing's reservations", || {
            (tasks_of(&device, added_id).is_empty() && tasks_of(&device, replacing_id).len() == 2).then_some(())
        })
        .await;
        unchanged("replaced");

        assert!(device.withdraw(&replacing.verifying_key().to_bytes()));
        until("the let-go standing's reservations end", || tasks_of(&device, replacing_id).is_empty().then_some(())).await;
        unchanged("let go");
    }

    /// **One person's leaving ends their reservations and no other person's.** Sam and Jo each
    /// stand, served, at a relay, each with their own paired device. Sam leaves: every reservation
    /// of Sam's standing ends at one reconcile (the first read that finds any of Sam's tasks gone
    /// finds all of them gone), and Jo's standing keeps its identity and the very tasks that held
    /// its reservations. Sam stands again, and Sam's reservations are made at the reconcile that
    /// stand wakes, still leaving Jo's tasks as they were.
    #[tokio::test]
    async fn one_persons_leaving_ends_their_reservations_and_no_other_persons() {
        let (sams_peer, jos_peer) = (SigningKey::from_bytes(&[193; 32]), SigningKey::from_bytes(&[194; 32]));
        let device = at_a_silent_relay();
        device.holds_people();
        person_served(&device, "sam", 195, Ends::NoSealedCopy, "sam's", &sams_peer);
        person_served(&device, "jo", 196, Ends::NoSealedCopy, "jo's", &jos_peer);
        device.spawn_relay_listener();
        let id = |who: &str| device.person_standing(who).expect("stands").id;
        let (sam, jo) = (id("sam"), id("jo"));
        let sams = until("sam's reservations", || {
            let held = tasks_of(&device, sam);
            (held.len() == 2).then_some(held)
        })
        .await;
        let jos = until("jo's reservations", || {
            let held = tasks_of(&device, jo);
            (held.len() == 2).then_some(held)
        })
        .await;

        assert!(device.withdraw_person("sam"));
        let left = until("a change of sam's reservations", || {
            let now = tasks_of(&device, sam);
            (now != sams).then_some(now)
        })
        .await;
        assert!(left.is_empty(), "sam's reservations did not end together: {} of 2 were left", left.len());
        assert_eq!(id("jo"), jo, "jo's standing took another identity");
        assert_eq!(tasks_of(&device, jo), jos, "jo's reservation tasks were ended or made again");

        person_served(&device, "sam", 195, Ends::NoSealedCopy, "sam's", &sams_peer);
        let again = id("sam");
        until("sam's reservations made again", || (tasks_of(&device, again).len() == 2).then_some(())).await;
        assert_eq!(tasks_of(&device, jo), jos, "sam's coming to stand ended or made again jo's reservation tasks");
    }

    /// **One standing replaced by another**: the earlier one's reservations end and the later
    /// one's are made, and no read of the kept door holds both or neither.
    #[tokio::test]
    async fn one_standing_replaced_by_another_is_never_both_or_neither_in_the_door() {
        let (earlier, later, peer) = (SigningKey::from_bytes(&[193; 32]), SigningKey::from_bytes(&[194; 32]), SigningKey::from_bytes(&[195; 32]));
        let device = at_a_silent_relay();
        stand_served(&device, &earlier, "served", &peer);
        device.spawn_relay_listener();
        let earlier_id = id_of(&device, &earlier);
        until("the earlier standing's reservations", || (tasks_of(&device, earlier_id).len() == 2).then_some(())).await;

        let doors = device.doors();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reading = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                let mut odd = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    odd += usize::from(doors().keys().len() != 1);
                }
                odd
            }
        });
        let (a, b) = (earlier.verifying_key().to_bytes(), later.verifying_key().to_bytes());
        for _ in 0..200 {
            device.replace(&a, later.clone()).unwrap();
            device.replace(&b, earlier.clone()).unwrap();
        }
        device.replace(&a, later.clone()).unwrap();
        stop.store(true, Ordering::Relaxed);
        assert_eq!(reading.join().unwrap(), 0, "a read of the kept door held both or neither");
        assert_eq!(device.peer_door().keys(), vec![b], "the later standing is in the door");

        let later_id = id_of(&device, &later);
        until("the earlier one's reservations end and the later one's are made", || {
            (tasks_of(&device, earlier_id).is_empty() && tasks_of(&device, later_id).len() == 2).then_some(())
        })
        .await;
        assert_eq!(tasks(&device).len(), 2, "no reservation of an earlier standing is held");
    }

    /// **The kept door is one `Arc` until the table changes**: the same at two connections with
    /// no change between, another after each kind of change, and the same after a write to a
    /// standing's live set, which is read at each handshake and changes no door.
    #[test]
    fn the_kept_door_is_one_arc_until_the_table_changes() {
        let (first, second, peer) = (SigningKey::from_bytes(&[196; 32]), SigningKey::from_bytes(&[197; 32]), SigningKey::from_bytes(&[198; 32]));
        let device = Reachability::new(NatNetworkConfig::default());
        let doors = device.doors();
        let mut was = doors();
        let mut changed = |what: &str, change: &dyn Fn()| {
            change();
            let now = doors();
            assert!(!Arc::ptr_eq(&was, &now), "{what}: the door was not built again");
            assert!(Arc::ptr_eq(&now, &doors()), "{what}: two connections with no change between, two doors");
            was = now;
        };
        changed("a standing registered", &|| device.stand_node(first.clone()).unwrap());
        changed("a standing served", &|| assert!(device.serve_standing(&first.verifying_key().to_bytes(), tagged("first"))));
        changed("a standing replaced", &|| device.replace(&first.verifying_key().to_bytes(), second.clone()).unwrap());
        changed("told it holds people", &|| device.holds_people());
        assert_eq!(doors().trials(), MAX_DOOR_KEYS, "padded from then on");
        let before = doors();
        device.set_of(&second.verifying_key().to_bytes()).unwrap().write().unwrap().insert(the(&peer));
        assert!(Arc::ptr_eq(&before, &doors()), "a write to a live set builds no door");
        let mut was = before;
        let mut changed = |what: &str, change: &dyn Fn()| {
            change();
            assert!(!Arc::ptr_eq(&was, &doors()), "{what}: the door was not built again");
            was = doors();
        };
        changed("a standing withdrawn", &|| assert!(device.withdraw(&second.verifying_key().to_bytes())));
        assert_eq!(doors().trials(), MAX_DOOR_KEYS, "a padded door of no standing");
    }

    /// **Nine standings**: the table holds them all; the ninth is in no listener door and holds
    /// its reservations; when the first leaves, the ninth takes its place in the door.
    #[test]
    fn a_ninth_standing_holds_its_reservations_and_takes_a_place_when_one_leaves() {
        let device = Reachability::new(NatNetworkConfig::default());
        let peer = SigningKey::from_bytes(&[199; 32]);
        let keys: Vec<SigningKey> = (0..=MAX_DOOR_KEYS as u8).map(|n| SigningKey::from_bytes(&[200 + n; 32])).collect();
        for key in &keys {
            stand_served(&device, key, "one of nine", &peer);
        }
        let public: Vec<[u8; 32]> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        assert_eq!(device.standing_keys(), public, "the table holds all nine");
        assert_eq!(device.peer_door().keys(), public[..MAX_DOOR_KEYS], "the first eight, in the order they came to stand");

        let ninth = &keys[MAX_DOOR_KEYS];
        let standings = device.standings.read().standings.clone();
        let relays = vec![("ws://a-relay".to_string(), KeyOnRecord::None, Arc::new(RelayAddresses::new("ws://a-relay", Vec::new())))];
        let wanted = wanted_of(&standings, &relays, rendezvous::unix_now(), &device.standings);
        assert!(
            wanted.iter().any(|w| w.responder.key().verifying_key() == ninth.verifying_key()),
            "the ninth holds its reservations"
        );

        assert!(device.withdraw(&public[0]));
        assert_eq!(device.peer_door().keys(), public[1..], "the ninth takes the place of the one that left");
    }

    /// The reservation `device` wants for the standing under `key`, at one relay, its door,
    /// and its drain serving what its `serves` names, as the reservation loop builds them.
    fn a_reservation_of(
        device: &Reachability,
        key: &SigningKey,
    ) -> (Arc<Door>, tokio::sync::mpsc::Sender<RelayedConnection<tokio::io::DuplexStream>>, tokio::task::JoinHandle<()>) {
        let standings = device.standings.read().standings.clone();
        let relays = vec![("ws://a-relay".to_string(), KeyOnRecord::None, Arc::new(RelayAddresses::new("ws://a-relay", Vec::new())))];
        let w = wanted_of(&standings, &relays, rendezvous::unix_now(), &device.standings)
            .into_iter()
            .find(|w| w.responder.key().verifying_key() == key.verifying_key())
            .expect("a reservation for the standing");
        let door = reservation_door(&w.responder, w.admit, w.admission, w.standing);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let drain = tokio::spawn(drain_circuits(rx, w.serves));
        (door, tx, drain)
    }

    /// A circuit at a reservation's `door`, its door's side begun now and sent to its drain once
    /// admitted; then, after `between`, `dialer` dials it under `key` and asks once. The answer's
    /// tag, or `None` where the circuit was served by nothing.
    async fn a_circuit(
        door: &Arc<Door>,
        drain: &tokio::sync::mpsc::Sender<RelayedConnection<tokio::io::DuplexStream>>,
        dialer: &SigningKey,
        key: &SigningKey,
        between: impl FnOnce(),
    ) -> Option<String> {
        let (theirs, ours) = tokio::io::duplex(1 << 16);
        let (door, drain) = (Arc::clone(door), drain.clone());
        let answering = tokio::spawn(async move {
            if let Ok(conn) = RelayedConnection::accept(ours, &door, Openings::default().admit().unwrap()).await {
                let _ = drain.send(conn).await;
            }
        });
        tokio::task::yield_now().await;
        between();
        let link = RelayedConnection::dial(theirs, dialer, &key.verifying_key().to_bytes(), &kotton_net::transport::CircuitOffer::default())
            .await
            .map_err(kotton_net::transport::DialEnded::into_error)
            .expect("admitted at the reservation's door");
        answering.await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), link.request(b"1")).await.expect("an answer or an end");
        answer.ok().map(|a| serde_json::from_slice::<serde_json::Value>(&a).unwrap()["served_by"].as_str().unwrap().to_string())
    }

    /// **A circuit admitted at a reservation is served only where its standing is the one
    /// registered now.** A circuit admitted after its standing was given another handler is
    /// served by neither handler; one in its opening when its standing was withdrawn is served
    /// by nothing. Before either, the standing's own handler serves.
    #[tokio::test]
    async fn a_circuit_at_a_reservation_is_served_only_by_the_standing_registered_now() {
        let (key, peer) = (SigningKey::from_bytes(&[220; 32]), SigningKey::from_bytes(&[221; 32]));
        let device = Reachability::new(NatNetworkConfig::default());
        stand_served(&device, &key, "earlier", &peer);
        let (door, drain, draining) = a_reservation_of(&device, &key);
        assert_eq!(a_circuit(&door, &drain, &peer, &key, || ()).await.as_deref(), Some("earlier"), "the control");
        assert!(device.serve_standing(&key.verifying_key().to_bytes(), tagged("later")));
        assert_eq!(a_circuit(&door, &drain, &peer, &key, || ()).await, None, "admitted after another handler was given");
        draining.abort();

        let (door, drain, draining) = a_reservation_of(&device, &key);
        assert_eq!(a_circuit(&door, &drain, &peer, &key, || ()).await.as_deref(), Some("later"), "the control");
        let withdrawn = a_circuit(&door, &drain, &peer, &key, || assert!(device.withdraw(&key.verifying_key().to_bytes()))).await;
        assert_eq!(withdrawn, None, "in its opening when its standing was withdrawn");
        draining.abort();
    }

    /// **A standing withdrawn and registered again under one key serves no connection admitted
    /// before**, asked at `handler_for`; one admitted after is served by the standing registered
    /// now.
    #[tokio::test]
    async fn a_standing_registered_again_serves_no_connection_admitted_before() {
        use kotton_net::transport::{quic::connection::dial, CircuitOffer, DialEnded};
        let (key, dialer) = (SigningKey::from_bytes(&[222; 32]), SigningKey::from_bytes(&[223; 32]));
        let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
        stand_served(&device, &key, "earlier", &dialer);
        let listener = device.bind_peer_listener(0).await.expect("the listener binds");
        let at = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listener.local_addr().port());
        let responder = key.verifying_key().to_bytes();
        let connect = || async {
            let offer = CircuitOffer::default();
            let (dialled, accepted) =
                tokio::join!(dial(at, &dialer, &responder, &offer, None, Duration::from_secs(5)), listener.accept());
            (dialled.map_err(DialEnded::into_error).expect("admitted"), accepted.expect("admitted at the listener"))
        };
        let (_kept, before) = connect().await;
        assert!(device.handler_for(&before.answered_under(), before.answered_by()).is_some(), "the control");
        assert!(device.withdraw(&responder));
        stand_served(&device, &key, "again", &dialer);
        assert!(device.handler_for(&before.answered_under(), before.answered_by()).is_none(), "admitted before: served by nothing");
        let (_kept, after) = connect().await;
        let served = device.handler_for(&after.answered_under(), after.answered_by()).expect("admitted after: served");
        let answer = served.serve(before.peer().clone(), b"1".to_vec()).await;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&answer).unwrap()["served_by"], "again");
        listener.close();
    }

    /// **A link admitted after its standing changed is served by nothing**: the link took the
    /// kept door before the standing was given another handler, and its handshake completes
    /// after; `answer_link` lets it go. A link begun after is served by the new handler.
    #[tokio::test]
    async fn a_link_admitted_after_its_standing_changed_is_served_by_nothing() {
        let (key, dialer) = (SigningKey::from_bytes(&[224; 32]), SigningKey::from_bytes(&[225; 32]));
        let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
        stand_served(&device, &key, "before", &dialer);

        let (theirs, ours) = tokio::io::duplex(1 << 18);
        let place = device.link_place().expect("a place");
        let answering = tokio::spawn({
            let device = Arc::clone(&device);
            async move { device.answer_link(ours, place).await }
        });
        tokio::task::yield_now().await;
        assert!(device.serve_standing(&key.verifying_key().to_bytes(), tagged("after")));
        let link = RelayedConnection::dial(theirs, &dialer, &key.verifying_key().to_bytes(), &kotton_net::transport::CircuitOffer::default())
            .await
            .map_err(kotton_net::transport::DialEnded::into_error)
            .expect("admitted at the door it took");
        let answer = tokio::time::timeout(Duration::from_secs(5), link.request(br#"{"asked":1}"#)).await.expect("an answer or an end");
        assert!(answer.is_err(), "a link admitted under the earlier standing was served: {answer:?}");
        tokio::time::timeout(Duration::from_secs(5), answering).await.expect("the link is let go").unwrap();

        let after = ask_on_a_link(&device, &dialer, &key).await.expect("a link begun after");
        assert_eq!(after["served_by"], "after");
    }

    /// Counts the listener-full lines said while it is the subscriber, and the fields each names.
    struct FullLines(Arc<std::sync::Mutex<Vec<Vec<String>>>>);

    impl tracing::Subscriber for FullLines {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(Vec<(String, String)>);
            impl tracing::field::Visit for Fields {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    self.0.push((field.name().to_string(), format!("{value:?}")));
                }
            }
            let mut fields = Fields(Vec::new());
            event.record(&mut fields);
            if fields.0.iter().any(|(name, value)| name == "message" && value.contains("the peer listener is full")) {
                self.0.lock().unwrap().push(fields.0.into_iter().map(|(name, _)| name).collect());
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// **The listener says once that it is full, and again only after it has had room**, with
    /// a count and a bound and nothing else.
    #[test]
    fn the_listener_says_it_is_full_once_and_again_only_after_room() {
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        tracing::subscriber::with_default(FullLines(Arc::clone(&lines)), || {
            let device = Reachability::new(NatNetworkConfig::default());
            let peer = SigningKey::from_bytes(&[226; 32]);
            let keys: Vec<SigningKey> = (0..MAX_DOOR_KEYS as u8 + 3).map(|n| SigningKey::from_bytes(&[227 + n; 32])).collect();
            let said = || lines.lock().unwrap().len();
            for key in &keys[..MAX_DOOR_KEYS] {
                stand_served(&device, key, "one", &peer);
            }
            assert_eq!(said(), 0, "a door's bound served is not full");
            stand_served(&device, &keys[MAX_DOOR_KEYS], "past", &peer);
            assert_eq!(said(), 1, "full: said");
            stand_served(&device, &keys[MAX_DOOR_KEYS + 1], "past", &peer);
            assert!(device.serve_standing(&keys[0].verifying_key().to_bytes(), tagged("again")));
            assert_eq!(said(), 1, "still full: not said again");
            assert!(device.withdraw(&keys[MAX_DOOR_KEYS].verifying_key().to_bytes()));
            assert!(device.withdraw(&keys[MAX_DOOR_KEYS + 1].verifying_key().to_bytes()));
            assert_eq!(said(), 1, "room: nothing said");
            stand_served(&device, &keys[MAX_DOOR_KEYS + 2], "past", &peer);
            assert_eq!(said(), 2, "full again after room: said again");
        });
        for fields in lines.lock().unwrap().iter() {
            assert_eq!(fields, &["message", "served", "bound"], "the line names a count and a bound alone");
        }
    }

    /// **A node holds no two standings of one Montgomery form**, and is refused nothing for
    /// holding more than a door does.
    #[test]
    fn a_node_is_refused_a_second_standing_of_one_form_and_no_ninth() {
        let device = Reachability::new(NatNetworkConfig::default());
        let key = SigningKey::from_bytes(&[96; 32]);
        device.stand_node(key.clone()).unwrap();
        assert!(device.stand_node(key.clone()).is_err(), "two standings of one form");
        for n in 1..=MAX_DOOR_KEYS as u8 {
            device.stand_node(SigningKey::from_bytes(&[96 + n; 32])).expect("a standing past a door's bound");
        }
        assert_eq!(device.standing_keys().len(), MAX_DOOR_KEYS + 1);
        let other = SigningKey::from_bytes(&[97; 32]);
        assert!(device.replace(&key.verifying_key().to_bytes(), other).is_err(), "a replace into another's form");
        assert!(device.replace(&[0; 32], SigningKey::from_bytes(&[230; 32])).is_err(), "a replace of nothing");
        assert_eq!(device.standing_keys().len(), MAX_DOOR_KEYS + 1, "a refused replace changes nothing");
        assert!(device.withdraw(&key.verifying_key().to_bytes()));
        assert!(!device.withdraw(&key.verifying_key().to_bytes()), "withdrawn once");
    }

    // ── A person's standing: its key, its time ─────────────────────────────────────

    /// A clock the test sets, starting at `at`.
    fn settable(at: i64) -> (Clock, Arc<std::sync::atomic::AtomicI64>) {
        let now = Arc::new(std::sync::atomic::AtomicI64::new(at));
        let read = Arc::clone(&now);
        (Arc::new(move || read.load(Ordering::SeqCst)), now)
    }

    /// A node on a clock the test sets, at `nat`.
    fn on_clock(nat: NatNetworkConfig) -> (Arc<Reachability>, Arc<std::sync::atomic::AtomicI64>, i64) {
        let at = kotton_common::time::now_secs();
        let (clock, now) = settable(at);
        (Arc::new(Reachability::with_clock(nat, clock)), now, at)
    }

    fn silent_relay() -> NatNetworkConfig {
        NatNetworkConfig { relay_url: "ws://127.0.0.1:9".into(), ..NatNetworkConfig::default() }
    }

    /// The device key `[n; 32]` as a read answers it, ending as `ends`.
    fn held(n: u8, ends: Ends) -> Held {
        Held { key: DeviceKey::from_bytes(&[n; 32]), ends }
    }

    /// The bare signing key of the device key `[n; 32]`, for the test's own dials and reads.
    fn bare(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    /// Stand `person` under the device key `[n; 32]` until `ends`, serve it with a handler
    /// tagged `tag`, and admit `peer` under it.
    fn person_served(device: &Reachability, person: &str, n: u8, ends: Ends, tag: &'static str, peer: &SigningKey) {
        assert!(device.stand_person(person, held(n, ends)).expect("no other standing of its form"), "stood");
        assert!(device.serve_person(person, tagged(tag)));
        device.set_of_person(person).unwrap().write().unwrap().insert(the(peer));
    }

    /// The people standing in the table, read off the table and not through a hand-out.
    fn standing_people(device: &Reachability) -> Vec<String> {
        device.standings.read().standings.iter().filter_map(|s| s.holds.person().map(str::to_string)).collect()
    }

    /// The kept door as the table holds it, read without a hand-out.
    fn door_held(device: &Reachability) -> Arc<Door> {
        Arc::clone(&device.standings.read().door)
    }

    /// **Dropped with nothing to notice, on the table.** A person stands with a time; no relay
    /// is configured, no connection arrives and nothing calls in. At the time, `drop_ended`
    /// answers that person, the table holds no standing for them, and the kept door is another
    /// `Arc` without their key; the node beside them is as it was.
    #[tokio::test]
    async fn a_standing_past_its_time_is_dropped_with_nothing_to_notice_on_the_table() {
        let (device, now, at) = on_clock(NatNetworkConfig::default());
        let (node, peer) = (bare(1), bare(2));
        stand_served(&device, &node, "node", &peer);
        person_served(&device, "avery", 3, Ends::Until(at + 30), "avery", &peer);
        let node_id = id_of(&device, &node);
        let before = door_held(&device);
        assert_eq!(before.keys().len(), 2);

        now.store(at + 30, Ordering::SeqCst);
        assert_eq!(device.drop_ended(at + 30), vec!["avery".to_string()], "who left");
        assert!(standing_people(&device).is_empty(), "the table holds no standing for avery");
        let after = door_held(&device);
        assert!(!Arc::ptr_eq(&before, &after), "the kept door was not built again");
        assert_eq!(after.keys(), vec![node.verifying_key().to_bytes()], "the door holds the node alone");
        assert_eq!(id_of(&device, &node), node_id, "the node's standing is as it was");
        assert!(device.drop_ended(at + 30).is_empty(), "nobody leaves twice");
    }

    /// **Dropped with nothing to notice, by the listener's timer under a paused clock.** No
    /// relay, no connection, no call: the timer the first `stand_person` started lets the
    /// standing go at its time.
    #[tokio::test(start_paused = true)]
    async fn a_standing_past_its_time_is_dropped_by_the_listeners_timer() {
        let at = kotton_common::time::now_secs();
        let start = tokio::time::Instant::now();
        let clock: Clock = Arc::new(move || at + start.elapsed().as_secs() as i64);
        let device = Reachability::with_clock(NatNetworkConfig::default(), clock);
        let peer = bare(2);
        person_served(&device, "avery", 3, Ends::Until(at + 90), "avery", &peer);
        let before = door_held(&device);

        tokio::time::sleep(Duration::from_secs(89)).await;
        assert_eq!(standing_people(&device), vec!["avery".to_string()], "before its time it stands");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(standing_people(&device).is_empty(), "the timer did not let the standing go");
        let after = door_held(&device);
        assert!(!Arc::ptr_eq(&before, &after), "the kept door was not built again");
        assert!(after.keys().is_empty());
    }

    /// **A hand-out at or after the earliest time** hands out a door without that standing,
    /// with no timer run; a reconcile after it lists no reservation for that standing. And at a
    /// node whose reservations are held, the standing's reservation task ends once its time has
    /// come.
    #[tokio::test]
    async fn a_hand_out_at_or_after_the_earliest_time_hands_out_a_door_without_that_standing() {
        let (device, now, at) = on_clock(silent_relay());
        let (node, peer) = (bare(1), bare(2));
        stand_served(&device, &node, "node", &peer);
        person_served(&device, "avery", 3, Ends::Until(at + 30), "avery", &peer);
        let doors = device.doors();
        assert_eq!(doors().keys().len(), 2, "before its time, both");

        now.store(at + 30, Ordering::SeqCst);
        assert_eq!(doors().keys(), vec![node.verifying_key().to_bytes()], "the hand-out holds the node alone");
        assert!(standing_people(&device).is_empty(), "the hand-out let the standing go");
        let standings = device.standings.read().standings.clone();
        let relays = vec![("ws://a-relay".to_string(), KeyOnRecord::None, Arc::new(RelayAddresses::new("ws://a-relay", Vec::new())))];
        let wanted = wanted_of(&standings, &relays, rendezvous::unix_now(), &device.standings);
        assert!(
            wanted.iter().all(|w| w.responder.key().verifying_key() == node.verifying_key()),
            "a reconcile lists a reservation for the standing that left"
        );

        let (device, now, at) = on_clock(silent_relay());
        person_served(&device, "avery", 3, Ends::Until(at + 30), "avery", &peer);
        device.spawn_relay_listener();
        let id = id_of(&device, &bare(3));
        until("avery's reservations", || (tasks_of(&device, id).len() == 2).then_some(())).await;
        now.store(at + 30, Ordering::SeqCst);
        until("avery's reservation tasks end", || tasks(&device).is_empty().then_some(())).await;
    }

    /// **Nothing is served past the time.** A circuit admitted at a standing's reservation at
    /// its time, before anything has let the standing go, is given no handler.
    #[tokio::test]
    async fn a_circuit_at_a_standings_reservation_at_its_time_is_given_no_handler() {
        let (device, now, at) = on_clock(NatNetworkConfig::default());
        let peer = bare(2);
        person_served(&device, "avery", 3, Ends::Until(at + 30), "avery", &peer);
        let (door, drain, draining) = a_reservation_of(&device, &bare(3));
        assert_eq!(a_circuit(&door, &drain, &peer, &bare(3), || ()).await.as_deref(), Some("avery"), "the control");
        let served = a_circuit(&door, &drain, &peer, &bare(3), || now.store(at + 30, Ordering::SeqCst)).await;
        assert_eq!(served, None, "a circuit admitted at the standing's time was served");
        assert_eq!(standing_people(&device), vec!["avery".to_string()], "nothing had let the standing go");
        draining.abort();
    }

    /// **Only what has ended leaves.** Beside a person past their time stand the node, a person
    /// with no sealed copy and a person with a later time: each keeps its identity and its
    /// reservation tasks.
    #[tokio::test]
    async fn only_a_standing_past_its_time_leaves() {
        let (device, now, at) = on_clock(silent_relay());
        let (node, peer) = (bare(1), bare(2));
        stand_served(&device, &node, "node", &peer);
        person_served(&device, "ended", 3, Ends::Until(at + 30), "ended", &peer);
        person_served(&device, "joined", 4, Ends::NoSealedCopy, "joined", &peer);
        person_served(&device, "later", 5, Ends::Until(at + 300), "later", &peer);
        device.spawn_relay_listener();
        let kept = [node.clone(), bare(4), bare(5)];
        let ended = id_of(&device, &bare(3));
        let held: Vec<(u64, HashSet<tokio::task::Id>)> = until("every standing's reservations", || {
            let all: Vec<_> = kept.iter().map(|k| (id_of(&device, k), tasks_of(&device, id_of(&device, k)))).collect();
            (all.iter().all(|(_, t)| t.len() == 2) && tasks_of(&device, ended).len() == 2).then_some(all)
        })
        .await;

        now.store(at + 30, Ordering::SeqCst);
        device.drop_ended(at + 30);
        until("the ended standing's reservations end", || tasks_of(&device, ended).is_empty().then_some(())).await;
        assert_eq!(standing_people(&device), vec!["joined".to_string(), "later".to_string()]);
        for (key, (id, tasks)) in kept.iter().zip(&held) {
            assert_eq!(id_of(&device, key), *id, "its identity");
            assert_eq!(&tasks_of(&device, *id), tasks, "its reservation tasks");
        }
    }

    /// **A key past its time does not come to stand.** `stand_person` handed a key whose time is
    /// at or before now registers nothing, and the kept door is the `Arc` it was.
    #[tokio::test]
    async fn a_key_past_its_time_does_not_come_to_stand() {
        let (device, _now, at) = on_clock(NatNetworkConfig::default());
        let before = door_held(&device);
        for until in [at, at - 1] {
            assert_eq!(device.stand_person("avery", held(3, Ends::Until(until))).ok(), Some(false), "at {until}");
            assert!(standing_people(&device).is_empty());
            assert!(Arc::ptr_eq(&before, &door_held(&device)), "the kept door was built again");
        }
    }

    /// **The window moved.** A later time keeps the standing, its identity and its reservation
    /// task; an earlier time is the standing's time; another key replaces the standing; a read
    /// that answers nothing drops it.
    #[tokio::test]
    async fn a_read_again_moves_the_standings_time_replaces_its_key_or_drops_it() {
        let (device, _now, at) = on_clock(silent_relay());
        let peer = bare(2);
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &peer);
        device.spawn_relay_listener();
        let id = id_of(&device, &bare(3));
        let reserving = until("avery's reservations", || {
            let t = tasks_of(&device, id);
            (t.len() == 2).then_some(t)
        })
        .await;
        let time = |device: &Reachability| device.standings.read().standings[0].holds.until();

        device.person_read_again("avery", Some(held(3, Ends::Until(at + 200)))).unwrap();
        assert_eq!(time(&device), Some(at + 200), "a later time is the standing's");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(id_of(&device, &bare(3)), id, "a later time keeps the identity");
        assert_eq!(tasks_of(&device, id), reserving, "a later time keeps the reservation tasks");

        device.person_read_again("avery", Some(held(3, Ends::Until(at + 50)))).unwrap();
        assert_eq!(time(&device), Some(at + 50), "an earlier time is the standing's");
        assert_eq!(id_of(&device, &bare(3)), id, "an earlier time keeps the identity");

        device.person_read_again("avery", Some(held(4, Ends::Until(at + 50)))).unwrap();
        assert_eq!(device.standing_keys(), vec![bare(4).verifying_key().to_bytes()], "another key replaces the standing");
        assert_ne!(id_of(&device, &bare(4)), id);
        assert!(device.is_person_served("avery"), "the replacing standing keeps the handler");

        device.person_read_again("avery", None).unwrap();
        assert!(standing_people(&device).is_empty(), "a read that answers nothing drops the standing");
        device.person_read_again("avery", Some(held(3, Ends::NoSealedCopy))).unwrap();
        assert!(standing_people(&device).is_empty(), "a read again stands nobody who does not stand");
    }

    /// **Two reads again are applied in the order they were made.** Each read's comparison and
    /// the change it decides are one hold of the table: a later read's time is the standing's,
    /// earlier or later than the one before it, and the standing keeps its identity.
    #[tokio::test]
    async fn two_reads_again_are_applied_in_the_order_they_were_made() {
        let (device, _now, at) = on_clock(NatNetworkConfig::default());
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &bare(2));
        let id = id_of(&device, &bare(3));
        for (first, second) in [(at + 300, at + 40), (at + 40, at + 300)] {
            device.person_read_again("avery", Some(held(3, Ends::Until(first)))).unwrap();
            device.person_read_again("avery", Some(held(3, Ends::Until(second)))).unwrap();
            let standing = device.person_standing("avery").expect("avery stands");
            assert_eq!(standing.ends, Ends::Until(second), "the later read's time, after {first}");
            assert_eq!(standing.id, id, "the standing it was");
        }
    }

    /// **A person's standing is asked for by its person, never by its key.** With a person
    /// standing beside the node, each by-key function handed that person's public key finds
    /// nothing and changes nothing, and a replace under it is refused; the node's own standing
    /// is still reached by its key.
    #[tokio::test]
    async fn a_persons_standing_is_not_reached_by_its_key() {
        let (device, _now, at) = on_clock(NatNetworkConfig::default());
        let (node, peer) = (bare(1), bare(2));
        stand_served(&device, &node, "node", &peer);
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &peer);
        let before = device.person_standing("avery").expect("avery stands");
        let public = before.public;
        let door = door_held(&device);

        assert!(device.set_of(&public).is_none(), "set_of");
        assert!(device.admission_of(&public).is_none(), "admission_of");
        assert!(!device.is_served(&public), "is_served");
        assert!(!device.serve_standing(&public, tagged("other")), "serve_standing");
        assert!(!device.withdraw(&public), "withdraw");
        assert!(device.replace(&public, bare(5)).is_err(), "replace");

        assert_eq!(device.person_standing("avery"), Some(before), "nothing changed");
        assert!(Arc::ptr_eq(&door, &door_held(&device)), "the kept door is the one it was");
        assert_eq!(standing_people(&device), vec!["avery".to_string()]);
        assert!(device.is_person_served("avery"));
        let node_public = node.verifying_key().to_bytes();
        assert!(device.set_of(&node_public).is_some() && device.is_served(&node_public), "the node by its key");
    }

    /// **A person does not come to stand with a time where no timer can run.** Outside a tokio
    /// runtime, a key with a time is refused, registering nothing; a key with no sealed copy has
    /// no time and stands.
    #[test]
    fn a_key_with_a_time_does_not_stand_where_no_timer_can_run() {
        let device = Reachability::new(NatNetworkConfig::default());
        let at = kotton_common::time::now_secs();
        assert!(device.stand_person("avery", held(3, Ends::Until(at + 600))).is_err(), "a time and no timer");
        assert!(standing_people(&device).is_empty(), "nothing registered");
        assert!(device.stand_person("sam", held(4, Ends::NoSealedCopy)).unwrap(), "no time, no timer needed");
        assert_eq!(standing_people(&device), vec!["sam".to_string()]);
        assert!(device.person_read_again("sam", Some(held(4, Ends::Until(at + 600)))).is_err(), "nor by a read again");
        assert_eq!(device.person_standing("sam").map(|s| s.ends), Some(Ends::NoSealedCopy), "unchanged");
    }

    /// **One standing a person.** Standing a person who stands leaves one standing, the later
    /// key's; the earlier one's reservations end and the later one's are made.
    #[tokio::test]
    async fn standing_a_person_who_stands_leaves_one_standing_the_later_keys() {
        let (device, _now, at) = on_clock(silent_relay());
        let peer = bare(2);
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &peer);
        device.spawn_relay_listener();
        let earlier = id_of(&device, &bare(3));
        until("the earlier key's reservations", || (tasks_of(&device, earlier).len() == 2).then_some(())).await;

        assert!(device.stand_person("avery", held(4, Ends::Until(at + 100))).unwrap());
        assert_eq!(standing_people(&device), vec!["avery".to_string()], "one standing for one person");
        assert_eq!(device.standing_keys(), vec![bare(4).verifying_key().to_bytes()], "the later key's");
        let later = id_of(&device, &bare(4));
        until("the earlier one's reservations end and the later one's are made", || {
            (tasks_of(&device, earlier).is_empty() && tasks_of(&device, later).len() == 2).then_some(())
        })
        .await;
        assert_eq!(tasks(&device).len(), 2);
    }

    /// **A person's key in this crate is one copy, the standing's.** The reservations wanted for
    /// it share that copy, and once the standing leaves and what was made from it has ended,
    /// nothing holds it.
    #[tokio::test]
    async fn a_persons_key_is_the_standings_one_copy_and_is_let_go_of_with_it() {
        let (device, _now, at) = on_clock(NatNetworkConfig::default());
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &bare(2));
        let copy = match &device.standings.read().standings[0].holds {
            Holds::Person { key, .. } => Arc::clone(key),
            Holds::Node(_) => unreachable!("a person's standing"),
        };
        let standings = device.standings.read().standings.clone();
        let relays = vec![("ws://a-relay".to_string(), KeyOnRecord::None, Arc::new(RelayAddresses::new("ws://a-relay", Vec::new())))];
        let wanted = wanted_of(&standings, &relays, rendezvous::unix_now(), &device.standings);
        assert_eq!(wanted.len(), 2);
        for w in &wanted {
            assert!(matches!(&w.responder, Responder::Person(k) if Arc::ptr_eq(k, &copy)), "a reservation's key is the standing's copy");
            assert!(matches!(w.serves, Serves::Standing(_)), "a standing's reservation carries no handler of its own");
        }
        let gone = Arc::downgrade(&copy);
        drop((copy, standings));
        assert!(gone.upgrade().is_some(), "held while the standing and its reservations are");
        assert!(device.withdraw_person("avery"));
        drop(wanted);
        assert!(gone.upgrade().is_none(), "a copy of the key outlived its standing");
    }

    /// **A standing's reservation is served by the table alone**: its circuit is served by the
    /// handler the table holds for that standing when the circuit arrives, and a standing
    /// withdrawn serves none.
    #[tokio::test]
    async fn a_standings_reservation_is_served_by_the_table_alone() {
        let (device, _now, at) = on_clock(NatNetworkConfig::default());
        let peer = bare(2);
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &peer);
        let (door, drain, draining) = a_reservation_of(&device, &bare(3));
        assert_eq!(a_circuit(&door, &drain, &peer, &bare(3), || ()).await.as_deref(), Some("avery"));
        let withdrawn = a_circuit(&door, &drain, &peer, &bare(3), || assert!(device.withdraw_person("avery"))).await;
        assert_eq!(withdrawn, None, "served with the standing gone from the table");
        draining.abort();
    }

    /// **An introduction is its standing's.** With two standings present, a listener opened for
    /// one is under that one's key and its session is served by that one's handler; when that
    /// standing leaves, its `left` returns and it serves nothing, and the other's is untouched.
    #[tokio::test]
    async fn an_introduced_listener_is_its_standings() {
        use kotton_net::transport::quic::introduced::{dial_introduced, IntroducedPeer};
        let (device, _now, at) = on_clock(NatNetworkConfig::default());
        let (node, dialer) = (bare(1), bare(2));
        stand_served(&device, &node, "node", &dialer);
        person_served(&device, "avery", 3, Ends::Until(at + 100), "avery", &dialer);
        assert!(
            device.listen_introduced_for(&Whom::Person("nobody".into()), [0; 32], "127.0.0.1:0".parse().unwrap(), IntroducedPeer {
                addr: "127.0.0.1:9".parse().unwrap(),
                token: crate::introduction::new_token(),
            })
            .is_err(),
            "a person who does not stand opens nothing"
        );

        for (whom, key, tag) in [(Whom::Person("avery".into()), bare(3), "avery"), (Whom::Node(node.verifying_key().to_bytes()), node.clone(), "node")] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let expect = IntroducedPeer { addr: socket.local_addr().unwrap(), token: crate::introduction::new_token() };
            let (listener, mut standing) = device
                .listen_introduced_for(&whom, dialer.verifying_key().to_bytes(), "127.0.0.1:0".parse().unwrap(), expect)
                .expect("opened for a standing that is served");
            let at_listener = IntroducedPeer { addr: listener.local_addr(), token: expect.token };
            let (dialled, accepted) = tokio::join!(
                dial_introduced(&dialer, key.verifying_key().to_bytes(), socket, at_listener, Duration::from_secs(5)),
                listener.accept()
            );
            dialled.map_err(kotton_net::transport::DialEnded::into_error).expect("under the standing's own key");
            let conn = accepted.expect("a session");
            let handler = standing.handler().expect("served by its standing");
            let answer = handler.serve(conn.peer().clone(), b"1".to_vec()).await;
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&answer).unwrap()["served_by"], tag);
            if tag == "avery" {
                let left = tokio::spawn(async move {
                    standing.left().await;
                    standing
                });
                tokio::task::yield_now().await;
                assert!(!left.is_finished(), "left before its standing did");
                assert!(device.withdraw_person("avery"));
                let standing = tokio::time::timeout(Duration::from_secs(5), left).await.expect("left").unwrap();
                assert!(standing.handler().is_none(), "a standing that left serves its introduction");
            }
            listener.close();
        }
    }

    /// A handler tagged `tag` that answers at once, but for a request `"hold"`: that one says it
    /// is being served (`entered`) and is answered once `release` is notified.
    fn holding(tag: &'static str, entered: Arc<tokio::sync::Notify>, release: Arc<tokio::sync::Notify>) -> PeerHandler {
        crate::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
            move |_, request| {
                let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
                async move {
                    if request == serde_json::json!("hold") {
                        entered.notify_one();
                        release.notified().await;
                    }
                    serde_json::json!({ "served_by": tag, "asked": request })
                }
            },
            serde_json::Value::String,
        )
    }

    /// Who served `answer`, where one was read.
    fn served_by(answer: Result<Vec<u8>, TransportError>) -> Option<String> {
        let answer = answer.ok()?;
        serde_json::from_slice::<serde_json::Value>(&answer).ok()?["served_by"].as_str().map(str::to_string)
    }

    /// **A request on a connection admitted before its standing left is served nothing**, at a
    /// link a carrier hands in and at a reservation's circuit: a connection admitted under
    /// avery's standing is served; a request it makes is being served when the standing leaves,
    /// and is answered; the next request on it is given no handler, nothing is written, and the
    /// connection is let go. A connection of the node's standing beside it is served request
    /// after request, before and after.
    #[tokio::test]
    async fn a_request_on_a_connection_admitted_before_its_standing_left_is_served_nothing() {
        use kotton_net::transport::{CircuitOffer, DialEnded};
        type Conn = RelayedConnection<tokio::io::DuplexStream>;
        let (node, peer) = (bare(1), bare(2));
        for site in ["a link", "a circuit"] {
            let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
            stand_served(&device, &node, "node", &peer);
            let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
            assert!(device.stand_person("avery", held(3, Ends::NoSealedCopy)).unwrap());
            assert!(device.serve_person("avery", holding("avery", Arc::clone(&entered), Arc::clone(&release))));
            device.set_of_person("avery").unwrap().write().unwrap().insert(the(&peer));

            // One connection to the door under `key`, kept, and the task answering it.
            let reservations: Vec<_> = if site == "a circuit" {
                [&node, &bare(3)].into_iter().map(|key| a_reservation_of(&device, key)).collect()
            } else {
                Vec::new()
            };
            let connect = |key: &SigningKey| {
                let (device, key, peer) = (Arc::clone(&device), key.clone(), peer.clone());
                let reservation = reservations
                    .iter()
                    .find(|(door, _, _)| door.keys().contains(&key.verifying_key().to_bytes()))
                    .map(|(door, drain, _)| (Arc::clone(door), drain.clone()));
                async move {
                    let (theirs, ours) = tokio::io::duplex(1 << 18);
                    let answering = match reservation {
                        None => {
                            let place = device.link_place().expect("a place");
                            tokio::spawn(async move { device.answer_link(ours, place).await })
                        }
                        Some((door, drain)) => tokio::spawn(async move {
                            let conn = RelayedConnection::accept(ours, &door, Openings::default().admit().unwrap())
                                .await
                                .expect("admitted at the reservation's door");
                            let _ = drain.send(conn).await;
                        }),
                    };
                    let conn: Conn = RelayedConnection::dial(theirs, &peer, &key.verifying_key().to_bytes(), &CircuitOffer::default())
                        .await
                        .map_err(DialEnded::into_error)
                        .expect("admitted");
                    (Arc::new(conn), answering)
                }
            };
            let (theirs, answering) = connect(&bare(3)).await;
            let (nodes, _node_answering) = connect(&node).await;
            let ask = |conn: &Arc<Conn>, what: serde_json::Value| {
                let conn = Arc::clone(conn);
                async move {
                    tokio::time::timeout(Duration::from_secs(5), conn.request(&serde_json::to_vec(&what).unwrap()))
                        .await
                        .expect("an answer or an end")
                }
            };

            assert_eq!(served_by(ask(&theirs, serde_json::json!(1)).await).as_deref(), Some("avery"), "{site}: the control");
            assert_eq!(served_by(ask(&nodes, serde_json::json!(1)).await).as_deref(), Some("node"), "{site}: the node's");
            let held_request = tokio::spawn(ask(&theirs, serde_json::json!("hold")));
            tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("the request is being served");
            assert!(device.withdraw_person("avery"));
            release.notify_one();
            assert_eq!(
                served_by(held_request.await.unwrap()).as_deref(),
                Some("avery"),
                "{site}: a request being served when the standing left is answered"
            );
            let after = ask(&theirs, serde_json::json!(2)).await;
            assert!(after.is_err(), "{site}: a request after the standing left was answered: {after:?}");
            if site == "a link" {
                tokio::time::timeout(Duration::from_secs(5), answering)
                    .await
                    .expect("the connection is let go")
                    .unwrap();
            }
            for n in 2..5 {
                assert_eq!(
                    served_by(ask(&nodes, serde_json::json!(n)).await).as_deref(),
                    Some("node"),
                    "{site}: the node's connection, request {n}"
                );
            }
            for (_, _, draining) in reservations {
                draining.abort();
            }
        }
    }

    /// **A listener holding two people's keys answers each under their own.** One listener,
    /// two people standing, each with a device of their own admitted. Each person's device is
    /// admitted under that person's key and served by that person's handler, at the listener
    /// and on a link; the same device dialling the other person's key is asked and closed on.
    /// The two standings admit from two sets and two admissions: what one learns, by a key
    /// added or a chain learned, the other does not hold.
    #[tokio::test]
    async fn a_listener_holding_two_peoples_keys_answers_each_under_their_own() {
        use kotton_net::transport::DialEnded;
        let device = Arc::new(Reachability::new(NatNetworkConfig::default()));
        let (alices_device, bobs_device) = (bare(201), bare(202));
        person_served(&device, "alice", 203, Ends::NoSealedCopy, "alice", &alices_device);
        person_served(&device, "bob", 204, Ends::NoSealedCopy, "bob", &bobs_device);
        let listener = Arc::new(device.bind_peer_listener(0).await.expect("the listener binds"));
        let addr = listener.local_addr();
        let _serving = serving(Arc::clone(&device), Arc::clone(&listener));

        for (person, own, theirs, others) in [("alice", &alices_device, bare(203), bare(204)), ("bob", &bobs_device, bare(204), bare(203))] {
            let at_listener = ask_at_listener(addr, own, &theirs).await.expect("admitted at the listener");
            assert_eq!(at_listener["served_by"], person, "{person}'s device at the listener: {at_listener}");
            let on_link = ask_on_a_link(&device, own, &theirs).await.expect("admitted on a link");
            assert_eq!(on_link["served_by"], person, "{person}'s device on a link: {on_link}");
            assert!(
                matches!(ask_at_listener(addr, own, &others).await, Err(DialEnded::Answered(TransportError::NotAdmitted))),
                "{person}'s device was admitted under the other person's key at the listener"
            );
            assert!(
                matches!(ask_on_a_link(&device, own, &others).await, Err(DialEnded::Answered(TransportError::NotAdmitted))),
                "{person}'s device was admitted under the other person's key on a link"
            );
        }

        let (alices, bobs) = (device.admission_of_person("alice").unwrap(), device.admission_of_person("bob").unwrap());
        assert!(!Arc::ptr_eq(&alices.tips, &bobs.tips), "the two standings learn chains into one map");
        assert!(!Arc::ptr_eq(&alices.admitted, &bobs.admitted), "the two standings admit by proof into one map");
        assert!(!Arc::ptr_eq(&device.set_of_person("alice").unwrap(), &device.set_of_person("bob").unwrap()), "one set for both");
        listener.close();
    }
}
