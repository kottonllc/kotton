// SPDX-License-Identifier: AGPL-3.0-or-later
//! A relay's circuit, and the handshake it carries.
//!
//! When a direct connection fails, two nodes reach each other
//! through the Kotton relay, which bridges a WebSocket between them (see `infra/relay`).
//! Over that bridged byte stream runs the one handshake every connection begins with
//! (kotton-protocol's *One handshake admits a device, by the identity's log*;
//! [`kotton_handshake`]), and over the one stream of a QUIC connection to a peer listener,
//! which is one more byte stream ([`crate::transport::quic::connection`]): this is the
//! handshake's one driver over either. It is a version byte, three Noise XK messages each behind a two-byte
//! length, then Noise's transport in sealed frames of at most 65535 bytes. A request and
//! its answer each cross as one message across as many frames as it takes
//! ([`kotton_wire::handshake::split_message`]), one at a time on a circuit.
//!
//! **What the relay sees.** The version byte, two fresh ephemeral values, each frame's
//! length, and sealed bytes with their tags. No static key in either form, no certificate,
//! no name: the initiator's key, and whatever it offers to be admitted, cross only sealed,
//! after the responder has shown it holds the key the initiator expected.
//!
//! **Each door's static.** A door answers under the Montgomery form of the Ed25519 key it
//! presents: a device's reservation under the device's key, a contact's door under the
//! pair's key for the hour. The dialer holds that key before it begins and the pattern
//! never sends it.
//!
//! **A door is a list of standings** ([`Door`]), none to [`MAX_DOOR_KEYS`], since every first
//! frame of the right length costs one trial for each. A standing is a static and whom it
//! admits ([`DoorStanding`]); no two of a door's statics have one Montgomery form. A door of
//! no standing reads the version byte and the first frame, or waits them out, and closes,
//! having written nothing, as a responder that holds no key the message opens under does. An
//! admitted connection names the Ed25519 key of the static that answered
//! ([`RelayedConnection::answered_under`]) and the number the standing was built with
//! ([`RelayedConnection::answered_by`]), and no person.
//!
//! **A padded door** ([`Door::padded`]) fills the statics it hands the responder up to
//! [`MAX_DOOR_KEYS`] with pads ([`Pads`]): statics made from the system's randomness that
//! belong to no standing and whose private half never leaves the pads. A first frame at such a
//! door costs [`MAX_DOOR_KEYS`] trials whatever it holds, so the count of its standings is not
//! in how long a first frame takes; a first message that opens under a pad is refused as one
//! that opens under no key is: the circuit closes, having written nothing.
//!
//! **Who is admitted** is the [`Admits`] of the standing whose static the first message
//! opened under, and of no other, asked with the key the handshake delivered.
//! A door that does not admit the initiator by the key asks, in one form whatever the
//! reason, for its events; the frame that answers carries the events a recovered device
//! offers, or a recovery claim, and is put to that standing's [`Admits`] again. A refusal is the circuit
//! closing: no frame says why, and nothing here writes the initiator's key or identity down.
//!
//! **A claimant has no name** (#511). A device admitted on a recovery claim is known on its
//! connection by the claim's standing ([`Peer::Claim`]) and by no key; nothing about it is
//! written to a table shared across connections. A dialer makes its claim through
//! [`MakesClaim`], which the caller that holds the authority answers: no key of the
//! authority's crosses into this crate.
//!
//! **Every stage at a door has a bound, in places and in time.** Each expiry closes the
//! circuit as every refusal does: no frame, no reason, no line.
//! - *The dial-back.* A circuit takes one of the reservation's [`MAX_OPENING`] places before
//!   its data leg is dialled back, and the dial-back has [`DIAL_BACK_WAIT`]; a circuit past
//!   the bound is not dialled back.
//! - *The first frame.* The place is held until the version byte and first frame are whole,
//!   for [`kotton_handshake::FIRST_FRAME_WAIT`] at most; one that runs out the wait is closed
//!   on having been written nothing.
//! - *Admission.* A circuit whose first frame is whole takes one of [`MAX_ADMITTING`] places
//!   and gives up its opening place; one past that bound is closed on, written nothing. The
//!   whole of [`RelayedConnection::accept`], from its start to the frame that admits, has
//!   [`ADMIT_WAIT`], which covers the third message and the answer to an ask.
//! - *The dialer.* [`RelayedConnection::connect`] has [`ADMIT_WAIT`] too, from its first
//!   frame to being admitted.
//! - *Once admitted*, at the peer listener ([`Openings::bounding_admitted`]) and at no other
//!   door: the listener holds [`MAX_ADMITTED`] connections, of which one key holds
//!   [`MAX_KEY_ADMITTED`]; it reads and serves [`MAX_AT_ONCE`] requests at once, of which one
//!   key's are [`MAX_KEY_AT_ONCE`]; and a request has [`REQUEST_FRAME_WAIT`] for each frame and
//!   [`REQUEST_WAIT`] in all to arrive.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use ed25519_dalek::SigningKey;
use futures::{Sink, Stream};
use kotton_crypto::DidKeyMethod;
use kotton_handshake::handshake::{split_message, Answer, AskReply, MessageReader};
use kotton_handshake::{read_opening, Channel, Initiator, Opening, Responder};
use kotton_sys::net::TransportError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tracing::warn;
use x25519_dalek::StaticSecret;

use super::admits::Admits;
use super::relay_channel::{self, Standing};

pub use kotton_handshake::{AwaitingAnswer, FIRST_FRAME_WAIT};
pub use kotton_wire::handshake::RecoveryClaim;
pub use super::admits::Peer;
use crate::provider::rendezvous::AdmissionKey;
use std::time::Duration;

/// The most static keys one door hands the responder. Every first frame of the right length
/// costs one trial for each, whoever sent it.
pub const MAX_DOOR_KEYS: usize = 8;

/// The most circuits one reservation holds before their version byte and first frame are
/// whole, the dial-back of their data leg included. Each is held for [`DIAL_BACK_WAIT`] and
/// then [`FIRST_FRAME_WAIT`] at most; one past the bound is not dialled back.
pub const MAX_OPENING: usize = 16;

/// The most circuits one reservation holds once their first frame is whole and before they
/// are admitted or refused. Each is held for what is left of [`ADMIT_WAIT`] at most; one
/// past the bound is closed on, having been written nothing.
pub const MAX_ADMITTING: usize = 16;

/// The most connections a QUIC peer listener holds before their version byte and first frame
/// are whole, TLS beneath included. A reservation is reached by those its relay's rule lets
/// open; a listener by whoever holds its address, so its bounds are larger. One that arrives
/// past the bound is sent nothing ([`crate::transport::quic::connection::QuicDoorListener`]).
pub const MAX_LISTENER_OPENING: usize = 64;

/// The most of a listener's opening places ([`MAX_LISTENER_OPENING`]) one address holds at once,
/// where the listener counts them by address ([`Openings::shared_by_address`]). One that arrives
/// past its address's share is sent nothing, as one past the listener's bound is.
pub const MAX_ADDRESS_OPENING: usize = 8;

const _: () = assert!(MAX_ADDRESS_OPENING < MAX_LISTENER_OPENING);

/// The most connections a QUIC peer listener holds once their first frame is whole and before
/// they are admitted or refused; one past the bound is closed on, having been written nothing.
pub const MAX_LISTENER_ADMITTING: usize = 64;

/// The most admitted connections a peer listener holds at once
/// ([`Openings::bounding_admitted`]). While it holds them, one that arrives is sent nothing.
pub const MAX_ADMITTED: usize = 256;

/// The most of a peer listener's admitted connections one key holds, or the claimants of one
/// identity do. One past it is closed on once its key is known, written nothing after.
pub const MAX_KEY_ADMITTED: usize = 16;

/// The most requests a peer listener reads and serves at once, over all its connections. One
/// past it waits its turn with its first byte read and no more of it.
pub const MAX_AT_ONCE: usize = 8;

/// The most of those turns one key holds: each key holds a share of the turns. A request past
/// its key's share waits as one past [`MAX_AT_ONCE`] does.
pub const MAX_KEY_AT_ONCE: usize = 2;

/// How long each frame of a request may take to arrive at a peer listener, once the request
/// has its turn, and how long each frame of the answer may take to be written.
pub const REQUEST_FRAME_WAIT: Duration = ADMIT_WAIT;

/// How long a whole request may take to arrive at a peer listener, once it has its turn, and
/// how long its whole answer may take to be written; how long it is served has no limit. A
/// sealed object's chunk is 4 MiB, near 6 MB as it is sent, which is 45 seconds at one megabit
/// a second.
pub const REQUEST_WAIT: Duration = Duration::from_secs(600);

const _: () = assert!(MAX_KEY_ADMITTED < MAX_ADMITTED && MAX_KEY_AT_ONCE < MAX_AT_ONCE);

/// The most connections a QUIC gateway carries at once, each from the place it is given at
/// arrival to its one close, whatever its link is doing; and the most links one carrier's
/// session holds at the daemon. One number, so the two cannot differ. A connection that
/// arrives at the gateway past it is sent nothing.
pub const MAX_CARRIED: usize = 256;

/// The places a carried connection can hold before its link is admitted, together, are fewer
/// than [`MAX_CARRIED`]: the gateway's opening places ([`MAX_LISTENER_OPENING`]) and the places
/// the peer listener's door keeps for links ([`MAX_LISTENER_OPENING`] and
/// [`MAX_LISTENER_ADMITTING`]). So the bound on what is carried stays above the bounds on what
/// is not yet admitted, whichever of them changes.
const _: () = assert!(2 * MAX_LISTENER_OPENING + MAX_LISTENER_ADMITTING < MAX_CARRIED);

/// How long a door waits for the relay to answer the dial-back of a circuit's data leg.
pub const DIAL_BACK_WAIT: Duration = FIRST_FRAME_WAIT;

/// How long a circuit's handshake may take, from its start to the frame that admits: on the
/// door's side from the first byte read, on the dialer's from the first frame sent. Three
/// first frames' waits: the first frame, then the third message and the answer to an ask.
pub const ADMIT_WAIT: Duration = Duration::from_secs(3 * FIRST_FRAME_WAIT.as_secs());

/// The one error a circuit that ends in the handshake gives, whatever ended it: a refusal
/// says nothing of why, to the far side or to whoever reads this side's log.
fn closed() -> TransportError {
    TransportError::ConnectionFailed("the circuit closed".into())
}

/// How a dial that was not admitted ended, as far as the dialer can tell where
/// ([`RelayedConnection::dial`]).
#[derive(Debug)]
pub enum DialEnded {
    /// No second message opened under the key the dialer holds for the door: nothing answered
    /// there, or another machine did. Nothing here is the word of the door that key names.
    Unanswered(TransportError),
    /// The second message opened under the key held, so the door is there, and what followed
    /// was its answer: [`TransportError::NotAdmitted`] where it asked and nothing was offered,
    /// the one reading of every other end where not.
    Answered(TransportError),
}

impl DialEnded {
    /// The error, wherever the dial ended.
    pub fn into_error(self) -> TransportError {
        match self {
            Self::Unanswered(e) | Self::Answered(e) => e,
        }
    }
}

/// One key a door answers under, and whom it admits there: a static, the Ed25519 key it is
/// the Montgomery form of, its own [`Admits`], and the number it was built with, which a
/// connection it admits names ([`RelayedConnection::answered_by`]). The number is the
/// builder's and means nothing here.
#[derive(Clone)]
pub struct DoorStanding {
    secret: StaticSecret,
    key: [u8; 32],
    admits: Arc<dyn Admits>,
    number: u64,
}

impl DoorStanding {
    /// A standing answering under the Montgomery form of `key`, admitting whom `admits` admits,
    /// built with the number 0.
    pub fn new(key: &SigningKey, admits: Arc<dyn Admits>) -> Self {
        Self::numbered(key, admits, 0)
    }

    /// [`Self::new`], built with `number`: a connection this standing admits names it.
    pub fn numbered(key: &SigningKey, admits: Arc<dyn Admits>, number: u64) -> Self {
        Self {
            secret: kotton_crypto::x25519::ed25519_priv_to_x25519(key),
            key: key.verifying_key().to_bytes(),
            admits,
            number,
        }
    }

    /// The Ed25519 key this standing answers under.
    pub fn key(&self) -> [u8; 32] {
        self.key
    }

    /// The number this standing was built with.
    pub fn number(&self) -> u64 {
        self.number
    }
}

/// Statics that belong to no standing, [`MAX_DOOR_KEYS`] of them, made from the system's
/// randomness: what a padded door ([`Door::padded`]) fills its trials with. Their private
/// halves are held by the pads and by the doors built with them, each of which holds copies
/// in its statics, and leave the process nowhere; so no first message is made under one but
/// by chance. They print nothing.
pub struct Pads(Vec<StaticSecret>);

impl Pads {
    /// [`MAX_DOOR_KEYS`] fresh pads.
    pub fn new() -> Self {
        Self((0..MAX_DOOR_KEYS).map(|_| StaticSecret::random_from_rng(rand::rngs::OsRng)).collect())
    }
}

impl Default for Pads {
    fn default() -> Self {
        Self::new()
    }
}

/// A door: a list of standings, none to [`MAX_DOOR_KEYS`]. Who is admitted is asked of the
/// standing whose static the first message opened under, and of no other.
pub struct Door {
    /// What the responder is handed: the standings' statics, in their order, and after them,
    /// at a padded door, pads up to [`MAX_DOOR_KEYS`].
    statics: Vec<StaticSecret>,
    standings: Vec<DoorStanding>,
}

impl Door {
    /// A door of `standings`, at most [`MAX_DOOR_KEYS`], no two of whose statics have one
    /// Montgomery form. A door of none reads the version byte and the first frame, or waits
    /// them out, and closes, having written nothing.
    pub fn new(standings: Vec<DoorStanding>) -> Result<Self, TransportError> {
        Self::checked(&standings)?;
        Ok(Self {
            statics: standings.iter().map(|s| s.secret.clone()).collect(),
            standings,
        })
    }

    /// [`Self::new`], handing the responder [`MAX_DOOR_KEYS`] statics whatever `standings`
    /// holds: theirs, then as many of `pads` as fill the rest. A first frame costs
    /// [`MAX_DOOR_KEYS`] trials at a padded door of one standing and of none alike; a first
    /// message that opens under a pad is refused as one that opens under no key is.
    pub fn padded(standings: Vec<DoorStanding>, pads: &Pads) -> Result<Self, TransportError> {
        Self::checked(&standings)?;
        let statics = standings
            .iter()
            .map(|s| s.secret.clone())
            .chain(pads.0.iter().take(MAX_DOOR_KEYS - standings.len()).cloned())
            .collect();
        Ok(Self { statics, standings })
    }

    /// Refused where `standings` holds more than [`MAX_DOOR_KEYS`], or two of one Montgomery
    /// form.
    fn checked(standings: &[DoorStanding]) -> Result<(), TransportError> {
        if standings.len() > MAX_DOOR_KEYS {
            return Err(TransportError::ConfigError(format!(
                "a door answers under none to {MAX_DOOR_KEYS} keys, not {}",
                standings.len()
            )));
        }
        let mut forms = std::collections::HashSet::with_capacity(standings.len());
        for standing in standings {
            if !forms.insert(x25519_dalek::PublicKey::from(&standing.secret).to_bytes()) {
                return Err(TransportError::ConfigError(
                    "a door answers under no two keys of one Montgomery form".into(),
                ));
            }
        }
        Ok(())
    }

    /// How many statics this door hands the responder: the trials a first frame costs here.
    pub fn trials(&self) -> usize {
        self.statics.len()
    }

    /// A door of one standing: under the Montgomery form of `key`, admitting whom `admits`
    /// admits.
    pub fn one(key: &SigningKey, admits: Arc<dyn Admits>) -> Self {
        let standing = DoorStanding::new(key, admits);
        Self {
            statics: vec![standing.secret.clone()],
            standings: vec![standing],
        }
    }

    /// The Ed25519 key of each standing, in the door's order.
    pub fn keys(&self) -> Vec<[u8; 32]> {
        self.standings.iter().map(DoorStanding::key).collect()
    }
}

/// What makes a recovery claim for one connection: answered by whoever holds the recovery
/// authority, which never hands it here. The door's side has [`Admits`]; this is the dialer's.
///
/// Called at most once per connection, with that connection's handshake: the claim it makes
/// answers that connection and no other ([`AwaitingAnswer::claim`]).
pub trait MakesClaim: Send + Sync {
    /// A claim for the connection `awaiting` is the handshake of; `None` where none is made.
    fn claim(&self, awaiting: &AwaitingAnswer) -> Option<RecoveryClaim>;
}

/// What a dialer offers a door that asks for its events: the key events it holds that the
/// door may not, or a recovery claim in their place. A door that admits the dialer's key asks
/// for neither.
#[derive(Clone, Default)]
pub struct CircuitOffer {
    /// The key log the dialer holds, oldest first; the latest events of it that one frame
    /// carries are what a door that asks is sent, and it reads those that follow its own tip.
    pub events: Vec<kotton_wire::kel::KelEvent>,
    /// What makes a recovery claim, for a device that holds nothing else.
    pub claim: Option<Arc<dyn MakesClaim>>,
}

impl std::fmt::Debug for CircuitOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircuitOffer")
            .field("events", &self.events.len())
            .field("claim", &self.claim.is_some())
            .finish()
    }
}

/// The places a reservation holds circuits in: [`MAX_OPENING`] before a first frame is whole,
/// and [`MAX_ADMITTING`] after it and before admission.
#[derive(Clone)]
pub struct Openings {
    opening: Arc<Semaphore>,
    admitting: Arc<Semaphore>,
    /// The opening places held by address, where one address holds only a share of them.
    by_address: Option<Counts<IpAddr>>,
    /// What is held once admitted, where that is bounded.
    pub(crate) admitted: Option<AdmittedPlaces>,
}

/// How many places each holder has now: an address, by [`counted_as`], or an admitted [`Peer`].
/// In memory alone, written and logged nowhere; one that holds none has no entry. Beside the
/// count is what the holder's places share, if anything.
type Counts<K, V = ()> = Arc<std::sync::Mutex<HashMap<K, (usize, V)>>>;

/// The turns one key's requests share.
#[derive(Clone)]
struct KeyTurns(Arc<Semaphore>);

impl Default for KeyTurns {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(MAX_KEY_AT_ONCE)))
    }
}

/// What an address is counted as: an IPv4 address as itself, in either form it arrives in, and
/// an IPv6 address as its /64, which is what one network is given.
fn counted_as(from: IpAddr) -> IpAddr {
    match from.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

/// One place in its holder's share, given back when dropped.
struct Share<K: Eq + Hash, V = ()> {
    of: Counts<K, V>,
    from: K,
    /// What the holder's places share.
    shared: V,
}

impl<K: Eq + Hash + Clone, V: Clone + Default> Share<K, V> {
    /// One more place for `from`, or `None` where it holds `most`.
    fn take(of: &Counts<K, V>, from: K, most: usize) -> Option<Self> {
        let mut held = of.lock().unwrap();
        let (places, shared) = held.entry(from.clone()).or_default();
        if *places >= most {
            return None;
        }
        *places += 1;
        Some(Self { of: Arc::clone(of), from, shared: shared.clone() })
    }
}

impl<K: Eq + Hash, V> Drop for Share<K, V> {
    fn drop(&mut self) {
        let mut held = self.of.lock().unwrap();
        if let Some((places, _)) = held.get_mut(&self.from) {
            *places -= 1;
            if *places == 0 {
                held.remove(&self.from);
            }
        }
    }
}

/// What a peer listener holds for the connections it has admitted: [`MAX_ADMITTED`] places,
/// how many each key has of them, and the turns of [`MAX_AT_ONCE`] requests, of which each key
/// holds a share.
#[derive(Clone)]
pub(crate) struct AdmittedPlaces {
    places: Arc<Semaphore>,
    by_peer: Counts<Peer, KeyTurns>,
    turns: Arc<Semaphore>,
}

/// One admitted connection's place, held as long as the connection is.
pub(crate) struct AdmittedPlace {
    _place: OwnedSemaphorePermit,
    share: Share<Peer, KeyTurns>,
    turns: Arc<Semaphore>,
}

impl AdmittedPlaces {
    /// A place for one more connection of `peer`, or `None` where every place is held or
    /// `peer` holds its [`MAX_KEY_ADMITTED`].
    pub(crate) fn admit(&self, peer: &Peer) -> Option<AdmittedPlace> {
        Some(AdmittedPlace {
            share: Share::take(&self.by_peer, peer.clone(), MAX_KEY_ADMITTED)?,
            _place: Arc::clone(&self.places).try_acquire_owned().ok()?,
            turns: Arc::clone(&self.turns),
        })
    }
}

impl AdmittedPlace {
    /// A turn for one request, once its key and then the listener has one free: a request that
    /// waits for its key's holds none of the listener's. Given back when dropped.
    async fn turn(&self) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), TransportError> {
        let own = Arc::clone(&self.share.shared.0).acquire_owned().await.map_err(|_| closed())?;
        Ok((own, Arc::clone(&self.turns).acquire_owned().await.map_err(|_| closed())?))
    }
}

impl Default for Openings {
    /// A reservation's places: [`MAX_OPENING`] and [`MAX_ADMITTING`].
    fn default() -> Self {
        Self::bounded(MAX_OPENING, MAX_ADMITTING)
    }
}

impl Openings {
    /// A QUIC peer listener's places: [`MAX_LISTENER_OPENING`] and [`MAX_LISTENER_ADMITTING`].
    pub fn for_listener() -> Self {
        Self::bounded(MAX_LISTENER_OPENING, MAX_LISTENER_ADMITTING)
    }

    fn bounded(opening: usize, admitting: usize) -> Self {
        Self {
            opening: Arc::new(Semaphore::new(opening)),
            admitting: Arc::new(Semaphore::new(admitting)),
            by_address: None,
            admitted: None,
        }
    }

    /// These places, of which one address holds at most [`MAX_ADDRESS_OPENING`] before a first
    /// frame is whole: for a listener whose socket shows the caller's own address, and not a
    /// carrier's.
    pub fn shared_by_address(self) -> Self {
        Self { by_address: Some(Counts::default()), ..self }
    }

    /// These places, bounding the connections once admitted too: [`MAX_ADMITTED`] at once, of
    /// which one key holds [`MAX_KEY_ADMITTED`]; [`MAX_AT_ONCE`] of their requests read and
    /// served at once, of which one key's are [`MAX_KEY_AT_ONCE`]; and [`REQUEST_FRAME_WAIT`]
    /// and [`REQUEST_WAIT`] for one to arrive. For the peer listener. Only a listener bounded so
    /// gives a request a [`Turn`], and a request whose answer waits by design needs one to give
    /// back: on any other connection it cannot be served.
    pub fn bounding_admitted(self) -> Self {
        let admitted = AdmittedPlaces {
            places: Arc::new(Semaphore::new(MAX_ADMITTED)),
            by_peer: Counts::default(),
            turns: Arc::new(Semaphore::new(MAX_AT_ONCE)),
        };
        Self { admitted: Some(admitted), ..self }
    }

    /// A place for one more circuit's opening, or `None` where every opening place is held.
    pub fn admit(&self) -> Option<Place> {
        let opening = Arc::clone(&self.opening).try_acquire_owned().ok()?;
        Some(Place {
            opening,
            admitting: Arc::clone(&self.admitting),
            share: None,
            admitted: self.admitted.clone(),
        })
    }

    /// [`Self::admit`] for a connection from `from`, an address QUIC has validated: `None` too
    /// where the places are shared by address and `from` holds its whole share.
    pub(crate) fn admit_from(&self, from: IpAddr) -> Option<Place> {
        let share = match &self.by_address {
            Some(held) => Some(Share::take(held, counted_as(from), MAX_ADDRESS_OPENING)?),
            None => None,
        };
        Some(Place { share, ..self.admit()? })
    }

    /// Whether an opening place is free now, and an admitted one where those are bounded,
    /// taking none: a connection is told nothing until both are
    /// ([`crate::transport::quic::connection::QuicDoorListener`]).
    pub fn has_room(&self) -> bool {
        self.opening.available_permits() > 0
            && self.admitted.as_ref().is_none_or(|held| held.places.available_permits() > 0)
    }

    /// [`Self::has_room`] for a connection from `from`: whether its address's share has a place
    /// free too, where the places are shared by address.
    pub(crate) fn has_room_for(&self, from: IpAddr) -> bool {
        let held = |by: &Counts<IpAddr>| by.lock().unwrap().get(&counted_as(from)).map_or(0, |(places, _)| *places);
        self.has_room() && self.by_address.as_ref().is_none_or(|by| held(by) < MAX_ADDRESS_OPENING)
    }
}

/// One circuit's place in a reservation's opening ([`Openings::admit`]). Its first frame
/// whole, it moves to an admitting place, if one is free.
pub struct Place {
    opening: OwnedSemaphorePermit,
    admitting: Arc<Semaphore>,
    /// Its part of its address's share, given back with the opening place.
    share: Option<Share<IpAddr>>,
    /// What it takes a place in once admitted, where that is bounded.
    admitted: Option<AdmittedPlaces>,
}

impl Place {
    /// Give up the opening place for an admitting one; `None` where [`MAX_ADMITTING`] are
    /// held, and the opening place is given up either way.
    pub(super) fn advance(self) -> Option<OwnedSemaphorePermit> {
        drop((self.opening, self.share));
        self.admitting.try_acquire_owned().ok()
    }
}

/// A request's turn at a peer listener ([`Openings::bounding_admitted`]), in the hands of what
/// serves the request: on no other connection is there one. Let go of, it changes nothing.
pub struct Turn(oneshot::Sender<()>);

impl Turn {
    /// Give the turn back before the answer is made, for an answer that waits on something other
    /// than this request's own work. It is not taken again: the answer is written without one,
    /// within the time any answer has. From here the far side owes nothing until it is answered,
    /// so a byte from it, or its close, ends the link, and what was serving the request is
    /// dropped. How many wait this way is for whoever gives their turn back to bound.
    pub fn give_back(self) {
        let _ = self.0.send(());
    }
}

/// A channel to a peer over a byte stream (a relay's circuit, or a QUIC stream), the
/// handshake done.
///
/// The stream and the channel are behind one mutex so `request` and `serve_one_request`
/// carry one message at a time. An answer is read by the request that asked for it and by no
/// other: a request that ends before its whole answer is read, by an error or by being
/// dropped, ends the link ([`Self::is_broken`]). Its stream is dropped then, which closes it,
/// and every later request is refused with [`TransportError::LinkEnded`], writing nothing;
/// whoever keeps the link dials again.
pub struct RelayedConnection<S> {
    inner: Mutex<Carried<S>>,
    peer: Peer,
    answered: [u8; 32],
    by: Option<u64>,
    broken: AtomicBool,
    /// Its place among a peer listener's admitted connections, given back when this is dropped.
    held: Option<AdmittedPlace>,
}

struct Carried<S> {
    /// `None` once the link has ended: the stream was dropped, which closed it.
    stream: Option<S>,
    channel: Channel,
}

/// A request in flight on a link: from just before its first byte is written until its whole
/// answer has been read and opened. Dropped before then, by an error or by the request being
/// dropped at any await point, it ends the link.
struct InFlight<'a, S> {
    carried: &'a mut Carried<S>,
    broken: &'a AtomicBool,
    answered: bool,
}

impl<S> Drop for InFlight<'_, S> {
    fn drop(&mut self) {
        if !self.answered {
            self.broken.store(true, Ordering::SeqCst);
            self.carried.stream = None;
        }
    }
}

impl<S> RelayedConnection<S> {
    /// Who the peer is: on the dialer's side the key it dialled; on the door's the key it
    /// admitted, or the standing of the recovery claim it admitted on, which names no key.
    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// The `did:key` of the peer's Ed25519 key, where the peer is a key; a claimant has none.
    pub fn peer_did(&self) -> Option<&str> {
        self.peer.did()
    }

    /// The Ed25519 key of the static that answered: on the door's side the key of the
    /// standing the first message opened under, on the dialer's the key it dialled.
    pub fn answered_under(&self) -> [u8; 32] {
        self.answered
    }

    /// On the door's side, the number of the standing the first message opened under, as it
    /// was built with ([`DoorStanding::numbered`]); on the dialer's, none.
    pub fn answered_by(&self) -> Option<u64> {
        self.by
    }

    /// Whether the link has ended because a request on it ended before its whole answer was
    /// read. An ended link refuses every request and reads as closed to whoever keeps it.
    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::SeqCst)
    }
}

fn did_of(key: &[u8; 32]) -> Result<String, TransportError> {
    DidKeyMethod::from_public_key_bytes(key)
        .map(|d| d.to_string())
        .map_err(|_| closed())
}

/// One frame's body, after its two-byte length; `None` where the stream ended before it.
pub(super) async fn read_body<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>, TransportError> {
    read_body_after(r, None).await
}

/// [`read_body`], where the frame's first byte may have been read already.
async fn read_body_after<R: AsyncRead + Unpin>(r: &mut R, first: Option<u8>) -> Result<Option<Vec<u8>>, TransportError> {
    let mut len = [first.unwrap_or(0), 0];
    match r.read_exact(&mut len[usize::from(first.is_some())..]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(io_err(e)),
    }
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.map_err(io_err)?;
    Ok(Some(body))
}

/// `step`, closed on past `wait` where it has one.
async fn within<T>(
    wait: Option<Duration>,
    step: impl std::future::Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    match wait {
        Some(wait) => tokio::time::timeout(wait, step).await.map_err(|_| closed())?,
        None => step.await,
    }
}

pub(super) async fn send<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> Result<(), TransportError> {
    w.write_all(frame).await.map_err(io_err)?;
    w.flush().await.map_err(io_err)
}

/// The door's next handshake frame, to a dialer. Any end of the stream before the frame is
/// whole, an I/O error among them, is the circuit closing: the one reading of a refusal,
/// whether the dialer's leg ends in a close or a reset.
pub(super) async fn from_door<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, TransportError> {
    read_body(r).await.ok().flatten().ok_or_else(closed)
}

/// A dialer's handshake frame to the door; a stream that has ended is the circuit closing,
/// as [`from_door`] reads one.
pub(super) async fn to_door<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> Result<(), TransportError> {
    send(w, frame).await.map_err(|_| closed())
}

/// The version byte and the first frame, read whole and nothing past them.
pub(super) async fn read_opening_bytes<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut head = [0u8; 3];
    r.read_exact(&mut head).await?;
    let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
    let mut opening = Vec::with_capacity(3 + len);
    opening.extend_from_slice(&head);
    opening.resize(3 + len, 0);
    r.read_exact(&mut opening[3..]).await?;
    Ok(opening)
}

impl<S> RelayedConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Dial the door whose key is `responder` over `stream` (the relay-bridged channel, or a
    /// QUIC stream), as `own`, offering `offer` if the door asks for events. Admitted within
    /// [`ADMIT_WAIT`], or not: [`Self::dial`] says where it ended, and this gives its error.
    pub async fn connect(
        stream: S,
        own: &SigningKey,
        responder: &[u8; 32],
        offer: &CircuitOffer,
    ) -> Result<Self, TransportError> {
        Self::dial(stream, own, responder, offer).await.map_err(DialEnded::into_error)
    }

    /// [`Self::connect`], saying whether the door the key names answered before the dial ended.
    ///
    /// A refusal, an expiry and any end of the stream during the handshake read as one, but
    /// for one: a dial that offered nothing, neither an event nor a claim, and was asked for its
    /// events ends in [`TransportError::NotAdmitted`]. It still answers the ask with the frame of
    /// kind 1 that holds no event, as every initiator does, and reads the close. A close with no
    /// ask before it, or after an offer was made, says nothing: it reads as the connection
    /// ending.
    ///
    /// Where it ended is read by one fact: whether the second message opened under the key
    /// held. Where none did, nothing that key names answered, and the dial is
    /// [`DialEnded::Unanswered`]: a caller may go on to another path. Once one has, any end
    /// that follows (an ask not satisfied, a close, the wait run out, the path lost) is
    /// [`DialEnded::Answered`]: the dial ends there and the circuit is not tried, since the
    /// same door would answer the same.
    pub async fn dial(
        stream: S,
        own: &SigningKey,
        responder: &[u8; 32],
        offer: &CircuitOffer,
    ) -> Result<Self, DialEnded> {
        let mut answered = false;
        let dialled = tokio::time::timeout(ADMIT_WAIT, Self::dial_in(stream, own, responder, offer, &mut answered))
            .await
            .unwrap_or_else(|_| Err(closed()));
        dialled.map_err(|e| if answered { DialEnded::Answered(e) } else { DialEnded::Unanswered(e) })
    }

    async fn dial_in(
        mut stream: S,
        own: &SigningKey,
        responder: &[u8; 32],
        offer: &CircuitOffer,
        answered: &mut bool,
    ) -> Result<Self, TransportError> {
        let own_static = kotton_crypto::x25519::ed25519_priv_to_x25519(own);
        let responder = kotton_crypto::ed25519::VerifyingKey::from_bytes(responder)
            .map_err(|e| TransportError::ConfigError(format!("the door's key: {e}")))?;
        let responder_static = kotton_crypto::x25519::ed25519_pub_to_x25519(&responder);
        let (initiator, opening) =
            Initiator::open(&own_static, &responder_static, None, None).map_err(|_| closed())?;
        to_door(&mut stream, &opening).await?;
        let second = from_door(&mut stream).await?;
        let (awaiting, third) = initiator.read_second(&second).map_err(|_| closed())?;
        // The second message opened under the key held: the door that key names is there.
        *answered = true;
        to_door(&mut stream, &third).await?;
        let claim = offer.claim.as_ref().and_then(|maker| maker.claim(&awaiting));
        let first = from_door(&mut stream).await?;
        let (mut channel, answer) = awaiting.read_first(&first).map_err(|_| closed())?;
        if answer == Answer::AskForEvents {
            let reply = match claim {
                Some(claim) => AskReply::Claim(claim),
                None => {
                    // Each event's JSON: the log in today's form, which no event's fixed bytes
                    // carry. The log that names devices has its fixed form
                    // (`kotton_wire::kel::DeviceKelEvent`), and this site carries it once a
                    // connection carries that log; until then nothing durable is written as this
                    // JSON, which crosses sealed inside the channel.
                    let events: Vec<Vec<u8>> = offer
                        .events
                        .iter()
                        .map(serde_json::to_vec)
                        .collect::<Result<_, _>>()
                        .map_err(|e| TransportError::ConfigError(format!("an offered event: {e}")))?;
                    AskReply::latest_of(&events)
                }
            };
            let offered_nothing = matches!(&reply, AskReply::Events(events) if events.is_empty());
            let body = reply.encode().map_err(|_| closed())?;
            to_door(&mut stream, &channel.seal(&body).map_err(|_| closed())?).await?;
            let admitted = match from_door(&mut stream).await {
                Ok(admitted) => channel.read_admitted(&admitted).map_err(|_| closed()),
                Err(e) => Err(e),
            };
            // Asked, and nothing offered: the ask was the door's answer, sealed under its key,
            // that this key is not admitted there as things stand.
            admitted.map_err(|e| if offered_nothing { TransportError::NotAdmitted } else { e })?;
        }
        Ok(Self {
            inner: Mutex::new(Carried { stream: Some(stream), channel }),
            broken: AtomicBool::new(false),
            peer: Peer::Key(DidKeyMethod::from_public_key(&responder).to_string()),
            answered: *responder.as_bytes(),
            by: None,
            held: None,
        })
    }

    /// Answer a circuit on `stream` at `door`. `place` is the place [`Openings`] gave this
    /// circuit, held until its first frame is whole or the wait runs out; then an admitting
    /// place is held until it is admitted or refused. The whole has [`ADMIT_WAIT`]. Every
    /// refusal, and every expiry, is the stream dropped, having written nothing past what the
    /// handshake writes to anyone who holds the door's key, and reads the same.
    pub async fn accept(stream: S, door: &Door, place: Place) -> Result<Self, TransportError> {
        let now = tokio::time::Instant::now();
        Self::accept_by(stream, door, place, now + FIRST_FRAME_WAIT, now + ADMIT_WAIT).await
    }

    /// [`Self::accept`], with the first frame to be whole by `first_by` and the whole admitted
    /// by `admitted_by`: for a carrier whose waits began before its stream did, as a QUIC
    /// listener's begin when it is handed the connection, before TLS completes.
    pub(crate) async fn accept_by(
        stream: S,
        door: &Door,
        place: Place,
        first_by: tokio::time::Instant,
        admitted_by: tokio::time::Instant,
    ) -> Result<Self, TransportError> {
        tokio::time::timeout_at(admitted_by, Self::admit(stream, door, place, first_by))
            .await
            .map_err(|_| closed())?
    }

    async fn admit(
        mut stream: S,
        door: &Door,
        place: Place,
        first_by: tokio::time::Instant,
    ) -> Result<Self, TransportError> {
        let bytes = tokio::time::timeout_at(first_by, read_opening_bytes(&mut stream))
            .await
            .map_err(|_| closed())?
            .map_err(|_| closed())?;
        let admitted = place.admitted.clone();
        // One past the bounds on what is admitted is closed on here, as a refusal is.
        let held_for = |peer: &Peer| admitted.map(|places| places.admit(peer).ok_or_else(closed)).transpose();
        // Held until this returns: admitted, refused or expired.
        let _admitting = place.advance().ok_or_else(closed)?;
        let Opening::Complete { version, first, .. } = read_opening(&bytes) else {
            return Err(closed());
        };
        let (responder, second) =
            Responder::answer_opening(&door.statics, version, first).map_err(|_| closed())?;
        // Who is admitted is asked of the standing the first message opened under alone. A
        // pad is no standing: a message that opened under one is closed on, written nothing.
        let standing = door.standings.get(responder.key_index()).ok_or_else(closed)?;
        let admits = &standing.admits;
        send(&mut stream, &second).await?;
        let third = read_body(&mut stream).await?.ok_or_else(closed)?;
        let admitting = responder.read_third(&third).map_err(|_| closed())?;
        let initiator = admitting.initiator().to_bytes();

        let (peer, held, channel) = match admits.by_key(&initiator) {
            Some(key) => {
                let peer = Peer::Key(did_of(&key)?);
                let held = held_for(&peer)?;
                let (first, channel) = admitting
                    .answer(Answer::Admitted { latest: None })
                    .map_err(|_| closed())?;
                send(&mut stream, &first).await?;
                (peer, held, channel.map_err(|_| closed())?)
            }
            None => {
                let (ask, asked) = admitting.ask().map_err(|_| closed())?;
                send(&mut stream, &ask).await?;
                let mut asked = asked.map_err(|_| closed())?;
                let body = read_body(&mut stream).await?.ok_or_else(closed)?;
                let peer = match asked.read_reply(&body).map_err(|_| closed())? {
                    AskReply::Events(events) => admits
                        .by_events(&initiator, &events)
                        .map(|key| did_of(&key).map(Peer::Key))
                        .transpose()?,
                    AskReply::Claim(claim) => {
                        // The tag first: one who does not hold the key it names learns nothing
                        // from how long the door took to look it up.
                        let tagged = kotton_crypto::ed25519::VerifyingKey::from_bytes(claim.key())
                            .ok()
                            .map(|authority| kotton_crypto::x25519::ed25519_pub_to_x25519(&authority))
                            .and_then(|authority| asked.expected_claim_tag(&authority, claim.key()))
                            .is_some_and(|expected| claim.tag_matches(&expected));
                        if tagged {
                            admits.by_claim(claim.key()).map(|aid| Peer::Claim { aid })
                        } else {
                            None
                        }
                    }
                }
                .ok_or_else(closed)?;
                let held = held_for(&peer)?;
                let (admitted, channel) = asked.admit(None).map_err(|_| closed())?;
                send(&mut stream, &admitted).await?;
                (peer, held, channel)
            }
        };
        Ok(Self {
            inner: Mutex::new(Carried { stream: Some(stream), channel }),
            broken: AtomicBool::new(false),
            peer,
            answered: standing.key,
            by: Some(standing.number),
            held,
        })
    }

    /// Send one request and read its answer (the dialer's side).
    ///
    /// The answer returned is this request's and no other's. A request that ends before its
    /// whole answer is read, by an error or by its future being dropped once it holds the
    /// link, ends the link: it is reported to its caller as failed, and whether it took effect
    /// at the peer is not known. A request that is dropped while it waits for the link leaves
    /// the link as it was. A request on an ended link is refused with
    /// [`TransportError::LinkEnded`], and nothing is written. A request too large to send is
    /// refused before it holds the link: nothing is written, and the link stands.
    pub async fn request(&self, req: &[u8]) -> Result<Vec<u8>, TransportError> {
        let parts = parts_of(req)?;
        let mut carried = self.inner.lock().await;
        if self.is_broken() || carried.stream.is_none() {
            return Err(TransportError::LinkEnded);
        }
        let mut in_flight = InFlight {
            carried: &mut carried,
            broken: &self.broken,
            answered: false,
        };
        in_flight.carried.send_parts(parts, None).await?;
        let answer = in_flight
            .carried
            .read_message(None, None)
            .await?
            .ok_or_else(|| TransportError::ConnectionFailed("peer closed mid-response".into()))?;
        in_flight.answered = true;
        Ok(answer)
    }

    /// Read one request, invoke `handler`, and send its answer. Returns `Ok(false)` when the
    /// peer closed the channel cleanly.
    pub async fn serve_one_request<F, Fut>(&self, handler: F) -> Result<bool, TransportError>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Vec<u8>>,
    {
        self.serve_one_request_or_end(|req| {
            let answering = handler(req);
            async move { Some(answering.await) }
        })
        .await
    }

    /// [`serve_one_request`](Self::serve_one_request), where `handler` may answer nothing: then
    /// nothing is written, the link ends as one whose request ended before its answer does
    /// ([`is_broken`](Self::is_broken); its stream is let go), and `Ok(false)` is returned, as
    /// where the peer closed. A request read is always handed to `handler` whole first.
    ///
    /// On a connection that holds a place at a peer listener ([`Openings::bounding_admitted`]),
    /// a request takes one of [`MAX_AT_ONCE`] turns, of which its key holds at most
    /// [`MAX_KEY_AT_ONCE`], once its first byte is read and before any more of it is, and keeps
    /// it until its answer is written, this future is dropped, or what serves it gives it back
    /// ([`serve_one_request_in_turn`](Self::serve_one_request_in_turn)). From
    /// its turn, one that does not arrive within [`REQUEST_FRAME_WAIT`] a frame and
    /// [`REQUEST_WAIT`] in all ends the link, as does an answer not written within them.
    pub async fn serve_one_request_or_end<F, Fut>(&self, handler: F) -> Result<bool, TransportError>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        self.serve_one_request_in_turn(|req, _| handler(req)).await
    }

    /// [`serve_one_request_or_end`](Self::serve_one_request_or_end), where `handler` is handed
    /// the request's [`Turn`] too, if it took one, and may give it back while it waits.
    pub async fn serve_one_request_in_turn<F, Fut>(&self, handler: F) -> Result<bool, TransportError>
    where
        F: FnOnce(Vec<u8>, Option<Turn>) -> Fut,
        Fut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        let mut carried = self.inner.lock().await;
        if carried.stream.is_none() {
            return Ok(false);
        }
        // A request waits its turn having been read no further than its first byte.
        let (mut first, mut turn, mut each, mut whole) = (None, None, None, None);
        if let Some(held) = &self.held {
            let mut byte = [0u8];
            if carried.stream()?.read(&mut byte).await.map_err(io_err)? == 0 {
                return Ok(false);
            }
            turn = Some(held.turn().await?);
            (first, each, whole) = (Some(byte[0]), Some(REQUEST_FRAME_WAIT), Some(REQUEST_WAIT));
        }
        let read = within(whole, carried.read_message(first, each)).await;
        let Some(req) = read.inspect_err(|_| self.end(&mut carried))? else {
            return Ok(false);
        };
        let (give_back, given_back) = oneshot::channel();
        let answering = handler(req, turn.is_some().then_some(Turn(give_back)));
        let ended = async {
            if given_back.await.is_err() {
                std::future::pending::<()>().await;
            }
            drop(turn.take());
            if let Some(stream) = carried.stream.as_mut() {
                let _ = stream.read(&mut [0u8]).await;
            }
        };
        let answer = tokio::select! {
            biased;
            answer = answering => answer,
            () = ended => None,
        };
        let Some(resp) = answer else {
            self.end(&mut carried);
            return Ok(false);
        };
        let parts = parts_of(&resp)?;
        let sent = within(whole, carried.send_parts(parts, each)).await;
        sent.inspect_err(|_| self.end(&mut carried))?;
        drop(turn);
        Ok(true)
    }

    /// End the link: its stream is let go, which closes it.
    fn end(&self, carried: &mut Carried<S>) {
        self.broken.store(true, Ordering::SeqCst);
        carried.stream = None;
    }
}

/// `message` cut as the channel carries it ([`split_message`]); refused where it is too large
/// to send.
fn parts_of(message: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    split_message(message)
        .map_err(|_| TransportError::ConfigError(format!("message too large: {} bytes", message.len())))
}

impl<S> Carried<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// The stream, while the link has not ended.
    fn stream(&mut self) -> Result<&mut S, TransportError> {
        self.stream.as_mut().ok_or(TransportError::LinkEnded)
    }

    /// Send one message, cut by [`parts_of`], each of its frames taking `each` at most.
    async fn send_parts(&mut self, plaintexts: Vec<Vec<u8>>, each: Option<Duration>) -> Result<(), TransportError> {
        for plaintext in plaintexts {
            let frame = self.channel.seal(&plaintext).map_err(|_| closed())?;
            let stream = self.stream()?;
            within(each, async { stream.write_all(&frame).await.map_err(io_err) }).await?;
        }
        let stream = self.stream()?;
        within(each, async { stream.flush().await.map_err(io_err) }).await
    }

    /// One whole message, or `None` where the peer closed before it began: its first byte may
    /// have been read already, and each of its frames has `each` to arrive.
    async fn read_message(
        &mut self,
        mut first: Option<u8>,
        each: Option<Duration>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let mut reader = MessageReader::new();
        let mut begun = false;
        loop {
            let Some(body) = within(each, read_body_after(self.stream()?, first.take())).await? else {
                return if begun {
                    Err(TransportError::ConnectionFailed("peer closed mid-message".into()))
                } else {
                    Ok(None)
                };
            };
            begun = true;
            let plaintext = self.channel.open(&body).map_err(|_| closed())?;
            if let Some(message) = reader.push(&plaintext).map_err(|_| closed())? {
                return Ok(Some(message));
            }
        }
    }
}

fn io_err(e: std::io::Error) -> TransportError {
    TransportError::ConnectionFailed(e.to_string())
}

// ---------------------------------------------------------------------------
// WebSocket ↔ byte-stream adapter
// ---------------------------------------------------------------------------

/// The most bytes one message this stream sends carries: one channel frame, its two-byte
/// length and the most a frame's body can be. A relay bounds what its route reads of a caller
/// it has not admitted to the channel's frames, so no message to it is longer; a longer write
/// is sent as several messages.
pub const MAX_MESSAGE: usize = 2 + kotton_wire::handshake::MAX_FRAME_LEN;

/// Presents a binary WebSocket as an `AsyncRead + AsyncWrite` byte stream, so the
/// handshake and its channel run over the relay-bridged WebSocket.
///
/// Each write is sent as one binary WebSocket frame of at most [`MAX_MESSAGE`] bytes; reads drain inbound binary
/// frames in order (buffering any bytes a single `poll_read` cannot take). The
/// handshake frames its own bytes on top, so frame boundaries do not matter.
/// Non-binary control frames (ping/pong/text) are ignored; a close frame or stream
/// end is surfaced as EOF.
pub struct WsByteStream<S> {
    inner: S,
    /// Bytes from the last inbound frame not yet handed to a `poll_read`.
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl<S> WsByteStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Drain buffered bytes from a previous frame first.
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            // Otherwise pull the next inbound frame.
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if data.is_empty() {
                        continue; // empty frame carries no bytes
                    }
                    this.read_buf = data;
                    this.read_pos = 0;
                    // loop to drain into buf
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(())); // EOF: zero bytes read
                }
                Poll::Ready(Some(Ok(_))) => continue, // ignore ping/pong/text
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e)))
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }
        let data = &data[..data.len().min(MAX_MESSAGE)];
        match Pin::new(&mut this.inner).start_send(Message::Binary(data.to_vec())) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.get_mut().inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.get_mut().inner).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

// ---------------------------------------------------------------------------
// Relay client (node ↔ relay circuit endpoints)
// ---------------------------------------------------------------------------

/// The relay-bridged WebSocket type returned by `connect_async`.
pub(super) type RelayWs = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// The relay-bridged byte stream itself, before anything runs over it.
pub type RelayedByteStream = WsByteStream<RelayWs>;

/// Outbound relayed connection (dialer side): the handshake's channel over the bridge.
pub type RelayedDial = RelayedConnection<RelayedByteStream>;
/// Inbound relayed connection (reserved side): the handshake's channel over the bridge.
pub type RelayedInbound = RelayedConnection<RelayedByteStream>;

/// `ws://` / `wss://` base for a relay's HTTP URL. The scheme is read in any case, as a URL's
/// scheme is: two spellings of one address are one relay.
pub fn ws_base_of(relay_url: &str) -> String {
    let url = relay_url.trim();
    let scheme = |s: &str| url.get(..s.len()).filter(|p| p.eq_ignore_ascii_case(s)).map(|_| &url[s.len()..]);
    let based = match (scheme("https://"), scheme("http://")) {
        (Some(rest), _) => format!("wss://{rest}"),
        (None, Some(rest)) => format!("ws://{rest}"),
        (None, None) => url.to_string(),
    };
    based.trim_end_matches('/').to_string()
}

/// A reservation held under a one-time handle, for a ceremony rather than a
/// peer: the bridged bytes come back **raw**, with no handshake, because the party
/// on the other end is a stranger whose key the ceremony exists to learn
/// (RFC-0022). What authenticates the stream is what runs over it — a PAKE
/// keyed by the spoken code — and the handle itself is derived from that code,
/// so the relay learns a label that names nobody and is never used twice.
///
/// Made in the relay's channel ([`relay_channel::stand`]) as a ceremony's door for strangers,
/// with one place: the relay admits one open to it, with a tag or without, and the door ends.
/// So a joiner who holds no key of a relay whose rule is narrowed opens it, and the holder is
/// still one the rule let stand.
pub struct RendezvousReservation {
    ws_base: String,
    standing: Standing<RelayedByteStream>,
}

/// Stand at `relay_url` under the handle `signing_key` proves, at a ceremony's door for
/// strangers, presenting `admission`, the key this device stands with there, where it holds one.
/// Exists from the moment this returns. `held` is the relay's key (Ed25519) where the device
/// holds one, as it does for any relay a code names: the channel closes on any other before the
/// stand is asked ([`TransportError::AnotherKey`]), so a machine at the address that completes
/// no channel under that key reads no stand. Where it holds none, the relay held by its address
/// alone, the channel takes the key it delivers and keeps nothing. Either way the coming is held
/// to the key the standing channel delivered.
pub async fn rendezvous_reserve(
    relay_url: &str,
    held: Option<&[u8; 32]>,
    signing_key: &SigningKey,
    admission: Option<&AdmissionKey>,
) -> Result<RendezvousReservation, TransportError> {
    let held = held.map(relay_channel::held_key).transpose()?;
    let ws_base = ws_base_of(relay_url);
    let standing = relay_channel::stand(
        &ws_base,
        held.as_ref(),
        signing_key,
        admission,
        1,
        kotton_wire::relay::Strangers::Ceremony,
    )
    .await?;
    Ok(RendezvousReservation { ws_base, standing })
}

impl RendezvousReservation {
    /// Wait for the first circuit to this handle, come to it in a channel of its own, and
    /// hand over the raw bridged stream. The reservation is consumed: a ceremony handle admits
    /// exactly one party.
    pub async fn accept_one(mut self) -> Result<RelayedByteStream, TransportError> {
        match self.standing.next().await? {
            Some(value) => relay_channel::come(&self.ws_base, self.standing.relay_key(), value).await,
            None => Err(TransportError::ConnectionFailed(
                "relay closed the reservation before anyone arrived".into(),
            )),
        }
    }
}

/// Open a raw circuit to the handle `target` (a `did:key`) at `relay_url`, in the relay's
/// channel, as the one-time key `signing_key` (the dialer is a stranger too). `held` is the
/// relay's key (Ed25519) where the dialer holds one: the channel closes on any other before
/// anything is sent, and the open is sealed to the key held. Where it holds none, which is a
/// joiner at first contact, the channel takes the key it delivers and the open is sealed to
/// that.
///
/// The open carries no tag: a ceremony's door is a door for strangers, which the relay opens to
/// an open with no tag whatever its rule ([`rendezvous_reserve`]), so the dialer presents no key
/// of the relay's. At a relay whose rule is narrowed, an open with no tag to a label where no
/// door for strangers stands is answered not admitted, the answer it gives where no door stands
/// at all; so here not admitted says that no ceremony's door stands under that label yet, and is
/// no refusal of anything the dialer presented.
pub async fn rendezvous_dial(
    relay_url: &str,
    held: Option<&[u8; 32]>,
    signing_key: &SigningKey,
    target: &str,
) -> Result<RelayedByteStream, TransportError> {
    let held = held.map(relay_channel::held_key).transpose()?;
    relay_channel::open_door(&ws_base_of(relay_url), held.as_ref(), &label_of(target)?, signing_key, None)
        .await
        .map_err(|e| match e {
            // Still the variant of not admitted, said as what it means for an open with no tag.
            // It is read as a refusal for a stand only; a joiner waits it out as a door not yet
            // standing.
            TransportError::AuthenticationFailed(_) => TransportError::AuthenticationFailed(
                "no ceremony's door stands under that label at the relay yet".into(),
            ),
            other => other,
        })
}

/// The label a `did:key` names: its Ed25519 key.
fn label_of(did: &str) -> Result<[u8; 32], TransportError> {
    let did = kotton_wire::did::Did::parse(did)
        .map_err(|e| TransportError::ConfigError(format!("the door's label: {e}")))?;
    DidKeyMethod::to_public_key(&did)
        .map(|k| *k.as_bytes())
        .map_err(|e| TransportError::ConfigError(format!("the door's label: {e}")))
}

/// Client for the relay's circuits — the node's side of the relayed fallback (relay side in
/// `infra/relay`), under one label: the handle it stands or dials as. A reservation and a dial
/// are each made in the relay's channel ([`relay_channel`]); a dial is an open, sealed to the
/// relay of its channel.
///
/// The label is how the relay routes and nothing more. Who answers inside a circuit is the
/// handshake's: the key a dial names ([`Self::dial`]) and the [`Door`] a reservation
/// answers at ([`Reservation::serve`]).
pub struct RelayClient {
    /// WebSocket base URL (`ws://` / `wss://`) derived from the relay URL.
    ws_base: String,
    /// Proves the label to the relay.
    signing_key: SigningKey,
    /// The relay's admission key this device holds, if any
    /// ([`Self::with_admission`]).
    admission: Option<AdmissionKey>,
    /// The relay's key this device holds, Ed25519, if any ([`Self::holding`]).
    relay: Option<[u8; 32]>,
}

impl RelayClient {
    pub fn new(relay_url: &str, signing_key: SigningKey) -> Self {
        Self {
            ws_base: ws_base_of(relay_url),
            signing_key,
            admission: None,
            relay: None,
        }
    }

    /// Present a tag under `key` at every reservation and circuit this client
    /// makes.
    pub fn with_admission(mut self, key: Option<AdmissionKey>) -> Self {
        self.admission = key;
        self
    }

    /// Hold `relay`, the relay's key as its line or a note gives it: a channel that delivers
    /// another is closed. With none, a channel takes the key it delivers.
    pub fn holding(mut self, relay: Option<[u8; 32]>) -> Self {
        self.relay = relay;
        self
    }

    /// Dial through the relay: open a circuit to `target_did` in the relay's channel, and run the
    /// handshake over it as `own`, to the door whose key is `responder`, offering `offer` if it
    /// asks. A dial that ended short of the circuit is [`DialEnded::Unanswered`]: what the relay
    /// says is never that door's word.
    pub async fn dial(
        &self,
        target_did: &str,
        own: &SigningKey,
        responder: &[u8; 32],
        offer: &CircuitOffer,
    ) -> Result<RelayedDial, DialEnded> {
        let opened = async {
            let held = self.relay.as_ref().map(relay_channel::held_key).transpose()?;
            let label = label_of(target_did)?;
            relay_channel::open_door(&self.ws_base, held.as_ref(), &label, &self.signing_key, self.admission.as_ref()).await
        };
        RelayedConnection::dial(opened.await.map_err(DialEnded::Unanswered)?, own, responder, offer).await
    }

    /// Stand at the relay, in its channel. The reservation exists from the moment this
    /// returns — the relay sends this holder a value for each open to its label until
    /// [`Reservation::serve`] ends — which is what lets a holder say *held* as a fact rather
    /// than *attempted*. A stand not held says where it ended: short of a channel completed
    /// under the relay's key, within [`relay_channel::PROVE_WAIT`], or inside one, where what was
    /// read is the relay's answer ([`relay_channel::NotStood`]). Where the key held is no key, it
    /// dials nothing ([`relay_channel::NotStood::NoKey`]).
    pub async fn reserve(&self) -> Result<Reservation, relay_channel::NotStood> {
        let held = self
            .relay
            .as_ref()
            .map(relay_channel::held_key)
            .transpose()
            .map_err(relay_channel::NotStood::NoKey)?;
        let standing = relay_channel::stand_at_address(
            &self.ws_base,
            held.as_ref(),
            &self.signing_key,
            self.admission.as_ref(),
            relay_channel::PLACES,
            kotton_wire::relay::Strangers::No,
        )
        .await?;
        Ok(Reservation { ws_base: self.ws_base.clone(), standing })
    }

    /// Hold a reservation on the relay and answer inbound circuits at `door`, sending each
    /// admitted connection to `out`. Runs until the reservation drops or `out` is closed.
    /// [`reserve`](Self::reserve) then [`Reservation::serve`].
    pub async fn run_reservation(
        &self,
        door: Door,
        out: mpsc::Sender<RelayedInbound>,
    ) -> Result<(), TransportError> {
        self.reserve().await?.serve(Arc::new(door), out).await
    }
}

/// A reservation held on the relay: the channel the circuits' values arrive on, and the
/// relay's address each circuit is come to at.
pub struct Reservation {
    ws_base: String,
    standing: Standing<RelayedByteStream>,
}

impl Reservation {
    /// Answer inbound circuits at `door` for as long as the reservation holds, sending each
    /// admitted connection to `out`. Returns when the relay ends the channel or `out` is
    /// closed.
    ///
    /// Each circuit is come to on its own task, so one that sends nothing holds no other
    /// up. Its places and waits are the module's *Every stage at a door has a bound*: a
    /// circuit past [`MAX_OPENING`] is not come to. A refused or expired circuit is
    /// dropped without a line: what it sent is nobody's record. The circuits' tasks are the
    /// reservation's: they end when this returns or is dropped, so nothing holding `door`
    /// outlives the reservation.
    pub async fn serve(self, door: Arc<Door>, out: mpsc::Sender<RelayedInbound>) -> Result<(), TransportError> {
        let ws_base = self.ws_base.clone();
        let relay = *self.standing.relay_key();
        answer_circuits(self.standing, door, out, move |value| {
            let ws_base = ws_base.clone();
            async move { relay_channel::come(&ws_base, &relay, value).await }
        })
        .await
    }
}

/// Answer each circuit `standing` is sent a value for, at `door`, coming to it by `come`, on a
/// task this holds: every one of them ends when this returns or is dropped.
async fn answer_circuits<S, T, C, CF>(
    mut standing: relay_channel::Standing<S>,
    door: Arc<Door>,
    out: mpsc::Sender<RelayedConnection<T>>,
    come: C,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Fn([u8; 32]) -> CF,
    CF: std::future::Future<Output = Result<T, TransportError>> + Send + 'static,
{
    let openings = Openings::default();
    let mut circuits = tokio::task::JoinSet::new();
    while let Some(value) = standing.next().await? {
        while circuits.try_join_next().is_some() {}
        if out.is_closed() {
            break; // consumer gone
        }
        let Some(place) = openings.admit() else {
            continue;
        };
        circuits.spawn(answer_circuit(come(value), Arc::clone(&door), place, out.clone()));
    }
    Ok(())
}

/// Come to one circuit in a channel of its own, within [`DIAL_BACK_WAIT`], holding `place`
/// while it does; answer it at `door`, and send it to `out` if admitted.
async fn answer_circuit<T>(
    come: impl std::future::Future<Output = Result<T, TransportError>>,
    door: Arc<Door>,
    place: Place,
    out: mpsc::Sender<RelayedConnection<T>>,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    let stream = match tokio::time::timeout(DIAL_BACK_WAIT, come).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            warn!(error = %e, "coming to a relay's circuit failed");
            return;
        }
        // Expired: let go of the place, as every expiry does, without a line.
        Err(_) => return,
    };
    if let Ok(conn) = RelayedConnection::accept(stream, &door, place).await {
        let _ = out.send(conn).await;
    }
}

/// Open a WebSocket to `url`, the relay's channel's route. No header is sent, and nothing at
/// the upgrade is a relay's word: what a device believes of a relay is what its channel proves,
/// and its one refusal, not admitted, is given inside that channel
/// ([`TransportError::AuthenticationFailed`]). Every failure to reach the channel, an upgrade
/// answered with any status included, is [`TransportError::ConnectionFailed`].
pub(super) async fn connect_ws(url: &str) -> Result<RelayWs, TransportError> {
    let req = url
        .into_client_request()
        .map_err(|e| TransportError::ConfigError(e.to_string()))?;
    let (ws, _) = connect_async(req)
        .await
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    //! In-process, over `tokio::io::duplex` and a real WebSocket pair (no relay): a door
    //! admits the key it holds and exchanges requests, closes on a key it does not, admits a
    //! recovery claim by its tag, and holds its bounds.

    use super::*;
    use crate::provider::transport::admits::HeldKeys;
    use crate::provider::transport::admits::{Admission, Admitted};
    use std::collections::HashSet;
    use std::sync::RwLock;
    use kotton_crypto::ed25519::VerifyingKey;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    /// An upgrade a machine at the relay's address answers with a status, 403 among them, is a
    /// failure to reach the relay's channel and not the relay's refusal, which is given only
    /// inside its channel.
    #[tokio::test]
    async fn an_upgrade_answered_with_a_status_is_no_refusal() {
        for status in ["403 Forbidden", "404 Not Found", "401 Unauthorized"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes()).await;
            });
            let got = connect_ws(&format!("ws://{addr}/relay")).await.map(drop);
            assert!(
                matches!(got, Err(TransportError::ConnectionFailed(_))),
                "{status} read as {got:?}"
            );
        }
    }

    fn pub_of(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    fn door_admitting(own: &SigningKey, admitted: &[[u8; 32]], admission: Admission) -> Door {
        let held = HeldKeys::new(
            Arc::new(RwLock::new(
                admitted.iter().map(|k| VerifyingKey::from_bytes(k).unwrap()).collect::<HashSet<_>>(),
            )),
            admission,
        );
        Door::one(own, Arc::new(held))
    }

    fn place() -> Place {
        Openings::default().admit().unwrap()
    }

    /// The device side's claim-maker, as `recover` answers it: the authority is held here and
    /// makes one claim for the connection it is asked about.
    struct Authority(SigningKey);

    impl MakesClaim for Authority {
        fn claim(&self, awaiting: &AwaitingAnswer) -> Option<RecoveryClaim> {
            awaiting.claim(
                &kotton_crypto::x25519::ed25519_priv_to_x25519(&self.0),
                self.0.verifying_key().to_bytes(),
            )
        }
    }

    fn claiming(authority: SigningKey) -> CircuitOffer {
        CircuitOffer {
            events: Vec::new(),
            claim: Some(Arc::new(Authority(authority))),
        }
    }

    /// A valid opening to `door_key` from `dialer_key`, sent on `io`; then the door's second
    /// message is read and nothing more is sent.
    async fn open_and_stall(io: &mut tokio::io::DuplexStream, door_key: &SigningKey, dialer_key: &SigningKey) {
        let (_, opening) = Initiator::open(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(dialer_key),
            &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(door_key)),
            None,
            None,
        )
        .unwrap();
        io.write_all(&opening).await.unwrap();
        read_body(io).await.unwrap().expect("the door's second message");
    }

    async fn echo<S: AsyncRead + AsyncWrite + Unpin + Send>(conn: &RelayedConnection<S>) -> bool {
        conn.serve_one_request(|req| async move {
            let mut resp = b"echo:".to_vec();
            resp.extend_from_slice(&req);
            resp
        })
        .await
        .expect("serve")
    }

    #[tokio::test]
    async fn an_admitted_key_completes_the_handshake_and_exchanges_requests() {
        let (door_key, dialer_key) = (key(1), key(2));
        let (s_io, c_io) = tokio::io::duplex(64 * 1024);
        let door = door_admitting(&door_key, &[pub_of(&dialer_key)], Admission::default());
        let dialer_did = did_of(&pub_of(&dialer_key)).unwrap();
        let server = tokio::spawn(async move {
            let conn = RelayedConnection::accept(s_io, &door, place())
                .await
                .expect("the door admits the key it holds");
            assert_eq!(conn.peer(), &Peer::Key(dialer_did));
            assert!(echo(&conn).await);
            // A request longer than one frame crosses as one message.
            assert!(echo(&conn).await);
        });

        let conn = RelayedConnection::connect(
            c_io,
            &dialer_key,
            &pub_of(&door_key),
            &CircuitOffer::default(),
        )
        .await
        .expect("the dial completes");
        assert_eq!(conn.peer_did(), Some(did_of(&pub_of(&door_key)).unwrap().as_str()));
        assert_eq!(conn.request(b"ping").await.unwrap(), b"echo:ping");
        let long = vec![0x5a; 200_000];
        let resp = conn.request(&long).await.unwrap();
        assert_eq!(&resp[..5], b"echo:");
        assert_eq!(&resp[5..], &long[..]);
        server.await.unwrap();
    }

    /// **A handler that answers nothing writes nothing and ends the link**, on a relayed
    /// channel: a request answered is served as by `serve_one_request`; the next, read whole
    /// and handed to a handler that answers nothing, has nothing written for it, the door's side
    /// answers `Ok(false)` with its link ended, and the dialer reads no answer.
    #[tokio::test]
    async fn a_handler_that_answers_nothing_writes_nothing_and_ends_the_link() {
        let (door_io, dial_io) = tokio::io::duplex(64 * 1024);
        let (door, conn) = joined(door_io, dial_io).await;
        let server = tokio::spawn(async move {
            let answered = door
                .serve_one_request_or_end(|req| async move { Some([b"answer to ".as_slice(), &req].concat()) })
                .await
                .expect("served");
            assert!(answered, "a handler that answers is served as by serve_one_request");
            assert!(!door.is_broken(), "the link stands after an answer");
            let handed = Arc::new(std::sync::Mutex::new(None));
            let seen = Arc::clone(&handed);
            let ended = door
                .serve_one_request_or_end(|req| async move {
                    *seen.lock().unwrap() = Some(req);
                    None
                })
                .await
                .expect("ended, not failed");
            assert!(!ended, "a handler that answers nothing ends the link");
            assert!(door.is_broken(), "the link is ended");
            assert_eq!(handed.lock().unwrap().as_deref(), Some(b"second".as_slice()), "the request was read whole");
            assert!(!door.serve_one_request_or_end(|_| async { Some(Vec::new()) }).await.unwrap(), "nothing more is read");
        });
        assert_eq!(conn.request(b"first").await.unwrap(), b"answer to first");
        let second = conn.request(b"second").await;
        assert!(second.is_err(), "the dialer read an answer where nothing was to be written: {second:?}");
        server.await.unwrap();
    }

    /// A door and a dialer, the handshake done between them over `door_io` and `dial_io`.
    async fn joined<A, B>(door_io: A, dial_io: B) -> (RelayedConnection<A>, RelayedConnection<B>)
    where
        A: AsyncRead + AsyncWrite + Unpin + Send,
        B: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (door_key, dialer_key) = (key(1), key(2));
        let door = door_admitting(&door_key, &[pub_of(&dialer_key)], Admission::default());
        let (responder, offer) = (pub_of(&door_key), CircuitOffer::default());
        let (door_side, dial_side) = tokio::join!(
            RelayedConnection::accept(door_io, &door, place()),
            RelayedConnection::connect(dial_io, &dialer_key, &responder, &offer),
        );
        (door_side.expect("the door admits"), dial_side.expect("the dial completes"))
    }

    /// The door serving until its link ends: `slow` is answered after `late`, every other
    /// request at once, and each answer names its request. Counts the requests it read.
    fn serving<A>(
        door: RelayedConnection<A>,
        late: std::time::Duration,
    ) -> (Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let task = tokio::spawn(async move {
            loop {
                let counted = Arc::clone(&counted);
                let served = door
                    .serve_one_request(|req| async move {
                        counted.fetch_add(1, Ordering::SeqCst);
                        if req == b"slow" {
                            tokio::time::sleep(late).await;
                        }
                        [b"answer to ".as_slice(), &req].concat()
                    })
                    .await;
                if !matches!(served, Ok(true)) {
                    break;
                }
            }
        });
        (asked, task)
    }

    /// A request given up on after its write, its answer still to come, ends the link: the
    /// next request is refused by type and writes nothing, and the late answer is returned to
    /// no one.
    #[tokio::test]
    async fn a_request_given_up_on_after_its_write_ends_the_link_and_its_answer_reaches_no_one() {
        let (door_io, dial_io) = tokio::io::duplex(64 * 1024);
        let (door, conn) = joined(door_io, dial_io).await;
        let (asked, served) = serving(door, std::time::Duration::from_millis(200));

        let given_up = tokio::time::timeout(std::time::Duration::from_millis(50), conn.request(b"slow")).await;
        assert!(given_up.is_err(), "the answer comes late: {given_up:?}");
        assert!(conn.is_broken());

        let next = conn.request(b"next").await;
        assert!(matches!(next, Err(TransportError::LinkEnded)), "{next:?}");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let later = conn.request(b"later").await;
        assert!(matches!(later, Err(TransportError::LinkEnded)), "{later:?}");

        tokio::time::timeout(std::time::Duration::from_secs(2), served)
            .await
            .expect("the ended link's stream is closed, so the door's serving ends")
            .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 1, "nothing was written on the ended link");
    }

    /// A request too large to send is refused before it holds the link: nothing is written,
    /// the link is not ended, and the next request is answered.
    #[tokio::test]
    async fn a_request_too_large_to_send_is_refused_and_the_link_stands() {
        let (door_io, dial_io) = tokio::io::duplex(64 * 1024);
        let (door, conn) = joined(door_io, dial_io).await;
        let (asked, _served) = serving(door, std::time::Duration::ZERO);

        let too_large = vec![0u8; kotton_wire::handshake::MAX_MESSAGE_LEN + 1];
        let refused = conn.request(&too_large).await;
        assert!(matches!(refused, Err(TransportError::ConfigError(_))), "{refused:?}");
        assert!(!conn.is_broken(), "a message too large to send ended the link");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "a message too large to send was written");
        assert!(conn.request(b"next").await.is_ok(), "the link stands");
    }

    /// A request given up on while it waits for the link, before it writes anything, leaves
    /// the link as it was: the request holding the link is answered its own answer, and so is
    /// the next.
    #[tokio::test]
    async fn a_request_given_up_on_while_it_waits_for_the_link_leaves_the_link_as_it_was() {
        let (door_io, dial_io) = tokio::io::duplex(64 * 1024);
        let (door, conn) = joined(door_io, dial_io).await;
        let conn = Arc::new(conn);
        let (asked, _served) = serving(door, std::time::Duration::from_millis(200));

        let holding = {
            let conn = Arc::clone(&conn);
            tokio::spawn(async move { conn.request(b"slow").await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let waited = tokio::time::timeout(std::time::Duration::from_millis(50), conn.request(b"waiting")).await;
        assert!(waited.is_err(), "the link is held: {waited:?}");

        assert_eq!(holding.await.unwrap().unwrap(), b"answer to slow");
        assert!(!conn.is_broken());
        assert_eq!(conn.request(b"after").await.unwrap(), b"answer to after");
        assert_eq!(asked.load(Ordering::SeqCst), 2, "the request given up on as it waited wrote nothing");
    }

    /// An answer that fails as it is read ends the link: the request fails, and the next is
    /// refused by type and writes nothing.
    #[tokio::test]
    async fn an_answer_that_fails_as_it_is_read_ends_the_link() {
        let (door_io, mid_door) = tokio::io::duplex(64 * 1024);
        let (mid_dial, dial_io) = tokio::io::duplex(64 * 1024);
        let spoil = Arc::new(AtomicBool::new(false));
        let (mut from_door, mut to_door) = tokio::io::split(mid_door);
        let (mut from_dial, mut to_dial) = tokio::io::split(mid_dial);
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_dial, &mut to_door).await;
        });
        let spoiling = Arc::clone(&spoil);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match from_door.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                // One byte of the frame's sealed body, past its length.
                if n > 2 && spoiling.swap(false, Ordering::SeqCst) {
                    buf[2] ^= 0xff;
                }
                if to_dial.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let (door, conn) = joined(door_io, dial_io).await;
        let (asked, _served) = serving(door, std::time::Duration::ZERO);
        assert_eq!(conn.request(b"first").await.unwrap(), b"answer to first");

        spoil.store(true, Ordering::SeqCst);
        let spoiled = conn.request(b"spoiled").await;
        assert!(
            matches!(spoiled, Err(ref e) if !matches!(e, TransportError::LinkEnded)),
            "{spoiled:?}"
        );
        assert!(conn.is_broken());
        let next = conn.request(b"next").await;
        assert!(matches!(next, Err(TransportError::LinkEnded)), "{next:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 2, "nothing was written on the ended link");
    }

    /// A key the door does not hold is asked for its events, offers none, and is closed on:
    /// no request reaches the handler.
    #[tokio::test]
    async fn a_key_the_door_does_not_admit_is_asked_and_closed_on() {
        let (door_key, stranger) = (key(3), key(4));
        let (s_io, c_io) = tokio::io::duplex(64 * 1024);
        let door = door_admitting(&door_key, &[pub_of(&key(5))], Admission::default());
        let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await });
        let dialled =
            RelayedConnection::connect(c_io, &stranger, &pub_of(&door_key), &CircuitOffer::default())
                .await;
        assert!(dialled.is_err(), "the stranger's dial ends");
        assert!(server.await.unwrap().is_err(), "and the door admitted nobody");
    }

    /// A dial to a door under the wrong key reads its own first frame back as nothing: the
    /// door reads one frame and writes no byte.
    #[tokio::test]
    async fn a_door_dialled_under_another_key_writes_nothing() {
        let (door_key, dialer_key) = (key(6), key(7));
        let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
        let door = door_admitting(&door_key, &[pub_of(&dialer_key)], Admission::default());
        let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await });
        let (_, opening) = Initiator::open(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(&dialer_key),
            &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&key(8))),
            None,
            None,
        )
        .unwrap();
        c_io.write_all(&opening).await.unwrap();
        assert!(server.await.unwrap().is_err());
        let mut written = Vec::new();
        c_io.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "the door wrote {} bytes", written.len());
    }

    /// A device that holds only a recovery authority is admitted by its claim, whose tag
    /// answers this connection; the claim's standing is the connection's, and it is named by
    /// no key. A claim by an authority the door holds no identity for is closed on as any
    /// refusal is.
    ///
    /// The claimant is `key(2)`, whose key's sign bit is set: the key a name derived from its
    /// Montgomery form would give is not its own (#511). It is given none, and nothing is
    /// written to the admission's shared table.
    #[tokio::test]
    async fn a_recovery_claim_is_admitted_by_its_tag_and_the_authority_held() {
        let (door_key, claimant, authority) = (key(9), key(2), key(11));
        assert_ne!(pub_of(&claimant)[31] & 0x80, 0, "the claimant's key has its sign bit set");
        let admission = Admission::default();
        let held = kotton_crypto::kel_verify::build_inception(&key(10), &[pub_of(&authority)]);
        admission.learn_chain(std::slice::from_ref(&held));

        for (offered, admitted) in [(authority.clone(), true), (key(12), false)] {
            let (s_io, c_io) = tokio::io::duplex(64 * 1024);
            let door = door_admitting(&door_key, &[], admission.clone());
            let server =
                tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await });
            let dialled =
                RelayedConnection::connect(c_io, &claimant, &pub_of(&door_key), &claiming(offered))
                    .await;
            let accepted = server.await.unwrap();
            assert_eq!(dialled.is_ok(), admitted);
            assert_eq!(accepted.is_ok(), admitted);
            if let Ok(conn) = accepted {
                assert_eq!(
                    conn.peer(),
                    &Peer::Claim {
                        aid: held.aid.to_string()
                    }
                );
                assert_eq!(conn.peer_did(), None, "a claimant has no name");
            }
        }
        assert!(
            admission.admitted.read().unwrap().is_empty(),
            "a circuit's claim writes nothing to the shared table"
        );
    }

    /// For each kind of event, a hosted chain in which that one event carries a set that does
    /// not make its commitment admits no claim by the key it carries beyond that commitment:
    /// the circuit is closed on as any refusal is, and nothing is written to the admission's
    /// shared table. A claim by the phrase the chain commits is admitted.
    #[tokio::test]
    async fn a_claim_by_a_key_no_event_commits_is_closed_on_as_any_refusal_is() {
        use kotton_crypto::kel_verify::committed_set;
        let seed = [42u8; 32];
        let honest = crate::provider::transport::admits::a_hosted_chain_of_every_kind(&seed);
        let (door_key, claimant, outside) = (key(9), key(2), key(33));
        let phrase = SigningKey::from_bytes(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0));
        for at in 0..honest.len() {
            let mut chain = honest.clone();
            let mut carried = committed_set(&chain[at]).unwrap_or_default().to_vec();
            carried.push(pub_of(&outside));
            chain[at].recovery_set = carried;
            let kind = chain[at].kind;
            let admission = Admission::default();
            admission.learn_chain(&chain);
            for (offered, admitted) in [(outside.clone(), false), (phrase.clone(), true)] {
                let (s_io, c_io) = tokio::io::duplex(64 * 1024);
                let door = door_admitting(&door_key, &[], admission.clone());
                let server =
                    tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await });
                let dialled =
                    RelayedConnection::connect(c_io, &claimant, &pub_of(&door_key), &claiming(offered))
                        .await;
                let accepted = server.await.unwrap();
                assert_eq!(dialled.is_ok(), admitted, "{kind:?}");
                assert_eq!(accepted.is_ok(), admitted, "{kind:?}");
            }
            assert!(admission.admitted.read().unwrap().is_empty(), "{kind:?}: nothing is written");
        }
    }

    /// One dial: who dials, under which door key, offering what, and whether every admitting
    /// place at the door is already held.
    struct Dial {
        dialer: SigningKey,
        towards: SigningKey,
        offer: CircuitOffer,
        bound_held: bool,
    }

    fn dial(dialer: &SigningKey, towards: &SigningKey, offer: CircuitOffer) -> Dial {
        Dial {
            dialer: dialer.clone(),
            towards: towards.clone(),
            offer,
            bound_held: false,
        }
    }

    /// What each side reads of `d` at a door under `door_key` admitting `admitted` by key and
    /// whom `admission` admits: the dialer's reading first, then the door's.
    async fn readings(
        door_key: &SigningKey,
        admitted: &[[u8; 32]],
        admission: &Admission,
        d: &Dial,
    ) -> (Result<(), String>, Result<(), String>) {
        let door = door_admitting(door_key, admitted, admission.clone());
        let openings = Openings::default();
        let place = openings.admit().unwrap();
        let _bound = d.bound_held.then(|| {
            let all = u32::try_from(MAX_ADMITTING).unwrap();
            openings.admitting.clone().try_acquire_many_owned(all).unwrap()
        });
        let (s_io, c_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            RelayedConnection::accept(s_io, &door, place)
                .await
                .map(drop)
                .map_err(|e| format!("{e:?}"))
        });
        let dialled = RelayedConnection::connect(c_io, &d.dialer, &pub_of(&d.towards), &d.offer)
            .await
            .map(drop)
            .map_err(|e| format!("{e:?}"));
        (dialled, server.await.unwrap())
    }

    /// A claim-maker that names one authority's key and holds another: its tag answers no
    /// claim by the key it names.
    struct Misnamed {
        holds: SigningKey,
        names: [u8; 32],
    }

    impl MakesClaim for Misnamed {
        fn claim(&self, awaiting: &AwaitingAnswer) -> Option<RecoveryClaim> {
            awaiting.claim(&kotton_crypto::x25519::ed25519_priv_to_x25519(&self.holds), self.names)
        }
    }

    /// Every refusal a dialer can meet at a relayed door reads the same to it, whatever the
    /// reason (kotton-protocol's *One handshake admits a device, by the identity's log*: a
    /// refusal is the circuit closing, and no frame says why); and the door's side reads each
    /// the same, so its log says nothing of why either. Each refused dial is set beside one
    /// the same door admits, so each refusal is met where it is made and not at the setup.
    ///
    /// The dials through `connect` cover every refusal `connect` can produce: under another
    /// key, past the admitting bound, a key not held offering nothing, events for an identity
    /// the door does not host, events naming another key, events naming the dialer's key that
    /// the replay from the hosted tip does not admit, a claim by an authority no hosted
    /// identity holds, a claim whose tag the authority it names did not make, a claim whose
    /// named key is not an Ed25519 point, and a claim by a key the hosted chain carries and
    /// does not commit. One refusal `connect` cannot produce is driven by hand: an ask answered
    /// with a reply that does not decode, which the door reads as it reads the others and
    /// answers by writing nothing. The other refusals only raw bytes reach are not driven: a
    /// wrong version byte or an incomplete opening, a third message that does not decode, and
    /// offered events that are not JSON.
    #[tokio::test]
    async fn every_refusal_reads_the_same() {
        use kotton_crypto::kdf::derive_kel_recovery_key;
        use kotton_crypto::kel_verify::{build_inception, build_mnemonic_rotation, committed_set, kel_recovery_pubkey};
        let door_key = key(40);
        let (held, stranger, claimant) = (key(41), key(42), key(2));

        // A tip the door hosts, and the rotation that names a recovered device's key.
        let seed = [42u8; 32];
        let rung = |i| kel_recovery_pubkey(&derive_kel_recovery_key(&seed, i));
        let tip = build_inception(&key(30), &[rung(0)]);
        let recovered = key(31);
        let rotation = build_mnemonic_rotation(&tip, &seed, 0, &recovered, 0, &[rung(0)]);
        let hosting_tip = Admission::default();
        hosting_tip.tips.write().unwrap().insert(tip.aid.to_string(), tip.clone());
        let offering = |events: Vec<kotton_wire::kel::KelEvent>| CircuitOffer { events, claim: None };
        // A rotation of the hosted tip naming `stranger`, by a phrase the tip does not commit.
        let other_seed = [77u8; 32];
        let unadmitted = build_mnemonic_rotation(
            &tip,
            &other_seed,
            0,
            &stranger,
            0,
            &[kel_recovery_pubkey(&derive_kel_recovery_key(&other_seed, 0))],
        );

        // A hosted identity whose inception commits `authority`.
        let authority = key(11);
        let hosting_authority = Admission::default();
        hosting_authority.learn_chain(&[build_inception(&key(10), &[pub_of(&authority)])]);
        // Thirty-two bytes that are not an Ed25519 point.
        let not_a_point = (0u8..=u8::MAX)
            .map(|n| [n; 32])
            .find(|b| VerifyingKey::from_bytes(b).is_err())
            .unwrap();

        // A hosted chain whose inception carries `outside` beyond what it commits.
        let mut chain = crate::provider::transport::admits::a_hosted_chain_of_every_kind(&seed);
        let outside = key(33);
        let mut carried = committed_set(&chain[0]).unwrap_or_default().to_vec();
        carried.push(pub_of(&outside));
        chain[0].recovery_set = carried;
        let hosting_uncommitted = Admission::default();
        hosting_uncommitted.learn_chain(&chain);
        let phrase = SigningKey::from_bytes(&derive_kel_recovery_key(&seed, 0));

        let by_key = [pub_of(&held)];
        // Every refusal reads as the circuit closing, but for one: a dial that offered nothing
        // and was asked reads the ask, sealed under the door's key, as the door's word that it
        // is not admitted.
        let one = format!("{:?}", closed());
        let not_admitted = format!("{:?}", TransportError::NotAdmitted);
        // What is refused; whom the door admits by key, and whom by its admission; the dial it
        // refuses, and the dial it admits; and what the refused dialer reads.
        type Case<'a> = (&'a str, &'a [[u8; 32]], &'a Admission, Dial, Dial, &'a str);
        let cases: [Case; 10] = [
            (
                "a door dialled under another key",
                &by_key,
                &Admission::default(),
                dial(&held, &key(44), CircuitOffer::default()),
                dial(&held, &door_key, CircuitOffer::default()),
                &one
            ),
            (
                "a circuit past the bound of circuits being admitted",
                &by_key,
                &Admission::default(),
                Dial {
                    bound_held: true,
                    ..dial(&held, &door_key, CircuitOffer::default())
                },
                dial(&held, &door_key, CircuitOffer::default()),
                &one
            ),
            (
                "a key the door does not hold, offering nothing",
                &by_key,
                &Admission::default(),
                dial(&stranger, &door_key, CircuitOffer::default()),
                dial(&held, &door_key, CircuitOffer::default()),
                &not_admitted
            ),
            (
                "a key the door does not hold, offering events for an identity it does not host",
                &by_key,
                &Admission::default(),
                dial(&recovered, &door_key, offering(vec![rotation.clone()])),
                dial(&held, &door_key, CircuitOffer::default()),
                &one
            ),
            (
                "a key the door does not hold, offering events that name another key",
                &[],
                &hosting_tip,
                dial(&stranger, &door_key, offering(vec![rotation.clone()])),
                dial(&recovered, &door_key, offering(vec![rotation.clone()])),
                &one
            ),
            (
                "a key the door does not hold, offering events naming it that the hosted tip does not admit",
                &[],
                &hosting_tip,
                dial(&stranger, &door_key, offering(vec![unadmitted])),
                dial(&recovered, &door_key, offering(vec![rotation.clone()])),
                &one
            ),
            (
                "a claim by an authority no hosted identity holds",
                &[],
                &hosting_authority,
                dial(&claimant, &door_key, claiming(key(12))),
                dial(&claimant, &door_key, claiming(authority.clone())),
                &one
            ),
            (
                "a claim whose tag was not made by the authority it names",
                &[],
                &hosting_authority,
                dial(
                    &claimant,
                    &door_key,
                    CircuitOffer {
                        events: Vec::new(),
                        claim: Some(Arc::new(Misnamed {
                            holds: key(12),
                            names: pub_of(&authority),
                        })),
                    },
                ),
                dial(&claimant, &door_key, claiming(authority.clone())),
                &one
            ),
            (
                "a claim whose named key is not an Ed25519 point",
                &[],
                &hosting_authority,
                dial(
                    &claimant,
                    &door_key,
                    CircuitOffer {
                        events: Vec::new(),
                        claim: Some(Arc::new(Misnamed {
                            holds: key(12),
                            names: not_a_point,
                        })),
                    },
                ),
                dial(&claimant, &door_key, claiming(authority.clone())),
                &one
            ),
            (
                "a claim by a key the hosted chain carries and does not commit",
                &[],
                &hosting_uncommitted,
                dial(&claimant, &door_key, claiming(outside)),
                dial(&claimant, &door_key, claiming(phrase)),
                &one
            ),
        ];

        for (what, admitted, admission, refused, admits, reads) in &cases {
            let (dialer, door) = readings(&door_key, admitted, admission, admits).await;
            assert!(dialer.is_ok() && door.is_ok(), "{what}: the same door admits its counterpart");
            let (dialer, door) = readings(&door_key, admitted, admission, refused).await;
            assert_eq!(dialer.as_ref().map_err(String::as_str), Err(*reads), "{what}: the dialer reads one refusal as another");
            assert_eq!(door.as_ref(), Err(&one), "{what}: nor read apart at the door");
        }

        // An ask answered with a reply that does not decode, beside one that offers the events
        // the hosted tip admits: the door reads it as it reads every refusal, and writes nothing.
        let events = vec![serde_json::to_vec(&rotation).unwrap()];
        let admits_reply = AskReply::latest_of(&events).encode().unwrap();
        let (door, answered) = replying(&door_key, &hosting_tip, &recovered, &admits_reply).await;
        assert!(door.is_ok() && answered, "a malformed reply: the same door admits its counterpart");
        let (door, answered) = replying(&door_key, &hosting_tip, &recovered, b"not a reply").await;
        assert_eq!(door.as_ref(), Err(&one), "a malformed reply: read apart at the door");
        assert!(!answered, "a malformed reply: the door writes nothing to it");
    }

    /// A dialer that answers the door's ask with `reply`, sealed and sent as `connect` sends
    /// one, at a door under `door_key` admitting no key by itself and whom `admission` admits:
    /// the door's reading, and whether it then wrote the dialer anything.
    async fn replying(
        door_key: &SigningKey,
        admission: &Admission,
        dialer: &SigningKey,
        reply: &[u8],
    ) -> (Result<(), String>, bool) {
        let door = door_admitting(door_key, &[], admission.clone());
        let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            RelayedConnection::accept(s_io, &door, place())
                .await
                .map(drop)
                .map_err(|e| format!("{e:?}"))
        });
        let (initiator, opening) = Initiator::open(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(dialer),
            &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(door_key)),
            None,
            None,
        )
        .unwrap();
        send(&mut c_io, &opening).await.unwrap();
        let second = read_body(&mut c_io).await.unwrap().unwrap();
        let (awaiting, third) = initiator.read_second(&second).unwrap();
        send(&mut c_io, &third).await.unwrap();
        let first = read_body(&mut c_io).await.unwrap().unwrap();
        let (mut channel, answer) = awaiting.read_first(&first).unwrap();
        assert_eq!(answer, Answer::AskForEvents);
        send(&mut c_io, &channel.seal(reply).unwrap()).await.unwrap();
        let door = server.await.unwrap();
        let mut rest = Vec::new();
        c_io.read_to_end(&mut rest).await.unwrap();
        (door, !rest.is_empty())
    }

    /// What [`HeldKeys`] admits, with each recovery claim put to it counted.
    struct CountingClaims {
        inner: HeldKeys,
        claims: std::sync::atomic::AtomicUsize,
    }

    impl Admits for CountingClaims {
        fn by_key(&self, initiator: &[u8; 32]) -> Option<[u8; 32]> {
            self.inner.by_key(initiator)
        }

        fn by_events(&self, initiator: &[u8; 32], events: &[Vec<u8>]) -> Option<[u8; 32]> {
            self.inner.by_events(initiator, events)
        }

        fn by_claim(&self, authority: &[u8; 32]) -> Option<String> {
            self.claims.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.by_claim(authority)
        }
    }

    /// The door's refusals take one path whatever they refuse: what the dialer proves on this
    /// connection is checked before the door looks up anything it hosts, for offered events
    /// as for a recovery claim. Events that name no key the dialer holds are refused while
    /// every reader of the hosted tips is held off, and a claim whose tag the authority it
    /// names did not make, or whose named key is no point, is refused with no authority looked
    /// up. Beside each, its counterpart is looked up and admitted.
    #[tokio::test]
    async fn the_dialers_proof_is_checked_before_any_lookup_by_events_as_by_a_claim() {
        use kotton_crypto::kel_verify::{build_inception, build_mnemonic_rotation, kel_recovery_pubkey};
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        // The events path: a hosted tip, and the rotation that names `recovered`.
        let seed = [42u8; 32];
        let rung = |i| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, i));
        let tip = build_inception(&key(30), &[rung(0)]);
        let (recovered, stranger) = (key(31), key(42));
        let rotation = build_mnemonic_rotation(&tip, &seed, 0, &recovered, 0, &[rung(0)]);
        let hosting_tip = Admission::default();
        hosting_tip.tips.write().unwrap().insert(tip.aid.to_string(), tip.clone());
        let held = HeldKeys::new(Arc::new(RwLock::new(HashSet::new())), hosting_tip.clone());
        let events = vec![serde_json::to_vec(&rotation).unwrap()];
        let montgomery = |k: &SigningKey| {
            kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(k)).to_bytes()
        };
        // The events put to the door by `initiator` while a writer holds the hosted tips:
        // whether the answer came while they were held, and the answer.
        let asked_while_held = |initiator: [u8; 32], wait: Duration| {
            let writer = hosting_tip.tips.write().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let (held, events) = (held.clone(), events.clone());
            let asking = std::thread::spawn(move || tx.send(held.by_events(&initiator, &events)).unwrap());
            let early = rx.recv_timeout(wait).ok();
            drop(writer);
            let answer = early.unwrap_or_else(|| rx.recv().unwrap());
            asking.join().unwrap();
            (early.is_some(), answer)
        };
        assert_eq!(
            asked_while_held(montgomery(&stranger), Duration::from_secs(5)),
            (true, None),
            "events naming another key are refused before the hosted tips are read"
        );
        assert_eq!(
            asked_while_held(montgomery(&recovered), Duration::from_millis(300)),
            (false, Some(pub_of(&recovered))),
            "events naming the dialer's key are put to the hosted tips, and admit it"
        );

        // The claim path: a hosted identity whose inception commits `authority`.
        let (door_key, claimant, authority) = (key(40), key(2), key(11));
        let hosting_authority = Admission::default();
        hosting_authority.learn_chain(&[build_inception(&key(10), &[pub_of(&authority)])]);
        let not_a_point = (0u8..=u8::MAX)
            .map(|n| [n; 32])
            .find(|b| VerifyingKey::from_bytes(b).is_err())
            .unwrap();
        let misnamed = |names| CircuitOffer {
            events: Vec::new(),
            claim: Some(Arc::new(Misnamed { holds: key(12), names })),
        };
        let counting = Arc::new(CountingClaims {
            inner: HeldKeys::new(Arc::new(RwLock::new(HashSet::new())), hosting_authority),
            claims: std::sync::atomic::AtomicUsize::new(0),
        });
        for (what, offer, admitted, looked_up) in [
            ("a claim whose tag the named authority did not make", misnamed(pub_of(&authority)), false, 0),
            ("a claim whose named key is no point", misnamed(not_a_point), false, 0),
            ("a claim by the authority the identity commits", claiming(authority.clone()), true, 1),
        ] {
            let door = Door::one(&door_key, counting.clone());
            let (s_io, c_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await.map(drop) });
            let dialled = RelayedConnection::connect(c_io, &claimant, &pub_of(&door_key), &offer).await;
            assert_eq!(dialled.is_ok(), admitted, "{what}: the dialer's reading");
            assert_eq!(server.await.unwrap().is_ok(), admitted, "{what}: the door's reading");
            assert_eq!(counting.claims.swap(0, Ordering::SeqCst), looked_up, "{what}: authorities looked up");
        }
    }

    /// A recovered device offers, inside the channel, the rotation that names its key, and
    /// is admitted by it; the same rotation offered from another key admits nobody.
    #[tokio::test]
    async fn a_recovered_device_is_admitted_by_the_events_it_offers_inside_the_channel() {
        use kotton_crypto::kel_verify::{build_inception, build_mnemonic_rotation, kel_recovery_pubkey};
        let seed = [42u8; 32];
        let rung = |i| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, i));
        let tip = build_inception(&key(30), &[rung(0)]);
        let recovered = key(31);
        let rotation = build_mnemonic_rotation(&tip, &seed, 0, &recovered, 0, &[rung(0)]);
        let door_key = key(32);

        for (dialer, admitted) in [(recovered.clone(), true), (key(33), false)] {
            let admission = Admission::default();
            admission.tips.write().unwrap().insert(tip.aid.to_string(), tip.clone());
            let (s_io, c_io) = tokio::io::duplex(64 * 1024);
            let door = door_admitting(&door_key, &[], admission.clone());
            let server =
                tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await });
            let offer = CircuitOffer {
                events: vec![rotation.clone()],
                claim: None,
            };
            let dialled = RelayedConnection::connect(c_io, &dialer, &pub_of(&door_key), &offer).await;
            let accepted = server.await.unwrap();
            assert_eq!(dialled.is_ok(), admitted);
            assert_eq!(accepted.is_ok(), admitted);
            let pending = admission.admitted(&pub_of(&recovered));
            assert_eq!(
                pending,
                admitted.then(|| Admitted::ByProof {
                    aid: tip.aid.to_string(),
                    events: vec![rotation.clone()],
                })
            );
        }
    }

    /// **A door reads an offer from its own tip.** At a door whose tip is `T`, a device whose key
    /// `R1` names is admitted by `[T, R1]`, and by those with an event from before `T`, and what
    /// is recorded is `R1` alone. An offer whose events do not follow the tip admits nobody:
    /// `R2`, which follows `R1`, alone; `T` with an event over it a stranger signed; `T` alone,
    /// from the key it names, since nothing follows it.
    #[tokio::test]
    async fn a_door_reads_an_offer_from_its_own_tip() {
        use kotton_crypto::kel_verify::{build_add_recovery, build_inception, build_mnemonic_rotation, kel_recovery_pubkey};
        use kotton_wire::kel::KeyState;
        let seed = [42u8; 32];
        let rung = |i| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, i));
        let (first, r1_key, r2_key, stranger, door_key) = (key(30), key(31), key(33), key(34), key(32));
        let inception = build_inception(&first, &[]);
        let tip = build_add_recovery(&inception, &[rung(0)], &first);
        let r1 = build_mnemonic_rotation(&tip, &seed, 0, &r1_key, 0, &[rung(1)]);
        let r2 = build_mnemonic_rotation(&r1, &seed, 1, &r2_key, 0, &[rung(1)]);
        let mut forged = build_add_recovery(&tip, &[rung(0)], &stranger);
        forged.key_state = KeyState { group_key: pub_of(&stranger), ..forged.key_state };
        forged = {
            use ed25519_dalek::Signer as _;
            let sig = stranger.sign(forged.canonical().as_bytes()).to_bytes().to_vec();
            kotton_wire::kel::KelEvent { authorization: kotton_wire::kel::Authorization::Quorum { sig }, ..forged }
        };

        for (what, dialer, events, admitted) in [
            ("the tip and what follows it", &r1_key, vec![tip.clone(), r1.clone()], true),
            ("an event before the tip too", &r1_key, vec![inception.clone(), tip.clone(), r1.clone()], true),
            ("what follows an event not held", &r2_key, vec![r2.clone()], false),
            ("an event a stranger signed", &stranger, vec![tip.clone(), forged], false),
            ("the tip alone, from its key", &first, vec![inception.clone(), tip.clone()], false),
        ] {
            let admission = Admission::default();
            admission.tips.write().unwrap().insert(tip.aid.to_string(), tip.clone());
            let (s_io, c_io) = tokio::io::duplex(64 * 1024);
            let door = door_admitting(&door_key, &[], admission.clone());
            let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place()).await.map(drop) });
            let offer = CircuitOffer { events, claim: None };
            let dialled = RelayedConnection::connect(c_io, dialer, &pub_of(&door_key), &offer).await;
            assert_eq!(dialled.is_ok(), admitted, "{what}: the dialler's reading");
            assert_eq!(server.await.unwrap().is_ok(), admitted, "{what}: the door's reading");
            let recorded = admitted.then(|| Admitted::ByProof { aid: tip.aid.to_string(), events: vec![r1.clone()] });
            assert_eq!(admission.admitted(&pub_of(dialer)), recorded, "{what}: what is recorded");
        }
    }

    #[tokio::test]
    async fn the_handshake_runs_over_a_real_websocket() {
        use tokio::net::TcpListener;
        let (door_key, dialer_key) = (key(13), key(14));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let door = door_admitting(&door_key, &[pub_of(&dialer_key)], Admission::default());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let conn = RelayedConnection::accept(WsByteStream::new(ws), &door, place())
                .await
                .expect("the door over a websocket");
            assert!(echo(&conn).await);
        });
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let conn = RelayedConnection::connect(
            WsByteStream::new(ws),
            &dialer_key,
            &pub_of(&door_key),
            &CircuitOffer::default(),
        )
        .await
        .expect("the dial over a websocket");
        assert_eq!(conn.request(b"ping").await.unwrap(), b"echo:ping");
        server.await.unwrap();
    }

    /// A door holds none to [`MAX_DOOR_KEYS`] standings, and is not made with more, nor with
    /// two whose statics have one Montgomery form.
    #[test]
    fn a_door_is_refused_two_standings_of_one_montgomery_form() {
        let admits: Arc<dyn Admits> = Arc::new(HeldKeys::only(Arc::default()));
        let standing = |k: &SigningKey| DoorStanding::new(k, Arc::clone(&admits));
        let keys: Vec<SigningKey> = (0..=MAX_DOOR_KEYS as u8).map(|n| key(100 + n)).collect();
        let standings: Vec<DoorStanding> = keys.iter().map(standing).collect();
        assert!(Door::new(Vec::new()).is_ok(), "a door of no standing is made");
        assert!(Door::new(standings[..MAX_DOOR_KEYS].to_vec()).is_ok(), "a door of its bound is made");
        assert!(Door::new(standings.clone()).is_err(), "one more than the bound");
        let twice = vec![standing(&keys[0]), standing(&keys[1]), standing(&keys[0])];
        assert!(Door::new(twice).is_err(), "two standings of one Montgomery form");
        // Two standings of one form, each with a set of its own: still refused.
        let other: Arc<dyn Admits> = Arc::new(HeldKeys::only(Arc::default()));
        let apart = vec![standing(&keys[2]), DoorStanding::new(&keys[2], other)];
        assert!(Door::new(apart).is_err(), "two standings of one form, each with its own set");
    }

    /// A door of two standings, each a static and a set of its own: `(key, admitted by key,
    /// admission)` for each.
    fn door_of(standings: &[(&SigningKey, &[[u8; 32]], &Admission)]) -> Arc<Door> {
        let standings = standings
            .iter()
            .map(|(k, admitted, admission)| {
                let set = admitted.iter().map(|a| VerifyingKey::from_bytes(a).unwrap()).collect::<HashSet<_>>();
                DoorStanding::new(k, Arc::new(HeldKeys::new(Arc::new(RwLock::new(set)), (*admission).clone())))
            })
            .collect();
        Arc::new(Door::new(standings).unwrap())
    }

    /// One dial of `dialer` to `door` under `towards`, offering `offer`: the dialer's reading
    /// and the door's, each the key that answered where admitted.
    async fn answered(
        door: &Arc<Door>,
        dialer: &SigningKey,
        towards: &SigningKey,
        offer: &CircuitOffer,
    ) -> (Result<[u8; 32], TransportError>, Result<([u8; 32], Peer), TransportError>) {
        let (s_io, c_io) = tokio::io::duplex(64 * 1024);
        let door = Arc::clone(door);
        let server = tokio::spawn(async move {
            RelayedConnection::accept(s_io, &door, place())
                .await
                .map(|c| (c.answered_under(), c.peer().clone()))
        });
        let dialled = RelayedConnection::connect(c_io, dialer, &pub_of(towards), offer)
            .await
            .map(|c| c.answered_under());
        (dialled, server.await.unwrap())
    }

    /// **A door admits each set under its own key and no other**: by key, by events and by a
    /// claim. Of a door's two standings, each is asked whom it admits only for a first message
    /// that opened under its own static: a key, a recovered device's events and a recovery
    /// claim each admitted under one are refused under the other, and what the events admit is
    /// written to the admission of the standing that admitted them alone.
    #[tokio::test]
    async fn a_door_admits_each_set_under_its_own_key_and_no_other() {
        use kotton_crypto::kel_verify::{build_inception, build_mnemonic_rotation, kel_recovery_pubkey};
        let (first, second) = (key(50), key(51));
        let (held_first, held_second) = (key(52), key(53));

        // By events: the first standing hosts a tip, and a rotation of it names `recovered`.
        let seed = [42u8; 32];
        let rung = |i| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, i));
        let tip = build_inception(&key(30), &[rung(0)]);
        let recovered = key(31);
        let rotation = build_mnemonic_rotation(&tip, &seed, 0, &recovered, 0, &[rung(0)]);
        let hosting_tip = Admission::default();
        hosting_tip.tips.write().unwrap().insert(tip.aid.to_string(), tip.clone());
        // By a claim: the second standing hosts an identity whose inception commits `authority`.
        let (claimant, authority) = (key(2), key(11));
        let hosting_authority = Admission::default();
        let held = build_inception(&key(10), &[pub_of(&authority)]);
        hosting_authority.learn_chain(std::slice::from_ref(&held));

        let door = door_of(&[
            (&first, &[pub_of(&held_first)], &hosting_tip),
            (&second, &[pub_of(&held_second)], &hosting_authority),
        ]);
        let none = CircuitOffer::default();
        let events = CircuitOffer { events: vec![rotation.clone()], claim: None };
        let claim = claiming(authority.clone());

        // By key.
        for (dialer, towards, admitted) in [
            (&held_first, &first, true),
            (&held_first, &second, false),
            (&held_second, &second, true),
            (&held_second, &first, false),
        ] {
            let (dialled, door_side) = answered(&door, dialer, towards, &none).await;
            if admitted {
                assert_eq!(dialled.unwrap(), pub_of(towards));
                let (under, peer) = door_side.expect("admitted under its own standing");
                assert_eq!(under, pub_of(towards), "answered under the standing dialled");
                assert_eq!(peer, Peer::Key(did_of(&pub_of(dialer)).unwrap()));
            } else {
                assert!(
                    matches!(dialled, Err(TransportError::NotAdmitted)),
                    "a key one standing admits, dialled under the other: {dialled:?}"
                );
                assert!(door_side.is_err());
            }
        }

        // By events: admitted under the standing that hosts the tip, and written to its
        // admission alone.
        let (dialled, door_side) = answered(&door, &recovered, &second, &events).await;
        assert!(dialled.is_err() && door_side.is_err(), "events the other standing's tip admits");
        assert!(hosting_tip.admitted(&pub_of(&recovered)).is_none(), "nothing written for a refusal");
        assert!(hosting_authority.admitted(&pub_of(&recovered)).is_none());
        let (dialled, door_side) = answered(&door, &recovered, &first, &events).await;
        assert_eq!(dialled.unwrap(), pub_of(&first));
        assert_eq!(door_side.expect("admitted by its events").0, pub_of(&first));
        assert!(hosting_tip.admitted(&pub_of(&recovered)).is_some(), "written to the standing that admitted");
        assert!(hosting_authority.admitted(&pub_of(&recovered)).is_none(), "and to no other");

        // By a claim: admitted under the standing that hosts the authority alone.
        let (dialled, door_side) = answered(&door, &claimant, &first, &claim).await;
        assert!(dialled.is_err() && door_side.is_err(), "a claim the other standing's identity commits");
        let (dialled, door_side) = answered(&door, &claimant, &second, &claim).await;
        assert_eq!(dialled.unwrap(), pub_of(&second));
        let (under, peer) = door_side.expect("admitted by its claim");
        assert_eq!(under, pub_of(&second));
        assert_eq!(peer, Peer::Claim { aid: held.aid.to_string() });
    }

    /// **An admitted connection names the key that answered**: at a door of two standings, on
    /// a stream and at a QUIC listener, the door's side names the Ed25519 key of the standing
    /// the first message opened under, and the dialer's the key it dialled.
    #[tokio::test]
    async fn an_admitted_connection_names_the_key_that_answered() {
        use crate::transport::quic::connection::{dial, QuicDoorListener};
        let (first, second, dialer) = (key(60), key(61), key(62));
        let admission = Admission::default();
        let door = door_of(&[(&first, &[pub_of(&dialer)], &admission), (&second, &[pub_of(&dialer)], &admission)]);
        for towards in [&first, &second] {
            let (dialled, door_side) = answered(&door, &dialer, towards, &CircuitOffer::default()).await;
            assert_eq!(dialled.unwrap(), pub_of(towards), "the dialer names the key it dialled");
            assert_eq!(door_side.unwrap().0, pub_of(towards), "the door names the standing that answered");
        }

        let listener = QuicDoorListener::bind("127.0.0.1:0".parse().unwrap(), Arc::new(move || Arc::clone(&door))).unwrap();
        let addr = listener.local_addr();
        for towards in [&second, &first] {
            let (offer, responder) = (CircuitOffer::default(), pub_of(towards));
            let (dialled, accepted) = tokio::join!(
                dial(addr, &dialer, &responder, &offer, None, std::time::Duration::from_secs(5)),
                listener.accept(),
            );
            assert_eq!(dialled.map_err(DialEnded::into_error).unwrap().answered_under(), pub_of(towards));
            assert_eq!(accepted.expect("admitted at the listener").answered_under(), pub_of(towards));
        }
    }

    /// **A door with no standing reads one frame and writes nothing**, on a stream and at a
    /// QUIC listener: it reads the version byte and the first frame whole, or waits them out,
    /// and closes, having written nothing, as a responder that holds no key the message opens
    /// under does.
    #[tokio::test]
    async fn a_door_with_no_standing_reads_one_frame_and_writes_nothing() {
        use std::time::Duration;
        let (door_key, dialer) = (key(70), key(71));
        let (_, opening) = Initiator::open(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(&dialer),
            &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&door_key)),
            None,
            None,
        )
        .unwrap();

        // On a stream: the door waits until the first frame is whole, then closes.
        let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let door = Door::new(Vec::new()).unwrap();
            RelayedConnection::accept(s_io, &door, place()).await.map(drop)
        });
        c_io.write_all(&opening[..opening.len() / 2]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!server.is_finished(), "the door closed before the first frame was whole");
        c_io.write_all(&opening[opening.len() / 2..]).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), server).await.expect("the door closes").unwrap();
        assert!(ended.is_err(), "a door of no standing admits nobody");
        let mut written = Vec::new();
        c_io.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "the door wrote {} bytes", written.len());

        // On a stream, waited out: half a frame, then nothing, until the first frame's wait.
        let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let door = Door::new(Vec::new()).unwrap();
            let now = tokio::time::Instant::now();
            RelayedConnection::accept_by(s_io, &door, place(), now + Duration::from_millis(300), now + ADMIT_WAIT)
                .await
                .map(drop)
        });
        c_io.write_all(&opening[..opening.len() / 2]).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), server).await.expect("the wait ends it").unwrap();
        assert!(ended.is_err());
        let mut written = Vec::new();
        c_io.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "the door wrote {} bytes", written.len());

        // At a QUIC listener: the opening is read whole and the connection closed on, with no
        // byte written on its stream.
        let listener = crate::transport::quic::connection::QuicDoorListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            crate::transport::quic::connection::fixed(Door::new(Vec::new()).unwrap()),
        )
        .expect("a listener of no standing binds");
        let mut stream = crate::transport::quic::connection::open_stream(listener.local_addr(), None, Duration::from_secs(5))
            .await
            .expect("a QUIC connection");
        stream.write_all(&opening).await.unwrap();
        stream.flush().await.unwrap();
        let mut written = Vec::new();
        let read = tokio::time::timeout(ADMIT_WAIT + Duration::from_secs(2), stream.read_to_end(&mut written))
            .await
            .expect("the listener closes");
        assert!(read.is_ok() || written.is_empty(), "the stream ends: {read:?}");
        assert!(written.is_empty(), "the listener wrote {} bytes", written.len());
        assert!(stream.connection().close_reason().is_some(), "the connection is closed on");
    }

    /// **A padded door hands the responder [`MAX_DOOR_KEYS`] statics whatever it holds**: of
    /// one standing, of none and of its bound alike, so a first frame there costs
    /// [`MAX_DOOR_KEYS`] trials. A door that is not padded hands one for each standing.
    #[test]
    fn a_padded_door_costs_its_bound_in_trials_whatever_it_holds() {
        let admits: Arc<dyn Admits> = Arc::new(HeldKeys::only(Arc::default()));
        let standing = |n: u8| DoorStanding::new(&key(n), Arc::clone(&admits));
        let pads = Pads::new();
        let none = Door::padded(Vec::new(), &pads).unwrap();
        assert_eq!(none.trials(), MAX_DOOR_KEYS, "a padded door of no standing");
        assert!(none.keys().is_empty(), "a pad is no standing");
        let one = Door::padded(vec![standing(140)], &pads).unwrap();
        assert_eq!(one.trials(), MAX_DOOR_KEYS, "a padded door of one standing");
        assert_eq!(one.keys(), vec![pub_of(&key(140))]);
        let full: Vec<DoorStanding> = (0..MAX_DOOR_KEYS as u8).map(|n| standing(150 + n)).collect();
        assert_eq!(Door::padded(full, &pads).unwrap().trials(), MAX_DOOR_KEYS, "a padded door of its bound");
        let past: Vec<DoorStanding> = (0..=MAX_DOOR_KEYS as u8).map(|n| standing(170 + n)).collect();
        assert!(Door::padded(past, &pads).is_err(), "one more than the bound");
        assert_eq!(Door::new(vec![standing(140)]).unwrap().trials(), 1, "the control: a door not padded");
        assert_eq!(Door::one(&key(140), Arc::clone(&admits)).trials(), 1, "a door of one, not padded");
    }

    /// **A first message under a pad's key is refused, and nothing is written**: at a padded
    /// door of one standing, a dial made to a pad closes, having been written nothing, as one
    /// made to a key the door does not hold does; a dial made to the standing is admitted, and
    /// the door's side names the number the standing was built with.
    #[tokio::test]
    async fn a_first_message_under_a_pads_key_is_refused_and_nothing_is_written() {
        let (door_key, dialer) = (key(141), key(142));
        let set = HashSet::from([VerifyingKey::from_bytes(&pub_of(&dialer)).unwrap()]);
        let admits: Arc<dyn Admits> = Arc::new(HeldKeys::only(Arc::new(RwLock::new(set))));
        let door = Arc::new(Door::padded(vec![DoorStanding::numbered(&door_key, admits, 7)], &Pads::new()).unwrap());
        let own = kotton_crypto::x25519::ed25519_priv_to_x25519(&dialer);
        for (n, pad) in door.statics[1..].iter().enumerate() {
            let (_, opening) = Initiator::open(&own, &x25519_dalek::PublicKey::from(pad), None, None).unwrap();
            let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
            let at = Arc::clone(&door);
            let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &at, place()).await.map(drop) });
            c_io.write_all(&opening).await.unwrap();
            let ended = tokio::time::timeout(std::time::Duration::from_secs(5), server).await.expect("the door closes").unwrap();
            assert!(ended.is_err(), "pad {n}: a message under a pad is refused");
            let mut written = Vec::new();
            c_io.read_to_end(&mut written).await.unwrap();
            assert!(written.is_empty(), "pad {n}: the door wrote {} bytes", written.len());
        }

        let (s_io, c_io) = tokio::io::duplex(64 * 1024);
        let at = Arc::clone(&door);
        let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &at, place()).await });
        let dialled = RelayedConnection::connect(c_io, &dialer, &pub_of(&door_key), &CircuitOffer::default())
            .await
            .expect("admitted under the standing");
        assert_eq!(dialled.answered_by(), None, "the dialer's side names no number");
        let accepted = server.await.unwrap().expect("admitted");
        assert_eq!(accepted.answered_under(), pub_of(&door_key));
        assert_eq!(accepted.answered_by(), Some(7), "the door's side names the standing's number");
    }

    /// **A reservation's circuits end with it.** A relay written here over a pipe stands a
    /// reservation and sends it two circuits' values; each is come to over a pipe whose far end
    /// sends nothing, so both are in their opening, holding the door. When the reservation's
    /// task ends, so do they, and nothing holds the door but its maker.
    #[tokio::test]
    async fn a_reservations_circuits_end_with_it() {
        use kotton_handshake::relay::RelayChannel;
        let relay = kotton_crypto::x25519::ed25519_priv_to_x25519(&key(143));
        let (values, sent) = mpsc::channel::<[u8; 32]>(4);
        let connect = {
            let mut far_end = Some((relay, sent));
            move || {
                let (near, mut far) = tokio::io::duplex(4096);
                let (relay, mut sent) = far_end.take().expect("one channel");
                tokio::spawn(async move {
                    let mut head = [0u8; 3];
                    far.read_exact(&mut head).await.unwrap();
                    let mut first = vec![0u8; usize::from(u16::from_be_bytes([head[1], head[2]]))];
                    far.read_exact(&mut first).await.unwrap();
                    let (mut rc, second) = RelayChannel::answer(&relay, head[0], &first).unwrap();
                    far.write_all(&second).await.unwrap();
                    let body = read_body(&mut far).await.unwrap().unwrap();
                    rc.channel().open(&body).unwrap();
                    far.write_all(&rc.channel().seal(&kotton_wire::relay::Answer::Stands.encode()).unwrap()).await.unwrap();
                    while let Some(value) = sent.recv().await {
                        let coming = kotton_wire::relay::Coming { value }.encode();
                        far.write_all(&rc.channel().seal(&coming).unwrap()).await.unwrap();
                    }
                    let _ = far.read_to_end(&mut Vec::new()).await;
                });
                std::future::ready(Ok(near))
            }
        };
        let standing = relay_channel::stand_with(connect, None, &key(144), None, relay_channel::PLACES, kotton_wire::relay::Strangers::No)
            .await
            .map_err(|e| e.to_string())
            .expect("stood");

        let door = Arc::new(Door::one(&key(145), Arc::new(HeldKeys::only(Arc::default()))));
        let (out, _admitted) = mpsc::channel::<RelayedConnection<tokio::io::DuplexStream>>(4);
        let silent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reservation = tokio::spawn({
            let (door, silent) = (Arc::clone(&door), Arc::clone(&silent));
            async move {
                answer_circuits(standing, door, out, move |_| {
                    let (near, far) = tokio::io::duplex(4096);
                    silent.lock().unwrap().push(far);
                    std::future::ready(Ok(near))
                })
                .await
            }
        });
        values.send([1; 32]).await.unwrap();
        values.send([2; 32]).await.unwrap();
        async fn held(door: &Arc<Door>, n: usize) -> usize {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            while Arc::strong_count(door) != n && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Arc::strong_count(door)
        }
        assert_eq!(held(&door, 4).await, 4, "the door held by its maker, the reservation and two circuits in their opening");
        reservation.abort();
        let _ = reservation.await;
        assert_eq!(held(&door, 1).await, 1, "a circuit's task outlived its reservation");
    }

    /// A reservation holds at most [`MAX_OPENING`] circuits in their opening; a place frees
    /// when a first frame is whole or its wait runs out.
    #[test]
    fn a_reservation_holds_at_most_its_bound_of_openings() {
        let openings = Openings::default();
        let held: Vec<_> = (0..MAX_OPENING).map(|_| openings.admit().expect("a place")).collect();
        assert!(openings.admit().is_none(), "one past the bound has no place");
        drop(held);
        assert!(openings.admit().is_some());
    }

    /// Each address is counted as [`counted_as`] says, an address that holds no place has no
    /// entry, and a place refused by the listener's bound takes nothing from a share.
    #[test]
    fn an_address_that_holds_no_opening_place_has_no_entry() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        for (one, other, same) in [
            ("192.0.2.1", "192.0.2.2", false),
            ("192.0.2.1", "::ffff:192.0.2.1", true),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.2", false),
            ("2001:db8::1", "2001:db8::ffff:0:0:1", true),
            ("2001:db8::1", "2001:db8:0:1::1", false),
        ] {
            assert_eq!(counted_as(ip(one)) == counted_as(ip(other)), same, "{one} and {other}");
        }

        let openings = Openings::for_listener().shared_by_address();
        let entries = || openings.by_address.as_ref().unwrap().lock().unwrap().len();
        let held: Vec<_> = (0..MAX_ADDRESS_OPENING).map(|_| openings.admit_from(ip("192.0.2.1")).expect("a place")).collect();
        assert!(!openings.has_room_for(ip("192.0.2.1")) && openings.admit_from(ip("192.0.2.1")).is_none());
        assert!(openings.has_room_for(ip("192.0.2.2")));
        let rest: Vec<_> = (0..MAX_LISTENER_OPENING - MAX_ADDRESS_OPENING).map(|_| openings.admit().unwrap()).collect();
        assert!(openings.admit_from(ip("192.0.2.2")).is_none(), "every place is held");
        assert_eq!(entries(), 1, "an address given no place has an entry");
        let mut held = held.into_iter();
        assert!(held.next().unwrap().advance().is_some());
        assert!(openings.has_room_for(ip("192.0.2.1")), "an admitting place is still counted in the share");
        drop((held, rest));
        assert_eq!(entries(), 0, "an address that holds no place has an entry");
    }

    /// One connection of `dialer`'s admitted in `openings`' places over a pipe of `room` bytes:
    /// the door's side and the dialer's.
    async fn admitted_in(
        openings: &Openings,
        dialer: &SigningKey,
        room: usize,
    ) -> Result<(RelayedConnection<tokio::io::DuplexStream>, RelayedConnection<tokio::io::DuplexStream>), TransportError> {
        let door_key = key(1);
        let door = door_admitting(&door_key, &[2, 3, 4, 5, 6].map(|n| pub_of(&key(n))), Admission::default());
        let (door_io, dial_io) = tokio::io::duplex(room);
        let (responder, offer) = (pub_of(&door_key), CircuitOffer::default());
        let (door_side, dial_side) = tokio::join!(
            RelayedConnection::accept(door_io, &door, openings.admit().expect("an opening place")),
            RelayedConnection::connect(dial_io, dialer, &responder, &offer),
        );
        Ok((door_side?, dial_side?))
    }

    /// How many keys have an entry, how many places are free, and how many turns are.
    fn left(openings: &Openings) -> (usize, usize, usize) {
        let held = openings.admitted.as_ref().unwrap();
        (held.by_peer.lock().unwrap().len(), held.places.available_permits(), held.turns.available_permits())
    }

    /// **A key holding its connections is written nothing more for one more**: once the third
    /// message names it, the circuit closes with no frame after the second. Another key is
    /// admitted in the same moment, and the first again once one of its own ends; a key that
    /// holds none has no entry.
    #[tokio::test]
    async fn a_key_past_its_admitted_connections_is_written_nothing_once_it_is_named() {
        let (door_key, one) = (key(1), key(2));
        let openings = Openings::for_listener().bounding_admitted();
        let mut held = Vec::new();
        for _ in 0..MAX_KEY_ADMITTED {
            held.push(admitted_in(&openings, &one, 4096).await.expect("within the key's bound"));
        }

        let door = door_admitting(&door_key, &[pub_of(&one)], Admission::default());
        let (door_io, mut io) = tokio::io::duplex(4096);
        let place = openings.admit().unwrap();
        let answering = tokio::spawn(async move { RelayedConnection::accept(door_io, &door, place).await.is_ok() });
        let (initiator, opening) = Initiator::open(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(&one),
            &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&door_key)),
            None,
            None,
        )
        .unwrap();
        io.write_all(&opening).await.unwrap();
        let second = read_body(&mut io).await.unwrap().expect("the second message, before the key is known");
        let (_awaiting, third) = initiator.read_second(&second).unwrap();
        io.write_all(&third).await.unwrap();
        let mut after = Vec::new();
        io.read_to_end(&mut after).await.unwrap();
        assert!(after.is_empty(), "written {} bytes once its key was known", after.len());
        assert!(!answering.await.unwrap(), "admitted past its key's bound");

        let beside = admitted_in(&openings, &key(3), 4096).await;
        assert!(beside.is_ok(), "another key was not admitted: {:?}", beside.err());
        assert_eq!(left(&openings).0, 2);
        held.pop();
        held.push(admitted_in(&openings, &one, 4096).await.expect("admitted once one of its own ended"));
        drop((held, beside));
        assert_eq!(left(&openings), (0, MAX_ADMITTED, MAX_AT_ONCE), "a place was not given back");
    }

    /// **A request past those served at once waits, and is served when one ends**: with every
    /// turn held by a request being served, one more is read no further than its first byte and
    /// reaches no handler, whatever connection it is on; it is served once one of them is
    /// answered, and once the task serving one is dropped.
    #[tokio::test]
    async fn a_request_past_those_served_at_once_waits_and_is_served_when_one_ends() {
        let openings = Openings::for_listener().bounding_admitted();
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(Semaphore::new(0));
        let reaches = |n: usize| {
            let entered = Arc::clone(&entered);
            async move {
                let served = async {
                    while entered.load(Ordering::SeqCst) < n {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(5), served).await.expect("a request with a turn was not served");
            }
        };
        let (mut serving, mut asking) = (Vec::new(), Vec::new());
        for n in 0..MAX_AT_ONCE + 2 {
            // Each key makes as many as its share, so all that is waited for is the listener's.
            let (door, conn) = admitted_in(&openings, &key((2 + n / MAX_KEY_AT_ONCE) as u8), 4096).await.expect("admitted");
            let (counted, release) = (Arc::clone(&entered), Arc::clone(&release));
            serving.push(tokio::spawn(async move {
                let answer = |req: Vec<u8>| async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    release.acquire().await.unwrap().forget();
                    req
                };
                door.serve_one_request(answer).await
            }));
            // Longer than the pipe holds, so it is written whole only once it is read.
            asking.push(tokio::spawn(async move { conn.request(&[n as u8; 8192]).await }));
            reaches((n + 1).min(MAX_AT_ONCE)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(entered.load(Ordering::SeqCst), MAX_AT_ONCE, "a request past the bound was served");
        assert!(!asking[MAX_AT_ONCE].is_finished());

        release.add_permits(1);
        reaches(MAX_AT_ONCE + 1).await;
        serving.iter().find(|s| !s.is_finished()).unwrap().abort();
        reaches(MAX_AT_ONCE + 2).await;
        release.add_permits(MAX_AT_ONCE);
        let mut answered = 0;
        for asked in asking {
            answered += usize::from(asked.await.unwrap().is_ok());
        }
        assert_eq!(answered, MAX_AT_ONCE + 1, "every request but the one whose task was dropped");
        for task in serving {
            let _ = task.await;
        }
        assert_eq!(left(&openings), (0, MAX_ADMITTED, MAX_AT_ONCE), "a place or a turn was not given back");
    }

    /// **Each key holds a share of the turns**: with one key's share held by requests being
    /// served and more of its requests waiting, another key's request is served meanwhile; and
    /// the ones that wait are each answered once their key's turns come free.
    #[tokio::test]
    async fn a_key_holds_a_share_of_the_turns_and_another_is_served_meanwhile() {
        let openings = Openings::for_listener().bounding_admitted();
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(Semaphore::new(0));
        let mut asking = Vec::new();
        for n in 0..MAX_AT_ONCE {
            let (door, conn) = admitted_in(&openings, &key(2), 4096).await.expect("admitted");
            let (counted, release) = (Arc::clone(&entered), Arc::clone(&release));
            tokio::spawn(async move {
                let answer = |req: Vec<u8>| async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    release.acquire().await.unwrap().forget();
                    req
                };
                door.serve_one_request(answer).await
            });
            asking.push(tokio::spawn(async move { conn.request(&[n as u8; 8192]).await }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(entered.load(Ordering::SeqCst), MAX_KEY_AT_ONCE, "one key's requests served at once");

        let (door, conn) = admitted_in(&openings, &key(3), 4096).await.expect("admitted");
        let served = tokio::spawn(async move { echo(&door).await });
        let answer = tokio::time::timeout(Duration::from_secs(5), conn.request(b"meanwhile")).await;
        assert_eq!(answer.expect("another key's request waited").unwrap(), b"echo:meanwhile");
        assert!(served.await.unwrap());
        assert_eq!(entered.load(Ordering::SeqCst), MAX_KEY_AT_ONCE);

        release.add_permits(MAX_AT_ONCE);
        for (n, asked) in asking.into_iter().enumerate() {
            let answer = tokio::time::timeout(Duration::from_secs(5), asked).await.expect("a request that waited was not served");
            assert_eq!(answer.unwrap().expect("a request that waited failed"), [n as u8; 8192]);
        }
    }

    /// **A request whose turn is given back waits without one, and one wait is held on a link**:
    /// more requests than a key has turns wait at once with every turn free, and an ordinary one
    /// is served beside them. One that is let answer is answered, and its link carries another. A
    /// second request on a link whose first waits ends it, nothing being written and what served
    /// the first being dropped; so does the far side's close.
    #[tokio::test]
    async fn a_request_whose_turn_is_given_back_waits_without_one_and_a_second_ends_its_link() {
        const WAITING: usize = 2 * MAX_KEY_AT_ONCE;
        let openings = Openings::for_listener().bounding_admitted();
        let (alive, release) = (Arc::new(()), Arc::new(Semaphore::new(0)));
        let (mut serving, mut conns) = (Vec::new(), Vec::new());
        for _ in 0..WAITING {
            let (door, conn) = admitted_in(&openings, &key(2), 4096).await.expect("admitted");
            let (alive, release) = (Arc::clone(&alive), Arc::clone(&release));
            serving.push(tokio::spawn(async move {
                let waits = |req: Vec<u8>, turn: Option<Turn>| async move {
                    let _alive = alive;
                    turn.expect("a turn at a listener that bounds them").give_back();
                    release.acquire().await.unwrap().forget();
                    Some(req)
                };
                let first = door.serve_one_request_in_turn(waits).await;
                (first, door.serve_one_request(|req| async move { req }).await)
            }));
            conn.inner.lock().await.send_parts(parts_of(b"first").unwrap(), None).await.unwrap();
            conns.push(conn);
        }
        let settles = |n: usize| {
            let alive = Arc::clone(&alive);
            async move {
                let settled = async {
                    // This task's two, and one for each that waits.
                    while Arc::strong_count(&alive) != n + 2 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(5), settled).await.expect("as many wait as should");
            }
        };
        let turns_free = async || {
            let free = async {
                while left(&openings).2 < MAX_AT_ONCE {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), free).await.expect("a waiting request held a turn");
        };
        settles(WAITING).await;
        turns_free().await;
        let (door, beside) = admitted_in(&openings, &key(2), 4096).await.expect("admitted");
        let served = tokio::spawn(async move { echo(&door).await });
        assert_eq!(beside.request(b"beside").await.unwrap(), b"echo:beside");
        assert!(served.await.unwrap());

        // A second request where the first waits, and a close.
        let (second, closes) = (conns.pop().unwrap(), conns.pop().unwrap());
        second.inner.lock().await.send_parts(parts_of(b"second").unwrap(), None).await.unwrap();
        assert!(second.inner.lock().await.read_message(None, None).await.ok().flatten().is_none(), "a second was answered");
        drop(closes);
        for _ in 0..2 {
            assert!(!serving.pop().unwrap().await.unwrap().0.unwrap(), "the link stood");
        }
        settles(WAITING - 2).await;

        release.add_permits(WAITING);
        for (conn, serving) in conns.into_iter().zip(serving) {
            assert_eq!(conn.inner.lock().await.read_message(None, None).await.unwrap().unwrap(), b"first");
            assert_eq!(conn.request(b"next").await.unwrap(), b"next");
            let (first, next) = serving.await.unwrap();
            assert!(first.unwrap() && next.unwrap());
        }
        drop(beside);
        assert_eq!(left(&openings), (0, MAX_ADMITTED, MAX_AT_ONCE), "a place or a turn was not given back");
    }

    /// Send a request of `frames` full frames and one more on `conn`, waiting `each` before
    /// every frame after the first, and stopping after `sent` of them, half of the next begun.
    async fn send_slowly(conn: &RelayedConnection<tokio::io::DuplexStream>, frames: usize, each: Duration, sent: usize) {
        let mut carried = conn.inner.lock().await;
        let parts = parts_of(&vec![7; frames * kotton_wire::handshake::MAX_FRAME_PLAINTEXT]).unwrap();
        for (n, part) in parts.into_iter().enumerate() {
            if n > 0 {
                tokio::time::sleep(each).await;
            }
            let frame = carried.channel.seal(&part).unwrap();
            let cut = if n < sent { frame.len() } else { frame.len() / 2 };
            // The far side may have closed by now.
            if carried.stream.as_mut().unwrap().write_all(&frame[..cut]).await.is_err() || n >= sent {
                return;
            }
        }
    }

    /// **A request whose bytes stop arriving is closed on at the limit and gives its place and
    /// its turn back**, whether it stops at its first byte or partway through a frame; so is one
    /// that keeps arriving past [`REQUEST_WAIT`], and so is an answer that is not read. An idle
    /// connection has no limit, a request that arrives slowly is served, and one that is served
    /// for an hour is answered.
    #[tokio::test(start_paused = true)]
    async fn a_request_that_stops_arriving_is_closed_on_and_gives_its_place_back() {
        const ROOM: usize = 128 * 1024;
        let openings = Openings::for_listener().bounding_admitted();
        let echo_slowly = |wait| move |req: Vec<u8>| async move {
            tokio::time::sleep(wait).await;
            req
        };
        let free = (0, MAX_ADMITTED, MAX_AT_ONCE);

        // It arrives over eighty seconds, after an idle hour, and is served for one.
        let (door, conn) = admitted_in(&openings, &key(2), ROOM).await.unwrap();
        let started = tokio::time::Instant::now();
        let hour = Duration::from_secs(3600);
        let served = tokio::spawn(async move { door.serve_one_request(echo_slowly(hour)).await });
        tokio::time::sleep(hour).await;
        send_slowly(&conn, 4, Duration::from_secs(20), usize::MAX).await;
        let answer = conn.inner.lock().await.read_message(None, None).await.unwrap();
        assert_eq!(answer.map(|a| a.len()), Some(4 * kotton_wire::handshake::MAX_FRAME_PLAINTEXT));
        assert!(served.await.unwrap().unwrap() && started.elapsed() > 2 * hour);
        drop(conn);
        assert_eq!(left(&openings), free);

        // It stops: at the first byte, and partway through its second frame.
        for (stops_after, closed_at) in [(None, REQUEST_FRAME_WAIT), (Some(1), REQUEST_FRAME_WAIT)] {
            let (door, conn) = admitted_in(&openings, &key(2), ROOM).await.unwrap();
            let started = tokio::time::Instant::now();
            match stops_after {
                None => conn.inner.lock().await.stream.as_mut().unwrap().write_all(&[0]).await.unwrap(),
                Some(sent) => send_slowly(&conn, 4, Duration::ZERO, sent).await,
            }
            assert!(door.serve_one_request(echo_slowly(Duration::ZERO)).await.is_err(), "served half a request");
            assert!(door.is_broken(), "the link stands");
            assert!(started.elapsed() >= closed_at && started.elapsed() < closed_at + Duration::from_secs(1));
            assert_eq!(left(&openings).2, MAX_AT_ONCE, "the turn was kept");
            drop(door);
            assert_eq!(left(&openings), free);
        }

        // It keeps arriving, a frame inside each wait, for longer than the whole may take.
        let (door, conn) = admitted_in(&openings, &key(2), ROOM).await.unwrap();
        let started = tokio::time::Instant::now();
        let sending = tokio::spawn(async move { send_slowly(&conn, 40, Duration::from_secs(29), usize::MAX).await });
        assert!(door.serve_one_request(echo_slowly(Duration::ZERO)).await.is_err(), "read past the whole's wait");
        assert!(started.elapsed() >= REQUEST_WAIT && started.elapsed() < REQUEST_WAIT + Duration::from_secs(1));
        drop(door);
        sending.await.unwrap();

        // Its answer is longer than the pipe holds, and the far side reads none of it.
        let (door, conn) = admitted_in(&openings, &key(2), ROOM).await.unwrap();
        send_slowly(&conn, 0, Duration::ZERO, usize::MAX).await;
        assert!(door.serve_one_request(|_| async { vec![7; 4 * ROOM] }).await.is_err(), "the answer was not read");
        drop(door);
        assert_eq!(left(&openings), free);
    }

    /// A circuit that sends nothing is closed on once the first frame's wait runs out, and
    /// is written nothing; its place in the openings is free again.
    #[tokio::test(start_paused = true)]
    async fn a_silent_circuit_is_closed_on_after_the_wait_having_been_written_nothing() {
        let door = door_admitting(&key(20), &[pub_of(&key(21))], Admission::default());
        let openings = Openings::default();
        let held: Vec<_> = (0..MAX_OPENING - 1).map(|_| openings.admit().unwrap()).collect();
        let (s_io, mut c_io) = tokio::io::duplex(1024);
        let opening = openings.admit().expect("the last place");
        assert!(openings.admit().is_none());
        let started = tokio::time::Instant::now();
        let server =
            tokio::spawn(async move { RelayedConnection::accept(s_io, &door, opening).await });
        let mut written = Vec::new();
        c_io.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty());
        assert!(server.await.unwrap().is_err());
        assert!(started.elapsed() >= FIRST_FRAME_WAIT);
        assert!(openings.admit().is_some(), "the place is free again");
        drop(held);
    }

    /// A circuit that sends a whole first frame and then nothing is closed on once
    /// [`ADMIT_WAIT`] has run from its start, though no single read has a wait of its own;
    /// it is written only the second message, and its admitting place is free again.
    #[tokio::test(start_paused = true)]
    async fn a_circuit_that_stalls_after_its_first_frame_is_closed_on_at_the_admit_wait() {
        let (door_key, dialer_key) = (key(22), key(23));
        let door = door_admitting(&door_key, &[pub_of(&dialer_key)], Admission::default());
        let openings = Openings::default();
        let place = openings.admit().unwrap();
        let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
        let started = tokio::time::Instant::now();
        let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place).await });
        open_and_stall(&mut c_io, &door_key, &dialer_key).await;
        assert!(server.await.unwrap().is_err());
        assert!(started.elapsed() >= ADMIT_WAIT);
        assert!(started.elapsed() < ADMIT_WAIT + FIRST_FRAME_WAIT);
        let mut rest = Vec::new();
        c_io.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "nothing after the second message: {} bytes", rest.len());
        let held: Vec<_> = (0..MAX_ADMITTING)
            .map(|_| openings.admitting.clone().try_acquire_owned().expect("every admitting place free"))
            .collect();
        drop(held);
    }

    /// No message the byte stream sends is longer than one channel frame: a write of many
    /// frames' worth leaves as several messages, in order and whole.
    #[tokio::test]
    async fn no_message_is_longer_than_one_channel_frame() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let (mut lens, mut got) = (Vec::new(), Vec::new());
            while let Some(Ok(m)) = futures::StreamExt::next(&mut ws).await {
                if let Message::Binary(b) = m {
                    lens.push(b.len());
                    got.extend(b);
                }
            }
            (lens, got)
        });
        let (ws, _) = connect_async(format!("ws://{addr}")).await.unwrap();
        let mut stream = WsByteStream::new(ws);
        let sent: Vec<u8> = (0..3 * MAX_MESSAGE + 5).map(|i| i as u8).collect();
        stream.write_all(&sent).await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let (lens, got) = server.await.unwrap();
        assert!(lens.iter().all(|&n| n <= MAX_MESSAGE), "{lens:?}");
        assert_eq!(got, sent);
    }

    /// A coming the relay never answers holds its opening place for [`DIAL_BACK_WAIT`] and
    /// then lets it go, having sent nothing on.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_dial_back_lets_its_place_go_at_its_wait() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Takes the connection and never answers the upgrade.
        let silent = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(tcp);
        });
        let door = Arc::new(door_admitting(&key(24), &[], Admission::default()));
        let openings = Openings::default();
        let held: Vec<_> = (0..MAX_OPENING - 1).map(|_| openings.admit().unwrap()).collect();
        let place = openings.admit().expect("the last place");
        let (out, mut admitted) = mpsc::channel(1);
        let started = tokio::time::Instant::now();
        let relay = x25519_dalek::PublicKey::from(&StaticSecret::from([0x22; 32]));
        let answering = tokio::spawn(answer_circuit(
            async move { relay_channel::come(&format!("ws://{addr}"), &relay, [0xc1; 32]).await },
            door,
            place,
            out,
        ));
        tokio::task::yield_now().await;
        assert!(openings.admit().is_none(), "the dial-back holds its place");
        answering.await.unwrap();
        assert!(started.elapsed() >= DIAL_BACK_WAIT);
        assert!(openings.admit().is_some(), "and lets it go");
        assert!(admitted.recv().await.is_none(), "nothing was sent on");
        drop(held);
        silent.abort();
    }

    /// At most [`MAX_ADMITTING`] circuits are held past their first frame and before
    /// admission; one more, its first frame whole and under the door's key, is closed on
    /// having been written nothing, and does not hold an opening place.
    #[tokio::test(start_paused = true)]
    async fn a_reservation_holds_at_most_its_bound_of_circuits_being_admitted() {
        let (door_key, dialer_key) = (key(25), key(26));
        let door = Arc::new(door_admitting(&door_key, &[pub_of(&dialer_key)], Admission::default()));
        let openings = Openings::default();
        let mut stalled = Vec::new();
        for _ in 0..MAX_ADMITTING {
            let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
            let (door, place) = (Arc::clone(&door), openings.admit().unwrap());
            let server = tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place).await });
            open_and_stall(&mut c_io, &door_key, &dialer_key).await;
            stalled.push((server, c_io));
        }

        let (s_io, mut c_io) = tokio::io::duplex(64 * 1024);
        let place = openings.admit().expect("an opening place is free");
        let one_more = {
            let door = Arc::clone(&door);
            tokio::spawn(async move { RelayedConnection::accept(s_io, &door, place).await })
        };
        let (_, opening) = Initiator::open(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(&dialer_key),
            &kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&door_key)),
            None,
            None,
        )
        .unwrap();
        c_io.write_all(&opening).await.unwrap();
        assert!(one_more.await.unwrap().is_err(), "one past the bound is closed on");
        let mut written = Vec::new();
        c_io.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "and written nothing: {} bytes", written.len());
        let opening_places: Vec<_> = (0..MAX_OPENING)
            .map(|_| openings.admit().expect("no opening place is held by a circuit being admitted"))
            .collect();
        drop(opening_places);

        for (server, _c_io) in stalled {
            assert!(server.await.unwrap().is_err(), "each stalled circuit expires");
        }
    }

    /// **A relay key held that is no key dials nothing.** 32 bytes that are no Ed25519 point (y = 2
    /// has no x) are held for the relay at an address that counts the connections made to it: the
    /// stand is `NoKey`, not short of a channel, and no connection was made.
    #[tokio::test]
    async fn a_stand_holding_a_key_that_is_no_key_dials_nothing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let made = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&made);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let mut no_key = [0u8; 32];
        no_key[0] = 2;
        assert!(relay_channel::held_key(&no_key).is_err(), "the bytes are a key");
        let stood = RelayClient::new(&format!("http://{addr}"), key(1)).holding(Some(no_key)).reserve().await;
        assert!(matches!(stood, Err(relay_channel::NotStood::NoKey(_))), "{:?}", stood.err());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 0, "a connection was made");
    }
}
