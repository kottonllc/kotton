// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay admission keys a device holds, by relay: a device presents its
//! relay's admission tag, and the reach row sets the rule.
//!
//! A relay whose operator narrowed its rule admits a request only with a tag
//! under a key it reads (`kotton_net::rendezvous::AdmissionKey`). Every place
//! this device makes a reservation, opens a circuit, looks up an address or
//! pushes one asks this keyring for the key it holds for **that** relay, and
//! presents a tag under it. A device holding no key for a relay presents none,
//! which a relay admitting anyone does not ask for.
//!
//! **A key that stands, and the key that opens** (kotton-protocol, "A relay's rule
//! tells one who stands from one who opens"). A relay's narrowed rule reads three
//! keys: *mine* and *invited* let their holder stand and open, and the key that
//! opens lets its holder open and nothing else. Every stand and every meeting at a
//! relay presents the key that stands of the one it is for, and never the key that
//! opens there ([`RelayKeyring::standing_key`]): a person's, for that person's
//! standing, doors and meetings; the node's, held under [`THE_NODE`], for a node
//! that holds no people. A person who holds no key that stands presents none. The
//! key offered on, in a person's reach note and to their other devices, is the key
//! that opens and no other ([`RelayKeys::offer`]).
//!
//! **Whose key, and the one stand that reads across people** ([`StandsAs`]). No
//! stand, meeting or dial presents a key chosen across the people a node holds,
//! but one: the node's own standing at a node that holds people, which has no
//! person of its own yet, presents the highest-ranked key that stands any person
//! there holds ([`RelayKeyring::present_at`], [`StandsAs::TheMachinesPick`]).
//!
//! **Where the keys come from, and nothing else puts them here:**
//!
//! - the operator's own desktop, which minted them and keeps them sealed
//!   beside the operator credential (`kuserd`'s `agent::operator`);
//! - another of the person's own devices, in its answer to `NodeRelay`
//!   ([`RelayAdmission`], with an `offer` or without one) — and only one the narrowest of the
//!   person's rows for its key says is *full* ([`offers_from`]);
//! - a vault, to its tenant, in its answer to `NodeRelay` (the key that opens,
//!   no `offer`);
//! - a relay's invite, which the person stood this device there with — kept
//!   sealed in their store by `kuserd` and held again from it after a restart
//!   ([`RelayKeyring::hold_invited`]): *invited*, and with it the key that opens
//!   to offer on.
//!
//! A contact's key for their operator's relay rides on the card, in the reach
//! note, and is read from there at delivery; it is not copied here, so it is
//! never handed on to this person's own devices as if it were theirs.
//!
//! **Held in memory only.** Nothing here is written to disk: the desktop's
//! sealed record and the person's sealed invite are the durable copies, and
//! every other holder learns its key again at its next connect. Ranked tiers:
//! *mine* kept here is never replaced, an invite the person stood this device
//! with replaces what another device handed, and a key that stands is never
//! replaced by the key that opens.
//!
//! **What another of the person's own devices hands is a key to try, and the
//! relay says which key stands** (kotton-protocol, "What a device does when its
//! stand is not admitted"). A device that holds no key that stands at a relay
//! holds the first pair one of its person's own full devices hands it for that
//! relay. A device that holds one keeps it. Of the pairs each device handed it
//! keeps the last, the pair held among them, by person and by the relay's key,
//! never by an address a peer named ([`RelayKeyring::to_try_at`]). Where the
//! relay answers a stand not admitted, in a channel completed under its own key,
//! the device stands once more under each other key that a device last handed
//! the person whose key was refused for that relay, newest handed first, one
//! stand for each key, and the first the relay admits
//! takes the place of the key it refused, with the key to pass on handed
//! beside it, where that key is still the one held ([`RelayKeyring::admitted`]);
//! where the relay admits none, what was held stays held. Nothing beside a key says
//! which of two is the later: no count and no time. *Mine* kept here is never
//! replaced so. A key to try that has not been tried is in memory only; one the
//! relay admitted in place of an invite is sealed in the invite's place by
//! whoever keeps that record ([`RelayKeyring::seal_admitted_with`]).
//!
//! An operator's device
//! that is also a tenant of its own vault keeps
//! presenting the key its own rule reads under *only my devices* — at its own
//! relay, *mine* is chosen before anything its vault handed it
//! ([`RelayKeyring::at_supplied_address`], for a delivery and a dial for a person
//! alike; and for a dial with the operator's credential in hand,
//! [`RelayKeyring::dialing_supplied_address`]).
//!
//! **Its own relay is read from its own records, and there are two**: the
//! relay this device stands at (`config relay set`), and every relay its
//! person operates, at the address their sealed operator credential names
//! ([`RelayKeyring::hold_as_operator`]). An operator's desktop need not stand
//! at the relay it operates to be that relay's operator's device: taking its
//! own vault's offer meets the vault at that relay, and the relay's *only my
//! devices* reads *mine* there.

use kotton_net::rendezvous::AdmissionKey;
use kotton_schemas::membership::Posture;
use kotton_wire::ipc::SecretText;
use kotton_wire::rendezvous::RelayAdmission;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Which key a device presents at a relay, and where it came from. Ordered:
/// a key of a higher rank is never replaced by one of a lower. What the person
/// did on this device — an invite they stood it at the relay with, a credential
/// it keeps — ranks above what another party's answer handed it. A key another
/// of the person's own devices hands replaces none of these by its rank: it is
/// held only where no key that stands is, and otherwise takes a key's place
/// only once the relay has refused that key and admitted it
/// ([`RelayKeyring::admitted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// The key that opens and nothing else, handed by a vault to its tenant:
    /// presented to open a door there, and never to stand.
    Opens,
    /// A key that stands, handed by another of the person's own devices:
    /// *mine* where the person operates the relay, *invited* where they were
    /// invited to it. Held where this device held no key that stands there;
    /// replaced by a later pair handed only once the relay refused it and
    /// admitted that pair.
    Learned,
    /// The key the people an operator invites hold, from a relay's invite the
    /// person stood this device at the relay with. It replaces what another
    /// device handed, so an invite stood at is presented at once. A pair
    /// another of the person's devices handed takes its place only once the
    /// relay refused it and admitted that pair, which then stands in the
    /// invite's sealed record as the invite did.
    Invited,
    /// The operator's own devices' key, from the sealed record this device
    /// keeps itself. Nothing a peer answers replaces it.
    KeptMine,
}

/// What this device holds for one person at one relay.
#[derive(Clone, Debug, Default)]
pub struct RelayKeys {
    /// The key presented there, and which one it is.
    pub present: Option<(AdmissionKey, Tier)>,
    /// The key that opens, held beside a key that stands — the operator's
    /// *mine* or an invited person's *invited* — to offer on: what the person's
    /// reach note hands their contacts, and what they hand another of their own
    /// devices. Never a key that stands, and never set from a vault's answer.
    pub offer: Option<AdmissionKey>,
    /// The address the person's own operator record names for this relay,
    /// when the keys are held as its operator from that record
    /// ([`RelayKeyring::hold_as_operator`]). An address there is this person's
    /// own relay by their own record, as the relay this device stands at is.
    /// Never set from anything a peer, a contact or an invite said.
    pub operated_at: Option<String>,
}

/// The name the keyring holds a node's own keys under: a vault's, which is no
/// person's. A node that holds people holds none under it, and no stand, meeting or
/// dial there reads it.
pub const THE_NODE: &str = "";

/// Whose relay key a stand or a meeting presents: there are three answers and no
/// other. Each reads the key that stands, never the key that opens
/// ([`RelayKeyring::standing_key`]); after a refusal a stand tries only what was
/// handed to the one it stands as ([`RelayKeyring::to_try_at`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StandsAs {
    /// A person: a person's standing, each of their contacts' doors, and their
    /// meetings. They present the key they hold, and none where they hold none.
    Person(String),
    /// The node itself, under [`THE_NODE`]: the standing of a node that holds no
    /// people (a vault), every door it holds for another, and its invites. No key
    /// held under a person's name is read.
    Node,
    /// The highest-ranked key that stands any person on the node holds for the
    /// relay ([`RelayKeyring::present_at`]): the node's own standing at a node that
    /// holds people, which has no person of its own yet, and nothing else.
    TheMachinesPick,
}

impl StandsAs {
    /// The name the keyring holds this one's keys under: the person's, or
    /// [`THE_NODE`]; none for the machine's pick, which is read across every name.
    pub fn name(&self) -> Option<&str> {
        match self {
            StandsAs::Person(person) => Some(person),
            StandsAs::Node => Some(THE_NODE),
            StandsAs::TheMachinesPick => None,
        }
    }
}

/// What a device presented at a relay, by kind and never by key: what it can
/// say of a refusal there from its own knowledge, since the relay answers every
/// refusal with one answer in its channel, not admitted, and says nothing more
/// ([`RefusedAtTheRelay`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presented {
    /// No key: none of this device's own was chosen for the address dialled,
    /// and none was handed. Says nothing of what the device holds for the
    /// relay elsewhere: at an address another party supplied, its own keys are
    /// never presented.
    Nothing,
    /// The key another party handed for this one dial, at an address that
    /// party supplied. Made now by one dial only: a relayed dial to a paired
    /// node's relay with the key that node handed (`dialer`, through
    /// [`RelayKeyring::at_supplied_address`] or
    /// [`RelayKeyring::dialing_supplied_address`]), which reads the key and
    /// never this kind. No first contact presents a key, so no refusal a
    /// ceremony reads ([`RefusedAtTheRelay`]) carries it today; its copy is kept
    /// for the dial that would.
    Handed,
    /// A key this device holds for the relay, of this tier.
    Held(Tier),
}

/// The key a dial or a reservation presents at a relay, with what it is
/// ([`Presented`]): one value, so what is presented and what is said of it
/// cannot disagree.
#[derive(Clone, Debug)]
pub struct Presenting {
    key: Option<AdmissionKey>,
    what: Presented,
}

impl Presenting {
    /// The key another party handed for this dial, or nothing when it handed
    /// none.
    pub fn handed(key: Option<AdmissionKey>) -> Self {
        let what = if key.is_some() { Presented::Handed } else { Presented::Nothing };
        Self { key, what }
    }

    /// A key this device holds, of its tier, or nothing when it holds none.
    pub fn held(held: Option<(AdmissionKey, Tier)>) -> Self {
        match held {
            Some((key, tier)) => Self { key: Some(key), what: Presented::Held(tier) },
            None => Self::handed(None),
        }
    }

    /// The key presented, if any.
    pub fn key(&self) -> Option<&AdmissionKey> {
        self.key.as_ref()
    }

    /// The key presented, if any, taken.
    pub fn into_key(self) -> Option<AdmissionKey> {
        self.key
    }

    /// What was presented.
    pub fn what(&self) -> Presented {
        self.what
    }
}

/// Which first contact a relay refused: what was being met there, so the
/// person can be told which invite admits them at that relay. A first contact
/// is refused only where its holder stands: a joiner opens a ceremony's door
/// for strangers and presents no key, so the relay refuses no joiner's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstContact {
    /// A contact's spoken code, at the relay this device stands at.
    SpokenCode,
}

/// A relay refused what this device presented on a first contact's
/// reservation: not admitted, the one answer it gives every refusal, inside its
/// channel. Typed, so the reservation that met it stops at once instead of waiting for
/// the other side, and the person is told from this device's own knowledge what
/// it presented there and which invite admits it.
///
/// It says the relay *refused*, never what the relay's rule is: not admitted
/// carries no reason. Where the device holds the relay's key, the answer came
/// in a channel that proved that key; a channel that delivers another key is
/// not that relay, and nothing it does is read as a refusal
/// (`TransportError::AnotherKey`). Where it holds none, a joiner at first
/// contact, the answer is that of whatever completed the channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedAtTheRelay {
    /// The relay's address, as it was dialled.
    pub url: String,
    /// What this device presented there.
    pub presented: Presented,
    /// What was being met there.
    pub meeting: FirstContact,
}

impl RefusedAtTheRelay {
    /// `e` as a refusal by the relay at `url`, if it is one: the variant not
    /// admitted, answered inside the relay's channel to a stand
    /// (`kotton_net::transport::rendezvous_reserve`), and no other. It is read
    /// as a refusal for a stand only: a joiner's open carries no tag, so to it
    /// not admitted is a ceremony's door not standing yet, which it waits out. Every other failure, a channel under another key and an upgrade
    /// answered with any status among them, is not a refusal, and is `None`.
    pub fn of(
        e: &kotton_sys::net::TransportError,
        url: &str,
        presenting: &Presenting,
        meeting: FirstContact,
    ) -> Option<Self> {
        not_admitted(e).then(|| Self {
            url: url.to_string(),
            presented: presenting.what(),
            meeting,
        })
    }
}

/// Whether `e` is a relay's answer not admitted, read inside its channel, and
/// no other failure: a channel under another key than the one held, an upgrade
/// answered with a status, a wait run out and *full* are each something else.
pub fn not_admitted(e: &kotton_sys::net::TransportError) -> bool {
    matches!(e, kotton_sys::net::TransportError::AuthenticationFailed(_))
}

impl std::fmt::Display for RefusedAtTheRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self.presented {
            Presented::Nothing => "no key",
            Presented::Handed => "the key handed for this dial",
            Presented::Held(Tier::Opens) => "the key that opens",
            Presented::Held(Tier::Invited) => "invited",
            Presented::Held(Tier::Learned) => "a key that stands, learned",
            Presented::Held(Tier::KeptMine) => "mine, kept",
        };
        write!(f, "the relay at {} refused what this device presented there ({what}) — nothing was shared", self.url)
    }
}

impl std::error::Error for RefusedAtTheRelay {}

/// A relay as this keyring names it: the key it proved, 32 bytes.
/// Never its address — two spellings of one address are one relay, one relay at
/// a new address is the same relay, and nothing here compares URLs.
pub type RelayId = [u8; 32];

/// A relay's key as the wire and the device's configuration spell it — 64 hex —
/// read as a [`RelayId`]; `None` for no key, or text that is not one. A relay
/// recorded with no key has no slot here, so nothing is held or presented for it.
pub fn relay_id(hex_key: Option<&str>) -> Option<RelayId> {
    hex::decode(hex_key?.trim()).ok()?.try_into().ok()
}

/// Every relay key this device holds, **by person and by relay**. Cloning
/// shares.
///
/// By person because a device can serve more than one, and a key is one
/// person's: what one person's note offers, what one person's own devices are
/// handed, what one person's stands, doors, meetings, deliveries and dials present
/// are read for that person alone ([`Self::standing_key`], [`Self::offer_for`],
/// [`Self::for_own_device`], [`Self::at_supplied_address`]). A node's own keys are
/// held under [`THE_NODE`]. One stand still reads across people: the node's own
/// standing at a node that holds people presents the highest-ranked key that stands
/// any person there holds ([`Self::present_at`]).
///
/// By relay means by the relay's key ([`RelayId`]). Whoever holds keys for a
/// relay and whoever presents them there meet at the key the relay proved, so a
/// relay's URL typed one way at `enrol` and another at `config relay set`
/// is still one relay; and a relay nobody recorded a key for has no slot.
#[derive(Clone, Default)]
pub struct RelayKeyring {
    held: Arc<RwLock<HashMap<(String, RelayId), RelayKeys>>>,
    /// The last pair each of the person's own full devices handed for a relay,
    /// by person and by the relay's key, and nothing earlier: the pair held
    /// among them where a device handed it, so it is still that device's last
    /// once an invite is stood in its place. The keys to try when the relay
    /// refuses the one held ([`Self::to_try_at`]). In memory only.
    to_try: Arc<RwLock<HashMap<(String, RelayId), ToTry>>>,
    /// Who keeps a pair the relay admitted in place of a key held, before it is
    /// held ([`Self::seal_admitted_with`]).
    seal: Arc<RwLock<Option<SealAdmitted>>>,
    /// What each paired node told a person about the relay it reserves at,
    /// kept per (person, node): the relay's key, the address it named, and the
    /// admission key **that node handed over**, if any. A relayed dial to that
    /// node, at that address, presents that key and no other
    /// ([`Self::present_for_peer`]) — the reach rule: *mine*, and any key this person holds as their
    /// own, is never selected by anything a peer said.
    reached_by: Arc<RwLock<HashMap<Reach, PeerRelay>>>,
    /// The same, for the dials made with an operator's credential in hand: what
    /// each paired node told one of those dials, kept per (operator, node) apart
    /// from what it told that person's dials for people. A dial of one kind
    /// presents nothing the other kind was handed
    /// ([`Self::handed_on_a_dial_in_hand`]). In memory only.
    reached_in_hand: Arc<RwLock<HashMap<Reach, PeerRelay>>>,
}

/// Which kind of dial a node's answer came to, and so which record keeps it: a
/// dial for a person, or a dial with an operator's credential in hand.
#[derive(Clone, Copy)]
enum DialKind {
    ForPeople,
    InHand,
}

/// One node's answer about where it reserves, as [`RelayKeyring::learn_proven`] kept it.
#[derive(Clone)]
struct PeerRelay {
    relay: RelayId,
    url: String,
    /// The key that node handed this person to present at its relay.
    handed: Option<AdmissionKey>,
}

/// Whose answer, from which node: a person, and the node's public key.
type Reach = (String, [u8; 32]);

/// What keeps a pair the relay admitted in place of the key `user` held there.
/// Asked before the pair is held, so nothing hands the pair on before its
/// record has it.
///
/// `(user, relay, refused, key that stands, key to pass on)`: the record is to
/// take the pair only where it still holds `refused`, the key the relay refused.
pub type SealAdmitted = Arc<dyn Fn(&str, &RelayId, &AdmissionKey, &AdmissionKey, Option<&AdmissionKey>) + Send + Sync>;

/// The pairs kept at one person's slot for one relay: the last each device handed,
/// one for each device that handed one, newest handed first ([`RelayKeyring::to_try`]).
/// Two devices that handed one key each have their pair here.
type ToTry = Vec<Handed>;

/// One pair a device handed for a relay, the last it handed ([`RelayKeyring::to_try`]).
#[derive(Clone)]
struct Handed {
    key: AdmissionKey,
    offer: Option<AdmissionKey>,
    /// The device that handed it: each of the person's devices has one pair
    /// here, the last it handed, whether or not it is the pair held.
    from: [u8; 32],
}

/// A key to stand under once more at a relay that refused the key held there:
/// the key it would take the place of, the key, and the one the stand was for who
/// holds the key refused there and was handed this key — or, for the machine's
/// pick, each person on this machine who does — with the key to pass on handed to
/// them with it ([`RelayKeyring::to_try_at`]). Its `Debug` names no key.
#[derive(Clone)]
pub struct Trial {
    refused: AdmissionKey,
    key: AdmissionKey,
    whose: Vec<(String, Option<AdmissionKey>)>,
}

impl Trial {
    /// The key to stand under.
    pub fn key(&self) -> &AdmissionKey {
        &self.key
    }
}

impl std::fmt::Debug for Trial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Trial(<redacted>)")
    }
}

impl std::fmt::Debug for RelayKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayKeyring(<redacted>)")
    }
}

/// A node's answer, where it may be acted on: one that carries an `offer` is
/// a false answer unless the node `offers` ([`offers_from`]), and teaches no key.
fn honest(admission: Option<&RelayAdmission>, offers: bool) -> Option<&RelayAdmission> {
    admission.filter(|a| {
        let honest = a.offer.is_none() || offers;
        if !honest {
            tracing::warn!("a paired node that is no full device of this person's offered a relay key; nothing learned");
        }
        honest
    })
}

/// Whether the relay at `url` proved `relay`, its key held: what makes a paired
/// node's word on where it reserves safe to act on ([`RelayKeyring::learn_proven`]).
async fn proved_at(url: &str, relay: &RelayId) -> bool {
    match crate::relay_key::prove_relay(url, Some(relay)).await {
        Ok(crate::relay_key::Proved::Held) => true,
        other => {
            tracing::info!(url, answer = ?other.err(), "a paired node named a relay its address did not prove; nothing learned");
            false
        }
    }
}

/// The choice behind [`RelayKeyring::at_supplied_address`] and
/// [`RelayKeyring::dialing_supplied_address`]: at this device's own relay by
/// its own record — the relay it stands at, `own_url` and `own_relay`, or a
/// relay its person operates at the address their credential names,
/// `operated` — `own` of its key before what was `handed`; anywhere else, what
/// was `handed` and nothing of this device's.
fn supplied(
    dialing: &str,
    handed: Option<AdmissionKey>,
    own_url: &str,
    own_relay: Option<&RelayId>,
    operated: Option<RelayId>,
    own: impl Fn(&RelayId) -> Option<(AdmissionKey, Tier)>,
) -> Presenting {
    let stood = own_relay.filter(|_| kotton_schemas::membership::same_relay_address(dialing, own_url)).copied();
    match stood.into_iter().chain(operated).find_map(|r| own(&r)) {
        Some(held) => Presenting::held(Some(held)),
        None => Presenting::handed(handed),
    }
}

/// Whether an `offer` is learned from a key, by what a person's rows say of it:
/// `answer` is [`crate::daemon::db::paired_posture_for_user`]'s, the narrowest
/// of the person's rows for the key. One of the person's own devices that holds
/// their keys — *full*, or a row recorded before postures were, which is one
/// (the issuer of the device it enrolled is written so) — is; no row is not,
/// and any other text is not, a posture this build does not recognise
/// included. Both ends read it: `kuserd`'s `NodeRelay` arm hands an `offer`
/// only to an asker of whom this says yes, and the dialling end learns one only
/// from a node of whom it says yes ([`crate::dialer::WhatKeyIs`]). A vault
/// hands none to anyone, so an `offer` from a cosigner or a blind storage is a
/// false answer — and either may be a host's machine.
pub fn offers_from(answer: Option<Option<&str>>) -> bool {
    match answer {
        None => false,
        Some(None) => true,
        Some(Some(p)) => p == Posture::Full.as_str(),
    }
}

fn slot(user: &str, relay: &RelayId) -> (String, RelayId) {
    (user.to_string(), *relay)
}

impl RelayKeyring {
    /// The machine's pick at `relay`: the highest-ranked key that stands any
    /// person here holds for it. Never the key that opens alone, which the relay
    /// does not let stand. Read by one stand and nothing else: the node's own
    /// standing at a node that holds people ([`StandsAs::TheMachinesPick`]).
    pub fn present_at(&self, relay: &RelayId) -> Option<AdmissionKey> {
        self.presented_at(relay).map(|(key, _)| key)
    }

    /// [`Self::present_at`], with the tier of the key it chose.
    pub fn presented_at(&self, relay: &RelayId) -> Option<(AdmissionKey, Tier)> {
        self.held
            .read()
            .unwrap()
            .iter()
            .filter(|((_, r), _)| r == relay)
            .filter_map(|(_, k)| k.present.clone())
            .filter(|(_, tier)| *tier > Tier::Opens)
            .max_by_key(|(_, tier)| *tier)
    }

    /// The key `user` holds for `relay`, of any tier, the key that opens
    /// included, if they hold one: what a delivery or a dial opens with. Not what a
    /// stand reads ([`Self::standing_key`]).
    pub fn present_for(&self, user: &str, relay: &RelayId) -> Option<AdmissionKey> {
        self.at(user, relay).present.map(|(key, _)| key)
    }

    /// The key `user` stands with at `relay`, with its tier: the key they hold
    /// there above the tier that only opens, and none where they hold only the key
    /// that opens or nothing. What a stand or a meeting for `user` presents, and
    /// for [`THE_NODE`] what a node that holds no people presents.
    pub fn standing_key(&self, user: &str, relay: &RelayId) -> Option<(AdmissionKey, Tier)> {
        self.at(user, relay).present.filter(|(_, tier)| *tier > Tier::Opens)
    }

    /// Everything held for `user` at `relay`.
    pub fn at(&self, user: &str, relay: &RelayId) -> RelayKeys {
        self.held.read().unwrap().get(&slot(user, relay)).cloned().unwrap_or_default()
    }

    /// Hold the keys as `user`'s, the relay's operator, from the sealed record
    /// this device keeps (or, on a vault, from what its operator told it):
    /// present *mine*, and offer `opens`, the key that opens, where there is
    /// one. Replaces what was held, which is how a rotation reaches this device.
    ///
    /// `at` is the address the operator credential for the relay names, when
    /// the record is the person's own credential: there, a dial or a delivery
    /// to an address another party supplied is at this person's own relay by
    /// their own record ([`Self::at_supplied_address`],
    /// [`Self::dialing_supplied_address`]), whether or not this device stands
    /// at it. `None` holds the keys without making any address own.
    pub fn hold_as_operator(&self, user: &str, relay: &RelayId, at: Option<&str>, mine: AdmissionKey, opens: Option<AdmissionKey>) {
        // The key that opens is never the key that stands: one equal to *mine* is not offered.
        let opens = opens.filter(|o| *o != mine);
        self.held.write().unwrap().insert(
            slot(user, relay),
            RelayKeys {
                present: Some((mine, Tier::KeptMine)),
                offer: opens,
                operated_at: at.map(str::to_string),
            },
        );
    }

    /// The relay whose operator record, held by `user` alone, names `dialing` as
    /// its address, if any. Nobody else's record is read.
    fn operated_at(&self, user: &str, dialing: &str) -> Option<RelayId> {
        self.held
            .read()
            .unwrap()
            .iter()
            .filter(|((u, _), _)| u == user)
            .find(|(_, k)| {
                k.operated_at.as_deref().is_some_and(|at| kotton_schemas::membership::same_relay_address(dialing, at))
            })
            .map(|((_, r), _)| *r)
    }

    /// Hold `invited` for `user` to present at `relay`, and `opens` to offer
    /// on: the keys a relay's invite carried, which `user` stood this device
    /// there with (kept sealed in their store and held again from it after a
    /// restart). Never replaces a key of a higher tier, so an operator's *mine*
    /// stays.
    pub fn hold_invited(&self, user: &str, relay: &RelayId, invited: AdmissionKey, opens: Option<AdmissionKey>) {
        self.hold(user, relay, invited, Tier::Invited, opens);
    }

    /// Forget everything `user` holds at `relay` — the operator credential that
    /// was their record of it is forgotten (`relay forget`): its address is no
    /// longer their own, *mine* is no longer presented there, and *invited* is
    /// no longer offered. Nothing of anyone else's, and nothing at another relay,
    /// changes. A key this device keeps for the relay on another record — an
    /// invite the person stood here with — is the caller's to hold again.
    pub fn release(&self, user: &str, relay: &RelayId) {
        self.held.write().unwrap().remove(&slot(user, relay));
        self.to_try.write().unwrap().remove(&slot(user, relay));
    }

    /// Forget everything `user` holds at every relay — a vault told a new reach
    /// set drops the keys of the relays it no longer stands at.
    pub fn forget(&self, user: &str) {
        self.held.write().unwrap().retain(|(u, _), _| u != user);
        self.to_try.write().unwrap().retain(|(u, _), _| u != user);
    }

    /// Hold `key` for `user` to present at `relay` as `tier`, and `offer`
    /// with it where `key` stands: an invite stood here, or the key that opens
    /// a vault handed. Refused — nothing changes — when a key of a higher tier
    /// is held; the same tier replaces it (an invite stood again). The key
    /// that opens is offered on only beside a key that stands, and is never
    /// that key: an `offer` equal to `key` is refused, and nothing changes.
    /// What another of the person's own devices hands goes through
    /// [`Self::hand`], never this.
    fn hold(&self, user: &str, relay: &RelayId, key: AdmissionKey, tier: Tier, offer: Option<AdmissionKey>) {
        if offer.as_ref() == Some(&key) {
            tracing::warn!("a key that opens handed as the key that stands beside it; nothing held");
            return;
        }
        let mut held = self.held.write().unwrap();
        let entry = held.entry(slot(user, relay)).or_default();
        if matches!(&entry.present, Some((_, have)) if *have > tier) {
            return;
        }
        entry.present = Some((key, tier));
        entry.offer = if tier > Tier::Opens { offer } else { None };
    }

    /// Learn what the paired node `node` answered `user`'s connect to
    /// `NodeRelay` — the relay it reserves at, by that relay's key `relay` and
    /// the address `url` — **once the relay at `url` has proved `relay`**
    /// ([`crate::relay_key::prove_relay`], with `relay` held: its channel
    /// completes under that key's Montgomery form). Answers
    /// whether it was learned. `node` is the key the connect dialled, and
    /// `offers` what that key is to `user` by `user`'s rows
    /// ([`offers_from`], asked by the dialler at the answer): whether an
    /// `offer` is learned from it.
    ///
    /// The proof is what makes the answer safe to act on. A paired node — a
    /// vault someone else runs, say — could otherwise name *this device's own*
    /// relay's key beside an address of its choosing, and the next relayed dial
    /// to it would present this device's *mine* there. At `url` it cannot
    /// complete a channel under a key it does not hold, so it teaches nothing: no key is held under
    /// its word, and no address is recorded to dial with one. A relay that does
    /// not answer who it is teaches nothing either — the next connect asks again.
    pub async fn learn_proven(
        &self,
        user: &str,
        node: &[u8; 32],
        offers: bool,
        url: &str,
        relay: &RelayId,
        admission: Option<&RelayAdmission>,
    ) -> bool {
        let proved = proved_at(url, relay).await;
        if proved {
            self.learn(user, node, offers, url, relay, admission);
        }
        proved
    }

    /// What the paired node `node` answered a dial with `operator`'s operator
    /// credential in hand, **once the relay at `url` has proved `relay`**, as
    /// [`Self::learn_proven`] has it: the relay and the key handed, kept for the
    /// dials `operator` makes with the credential to that node
    /// ([`Self::handed_on_a_dial_in_hand`]) and for nothing else, apart from what
    /// that node told `operator`'s dials for people. No key
    /// is held from it: what such a dial is handed is never a key any stand,
    /// meeting or other person's dial presents, and nothing is kept under
    /// [`THE_NODE`], the pool the dial names on the wire. No `offer` is learned
    /// from it, and an answer that carries one teaches no key.
    pub(crate) async fn learn_proven_on_a_dial_in_hand(
        &self,
        operator: &str,
        node: &[u8; 32],
        url: &str,
        relay: &RelayId,
        admission: Option<&RelayAdmission>,
    ) -> bool {
        let proved = proved_at(url, relay).await;
        if proved {
            self.learn_on_a_dial_in_hand(operator, node, url, relay, admission);
        }
        proved
    }

    /// [`Self::learn_proven_on_a_dial_in_hand`]'s second half, once the proof holds.
    pub(crate) fn learn_on_a_dial_in_hand(
        &self,
        operator: &str,
        node: &[u8; 32],
        url: &str,
        relay: &RelayId,
        admission: Option<&RelayAdmission>,
    ) {
        self.reached(DialKind::InHand, operator, node, url, relay, honest(admission, false));
    }

    /// [`Self::learn_proven`]'s second half, once the proof holds. What the key
    /// is comes from who answered: from a node that `offers` — one of the
    /// person's own full devices, which hands only a key it stands with
    /// ([`Self::for_own_device`]) — `present` is a key that stands, with the key
    /// that opens beside it where that device holds one, held where no key
    /// that stands is, and kept as the last pair that device handed
    /// ([`Self::hand`]); from any
    /// other node, a vault's word to its tenant, `present` is the key that
    /// opens. Neither replaces a key that stands on a peer's word: only the
    /// relay's refusal of the key held and its admission of the key handed do
    /// ([`Self::admitted`]). A key that does not parse teaches nothing.
    ///
    /// **An `offer` is learned only from a node that `offers`: one the
    /// person's rows say holds their keys** ([`offers_from`]). From a cosigner or a blind storage an
    /// answer carrying one is a false answer, and its admission teaches nothing
    /// at all — not *mine*, not the offer, not even the key that opens in their
    /// place, and no key for a relayed dial to it — so it changes nothing this
    /// device presents or offers, whatever it held before. Its relay is still
    /// learned, as from an answer with no key. From a full device of the
    /// person's own, `present` is held as a key that stands, with an `offer` or
    /// without one; any other answer's `present` is held as the key that opens,
    /// which is how a vault hands its tenant that key, and it never stands for
    /// this device.
    pub(crate) fn learn(
        &self,
        user: &str,
        node: &[u8; 32],
        offers: bool,
        url: &str,
        relay: &RelayId,
        admission: Option<&RelayAdmission>,
    ) {
        let Some((admission, present)) = self.reached(DialKind::ForPeople, user, node, url, relay, honest(admission, offers)) else { return };
        if offers {
            let offer = admission.offer.as_ref().and_then(|o| AdmissionKey::parse(o.expose()));
            self.hand(user, node, relay, present, offer);
        } else {
            self.hold(user, relay, present, Tier::Opens, None);
        }
    }

    /// Record that `node` reserves at `relay`, at `url`, and the key it handed
    /// `user` there, for `user`'s next dial of the same `kind` to it
    /// ([`Self::present_for_peer`], [`Self::handed_on_a_dial_in_hand`]):
    /// [`Self::learn`]'s first half, and all that a dial with a key in hand
    /// keeps. `admission` is what [`honest`] lets through. Answers the
    /// admission and its key, where one is learned.
    fn reached<'a>(
        &self,
        kind: DialKind,
        user: &str,
        node: &[u8; 32],
        url: &str,
        relay: &RelayId,
        admission: Option<&'a RelayAdmission>,
    ) -> Option<(&'a RelayAdmission, AdmissionKey)> {
        let present = admission.and_then(|a| {
            let k = AdmissionKey::parse(a.present.expose());
            if k.is_none() {
                tracing::warn!("a paired node handed an admission key that is not one; ignored");
            }
            k
        });
        self.answers(kind).write().unwrap().insert(
            (user.to_string(), *node),
            PeerRelay { relay: *relay, url: url.to_string(), handed: present.clone() },
        );
        admission.zip(present)
    }

    /// A pair `node`, one of `user`'s own full devices, handed for `relay`: the
    /// key it stands with there, `key`, and the key to pass on, `offer`. It is
    /// `node`'s last pair, kept in place of the one `node` handed before it,
    /// newest first ([`Self::to_try`]), whatever is held: so the last pair each
    /// device handed is one record, the pair held among them. Held besides
    /// where `user` holds no key that stands at `relay`. A pair whose key to
    /// stand with is the key held changes nothing held, its key to pass on
    /// included, whatever is held beside that key. Neither held nor kept where
    /// this device keeps *mine* for the relay it operates. A pair whose key to
    /// pass on is its key to stand with is refused, and nothing changes.
    fn hand(&self, user: &str, node: &[u8; 32], relay: &RelayId, key: AdmissionKey, offer: Option<AdmissionKey>) {
        if offer.as_ref() == Some(&key) {
            tracing::warn!("a key that opens handed as the key that stands beside it; nothing held");
            return;
        }
        let mut held = self.held.write().unwrap();
        let entry = held.entry(slot(user, relay)).or_default();
        match &entry.present {
            Some((_, Tier::KeptMine)) => return,
            None | Some((_, Tier::Opens)) => {
                entry.present = Some((key.clone(), Tier::Learned));
                entry.offer = offer.clone();
            }
            Some(_) => {}
        }
        let mut to_try = self.to_try.write().unwrap();
        let pairs = to_try.entry(slot(user, relay)).or_default();
        pairs.retain(|p| p.from != *node);
        pairs.insert(0, Handed { key, offer, from: *node });
    }

    /// The keys to stand under once more at `relay`, which refused `refused`
    /// to a stand made as `who`: the last pair each device handed the one the
    /// stand was for — a person, or the node under [`THE_NODE`] — where their key
    /// that stands there is `refused`, newest handed first, each distinct from
    /// `refused` and from each other, and nothing handed to anyone else, though
    /// another person here holds the key refused. A key two of their devices
    /// handed is one trial, with the key to pass on of the pair handed last of
    /// the two; its admission is theirs alone ([`Self::admitted`]).
    ///
    /// For the machine's pick ([`StandsAs::TheMachinesPick`]), which presented a
    /// key some person here holds, the pairs of each person on this machine who
    /// holds `refused` there, person by person, and a key handed to several of
    /// them is one trial, for each of them: one stand under it, and the admission
    /// is theirs alike.
    ///
    /// None where `refused` is *mine* this device keeps for the relay it
    /// operates, which is never replaced so, and none where nothing was
    /// presented.
    pub fn to_try_at(&self, relay: &RelayId, who: &StandsAs, refused: Option<&AdmissionKey>) -> Vec<Trial> {
        let Some(refused) = refused else { return Vec::new() };
        let held = self.held.read().unwrap();
        let mut whose: Vec<&String> = held
            .iter()
            .filter(|((u, r), _)| r == relay && who.name().is_none_or(|name| u == name))
            .filter(|(_, k)| matches!(&k.present, Some((key, t)) if key == refused && *t > Tier::Opens && *t != Tier::KeptMine))
            .map(|((user, _), _)| user)
            .collect();
        whose.sort();
        let to_try = self.to_try.read().unwrap();
        let mut trials: Vec<Trial> = Vec::new();
        for user in whose {
            for p in to_try.get(&slot(user, relay)).into_iter().flatten().filter(|p| p.key != *refused) {
                let mine = (user.clone(), p.offer.clone());
                match trials.iter_mut().find(|t| t.key == p.key) {
                    // Two of this person's devices handed this key: the pair handed last,
                    // met first, is the one its admission takes.
                    Some(t) if t.whose.iter().any(|(u, _)| u == user) => {}
                    Some(t) => t.whose.push(mine),
                    None => trials.push(Trial { refused: refused.clone(), key: p.key.clone(), whose: vec![mine] }),
                }
            }
        }
        trials
    }

    /// The relay admitted `trial` to a stand after refusing the key held
    /// there. For each one the trial is theirs — the one the stand was for, or
    /// for the machine's pick each who held the refused key and was handed this
    /// one ([`Self::to_try_at`]) — where that one's slot still holds the
    /// refused key — compared, and then replaced, under one hold of the
    /// keyring — the keeper seals the pair in that key's place
    /// ([`Self::seal_admitted_with`]), and the person holds it in place of that
    /// key, with the key to pass on handed to them beside it, at the tier the
    /// refused key held. Answers whether it did for anyone. Where a slot holds
    /// anything else — an invite stood since the refusal, a pair admitted by
    /// another stand, nothing — nothing of that person's is replaced or
    /// sealed. A person who holds the refused key and was not handed this one
    /// keeps what they hold. The pair stays the last its device handed, where
    /// it is never tried while it is the key held. *Mine* kept is never replaced.
    pub fn admitted(&self, relay: &RelayId, trial: &Trial) -> bool {
        let seal = self.seal.read().unwrap().clone();
        let mut held = self.held.write().unwrap();
        let mut any = false;
        for (user, offer) in &trial.whose {
            let Some(entry) = held.get_mut(&slot(user, relay)) else { continue };
            let tier = match &entry.present {
                Some((key, t)) if *key == trial.refused && *t > Tier::Opens && *t != Tier::KeptMine => *t,
                _ => continue,
            };
            if let Some(seal) = &seal {
                seal(user, relay, &trial.refused, &trial.key, offer.as_ref());
            }
            entry.present = Some((trial.key.clone(), tier));
            entry.offer = offer.clone();
            any = true;
        }
        any
    }

    /// Who keeps a pair the relay admitted in place of a key held: `kuserd`,
    /// which seals it in place of the invite it replaced, where that record
    /// still holds the refused key, so the next start presents it first. Asked
    /// before the pair is held, under the keyring's hold: the keeper reads
    /// nothing of the keyring. One keeper; a second call replaces the first.
    pub fn seal_admitted_with(&self, seal: SealAdmitted) {
        *self.seal.write().unwrap() = Some(seal);
    }

    /// The relay `node` last told `user` it reserves at, by its key, when
    /// `dialing` is the address it named with it. A readout: nothing presents a
    /// key through this.
    pub fn relay_of(&self, user: &str, node: &[u8; 32], dialing: &str) -> Option<RelayId> {
        self.peer(DialKind::ForPeople, user, node, dialing).map(|p| p.relay)
    }

    /// The address `node` last told `user` it reserves at, once the relay there
    /// proved the key `node` named beside it. A readout, by node and not by
    /// address: the person's reach note keeps the relay another of their own
    /// devices put there through a renewal on this one
    /// (`kotton_device::users::reach::relays_to_list`). Nothing presents a key
    /// through this, and it is held in memory only, so it is empty for a node
    /// this device has not reached since it started.
    pub fn told_relay(&self, user: &str, node: &[u8; 32]) -> Option<String> {
        self.reached_by.read().unwrap().get(&(user.to_string(), *node)).map(|p| p.url.clone())
    }

    /// The key to present on a relayed dial to `node` at `dialing` — the
    /// address `node` named as its relay: exactly the key **`node` handed
    /// `user`** with that answer, and nothing else. Never a key this device
    /// holds: an address a peer supplied is not a
    /// place this person's own keys go, whatever relay key the peer named
    /// beside it and whatever that address proves (a forwarder in front of this
    /// person's own relay proves that relay's key). A node that handed no key,
    /// or an address it did not name, gets none.
    pub fn present_for_peer(&self, user: &str, node: &[u8; 32], dialing: &str) -> Option<AdmissionKey> {
        self.peer(DialKind::ForPeople, user, node, dialing).and_then(|p| p.handed)
    }

    /// [`Self::present_for_peer`] for a dial with `operator`'s credential in
    /// hand: the key `node` handed one of those dials with its answer
    /// ([`Self::learn_proven_on_a_dial_in_hand`]), and nothing `node` told
    /// `operator`'s dials for people.
    pub(crate) fn handed_on_a_dial_in_hand(&self, operator: &str, node: &[u8; 32], dialing: &str) -> Option<AdmissionKey> {
        self.peer(DialKind::InHand, operator, node, dialing).and_then(|p| p.handed)
    }

    /// **The one choice of what to present at an address a peer or a contact
    /// supplied** — a paired node's relay, a contact's note — for `user`'s
    /// contact delivery and for every relayed dial a device makes for `user`;
    /// a dial with an operator's credential in hand reads
    /// [`Self::dialing_supplied_address`]. Every path driven by what another
    /// party said goes through one of the two.
    ///
    /// The rule: **nothing a peer or a contact says selects this person's own
    /// keys.** Whether `dialing` is this device's own relay is read from this
    /// device's own records — `own_url` and `own_relay`, the address and key the
    /// person named at `config relay set`, and the address each of `user`'s
    /// operator credentials names for the relay it operates
    /// ([`Self::hold_as_operator`]) — never from a relay key the other
    /// party wrote beside the address. There, the key `user` holds for it is
    /// presented, at any tier, the key that opens included, since a delivery and a
    /// dial open and do not stand; and what the other party handed only when
    /// `user` holds none. No other person's key is read:
    /// an operator's device that is also a tenant of its own vault is handed
    /// *invited*, and its own rule reads *mine*: the supplied-address check
    /// never refuses the person at their own relay.
    /// Anywhere else, what that party `handed` over for its own relay is
    /// presented, and only at the address it came with; an address that is not
    /// this device's own relay is handed nothing of this person's, whatever key
    /// it was labelled with and whatever it proves.
    pub fn at_supplied_address(
        &self,
        user: &str,
        dialing: &str,
        handed: Option<AdmissionKey>,
        own_url: &str,
        own_relay: Option<&RelayId>,
    ) -> Option<AdmissionKey> {
        supplied(dialing, handed, own_url, own_relay, self.operated_at(user, dialing), |r| self.at(user, r).present)
            .into_key()
    }

    /// What a **relayed dial with an operator's credential in hand** presents at
    /// `dialing`, for `operator`, the person whose store keeps the credential: at
    /// a relay `operator` operates, at the address their credential for it names
    /// ([`Self::hold_as_operator`]), the key they keep there as its operator — so
    /// the operator's admit of their own vault's invite, met at the relay they
    /// operate, presents *mine* there though this device stands nowhere. Anywhere
    /// else, exactly what was `handed`. The relay this device stands at is not its
    /// own here unless `operator` operates it, and no key another person holds is
    /// read.
    pub fn dialing_supplied_address(&self, operator: &str, dialing: &str, handed: Option<AdmissionKey>) -> Option<AdmissionKey> {
        self.presenting_on_a_dial(operator, dialing, handed).into_key()
    }

    /// [`Self::dialing_supplied_address`], with what the key it chose is
    /// ([`Presented`]).
    pub fn presenting_on_a_dial(&self, operator: &str, dialing: &str, handed: Option<AdmissionKey>) -> Presenting {
        supplied(dialing, handed, "", None, self.operated_at(operator, dialing), |r| self.at(operator, r).present)
    }

    /// The record that keeps what a node told dials of `kind`.
    fn answers(&self, kind: DialKind) -> &RwLock<HashMap<Reach, PeerRelay>> {
        match kind {
            DialKind::ForPeople => &self.reached_by,
            DialKind::InHand => &self.reached_in_hand,
        }
    }

    fn peer(&self, kind: DialKind, user: &str, node: &[u8; 32], dialing: &str) -> Option<PeerRelay> {
        self.answers(kind)
            .read()
            .unwrap()
            .get(&(user.to_string(), *node))
            .filter(|p| p.url == dialing)
            .cloned()
    }

    /// What to hand one of `user`'s **own** devices that asked where this node
    /// reserves: the key that stands `user` presents there, and the key that
    /// opens they offer on. `None` when `user` holds no key that stands for
    /// `relay` — the key that opens a vault handed is that vault's word to this
    /// device, and is not handed on — and another person's keys on this machine
    /// are never handed.
    pub fn for_own_device(&self, user: &str, relay: &RelayId) -> Option<RelayAdmission> {
        let keys = self.at(user, relay);
        let (present, _) = keys.present.filter(|(_, tier)| *tier > Tier::Opens)?;
        Some(RelayAdmission {
            present: SecretText::new(present.to_text()),
            offer: keys.offer.map(|k| SecretText::new(k.to_text())),
        })
    }

    /// The key that opens `user` holds to offer on at `relay`, for their reach
    /// note: never a key that stands.
    pub fn offer_for(&self, user: &str, relay: &RelayId) -> Option<AdmissionKey> {
        self.at(user, relay).offer
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Sam, the one person most cases stand as.
    fn sam() -> StandsAs {
        StandsAs::Person("sam".into())
    }

    fn k(b: u8) -> AdmissionKey {
        AdmissionKey::from_bytes([b; 32])
    }

    const R: RelayId = [1u8; 32];
    const NODE: [u8; 32] = [9u8; 32];
    const URL: &str = "http://r:7700";

    /// What a node's key is to the person, as [`offers_from`] answers it: one
    /// an `offer` is learned from, and one it is not.
    const FULL: bool = true;
    const VAULT: bool = false;

    fn answer(present: u8, offer: Option<u8>) -> RelayAdmission {
        RelayAdmission { present: SecretText::new(k(present).to_text()), offer: offer.map(|o| SecretText::new(k(o).to_text())) }
    }

    /// *Mine* kept here is never replaced by anything learned; a learned key
    /// that stands is never replaced by the key that opens; the same tier
    /// replaces itself; a vault's answer carries no offer on, and what it hands
    /// is not handed on; and one person's keys are never read as another's.
    #[test]
    fn mine_outranks_invited_and_an_invitee_offers_nothing() {
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        // A peer answering with an offer of its own does not replace what is kept.
        ring.learn("lee", &NODE, FULL, URL, &R, Some(&answer(9, Some(8))));
        ring.learn("lee", &NODE, FULL, URL, &R, Some(&answer(3, None)));
        assert_eq!(ring.present_for("lee", &R), Some(k(1)));
        assert_eq!(ring.offer_for("lee", &R), Some(k(2)));
        assert_eq!(ring.present_at(&R), Some(k(1)));

        let tenant = RelayKeyring::default();
        tenant.learn("sam", &NODE, VAULT, URL, &R, Some(&answer(2, None)));
        assert_eq!(tenant.present_for("sam", &R), Some(k(2)));
        assert_eq!(tenant.offer_for("sam", &R), None);
        assert_eq!(tenant.relay_of("sam", &NODE, URL), Some(R));
        assert_eq!(tenant.relay_of("sam", &NODE, "http://elsewhere:7700"), None, "a key goes only where it was proved");
        assert!(tenant.for_own_device("sam", &R).is_none(), "the key a vault handed was handed on");
        // Where the node said it reserves is read back by person and node.
        assert_eq!(tenant.told_relay("sam", &NODE).as_deref(), Some(URL));
        assert_eq!(tenant.told_relay("lee", &NODE), None, "another person was told nothing");
        assert_eq!(tenant.told_relay("sam", &[0u8; 32]), None, "nor by another node");

        let own = RelayKeyring::default();
        own.learn("lee", &NODE, FULL, URL, &R, ring.for_own_device("lee", &R).as_ref());
        assert_eq!(own.present_for("lee", &R), Some(k(1)));
        assert_eq!(own.offer_for("lee", &R), Some(k(2)));
        // The key that opens, a vault's word, never replaces a learned mine.
        own.learn("lee", &NODE, VAULT, URL, &R, Some(&answer(5, None)));
        assert_eq!(own.present_for("lee", &R), Some(k(1)));
        assert!(!format!("{own:?}").contains(&k(2).to_text()));
    }

    /// **A relay released is no longer its operator's own** (`relay forget`):
    /// after [`RelayKeyring::release`], nothing is presented or offered there
    /// for that person, whether kept here or learned from another of their
    /// devices, and its address is no longer read as theirs, which is
    /// what a restart with the credential gone holds. Another person's keys at
    /// that relay, and the person's keys at another relay, are untouched.
    #[test]
    fn a_relay_released_is_presented_offered_and_owned_no_more() {
        const OTHER: RelayId = [2u8; 32];
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &R, Some(URL), k(1), Some(k(2)));
        ring.hold_as_operator("lee", &OTHER, Some("http://other:7700"), k(3), Some(k(4)));
        ring.hold_as_operator("jo", &R, None, k(5), Some(k(6)));
        assert_eq!(ring.operated_at("lee", URL), Some(R));
        // *Mine* learned from another of the person's own devices, at a relay
        // this device keeps no record for: the tier between kept and invited.
        const LEARNED: RelayId = [3u8; 32];
        ring.learn("lee", &NODE, FULL, "http://learned:7700", &LEARNED, Some(&answer(7, Some(8))));
        assert_eq!(ring.at("lee", &LEARNED).present.map(|(_, t)| t), Some(Tier::Learned));

        ring.release("lee", &LEARNED);
        assert_eq!(ring.present_for("lee", &LEARNED), None, "a learned mine is still presented");
        assert_eq!(ring.offer_for("lee", &LEARNED), None, "a learned offer is still offered");
        ring.release("lee", &R);
        assert_eq!(ring.present_for("lee", &R), None);
        assert_eq!(ring.offer_for("lee", &R), None);
        assert!(ring.at("lee", &R).operated_at.is_none());
        assert_eq!(ring.operated_at("lee", URL), None, "the address is still read as the person's own");
        assert_eq!(ring.present_for("lee", &OTHER), Some(k(3)), "another relay's keys went with it");
        assert_eq!(ring.present_for("jo", &R), Some(k(5)), "another person's keys at the relay went with it");
        assert_eq!(ring.present_at(&R), Some(k(5)));
    }

    /// **One person's keys are theirs on a machine two people use.** The
    /// operator's keys offer nothing on another person's note and are handed
    /// to none of their devices; the machine's own reach still presents the key
    /// held for the relay.
    #[test]
    fn one_persons_relay_keys_are_never_read_as_anothers() {
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        assert_eq!(ring.offer_for("jo", &R), None);
        assert!(ring.for_own_device("jo", &R).is_none());
        assert_eq!(ring.present_for("jo", &R), None);
        assert_eq!(ring.present_at(&R), Some(k(1)));
    }

    /// **A relay is its key here**: keys held for one relay's key are presented at that key and
    /// at no other, and a relay with no key recorded names no slot — nothing is
    /// read by address.
    #[test]
    fn keys_are_held_and_presented_by_the_relays_key_and_never_by_its_address() {
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        assert_eq!(ring.present_at(&[2u8; 32]), None, "another relay's key finds nothing");
        assert_eq!(relay_id(Some(&hex::encode(R))), Some(R));
        assert_eq!(relay_id(Some(&format!(" {} ", hex::encode(R)))), Some(R));
        assert_eq!(relay_id(Some("http://r:7700")), None, "an address is not a relay's name");
        assert_eq!(relay_id(None), None);
        ring.forget("lee");
        assert_eq!(ring.present_at(&R), None);
    }

    /// A relay at a loopback address whose channel completes under `key`.
    pub(crate) async fn proving(key: ed25519_dalek::SigningKey) -> String {
        crate::relay_answering_tests::channel_under(std::sync::Arc::new(std::sync::Mutex::new(Some(key)))).await
    }

    /// **A paired node that names this device's own relay beside an address
    /// of its choosing learns it nothing.** This device holds *mine* for its own relay. A node answers
    /// `NodeRelay` with that relay's key and the address of a relay it runs,
    /// which proves its own key there, not the one named: nothing is learned,
    /// and a relayed dial to that address is handed no key — so *mine* never
    /// leaves for it. The honest answer, the named key proved at the named
    /// address, is learned, and its key goes only to that address.
    #[tokio::test]
    async fn a_relay_key_a_node_names_is_learned_only_where_its_address_proves_it() {
        let own = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let own_id: RelayId = own.verifying_key().to_bytes();
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &own_id, None, k(1), Some(k(2)));

        // The lie: this device's relay's key, at a relay the node runs.
        let theirs = proving(ed25519_dalek::SigningKey::from_bytes(&[12u8; 32])).await;
        assert!(!ring.learn_proven("lee", &NODE, VAULT, &theirs, &own_id, None).await, "a key the address did not prove was learned");
        assert_eq!(ring.present_for_peer("lee", &NODE, &theirs), None, "a relayed dial to the node's address would present a key");

        // The truth: the named key, proved at the named address.
        let at_own = proving(own.clone()).await;
        assert!(ring.learn_proven("lee", &NODE, VAULT, &at_own, &own_id, None).await);
        assert_eq!(ring.relay_of("lee", &NODE, &at_own), Some(own_id));
        assert_eq!(ring.relay_of("lee", &NODE, &theirs), None, "proved at one address, handed to no other");
    }

    /// **A relay key offered on is learned only from a node the person's rows
    /// say is *full*.**
    /// A cosigner and a blind storage are paired to this person and may be a
    /// host's machine; a row whose posture this build does not recognise is
    /// read as neither *full* nor as none recorded; and a node the person has
    /// no row for is none of their devices. Each answers `NodeRelay` at this device's own relay,
    /// proved there, with a *mine* and an `offer` of its own choosing — after
    /// this device learned its keys from its desktop, when it holds only the
    /// *invited* key an invite gave it, and when it holds nothing. Each time
    /// what it presents, what it offers (which an invite minted here carries)
    /// and what a relayed dial to that node is handed are what they were. The
    /// same answer from the desktop, *full*, or from a row recorded before
    /// postures, is learned.
    #[tokio::test]
    async fn an_offer_is_learned_only_from_a_full_paired_node() {
        /// A node's key, and what the person's rows say of it
        /// (`paired_posture_for_user`'s answer).
        type Paired = ([u8; 32], Option<Option<&'static str>>);
        let own = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let own_id: RelayId = own.verifying_key().to_bytes();
        let url = proving(own).await;
        let desktop: Paired = ([3u8; 32], Some(Some("full")));
        let hosts: [Paired; 4] = [
            ([4u8; 32], Some(Some("cosigner"))),
            ([5u8; 32], Some(Some("blind-storage"))),
            // A posture this build does not recognise: not full.
            ([6u8; 32], Some(Some("steward"))),
            // No row: none of the person's devices.
            ([7u8; 32], None),
        ];
        let lie = answer(9, Some(8));

        // Mine learned from the desktop: a host's offer replaces nothing.
        let ring = RelayKeyring::default();
        assert!(ring.learn_proven("lee", &desktop.0, offers_from(desktop.1), &url, &own_id, Some(&answer(1, Some(2)))).await);
        assert_eq!((ring.present_for("lee", &own_id), ring.offer_for("lee", &own_id)), (Some(k(1)), Some(k(2))), "the desktop's offer");
        for (host, says) in &hosts {
            assert!(ring.learn_proven("lee", host, offers_from(*says), &url, &own_id, Some(&lie)).await, "the relay is still learned");
            assert_eq!(ring.present_for("lee", &own_id), Some(k(1)), "{says:?} replaced mine");
            assert_eq!(ring.offer_for("lee", &own_id), Some(k(2)), "{says:?} replaced the offer");
            assert_eq!(ring.present_at(&own_id), Some(k(1)));
            assert_eq!(ring.present_for_peer("lee", host, &url), None, "{says:?} was presented its own key");
            assert_eq!(ring.relay_of("lee", host, &url), Some(own_id));
        }

        // Only invited, from an invite: still only invited, and nothing offered.
        let invitee = RelayKeyring::default();
        invitee.hold_invited("lee", &own_id, k(5), None);
        for (host, says) in &hosts {
            invitee.learn_proven("lee", host, offers_from(*says), &url, &own_id, Some(&lie)).await;
            assert_eq!(invitee.present_for("lee", &own_id), Some(k(5)), "{says:?} replaced invited");
            assert_eq!(invitee.offer_for("lee", &own_id), None, "{says:?} set an offer");
        }

        // Nothing held: nothing held after, not even invited in its place.
        let bare = RelayKeyring::default();
        for (host, says) in &hosts {
            bare.learn_proven("lee", host, offers_from(*says), &url, &own_id, Some(&lie)).await;
            assert_eq!(bare.at("lee", &own_id).present.map(|(k, _)| k), None, "{says:?} set a key to present");
            assert_eq!(bare.offer_for("lee", &own_id), None, "{says:?} set an offer");
            assert_eq!(bare.present_at(&own_id), None);
        }

        // The full desktop's answer, and a row from before postures, are learned.
        for (from, says) in [desktop, ([8u8; 32], Some(None))] {
            let ring = RelayKeyring::default();
            assert!(ring.learn_proven("lee", &from, offers_from(says), &url, &own_id, Some(&lie)).await);
            assert_eq!(ring.at("lee", &own_id).present, Some((k(9), Tier::Learned)), "{says:?}");
            assert_eq!(ring.offer_for("lee", &own_id), Some(k(8)), "{says:?}");
        }
        assert!(offers_from(Some(None)) && offers_from(Some(Some("full"))));
        assert!(!offers_from(None), "no row is not full");
        assert!(![Posture::Cosigner, Posture::BlindStorage, Posture::Gateway].into_iter().any(|p| offers_from(Some(Some(p.as_str())))));
        assert!(!offers_from(Some(Some("steward"))) && !offers_from(Some(Some(""))) && !offers_from(Some(Some("Full"))), "text that is not `full` is not full");
    }

    /// **The answer the dialler is handed decides whether an `offer` is
    /// learned, and the relay is learned either way.** One node's answer
    /// carrying an `offer`, proved at its relay: where the person's rows say
    /// the node offers, the `offer` and *mine* are held; where they say it does
    /// not, neither is, and the relay it named is still recorded for it.
    #[tokio::test]
    async fn the_answer_handed_in_decides_the_offer_and_the_relay_is_learned_either_way() {
        let own = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let own_id: RelayId = own.verifying_key().to_bytes();
        let url = proving(own).await;
        for offers in [true, false] {
            let ring = RelayKeyring::default();
            assert!(ring.learn_proven("lee", &NODE, offers, &url, &own_id, Some(&answer(9, Some(8)))).await);
            assert_eq!(ring.offer_for("lee", &own_id), offers.then(|| k(8)), "offers: {offers}");
            assert_eq!(ring.present_for("lee", &own_id), offers.then(|| k(9)), "offers: {offers}");
            assert_eq!(ring.relay_of("lee", &NODE, &url), Some(own_id), "offers: {offers}: the relay was not learned");
        }
    }

    /// A TCP forwarder at a loopback address of its own, in front of `to`.
    async fn forwarder(to: &str) -> String {
        let to = to.trim_start_matches("http://").to_string();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else { return };
                let to = to.clone();
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(&to).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        url
    }

    /// **A forwarder in front of this device's own relay is handed nothing of
    /// this person's** — the forwarding form of the same reach. The forwarder proves the relay's key, since it only passes the
    /// relay's answer back, so a node naming this device's own relay beside the
    /// forwarder's address passes the proof. It is still not a place *mine*
    /// goes: a relayed dial there presents what the node handed over and
    /// nothing else — nothing, when it handed nothing, and its own key when it
    /// handed one — never the keyring's own *mine*.
    #[tokio::test]
    async fn a_forwarder_in_front_of_this_devices_relay_is_never_presented_mine() {
        let own = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let own_id: RelayId = own.verifying_key().to_bytes();
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &own_id, None, k(1), Some(k(2)));
        let relay = proving(own).await;
        let front = forwarder(&relay).await;

        assert!(ring.learn_proven("lee", &NODE, VAULT, &front, &own_id, None).await, "the forwarder proves the relay's key");
        assert_eq!(ring.present_for_peer("lee", &NODE, &front), None, "mine was presented at the forwarder");

        // A node that hands a key of its own is presented that key, not mine.
        let handed = RelayAdmission { present: SecretText::new(k(7).to_text()), offer: None };
        assert!(ring.learn_proven("lee", &NODE, VAULT, &front, &own_id, Some(&handed)).await);
        assert_eq!(ring.present_for_peer("lee", &NODE, &front), Some(k(7)));
        assert_ne!(ring.present_for_peer("lee", &NODE, &front), Some(k(1)));
        // And the keyring's own key for its own relay is untouched.
        assert_eq!(ring.present_for("lee", &own_id), Some(k(1)));
    }

    /// **A contact's note that labels its own server with this device's relay
    /// key is handed nothing of this person's** — the contact-delivery
    /// channel. The note says `{addr: their
    /// server, key: this device's relay's key, admit: none}`; a delivery to
    /// that address presents nothing, because the address is not this device's
    /// own relay by this device's own record. At this device's own relay, by
    /// that record, the person's own key is presented; and a key the contact
    /// handed over is presented where they handed it.
    #[test]
    fn a_contacts_note_naming_this_devices_relay_key_beside_its_own_server_is_handed_nothing() {
        let ring = RelayKeyring::default();
        let own_id: RelayId = [11u8; 32];
        let own_url = "http://own.relay:7700";
        ring.hold_as_operator("lee", &own_id, None, k(1), Some(k(2)));

        // The lying note: their server, labelled with this device's relay key.
        let theirs = "http://their.server:7700";
        assert_eq!(ring.at_supplied_address("lee", theirs, None, own_url, Some(&own_id)), None, "mine went to their server");
        // This device's own relay, by its own record: the person's own key.
        assert_eq!(ring.at_supplied_address("lee", own_url, None, own_url, Some(&own_id)), Some(k(1)));
        // A key the contact handed for their relay is theirs to be presented.
        assert_eq!(ring.at_supplied_address("lee", theirs, Some(k(7)), own_url, Some(&own_id)), Some(k(7)));
        // Another person on this machine is handed nothing of lee's.
        assert_eq!(ring.at_supplied_address("jo", own_url, None, own_url, Some(&own_id)), None);
    }

    /// **At this device's own relay, the person's own key comes before what a
    /// vault handed them.** An operator's device that is also a tenant of its own vault is
    /// handed the key that opens by the vault's `NodeRelay`, at the vault's relay — which
    /// is this device's own. A contact delivery there and a relayed dial for the person
    /// there both present *mine* ([`RelayKeyring::at_supplied_address`]), which the
    /// relay's *only my devices* reads; the handed key is still what goes anywhere else
    /// it came with, and what a tenant who holds nothing of their own presents at the
    /// same relay. A dial with their credential in hand takes the device's own relay
    /// for its own only where its record names it, and this one names no address.
    #[test]
    fn at_its_own_relay_the_person_presents_mine_before_what_their_vault_handed() {
        let ring = RelayKeyring::default();
        let own_url = "http://own.relay:7700";
        ring.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        // The vault answers lee the tenant with the key that opens, at lee's own relay.
        ring.learn("lee", &NODE, VAULT, own_url, &R, Some(&answer(2, None)));
        let handed = ring.present_for_peer("lee", &NODE, own_url);
        assert_eq!(handed, Some(k(2)), "the vault handed the key that opens");

        assert_eq!(ring.at_supplied_address("lee", own_url, handed.clone(), own_url, Some(&R)), Some(k(1)), "invited was presented at the operator's own relay");
        assert_eq!(ring.dialing_supplied_address("lee", own_url, handed.clone()), handed, "a dial with a key in hand took the device's own relay for its own");

        // Elsewhere, what was handed and nothing of lee's.
        let theirs = "http://their.relay:7700";
        assert_eq!(ring.at_supplied_address("lee", theirs, handed.clone(), own_url, Some(&R)), Some(k(2)));
        assert_eq!(ring.at_supplied_address("lee", theirs, None, own_url, Some(&R)), None, "mine went to an address that is not this device's relay");
        assert_eq!(ring.dialing_supplied_address("lee", theirs, None), None, "mine went to an address the credential does not name");

        // A tenant holding nothing of their own presents what they were handed.
        let tenant = RelayKeyring::default();
        assert_eq!(tenant.at_supplied_address("sam", own_url, Some(k(2)), own_url, Some(&R)), Some(k(2)));
        assert_eq!(tenant.dialing_supplied_address("sam", own_url, Some(k(2))), Some(k(2)));
    }

    /// **A relay this person operates is their own relay by their own record,
    /// though this device stands nowhere.** The operator's desktop holds the
    /// relay's keys from its sealed record, with the address its operator
    /// credential names, and has no relay set (`own_url` empty). Its own vault's
    /// invite, met at that relay, hands the key that opens: the admit's dial and a
    /// delivery there present *mine*, which the relay's *only my devices*
    /// reads, however the address is spelled. Anywhere else — another address,
    /// whatever relay key it was labelled with — what was handed and nothing of
    /// the operator's; another person on this machine is handed nothing of
    /// theirs at a delivery; and keys held with no address make none their own.
    #[test]
    fn a_relay_this_person_operates_is_their_own_by_the_address_their_credential_names() {
        let ring = RelayKeyring::default();
        let operated = "http://own.relay:7700";
        ring.hold_as_operator("lee", &R, Some(operated), k(1), Some(k(2)));
        let invited = Some(k(2));

        for dialing in [operated, "http://own.relay:7700/"] {
            assert_eq!(ring.dialing_supplied_address("lee", dialing, invited.clone()), Some(k(1)), "the admit presented invited at {dialing:?}");
            assert_eq!(ring.at_supplied_address("lee", dialing, invited.clone(), "", None), Some(k(1)), "a delivery presented invited at {dialing:?}");
        }
        // Another person's credential dial at the address lee's record names is handed nothing of lee's.
        assert_eq!(ring.dialing_supplied_address("jo", operated, invited.clone()), invited, "jo's dial presented lee's key");

        let theirs = "http://their.relay:7700";
        assert_eq!(ring.dialing_supplied_address("lee", theirs, None), None, "mine went to an address the operator's record does not name");
        assert_eq!(ring.dialing_supplied_address("lee", theirs, Some(k(7))), Some(k(7)));
        assert_eq!(ring.at_supplied_address("lee", theirs, None, "", None), None);
        assert_eq!(ring.at_supplied_address("jo", operated, None, "", None), None, "another person was handed lee's key");

        let unaddressed = RelayKeyring::default();
        unaddressed.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        assert_eq!(unaddressed.dialing_supplied_address("lee", operated, invited.clone()), invited, "keys held with no address made one own");
    }

    /// **A dial with a key in hand presents its operator's key, and no other person's**
    /// ([`RelayKeyring::dialing_supplied_address`]). Lee keeps the credential, and operates
    /// relay `R` at the address it names; Jo, another person on this device, operates
    /// relay `Q` at another, where Lee holds an invite; Sam holds an invite at the relay
    /// this device stands at, which Lee does not operate. Lee's dial with the credential in
    /// hand presents *mine* at the address Lee's record names; at the device's own relay,
    /// and at Jo's, what was handed or nothing, and never Sam's invite, Jo's *mine*, or the
    /// invite Lee holds where Lee is not the operator.
    #[test]
    fn a_dial_with_a_key_in_hand_presents_its_operators_key_and_no_other_persons() {
        const Q: RelayId = [4u8; 32];
        const S: RelayId = [6u8; 32];
        let ring = RelayKeyring::default();
        let (lees, jos, own_url) = ("http://lee.relay:7700", "http://jo.relay:7700", "http://own.relay:7700");
        ring.hold_as_operator("lee", &R, Some(lees), k(1), Some(k(2)));
        ring.hold_as_operator("jo", &Q, Some(jos), k(3), Some(k(4)));
        ring.hold_invited("lee", &Q, k(7), Some(k(8)));
        ring.hold_invited("sam", &S, k(5), Some(k(6)));
        assert_eq!(ring.present_at(&S), Some(k(5)), "the machine's pick at the device's own relay is sam's invite");

        assert_eq!(ring.dialing_supplied_address("lee", lees, Some(k(9))), Some(k(1)), "the operator's key was not presented where the credential names");
        for (at, whose) in [(own_url, "the device's own relay"), (jos, "a relay jo operates")] {
            assert_eq!(ring.dialing_supplied_address("lee", at, Some(k(9))), Some(k(9)), "at {whose}, what was handed was not presented");
            assert_eq!(ring.dialing_supplied_address("lee", at, None), None, "at {whose}, a key another person holds was presented");
        }
        let at_jos = ring.presenting_on_a_dial("lee", jos, None);
        assert_eq!((at_jos.key(), at_jos.what()), (None, Presented::Nothing));
    }

    /// **The two spellings of this device's own relay are one address**
    /// (with and without the trailing `/`). A contact or a peer that writes this device's relay
    /// with a trailing `/`, or this device having recorded it with one, is
    /// still this device's relay — by `same_relay_address`, the comparison a
    /// contact's note is read with too. A different address with a slash is
    /// still a different address.
    #[test]
    fn the_own_relay_spelled_with_or_without_a_trailing_slash_is_one_address() {
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        let bare = "http://own.relay:7700";
        let slashed = "http://own.relay:7700/";
        for (dialing, own_url) in [(slashed, bare), (bare, slashed), (slashed, slashed), (" http://own.relay:7700/ ", bare)] {
            assert_eq!(ring.at_supplied_address("lee", dialing, None, own_url, Some(&R)), Some(k(1)), "{dialing:?} at {own_url:?}");
        }
        assert_eq!(ring.at_supplied_address("lee", "http://own.relay:7700//x/", None, bare, Some(&R)), None);
        assert_eq!(ring.at_supplied_address("lee", "http://their.relay:7700/", None, bare, Some(&R)), None);
        assert_eq!(ring.at_supplied_address("lee", "/", None, "", Some(&R)), None, "an empty address is no relay's");
    }

    /// **A relayed dial with a key in hand knows what it presents**:
    /// the key the one choice made ([`RelayKeyring::presenting_on_a_dial`]) and
    /// its kind travel together — *mine* kept, at a relay its operator operates by
    /// their own record; what was handed, or nothing, anywhere else, the relay
    /// this device stands at included.
    #[test]
    fn a_dial_says_which_key_it_presented() {
        let ring = RelayKeyring::default();
        let own_url = "http://own.relay:7700";
        let theirs = "http://their.relay:7700";
        ring.hold_as_operator("lee", &R, Some(own_url), k(1), Some(k(2)));
        let at_own = ring.presenting_on_a_dial("lee", own_url, Some(k(7)));
        assert_eq!((at_own.key(), at_own.what()), (Some(&k(1)), Presented::Held(Tier::KeptMine)));
        let handed = ring.presenting_on_a_dial("lee", theirs, Some(k(7)));
        assert_eq!((handed.key(), handed.what()), (Some(&k(7)), Presented::Handed));
        let nothing = ring.presenting_on_a_dial("lee", theirs, None);
        assert_eq!((nothing.key(), nothing.what()), (None, Presented::Nothing));

        let invitee = RelayKeyring::default();
        invitee.hold_invited("sam", &R, k(2), None);
        let stood = invitee.presenting_on_a_dial("sam", own_url, None);
        assert_eq!((stood.key(), stood.what()), (None, Presented::Nothing), "an invite was read as an operator's record");
        assert_eq!(Presenting::held(invitee.standing_key("sam", &R)).what(), Presented::Held(Tier::Invited));
        assert_eq!(Presenting::held(invitee.standing_key("sam", &[9u8; 32])).what(), Presented::Nothing, "a relay held nothing for");
    }

    /// **Only the relay's refusal in its channel is a refusal**
    /// ([`RefusedAtTheRelay::of`]): the variant not admitted comes back as. A
    /// relay not reached, an upgrade answered with a status, or one that closed
    /// the socket, is not — those are the other side not there yet, and a dial
    /// waits for it; nor is a channel under another key than the one held,
    /// which is not that relay.
    #[test]
    fn only_a_refusal_at_the_relays_door_is_read_as_one() {
        use kotton_sys::net::TransportError;
        let presenting = Presenting::handed(None);
        let refused = TransportError::AuthenticationFailed("the relay refused: not admitted by this relay's rule".into());
        assert_eq!(
            RefusedAtTheRelay::of(&refused, "http://r", &presenting, FirstContact::SpokenCode),
            Some(RefusedAtTheRelay { url: "http://r".into(), presented: Presented::Nothing, meeting: FirstContact::SpokenCode })
        );
        for other in [
            TransportError::ConnectionFailed("HTTP error: 404 Not Found".into()),
            TransportError::ConnectionFailed("HTTP error: 403 Forbidden".into()),
            TransportError::ConnectionFailed("Connection refused (os error 111)".into()),
            TransportError::AnotherKey("the machine at this relay's address does not hold the relay's key".into()),
            TransportError::ListenerClosed,
        ] {
            assert_eq!(RefusedAtTheRelay::of(&other, "http://r", &presenting, FirstContact::SpokenCode), None, "{other}");
        }
    }

    /// **The key that opens is never presented to stand, and is offered on only beside
    /// a key that stands.** A tenant whose vault handed it the key that opens holds it,
    /// presents it on a dial it was handed for, and presents nothing for its own reach
    /// there, offers nothing, and hands nothing to its other devices. A person invited
    /// to the relay holds *invited* to stand and the key that opens to offer on, hands
    /// both to their own devices, and the device that learns them stands with the one
    /// and offers the other. A tenant who is also invited keeps standing with *invited*
    /// whatever their vault hands.
    #[test]
    fn the_key_that_opens_is_never_presented_to_stand_and_is_offered_only_beside_one_that_does() {
        let own_url = "http://own.relay:7700";
        let tenant = RelayKeyring::default();
        tenant.learn("sam", &NODE, VAULT, own_url, &R, Some(&answer(3, None)));
        assert_eq!(tenant.at("sam", &R).present, Some((k(3), Tier::Opens)));
        assert_eq!(tenant.standing_key("sam", &R), None, "the key that opens was read as a key that stands");
        assert_eq!(tenant.present_at(&R), None, "the key that opens was the machine's pick");
        assert_eq!(tenant.offer_for("sam", &R), None, "the key that opens was offered on");
        assert!(tenant.for_own_device("sam", &R).is_none(), "the key that opens was handed to another device");
        let handed = tenant.present_for_peer("sam", &NODE, own_url);
        assert_eq!(tenant.at_supplied_address("sam", own_url, handed, own_url, Some(&R)), Some(k(3)), "the vault's door was not opened with it");

        let invitee = RelayKeyring::default();
        invitee.hold_invited("sam", &R, k(5), Some(k(6)));
        assert_eq!((invitee.present_at(&R), invitee.offer_for("sam", &R)), (Some(k(5)), Some(k(6))));
        let handed = invitee.for_own_device("sam", &R).expect("an invited person's own device is handed the keys");
        assert_eq!((handed.present.expose(), handed.offer.as_ref().map(|o| o.expose())), (k(5).to_text().as_str(), Some(k(6).to_text().as_str())));
        let other = RelayKeyring::default();
        other.learn("sam", &NODE, FULL, URL, &R, Some(&handed));
        assert_eq!((other.present_at(&R), other.offer_for("sam", &R)), (Some(k(5)), Some(k(6))));

        invitee.learn("sam", &NODE, VAULT, own_url, &R, Some(&answer(3, None)));
        assert_eq!(invitee.present_at(&R), Some(k(5)), "the vault's key that opens replaced invited");
        assert_eq!(invitee.offer_for("sam", &R), Some(k(6)));
    }

    /// **An invite stood at replaces what another device's answer taught, at once.** A
    /// device holding *invited* and the key that opens learned from another of the
    /// person's devices stands a new invite: it presents the new *invited* and offers the
    /// new key that opens with no restart, and a later answer from that device teaches
    /// nothing over it. *Mine* kept here is still not replaced by an invite.
    #[test]
    fn an_invite_stood_at_replaces_what_another_device_taught() {
        let ring = RelayKeyring::default();
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        assert_eq!((ring.present_at(&R), ring.offer_for("sam", &R)), (Some(k(5)), Some(k(6))));
        ring.hold_invited("sam", &R, k(7), Some(k(8)));
        assert_eq!((ring.present_at(&R), ring.offer_for("sam", &R)), (Some(k(7)), Some(k(8))), "the invite stood at is not what is presented and offered");
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        assert_eq!((ring.present_at(&R), ring.offer_for("sam", &R)), (Some(k(7)), Some(k(8))), "a peer's answer replaced the invite stood at");

        let operator = RelayKeyring::default();
        operator.hold_as_operator("lee", &R, None, k(1), Some(k(2)));
        operator.hold_invited("lee", &R, k(7), Some(k(8)));
        assert_eq!(operator.present_at(&R), Some(k(1)), "an invite replaced mine kept here");
    }

    /// **A key that stands, learned before the key that opens existed, still stands.** One
    /// of the person's own full devices whose kept record has no key that opens answers with
    /// *mine* or *invited* and no offer: the device holds it as a key that stands, presents
    /// it for its own reach, and offers nothing. The same answer from a vault is the key that
    /// opens, and stands nowhere.
    #[test]
    fn a_key_that_stands_from_the_persons_own_device_stands_with_or_without_an_offer() {
        let ring = RelayKeyring::default();
        ring.learn("lee", &NODE, FULL, URL, &R, Some(&answer(4, None)));
        assert_eq!(ring.at("lee", &R).present, Some((k(4), Tier::Learned)));
        assert_eq!(ring.present_at(&R), Some(k(4)), "a key that stands from the person's own device does not stand");
        assert_eq!(ring.offer_for("lee", &R), None);

        let tenant = RelayKeyring::default();
        tenant.learn("lee", &NODE, VAULT, URL, &R, Some(&answer(4, None)));
        assert_eq!(tenant.at("lee", &R).present, Some((k(4), Tier::Opens)));
        assert_eq!(tenant.present_at(&R), None);
    }

    /// **The key that opens is never the key that stands beside it.** An answer, or an
    /// invite, whose key that opens is the key it stands with teaches nothing and changes
    /// nothing held; a record whose key that opens is *mine* offers nothing on.
    #[test]
    fn a_key_that_opens_equal_to_the_key_that_stands_is_refused() {
        let ring = RelayKeyring::default();
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(5))));
        assert_eq!(ring.at("sam", &R).present, None, "an offer equal to the key that stands was held");
        ring.hold_invited("sam", &R, k(7), Some(k(8)));
        ring.hold_invited("sam", &R, k(9), Some(k(9)));
        assert_eq!((ring.present_at(&R), ring.offer_for("sam", &R)), (Some(k(7)), Some(k(8))), "an invite whose key that opens is invited changed what is held");
        let operator = RelayKeyring::default();
        operator.hold_as_operator("lee", &R, None, k(1), Some(k(1)));
        assert_eq!((operator.present_at(&R), operator.offer_for("lee", &R)), (Some(k(1)), None), "mine was offered on as the key that opens");
    }

    /// **A pair whose key to pass on is its key to stand with is refused, held
    /// or not.** Handed to a device that holds no key that stands, nothing is
    /// held; handed to one that holds an invite, nothing is kept to try, so no
    /// refusal of the invite ever presents it.
    #[test]
    fn a_handed_pair_whose_key_to_pass_on_is_its_key_to_stand_with_is_never_kept_to_try() {
        let bare = RelayKeyring::default();
        bare.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(5))));
        assert_eq!(bare.at("sam", &R).present, None, "a pair whose key to pass on is its key to stand with was held");
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(5))));
        assert!(ring.to_try_at(&R, &sam(), Some(&k(1))).is_empty(), "a pair whose key to pass on is its key to stand with was kept to try");
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        assert_eq!(ring.to_try_at(&R, &sam(), Some(&k(1))).iter().map(|t| t.key().clone()).collect::<Vec<_>>(), vec![k(5)], "the control");
        assert_eq!((ring.present_at(&R), ring.offer_for("sam", &R)), (Some(k(1)), Some(k(2))));
    }

    /// **The key an operator's device keeps for the relay it operates is never
    /// replaced by a handed key.** What another of the operator's devices hands
    /// is not kept to try there; a refusal of *mine* tries nothing, a pair handed
    /// before *mine* was kept included; and a pair
    /// the relay admitted for that person changes nothing held, and is not
    /// sealed. A learned *mine* is a key handed like any other.
    #[test]
    fn the_key_an_operators_device_keeps_is_never_replaced_by_a_handed_key() {
        let ring = RelayKeyring::default();
        ring.hold_as_operator("lee", &R, Some(URL), k(1), Some(k(2)));
        ring.learn("lee", &NODE, FULL, URL, &R, Some(&answer(3, Some(4))));
        let lee = StandsAs::Person("lee".into());
        assert!(ring.to_try_at(&R, &lee, Some(&k(1))).is_empty(), "a key handed beside mine kept is tried");
        let handed_first = RelayKeyring::default();
        handed_first.learn("lee", &NODE, FULL, URL, &R, Some(&answer(3, Some(4))));
        handed_first.hold_as_operator("lee", &R, Some(URL), k(1), Some(k(2)));
        assert!(handed_first.to_try_at(&R, &lee, Some(&k(1))).is_empty(), "a key handed before mine was kept is tried");
        let sealed = Arc::new(std::sync::Mutex::new(0));
        ring.seal_admitted_with({
            let sealed = Arc::clone(&sealed);
            Arc::new(move |_, _, _, _, _| *sealed.lock().unwrap() += 1)
        });
        assert!(!ring.admitted(&R, &Trial { refused: k(1), key: k(3), whose: vec![("lee".into(), Some(k(4)))] }));
        assert_eq!(ring.at("lee", &R).present, Some((k(1), Tier::KeptMine)), "mine kept was replaced");
        assert_eq!(ring.offer_for("lee", &R), Some(k(2)));
        assert_eq!(*sealed.lock().unwrap(), 0, "a pair was sealed in place of mine");
    }

    /// **A key to try is kept by the relay's key, never by an address a peer
    /// named.** Two of the person's devices hand keys for one relay, each beside
    /// an address of its own spelling: both are keys to try at that relay's key,
    /// newest handed first, and neither is one at another relay. A device hands
    /// one pair to try: what it hands next replaces what it handed before, and a
    /// key two devices handed is one key to try.
    #[test]
    fn a_key_to_try_is_kept_by_the_relays_key_and_never_by_an_address() {
        const A: [u8; 32] = [3u8; 32];
        const B: [u8; 32] = [4u8; 32];
        const OTHER: RelayId = [2u8; 32];
        let ring = RelayKeyring::default();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.learn("sam", &A, FULL, URL, &R, Some(&answer(5, Some(6))));
        ring.learn("sam", &B, FULL, "http://r.example:7700/", &R, Some(&answer(7, Some(8))));
        let tried = |relay: &RelayId| ring.to_try_at(relay, &sam(), Some(&k(1))).iter().map(|t| t.key().clone()).collect::<Vec<_>>();
        assert_eq!(tried(&R), vec![k(7), k(5)], "newest handed first, by the relay's key");
        assert!(tried(&OTHER).is_empty(), "a key handed for one relay is tried at another");
        ring.learn("sam", &A, FULL, URL, &R, Some(&answer(9, Some(10))));
        assert_eq!(tried(&R), vec![k(9), k(7)], "a device's earlier pair was kept beside its later one");
        ring.learn("sam", &B, FULL, URL, &R, Some(&answer(9, Some(10))));
        assert_eq!(tried(&R), vec![k(9)], "one key handed by two devices is two keys to try");
        assert_eq!(ring.present_at(&R), Some(k(1)), "a handed key took the place of the invite");
        ring.release("sam", &R);
        assert!(tried(&R).is_empty(), "a relay released keeps keys to try");
    }

    /// A keyring whose keeper records each pair it is asked to seal: whose,
    /// where, the key refused, and the pair.
    #[allow(clippy::type_complexity)]
    fn keeping() -> (RelayKeyring, Arc<std::sync::Mutex<Vec<(String, RelayId, AdmissionKey, AdmissionKey, Option<AdmissionKey>)>>>) {
        let ring = RelayKeyring::default();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        ring.seal_admitted_with({
            let seen = Arc::clone(&seen);
            Arc::new(move |user, relay, refused, key, opens| {
                seen.lock().unwrap().push((user.to_string(), *relay, refused.clone(), key.clone(), opens.cloned()));
            })
        });
        (ring, seen)
    }

    /// **A pair the relay admitted is sealed and held in place of the key it
    /// refused.** The keeper is asked with the person, the relay, the key
    /// refused and the pair; then the pair is held at the refused key's tier,
    /// with its key to pass on, and is never tried while it is held.
    #[test]
    fn a_pair_the_relay_admitted_is_sealed_before_it_is_held() {
        let (ring, seen) = keeping();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        let trial = ring.to_try_at(&R, &sam(), Some(&k(1))).remove(0);
        assert!(ring.admitted(&R, &trial));
        assert_eq!(*seen.lock().unwrap(), vec![("sam".to_string(), R, k(1), k(5), Some(k(6)))], "not sealed");
        assert_eq!(ring.at("sam", &R).present, Some((k(5), Tier::Invited)));
        assert_eq!(ring.offer_for("sam", &R), Some(k(6)));
        assert!(ring.to_try_at(&R, &sam(), Some(&k(5))).is_empty(), "the key held is a key to try");
        assert!(!format!("{trial:?}").contains(&k(5).to_text()), "a trial's Debug names its key");
    }

    /// **A pair takes the place only of the key the relay refused, where it is
    /// still held.** Between the refusal and the admission the person stands a
    /// new invite here: the admission replaces nothing and seals nothing. Nor
    /// does a second admission after a first replaced the refused key, nor one
    /// for a slot released meanwhile.
    #[test]
    fn a_pair_admitted_after_the_key_held_changed_replaces_and_seals_nothing() {
        let (ring, seen) = keeping();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        ring.learn("sam", &[8u8; 32], FULL, URL, &R, Some(&answer(7, Some(8))));
        let trials = ring.to_try_at(&R, &sam(), Some(&k(1)));
        ring.hold_invited("sam", &R, k(9), Some(k(10)));
        assert!(!ring.admitted(&R, &trials[0]), "an invite stood since the refusal was replaced");
        assert_eq!((ring.present_at(&R), ring.offer_for("sam", &R)), (Some(k(9)), Some(k(10))));
        assert!(seen.lock().unwrap().is_empty(), "a pair was sealed over an invite stood since the refusal");

        let ring2 = RelayKeyring::default();
        ring2.hold_invited("sam", &R, k(1), Some(k(2)));
        ring2.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        ring2.learn("sam", &[8u8; 32], FULL, URL, &R, Some(&answer(7, Some(8))));
        let trials = ring2.to_try_at(&R, &sam(), Some(&k(1)));
        assert!(ring2.admitted(&R, &trials[0]));
        assert!(!ring2.admitted(&R, &trials[1]), "a second admission replaced the first");
        assert_eq!(ring2.present_at(&R), Some(trials[0].key().clone()));
        ring2.release("sam", &R);
        assert!(!ring2.admitted(&R, &trials[1]), "a released slot was held again");
        assert_eq!(ring2.present_for("sam", &R), None);
    }

    /// **One person's refusal never stands another's keys.** Two people on
    /// this machine hold keys at one relay, each with a key to try their own
    /// devices handed. The relay refuses one person's key: only that person's
    /// keys to try are listed; a pair admitted for the other, offered as if
    /// for that refusal, replaces and seals nothing.
    #[test]
    fn the_keys_to_try_are_those_of_the_person_whose_key_was_refused() {
        let (ring, seen) = keeping();
        ring.hold_invited("sam", &R, k(1), Some(k(2)));
        ring.learn("sam", &NODE, FULL, URL, &R, Some(&answer(5, Some(6))));
        ring.hold_invited("jo", &R, k(11), Some(k(12)));
        ring.learn("jo", &[8u8; 32], FULL, URL, &R, Some(&answer(15, Some(16))));
        let keys = |who: &str, refused: u8| {
            ring.to_try_at(&R, &StandsAs::Person(who.into()), Some(&k(refused))).iter().map(|t| t.key().clone()).collect::<Vec<_>>()
        };
        assert_eq!(keys("sam", 1), vec![k(5)], "another person's key was listed for a refusal of sam's");
        assert_eq!(keys("jo", 11), vec![k(15)]);
        assert!(keys("sam", 11).is_empty(), "a refusal of a key sam does not hold listed keys for sam's stand");
        assert!(keys("jo", 1).is_empty(), "a refusal of a key jo does not hold listed keys for jo's stand");
        assert!(keys("sam", 20).is_empty(), "a key no one holds lists keys to try");
        assert!(!ring.admitted(&R, &Trial { refused: k(1), key: k(15), whose: vec![("jo".into(), Some(k(16)))] }));
        assert_eq!(ring.at("jo", &R).present, Some((k(11), Tier::Invited)), "jo's key was replaced on sam's refusal");
        assert!(seen.lock().unwrap().is_empty(), "jo's record was sealed on sam's refusal");
    }
}
