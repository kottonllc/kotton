// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who a door admits: the one question a responder asks once the handshake has shown it the
//! initiator's static key (kotton-protocol's *One handshake admits a device, by the identity's
//! log*).
//!
//! The handshake delivers the initiator's key in its Montgomery form, and proves the initiator
//! holds it. What a responder does with that is [`Admits`]: it takes the initiator's Ed25519
//! key to be the one, among the keys it admits there, whose Montgomery form that is. Where it
//! holds none, it asks for the initiator's events, and the frame that answers carries events or
//! a recovery claim; each is put to the same trait. Whatever the answer is, the circuit closes
//! the same way on a refusal, and nothing here writes a line about who was refused.
//!
//! **A claimant has no name** (#511). A device admitted on a recovery claim holds no key a
//! door knows, so it is named by no key: [`Admits::by_claim`] answers with the identity whose
//! authority it proved, and that standing travels with the connection ([`Peer::Claim`]).
//! Nothing is written for it to a table shared across connections.
//!
//! [`HeldKeys`] answers it from what a door admits today: a live set of Ed25519 keys, and,
//! for a node that keeps identities' logs, the [`Admission`] that admits a recovered device by
//! the events it offers or a device that holds only a recovery authority by its claim.
//!
//! A door is a list of standings, each with an [`Admits`] of its own
//! ([`crate::transport::relayed::Door`]): it is asked only of the standing whose static the
//! first message opened under, so a set held under one key admits nobody under another.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use kotton_crypto::ed25519::VerifyingKey;


/// Who a door's connection is from: a key it admitted, or a recovery claim's standing. Never
/// both, and a claimant is named by no key.
///
/// It is what a peer transport hands the handler for every request on the connection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Peer {
    /// A key the connection admitted, as the transport names it: its `did:key`.
    Key(String),
    /// A device admitted on a recovery claim for the identity `aid`: it has proved that it holds
    /// a recovery authority `aid` committed, and nothing else about it is known.
    Claim { aid: String },
}

impl Peer {
    /// The key's `did:key`, where this is a key; a claimant has none.
    pub fn did(&self) -> Option<&str> {
        match self {
            Self::Key(did) => Some(did),
            Self::Claim { .. } => None,
        }
    }
}

/// Who a door admits. Every key here is 32 bytes; `initiator` is always the Montgomery form
/// the handshake delivered.
pub trait Admits: Send + Sync {
    /// The admitted key whose Montgomery form is `initiator`, by what the door holds. `None`
    /// where it holds none, or holds two with that one form: then neither is admitted.
    fn by_key(&self, initiator: &[u8; 32]) -> Option<[u8; 32]>;

    /// Asked for its events, the initiator answered with `events`, oldest first, each as the
    /// bytes it carries one in: the key they admit, if they admit the initiator.
    fn by_events(&self, initiator: &[u8; 32], events: &[Vec<u8>]) -> Option<[u8; 32]>;

    /// Asked for its events, the initiator answered with a recovery claim by `authority`
    /// whose tag the caller has already checked for this connection: the identity that
    /// committed that authority, if the door holds one. The claimant is named by no key, so
    /// none is returned (#511).
    fn by_claim(&self, authority: &[u8; 32]) -> Option<String>;
}

/// The Montgomery form of an Ed25519 key, or `None` where the rule refuses the bytes as a key:
/// a value that is no key is not converted, and is not one of two keys that share a form.
fn montgomery(ed: &[u8; 32]) -> Option<[u8; 32]> {
    kotton_crypto::ed25519::VerifyingKey::from_bytes(ed)
        .ok()
        .map(|key| kotton_crypto::x25519::ed25519_pub_to_x25519(&key).to_bytes())
}

/// The one key of `keys`, each beside its Montgomery form, whose form is `initiator`; none
/// where two are.
fn one_of<'a>(
    keys: impl IntoIterator<Item = (&'a [u8; 32], Option<[u8; 32]>)>,
    initiator: &[u8; 32],
) -> Option<[u8; 32]> {
    let mut found = None;
    for (key, form) in keys {
        if form.as_ref() == Some(initiator) {
            if found.is_some_and(|f| f != *key) {
                return None;
            }
            found = Some(*key);
        }
    }
    found
}

/// Each held key beside its Montgomery form, `None` where it is no point.
type Forms = HashMap<[u8; 32], Option<[u8; 32]>>;

/// What a door admits today: a live set of Ed25519 keys, consulted at every connection, and
/// the admission a node that keeps identities' logs holds.
///
/// A device's standing holds its paired devices' keys and its node's admission; a contact's
/// door holds the one key the pair derives for the initiator this hour, and an empty admission.
#[derive(Clone, Debug)]
pub struct HeldKeys {
    keys: Arc<RwLock<HashSet<VerifyingKey>>>,
    /// Each held key's Montgomery form, made once per key rather than at every connection.
    /// Entries for keys no longer held are let go at the next connection's lookup.
    forms: Arc<Mutex<Forms>>,
    admission: Admission,
}

impl HeldKeys {
    pub fn new(keys: Arc<RwLock<HashSet<VerifyingKey>>>, admission: Admission) -> Self {
        Self {
            keys,
            forms: Arc::default(),
            admission,
        }
    }

    /// The set alone, and no admission by events or claim.
    pub fn only(keys: Arc<RwLock<HashSet<VerifyingKey>>>) -> Self {
        Self::new(keys, Admission::default())
    }
}

impl Admits for HeldKeys {
    fn by_key(&self, initiator: &[u8; 32]) -> Option<[u8; 32]> {
        let keys = self.keys.read().unwrap();
        let mut forms = self.forms.lock().unwrap();
        for key in keys.iter() {
            forms.entry(*key.as_bytes()).or_insert_with(|| montgomery(key.as_bytes()));
        }
        if forms.len() > keys.len() {
            let held: HashSet<&[u8; 32]> = keys.iter().map(VerifyingKey::as_bytes).collect();
            forms.retain(|k, _| held.contains(k));
        }
        one_of(keys.iter().map(|k| (k.as_bytes(), forms.get(k.as_bytes()).copied().flatten())), initiator)
    }

    fn by_events(&self, initiator: &[u8; 32], events: &[Vec<u8>]) -> Option<[u8; 32]> {
        // Each event's JSON: the log in today's form, which no event's fixed bytes carry. The
        // log that names devices has its fixed form (`kotton_wire::kel::DeviceKelEvent`), and
        // this site reads it once a connection carries that log.
        let mut offered: Vec<kotton_wire::kel::KelEvent> = events
            .iter()
            .map(|e| serde_json::from_slice(e).ok())
            .collect::<Option<_>>()?;
        let aid = offered.first()?.aid.to_string();
        // The candidate is taken from the offered events' keys, not from a set the door holds.
        // That is equivalent to asking for the key the events admit: `admits_device` below
        // replays the events from the door's own tip and accepts only where the key state they
        // end on is exactly `key`, so a key some event names but the replay does not end on is
        // refused there. And `key` is the one whose Montgomery form the handshake proved the
        // initiator holds; none where two offered keys share that form.
        //
        // The key first, as a claim's tag is checked first: events that name no key the
        // initiator holds are refused before the door looks up the identity they are for.
        let key = one_of(
            offered
                .iter()
                .map(|e| (&e.key_state.group_key, montgomery(&e.key_state.group_key))),
            initiator,
        )?;
        let tip = self.admission.tips.read().unwrap().get(&aid).cloned()?;
        // The initiator offers its latest events, not knowing where this door's log stands: what
        // is read is what follows the tip held, where the offer has it. An offer that ends on the
        // tip brings nothing, and admits nobody.
        if let Some(at) = offered.iter().position(|e| *e == tip) {
            offered.drain(..=at);
        }
        if offered.is_empty() {
            return None;
        }
        kotton_crypto::kel_verify::admits_device(
            &tip,
            &offered,
            &key,
            &kotton_crypto::kel_verify::LocalArbiter,
            false,
        )
        .ok()?;
        // Decided here; written down by the handler, which holds the database. The key is the
        // device's own, which the events name and the handshake proved.
        self.admission
            .admitted
            .write()
            .unwrap()
            .insert(key, Admitted::ByProof { aid, events: offered });
        Some(key)
    }

    fn by_claim(&self, authority: &[u8; 32]) -> Option<String> {
        self.admission.authority(authority)
    }
}

/// How a device that was not in the live set got in — recorded by the door at the
/// handshake, read by the request handler, which is the side that can persist it.
///
/// The handshake is where admission is *decided* (the trust boundary does not
/// move); the handler is where it is *written down*, because a door has no database.
/// This map is the one place the two meet, keyed by the key the handshake proved. A
/// claimant is not here: it is named by no key, and its standing travels with its
/// connection ([`Peer::Claim`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admitted {
    /// The events offered continued the tip this node held and named the device key: `events`
    /// is those that follow the tip, and none the node held.
    /// The handler persists membership and advances the tip (rule 4).
    ByProof {
        aid: String,
        events: Vec<kotton_wire::kel::KelEvent>,
    },
}

/// Everything a node knows that lets it admit a device it was never told about.
///
/// Three live maps behind one handle, shared between the doors and the daemon that keeps
/// them current: the identity tips (one event per identity), the recovery authorities a
/// claim on each hosted chain is answered to, and the admissions a door has granted and the handler has
/// not yet persisted. Cloning shares.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    /// AID → the latest key event this node holds for that identity.
    pub tips: KnownTips,
    /// Recovery public key → the AID a claim by it is answered for: what
    /// `kel_verify::claimable_authorities` returns for a hosted chain, and no other value.
    /// Written by [`Self::learn_chain`] and [`Self::forget`] alone, and read through
    /// [`Self::authority`] and [`Self::claimable`].
    pub(crate) authorities: Arc<RwLock<std::collections::HashMap<[u8; 32], String>>>,
    /// Device key → how it was admitted, pending persistence.
    pub admitted: Arc<RwLock<std::collections::HashMap<[u8; 32], Admitted>>>,
}

impl Admission {
    /// Learn (or re-learn) a hosted identity's chain: its tip, and the recovery authorities a
    /// claim is answered to.
    ///
    /// The identity's entries are made anew from the chain on each call, and are what
    /// `kel_verify::claimable_authorities` returns for it: the set in force at its tip, each
    /// authority committed before the one a later recovery was made under, and each rung a
    /// recovery revealed on the way to one of those, so words are known by the first rung
    /// whatever rung they stand on now. A set that
    /// does not make its event's commitment teaches the index nothing, and a member that is no
    /// Ed25519 key is not indexed.
    ///
    /// A chain that does not hold the tip held for the identity, an older one or another's
    /// branch, changes nothing. The caller hands a chain its key log's writer took, or the log
    /// as stored; one the writer refused never comes here.
    pub fn learn_chain(&self, chain: &[kotton_wire::kel::KelEvent]) {
        let Some(tip) = chain.last() else { return };
        let aid = tip.aid.to_string();
        // The tips' lock is held across both, so two chains learned at once are learned one
        // after the other, each against the tip the other left.
        let mut tips = self.tips.write().unwrap();
        if tips.get(&aid).is_some_and(|held| !chain.contains(held)) {
            return;
        }
        let claimable = kotton_crypto::kel_verify::claimable_authorities(chain);
        {
            let mut authorities = self.authorities.write().unwrap();
            authorities.retain(|_, owner| *owner != aid);
            for member in claimable.iter().filter(|m| VerifyingKey::from_bytes(m).is_ok()) {
                authorities.insert(*member, aid.clone());
            }
        }
        tips.insert(aid, tip.clone());
    }

    /// Forget an identity this node no longer hosts: its tip, every recovery
    /// authority that names it, and any admission granted for it and not yet
    /// written down. The inverse of [`Self::learn_chain`], for a vault dropping a
    /// tenant — after it, a device proving that identity's root or claiming one
    /// of its phrases is a stranger at the handshake.
    ///
    /// Keyed by AID alone. A caller hosting the same identity under another name
    /// re-learns that chain afterwards, which restores it.
    pub fn forget(&self, aid: &str) {
        self.tips.write().unwrap().remove(aid);
        self.authorities.write().unwrap().retain(|_, owner| owner != aid);
        self.admitted.write().unwrap().retain(|_, how| match how {
            Admitted::ByProof { aid: a, .. } => a != aid,
        });
    }

    /// The hosted identity `reserve_pub` answers a claim by, if
    /// any: what both doors read a recovery claim against.
    pub fn authority(&self, reserve_pub: &[u8; 32]) -> Option<String> {
        self.authorities.read().unwrap().get(reserve_pub).cloned()
    }

    /// The key of each recovery authority a claim is answered to here ([`Self::authority`]).
    pub fn claimable(&self) -> Vec<[u8; 32]> {
        self.authorities.read().unwrap().keys().copied().collect()
    }

    /// Take the pending admission for `device_pub`, if a door granted one.
    pub fn take_admitted(&self, device_pub: &[u8; 32]) -> Option<Admitted> {
        self.admitted.write().unwrap().remove(device_pub)
    }

    /// Peek at the pending admission for `device_pub` without consuming it.
    pub fn admitted(&self, device_pub: &[u8; 32]) -> Option<Admitted> {
        self.admitted.read().unwrap().get(device_pub).cloned()
    }
}

/// Test fixture: an honest hosted chain holding every kind of event, from the phrase `seed`.
///
/// The inception commits `{K_rec[0]}`; an add-recovery grows it to `{K_rec[0], a}`; a
/// cooperative rotation and an interaction carry that forward; a mnemonic rotation reveals
/// `K_rec[0]` and commits `{K_rec[1]}`; and a guardian rotation reveals `K_rec[1]` and commits
/// `{g}`. `a` and `g` are keys of seeds 61 and 62.
#[cfg(test)]
pub(crate) fn a_hosted_chain_of_every_kind(seed: &[u8; 32]) -> Vec<kotton_wire::kel::KelEvent> {
    use ed25519_dalek::{Signer, SigningKey};
    use kotton_crypto::kel_verify as kel;
    use kotton_wire::kel::{Authorization, ContestWindow, EventKind, KelEvent, KeyState};
    let key = |n: u8| SigningKey::from_bytes(&[n; 32]);
    let rung = |i| SigningKey::from_bytes(&kotton_crypto::kdf::derive_kel_recovery_key(seed, i));
    let state = |k: &SigningKey| KeyState { group_key: k.verifying_key().to_bytes(), threshold: 1, participants: 1 };
    let signed = |mut e: KelEvent, by: &SigningKey| {
        let sig = by.sign(e.canonical().as_bytes()).to_bytes().to_vec();
        e.authorization = match e.authorization {
            Authorization::Guardian { revealed_group_key, proof, .. } => Authorization::Guardian { revealed_group_key, proof, sig },
            _ => Authorization::Quorum { sig },
        };
        e
    };
    let next = |prev: &KelEvent, kind, k: &SigningKey| KelEvent {
        aid: prev.aid.clone(),
        seq: prev.seq + 1,
        prev_event_digest: Some(kel::digest(prev)),
        kind,
        key_state: state(k),
        recovery_commitment: prev.recovery_commitment,
        recovery_set: Vec::new(),
        authorization: Authorization::Quorum { sig: vec![0u8; 64] },
        contest_window: None,
    };
    let start = SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(seed));
    let (first, second, third) = (key(63), key(64), key(65));
    let r0 = rung(0).verifying_key().to_bytes();
    let inception = kel::build_user_inception(seed);
    let grown = [r0, key(61).verifying_key().to_bytes()];
    let add = kel::build_add_recovery(&inception, &grown, &start);
    let cooperative = signed(next(&add, EventKind::RotationCooperative, &first), &start);
    let interaction = signed(next(&cooperative, EventKind::Interaction, &first), &first);
    let mnemonic = kel::build_mnemonic_rotation(&interaction, seed, 0, &second, 0, &grown);
    let g = key(62).verifying_key().to_bytes();
    let mut guardian = next(&mnemonic, EventKind::RotationGuardian, &third);
    guardian.recovery_commitment = kel::recovery_root(&[g]);
    guardian.recovery_set = vec![g];
    guardian.contest_window = Some(ContestWindow { min_seconds: 0 });
    guardian.authorization = Authorization::Guardian {
        revealed_group_key: rung(1).verifying_key().to_bytes(),
        proof: Vec::new(),
        sig: Vec::new(),
    };
    let guardian = signed(guardian, &rung(1));
    vec![inception, add, cooperative, interaction, mnemonic, guardian]
}

/// AID → the latest key event this node holds for that identity.
///
/// A **tip**, not a log: `validate` reads only the immediately preceding event, so a verifier
/// kept current needs one event per identity and nothing before it.
pub type KnownTips = Arc<RwLock<std::collections::HashMap<String, kotton_wire::kel::KelEvent>>>;

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(n: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
    }

    /// `key(n)` as the key the allowlist holds.
    fn on_list(n: u8) -> VerifyingKey {
        VerifyingKey::from_bytes(&key(n)).unwrap()
    }

    /// The responder names the initiator by the key it holds whose Montgomery form the
    /// handshake delivered, and by no other.
    #[test]
    fn a_held_key_is_found_by_its_montgomery_form() {
        let held = HeldKeys::only(Arc::new(RwLock::new(HashSet::from([on_list(1), on_list(2)]))));
        assert_eq!(held.by_key(&montgomery(&key(2)).unwrap()), Some(key(2)));
        assert_eq!(held.by_key(&montgomery(&key(3)).unwrap()), None);
    }

    /// The forms are kept beside the live set: a key added is found at the next connection,
    /// and one removed is found no longer.
    #[test]
    fn the_kept_forms_follow_the_live_set() {
        let set = Arc::new(RwLock::new(HashSet::from([on_list(1)])));
        let held = HeldKeys::only(Arc::clone(&set));
        assert_eq!(held.by_key(&montgomery(&key(1)).unwrap()), Some(key(1)));
        set.write().unwrap().insert(on_list(2));
        assert_eq!(held.by_key(&montgomery(&key(2)).unwrap()), Some(key(2)));
        set.write().unwrap().remove(&on_list(1));
        assert_eq!(held.by_key(&montgomery(&key(1)).unwrap()), None);
        set.write().unwrap().insert(on_list(3));
        assert_eq!(held.by_key(&montgomery(&key(3)).unwrap()), Some(key(3)));
        assert_eq!(held.forms.lock().unwrap().len(), 2, "the removed key's form is let go");
    }

    /// A key and its negation have one Montgomery form; a door that holds both admits
    /// neither, since it could not say which the initiator is.
    #[test]
    fn two_held_keys_with_one_montgomery_form_admit_neither() {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        let k = key(1);
        let negated = (-CompressedEdwardsY(k).decompress().unwrap()).compress().to_bytes();
        assert_eq!(montgomery(&k), montgomery(&negated));
        let held = HeldKeys::only(Arc::new(RwLock::new(HashSet::from([VerifyingKey::from_bytes(&k).unwrap(), VerifyingKey::from_bytes(&negated).unwrap()]))));
        assert_eq!(held.by_key(&montgomery(&k).unwrap()), None);
    }

    /// **The door converts no value that is no key.** For every key vector the rule refuses,
    /// `montgomery` reads `None`, and a key offered under those bytes (as an event's key
    /// state offers one) is not the key whose form an initiator holds, even where the bytes
    /// decode to a point whose form that is.
    #[test]
    fn a_value_the_rule_refuses_has_no_montgomery_form_at_the_door() {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        for (name, bytes) in kotton_crypto::ed25519::refused_keys() {
            assert_eq!(montgomery(&bytes), None, "{name}");
            if let Some(point) = CompressedEdwardsY(bytes).decompress() {
                let form = point.to_montgomery().to_bytes();
                assert_eq!(one_of([(&bytes, montgomery(&bytes))], &form), None, "{name}");
            }
        }
    }

    /// Events that are not events, and a claim by an authority no held identity committed,
    /// admit nobody.
    #[test]
    fn nothing_offered_by_a_stranger_admits_it() {
        let held = HeldKeys::only(Arc::new(RwLock::new(HashSet::new())));
        let initiator = montgomery(&key(4)).unwrap();
        assert_eq!(held.by_events(&initiator, &[b"not an event".to_vec()]), None);
        assert_eq!(held.by_events(&initiator, &[]), None);
        assert_eq!(held.by_claim(&key(5)), None);
    }
}

/// What a node's admission admits, asked as a door asks it ([`HeldKeys`]): by the key the
/// handshake delivered, by the events the initiator offers, and by the authority a claim names
/// once its tag has been checked for the connection.
#[cfg(test)]
mod admission_tests {
    use super::*;
    use kotton_crypto::kel_verify::{build_mnemonic_rotation, build_user_inception};

    /// A blind node holding only the inception, and a device recovered from the phrase.
    fn scenario() -> (kotton_wire::kel::KelEvent, ed25519_dalek::SigningKey, Vec<kotton_wire::kel::KelEvent>) {
        let seed = [42u8; 32];
        let inception = build_user_inception(&seed);
        let recovered = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let rotation = build_mnemonic_rotation(&inception, &seed, 0, &recovered, 0, &[kotton_crypto::kel_verify::kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0))]);
        (inception, recovered, vec![rotation])
    }

    /// The Montgomery form the handshake delivers for `key`.
    fn initiator(key: &ed25519_dalek::SigningKey) -> [u8; 32] {
        montgomery(&key.verifying_key().to_bytes()).unwrap()
    }

    /// Each event as the frame that answers an ask carries it.
    fn offered(events: &[kotton_wire::kel::KelEvent]) -> Vec<Vec<u8>> {
        events.iter().map(|e| serde_json::to_vec(e).unwrap()).collect()
    }

    /// A door that holds no key and the admission of a node that has learned `chain`.
    fn hosting(chain: &[kotton_wire::kel::KelEvent]) -> (HeldKeys, Admission) {
        let admission = Admission::default();
        admission.learn_chain(chain);
        (HeldKeys::new(Arc::new(RwLock::new(HashSet::new())), admission.clone()), admission)
    }

    /// The authority of rung `rung` of the phrase `seed`.
    fn rung(seed: &[u8; 32], rung: u64) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_kel_recovery_key(seed, rung))
            .verifying_key()
            .to_bytes()
    }

    /// A device the node was never told about is admitted because the events it offers prove
    /// it now speaks for an identity the node holds.
    #[test]
    fn a_recovered_device_is_admitted_on_proof() {
        let (inception, recovered, events) = scenario();
        let (door, _) = hosting(std::slice::from_ref(&inception));
        assert_eq!(door.by_events(&initiator(&recovered), &offered(&events)), Some(recovered.verifying_key().to_bytes()));
    }

    /// The live set still decides the ordinary case, with no events offered and no tips held.
    #[test]
    fn a_held_device_is_admitted_with_no_events() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let door = HeldKeys::only(Arc::new(RwLock::new(HashSet::from([VerifyingKey::from_bytes(&sk.verifying_key().to_bytes()).unwrap()]))));
        assert_eq!(door.by_key(&initiator(&sk)), Some(sk.verifying_key().to_bytes()));
    }

    /// A stranger offering a valid chain for their own identity is refused: the node holds no
    /// tip it continues.
    #[test]
    fn a_valid_chain_for_an_identity_this_node_does_not_host_is_refused() {
        let (inception, _, _) = scenario();
        let other_seed = [77u8; 32];
        let theirs = build_user_inception(&other_seed);
        let attacker = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
        let rotation = build_mnemonic_rotation(&theirs, &other_seed, 0, &attacker, 0, &[kotton_crypto::kel_verify::kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&other_seed, 0))]);
        let (door, admission) = hosting(std::slice::from_ref(&inception));
        assert_eq!(door.by_events(&initiator(&attacker), &offered(&[rotation])), None);
        assert!(admission.admitted.read().unwrap().is_empty(), "a refusal recorded something");
    }

    /// Offering nothing, and offering events for a hosted identity from a key they do not
    /// name, are refused alike, and nothing is recorded for either.
    #[test]
    fn every_refusal_reads_the_same() {
        let (inception, _, events) = scenario();
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
        let (door, admission) = hosting(std::slice::from_ref(&inception));
        assert_eq!(door.by_key(&initiator(&stranger)), None);
        assert_eq!(door.by_events(&initiator(&stranger), &[]), None);
        assert_eq!(door.by_events(&initiator(&stranger), &offered(&events)), None);
        assert!(admission.admitted.read().unwrap().is_empty(), "a refusal recorded something");
    }

    /// A device holding only the phrase proves a recovery authority the hosted chain
    /// committed: the claim names the identity, and nothing is recorded for the claimant:
    /// a claimant is named by no key, so no table shared across connections holds it.
    #[test]
    fn a_device_holding_only_the_phrase_is_admitted_on_a_recovery_claim() {
        let seed = [42u8; 32];
        let inception = build_user_inception(&seed);
        let (door, admission) = hosting(std::slice::from_ref(&inception));
        assert_eq!(door.by_claim(&rung(&seed, 0)), Some(inception.aid.to_string()));
        assert!(admission.admitted.read().unwrap().is_empty(), "a claimant was recorded");
    }

    /// An identity forgotten is a stranger: a claim on it and proof of its root are refused,
    /// a pending admission for it goes with it, and another hosted identity's claim still
    /// admits.
    #[test]
    fn a_forgotten_identity_is_admitted_by_neither_claim_nor_proof() {
        let seed = [42u8; 32];
        let inception = build_user_inception(&seed);
        let other_seed = [43u8; 32];
        let other = build_user_inception(&other_seed);
        let (door, admission) = hosting(std::slice::from_ref(&inception));
        admission.learn_chain(std::slice::from_ref(&other));
        assert!(door.by_claim(&rung(&seed, 0)).is_some());
        let (_, recovered, events) = scenario();
        assert!(door.by_events(&initiator(&recovered), &offered(&events)).is_some(), "proof of the root admits while it is hosted");
        assert!(admission.admitted(&recovered.verifying_key().to_bytes()).is_some());

        admission.forget(&inception.aid.to_string());
        assert_eq!(admission.admitted(&recovered.verifying_key().to_bytes()), None, "a pending admission for the forgotten identity goes with it");
        assert_eq!(door.by_claim(&rung(&seed, 0)), None, "a claim on a forgotten identity is refused");
        assert_eq!(door.by_events(&initiator(&recovered), &offered(&events)), None, "and so is proof of its root");
        assert_eq!(door.by_claim(&rung(&other_seed, 0)), Some(other.aid.to_string()), "the identity not forgotten is still admitted");
    }

    /// The honest chain the tests below change one event of resolves, and the index holds the
    /// set in force at its tip and the two rungs whose rotations led there, and not the key a
    /// recovery left out.
    #[test]
    fn the_hosted_chain_of_every_kind_is_honest() {
        let chain = a_hosted_chain_of_every_kind(&[42u8; 32]);
        let kinds: Vec<_> = chain.iter().map(|e| e.kind).collect();
        use kotton_wire::kel::EventKind::*;
        assert_eq!(kinds, [Inception, RotationAddRecovery, RotationCooperative, Interaction, RotationMnemonic, RotationGuardian]);
        kotton_crypto::kel_verify::resolve_current_key(&chain, &kotton_crypto::kel_verify::LocalArbiter, false)
            .expect("the fixture is an honest chain");
        let admission = Admission::default();
        admission.learn_chain(&chain);
        let aid = chain[0].aid.to_string();
        let seed = [42u8; 32];
        for held in [rung(&seed, 0), rung(&seed, 1), key_of(62)] {
            assert_eq!(admission.authority(&held), Some(aid.clone()));
        }
        assert_eq!(admission.authority(&key_of(61)), None, "a key a recovery left out is held");
    }

    /// The Ed25519 key of the seed `[n; 32]`.
    fn key_of(n: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
    }

    /// For each kind of event, a chain in which that one event carries a set that does not
    /// make its commitment (the set it commits and one key more) teaches the index no key of
    /// that set alone: a claim by the key no event commits is refused as a stranger is, and
    /// nothing is recorded. The phrase the chain commits still admits, and every key the index
    /// holds is one another event's set commits or a recovery revealed.
    #[test]
    fn a_carried_set_that_does_not_make_its_commitment_teaches_the_index_nothing() {
        use kotton_crypto::kel_verify::committed_set;
        let seed = [42u8; 32];
        let honest = a_hosted_chain_of_every_kind(&seed);
        let x = key_of(33);
        for at in 0..honest.len() {
            let mut chain = honest.clone();
            let mut carried = committed_set(&chain[at]).unwrap_or_default().to_vec();
            carried.push(x);
            chain[at].recovery_set = carried;
            assert_eq!(committed_set(&chain[at]), None);
            let kind = chain[at].kind;
            let mut known: std::collections::BTreeSet<[u8; 32]> =
                chain.iter().flat_map(|e| committed_set(e).unwrap_or_default().to_vec()).collect();
            known.extend([rung(&seed, 0), rung(&seed, 1)]);

            let (door, admission) = hosting(&chain);
            for m in admission.authorities.read().unwrap().keys() {
                assert!(known.contains(m), "{kind:?}: the index holds {m:?}, which no event commits");
            }
            assert_eq!(door.by_claim(&x), None, "{kind:?}: refused as a stranger is");
            assert!(admission.admitted.read().unwrap().is_empty(), "{kind:?}: nothing is recorded");
            assert!(door.by_claim(&rung(&seed, 0)).is_some(), "{kind:?}: the committed phrase admits");
        }
    }

    /// The chain of an identity whose phrases are `[n; 32]` for each `n` in `phrases`, and the
    /// key it stands on.
    fn chain_of(phrases: &[u8]) -> (Vec<kotton_wire::kel::KelEvent>, ed25519_dalek::SigningKey) {
        let start = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let mut chain = vec![kotton_crypto::kel_verify::build_fresh_inception(&start)];
        for n in phrases {
            adds(&mut chain, *n, &start);
        }
        (chain, start)
    }

    /// The phrase `[n; 32]` added to `chain`, which stands on `by`.
    fn adds(chain: &mut Vec<kotton_wire::kel::KelEvent>, n: u8, by: &ed25519_dalek::SigningKey) {
        let mut set = kotton_crypto::kel_verify::tip_set(chain).unwrap_or_default().to_vec();
        set.push(rung(&[n; 32], 0));
        chain.push(kotton_crypto::kel_verify::build_add_recovery(chain.last().unwrap(), &set, by));
    }

    /// A recovery of `chain` by the phrase `[n; 32]`, onto the key returned.
    fn recovers(chain: &mut Vec<kotton_wire::kel::KelEvent>, n: u8, onto: u8) -> ed25519_dalek::SigningKey {
        let next = ed25519_dalek::SigningKey::from_bytes(&[onto; 32]);
        chain.push(kotton_crypto::kel_verify::rotation_by_phrase(chain, &[n; 32], &next, 0).expect("the phrase recovers"));
        next
    }

    /// **A claim is answered to words in force.** Of two phrases, the first recovers, and a claim
    /// by the other is refused at the door that learned both. Words in force claim by their first
    /// rung after none, one and six recoveries; and two phrases added after them claim beside
    /// them. A door that learns the chain at once answers as one that learned each step.
    #[test]
    fn a_claim_is_answered_to_words_in_force_and_to_no_others() {
        let (mut chain, _) = chain_of(&[20, 21]);
        let aid = Some(chain[0].aid.to_string());
        let (door, admission) = hosting(&chain);
        for n in [20, 21] {
            assert_eq!(door.by_claim(&rung(&[n; 32], 0)), aid, "phrase {n}, in force");
        }
        let mut stands = recovers(&mut chain, 20, 100);
        for made in 1..=6 {
            if made > 1 {
                stands = recovers(&mut chain, 20, 99 + made);
            }
            admission.learn_chain(&chain);
            let (at_once, _) = hosting(&chain);
            for door in [&door, &at_once] {
                assert_eq!(door.by_claim(&rung(&[20; 32], 0)), aid, "after {made} recoveries, by the first rung");
                assert_eq!(door.by_claim(&rung(&[21; 32], 0)), None, "after {made} recoveries, the words it retired");
            }
        }
        adds(&mut chain, 22, &stands);
        adds(&mut chain, 23, &stands);
        admission.learn_chain(&chain);
        for n in [20, 22, 23] {
            assert_eq!(door.by_claim(&rung(&[n; 32], 0)), aid, "phrase {n}, in force after the recoveries");
        }
        assert_eq!(door.by_claim(&rung(&[21; 32], 0)), None);
    }

    /// **Words the log committed before the words a recovery used are answered after it**, by
    /// the door that learned each step and by one that learns the chain at once.
    #[test]
    fn a_claim_by_words_committed_before_the_words_a_recovery_used_is_answered() {
        let (mut chain, _) = chain_of(&[20, 21, 22]);
        let aid = Some(chain[0].aid.to_string());
        let (door, admission) = hosting(&chain);
        recovers(&mut chain, 21, 100);
        admission.learn_chain(&chain);
        for door in [&door, &hosting(&chain).0] {
            let answered = [20, 21, 22].map(|n| door.by_claim(&rung(&[n; 32], 0)));
            assert_eq!(answered, [aid.clone(), aid.clone(), None]);
        }
    }

    /// **A chain older than the one held, or of another branch, changes nothing**, and neither
    /// does an empty one or another identity's: the tip and every claim are as they were.
    #[test]
    fn a_chain_that_does_not_hold_the_tip_held_changes_nothing() {
        let (mut chain, start) = chain_of(&[20]);
        let mut branch = chain.clone();
        adds(&mut chain, 21, &start);
        let older = chain.clone();
        recovers(&mut chain, 21, 100);
        adds(&mut branch, 22, &start);
        let (door, admission) = hosting(&chain);
        let held = || (admission.authorities.read().unwrap().clone(), admission.tips.read().unwrap().clone());
        let before = held();
        for (which, other) in [("older", &older), ("another branch", &branch), ("empty", &Vec::new())] {
            admission.learn_chain(other);
            assert!(held() == before, "a chain that is {which} changed the index");
        }
        let theirs = build_user_inception(&[77u8; 32]);
        admission.learn_chain(std::slice::from_ref(&theirs));
        assert_eq!(door.by_claim(&rung(&[21; 32], 0)), Some(chain[0].aid.to_string()));
        assert_eq!(door.by_claim(&rung(&[77; 32], 0)), Some(theirs.aid.to_string()));
    }

    /// A member that is no Ed25519 key is not indexed, though its set makes its commitment.
    #[test]
    fn a_committed_member_that_is_no_key_is_not_indexed() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let honest = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]).verifying_key().to_bytes();
        for refused in [kotton_crypto::ed25519::refused::SMALL_ORDER_KEY, kotton_crypto::ed25519::refused::NOT_A_POINT] {
            let mut inception = kotton_crypto::kel_verify::build_inception(&sk, &[honest]);
            inception.recovery_commitment = kotton_crypto::kel_verify::recovery_root(&[honest, refused]);
            inception.recovery_set = vec![honest, refused];
            let admission = Admission::default();
            admission.learn_chain(&[inception]);
            assert!(admission.authority(&honest).is_some());
            assert_eq!(admission.authority(&refused), None);
        }
    }

    /// A claim by an authority no hosted chain committed is refused, as offering nothing is.
    /// That a claim answers one connection and no other is its tag's, checked by the door
    /// before this is asked (`relayed`'s `a_recovery_claim_is_admitted_by_its_tag_and_the_authority_held`).
    #[test]
    fn a_claim_by_an_authority_no_hosted_chain_committed_is_refused() {
        let seed = [42u8; 32];
        let inception = build_user_inception(&seed);
        let (door, admission) = hosting(std::slice::from_ref(&inception));
        let unknown = ed25519_dalek::SigningKey::from_bytes(&[23u8; 32]).verifying_key().to_bytes();
        assert_eq!(door.by_claim(&unknown), None);
        assert!(admission.admitted.read().unwrap().is_empty());
    }

    /// Admission by proof records a verdict the handler can persist: the identity and the
    /// events, keyed by the key the handshake proved.
    #[test]
    fn admission_by_proof_records_what_the_handler_must_persist() {
        let (inception, recovered, events) = scenario();
        let (door, admission) = hosting(std::slice::from_ref(&inception));
        assert!(door.by_events(&initiator(&recovered), &offered(&events)).is_some());
        let key = recovered.verifying_key().to_bytes();
        assert_eq!(
            admission.take_admitted(&key),
            Some(Admitted::ByProof { aid: inception.aid.to_string(), events })
        );
        assert_eq!(admission.take_admitted(&key), None, "taken once, gone");
    }

    /// A node holding no tips admits nothing by events.
    #[test]
    fn a_node_with_no_tips_admits_nothing_by_events() {
        let (_, recovered, events) = scenario();
        let door = HeldKeys::only(Arc::new(RwLock::new(HashSet::new())));
        assert_eq!(door.by_events(&initiator(&recovered), &offered(&events)), None);
    }
}
