// SPDX-License-Identifier: AGPL-3.0-or-later
//! The people who stand on this device, and the source a dialer asks for a person's key.
//!
//! The daemons name people, not keys: [`DeviceRuntime::person_stands`],
//! [`DeviceRuntime::person_registers`], [`DeviceRuntime::person_leaves`] and
//! [`DeviceRuntime::person_window_moved`] read a person's device key through `core/identity` and
//! hand it to `core/peer`; a person's registered standing is given its handler by
//! [`DeviceRuntime::person_served`], and the node's own by [`DeviceRuntime::stand_node`].
//!
//! `core/peer` is handed a source of device keys ([`kotton_peer::DeviceKeys`]) and asks it at
//! each dial for the person a connect names; it keeps no key between dials. The source here
//! ([`PeoplesKeys`]) answers the person's own device key as `core/identity` reads it
//! ([`kotton_identity::provisioning::read_device_key_under`]): for a person with a sealed copy on
//! this device, the key memory custody holds while their unlock is open and nothing once it has
//! closed; for a person with none, the key the platform's store keeps. A stand reads through the
//! same source, so a person is dialled for and stood under one key by one read. No device key is
//! built from the machine's key.
//!
//! **No ceremony holds a person's keys past their unlock.** A ceremony a person opens here reads
//! their device key and opens its end in one step under their lock
//! ([`DeviceRuntime::key_for_a_ceremony`], [`DeviceRuntime::key_a_join_announces`]), and their
//! leaving ([`DeviceRuntime::person_leaves`]) ends it: the ceremony is dropped with every key it
//! held, and proves nothing after.
//!
//! **Two reads of one person's key are applied in the order they were made, and no person's read
//! waits on another's.** `person_stands`, `person_registers`, `person_window_moved` and
//! `person_leaves` each hold the person's own lock of the runtime's (`standing_reads`, one for each
//! person, made at their first call and kept) from before the read to after the change of the table
//! it makes, so no other of the four falls between a read and its change for that person; in
//! `core/peer` the comparison of the key read with the standing's and the change it decides are one
//! hold of the table's write lock ([`kotton_peer::reachability::Reachability::person_read_again`]).
//! The map of locks is held only to find or make a person's entry, and is let go before that entry
//! is taken. The locks cannot deadlock: a call holds one person's lock and takes no other's; what
//! is done under it reads custody, changes the table and opens or ends the person's ceremonies
//! (whose map is held for that alone), and never adopts, writes or seals a key;
//! the host's call (`device_key_moved`), which takes it, arrives at the end of an adoption, made by
//! a caller that does not hold it; and nothing that holds the table's lock takes it.

use crate::runtime::DeviceRuntime;
use kotton_device_key::{DeviceKey, Held};
use kotton_peer::PeerHandler;

impl DeviceRuntime {
    /// Stand `user_id` on this device's doors, served by `handler`: their standing is
    /// registered ([`Self::person_registers`]) and served ([`Self::person_served`]), both under
    /// their lock. Where they stand already under the key read, their standing keeps its place
    /// and takes the time read, and is given `handler` under a new identity; under another key
    /// it is replaced.
    ///
    /// `false` where no key is read for them or its time has passed, and an error where the
    /// read fails or another standing answers under the same Montgomery form, or the key read
    /// has a time and the listener's timer cannot run: in each of these the person stands on
    /// nothing when it returns, whatever standing they had before the call is withdrawn.
    pub fn person_stands(&self, user_id: &str, handler: PeerHandler) -> anyhow::Result<bool> {
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        match self.register(user_id) {
            Ok(true) => Ok(self.reachability.serve_person(user_id, handler)),
            refused => refused,
        }
    }

    /// Read `user_id`'s key through `core/identity`
    /// ([`kotton_identity::provisioning::read_device_key`]) and register their standing under it
    /// with the time the read gave, as one step under their lock. A person who did not stand is
    /// registered in no door and holds no reservation until their standing is served
    /// ([`Self::person_served`]), so a caller can fill its set and admission between the two
    /// ([`Self::set_for`], [`Self::admission_for`]). Where they stand already under the key read,
    /// their standing is kept as it is, in its doors: its identity, its handler, its connections
    /// and its reservations, and it takes the time read; such a standing is not served again,
    /// since serving gives a new identity. Under another key it is replaced, carrying its set,
    /// admission and handler under a new identity.
    ///
    /// Answers whether a key was read and registered: `false` where no key is read for them or
    /// its time has passed, and an error where the read fails or another standing answers under
    /// the same Montgomery form, or the key read has a time and the listener's timer cannot run;
    /// in each of these the person stands on nothing when it returns.
    pub fn person_registers(&self, user_id: &str) -> anyhow::Result<bool> {
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        self.register(user_id)
    }

    /// Give `user_id`'s registered standing the handler that serves a connection admitted under
    /// it, under a new identity: from then on it is in the kept door and holds its reservations.
    /// `false` where they do not stand. A connection admitted under the identity it replaces is
    /// given no handler, so a standing already served is not served again
    /// ([`Self::person_is_served`]).
    pub fn person_served(&self, user_id: &str, handler: PeerHandler) -> bool {
        self.reachability.serve_person(user_id, handler)
    }

    /// Whether `user_id` stands on this device's doors and until when, as the table holds it
    /// now: until their standing's time, with no end, or not at all.
    pub fn standing_state(&self, user_id: &str) -> kotton_wire::ipc::StandingState {
        use kotton_wire::ipc::StandingState;
        match self.reachability.person_standing(user_id).map(|s| s.ends) {
            Some(kotton_device_key::Ends::Until(until)) => StandingState::Until { until },
            Some(kotton_device_key::Ends::NoSealedCopy) => StandingState::NoEnd,
            None => StandingState::NotStanding,
        }
    }

    /// Whether `user_id` stands and their standing has been given a handler.
    pub fn person_is_served(&self, user_id: &str) -> bool {
        self.reachability.is_person_served(user_id)
    }

    /// Drop `user_id`'s entry of the locks a read of a person's key and its change of the table
    /// share. For a removal, once the person has left and their secrets are deleted: a call made
    /// after it makes the entry again, and finds nothing of theirs to read.
    pub fn person_removed(&self, user_id: &str) {
        self.standing_reads.write().unwrap_or_else(std::sync::PoisonError::into_inner).remove(user_id);
    }

    /// [`Self::person_registers`]'s work, `user_id`'s lock held.
    fn register(&self, user_id: &str) -> anyhow::Result<bool> {
        let registered = match self.read_under_lock(user_id) {
            Ok(Some(held)) => self
                .reachability
                .stand_person(user_id, held)
                .map_err(|e| anyhow::anyhow!("{user_id}'s standing: {e}")),
            Ok(None) => Ok(false),
            Err(e) => Err(e),
        };
        if !matches!(registered, Ok(true)) {
            self.reachability.withdraw_person(user_id);
        }
        registered
    }

    /// Let `user_id`'s standing go: their doors, reservations and introduced listeners end, and
    /// their key leaves `core/peer`. Every ceremony they opened here ends with it
    /// ([`CeremonyEnd`]), and with it each key of theirs the ceremony held. `false` where they
    /// did not stand.
    pub fn person_leaves(&self, user_id: &str) -> bool {
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        self.ceremonies.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(user_id);
        self.reachability.withdraw_person(user_id)
    }

    /// `user_id`'s device key as it reads now, for a ceremony they open here, with that
    /// ceremony's end: read under their lock and opened in the same step, so a ceremony that
    /// read their key is one their leaving ends ([`Self::person_leaves`]). `None` where no key
    /// is read for them, and an error where the read fails.
    pub(crate) fn key_for_a_ceremony(&self, user_id: &str) -> anyhow::Result<Option<(DeviceKey, CeremonyEnd)>> {
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        Ok(self.read_under_lock(user_id)?.map(|held| (held.key, self.ceremony_opened_by(user_id))))
    }

    /// The end of a ceremony `user_id` opens now, their lock held: it comes when they leave.
    fn ceremony_opened_by(&self, user_id: &str) -> CeremonyEnd {
        let mut open = self.ceremonies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let ends = open.entry(user_id.to_string()).or_insert_with(|| tokio::sync::watch::channel(()).0);
        CeremonyEnd(Some(ends.subscribe()))
    }

    /// Read `user_id`'s key again, now that the window custody holds it for has moved or what
    /// custody holds for them has changed: the time read is their standing's time, later or
    /// earlier, and the standing keeps its identity and its reservations; where the key read
    /// is another key the standing is replaced; where nothing is read, or the read fails, the
    /// standing is dropped. Nothing where `user_id` does not stand.
    pub fn person_window_moved(&self, user_id: &str) {
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        if !self.reachability.people().iter().any(|p| p == user_id) {
            return;
        }
        let read = match self.read_under_lock(user_id) {
            Ok(read) => read,
            Err(_) => {
                tracing::warn!(user_id, "a person's device key could not be read again; their standing is let go");
                None
            }
        };
        if let Err(e) = self.reachability.person_read_again(user_id, read) {
            tracing::warn!(user_id, error = %e, "a person's standing could not take the key read again; it is let go");
            self.reachability.withdraw_person(user_id);
        }
    }

    /// `user_id`'s own lock of the one step a read of their key and the change of the table it
    /// makes are (the module doc says what holds it), made at their first call and kept. The
    /// map is let go before the lock it answers is taken.
    fn reads_of(&self, user_id: &str) -> std::sync::Arc<std::sync::Mutex<()>> {
        let known = self.standing_reads.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(user_id).cloned();
        match known {
            Some(lock) => lock,
            None => {
                let mut locks = self.standing_reads.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                std::sync::Arc::clone(locks.entry(user_id.to_string()).or_default())
            }
        }
    }

    /// Read `user_id`'s device key, their lock held, through the source a dial asks
    /// ([`PeoplesKeys`]).
    fn read_under_lock(&self, user_id: &str) -> anyhow::Result<Option<Held>> {
        #[cfg(test)]
        self.read_holds.reached(user_id);
        self.peoples_keys().read(user_id)
    }

    /// The source of people's device keys a dial asks ([`PeoplesKeys`]).
    pub(crate) fn peoples_keys(&self) -> PeoplesKeys {
        PeoplesKeys { base_dir: self.base_dir.clone(), device_keys: std::sync::Arc::clone(&self.device_keys) }
    }

    /// `user_id`'s device key as a read answers it now, where it is still readable at this
    /// moment, and `None` where nothing is read, its time has passed, or the read fails.
    fn live_key_of(&self, user_id: &str) -> Option<DeviceKey> {
        let held = kotton_peer::DeviceKeys::device_key_of(&self.peoples_keys(), user_id)?;
        held.ends.live_at(kotton_common::time::now_secs()).then_some(held.key)
    }

    /// The public half of `user_id`'s device key, as the Ed25519 rule's type, where it reads
    /// now ([`Self::live_key_of`]): what names this device for that person, to their own other
    /// devices, their contacts and their store's history. Read from custody, not from the
    /// table, so it answers for a person who reads and does not stand.
    pub fn device_public_key(&self, user_id: &str) -> Option<kotton_crypto::ed25519::VerifyingKey> {
        self.live_key_of(user_id)?.verifying_key().ok()
    }

    /// The `did:key` of `user_id`'s device key ([`Self::device_public_key`]).
    pub fn device_did_of(&self, user_id: &str) -> Option<String> {
        Some(kotton_crypto::DidKeyMethod::from_public_key(&self.device_public_key(user_id)?).to_string())
    }

    /// Sign for `message_id`, which `from_did` received from `to_did`, under `user_id`'s device
    /// key: the acknowledgement alone, under its own domain tag. `None` where their key does not
    /// read now. The key is read and dropped here, and no caller holds it.
    pub fn sign_delivery_ack_for(
        &self,
        user_id: &str,
        message_id: &str,
        from_did: &str,
        to_did: &str,
    ) -> Option<kotton_wire::ipc::DeliveryAck> {
        let key = self.live_key_of(user_id)?;
        Some(kotton_crypto::delivery_ack::sign(message_id, from_did, to_did, key.signing_key()))
    }

    /// Give the node's own standing, under this machine's key, the handler that serves a
    /// connection admitted under it, wherever it was admitted: the peer listener, a reservation,
    /// a link a carrier hands in and an introduction. Nothing at a node told it holds people
    /// ([`kotton_peer::Reachability::holds_people`]), which holds no node's standing.
    pub fn stand_node(&self, handler: PeerHandler) {
        if self.reachability.is_told_it_holds_people() {
            return;
        }
        self.reachability.serve_standing(&self.machine_key.verifying_key().to_bytes(), handler);
    }

    /// Let go of `user_id`'s device key here and of nothing else, leaving their unlock as it is
    /// and their standing as the table holds it ([`kotton_identity::provisioning::forget_device_key`]).
    /// For cases.
    #[cfg(any(test, feature = "test-support"))]
    pub fn forget_device_key_of(&self, user_id: &str) -> anyhow::Result<()> {
        kotton_identity::provisioning::forget_device_key(self, user_id)
    }

    /// Whether the node's own standing has been given a handler ([`Self::stand_node`]).
    pub fn node_is_served(&self) -> bool {
        self.reachability.is_served(&self.machine_key.verifying_key().to_bytes())
    }
}

/// The key a join announces and proves, by who joins ([`DeviceRuntime::key_a_join_announces`]).
pub(crate) enum JoinKey {
    /// The person's device key on this device, as it reads: announced, and nothing is kept.
    Held(DeviceKey),
    /// A device key made for the person, who holds none here: announced, and sealed or kept
    /// only where the join completes ([`JoinKey::to_seal`]).
    Made(DeviceKey),
    /// The node's own key, for a node that joins as itself (a vault).
    Node(ed25519_dalek::SigningKey),
}

impl JoinKey {
    /// The key the ceremony proves.
    pub(crate) fn signing_key(&self) -> &ed25519_dalek::SigningKey {
        match self {
            JoinKey::Held(key) | JoinKey::Made(key) => key.signing_key(),
            JoinKey::Node(key) => key,
        }
    }

    /// The key a completed join seals for its person, with the keys it was handed, under the
    /// passphrase it was given: the one made for it or the one held; nothing for the node's own.
    pub(crate) fn to_seal(&self) -> Option<kotton_identity::provisioning::JoinedUnder<'_>> {
        match self {
            JoinKey::Made(key) => Some(kotton_identity::provisioning::JoinedUnder::Made(key)),
            JoinKey::Held(key) => Some(kotton_identity::provisioning::JoinedUnder::Held(key)),
            JoinKey::Node(_) => None,
        }
    }
}

impl DeviceRuntime {
    /// The key a join by `stands` announces. For a person: the device key of theirs that reads
    /// here, and no other, since a person has one device key on a device; where none reads and
    /// they have a sealed copy here, a refusal that says to unlock first, since the copy seals
    /// the key the join would announce; where none reads and they have none, a key made for
    /// them, sealed or kept only where the join completes. For the node: its own key.
    ///
    /// A person's join is a ceremony they open here: its end comes when they leave
    /// ([`Self::person_leaves`]), read and opened in one step under their lock as
    /// [`Self::key_for_a_ceremony`] is. The node's join has an end that never comes.
    pub(crate) fn key_a_join_announces(
        &self,
        stands: &kotton_peer::relay_keys::StandsAs,
    ) -> Result<(JoinKey, CeremonyEnd), String> {
        let user_id = match stands {
            kotton_peer::relay_keys::StandsAs::Node => return Ok((JoinKey::Node(self.machine_key.clone()), CeremonyEnd(None))),
            kotton_peer::relay_keys::StandsAs::Person(user_id) => user_id,
        };
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        let key = match self.read_under_lock(user_id) {
            Ok(Some(held)) => JoinKey::Held(held.key),
            Ok(None) if kotton_identity::provisioning::pin_is_set(&self.base_dir.join("users").join(user_id)) => {
                return Err(NO_KEY_TO_JOIN_UNDER.to_string())
            }
            Ok(None) => JoinKey::Made(kotton_identity::provisioning::make_device_key()),
            Err(e) => return Err(format!("your device key could not be read here ({e}); nothing was dialled")),
        };
        Ok((key, self.ceremony_opened_by(user_id)))
    }
}

/// A join's refusal where the person's identity is sealed on this device and no device key of
/// theirs reads: what is missing is the device key, which a join cannot make for an identity
/// sealed here, and an unlock reads; an identity open with none is given one by a recovery.
pub(crate) const NO_KEY_TO_JOIN_UNDER: &str =
    "this device holds no device key of yours it can read, and a join makes none for an identity sealed \
     here: unlock first (`kotton id unlock`); an identity open here with none is given one by \
     `kotton id recover`. Then join again; nothing was dialled";

/// The ceremonies people opened on this device, by person ([`CeremonyEnd`]): the one sender
/// whose receivers are their ends, dropped when the person leaves.
pub(crate) type Ceremonies = std::sync::Mutex<std::collections::HashMap<String, tokio::sync::watch::Sender<()>>>;

/// The end of a ceremony a person opened here, which holds a key of theirs: it comes when they
/// leave this device's doors ([`DeviceRuntime::person_leaves`]) at a close, a removal or the
/// daemon's shutdown, so no ceremony holds their device key, identity key or data keys past
/// their unlock. At the shutdown only the people the table holds as standing leave; a ceremony
/// opened by anyone else ends with the process. The end of the node's own join never comes.
pub(crate) struct CeremonyEnd(Option<tokio::sync::watch::Receiver<()>>);

impl CeremonyEnd {
    /// Wait for the end: when the person who opened the ceremony has left, or never.
    pub(crate) async fn comes(mut self) {
        match &mut self.0 {
            Some(ends) => while ends.changed().await.is_ok() {},
            None => std::future::pending().await,
        }
    }
}

/// One person's step held: a panic while it was held poisoned nothing it guards, which is the
/// table's own, so a poisoned lock is taken as it is.
fn one_step(lock: &std::sync::Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Where a test holds one person's read: once their lock is taken and before their key is read.
/// Compiled for this crate's tests only; nothing else reaches it.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct ReadHolds {
    /// The person whose next read is held, and its hold.
    next: std::sync::Mutex<Option<(String, ReadHold)>>,
    /// Each person whose read came to the point, in the order they came.
    came: std::sync::Mutex<Vec<String>>,
}

/// A read held at the point: the signal that it is held there, and its release.
#[cfg(test)]
type ReadHold = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[cfg(test)]
impl ReadHolds {
    /// Hold `person`'s next read at the point. The first receiver answers when it is held there;
    /// sending on the second lets it go on.
    pub(crate) fn hold_next_read_of(&self, person: &str) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (reached, at) = std::sync::mpsc::channel();
        let (go, release) = std::sync::mpsc::channel();
        *self.next.lock().unwrap() = Some((person.to_string(), (reached, release)));
        (at, go)
    }

    /// Each person whose read came to the point, in order.
    pub(crate) fn came(&self) -> Vec<String> {
        self.came.lock().unwrap().clone()
    }

    fn reached(&self, person: &str) {
        self.came.lock().unwrap().push(person.to_string());
        let held = {
            let mut next = self.next.lock().unwrap();
            match next.as_ref() {
                Some((p, _)) if p == person => next.take(),
                _ => None,
            }
        };
        if let Some((_, (reached, release))) = held {
            let _ = reached.send(());
            let _ = release.recv();
        }
    }
}

/// A way for a test to have a person stand under a key it never names. Under the `test-support`
/// feature only, which the integration suite and the daemons' tests turn on and no daemon's
/// build does.
#[cfg(any(test, feature = "test-support"))]
impl DeviceRuntime {
    /// Keep a new device key of `user_id`'s where this runtime's custody takes one: in memory
    /// for a person held there, and otherwise in the store beneath, where it takes one there.
    pub fn keep_a_new_device_key(&self, user_id: &str) -> anyhow::Result<()> {
        use kotton_identity::provisioning as p;
        p::store_device_key(self, user_id, &p::make_device_key())
    }

    /// Give `user_id` a new device key and stand them under it, served by `handler`, as
    /// [`Self::person_stands`] does.
    ///
    /// With no `credential` the key is kept in the platform's store, which a runtime over
    /// custody that takes such an entry has and a person's device has not, and their standing
    /// has no time. With one, `user_id` must be a
    /// person created here: their sealed copy is written again under `credential` with the key
    /// in it and the key is adopted into memory custody, so their standing's time is the time
    /// custody gave it.
    pub async fn person_stands_under_a_new_key(
        &self,
        user_id: &str,
        credential: Option<&str>,
        handler: PeerHandler,
    ) -> anyhow::Result<bool> {
        use kotton_identity::provisioning as p;
        self.keep_a_new_device_key(user_id)?;
        if let Some(credential) = credential {
            // A copy that seals another key refuses this one, so the copy goes first; the seal
            // reads the new key where it was just kept, which is memory for a person held there.
            p::remove_sealed_copy(self, user_id)?;
            p::set_user_pin(self, user_id, credential).await?;
        }
        self.person_stands(user_id, handler)
    }

    /// `user_id`'s standing as it is now, where they stand: its identity, its public key and
    /// its time ([`kotton_peer::reachability::Reachability::person_standing`]).
    pub fn person_standing(&self, user_id: &str) -> Option<kotton_peer::reachability::PersonStanding> {
        self.reachability.person_standing(user_id)
    }

    /// A direct dial to the node `to` names at `addr`, proving `user_id`'s device key as it
    /// reads now, and `None` where it does not read. Compiled for cases alone, which dial as a
    /// person's device and hold no key of theirs.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn dial_directly_as(
        &self,
        user_id: &str,
        offer: &kotton_net::transport::CircuitOffer,
        to: [u8; 32],
        addr: std::net::SocketAddr,
    ) -> Option<kotton_peer::nat::DirectDial> {
        let key = self.live_key_of(user_id)?;
        let nat = kotton_peer::nat::NatConfig::default();
        Some(kotton_peer::nat::direct_dial(key.signing_key(), offer, to, Some(addr), &nat, None).await)
    }

    /// Whether the runtime keeps an entry of the read locks for `user_id`. Compiled for cases
    /// alone, which ask that a removal took it with the person.
    #[cfg(any(test, feature = "test-support"))]
    pub fn holds_a_read_lock_for(&self, user_id: &str) -> bool {
        self.standing_reads.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(user_id)
    }

    /// `bytes` signed under `user_id`'s device key as it reads now, and `None` where it does
    /// not read. Compiled for cases alone, which ask what a peer makes of a person's device's
    /// signature where another's is asked for, and hold no key of theirs.
    #[cfg(any(test, feature = "test-support"))]
    pub fn sign_as_device_of(&self, user_id: &str, bytes: &[u8]) -> Option<[u8; 64]> {
        use ed25519_dalek::Signer as _;
        Some(self.live_key_of(user_id)?.signing_key().sign(bytes).to_bytes())
    }

    /// Whether `bytes` hold `user_id`'s device key as it reads now in any of its forms: its
    /// seed, its public key in its Ed25519 and Montgomery forms, or its Montgomery secret, each
    /// as bytes or as hex. `false` where the key does not read. Compiled for cases alone, which
    /// ask what left the device and hold no key of the person's.
    #[cfg(any(test, feature = "test-support"))]
    pub fn holds_a_form_of_the_key_of(&self, user_id: &str, bytes: &[u8]) -> bool {
        let Some(key) = self.live_key_of(user_id) else {
            return false;
        };
        let signing = key.signing_key();
        let public = kotton_crypto::ed25519::VerifyingKey::from_bytes(&signing.verifying_key().to_bytes())
            .expect("an Ed25519 key's public half");
        let forms = zeroize::Zeroizing::new([
            signing.to_bytes(),
            *public.as_bytes(),
            kotton_crypto::x25519::ed25519_pub_to_x25519(&public).to_bytes(),
            kotton_crypto::x25519::ed25519_priv_to_x25519(signing).to_bytes(),
        ]);
        let holds = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        let holds_hex = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle));
        forms.iter().any(|form| holds(form) || holds_hex(zeroize::Zeroizing::new(hex::encode(form)).as_bytes()))
    }
}

/// The key logs under a device's base directory, as its dials for people offer them.
pub(super) struct KeyLogs(pub(super) std::path::PathBuf);

impl kotton_peer::dialer::KeyLogOf for KeyLogs {
    fn key_log_of(&self, person: &str) -> Vec<kotton_wire::kel::KelEvent> {
        kotton_identity::kel_store::load_chain(&self.0, person).unwrap_or_else(|e| {
            tracing::warn!(user_id = %person, "a dial offers no key log, since it could not be read: {e:#}");
            Vec::new()
        })
    }
}

/// The source of people's device keys on this device ([`kotton_peer::DeviceKeys`]): what
/// `core/identity` reads for the person named
/// ([`kotton_identity::provisioning::read_device_key_under`]), through custody's one read of the
/// key, by the runtime's handle of custody's calls for it, which the source holds. Nothing for a
/// person with a sealed copy whose unlock is closed, the key with its time while it is open, and
/// the key with no time ([`kotton_device_key::Ends::NoSealedCopy`]) for a person with no sealed
/// copy here. It holds no key: each answer is read when `core/identity` asks for it, handed the
/// read's token only its provisioning makes.
pub(crate) struct PeoplesKeys {
    base_dir: std::path::PathBuf,
    device_keys: std::sync::Arc<kotton_secret::DeviceKeyCalls>,
}

impl PeoplesKeys {
    /// `user_id`'s device key as `core/identity` reads it; an error where the read fails.
    pub(crate) fn read(&self, user_id: &str) -> anyhow::Result<Option<Held>> {
        kotton_identity::provisioning::read_device_key_under(&self.base_dir, user_id, &|label, from, _| {
            Ok(self.device_keys.read_device_key_root(label, from)?)
        })
    }
}

impl kotton_peer::DeviceKeys for PeoplesKeys {
    fn device_key_of(&self, person: &str) -> Option<Held> {
        match self.read(person) {
            Ok(held) => held,
            Err(e) => {
                tracing::warn!(error = %e, "a person's device key could not be read for a dial; the dial is refused");
                None
            }
        }
    }
}

/// What `platform`, the store under `rt`'s custody, holds of `user_id`'s device key: read
/// through `core/identity`'s one read, with every label it reads answered by `platform`
/// alone, through a custody over it that holds nothing in memory, and none by `rt`'s
/// custody. For cases.
#[cfg(test)]
pub(crate) fn on_the_platform(
    rt: &DeviceRuntime,
    platform: &std::sync::Arc<kotton_secret::MemorySecrets>,
    user_id: &str,
) -> Option<[u8; 32]> {
    let (_, calls) = kotton_secret::SealedCustody::new(platform.clone());
    kotton_identity::provisioning::read_device_key_under(rt.base_dir(), user_id, &|label, _, _| {
        Ok(calls.read_device_key_root(label, kotton_secret::ReadsFrom::MemoryThenPlatform)?)
    })
    .unwrap()
    .map(|held| held.key.public_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_device_key::Ends;
    use crate::users::DeviceUsers as _;
    use kotton_peer::door::Peer;
    use kotton_peer::DeviceKeys;

    const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

    async fn runtime(temp: &tempfile::TempDir) -> DeviceRuntime {
        DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            std::sync::Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap()
    }

    /// A handler that answers every request with `said`.
    fn answering(said: &'static str) -> PeerHandler {
        kotton_peer::door::PeerDoor::<String, String>::serving(move |_, _| async move { said.to_owned() }, |e| e)
    }

    /// What the handler the table holds for `person`'s standing answers.
    async fn served_by(rt: &DeviceRuntime, person: &str) -> Option<Vec<u8>> {
        let standing = rt.reachability.person_standing(person)?;
        let handler = rt.reachability.handler_for(&standing.public, Some(standing.id))?;
        Some(handler.serve(Peer::Key("did:key:z".into()), br#""who""#.to_vec()).await)
    }

    /// **A person stands where their key is read.** `person_stands` answers `true` and the
    /// table serves the person's standing with the handler given; `person_leaves` removes it,
    /// and answers `false` where none was.
    #[tokio::test]
    async fn a_person_stands_where_their_key_is_read() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        assert!(rt.person_stands_under_a_new_key("alice", None, answering("alice's")).await.unwrap());
        assert_eq!(rt.reachability.people(), vec!["alice".to_string()]);
        let standing = rt.reachability.person_standing("alice").unwrap();
        assert_ne!(standing.public, rt.machine_key().verifying_key().to_bytes(), "under a key of the person's");
        assert_eq!(standing.ends, Ends::NoSealedCopy);
        assert_eq!(served_by(&rt, "alice").await, Some(serde_json::to_vec("alice's").unwrap()));

        assert!(rt.person_leaves("alice"));
        assert!(rt.reachability.person_standing("alice").is_none());
        assert!(rt.reachability.people().is_empty());
        assert!(!rt.person_leaves("alice"), "nobody stood to leave");
        assert!(!rt.person_leaves("bob"));
    }

    /// **A locked person does not stand.** A person with a sealed copy, locked, whose platform
    /// store still holds their key (its delete refused): `person_stands` answers `false` and
    /// the table holds no standing for them.
    #[tokio::test]
    async fn a_locked_person_does_not_stand() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", Some(PASSPHRASE), answering("alice's")).await.unwrap());
        let held = kotton_identity::provisioning::read_device_key(&rt, "alice").unwrap().unwrap();
        assert!(matches!(held.ends, Ends::Until(_)), "held by custody while unlocked");
        assert!(rt.person_leaves("alice"));

        // Locked, and the platform's store left holding the key the copy seals.
        assert!(rt.custody().lock_identity("alice"));
        kotton_identity::provisioning::store_device_key(&rt, "alice", &held.key).unwrap();
        drop(held);

        assert!(!rt.person_stands("alice", answering("alice's")).unwrap());
        assert!(rt.reachability.person_standing("alice").is_none());
        assert!(rt.reachability.people().is_empty());
    }

    /// **A shorter window is the standing's time.** After custody's window is set earlier,
    /// `person_window_moved` leaves the standing with the earlier time and the identity it had.
    #[tokio::test]
    async fn a_shorter_window_is_the_standings_time() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", Some(PASSPHRASE), answering("alice's")).await.unwrap());
        let before = rt.reachability.person_standing("alice").unwrap();
        let Ends::Until(until) = before.ends else { panic!("a person unlocked stands until a time") };

        let earlier = until - 600;
        assert!(rt.custody().set_open_until("alice", earlier));
        rt.person_window_moved("alice");

        let after = rt.reachability.person_standing("alice").unwrap();
        assert_eq!(after.ends, Ends::Until(earlier));
        assert_eq!(after.id, before.id, "the standing it was");
        assert_eq!(after.public, before.public);
        assert_eq!(served_by(&rt, "alice").await, Some(serde_json::to_vec("alice's").unwrap()));
    }

    /// **A person asked to stand where no key is read stands on nothing.** A person who stands
    /// is locked, and is asked to stand again: the answer is `false` and the table holds no
    /// standing for them.
    #[tokio::test]
    async fn a_person_who_stood_and_is_locked_stands_on_nothing_when_asked_again() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", Some(PASSPHRASE), answering("alice's")).await.unwrap());
        assert!(rt.custody().lock_identity("alice"));
        assert!(rt.person_standing("alice").is_some(), "nothing has told the table yet");

        assert!(!rt.person_stands("alice", answering("alice's")).unwrap());
        assert!(rt.person_standing("alice").is_none(), "the standing is withdrawn");
        assert!(rt.reachability.people().is_empty());
    }

    /// **Two window moves leave the later read's time.** The window is set later, then
    /// earlier, then later again, each followed by its move: the standing holds the time of the
    /// read made last each time, with the identity it had.
    #[tokio::test]
    async fn two_window_moves_leave_the_later_reads_time() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", Some(PASSPHRASE), answering("alice's")).await.unwrap());
        let before = rt.person_standing("alice").unwrap();
        let until = before.until().unwrap();
        for at in [until + 600, until - 600, until + 60] {
            assert!(rt.custody().set_open_until("alice", at));
            rt.person_window_moved("alice");
            let now = rt.person_standing("alice").unwrap();
            assert_eq!(now.until(), Some(at), "the read made last");
            assert_eq!(now.id, before.id);
        }
    }

    /// **A standing ends with the key.** A person stands with their unlock open; custody stops
    /// holding their key; the host's call (the one every adoption ends with) drops the standing,
    /// before the time it was given.
    #[tokio::test]
    async fn a_standing_ends_with_the_key_custody_holds() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", Some(PASSPHRASE), answering("alice's")).await.unwrap());
        let until = rt.person_standing("alice").and_then(|s| s.until()).expect("a time");
        assert!(until > kotton_common::time::now_secs() + 60, "a time well ahead");

        assert!(rt.custody().lock_identity("alice"));
        assert!(rt.person_standing("alice").is_some(), "nothing has told the table yet");
        kotton_identity::ProvisioningHost::device_key_moved(&rt, "alice");

        assert!(rt.person_standing("alice").is_none(), "the standing ended with the key");
        assert!(rt.reachability.people().is_empty());
        assert!(kotton_common::time::now_secs() < until, "before the time it was given");
    }

    /// Nothing moves for a person who does not stand.
    #[tokio::test]
    async fn a_window_moved_for_a_person_who_does_not_stand_stands_nobody() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        kotton_identity::provisioning::store_device_key(
            &rt,
            "alice",
            &kotton_identity::provisioning::make_device_key(),
        )
        .unwrap();
        rt.person_window_moved("alice");
        assert!(rt.reachability.people().is_empty());
    }

    /// `alice`, created here and unlocked, whose key custody holds in memory, and `bob`, created
    /// here with no sealed copy left and locked, whose key the platform's store keeps: each
    /// premise read. `platform` is the store under `rt`'s custody.
    async fn alice_in_memory_and_bob_on_the_platform(rt: &DeviceRuntime, platform: &std::sync::Arc<kotton_secret::MemorySecrets>) {
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(matches!(rt.peoples_keys().read("alice").unwrap().map(|held| held.ends), Some(Ends::Until(_))), "the premise: alice's key is held in memory");
        rt.create_user("bob", PASSPHRASE).await.unwrap();
        assert!(rt.custody().lock_identity("bob"));
        std::fs::remove_file(rt.base_dir().join("users").join("bob").join(kotton_identity::provisioning::VAULT_FILE)).unwrap();
        kotton_identity::provisioning::store_device_key(rt, "bob", &kotton_identity::provisioning::make_device_key()).unwrap();
        assert!(on_the_platform(rt, platform, "bob").is_some(), "the premise: bob's key is on the platform");
    }

    /// **A removed person has no device key in memory or on the platform**, for a person held
    /// in memory and for one who never unlocked, whose key the platform's store keeps.
    #[tokio::test]
    async fn a_removed_person_has_no_device_key_in_memory_or_on_the_platform() {
        let temp = tempfile::tempdir().unwrap();
        let platform = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        alice_in_memory_and_bob_on_the_platform(&rt, &platform).await;

        for person in ["alice", "bob"] {
            crate::users::commands::logout_user(&rt, person).await.unwrap();
            assert!(rt.peoples_keys().read(person).unwrap().is_none(), "{person}: a key reads");
            assert!(on_the_platform(&rt, &platform, person).is_none(), "{person}: the platform keeps a key");
        }
        assert!(!rt.custody().is_unlocked_for("alice"), "custody holds nothing of alice's");
    }

    /// The store under a runtime's custody, refusing every delete of a person's device key.
    #[derive(Default)]
    struct RefusesTheKeysDelete(kotton_secret::MemorySecrets);
    impl kotton_sys::SecretsStore for RefusesTheKeysDelete {
        fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
            self.0.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.0.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
            if key.contains(":device_key:") {
                return Err(kotton_sys::secret::SecretsError::Storage("the keychain will not let go".into()));
            }
            self.0.delete_secret(key)
        }
    }

    /// **A removal the store refuses is answered**: a person whose key the platform's store keeps,
    /// and will not delete, is removed with an error that says so, after the person's other
    /// labels were asked to go.
    #[tokio::test]
    async fn a_removal_the_store_refuses_is_answered() {
        use kotton_sys::SecretsStore as _;
        let temp = tempfile::tempdir().unwrap();
        let platform = std::sync::Arc::new(RefusesTheKeysDelete::default());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        rt.create_user("bob", PASSPHRASE).await.unwrap();
        assert!(rt.custody().lock_identity("bob"));
        std::fs::remove_file(rt.base_dir().join("users").join("bob").join(kotton_identity::provisioning::VAULT_FILE)).unwrap();
        kotton_identity::provisioning::store_device_key(&rt, "bob", &kotton_identity::provisioning::make_device_key()).unwrap();
        let epoch = kotton_common::crypto::kdf_labels::operational_cek_epoch("bob");
        platform.0.set_secret(&epoch, "7").unwrap();

        let refused = crate::users::commands::logout_user(&rt, "bob").await.expect_err("the refusal is answered");
        assert!(format!("{refused:#}").contains("will not let go"), "{refused:#}");
        assert_eq!(platform.0.get_secret(&epoch).unwrap(), None, "the list ran");
        assert!(rt.peoples_keys().read("bob").unwrap().is_some(), "the store kept what it refused");
    }

    /// **A runtime's store and custody answer nothing for a person's device key.** For a person
    /// given a key with no credential, and for one given a key with a credential, the
    /// runtime's store and custody's `held` answer nothing for the label the key is kept
    /// under, and the person stands.
    #[tokio::test]
    async fn a_runtimes_store_and_custody_answer_nothing_for_a_persons_device_key() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("bob", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", None, answering("alice's")).await.unwrap());
        assert!(rt.person_stands_under_a_new_key("bob", Some(PASSPHRASE), answering("bob's")).await.unwrap());

        for (person, ends) in [("alice", "no sealed copy"), ("bob", "a time")] {
            let label = format!("kotton:device_key:{person}");
            assert_eq!(rt.secrets().get_secret(&label).unwrap(), None, "{person}: the store");
            assert_eq!(rt.custody().held(&label), None, "{person}: custody's held");
            assert!(rt.person_standing(person).is_some(), "{person} stands, with {ends}");
        }
        assert!(matches!(rt.person_standing("alice").unwrap().ends, Ends::NoSealedCopy));
        assert!(matches!(rt.person_standing("bob").unwrap().ends, Ends::Until(_)));
    }

    /// **One person's read does not hold another's leaving.** Alice's read is held, her lock
    /// taken and her key not yet read; Bob's `person_leaves` returns meanwhile. A second read of
    /// Alice's waits on the first: it does not come to the point while the first is held there,
    /// and comes once it is let go, so two reads of one person are applied in the order made.
    #[tokio::test]
    async fn one_persons_read_does_not_hold_anothers_leaving() {
        use std::time::Duration;
        let temp = tempfile::tempdir().unwrap();
        let rt = std::sync::Arc::new(runtime(&temp).await);
        assert!(rt.person_stands_under_a_new_key("alice", None, answering("alice's")).await.unwrap());
        assert!(rt.person_stands_under_a_new_key("bob", None, answering("bob's")).await.unwrap());

        let before = rt.read_holds.came().len();
        let came = || rt.read_holds.came()[before..].to_vec();
        let (held, release) = rt.read_holds.hold_next_read_of("alice");
        let first = std::thread::spawn({
            let rt = std::sync::Arc::clone(&rt);
            move || rt.person_window_moved("alice")
        });
        held.recv_timeout(Duration::from_secs(5)).expect("alice's read is held at the point");

        let (left, leaving) = std::sync::mpsc::channel();
        std::thread::spawn({
            let rt = std::sync::Arc::clone(&rt);
            move || {
                let _ = left.send(rt.person_leaves("bob"));
            }
        });
        let bob_left = leaving.recv_timeout(Duration::from_secs(5));
        let second = std::thread::spawn({
            let rt = std::sync::Arc::clone(&rt);
            move || rt.person_window_moved("alice")
        });
        std::thread::sleep(Duration::from_millis(200));
        let came_while_held = came();
        release.send(()).unwrap();
        first.join().unwrap();
        second.join().unwrap();

        assert_eq!(bob_left, Ok(true), "bob's leaving waited on alice's read");
        assert!(rt.person_standing("bob").is_none());
        assert_eq!(came_while_held, vec!["alice".to_string()], "a second read of alice came to the point while the first was held");
        assert_eq!(came(), vec!["alice".to_string(), "alice".to_string()], "the second read came after the first");
        assert!(rt.person_standing("alice").is_some(), "alice stands, read twice");
    }

    /// Poll `read` until it answers, for up to five seconds.
    async fn until<T>(what: &str, mut read: impl FnMut() -> Option<T>) -> T {
        for _ in 0..500 {
            if let Some(t) = read() {
                return t;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{what}: not within five seconds");
    }

    /// **A registered standing is in no door until served.** At a runtime that stands at a relay,
    /// avery's key is read and their standing registered, and a key put in their set: the kept
    /// door holds no key of theirs, and no reservation is wanted for them, read at a reconcile
    /// woken after the set was filled. Once they are served, the kept door holds their key and
    /// their reservations are wanted.
    #[tokio::test]
    async fn a_registered_standing_is_in_no_door_until_served() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::config::RuntimeConfig::default();
        config.nat.relay_url = "ws://127.0.0.1:9".into();
        let rt = std::sync::Arc::new(
            DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, std::sync::Arc::new(kotton_secret::MemorySecrets::new()))
                .await
                .unwrap(),
        );
        let peer = kotton_crypto::ed25519::VerifyingKey::from_bytes(&ed25519_dalek::SigningKey::from_bytes(&[70; 32]).verifying_key().to_bytes()).unwrap();
        rt.node_set().write().unwrap().insert(peer);
        rt.stand_node(answering("the node's"));
        rt.start_relay_reservations();
        let wanted = || rt.reachability.relay_readout().reservations_wanted;
        let one = until("the node's reservations are wanted", || (wanted() > 0).then(wanted)).await;

        kotton_identity::provisioning::store_device_key(&*rt, "avery", &kotton_identity::provisioning::make_device_key()).unwrap();
        assert!(rt.person_registers("avery").unwrap(), "a key was read and registered");
        rt.reachability.set_of_person("avery").unwrap().write().unwrap().insert(peer);
        let public = rt.person_standing("avery").unwrap().public;
        let door_keys = || (rt.reachability.doors())().keys();
        assert!(!door_keys().contains(&public), "registered: the kept door holds avery's key");
        // A second served standing, beside, wakes a reconcile that reads avery's filled set.
        let other = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
        rt.reachability.stand_node(other.clone()).unwrap();
        rt.reachability.set_of(&other.verifying_key().to_bytes()).unwrap().write().unwrap().insert(peer);
        assert!(rt.reachability.serve_standing(&other.verifying_key().to_bytes(), answering("another")));
        let two = until("the second standing's reservations are wanted", || (wanted() > one).then(wanted)).await;
        assert_eq!(two, 2 * one, "registered: a reservation is wanted for avery");

        assert!(rt.person_served("avery", answering("avery's")));
        assert!(door_keys().contains(&public), "served: the kept door holds avery's key");
        let three = until("avery's reservations are wanted", || (wanted() > two).then(wanted)).await;
        assert_eq!(three, 3 * one, "served: avery's reservations");
    }

    /// **Registering a person who stands under the same key keeps their standing.** Alice
    /// stands, served, with a time; her window is moved and she is registered again under the
    /// key she stands under: the identity is the same, a connection admitted before (named by
    /// her key and that identity) is still given its handler, and the time is the one read. Bob
    /// stands with no sealed copy; he is given another key and registered again: the identity
    /// is another, and a connection admitted before is given no handler.
    #[tokio::test]
    async fn registering_a_person_who_stands_under_the_same_key_keeps_their_standing() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(rt.person_stands_under_a_new_key("alice", Some(PASSPHRASE), answering("alice's")).await.unwrap());
        let before = rt.person_standing("alice").unwrap();
        let until = before.until().expect("a time") - 600;
        assert!(rt.custody().set_open_until("alice", until));

        assert!(rt.person_registers("alice").unwrap());
        let after = rt.person_standing("alice").unwrap();
        assert_eq!(after.id, before.id, "the standing is the one it was");
        assert_eq!(after.public, before.public);
        assert_eq!(after.until(), Some(until), "the time read");
        assert!(rt.reachability.handler_for(&before.public, Some(before.id)).is_some(), "a connection admitted before is given its handler");
        assert_eq!(served_by(&rt, "alice").await, Some(serde_json::to_vec("alice's").unwrap()));

        assert!(rt.person_stands_under_a_new_key("bob", None, answering("bob's")).await.unwrap());
        let before = rt.person_standing("bob").unwrap();
        kotton_identity::provisioning::store_device_key(&rt, "bob", &kotton_identity::provisioning::make_device_key()).unwrap();
        assert!(rt.person_registers("bob").unwrap());
        let after = rt.person_standing("bob").unwrap();
        assert_ne!(after.public, before.public, "the other key");
        assert_ne!(after.id, before.id, "under another key the identity is another");
        assert!(rt.reachability.handler_for(&before.public, Some(before.id)).is_none(), "a connection admitted before is given no handler");
    }

    /// **The source answers the person's own key, as a read answers it.** Nothing for a person
    /// with no key; for a person with no sealed copy, their key with no time; for a person with
    /// a sealed copy, their key with its time while their unlock is open and nothing once it
    /// has closed, whatever the platform's store holds; never the machine's key.
    #[tokio::test]
    async fn the_source_answers_the_persons_key_as_a_read_answers_it() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        let source = rt.peoples_keys();
        assert!(source.device_key_of("bob").is_none(), "a person with no key");

        let bobs = kotton_identity::provisioning::make_device_key();
        kotton_identity::provisioning::store_device_key(&rt, "bob", &bobs).unwrap();
        let held = source.device_key_of("bob").expect("bob's key");
        assert_eq!(held.key.public_bytes(), bobs.public_bytes());
        assert_eq!(held.ends, Ends::NoSealedCopy);

        rt.create_user("alice", PASSPHRASE).await.unwrap();
        let held = source.device_key_of("alice").expect("alice's key while her unlock is open");
        assert!(matches!(held.ends, Ends::Until(_)), "a sealed person's key has a time");
        assert_ne!(held.key.public_bytes(), rt.machine_key().verifying_key().to_bytes(), "not the machine's");
        assert!(rt.custody().lock_identity("alice"));
        kotton_identity::provisioning::store_device_key(&rt, "alice", &held.key).unwrap();
        assert!(source.device_key_of("alice").is_none(), "a sealed person's key is not read from the platform's store");
    }

    /// **What a join announces.** A vault's join announces the node's own key. A person with
    /// no device key here is made one, which is not the machine's, and it is kept by nothing
    /// until the join completes. A person whose key reads announces that key, and the device
    /// still holds that one key. A person with a sealed copy whose key does not read is
    /// refused, told that no device key of theirs reads, to unlock first, and that nothing was
    /// dialled.
    #[tokio::test]
    async fn what_a_join_announces() {
        use kotton_peer::relay_keys::StandsAs;
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        let public = |key: &JoinKey| key.signing_key().verifying_key().to_bytes();

        let (node, _) = rt.key_a_join_announces(&StandsAs::Node).unwrap();
        assert!(matches!(node, JoinKey::Node(_)), "a vault's join announces the node's key");
        assert_eq!(public(&node), rt.machine_key_bytes());

        let (made, _) = rt.key_a_join_announces(&StandsAs::Person("carol".into())).unwrap();
        assert!(matches!(made, JoinKey::Made(_)), "a person with no key here is made one");
        assert_ne!(public(&made), rt.machine_key_bytes(), "a person's join announced the machine's key");
        assert!(rt.peoples_keys().read("carol").unwrap().is_none(), "a key made for a join was kept before it completed");

        assert!(rt.person_stands_under_a_new_key("alice", None, answering("alice's")).await.unwrap());
        let alices = rt.reachability.person_standing("alice").unwrap().public;
        let (held, _) = rt.key_a_join_announces(&StandsAs::Person("alice".into())).unwrap();
        assert!(matches!(held, JoinKey::Held(_)), "a person whose key reads announces it");
        assert_eq!(public(&held), alices);
        assert!(
            matches!(held.to_seal(), Some(kotton_identity::provisioning::JoinedUnder::Held(_))),
            "a key that reads is sealed as the one held"
        );
        assert_eq!(rt.device_public_key("alice").map(|key| *key.as_bytes()), Some(alices), "the device holds her one key");

        rt.create_user("bob", PASSPHRASE).await.unwrap();
        assert!(rt.custody().lock_identity("bob"));
        let refused = rt.key_a_join_announces(&StandsAs::Person("bob".into())).err().expect("a locked person's join is refused");
        assert!(refused.starts_with("this device holds no device key of yours it can read"), "{refused}");
        assert!(refused.contains("unlock first") && refused.contains("nothing was dialled"), "{refused}");
    }

    /// **A create seals a device key of the person's own.** The first sealed copy is of a
    /// version that seals a device key; the public half that reads for the person is not the
    /// machine's, nor the public half of any of the three roots the copy opens to, each read as
    /// an Ed25519 seed; after a lock and an unlock under the credential the same public half
    /// reads, so the key that reads is the sealed one; and the platform's store holds no device
    /// key of theirs.
    #[tokio::test]
    async fn a_creates_sealed_copy_holds_a_device_key_of_the_persons_own() {
        let temp = tempfile::tempdir().unwrap();
        let platform = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        kotton_identity::provisioning::store_device_key(&rt, "bob", &kotton_identity::provisioning::make_device_key()).unwrap();
        assert!(on_the_platform(&rt, &platform, "bob").is_some(), "the premise: the read past custody finds a key kept there");
        rt.create_user("alice", PASSPHRASE).await.unwrap();
        assert!(on_the_platform(&rt, &platform, "alice").is_none(), "the platform's store holds a device key of hers");
        let copy: kotton_crypto::AtRestVault = serde_json::from_str(
            &std::fs::read_to_string(rt.base_dir().join("users").join("alice").join(kotton_identity::provisioning::VAULT_FILE))
                .unwrap(),
        )
        .unwrap();
        assert!(copy.seals_a_device_key(), "the first sealed copy is of a version that seals no device key");
        let public = rt.device_public_key("alice").map(|key| *key.as_bytes()).expect("a device key reads for her");
        assert_ne!(public, rt.machine_key_bytes(), "the device key is the machine's key");
        let roots = kotton_identity::provisioning::open_vault_under(&rt, "alice", PASSPHRASE).expect("the first sealed copy opens");
        for (name, seed) in [("master secret", roots.master_secret), ("identity key", roots.identity_key), ("data key", roots.cek)] {
            let other = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            assert_ne!(public, other, "the device key is the person's {name}");
        }

        assert!(rt.custody().lock_identity("alice"));
        rt.unlock_with_pin("alice", PASSPHRASE).await.unwrap();
        assert_eq!(rt.device_public_key("alice").map(|key| *key.as_bytes()), Some(public), "the key that reads is the sealed one");
    }


    /// **Two people on one device write history under two writers.** Each writer is the
    /// `did:key` of that person's device key here; neither is the machine's fingerprint; and a
    /// person with no device key here writes no history, is dialled for by nobody and answered
    /// by no standing.
    #[tokio::test]
    async fn two_people_on_one_device_write_history_under_two_writers() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        for person in ["alice", "bob"] {
            assert!(rt.person_stands_under_a_new_key(person, None, answering("served")).await.unwrap());
        }
        let writer = |person: &str| crate::users::commands::history_writer(&rt, person).unwrap();
        let (alice, bob) = (writer("alice").expect("alice's writer"), writer("bob").expect("bob's writer"));
        assert_ne!(alice, bob, "two people write under one writer");
        for (person, said) in [("alice", &alice), ("bob", &bob)] {
            assert_ne!(said.as_str(), rt.device_did(), "{person} writes under the machine's fingerprint");
            let key = rt.device_public_key(person).unwrap();
            assert_eq!(*said, kotton_crypto::DidKeyMethod::from_public_key(&key).to_string(), "{person}'s writer is her key's");
        }
        assert_eq!(writer("carol"), None, "a person with no device key here writes history");
        assert_eq!(rt.dialer().proves_for("carol"), None, "a person with no device key here is dialled for");
        assert!(rt.reachability.person_standing("carol").is_none(), "a person with no device key here is answered");
        assert_eq!(rt.dialer().proves_for("alice"), rt.device_public_key("alice").map(|key| *key.as_bytes()));
    }
}
