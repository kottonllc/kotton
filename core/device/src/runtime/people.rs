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
//! answers this machine's key for every person, as a key with no sealed copy, so nothing a peer
//! sees changes while no person stands. That answer is the one place the device key type is
//! built from the machine's key.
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
//! is done under it reads custody and changes the table, and never adopts, writes or seals a key;
//! the host's call (`device_key_moved`), which takes it, arrives at the end of an adoption, made by
//! a caller that does not hold it; and nothing that holds the table's lock takes it.

use crate::runtime::DeviceRuntime;
use kotton_device_key::{DeviceKey, Ends, Held};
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
    /// with the time the read gave, as one step under their lock. A standing registered is in no
    /// door and holds no reservation until it is served ([`Self::person_served`]), so a caller can
    /// fill its set and admission between the two ([`Self::set_for`], [`Self::admission_for`]).
    /// Where they stand already under the key read, their standing is kept: its identity, its
    /// handler, its connections and its reservations, and it takes the time read. Under another
    /// key it is replaced.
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
    /// `false` where they do not stand.
    pub fn person_served(&self, user_id: &str, handler: PeerHandler) -> bool {
        self.reachability.serve_person(user_id, handler)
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
    /// their key leaves `core/peer`. `false` where they did not stand.
    pub fn person_leaves(&self, user_id: &str) -> bool {
        let lock = self.reads_of(user_id);
        let _one_step = one_step(&lock);
        self.reachability.withdraw_person(user_id)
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

    /// Read `user_id`'s device key, their lock held ([`kotton_identity::provisioning::read_device_key`]).
    fn read_under_lock(&self, user_id: &str) -> anyhow::Result<Option<Held>> {
        #[cfg(test)]
        self.read_holds.reached(user_id);
        kotton_identity::provisioning::read_device_key(self, user_id)
    }

    /// Give the node's own standing, under this machine's key, the handler that serves a
    /// connection admitted under it, wherever it was admitted: the peer listener, a reservation,
    /// a link a carrier hands in and an introduction.
    pub fn stand_node(&self, handler: PeerHandler) {
        self.reachability.serve_standing(&self.machine_key.verifying_key().to_bytes(), handler);
    }

    /// Whether the node's own standing has been given a handler ([`Self::stand_node`]).
    pub fn node_is_served(&self) -> bool {
        self.reachability.is_served(&self.machine_key.verifying_key().to_bytes())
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
    /// Give `user_id` a new device key and stand them under it, served by `handler`, as
    /// [`Self::person_stands`] does.
    ///
    /// With no `credential` the key is kept in the platform's store, as for a person with no
    /// sealed copy on this device, and their standing has no time. With one, `user_id` must be a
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
        p::store_device_key(self, user_id, &p::make_device_key())?;
        if let Some(credential) = credential {
            // A copy that exists takes a person's key from memory alone, so the copy goes first
            // and the seal reads the key from the platform's store.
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
}

/// The source a dialer for people asks on this device ([`kotton_peer::DeviceKeys`]): this
/// machine's key, for every person, as [`Ends::NoSealedCopy`].
pub(crate) struct MachineKeyForEveryone {
    machine_key: ed25519_dalek::SigningKey,
}

impl MachineKeyForEveryone {
    pub(crate) fn new(machine_key: ed25519_dalek::SigningKey) -> Self {
        Self { machine_key }
    }
}

impl kotton_peer::DeviceKeys for MachineKeyForEveryone {
    fn device_key_of(&self, _person: &str) -> Option<Held> {
        Some(Held { key: DeviceKey::from_bytes(self.machine_key.as_bytes()), ends: Ends::NoSealedCopy })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// **The source answers the machine's key for any person named, with no sealed copy.**
    #[test]
    fn the_source_answers_the_machines_key_for_any_person_as_no_sealed_copy() {
        let machine = ed25519_dalek::SigningKey::from_bytes(&[61; 32]);
        let source = MachineKeyForEveryone::new(machine.clone());
        for person in ["alice", "bob", ""] {
            let held = source.device_key_of(person).expect("a key for every person");
            assert_eq!(held.key.public_bytes(), machine.verifying_key().to_bytes(), "{person:?}");
            assert_eq!(held.ends, Ends::NoSealedCopy, "{person:?}");
        }
    }
}
