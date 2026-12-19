// SPDX-License-Identifier: AGPL-3.0-or-later
//! Contact pairing **ceremony entry points**, the person-to-person
//! counterpart of [`super::pairing`].
//!
//! Both verbs stream, and their type is the stream (see [`super::pairing`]
//! for why a refusal here cannot be one frame left open). Each builds this
//! user's identity as the other side will see it, runs
//! [`kotton_peer::contact_pairing`] over the node's relay, and on the human's
//! yes writes what came back: one `contact` member (a key that may be
//! messaged, and nothing else) and the contact's key log beside it. A delivery from them reaches the pair's own door, which the
//! mailbox registry opens from that member; the device allowlist is not theirs
//! to be on.

use crate::users::DeviceUsers as _;
use crate::DeviceRuntime;
use kotton_common::time::now_secs;
use kotton_peer::contact_pairing::{self, ContactIdentity, PairedContact};
use kotton_peer::daemon::nodes::{ceremony_failure, load_signing_key, PendingConfirms, StreamingConfirmer};
use kotton_peer::membership::Membership as _;
use kotton_peer::relay_keys::StandsAs;
use kotton_schemas::membership::{Ceremony, Member, Role};
use kotton_wire::ipc::UserResponse;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// The two ends of the ceremony share everything but who waits.
#[derive(Clone, Copy)]
enum Side {
    Start,
    Join,
}

/// Which relay this node meets strangers at. A node with no relay cannot be
/// found by one, and says so rather than waiting for nothing.
fn relay_url_of(runtime: &DeviceRuntime) -> io::Result<String> {
    let url = runtime.reachability().nat().relay_url;
    if url.trim().is_empty() {
        return Err(io::Error::other(
            "no relay is configured, so there is nowhere for the other person to find this \
             node — set one (`relay set`) and try again",
        ));
    }
    Ok(url)
}

/// The key this device holds for its relay (`relay_key` as the configuration keeps it): none where
/// it holds none, and refused where the text held does not read as a key, so a ceremony never
/// stands as though at a relay held by its address alone when a key was held.
fn held_relay_key(held: Option<&str>) -> io::Result<Option<kotton_peer::relay_keys::RelayId>> {
    match held.map(str::trim).filter(|k| !k.is_empty()) {
        None => Ok(None),
        Some(text) => kotton_peer::relay_keys::relay_id(Some(text)).map(Some).ok_or_else(|| {
            io::Error::other(
                "the key this device holds for its relay does not read as a key — add the relay again by its \
                 line (`relay set <its line>`), then try again",
            )
        }),
    }
}

/// This user, as the other side will see them — with the reach note their
/// card will start from, signed now if the one held no longer says it.
async fn own_identity(
    runtime: &DeviceRuntime,
    users: &dyn crate::users::residency::Residency,
    user_id: &str,
    as_name: Option<String>,
) -> io::Result<(ContactIdentity, ed25519_dalek::SigningKey)> {
    let aid = runtime
        .user_aid(user_id)
        .ok_or_else(|| io::Error::other(format!("no identity for '{user_id}' on this device")))?;
    let key = load_signing_key(user_id, runtime.secrets())?;
    let public_key = key.verifying_key().to_bytes();
    // A contact is handed this person's log, and every identity has an
    // inception: a log that cannot be read, or none, or one that does not
    // replay, fails the pairing here, before a code is offered or anything is
    // dialled. The key this device signs with is held to the log it hands.
    let kel = kotton_identity::kel_store::load_chain(runtime.base_dir(), user_id)
        .map_err(|e| io::Error::other(format!("cannot pair: this device cannot read this person's log: {e:#}")))?;
    if kel.is_empty() {
        return Err(io::Error::other(
            "cannot pair: this device holds no log for this person, and a contact is handed their log",
        ));
    }
    // A contact keeps the person under the name they are handed, beside the log
    // that name resolves from: the name this device holds for them is the one
    // their log's inception gives, or nothing is offered.
    if kel[0].aid.to_string() != aid {
        return Err(io::Error::other(
            "cannot pair: the name this device holds for this person is not the one their log's inception gives",
        ));
    }
    let current = kotton_crypto::kel_verify::resolve_current_key(&kel, &kotton_crypto::kel_verify::LocalArbiter, false)
        .map_err(|e| io::Error::other(format!("cannot pair: this person's log on this device does not replay: {e}")))?;
    if *current.as_bytes() != public_key {
        return Err(io::Error::other(
            "this device's identity key is not the one the key log resolves to — rotate or \
             recover before pairing",
        ));
    }
    // Nowhere to be found is refused before a note is signed that says so.
    relay_url_of(runtime)?;
    let store = users
        .get(user_id)
        .ok_or_else(|| io::Error::other(format!("user runtime '{user_id}' is not loaded")))?;
    let (reach, signed_now) =
        crate::users::reach::current_note(runtime, store.as_ref(), user_id, now_secs() as u64).await?;
    if signed_now {
        // Everyone else this person knows is owed it too; the reach keeper
        // sends it to each contact that has not acknowledged it.
        runtime.reach_changed().notify_one();
    }
    Ok((
        ContactIdentity {
            aid,
            public_key,
            display_name: as_name.unwrap_or_else(|| user_id.to_string()),
            reach,
            kel,
        },
        key,
    ))
}

/// Write what the ceremony authenticated: their key log, then the member.
///
/// **The log before the card.** A card is kept with the log its name resolves
/// from beside it, and the ceremony refuses a contact who hands none
/// (`contact_pairing::verify_identity`); a log that cannot be written fails the
/// admit with no card written, so no card stands without its log.
///
/// **Not** their key into this device's peer allowlist. A contact reaches this
/// node at their own door, one per pair, whose verifier admits the pair's key and
/// nothing else; the allowlist is the device door, and on it a
/// contact would stand as a stranger at a door they have no business at. The
/// projection that rebuilds the allowlist at start admits own devices only
/// (`Member::in_paired_key_allowlist`), and nothing here puts the key back.
/// Holding it would also make the relay listener keep two device reservations
/// for the contact beside their two doors, so a test's "two reservations are up"
/// would mean "a door may not be", and a reply sent at once could find no door
/// open for it.
async fn admit(
    runtime: &DeviceRuntime,
    users: &dyn crate::users::residency::Residency,
    user_id: &str,
    contact: &PairedContact,
) -> io::Result<()> {
    let user_rt = users
        .get(user_id)
        .ok_or_else(|| io::Error::other(format!("user runtime '{user_id}' is not loaded")))?;
    kotton_identity::kel_store::save_contact_chain(runtime.base_dir(), user_id, &contact.did, &contact.kel)
        .map_err(io::Error::other)?;
    let member = Member {
        did: contact.did.clone(),
        public_key: contact.public_key,
        role: Role::Contact,
        admitted_by: Ceremony::Pairing,
        added_at: chrono::Utc::now().to_rfc3339(),
        posture: None,
        label: Some(contact.label.clone()),
        // The ceremony held it to their key already; the card starts here.
        reach: Some(contact.reach.clone()),
    };
    user_rt.write_member(&member).await.map_err(io::Error::other)?;
    // The mailbox this pair will use is opened by whoever keeps the registry;
    // membership is what it reads, so it only needs telling that
    // membership moved.
    // `notify_one`, not `notify_waiters`: the latter wakes whoever is waiting
    // *now* and is otherwise dropped, so a pairing that finished while the
    // registry was mid-rebuild would open no mailbox until the next one. This
    // leaves a permit, and the rebuild is whole-set anyway.
    runtime.contacts_changed().notify_one();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run(
    side: Side,
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    pending: PendingConfirms,
    user_id: String,
    as_name: Option<String>,
    code: Option<String>,
    ttl_seconds: u64,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    let (ours, key) = own_identity(&runtime, users.as_ref(), &user_id, as_name).await?;
    // The ceremony meets at this node's relay; the note is what the other
    // side's card keeps.
    let relay_url = relay_url_of(&runtime)?;
    // The key this device holds for that relay, from its line, or none where it holds the relay
    // by its address alone: the ceremony's channel at the relay is held to it. A key held that
    // does not read as one is refused, as a mint refuses it, and never read as none.
    let relay_key = held_relay_key(runtime.reachability().nat().relay_key.as_deref())?;
    // The key the person the code is for stands with at this device's relay, if
    // they hold one, and what it is — said when the relay refuses it. No other
    // person's key on this device is read.
    let admission = runtime.reachability().presenting_at_own_relay_for(&StandsAs::Person(user_id.clone()));
    let code = match (side, code) {
        (Side::Start, _) => contact_pairing::generate_code(),
        (Side::Join, Some(c)) => contact_pairing::normalize_code(&c),
        (Side::Join, None) => return Err(io::Error::other("a code is needed to join")),
    };
    let (tx, rx) = mpsc::channel::<UserResponse>(16);
    tokio::spawn(async move {
        let opening = match side {
            Side::Start => UserResponse::PairAdvertising {
                code: kotton_wire::ipc::SecretText::new(code.clone()),
                expires_at: (now_secs() as u64).saturating_add(ttl_seconds),
            },
            Side::Join => UserResponse::PairConnecting,
        };
        if tx.send(opening).await.is_err() {
            return;
        }
        let confirmer = StreamingConfirmer::new(tx.clone(), pending, Duration::from_secs(ttl_seconds));
        // The ceremony has its own windows (the wait for a joiner, the dial, the
        // human's verdict); this is the hard ceiling over all of them, so a peer
        // that stalls mid-handshake cannot hold a ceremony task open forever.
        let ceiling = Duration::from_secs(ttl_seconds.saturating_add(30));
        let ceremony = async {
            match side {
                Side::Start => {
                    tokio::time::timeout(
                        ceiling,
                        contact_pairing::run_issuer(
                            &relay_url,
                            relay_key.as_ref(),
                            &code,
                            &ours,
                            &key,
                            &confirmer,
                            Duration::from_secs(ttl_seconds),
                            &admission,
                        ),
                    )
                    .await
                }
                Side::Join => {
                    tokio::time::timeout(
                        ceiling,
                        contact_pairing::run_joiner(&relay_url, relay_key.as_ref(), &code, &ours, &key, &confirmer),
                    )
                    .await
                }
            }
        };
        // The ceremony ends with its stream until the person's yes (#436):
        // dropped here, it drops the relay reservation (the issuer's
        // advertisement) or the circuit, and the parked confirmation, and
        // nothing is admitted. After the yes it runs to its end.
        let Some(result) = confirmer.unless_abandoned(ceremony).await else {
            tracing::info!("contact pairing ended with the stream that started it");
            return;
        };
        let result = result.unwrap_or_else(|_| Err(anyhow::anyhow!("the ceremony did not finish in time")));
        let frame = match result {
            Ok(contact) => match admit(&runtime, users.as_ref(), &user_id, &contact).await {
                Ok(()) => UserResponse::ContactPaired {
                    did: contact.did,
                    label: contact.label,
                },
                Err(e) => UserResponse::PairFailed {
                    reason: format!("Paired, but saving the contact failed: {e}"),
                },
            },
            Err(e) => {
                tracing::warn!(error = %e, "contact pairing failed");
                UserResponse::PairFailed {
                    reason: ceremony_failure(&e),
                }
            }
        };
        let _ = tx.send(frame).await;
    });
    Ok(rx)
}

/// `ContactPairStart`: print a code and wait for the other person.
pub async fn handle_contact_pair_start(
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    pending: PendingConfirms,
    user_id: String,
    as_name: Option<String>,
    ttl_seconds: u64,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    run(Side::Start, runtime, users, pending, user_id, as_name, None, ttl_seconds).await
}

/// `ContactPairJoin`: reach the other person by their code.
pub async fn handle_contact_pair_join(
    runtime: Arc<DeviceRuntime>,
    users: Arc<dyn crate::users::residency::Residency>,
    pending: PendingConfirms,
    user_id: String,
    code: String,
    as_name: Option<String>,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    // The joiner's wait is the SAS dialog; the dial itself has its own window.
    run(Side::Join, runtime, users, pending, user_id, as_name, Some(code), 180).await
}

#[cfg(test)]
mod held_relay_key_tests {
    use super::held_relay_key;

    /// **A key held for the relay that does not read as one is refused**, as the mint refuses a
    /// relay whose key is not held, and is never read as none; no key held is none, and a key
    /// held is that key.
    #[test]
    fn a_held_relay_key_that_does_not_decode_is_refused_and_not_read_as_none() {
        assert_eq!(held_relay_key(None).unwrap(), None);
        assert_eq!(held_relay_key(Some("")).unwrap(), None);
        assert_eq!(held_relay_key(Some(&"ab".repeat(32))).unwrap(), Some([0xab; 32]));
        for bad in ["not hex", "abcd", &"zz".repeat(32)] {
            let err = held_relay_key(Some(bad)).expect_err("a key that does not decode was read");
            assert!(err.to_string().contains("relay set <its line>"), "{err}");
        }
    }
}

/// What a meeting at this device's relay presents: the key of the person it is for.
#[cfg(test)]
mod a_meeting_presents_tests {
    use crate::runtime::DeviceRuntime;
    use crate::users::DeviceUsers as _;
    use kotton_common::crypto::kdf_labels;
    use kotton_net::rendezvous::AdmissionKey;
    use kotton_peer::relay_keys::StandsAs;
    use kotton_store::runtime::user::UserStore;
    use kotton_sys::secret::SecretsStore as _;
    use kotton_wire::ipc::UserResponse;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// The unlock credential these people are created with, as the crate's other fixtures
    /// create them.
    pub(super) const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

    fn k(b: u8) -> AdmissionKey {
        AdmissionKey::from_bytes([b; 32])
    }

    /// The stands a relay read: whether each was a door for strangers, and which of the keys
    /// it was told its tag was made under (none where it carried no tag, or one under no key
    /// it was told).
    type Stands = Arc<Mutex<Vec<(bool, Option<AdmissionKey>)>>>;

    /// A relay at a loopback address whose channel completes under `sk`, which refuses every
    /// stand with not admitted, inside its channel, and records each by which of `keys` made
    /// its tag.
    async fn refusing_relay(sk: ed25519_dalek::SigningKey, keys: Vec<AdmissionKey>) -> (String, Stands) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stands: Stands = Arc::default();
        let read = Arc::clone(&stands);
        let key = kotton_crypto::x25519::ed25519_priv_to_x25519(&sk);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (key, keys, read) = (key.clone(), keys.clone(), Arc::clone(&read));
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                    let mut s = kotton_net::transport::relayed::WsByteStream::new(ws);
                    let mut head = [0u8; 3];
                    if s.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut first = vec![0u8; usize::from(u16::from_be_bytes([head[1], head[2]]))];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    let Ok((mut rc, second)) = kotton_handshake::relay::RelayChannel::answer(&key, head[0], &first) else { return };
                    if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if s.read_exact(&mut frame).await.is_err() {
                        return;
                    }
                    let hash = *rc.hash();
                    let Ok(ask) = rc.channel().open(&frame) else { return };
                    if let Ok(stand) = kotton_wire::relay::Stand::decode(&ask) {
                        let under = stand.tag.and_then(|tag| keys.iter().find(|k| k.stand_tag(&hash, &stand.label) == tag).cloned());
                        read.lock().unwrap().push((stand.for_strangers.admits_strangers(), under));
                    }
                    if let Ok(sealed) = rc.channel().seal(&kotton_wire::relay::Answer::NotAdmitted.encode()) {
                        let _ = s.write_all(&sealed).await;
                        let _ = s.flush().await;
                    }
                });
            }
        });
        (url, stands)
    }

    /// The one person lent to this device at a time, as a daemon lends them.
    #[derive(Default)]
    pub(super) struct Lent(Mutex<Option<(String, Arc<UserStore>)>>);

    #[async_trait::async_trait]
    impl crate::users::residency::Residency for Lent {
        async fn install(&self, user_id: &str, store: Arc<UserStore>) -> std::io::Result<()> {
            *self.0.lock().unwrap() = Some((user_id.to_string(), store));
            Ok(())
        }
        async fn reload_and_install(
            &self,
            runtime: &DeviceRuntime,
            user_id: &str,
            first: crate::users::residency::First<'_>,
        ) -> std::io::Result<Arc<UserStore>> {
            first()?;
            let store = runtime.reload_user_runtime(user_id).await.map_err(std::io::Error::other)?;
            *self.0.lock().unwrap() = Some((user_id.to_string(), Arc::clone(&store)));
            Ok(store)
        }
        fn get(&self, user_id: &str) -> Option<Arc<UserStore>> {
            self.0.lock().unwrap().as_ref().filter(|(lent, _)| lent == user_id).map(|(_, store)| Arc::clone(store))
        }
    }

    /// The key the first stand at a door for strangers was made under, since `stands` was last
    /// read, waiting for one.
    async fn first_meeting(stands: &Stands) -> Option<AdmissionKey> {
        for _ in 0..200 {
            let read = std::mem::take(&mut *stands.lock().unwrap());
            if let Some((_, under)) = read.into_iter().find(|(strangers, _)| *strangers) {
                return under;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no meeting stood at the relay");
    }

    /// **A meeting presents its person's relay key.** Alice and Bob are on this device, which
    /// stands at a relay that refuses every stand. Alice holds *mine* there and Bob an invite;
    /// Alice's ranks above Bob's and is the machine's pick. A contact's spoken code started for
    /// each presents that person's key, and the code says the kind of key it presented when the
    /// relay refuses it; an invite minted for each presents that person's key.
    #[tokio::test]
    async fn a_meeting_presents_its_persons_relay_key() {
        let temp = tempfile::tempdir().unwrap();
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        secrets.set_secret(&kdf_labels::device_operational_key(), &hex::encode([5u8; 32])).unwrap();
        let runtime = Arc::new(
            DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), secrets).await.unwrap(),
        );
        let users = Arc::new(Lent::default());
        let alice = runtime.create_user("alice", PASSPHRASE).await.unwrap().1;
        let bob = runtime.create_user("bob", PASSPHRASE).await.unwrap().1;
        let relay_sk = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
        let relay = relay_sk.verifying_key().to_bytes();
        let (url, stands) = refusing_relay(relay_sk, vec![k(1), k(2)]).await;
        runtime
            .reconfigure_network(kotton_peer::nat::NatNetworkConfig { relay_url: url.clone(), relay_key: Some(hex::encode(relay)), ..Default::default() })
            .await
            .unwrap();
        let ring = runtime.reachability().relay_keys();
        ring.hold_as_operator("alice", &relay, None, k(1), Some(k(3)));
        ring.hold_invited("bob", &relay, k(2), Some(k(4)));
        let tier = |person: &str| ring.standing_key(person, &relay).map(|(_, tier)| tier);
        assert!(tier("alice") > tier("bob"), "alice's key does not rank above bob's");
        let db = Arc::new(crate::db::open_machine_db(temp.path().join("agent.db")).await.unwrap());

        for (person, store, key, said) in [("alice", alice, k(1), "as its operator"), ("bob", bob, k(2), "as one of the people its operator invites")] {
            crate::users::residency::Residency::install(users.as_ref(), person, store).await.unwrap();
            let pending: kotton_peer::daemon::nodes::PendingConfirms = Default::default();
            let mut rx = super::handle_contact_pair_start(Arc::clone(&runtime), users.clone(), pending, person.to_string(), None, 60)
                .await
                .expect("the code starts");
            assert_eq!(first_meeting(&stands).await, Some(key.clone()), "{person}'s spoken code presented another's key");
            let reason = loop {
                match tokio::time::timeout(Duration::from_secs(20), rx.recv()).await.expect("the code ends") {
                    Some(UserResponse::PairFailed { reason }) => break reason,
                    Some(_) => continue,
                    None => panic!("{person}'s code ended with nothing said"),
                }
            };
            assert!(reason.contains(said), "{person}'s code did not say what it presented: {reason}");

            let minted = crate::users::pairing::handle_device_invite(
                Arc::clone(&runtime),
                url.clone(),
                users.clone(),
                Arc::clone(&db),
                Arc::clone(&db),
                Default::default(),
                Default::default(),
                person.to_string(),
                60,
                None,
                crate::users::pairing::JoinPolicy::Any,
                StandsAs::Person(person.to_string()),
                Some(kotton_wire::ipc::SecretText::new(PASSPHRASE)),
            )
            .await;
            assert!(minted.is_err(), "a relay that refuses this node minted {person}'s invite");
            assert_eq!(first_meeting(&stands).await, Some(key), "{person}'s invite presented another's key");
        }
    }
}

/// A contact pairing hands the person's log, and fails before it offers anything without one.
#[cfg(test)]
mod refused_without_a_log_tests {
    use super::a_meeting_presents_tests::{Lent, PASSPHRASE};
    use crate::runtime::DeviceRuntime;
    use crate::users::DeviceUsers as _;
    use kotton_common::crypto::kdf_labels;
    use kotton_sys::secret::SecretsStore as _;
    use std::sync::Arc;

    /// Alice on a device that stands at a relay, lent as a daemon lends her, and where her
    /// log is kept.
    async fn alice() -> (tempfile::TempDir, Arc<DeviceRuntime>, Arc<Lent>, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        secrets.set_secret(&kdf_labels::device_operational_key(), &hex::encode([5u8; 32])).unwrap();
        let runtime = Arc::new(
            DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), secrets).await.unwrap(),
        );
        let users = Arc::new(Lent::default());
        let store = runtime.create_user("alice", PASSPHRASE).await.unwrap().1;
        crate::users::residency::Residency::install(users.as_ref(), "alice", store).await.unwrap();
        // A port no one listens on: a pairing that got as far as the relay would offer a code
        // and dial it.
        runtime
            .reconfigure_network(kotton_peer::nat::NatNetworkConfig { relay_url: "http://127.0.0.1:9".into(), ..Default::default() })
            .await
            .unwrap();
        let log = temp.path().join("users").join("alice").join("identity").join("kel.json");
        assert!(log.exists(), "the fixture holds alice's log");
        (temp, runtime, users, log)
    }

    /// What starting and joining a contact pairing as alice each said, neither having
    /// offered a code or dialled.
    async fn both_refused(runtime: &Arc<DeviceRuntime>, users: &Arc<Lent>) -> [String; 2] {
        let start = super::handle_contact_pair_start(Arc::clone(runtime), users.clone(), Default::default(), "alice".into(), None, 60).await;
        let Err(start) = start else { panic!("the pairing offered a code it was to refuse") };
        let join = super::handle_contact_pair_join(
            Arc::clone(runtime),
            users.clone(),
            Default::default(),
            "alice".into(),
            "ripple canyon ember".into(),
            None,
        )
        .await;
        let Err(join) = join else { panic!("the pairing dialled where it was to refuse") };
        [start.to_string(), join.to_string()]
    }

    /// **A contact pairing with no log fails before it offers anything**: with alice's key and
    /// no log, starting a pairing offers no code and joining one dials nothing, each failing
    /// in one sentence.
    #[tokio::test]
    async fn a_contact_pairing_with_no_log_fails_before_it_offers_anything() {
        let (_temp, runtime, users, log) = alice().await;
        std::fs::remove_file(&log).unwrap();
        for said in both_refused(&runtime, &users).await {
            assert_eq!(said, "cannot pair: this device holds no log for this person, and a contact is handed their log");
        }
    }

    /// **A contact pairing whose log cannot be read fails before it offers anything**, and is
    /// never handed as none: with alice's log unreadable, starting a pairing offers no code and
    /// joining one dials nothing, each saying the log could not be read.
    #[tokio::test]
    async fn a_contact_pairing_whose_log_cannot_be_read_fails_before_it_offers_anything() {
        let (_temp, runtime, users, log) = alice().await;
        std::fs::write(&log, "not a log").unwrap();
        for said in both_refused(&runtime, &users).await {
            assert!(said.starts_with("cannot pair: this device cannot read this person's log: parse"), "{said}");
        }
    }

    /// **A contact pairing whose name is not its log's fails before it offers anything**
    /// (`own_identity`): with the name this device's registry holds for alice made another's,
    /// and her key and log as they were, starting a pairing offers no code and joining one
    /// dials nothing, each failing in one sentence.
    #[tokio::test]
    async fn a_contact_pairing_whose_name_is_not_its_logs_fails_before_it_offers_anything() {
        let (temp, runtime, users, _log) = alice().await;
        let system = temp.path().join("system");
        let mut registry = crate::registry::load_users(&system).unwrap();
        let held = registry.users.iter_mut().find(|u| u.user_id == "alice").expect("alice is registered");
        let other = kotton_crypto::kel_verify::build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(&[9; 32]));
        assert_ne!(held.did, other.aid.to_string());
        held.did = other.aid.to_string();
        crate::registry::save_users(&system, &registry).unwrap();
        for said in both_refused(&runtime, &users).await {
            assert_eq!(said, "cannot pair: the name this device holds for this person is not the one their log's inception gives");
        }
    }
}

/// What a pairing admits: the contact's log, then their card.
#[cfg(test)]
mod admit_tests {
    use super::a_meeting_presents_tests::{Lent, PASSPHRASE};
    use crate::runtime::DeviceRuntime;
    use crate::users::DeviceUsers as _;
    use kotton_common::crypto::kdf_labels;
    use kotton_peer::contact_pairing::PairedContact;
    use kotton_peer::membership::Membership as _;
    use kotton_sys::secret::SecretsStore as _;
    use std::sync::Arc;

    /// Bob, as a ceremony authenticates him: his key, the log its inception begins, and a
    /// note it signs.
    fn bob() -> PairedContact {
        let key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let kel = vec![kotton_crypto::kel_verify::build_fresh_inception(&key)];
        let did = kel[0].aid.to_string();
        let relays = [kotton_crypto::reach_note::RelayRef {
            key: None,
            addresses: kotton_crypto::reach_note::AddressList::of_relay_url("http://relay.bob.test").unwrap(),
            admit: None,
        }];
        let reach = kotton_crypto::reach_note::next(None, &did, &relays, &[], &key, kotton_common::time::now_secs() as u64).unwrap();
        PairedContact { did, public_key: key.verifying_key().to_bytes(), label: "bob".into(), reach, kel }
    }

    /// **The contact's log is written before their card** (`admit`): with nowhere alice's
    /// device can keep bob's log, admitting him fails and no card for him is written; with
    /// somewhere, his log is kept and then his card.
    #[tokio::test]
    async fn a_contact_whose_log_cannot_be_kept_gets_no_card() {
        let temp = tempfile::tempdir().unwrap();
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        secrets.set_secret(&kdf_labels::device_operational_key(), &hex::encode([5u8; 32])).unwrap();
        let runtime = Arc::new(
            DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), secrets).await.unwrap(),
        );
        let users = Arc::new(Lent::default());
        let store = runtime.create_user("alice", PASSPHRASE).await.unwrap().1;
        crate::users::residency::Residency::install(users.as_ref(), "alice", Arc::clone(&store)).await.unwrap();
        let bob = bob();

        // A file where the directory of alice's contacts' logs would be.
        let contacts = temp.path().join("users").join("alice").join("identity").join("contacts");
        std::fs::write(&contacts, "not a directory").unwrap();
        super::admit(&runtime, users.as_ref(), "alice", &bob).await.expect_err("bob was admitted with no log kept");
        assert!(store.read_member(&bob.did).await.unwrap().is_none(), "bob's card was written without his log");

        std::fs::remove_file(&contacts).unwrap();
        super::admit(&runtime, users.as_ref(), "alice", &bob).await.expect("bob is admitted");
        let kept = kotton_identity::kel_store::load_contact_chain(temp.path(), "alice", &bob.did).unwrap();
        assert_eq!(kept, bob.kel, "bob's log is not the one kept");
        let card = store.read_member(&bob.did).await.unwrap().expect("bob's card is written");
        assert_eq!(card.public_key, bob.public_key);
    }
}
