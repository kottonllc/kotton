// SPDX-License-Identifier: AGPL-3.0-or-later
//! The request to be told, answered late, on a channel a device holds open to a host it connects
//! to itself.
//!
//! A device of a person's asks ([`BeTold`](kotton_wire::ipc::VaultPeerRequest::BeTold)) and is
//! answered when another of their devices changes something kept here for them: a sealed write
//! lands with bytes not held here already, or a drive is made, named or retired. The answer says that it changed, or, at
//! [`TOLD_WITHIN`], that it did not, and nothing else. What a host holds meanwhile is a question
//! on a connection the asker opened: whose device asked, by its key, in this process alone. It
//! is written nowhere, and it goes when the wait ends, however it ends.
//!
//! **What a wait holds.** Neither `PeerContext::tenancy`, which a drop of a person takes, nor
//! the request's turn at the listener. The transport ends a wait whose connection closes, or on
//! which anything more is sent ([`Turn`](kotton_net::transport::relayed::Turn)).
//! How many wait is bounded here, for one person and in all.
//!
//! **Standing.** An asker is entered before its standing is read, so a withdrawal is either seen
//! by that read or finds the entry; a withdrawal or a drop takes the entry out, which closes the
//! channel with nothing said. Standing is read again before any answer.

use crate::peer::{reaches, refusal, PeerContext};
use kotton_device::users::admission::{peer_standing, PeerStanding};
use kotton_peer::door::Peer;
use kotton_wire::ipc::{TenantVerb, UserResponse, VaultVerb, NOT_KNOWN};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

/// How long a request waits before it is answered not changed.
pub const TOLD_WITHIN: Duration = Duration::from_secs(240);

/// One waiting request: whose device asked, by its key, and what wakes it. Dropped, it closes
/// the channel; sent on, it answers changed.
struct Waiter {
    person: String,
    key: [u8; 32],
    wake: oneshot::Sender<()>,
}

/// The requests waiting here to be told.
pub struct Waiting {
    /// The most for one person, and the most in all.
    most: (usize, usize),
    held: Arc<Mutex<Vec<Waiter>>>,
}

/// One request's place among them, given back when it is dropped.
struct Entered {
    woken: oneshot::Receiver<()>,
    held: Arc<Mutex<Vec<Waiter>>>,
}

impl Drop for Entered {
    fn drop(&mut self) {
        self.woken.close();
        self.held.lock().unwrap().retain(|w| !w.wake.is_closed());
    }
}

impl Waiting {
    /// Holding at most `for_one` for one person and `in_all` for everyone:
    /// `KVAULTD_HELD_PER_PERSON` and `KVAULTD_HELD`.
    pub fn new(for_one: u64, in_all: u64) -> Self {
        let most = |n| usize::try_from(n).unwrap_or(usize::MAX);
        Self { most: (most(for_one), most(in_all)), held: Arc::default() }
    }

    /// A place for a request of `person`'s device `key`, or `None` where either bound is held.
    fn enter(&self, person: &str, key: [u8; 32]) -> Option<Entered> {
        let mut held = self.held.lock().unwrap();
        if held.len() >= self.most.1 || held.iter().filter(|w| w.person == person).count() >= self.most.0 {
            return None;
        }
        let (wake, woken) = oneshot::channel();
        held.push(Waiter { person: person.to_string(), key, wake });
        Some(Entered { woken, held: Arc::clone(&self.held) })
    }

    /// Something kept for `person` was changed by their device `by`: each of their waiting
    /// requests is answered so, but that device's own.
    pub fn changed(&self, person: &str, by: Option<[u8; 32]>) {
        for w in self.take(|w| w.person == person && Some(w.key) != by) {
            let _ = w.wake.send(());
        }
    }

    /// `person` was dropped, or their device `key` withdrawn: those requests' channels close.
    pub fn close(&self, person: &str, key: Option<&[u8; 32]>) {
        drop(self.take(|w| w.person == person && key.is_none_or(|key| w.key == *key)));
    }

    /// How many requests wait, for a case ([`Vault::requests_waiting`](crate::Vault::requests_waiting)).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn waiting(&self) -> usize {
        self.held.lock().unwrap().len()
    }

    fn take(&self, which: impl Fn(&Waiter) -> bool) -> Vec<Waiter> {
        self.held.lock().unwrap().extract_if(.., |w| which(w)).collect()
    }
}

/// The answer to a request to be told on a connection where its turn cannot be given back, which
/// is every one that a relay carries: not known, as an older host answers it anywhere.
pub fn not_known() -> UserResponse {
    UserResponse::Error { message: format!("{NOT_KNOWN}: `BeTold` is answered only on a connection a device opens to this host itself") }
}

/// Answer `from`'s request to be told, waiting for as long as [`TOLD_WITHIN`]; `None` closes the
/// channel with nothing said. `give_back` gives back the request's turn at the listener, once the
/// request is entered and before it waits.
pub async fn be_told(ctx: &PeerContext, from: &Peer, give_back: impl FnOnce()) -> Option<UserResponse> {
    let steady = ctx.tenancy.read().await;
    // The request names nobody: the person is the one this key is paired to here, and a host
    // keeps a key to one.
    let key = from.did().and_then(crate::peer::key_of);
    let mut persons = match key {
        Some(key) => kotton_peer::daemon::db::paired_users_for_pubkey(&ctx.db, &key).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let person = persons.pop().filter(|_| persons.is_empty());
    let entered = person.as_deref().zip(key).map(|(person, key)| ctx.waiting.enter(person, key));
    if let Some(refused) = refused(ctx, from, person.as_deref()).await {
        return Some(refused);
    }
    let Some(mut entered) = entered.flatten() else {
        return Some(UserResponse::Error {
            message: "this host holds as many requests to be told as it was set to hold; ask again later".to_string(),
        });
    };
    drop(steady);
    give_back();
    let changed = match tokio::time::timeout(TOLD_WITHIN, &mut entered.woken).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => return None,
        Err(_) => false,
    };
    let _steady = ctx.tenancy.read().await;
    if refused(ctx, from, person.as_deref()).await.is_some() {
        return None;
    }
    // The entry stands until here, so a change made since the wait ended is told too.
    Some(UserResponse::Told { changed: changed || entered.woken.try_recv().is_ok() })
}

/// What `from` reads where it may not ask to be told of `person`'s: read now, from the records.
async fn refused(ctx: &PeerContext, from: &Peer, person: Option<&str>) -> Option<UserResponse> {
    match peer_standing(&ctx.runtime, &ctx.db, &ctx.runtime.node_set(), from, person).await {
        Ok(standing) if reaches(&standing, &VaultVerb::Tenant(TenantVerb::BeTold)) => None,
        // A key with no row here: one admitted by proof has its row once it makes a request that
        // names its person, so it is told to ask again and not that the request is not known.
        Ok(PeerStanding::Stranger) if person.is_none() => Some(UserResponse::Error {
            message: "this host has nobody written down for this device's key; ask again later".to_string(),
        }),
        Ok(standing) => Some(refusal(&standing, from.did().unwrap_or_default(), person, None, "BeTold")),
        Err(e) => Some(UserResponse::Error { message: format!("authorization check failed: {e}") }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::{a_vault_with_two_of_alices_devices, chunk};
    use crate::Vault;
    use ed25519_dalek::SigningKey;
    use kotton_net::transport::quic::connection::{dial, QuicChannel};
    use kotton_net::transport::{CircuitOffer, DialEnded};
    use kotton_wire::ipc::{MadeDrive, TenantDeviceAct, TenantDeviceChange, VaultPeerRequest};
    use tokio::task::JoinHandle;

    const CHANGED: &str = r#"{"Told":{"changed":true}}"#;
    /// The seeds of alice's two devices' keys, as `a_vault_with_two_of_alices_devices` pairs
    /// them, and of bob's one.
    const LAPTOP: u8 = 7;
    const PHONE: u8 = 8;
    const BOBS: u8 = 9;

    fn key(seed: u8) -> kotton_crypto::ed25519::VerifyingKey {
        kotton_crypto::ed25519::verifying_key(&SigningKey::from_bytes(&[seed; 32]))
    }

    fn did(seed: u8) -> String {
        kotton_crypto::DidKeyMethod::from_public_key(&key(seed)).to_string()
    }

    /// A host at its peer port, keeping for alice, with two devices, and for bob, with one.
    async fn a_host(base: &std::path::Path) -> Arc<Vault> {
        let (vault, _, _) = a_vault_with_two_of_alices_devices(base).await;
        kotton_peer::daemon::db::insert_paired_node(&vault.peer.db, "bobs", "bob", &key(BOBS), "[]", 0, Some("full")).await.unwrap();
        vault.runtime().node_set().write().unwrap().extend([LAPTOP, PHONE, BOBS].map(key));
        let vault = Arc::new(vault);
        vault.start_peer_listener_background(0).await.unwrap();
        vault
    }

    /// A channel the device `seed` opens to `host` itself.
    async fn a_channel(host: &Vault, seed: u8) -> QuicChannel {
        let port = host.runtime().peer_listen_addr().unwrap().port();
        let responder = host.runtime().machine_key_bytes();
        dial(([127, 0, 0, 1], port).into(), &SigningKey::from_bytes(&[seed; 32]), &responder, &CircuitOffer::default(), None, Duration::from_secs(5))
            .await
            .map_err(DialEnded::into_error)
            .expect("admitted")
    }

    /// What the device `seed` is answered to `request`, on a channel of its own.
    async fn said(host: &Vault, seed: u8, request: &VaultPeerRequest) -> UserResponse {
        let asked = a_channel(host, seed).await;
        let answer = asked.request(&serde_json::to_vec(request).unwrap()).await.expect("an answer");
        serde_json::from_slice(&answer).unwrap()
    }

    /// A request of the device `seed`'s to be told, waiting at `host`: what it is answered, or
    /// `None` where its channel was closed with nothing said.
    async fn asking(host: &Vault, seed: u8) -> JoinHandle<Option<String>> {
        let (channel, before) = (a_channel(host, seed).await, waiting(host));
        let asked = tokio::spawn(async move { channel.request(br#""BeTold""#).await.ok().map(|a| String::from_utf8(a).unwrap()) });
        until(host, before + 1).await;
        asked
    }

    fn waiting(host: &Vault) -> usize {
        host.requests_waiting()
    }

    async fn until(host: &Vault, n: usize) {
        let settled = async {
            while waiting(host) != n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), settled).await.unwrap_or_else(|_| panic!("{} wait, not {n}", waiting(host)));
    }

    async fn answered(asked: JoinHandle<Option<String>>) -> Option<String> {
        tokio::time::timeout(Duration::from_secs(10), asked).await.expect("neither answered nor closed").unwrap()
    }

    /// **A change to what a host keeps for a person answers that person's other devices, and
    /// nobody else**: a sealed write once its last part lands, and a drive made, named and
    /// retired. The answer is one value whichever it was. The device that made the change and
    /// another person's wait on.
    #[tokio::test]
    async fn a_change_tells_the_persons_other_devices_and_nobody_else() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        let (own, bobs) = (asking(&host, LAPTOP).await, asking(&host, BOBS).await);
        let user_id = || "alice".to_string();
        let drive = MadeDrive([5; 16]);

        let phone = asking(&host, PHONE).await;
        let body = b"sealed.."; // two parts
        assert!(matches!(said(&host, LAPTOP, &chunk("_pack/i-1", body, 0)).await, UserResponse::Ok));
        assert_eq!(waiting(&host), 3, "told of a write that had not landed");
        assert!(matches!(said(&host, LAPTOP, &chunk("_pack/i-1", body, 4)).await, UserResponse::Ok));
        assert_eq!(answered(phone).await.as_deref(), Some(CHANGED), "a write that landed");

        let phone = asking(&host, PHONE).await;
        let make = VaultPeerRequest::TenantDriveMake { user_id: user_id(), drive, sealed_name: vec![1] };
        let UserResponse::DriveHold { lease, .. } = said(&host, LAPTOP, &make).await else { panic!("no drive was made") };
        assert_eq!(answered(phone).await.as_deref(), Some(CHANGED), "a drive made");

        for (what, change) in [
            ("named", VaultPeerRequest::TenantDriveName { user_id: user_id(), drive, sealed_name: vec![2] }),
            ("retired", VaultPeerRequest::TenantDriveRetire { user_id: user_id(), drive, lease: Some(lease) }),
        ] {
            let phone = asking(&host, PHONE).await;
            assert!(matches!(said(&host, LAPTOP, &change).await, UserResponse::Ok), "{what}");
            assert_eq!(answered(phone).await.as_deref(), Some(CHANGED), "a drive {what}");
        }

        // Other bytes of the same length under a key held are a change.
        for body in [b"kept one", b"kept two"] {
            let phone = asking(&host, PHONE).await;
            for offset in [0, 4] {
                assert!(matches!(said(&host, LAPTOP, &chunk("kept/1", body, offset)).await, UserResponse::Ok));
            }
            assert_eq!(answered(phone).await.as_deref(), Some(CHANGED), "a write of other bytes");
        }

        // What changes nothing here, the bytes held already written again among it, and a change
        // that is refused, tell nobody.
        let phone = asking(&host, PHONE).await;
        for offset in [0, 4] {
            assert!(matches!(said(&host, LAPTOP, &chunk("kept/1", b"kept two", offset)).await, UserResponse::Ok));
        }
        let unkept = VaultPeerRequest::TenantDriveName { user_id: user_id(), drive, sealed_name: vec![3] };
        assert!(matches!(said(&host, LAPTOP, &unkept).await, UserResponse::Error { .. }));
        said(&host, LAPTOP, &VaultPeerRequest::TenantDrives { user_id: user_id() }).await;
        assert_eq!(waiting(&host), 3, "someone was told of nothing");
        assert!(!phone.is_finished() && !own.is_finished() && !bobs.is_finished());
        host.shutdown().await;
    }

    /// **A waiting request holds no turn, and a host holds as many as it was set to**: with as
    /// many of one device's waiting as one person may have, which is as many as a listener has
    /// turns, that device's other requests and another person's are answered; one more to be told
    /// is refused, in words a device does not read as not known. A channel that closes gives its
    /// place back.
    #[tokio::test]
    async fn waiting_requests_hold_no_turn_and_one_past_a_persons_bound_is_refused() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        let mut held = Vec::new();
        for _ in 0..kotton_net::transport::relayed::MAX_AT_ONCE {
            held.push(asking(&host, PHONE).await);
        }
        let capacity = |of: &str| VaultPeerRequest::VaultCapacity { user_id: of.into() };
        assert!(matches!(said(&host, PHONE, &capacity("alice")).await, UserResponse::VaultCapacityResult { .. }));
        assert!(matches!(said(&host, BOBS, &capacity("bob")).await, UserResponse::VaultCapacityResult { .. }));

        let UserResponse::Error { message } = said(&host, LAPTOP, &VaultPeerRequest::BeTold).await else { panic!("held past the bound") };
        assert!(message.contains("ask again later") && !message.starts_with(NOT_KNOWN), "{message}");
        let bobs = asking(&host, BOBS).await;
        held.pop().unwrap().abort();
        until(&host, held.len() + 1).await;
        asking(&host, LAPTOP).await;
        drop(bobs);
        host.shutdown().await;
    }

    /// **The two bounds are the ones a host was set to**, for one person and in all, and an
    /// entry's place is free when it is dropped, however its wait ended.
    #[test]
    fn a_place_is_bounded_for_a_person_and_in_all_and_given_back() {
        let waiting = Waiting::new(2, 3);
        let first = waiting.enter("alice", [1; 32]);
        let (_second, third) = (waiting.enter("alice", [2; 32]).unwrap(), waiting.enter("alice", [1; 32]));
        assert!(first.is_some() && third.is_none(), "one person past their bound");
        let _bobs = waiting.enter("bob", [3; 32]).unwrap();
        assert!(waiting.enter("carol", [4; 32]).is_none(), "one past the bound in all");
        drop(first);
        let carols = waiting.enter("carol", [4; 32]).expect("a place given back");
        waiting.changed("carol", Some([4; 32]));
        assert_eq!(waiting.held.lock().unwrap().len(), 3, "a device was told of its own change");
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _carols = carols;
            std::panic::resume_unwind(Box::new(()));
        }));
        assert!(unwound.is_err());
        assert_eq!(waiting.held.lock().unwrap().len(), 2, "a panic kept a place");
        assert!(Waiting::new(0, 64).enter("alice", [1; 32]).is_none(), "0 holds none");
    }

    /// **A wait ends at 240 seconds, not changed, and holds no lock**: what a drop of a person
    /// takes is free while it waits.
    #[tokio::test]
    async fn a_wait_is_answered_not_changed_at_240_seconds_and_holds_no_lock() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        let (gave_back, given_back) = oneshot::channel();
        let ctx = Arc::clone(&host.peer);
        let asked = tokio::spawn(async move { be_told(&ctx, &Peer::Key(did(PHONE)), || gave_back.send(()).unwrap()).await });
        given_back.await.expect("its turn is given back before it waits");
        assert!(host.peer.tenancy.try_write().is_ok(), "a wait holds the lock a drop takes");

        tokio::time::pause();
        tokio::time::advance(TOLD_WITHIN - Duration::from_secs(1)).await;
        assert_eq!((waiting(&host), asked.is_finished()), (1, false), "answered early");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        let answer = asked.await.unwrap().expect("an answer");
        assert_eq!(serde_json::to_string(&answer).unwrap(), r#"{"Told":{"changed":false}}"#);
        assert_eq!((TOLD_WITHIN.as_secs(), waiting(&host)), (240, 0));
        host.shutdown().await;
    }

    /// **A change made after the 240 seconds and before the answer is told**: the wait ends while
    /// a drop holds the host still, a change is made, and the answer says changed.
    #[tokio::test]
    async fn a_change_made_as_the_wait_ends_is_told() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        let (gave_back, given_back) = oneshot::channel();
        let ctx = Arc::clone(&host.peer);
        let asked = tokio::spawn(async move { be_told(&ctx, &Peer::Key(did(PHONE)), || gave_back.send(()).unwrap()).await });
        given_back.await.unwrap();
        let still = host.peer.tenancy.write().await;
        tokio::time::pause();
        tokio::time::advance(TOLD_WITHIN + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        // The wait is over: the one thing it left to take is the lock held here.
        assert!(!asked.is_finished() && waiting(&host) == 1);
        host.peer.waiting.changed("alice", Some(*key(LAPTOP).as_bytes()));
        tokio::time::resume();
        drop(still);
        assert!(matches!(asked.await.unwrap(), Some(UserResponse::Told { changed: true })), "the change was not told");
        host.shutdown().await;
    }

    /// **A key the host has no row for is told to ask again**, in a sentence of its own that is
    /// not how a request not known is answered: a device admitted by proof has its row once it
    /// makes a request that names its person.
    #[tokio::test]
    async fn a_key_with_no_row_yet_is_told_to_ask_again() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        host.runtime().node_set().write().unwrap().insert(key(10));
        let UserResponse::Error { message } = said(&host, 10, &VaultPeerRequest::BeTold).await else { panic!("held for nobody") };
        assert_eq!(message, "this host has nobody written down for this device's key; ask again later");
        assert!(!message.starts_with(NOT_KNOWN));
        assert_eq!(host.peer.waiting.most, (8, 64), "what a host that was set to nothing holds");
        host.shutdown().await;
    }

    /// **A device withdrawn, or a person dropped, while a request waits has its channel closed
    /// and is told nothing**; the person's other device waits on past a withdrawal, and another
    /// person past a drop. A device whose standing went without a word is told nothing either,
    /// when its wait ends in a change.
    #[tokio::test]
    async fn a_device_withdrawn_or_a_person_dropped_while_it_waits_is_told_nothing() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        let identity = SigningKey::from_bytes(&[1; 32]);
        crate::devices::a_tenant_at(base.path(), &identity);
        let (phone, laptop, bobs) = (asking(&host, PHONE).await, asking(&host, LAPTOP).await, asking(&host, BOBS).await);

        let (act, public_key) = (TenantDeviceAct::Withdraw, *key(PHONE).as_bytes());
        let change = TenantDeviceChange { act, device_did: did(PHONE), public_key, said_at_ms: 1 };
        let signature = crate::devices::signed(&identity, &change);
        let withdraw = VaultPeerRequest::TenantDevice { user_id: "alice".into(), change, signature };
        assert!(matches!(said(&host, LAPTOP, &withdraw).await, UserResponse::Ok));
        assert_eq!(answered(phone).await, None, "a withdrawn device was told");
        assert!(!laptop.is_finished() && waiting(&host) == 2);

        crate::tenancy::drop_tenant(&host.peer, &host.control.sessions, "alice").await.expect("dropped");
        assert_eq!(answered(laptop).await, None, "a dropped person's device was told");
        assert!(!bobs.is_finished() && waiting(&host) == 1);

        sqlx::query("DELETE FROM paired_nodes WHERE user_id = 'bob'").execute(host.peer.db.as_ref()).await.unwrap();
        host.peer.waiting.changed("bob", None);
        assert_eq!(answered(bobs).await, None, "a device the host no longer admits was told");
        host.shutdown().await;
    }

    /// **A host that does not know the request, and this one where a relay carried it, begin
    /// their answer alike**: the peer handler with no turn, which is how a circuit is served, and
    /// the same handler given a request it has no name for, as an older host is given this one.
    /// Nothing waits after either.
    #[tokio::test]
    async fn a_request_by_a_circuit_is_answered_not_known_as_an_older_host_answers_it() {
        let base = crate::instance::tests::a_state_dir();
        let host = a_host(base.path()).await;
        for bytes in [r#""BeTold""#, r#""AVerbOfALaterHosts""#] {
            let answer = host.peer_handler().serve(Peer::Key(did(PHONE)), bytes.into()).await;
            let UserResponse::Error { message } = serde_json::from_slice(&answer).unwrap() else { panic!("{bytes} was answered") };
            assert!(message.starts_with("invalid peer request: "), "{bytes}: {message}");
            assert_eq!(waiting(&host), 0);
        }
        // A door that has no `BeTold`, a device's, reads it as an older host does.
        let unknown = serde_json::from_str::<kotton_wire::ipc::PeerRequest>(r#""BeTold""#).unwrap_err().to_string();
        assert!(unknown.contains("unknown variant `BeTold`"), "{unknown}");
        host.shutdown().await;
    }
}
