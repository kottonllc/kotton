// SPDX-License-Identifier: AGPL-3.0-or-later
//! How a host at home answers a device that asks the network where it is, and a computer that holds
//! a person's recovery words and asks for the host that keeps their copy (kotton-protocol's *A
//! device asks the network it is on where its host is*).
//!
//! **Only where it was told its home address** (`KVAULTD_LISTEN_ADDR`): a host started any other
//! way hears nothing and answers nothing, and no setting turns it on. It announces nothing, and
//! hears what is announced on its link
//! ([`LocalNetwork::hear`](kotton_peer::local_network::LocalNetwork), which asks for nothing). Each
//! beacon heard is weighed alone ([`Weighing`]); one that came with another in its packet is not
//! heard.
//!
//! **What is answered is an ask made for a device it admits, or for a recovery authority to which
//! it would answer a claim** ([`Admission::claimable`](kotton_net::transport::Admission)), in the
//! hour its clock reads, from an address on its link, and no name twice. The answer is one
//! connection to the asker, which says where this host listens and its own key, and admits nobody.
//! To every other beacon nothing is sent, and no line is written of it.

use crate::peer::PeerContext;
use kotton_crypto::ed25519::VerifyingKey;
use kotton_crypto::{epoch_at, FindKey};
use kotton_net::transport::quic::answered::answer_ask;
use kotton_net::transport::quic::introduced::IntroducedPeer;
use kotton_net::transport::quic::OnLink;
use kotton_peer::local_network::{beacon_nonce, Beacon};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// The most beacons weighed in one second: each costs a derivation for each key an ask
/// may be made for.
const MOST_A_SECOND: u32 = 32;

/// Hear from now what is announced on the link of `on`, and answer what is asked of this host,
/// until no more will come. Called from within a tokio runtime.
pub(crate) fn answer_asks(peer: Arc<PeerContext>, on: OnLink) -> impl Future<Output = ()> + Send {
    let mut heard = peer.runtime.local_network().hear(on);
    async move {
        let runtime = &peer.runtime;
        let mut weighing = Weighing::new(on);
        let mut answers = JoinSet::new();
        while let Some(beacon) = heard.next().await {
            while answers.try_join_next().is_some() {}
            if !weighing.takes(&beacon, epoch_at(kotton_peer::rendezvous::unix_now()), Instant::now()) {
                continue;
            }
            // An operator's key is no device's, whatever set it is in.
            let Ok(operators) = kotton_peer::daemon::db::operator_keys(&peer.db).await else { continue };
            let admitted = runtime.node_set().read().unwrap().clone();
            let devices = admitted.into_iter().filter(|key| !operators.contains(key.as_bytes())).collect();
            let authorities = runtime.node_admission().claimable();
            let Some((asker, ask)) = weighing.asker(runtime.machine_key(), &devices, &authorities, &beacon) else { continue };
            let Some(at) = runtime.peer_listen_addr() else { continue };
            let runtime = Arc::clone(runtime);
            answers.spawn(async move {
                if let Err(e) = answer_ask(runtime.machine_key(), &asker, on.ip().into(), ask, at).await {
                    tracing::debug!(error = %e, "an ask was not answered to its end");
                }
            });
        }
        while answers.join_next().await.is_some() {}
    }
}

/// What a host keeps to weigh beacons by.
struct Weighing {
    on: OnLink,
    hour: u64,
    /// The names answered in `hour`. One that matched nothing is not kept: it is no ask of this
    /// host's at any time in the hour.
    answered: HashSet<[u8; 16]>,
    /// The second being counted, and the beacons weighed in it.
    second: Option<Instant>,
    weighed: u32,
    /// What each admitted device's asks are made from, made once for each.
    keys: HashMap<VerifyingKey, Option<FindKey>>,
}

impl Weighing {
    fn new(on: OnLink) -> Self {
        Self { on, hour: 0, answered: HashSet::new(), second: None, weighed: 0, keys: HashMap::new() }
    }

    /// Whether `beacon`, heard at `now` in `hour`, is to be weighed: it says an address on this
    /// host's link, has not been answered this hour, and is within what is weighed in a second.
    fn takes(&mut self, beacon: &Beacon, hour: u64, now: Instant) -> bool {
        if self.hour != hour {
            (self.hour, self.answered) = (hour, HashSet::new());
        }
        let is_new = beacon_nonce(beacon).is_some_and(|name| !self.answered.contains(&name));
        if !self.on.holds(beacon.addr.ip()) || !is_new {
            return false;
        }
        if self.second.is_none_or(|second| now.duration_since(second) >= Duration::from_secs(1)) {
            (self.second, self.weighed) = (Some(now), 0);
        }
        self.weighed += 1;
        self.weighed <= MOST_A_SECOND
    }

    /// The key of `devices` or `authorities` that `beacon` asks under for the host whose key is
    /// `own`, in the hour it was taken in, and how it is answered. Its name is answered from here
    /// on.
    fn asker(
        &mut self,
        own: &ed25519_dalek::SigningKey,
        devices: &HashSet<VerifyingKey>,
        authorities: &[[u8; 32]],
        beacon: &Beacon,
    ) -> Option<([u8; 32], IntroducedPeer)> {
        let name = beacon_nonce(beacon)?;
        self.keys.retain(|key, _| devices.contains(key));
        let (hour, addr) = (self.hour, beacon.addr);
        let of_a_device = devices.iter().find_map(|device| {
            let key = self.keys.entry(*device).or_insert_with(|| FindKey::of_device(own, device.as_bytes()));
            Some((*device.as_bytes(), key.as_ref()?.answers(&name, hour, addr)?))
        });
        let of_an_authority = || authorities.iter().find_map(|key| Some((*key, FindKey::of_authority(key).answers(&name, hour, addr)?)));
        let (asker, token) = of_a_device.or_else(of_an_authority)?;
        self.answered.insert(name);
        Some((asker, IntroducedPeer { addr, token }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use kotton_net::transport::quic::answered::Answers;
    use kotton_net::transport::quic::knocked::KnockFront;
    use kotton_peer::local_network::{LocalNetwork as _, Room};

    const HOUR: u64 = 500_000;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn devices(keys: &[u8]) -> HashSet<VerifyingKey> {
        keys.iter().map(|n| kotton_crypto::ed25519::verifying_key(&key(*n))).collect()
    }

    /// An ask of device `device` for host 1, made in `hour`.
    fn an_ask(device: u8, random: u8, hour: u64, addr: &str) -> (Beacon, [u8; 16]) {
        let addr = addr.parse().unwrap();
        let ask = FindKey::of_device(&key(device), &key(1).verifying_key().to_bytes()).unwrap().ask([random; 8], hour, addr);
        (Beacon { name: hex::encode(ask.name), addr }, ask.front)
    }

    /// What host 1, which admits devices 2 and 3, makes of `beacon` in `hour`.
    fn weighs(weighing: &mut Weighing, beacon: &Beacon, hour: u64) -> Option<([u8; 32], IntroducedPeer)> {
        weighing.takes(beacon, hour, Instant::now()).then(|| weighing.asker(&key(1), &devices(&[2, 3]), &[], beacon))?
    }

    fn at_home() -> Weighing {
        Weighing::new("192.168.4.31/22".parse().unwrap())
    }

    const ASKER: &str = "192.168.4.40:40000";

    /// **An ask of a device this host admits is answered to that device, with the ask's own bytes,
    /// and once**; one of a device it does not admit is not.
    #[test]
    fn a_name_is_answered_once_and_to_the_device_that_made_it() {
        let mut weighing = at_home();
        for device in [2, 3] {
            let (beacon, front) = an_ask(device, device, HOUR, ASKER);
            let (asker, ask) = weighs(&mut weighing, &beacon, HOUR).expect("it is answered");
            assert_eq!(asker, key(device).verifying_key().to_bytes());
            assert!(ask == IntroducedPeer { addr: beacon.addr, token: front });
            assert!(weighs(&mut weighing, &beacon, HOUR).is_none(), "a name was answered twice");
        }
        assert!(weighs(&mut weighing, &an_ask(4, 1, HOUR, ASKER).0, HOUR).is_none(), "device 4 is not admitted");
    }

    /// **An ask made for another hour is not answered**, the one before and the one after alike,
    /// and neither is a name of this hour once the next has come.
    #[test]
    fn an_ask_made_for_another_hour_is_not_answered() {
        let mut weighing = at_home();
        for hour in [HOUR - 1, HOUR + 1] {
            assert!(weighs(&mut weighing, &an_ask(2, 1, hour, ASKER).0, HOUR).is_none());
        }
        let (beacon, _) = an_ask(2, 1, HOUR, ASKER);
        assert!(weighs(&mut weighing, &beacon, HOUR).is_some());
        assert!(weighs(&mut weighing, &beacon, HOUR + 1).is_none());
    }

    /// **A beacon under the same name from another address is answered nothing**, and neither is
    /// one that says an address off this host's link.
    #[test]
    fn a_name_is_one_address_and_an_address_off_the_link_is_answered_nothing() {
        let mut weighing = at_home();
        let (beacon, _) = an_ask(2, 1, HOUR, ASKER);
        for addr in ["192.168.4.41:40000", "192.168.4.40:40001"] {
            let copied = Beacon { addr: addr.parse().unwrap(), ..beacon.clone() };
            assert!(weighs(&mut weighing, &copied, HOUR).is_none(), "{addr}");
        }
        assert!(weighs(&mut weighing, &an_ask(2, 1, HOUR, "192.168.8.40:40000").0, HOUR).is_none());
        assert!(weighs(&mut weighing, &beacon, HOUR).is_some(), "what was not answered is answered still");
    }

    /// Past the most weighed in a second, a beacon is not weighed until the next. One that is not
    /// on the link, or has no door's name, is not counted.
    #[test]
    fn more_beacons_than_the_bound_are_not_weighed() {
        let (mut weighing, now) = (at_home(), Instant::now());
        let beacon = |n: u32| Beacon { name: format!("{n:032x}"), addr: ASKER.parse().unwrap() };
        for n in 0..100 {
            let off = Beacon { addr: "10.0.0.1:1".parse().unwrap(), ..beacon(n) };
            let unnamed = Beacon { name: "a door".into(), ..beacon(n) };
            assert!(!weighing.takes(&off, HOUR, now) && !weighing.takes(&unnamed, HOUR, now));
        }
        let taken = (0..100).filter(|n| weighing.takes(&beacon(*n), HOUR, now)).count();
        assert_eq!(taken, MOST_A_SECOND as usize);
        assert!(weighing.takes(&beacon(100), HOUR, now + Duration::from_secs(1)));
    }

    /// A host that is up on this computer alone, told that is its home link where `at_home`; the
    /// room it hears; and its directory.
    async fn a_host(at_home: bool) -> (crate::Vault, Room, (tempfile::TempDir, impl Sized)) {
        let dir = crate::instance::tests::a_state_dir();
        crate::instance::tests::created(dir.path()).await;
        let (door_dir, endpoint) = crate::control::tests::a_door();
        let (secrets, shelves) = (Arc::new(kotton_secret::MemorySecrets::new()), crate::shelf::local());
        let on = at_home.then(|| "127.0.0.1/8".parse().unwrap());
        let host = crate::Vault::new_listening_on(dir.path().into(), endpoint, secrets, shelves, on).await.unwrap();
        let room = Room::new();
        host.runtime().use_local_network(Arc::new(room.clone()));
        host.runtime().start_peer_listener(0).await.unwrap();
        host.start().await.unwrap();
        (host, room, (dir, door_dir))
    }

    /// Ask `host` in `room` for itself as `device`, and what it may answer with.
    fn asks(host: &crate::Vault, room: &Room, device: &SigningKey) -> (KnockFront, Answers, impl Sized) {
        let key = host.runtime().machine_key_bytes();
        asks_from(FindKey::of_device(device, &key).unwrap(), host, room, device)
    }

    /// [`asks`], of an ask made from `find` and answered to `own`.
    fn asks_from(find: FindKey, host: &crate::Vault, room: &Room, own: &SigningKey) -> (KnockFront, Answers, impl Sized) {
        let front = KnockFront::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let hour = epoch_at(kotton_peer::rendezvous::unix_now());
        let ask = find.ask(rand::random(), hour, front.local_addr());
        let answers = front.hear_answers(ask.front, own, Some(host.runtime().machine_key_bytes())).unwrap();
        let beacon = room.announce(Beacon { name: hex::encode(ask.name), addr: front.local_addr() }).unwrap();
        (front, answers, beacon)
    }

    /// **The operator's key is answered nothing, in whatever set it sits**, and a device's is
    /// answered with where the host listens. The operator asks first, so its beacon is weighed
    /// before the device's is.
    #[tokio::test]
    async fn the_operators_key_is_answered_nothing() {
        let (host, room, _dirs) = a_host(true).await;
        let (operator, device) = (key(8), key(9));
        kotton_peer::daemon::db::enrol_operator_key(&host.peer.db, &operator.verifying_key().to_bytes()).await.unwrap();
        host.runtime().node_set().write().unwrap().extend(devices(&[8, 9]));
        let (unanswered, _hears, _up) = asks(&host, &room, &operator);
        let (_front, mut answers, _up_too) = asks(&host, &room, &device);
        let answer = tokio::time::timeout(Duration::from_secs(20), answers.next()).await.unwrap().unwrap();
        assert_eq!(Some(answer.at), host.runtime().peer_listen_addr());
        assert_eq!((unanswered.counts().admitted(), unanswered.counts().dropped()), (0, 0));
        host.shutdown().await;
    }

    /// **An authority a claim would not be answered for is answered nothing**: a later rung of the
    /// words of a log held here, which that log does not commit, and words of no log held here. The
    /// one the log commits is answered, with where the host listens and its key, until the host
    /// holds that log no more. Each ask that is not to be answered is made before one that is.
    #[tokio::test]
    async fn an_authority_a_claim_would_not_be_answered_for_is_answered_nothing() {
        let (host, room, _dirs) = a_host(true).await;
        let rung = |seed: &[u8; 32], n| SigningKey::from_bytes(&kotton_crypto::kdf::derive_kel_recovery_key(seed, n));
        let ask = |own: &SigningKey| asks_from(FindKey::of_authority(own.verifying_key().as_bytes()), &host, &room, own);
        let log = kotton_crypto::kel_verify::build_user_inception(&[5; 32]);
        let admission = host.runtime().node_admission();
        admission.learn_chain(std::slice::from_ref(&log));
        host.runtime().node_set().write().unwrap().extend(devices(&[9]));

        let unanswered = [ask(&rung(&[5; 32], 1)), ask(&rung(&[6; 32], 0))];
        let (_front, mut answers, _up) = ask(&rung(&[5; 32], 0));
        let answer = tokio::time::timeout(Duration::from_secs(20), answers.next()).await.unwrap().unwrap();
        assert_eq!((Some(answer.at), answer.key), (host.runtime().peer_listen_addr(), host.runtime().machine_key_bytes()));

        admission.forget(&log.aid.0);
        let forgotten = ask(&rung(&[5; 32], 0));
        let (_front, mut answers, _up) = asks(&host, &room, &key(9));
        tokio::time::timeout(Duration::from_secs(20), answers.next()).await.unwrap().unwrap();
        for (front, ..) in unanswered.iter().chain([&forgotten]) {
            assert_eq!((front.counts().admitted(), front.counts().dropped()), (0, 0));
        }
        host.shutdown().await;
    }

    /// **A host told no home address hears nothing.** Nor does one that was, once it is shut down.
    /// Neither announces anything.
    #[tokio::test]
    async fn a_host_told_no_home_address_hears_nothing() {
        let (host, room, _dirs) = a_host(false).await;
        assert!(host.finding.lock().unwrap().is_empty());
        assert!(room.heard().is_empty());
        host.shutdown().await;
        let (host, room, _dirs) = a_host(true).await;
        assert!(!host.finding.lock().unwrap().is_empty(), "the premise: one at home does");
        assert!(room.heard().is_empty());
        host.shutdown().await;
        let ended = async { while host.finding.lock().unwrap().try_join_next().is_none() { tokio::task::yield_now().await } };
        tokio::time::timeout(Duration::from_secs(20), ended).await.expect("it hears still");
    }
}
