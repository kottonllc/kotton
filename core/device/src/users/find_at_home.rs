// SPDX-License-Identifier: AGPL-3.0-or-later
//! Finding the host that keeps a person's copy by their words alone, on the network this computer
//! is on, once they have said that it is their home (kotton-protocol's *A device asks the network
//! it is on where its host is*).
//!
//! One ask, in the form a device's is ([`FindKey`]), made from the key the words' first authority
//! shows, and answered under that authority's key. Both are made here and are gone when the beacon
//! comes down ([`Ask`]). To each host that answers with an address on this computer's link, one
//! recovery claim is made ([`keeps_a_copy`]), and a host whose copy the words do not open is
//! dropped. Nothing is written by any of it: which host to keep is the person's, and keeping it is
//! the recovery's.

use std::collections::HashSet;
use std::future::{pending, Future};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use kotton_crypto::{epoch_at, FindKey};
use kotton_net::transport::quic::answered::{Answer, Answers};
use kotton_net::transport::quic::knocked::KnockFront;
use kotton_net::transport::quic::OnLink;
use kotton_peer::home_network::is_at_home;
use kotton_peer::local_network::{Announced, Beacon};
use kotton_wire::Looked;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use super::recover::{first_authority, keeps_a_copy};
use crate::DeviceRuntime;

/// How long the ask is up where nothing that answers keeps a copy the words open.
const UP_FOR: Duration = Duration::from_secs(30);

/// How long it is up past the first copy they open, for another host to answer.
const UP_PAST_THE_FIRST: Duration = Duration::from_secs(5);

/// How long one host has to serve what it keeps.
const SERVES_WITHIN: Duration = Duration::from_secs(10);

/// The most hosts one ask makes a claim to.
const MOST_HOSTS: usize = 16;

/// When something that is up for so long ends.
type Ends = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A host at home that keeps a copy the words open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostAtHome {
    pub key: [u8; 32],
    pub addr: SocketAddr,
    /// How many events the log it served holds.
    pub log_len: usize,
}

/// What came of an ask.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// One or more, by their addresses, and whether the ask reached its bound, past which no answer
    /// is heard.
    Hosts { hosts: Vec<HostAtHome>, at_the_bound: bool },
    Nothing(Looked),
}

/// Ask the network of `on` for the hosts that keep a copy `words` open. With no `on` no ask is
/// made. `ends` says when something that is up for so long from now ends.
pub async fn find(runtime: &Arc<DeviceRuntime>, words: &str, on: Option<OnLink>, ends: impl Fn(Duration) -> Ends) -> Found {
    let (Some(on), Ok(seed32)) = (on, kotton_crypto::try_mnemonic_to_seed32(words)) else {
        return Found::Nothing(Looked::CannotAsk);
    };
    let seed32 = Arc::new(Zeroizing::new(seed32));
    let mut ask = match Ask::made(runtime, &seed32, on) {
        Ok(ask) => ask,
        Err(e) => {
            tracing::warn!(error = %e, "the network could not be asked for a host");
            return Found::Nothing(Looked::CannotAsk);
        }
    };
    let (mut ended, mut asked, mut claims, mut hosts) = (ends(UP_FOR), Claimed { on, hosts: HashSet::new() }, JoinSet::new(), Vec::new());
    loop {
        tokio::select! {
            answer = ask.answers.next(), if !asked.at_the_bound() => {
                let Some(answer) = answer else { break };
                if asked.takes(&answer) {
                    claims.spawn(serves(Arc::clone(runtime), answer.key, answer.at, Arc::clone(&seed32)));
                }
            }
            Some(served) = claims.join_next() => {
                let Ok(Some(host)) = served else { continue };
                if hosts.is_empty() {
                    let (sooner, before) = (ends(UP_PAST_THE_FIRST), std::mem::replace(&mut ended, Box::pin(pending())));
                    ended = Box::pin(async move { tokio::select! { () = sooner => {}, () = before => {} } });
                }
                hosts.push(host);
            }
            () = &mut ended => break,
        }
    }
    drop(ask);
    // What was begun is heard to its end.
    while let Some(served) = claims.join_next().await {
        hosts.extend(served.ok().flatten());
    }
    hosts.sort_by_key(|host| host.addr);
    match hosts.is_empty() {
        true => Found::Nothing(Looked::NothingAnswered),
        false => Found::Hosts { hosts, at_the_bound: asked.at_the_bound() },
    }
}

/// The hosts one ask makes a claim to, each by the form of its key that the handshake proved.
struct Claimed {
    on: OnLink,
    hosts: HashSet<[u8; 32]>,
}

impl Claimed {
    /// Whether to make a claim for `answer`: it says an address on this computer's link, and is the
    /// first its host gave there.
    fn takes(&mut self, answer: &Answer) -> bool {
        is_at_home(self.on, answer.at.ip()) && self.hosts.insert(answer.proved)
    }

    fn at_the_bound(&self) -> bool {
        self.hosts.len() >= MOST_HOSTS
    }
}

/// The host whose key is `key`, at `addr`, where the words of `seed32` open what it serves in time.
async fn serves(runtime: Arc<DeviceRuntime>, key: [u8; 32], addr: SocketAddr, seed32: Arc<Zeroizing<[u8; 32]>>) -> Option<HostAtHome> {
    let served = tokio::time::timeout(SERVES_WITHIN, keeps_a_copy(&runtime, key, addr, &seed32)).await;
    let log_len = served.ok().and_then(Result::ok);
    if log_len.is_none() {
        tracing::debug!("a host that answered serves nothing these words open");
    }
    Some(HostAtHome { key, addr, log_len: log_len? })
}

/// One ask that is up. Dropping it takes the beacon down, and the keys it was made from and is
/// answered under go with it.
struct Ask {
    _beacon: Announced,
    answers: Answers,
    _front: KnockFront,
}

impl Ask {
    fn made(runtime: &DeviceRuntime, seed32: &[u8; 32], on: OnLink) -> anyhow::Result<Self> {
        let front = KnockFront::bind((on.ip(), 0).into())?;
        let (at, hour) = (front.local_addr(), epoch_at(kotton_peer::rendezvous::unix_now()));
        let authority = first_authority(seed32);
        let ask = FindKey::of_authority(authority.verifying_key().as_bytes()).ask(rand::random(), hour, at);
        let answers = front.hear_answers(ask.front, &authority, None)?;
        let beacon = runtime.local_network().announce(Beacon { name: hex::encode(ask.name), addr: at })?;
        Ok(Self { _beacon: beacon, answers, _front: front })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::recover::dial_holds::Dial;
    use kotton_net::transport::quic::answered::answer_ask;
    use kotton_net::transport::quic::introduced::IntroducedPeer;
    use kotton_peer::local_network::{beacon_nonce, LocalNetwork as _, Room};
    use tokio::sync::Notify;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon abandon art";
    const SOON: Duration = Duration::from_secs(20);

    async fn a_computer(dir: &tempfile::TempDir, room: &Room) -> Arc<DeviceRuntime> {
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        let runtime = DeviceRuntime::new_with_secrets(dir.path().to_path_buf(), Default::default(), secrets).await.unwrap();
        runtime.use_local_network(Arc::new(room.clone()));
        Arc::new(runtime)
    }

    /// Answer the ask `beacon`, which [`WORDS`] made, as host `host`, which says it listens at
    /// `at`.
    async fn answers(beacon: &Beacon, host: u8, at: &str) {
        let authority = first_authority(&kotton_crypto::try_mnemonic_to_seed32(WORDS).unwrap()).verifying_key().to_bytes();
        let hour = epoch_at(kotton_peer::rendezvous::unix_now());
        let token = FindKey::of_authority(&authority).answers(&beacon_nonce(beacon).unwrap(), hour, beacon.addr);
        let ask = IntroducedPeer { addr: beacon.addr, token: token.expect("it is made from these words") };
        let own = ed25519_dalek::SigningKey::from_bytes(&[host; 32]);
        answer_ask(&own, &authority, [127, 0, 0, 1].into(), ask, at.parse().unwrap()).await.expect("it is read");
    }

    /// **An answer that says an address off this computer's link is not dialled**, and a host is
    /// dialled once however often it answers. Neither host here listens, so neither is found.
    #[tokio::test]
    async fn an_answer_off_this_computers_link_is_not_dialled() {
        let (dir, room, told) = (tempfile::tempdir().unwrap(), Room::new(), Arc::new(Notify::new()));
        let runtime = a_computer(&dir, &room).await;
        let on: OnLink = "127.0.0.1/8".parse().unwrap();
        let mut heard = room.hear(on);
        let dialled = || runtime.recovery_dials.nodes_dialled("", Dial::Found);
        let hosts = async {
            let beacon = heard.next().await.unwrap();
            for (host, at) in [
                (31, "192.168.4.7:7710"),
                (31, "203.0.113.9:7710"),
                (31, "127.0.0.2:9"),
                (31, "127.0.0.3:9"),
                (32, "127.0.0.4:9"),
            ] {
                answers(&beacon, host, at).await;
            }
            let both = async {
                while dialled().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(SOON, both).await.expect("both hosts are dialled");
            told.notify_one();
        };
        let ends = |_| -> Ends {
            let told = Arc::clone(&told);
            Box::pin(async move { told.notified().await })
        };
        let (found, ()) = tokio::join!(find(&runtime, WORDS, Some(on), ends), hosts);
        assert_eq!(found, Found::Nothing(Looked::NothingAnswered));
        assert_eq!(dialled(), ["127.0.0.2:9", "127.0.0.4:9"]);
        assert!(room.heard().is_empty());
    }

    /// **A key and its negative are one host**, which is claimed from once, whichever it named
    /// first.
    #[test]
    fn a_key_and_its_negative_are_one_host() {
        let host = ed25519_dalek::SigningKey::from_bytes(&[31; 32]).verifying_key().to_bytes();
        let mut turned = host;
        turned[31] ^= 0x80;
        let says = |key: [u8; 32]| {
            let proved = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key).unwrap();
            let proved = kotton_crypto::x25519::ed25519_pub_to_x25519(&proved).to_bytes();
            Answer { key, proved, at: "127.0.0.2:7710".parse().unwrap() }
        };
        for (first, then) in [(host, turned), (turned, host)] {
            let mut claimed = Claimed { on: "127.0.0.1/8".parse().unwrap(), hosts: HashSet::new() };
            assert!(claimed.takes(&says(first)));
            assert!(!claimed.takes(&says(then)) && !claimed.takes(&says(first)));
        }
    }

    /// **The keys made for the ask are dropped with it.** What holds them is what hears the
    /// answers, on the one socket the ask listens at; once the ask is over nothing holds that
    /// socket, so its address is another's to take. With no address on a network, no ask is made.
    #[tokio::test]
    async fn the_keys_made_for_the_ask_are_dropped_with_it() {
        let (dir, room) = (tempfile::tempdir().unwrap(), Room::new());
        let runtime = a_computer(&dir, &room).await;
        let on: OnLink = "127.0.0.1/8".parse().unwrap();
        let mut heard = room.hear(on);
        let asked = Arc::new(Notify::new());
        let ends = |_| -> Ends {
            let asked = Arc::clone(&asked);
            Box::pin(async move { asked.notified().await })
        };
        let listens = async {
            let at = heard.next().await.unwrap().addr;
            assert!(std::net::UdpSocket::bind(at).is_err(), "the premise: the ask listens there");
            asked.notify_one();
            at
        };
        let (found, at) = tokio::join!(find(&runtime, WORDS, Some(on), ends), listens);
        assert_eq!(found, Found::Nothing(Looked::NothingAnswered));
        let free = async {
            while std::net::UdpSocket::bind(at).is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(SOON, free).await.expect("something of the ask is held still");

        assert_eq!(find(&runtime, WORDS, None, ends).await, Found::Nothing(Looked::CannotAsk));
        assert!(room.heard().is_empty());
    }
}
