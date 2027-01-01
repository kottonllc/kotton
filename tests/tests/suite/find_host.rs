// SPDX-License-Identifier: AGPL-3.0-or-later
//! A device that misses its host asks the network it is on where the host is, and reaches it there.
//!
//! Real daemons throughout: hosts as in-process `kvaultd::Vault`s told their home address, and a
//! device daemon told which network it is on. All of them share one [`Room`], which stands in for
//! the link. The hosts are on this computer's own addresses, which one of them leaves for another.
//! Nothing here waits for a clock to say that something did not happen: a case puts a mark in the
//! room after it, and reads what the room was told before the mark.

use crate::common::{connect_when_ready, init_crypto};
use crate::vault::{a_vault_on, enrol_vault_from, spawn_device, RunningDevice, RunningVault, VaultIdentity};
use kotton_peer::home_network::HomeNetworkHere;
use kotton_peer::local_door::RouterKey;
use kotton_peer::local_network::{Beacon, Heard, LocalNetwork as _, Room};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

const USER: &str = "alice";

/// A moment a case waits for something that is on its way.
const SOON: Duration = Duration::from_secs(60);

/// The network whose router is the one numbered `n`.
fn network(n: u8) -> HomeNetworkHere {
    HomeNetworkHere { router: Some(RouterKey::of_gateway_mac([2, 0, 0, 0, 0, n])), on: Some("127.0.0.1/8".parse().unwrap()) }
}

/// Alice's device at home, and the hosts she keeps drives on, each reached and held a channel.
struct AtHome {
    room: Room,
    heard: Heard,
    device: RunningDevice,
    client: kotton::KottonClient,
    hosts: Vec<(Option<RunningVault>, VaultIdentity)>,
    /// What ends an ask that is not answered.
    asks_end: Arc<Notify>,
}

impl AtHome {
    async fn with_hosts(n: usize) -> Self {
        init_crypto();
        let room = Room::new();
        let heard = room.hear("127.0.0.1/8".parse().unwrap());
        let device = spawn_device("device A").await;
        device.daemon.runtime().use_local_network(Arc::new(room.clone()));
        device.daemon.is_on_the_network(network(1));
        let asks_end = Arc::new(Notify::new());
        device.daemon.asks_end_as(Arc::clone(&asks_end));
        let mut client = connect_when_ready(&device.ipc, "client A").await;
        client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
        let mut hosts = Vec::new();
        for i in 1..=n {
            let label = format!("host-{i}");
            let host = a_vault_on(kvaultd::shelf::local()).await.starts_at_home(&label, "127.0.0.1/8".parse().unwrap(), &room).await;
            let (enrolled, identity) = enrol_vault_from(client, "device-a", &host, USER, &label).await;
            client = enrolled;
            held(&host).await;
            hosts.push((Some(host), identity));
        }
        Self { room, heard, device, client, hosts, asks_end }
    }

    /// Hold no channel, or hold one to each host and dial it now.
    async fn holds(&mut self, on: bool) {
        self.client.device_hold(USER, on, None).await.expect("the setting is kept");
    }

    /// Host `i` leaves its address, where nothing answers from here on, and is given back with it.
    async fn leaves(&mut self, i: usize) -> Silent {
        let was = self.address_of(i).await;
        let off = self.hosts[i].0.take().expect("the host is up").goes_off().await;
        self.hosts[i].0 = None;
        Silent { at: silent_at(was).await, dials: HashSet::new(), host: Some(off) }
    }

    /// Host `i` is up at an address of its own, 127.0.0.`last`, and hears the room.
    async fn comes_back(&mut self, i: usize, silent: &mut Silent, last: u8) -> SocketAddr {
        let on = format!("127.0.0.{last}/8").parse().unwrap();
        let host = silent.host.take().expect("the host is away").starts_at_home("host", on, &self.room).await;
        let at = host.vault.runtime().peer_listen_addr().expect("the host listens");
        assert_eq!(at.ip(), SocketAddr::from(([127, 0, 0, last], 0)).ip(), "the host listens at the address it was told");
        self.hosts[i].0 = Some(host);
        at
    }

    /// Host `i` has a channel held to it.
    async fn reaches(&self, i: usize) {
        held(self.hosts[i].0.as_ref().expect("the host is up")).await;
    }

    /// What the device's record of host `i` says: where it is, and the rest.
    async fn record_of(&self, i: usize) -> (Vec<SocketAddr>, String) {
        let (addresses, rest): (String, String) = sqlx::query_as(
            "SELECT addresses, json_array(id, device_did, hex(public_key), paired_at, posture, relay_url, home_mark) \
             FROM paired_nodes WHERE user_id = ? AND public_key = ?",
        )
        .bind(USER)
        .bind(hex::decode(&self.hosts[i].1.pubkey_hex).unwrap())
        .fetch_one(self.device.daemon.machine_db().as_ref())
        .await
        .expect("the device has one row for its host");
        (serde_json::from_str(&addresses).unwrap(), rest)
    }

    async fn address_of(&self, i: usize) -> SocketAddr {
        self.record_of(i).await.0[0]
    }

    /// The asks made since this was last asked, and up to now.
    async fn asks_made(&mut self) -> Vec<Beacon> {
        let mark = Beacon { name: "the mark of this case".into(), addr: "127.0.0.1:1".parse().unwrap() };
        let _mark = self.room.announce(mark.clone()).unwrap();
        let mut asks = Vec::new();
        loop {
            match self.heard.next().await.expect("the room is there") {
                beacon if beacon == mark => return asks,
                beacon => asks.push(beacon),
            }
        }
    }

    /// The next ask, which is up.
    async fn an_ask(&mut self) -> Beacon {
        tokio::time::timeout(SOON, self.heard.next()).await.expect("the device asks").expect("the room is there")
    }

    /// Nothing is announced in the room any more.
    async fn the_room_empties(&self) {
        until("the room holds nothing", || self.room.heard().is_empty()).await;
    }
}

/// Where a host was: what dials it there is heard, and answered nothing.
struct Silent {
    at: tokio::net::UdpSocket,
    dials: HashSet<SocketAddr>,
    host: Option<crate::vault::VaultOff>,
}

impl Silent {
    /// Wait until the device has made a dial here from now on and come to the end of it: it has
    /// begun two more than it had.
    async fn is_dialled_and_given_up(&mut self) {
        let mut packet = [0; 2048];
        while let Ok((_, from)) = self.at.try_recv_from(&mut packet) {
            self.dials.insert(from);
        }
        let before = self.dials.len();
        let dialled = async {
            while self.dials.len() < before + 2 {
                let (_, from) = self.at.recv_from(&mut packet).await.unwrap();
                self.dials.insert(from);
            }
        };
        tokio::time::timeout(SOON, dialled).await.expect("the device dials where the host was");
    }
}

/// A socket at `at`, once the host that was there has let it go.
async fn silent_at(at: SocketAddr) -> tokio::net::UdpSocket {
    let bound = async {
        loop {
            match tokio::net::UdpSocket::bind(at).await {
                Ok(socket) => return socket,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    };
    tokio::time::timeout(SOON, bound).await.expect("the host leaves its address")
}

async fn until(what: &str, is: impl Fn() -> bool) {
    let settled = async {
        while !is() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(SOON, settled).await.unwrap_or_else(|_| panic!("not so: {what}"));
}

async fn held(host: &RunningVault) {
    until("a channel is held to the host", || host.vault.requests_waiting() == 1).await;
}

/// **A host that came back at another address is found and reached, with nothing typed**, and the
/// device's record of it holds that address and is otherwise as it was. One ask is made, and it is
/// gone once the host is reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_came_back_at_another_address_is_found_and_reached() {
    let mut home = AtHome::with_hosts(1).await;
    home.holds(false).await;
    let (_, rest) = home.record_of(0).await;
    let mut was = home.leaves(0).await;
    let now = home.comes_back(0, &mut was, 2).await;
    assert_eq!(home.asks_made().await, [], "an ask was made before the host was missed");

    home.holds(true).await;
    home.reaches(0).await;
    assert_eq!(home.record_of(0).await, (vec![now], rest), "the record holds the new address and nothing else changed");
    assert_eq!(home.asks_made().await.len(), 1);
    home.the_room_empties().await;
}

/// **With a host up and no device asking, the room is empty**: from before the host started, until
/// the device has reached it where it holds it to be, nothing was announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_a_host_up_and_nobody_asking_the_room_is_empty() {
    let mut home = AtHome::with_hosts(1).await;
    assert_eq!(home.asks_made().await, []);
    assert!(home.room.heard().is_empty());
}

/// **An ask for one host is answered by that host and no other.** Two hosts hear it. The one sought
/// is found, and the device's record of the other is as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_for_one_host_is_answered_by_that_host_and_no_other() {
    let mut home = AtHome::with_hosts(2).await;
    home.holds(false).await;
    let other = home.record_of(1).await;
    let mut was = home.leaves(0).await;
    let now = home.comes_back(0, &mut was, 2).await;
    home.holds(true).await;
    home.reaches(0).await;
    home.reaches(1).await;
    assert_eq!(home.address_of(0).await, now);
    assert_eq!(home.record_of(1).await, other);
    assert_eq!(home.asks_made().await.len(), 1, "the host that was reached is asked for too");
}

/// **Two hosts sought are two asks, and each takes its own answer**: two names at two addresses,
/// and each host's record holds where that host is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hosts_sought_are_two_asks_and_each_takes_its_own_answer() {
    let mut home = AtHome::with_hosts(2).await;
    home.holds(false).await;
    let (mut first, mut second) = (home.leaves(0).await, home.leaves(1).await);
    let now = [home.comes_back(0, &mut first, 2).await, home.comes_back(1, &mut second, 3).await];
    home.holds(true).await;
    home.reaches(0).await;
    home.reaches(1).await;
    assert_eq!([home.address_of(0).await, home.address_of(1).await], now);
    let asks = home.asks_made().await;
    assert_eq!(asks.len(), 2, "{asks:?}");
    assert!(asks[0].name != asks[1].name && asks[0].addr != asks[1].addr, "the two asks share a part: {asks:?}");
}

/// **On another network no ask is made**, though the host is missed there and is up to hear one;
/// and back on the network it was last reached on, it is asked for and reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_another_network_no_ask_is_made() {
    let mut home = AtHome::with_hosts(1).await;
    home.holds(false).await;
    let mut was = home.leaves(0).await;
    home.comes_back(0, &mut was, 2).await;
    home.device.daemon.is_on_the_network(network(2));
    let record = home.record_of(0).await;
    home.holds(true).await;
    was.is_dialled_and_given_up().await;
    assert_eq!(home.asks_made().await, [], "an ask was made on a network that is not the host's");
    assert_eq!(home.record_of(0).await, record);

    home.device.daemon.is_on_the_network(network(1));
    home.reaches(0).await;
    assert_eq!(home.asks_made().await.len(), 1);
}

/// **With the host away the ask comes down and the record is as it was.** It is not made again
/// while the device stays where it is, and is once more when the device has been on another network
/// and is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_host_away_the_ask_comes_down_and_the_record_is_as_it_was() {
    let mut home = AtHome::with_hosts(1).await;
    home.holds(false).await;
    let record = home.record_of(0).await;
    let mut was = home.leaves(0).await;
    home.holds(true).await;
    let ask = home.an_ask().await;
    assert_eq!(home.room.heard(), [ask]);
    home.asks_end.notify_one();
    home.the_room_empties().await;
    was.is_dialled_and_given_up().await;
    assert_eq!(home.record_of(0).await, record);
    assert_eq!(home.asks_made().await, [], "the host was asked for again");

    home.device.daemon.is_on_the_network(network(2));
    was.is_dialled_and_given_up().await;
    home.device.daemon.is_on_the_network(network(1));
    home.an_ask().await;
    home.asks_end.notify_one();
}

/// **A person who is locked asks for nothing**: an ask that is up comes down as they lock, and none
/// is made while they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_person_asks_for_nothing() {
    let mut home = AtHome::with_hosts(1).await;
    home.holds(false).await;
    let record = home.record_of(0).await;
    let _was = home.leaves(0).await;
    home.holds(true).await;
    home.an_ask().await;
    home.client.lock_custody(USER).await.expect("alice locks");
    home.the_room_empties().await;
    home.holds(false).await;
    home.holds(true).await;
    assert_eq!(home.asks_made().await, [], "an ask was made for a person who is locked");
    assert_eq!(home.record_of(0).await, record);
}
