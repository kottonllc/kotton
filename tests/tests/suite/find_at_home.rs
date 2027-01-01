// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person at home gets their identity back at a window with their words and nothing typed of
//! where their host is, and a person who is not at home is asked for its line.
//!
//! Real daemons and real hosts in this process, which share one [`Room`] that stands in for the
//! link. Nothing here waits for a clock to say that something did not happen: an ask ends when its
//! case ends it, and what was announced is read up to a mark the case puts in the room.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kotton_device::users::recover::dial_holds::Dial;
use kotton_peer::home_network::HomeNetworkHere;
use kotton_peer::local_door::RouterKey;
use kotton_net::transport::quic::answered::answer_ask;
use kotton_net::transport::quic::introduced::IntroducedPeer;
use kotton_peer::local_network::{beacon_nonce, Beacon, Heard, LocalNetwork as _, Room};
use kotton_wire::PromptAnswer;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::common::window::Window;
use crate::common::TestEnv;
use crate::front_door::{ana_with_a_host, came_back, empty_words, host_line, people, then, typed, words, NEW_PASSPHRASE, NOBODYS};
use crate::vault::{a_vault_on, enrol_vault, spawn_device, RunningVault};

/// A moment a case waits for something that is on its way.
const SOON: Duration = Duration::from_secs(60);

/// Ana's words, her name on her hosts, and those hosts, all at home in `room`. The device she was
/// made on is gone.
struct Anas {
    words: String,
    ana: String,
    hosts: Vec<(RunningVault, Host)>,
    /// Which of them her name and her things were synced to first.
    first: usize,
}

/// What a host's line says of it.
struct Host {
    line: String,
    pubkey_hex: String,
    op_addr: SocketAddr,
}

impl Host {
    fn of(line: String) -> Self {
        let (key, op_addr) = kotton_wire::line::InstanceLine::vault(&line).expect("a host's line");
        Self { pubkey_hex: hex::encode(key), op_addr, line }
    }
}

async fn ana_with_hosts(room: &Room, n: u8) -> Anas {
    crate::common::init_crypto();
    let host = async |i: u8| {
        let on = "127.0.0.1/8".parse().unwrap();
        a_vault_on(kvaultd::shelf::local()).await.starts_at_home(&format!("host-{i}"), on, room).await
    };
    let device = spawn_device("the device she loses").await;
    let mut window = Window::open(&device.daemon).await;
    let first = host(1).await;
    let (words, ana, line) = ana_with_a_host(&device, &mut window, &first).await;
    let first_key = Host::of(line.clone()).pubkey_hex;
    let mut hosts = vec![(first, Host::of(line))];
    for i in 2..=n {
        let next = host(i).await;
        let mut client = kotton::KottonClient::connect_to((*device.ipc).clone()).await.expect("connect");
        client.unlock_with_pin(&ana, crate::common::TEST_PASSPHRASE).await.expect("her own terminal unlocks");
        let (mut client, identity) = enrol_vault(client, &next, &ana, &format!("host-{i}")).await;
        let (job, _) = client.sync_drives(&ana).await.expect("sync");
        client.sync_await(&ana, job, 60).await.expect("synced");
        hosts.push((next, Host::of(identity.line())));
    }
    // In the order the window is told them.
    hosts.sort_by_key(|(_, host)| host.op_addr);
    let first = hosts.iter().position(|(_, host)| host.pubkey_hex == first_key).unwrap();
    Anas { words, ana, hosts, first }
}

/// A computer that holds nobody, on a network, with the question of the words up at its window.
struct Computer {
    env: TestEnv,
    window: Window,
    room: Room,
    heard: Heard,
    /// What ends an ask.
    asks_end: Arc<Notify>,
    id: u64,
}

impl Computer {
    async fn in_the_room(room: &Room) -> Self {
        let here = HomeNetworkHere {
            router: Some(RouterKey::of_gateway_mac([2, 0, 0, 0, 0, 1])),
            on: Some("127.0.0.1/8".parse().unwrap()),
        };
        Self::that_cannot_show(room, Some(here), None).await
    }

    async fn that_cannot_show(room: &Room, here: Option<HomeNetworkHere>, unknown: Option<&'static str>) -> Self {
        let env = TestEnv::spawn().await;
        env.daemon.runtime().use_local_network(Arc::new(room.clone()));
        if let Some(here) = here {
            env.daemon.is_on_the_network(here);
        }
        let asks_end = Arc::new(Notify::new());
        env.daemon.asks_end_as(Arc::clone(&asks_end));
        let heard = room.hear("127.0.0.1/8".parse().unwrap());
        let mut window = Window::open_not_knowing(&env.daemon, unknown).await;
        let (id, _) = window.asked().await;
        let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
        Self { env, window, room: room.clone(), heard, asks_end, id }
    }

    /// Answer the question that is up, and read the next, which is `want`.
    async fn then(&mut self, answer: PromptAnswer, want: Value) {
        self.id = then(&mut self.window, self.id, answer, want).await;
    }

    /// Say that this is home, and read that the network is being asked.
    async fn is_home(&mut self) {
        self.then(PromptAnswer::AtHome, json!({ "Working": { "doing": "LookingForYourHost" } })).await;
    }

    /// The next question, which is `want`.
    async fn is_asked(&mut self, want: Value) {
        let (id, asked) = self.window.asked().await;
        assert_eq!(asked, want);
        self.id = id;
    }

    /// Wait until `n` hosts in all have answered an ask of this computer's and been dialled.
    async fn has_dialled(&self, n: usize) {
        let dialled = async {
            while self.dialled().len() < n {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(SOON, dialled).await.expect("the host answers");
    }

    /// The hosts this computer dialled for answering an ask, in order.
    fn dialled(&self) -> Vec<String> {
        self.env.daemon.runtime().recovery_dials.nodes_dialled("", Dial::Found)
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

    /// Every host this computer has a record of, and where. Her own devices, which are kept beside
    /// them and at no address, are not hosts.
    async fn records(&self) -> Vec<(String, Vec<SocketAddr>)> {
        let rows: Vec<(Vec<u8>, String)> = sqlx::query_as("SELECT public_key, addresses FROM paired_nodes WHERE addresses != '[]'")
            .fetch_all(self.env.daemon.machine_db().as_ref())
            .await
            .expect("the device's records");
        rows.into_iter().map(|(key, at)| (hex::encode(key), serde_json::from_str(&at).unwrap())).collect()
    }

    /// This computer keeps nothing of anybody: no record of a host, no person and nothing of one.
    async fn keeps_nothing(&self) {
        let db = self.env.daemon.machine_db();
        let rows = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM paired_nodes").fetch_one(db.as_ref()).await;
        assert_eq!(rows.expect("the device's records"), 0);
        assert_eq!(people(&self.env), []);
        let of_people = std::fs::read_dir(self.env.base_dir.join("users")).map_or(0, |listed| listed.count());
        assert_eq!(of_people, 0, "something of a person is kept");
    }

    /// Give the passphrase, and read that the person is back.
    async fn gets_back(&mut self) {
        self.then(typed(NEW_PASSPHRASE), json!({ "Working": { "doing": "AskingYourHost" } })).await;
        came_back(&mut self.window, "Ana", true, false).await;
    }
}

fn passphrase() -> Value {
    json!({ "NewPassphrase": { "why_asked": "GetItBack", "refused": null } })
}

fn host_where() -> Value {
    json!("HostWhere")
}

fn filled(words: &str) -> Value {
    json!({ "RecoverWords": { "words": words, "refused": null } })
}

/// **At home the words and a passphrase are enough.** The person says that this is home, and the
/// one host that keeps a copy their words open is the host: nobody asks for its line, and the one
/// record kept holds its key and where it answered from. One ask is made, and it is down by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn at_home_the_words_and_a_passphrase_are_enough() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 1).await;
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    assert_eq!(computer.asks_made().await, [], "an ask was made before the person said they are at home");
    computer.is_home().await;
    computer.has_dialled(1).await;
    computer.asks_end.notify_one();
    computer.is_asked(passphrase()).await;
    assert!(room.heard().is_empty(), "the ask is up still");
    computer.keeps_nothing().await;

    computer.gets_back().await;
    let host = &anas.hosts[0].1;
    assert_eq!(computer.records().await, [(host.pubkey_hex.clone(), vec![host.op_addr])]);
    assert_eq!(people(&computer.env).into_iter().map(|(id, _)| id).collect::<Vec<_>>(), [anas.ana]);
    assert_eq!(computer.asks_made().await.len(), 1);
    assert!(!computer.window.every_frame().iter().any(|frame| frame.contains("HostLine")), "the host's line was asked for");
}

/// **A found host is shown a key used once, and not the device's.** Asked for twice, it is shown
/// two keys. The device's own is shown first as the recovery dials the host whose copy opened, and
/// is the one the person is back under.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_found_host_is_shown_a_key_used_once_and_not_the_devices() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 1).await;
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    for n in [1, 2] {
        computer.is_home().await;
        computer.has_dialled(n).await;
        computer.asks_end.notify_one();
        computer.is_asked(passphrase()).await;
        if n == 1 {
            computer.then(PromptAnswer::Back, host_where()).await;
        }
    }
    computer.gets_back().await;
    let runtime = computer.env.daemon.runtime();
    let once = runtime.recovery_dials.keys_shown(Dial::Found);
    assert_eq!(once.len(), 2);
    assert_ne!(once[0], once[1]);
    let [devices] = runtime.recovery_dials.keys_shown(Dial::Fetch)[..] else { panic!("the recovery dialled more than once") };
    assert!(!once.contains(&devices));
    computer.env.client.unlock_with_pin(&anas.ana, NEW_PASSPHRASE).await.expect("her own terminal unlocks");
    assert_eq!(runtime.device_public_key(&anas.ana).expect("she is in").as_bytes(), &devices);
}

/// **Somewhere else puts nothing in the room and asks for the address**, and with the line given
/// the person is back. Once it is given, *back* never asks where they are, and no ask is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn somewhere_else_puts_nothing_in_the_room_and_asks_for_the_address() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 1).await;
    let mut computer = Computer::in_the_room(&room).await;
    let line = || PromptAnswer::Line(anas.hosts[0].1.line.clone());
    computer.then(words(&anas.words), host_where()).await;
    computer.then(PromptAnswer::Elsewhere, host_line(Value::Null, Value::Null)).await;
    computer.then(PromptAnswer::Line("no line".into()), host_line(json!("NotWhole"), Value::Null)).await;
    computer.then(line(), passphrase()).await;
    computer.then(PromptAnswer::Back, host_line(Value::Null, Value::Null)).await;
    computer.then(PromptAnswer::Back, filled(&anas.words)).await;
    computer.then(words(&anas.words), host_line(Value::Null, Value::Null)).await;
    computer.then(line(), passphrase()).await;
    computer.gets_back().await;
    assert_eq!(computer.asks_made().await, []);
    assert!(computer.dialled().is_empty());
}

/// **With no host answering the address is asked for and says why, and a line given then recovers
/// as before.** Nothing was kept of the ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn with_no_host_answering_the_address_is_asked_for_and_a_line_recovers_as_before() {
    let anas = ana_with_hosts(&Room::new(), 1).await;
    let room = Room::new();
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    computer.is_home().await;
    computer.heard.next().await.expect("the room is there");
    computer.asks_end.notify_one();
    computer.is_asked(host_line(Value::Null, json!("NothingAnswered"))).await;
    assert!(room.heard().is_empty());
    computer.keeps_nothing().await;
    computer.then(PromptAnswer::Line(anas.hosts[0].1.line.clone()), passphrase()).await;
    computer.gets_back().await;
    assert_eq!(computer.asks_made().await, [], "a second ask was made");
}

/// **Two hosts that keep a copy are asked about, neither is kept before the answer, and the one
/// picked is the one kept.** A number that is no host's asks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn two_hosts_are_asked_about_and_the_one_picked_is_the_one_kept() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 2).await;
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    computer.is_home().await;
    computer.has_dialled(2).await;
    computer.asks_end.notify_one();
    let at = |i: usize| anas.hosts[i].1.op_addr.to_string();
    let which = json!({ "WhichHost": { "hosts": [
        { "number": 1, "address": at(0), "newest": false },
        { "number": 2, "address": at(1), "newest": false },
    ] } });
    computer.is_asked(which.clone()).await;
    computer.keeps_nothing().await;
    for none in [0, 3] {
        computer.then(PromptAnswer::Host(none), which.clone()).await;
    }
    let (picked, other) = (anas.first, 1 - anas.first);
    computer.then(PromptAnswer::Host(other as u32 + 1), passphrase()).await;
    computer.then(PromptAnswer::Back, which).await;
    computer.then(PromptAnswer::Host(picked as u32 + 1), passphrase()).await;
    computer.keeps_nothing().await;
    computer.gets_back().await;
    let records = computer.records().await;
    let picked = &anas.hosts[picked].1;
    assert_eq!(records, [(picked.pubkey_hex.clone(), vec![picked.op_addr])]);
    assert_eq!(people(&computer.env).len(), 1);
}

/// **Where an ask reached its bound, the person is asked which host even when one was found.** One
/// host keeps a copy the words open. Fifteen more answer and serve nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn where_an_ask_reached_its_bound_one_host_is_asked_about() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 1).await;
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    computer.is_home().await;
    let beacon = computer.heard.next().await.expect("the room is there");
    computer.has_dialled(1).await;
    let seed = kotton_crypto::try_mnemonic_to_seed32(&anas.words).unwrap();
    let authority = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0));
    let authority = authority.verifying_key().to_bytes();
    let hour = kotton_crypto::epoch_at(kotton_peer::rendezvous::unix_now());
    let token = kotton_crypto::FindKey::of_authority(&authority).answers(&beacon_nonce(&beacon).unwrap(), hour, beacon.addr);
    let ask = IntroducedPeer { addr: beacon.addr, token: token.expect("it is made from her words") };
    for n in 1..=15 {
        let own = ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
        answer_ask(&own, &authority, [127, 0, 0, 1].into(), ask, "127.0.0.1:9".parse().unwrap()).await.expect("it is read");
    }
    computer.has_dialled(16).await;
    computer.asks_end.notify_one();
    let host = &anas.hosts[0].1;
    let which = json!({ "WhichHost": { "hosts": [{ "number": 1, "address": host.op_addr.to_string(), "newest": true }] } });
    computer.is_asked(which.clone()).await;
    computer.keeps_nothing().await;
    computer.then(PromptAnswer::Host(1), passphrase()).await;
    computer.then(PromptAnswer::Back, which).await;
}

/// **A host that serves nothing the words open leaves nothing here.** It holds the log and keeps no
/// copy, so it answers the ask and serves the claim; the address is asked for, and no record of it
/// is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_host_that_serves_nothing_the_words_open_leaves_nothing_here() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 1).await;
    let copy = kotton_identity::provisioning::recovery_bundle_path(&anas.hosts[0].0.base_path, &anas.ana);
    std::fs::remove_file(copy).expect("the premise: the host kept a copy");
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    computer.is_home().await;
    computer.has_dialled(1).await;
    computer.asks_end.notify_one();
    computer.is_asked(host_line(Value::Null, json!("NothingAnswered"))).await;
    assert_eq!(computer.dialled(), [anas.hosts[0].1.op_addr.to_string()]);
    computer.keeps_nothing().await;
}

/// **A computer with no private address makes no ask and says so**, and a line given then was given
/// before any ask: where the person is is not asked again.
#[tokio::test]
#[serial_test::serial]
async fn a_machine_with_no_private_address_makes_no_ask_and_says_so() {
    let mut computer = Computer::that_cannot_show(&Room::new(), Some(HomeNetworkHere::default()), None).await;
    computer.then(words(NOBODYS), host_where()).await;
    computer.is_home().await;
    computer.is_asked(host_line(Value::Null, json!("CannotAsk"))).await;
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    let line = kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9", key).unwrap();
    computer.then(PromptAnswer::Line(line.to_text()), passphrase()).await;
    computer.then(PromptAnswer::Back, host_line(Value::Null, Value::Null)).await;
    computer.then(PromptAnswer::Back, filled(NOBODYS)).await;
    assert_eq!(computer.asks_made().await, []);
}

/// **Back from each question goes to the one before it**, and the words are not typed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn back_from_each_question_goes_to_the_one_before() {
    let room = Room::new();
    let anas = ana_with_hosts(&room, 2).await;
    let mut computer = Computer::in_the_room(&room).await;
    computer.then(words(&anas.words), host_where()).await;
    computer.then(PromptAnswer::Back, filled(&anas.words)).await;
    computer.then(words(&anas.words), host_where()).await;
    computer.then(PromptAnswer::Elsewhere, host_line(Value::Null, Value::Null)).await;
    computer.then(PromptAnswer::Back, host_where()).await;
    computer.is_home().await;
    computer.has_dialled(2).await;
    computer.asks_end.notify_one();
    let (id, asked) = computer.window.asked().await;
    assert!(asked.get("WhichHost").is_some(), "{asked}");
    computer.id = id;
    computer.then(PromptAnswer::Back, host_where()).await;
    computer.then(PromptAnswer::Back, filled(&anas.words)).await;
    computer.then(PromptAnswer::Back, json!({ "Welcome": { "refused": null } })).await;
    computer.keeps_nothing().await;
}

/// **A window that does not know the question is asked for the address, and the room is empty**;
/// and *back* goes to the words, not to what it cannot show.
#[tokio::test]
#[serial_test::serial]
async fn a_window_that_does_not_know_the_question_is_asked_for_the_address() {
    let here = HomeNetworkHere { router: None, on: Some("127.0.0.1/8".parse().unwrap()) };
    let mut computer = Computer::that_cannot_show(&Room::new(), Some(here), Some("HostWhere")).await;
    computer.then(words(NOBODYS), host_where()).await;
    computer.is_asked(host_line(Value::Null, Value::Null)).await;
    computer.then(PromptAnswer::Back, filled(NOBODYS)).await;
    computer.then(words(NOBODYS), host_line(Value::Null, Value::Null)).await;
    assert_eq!(computer.asks_made().await, []);
}
