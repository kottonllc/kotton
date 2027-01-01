// SPDX-License-Identifier: AGPL-3.0-or-later
//! A host kept on this computer, through a real daemon and the host's real program: that it is up
//! while Kotton is and gone when it is not, that there is one, and what the window is told of it.

use std::time::Duration;

use kotton_net::transport::{CircuitOffer, DialEnded};
use kotton_peer::home_network::HomeNetworkHere;
use kotton_peer::local_door::RouterKey;
use kotton_sys::net::TransportError;
use kotton_wire::ipc::{HostNetwork, SecretText, SidecarInfo};
use kotton_wire::line::InstanceLine;
use kotton_wire::{CompositorEvent, DriveCardAnswer, DriveKeeper, PairedNode, PromptAnswer, SurfaceHandle};
use serde_json::{json, Value};
use serial_test::serial;

use crate::common::bins::{self, Bin};
use crate::common::window::Window;
use crate::common::{TestEnv, TEST_PASSPHRASE};
use crate::guest_files::drive_card::{answers as answers_the_card, installed, opened, strikes};

const USER: &str = "alice";

/// Longer than a host takes to start, and than the supervisor waits to start one again.
const WITHIN: Duration = Duration::from_secs(60);

/// Long enough to say that the window was told nothing.
const A_WHILE: Duration = Duration::from_secs(2);

/// A daemon that holds alice, unlocked.
async fn alice() -> TestEnv {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("she is made");
    env
}

/// Set up her host, and answer its line.
async fn set_up(env: &mut TestEnv) -> String {
    let (line, made) = env.client.host_set_up(USER).await.expect("a host is set up");
    assert!(made);
    line
}

/// The process that runs her host's state, found with nobody asked.
fn process(env: &TestEnv) -> Option<u32> {
    let state = format!("KOTTON_BASE_DIR={}", env.base_dir.join("users").join(USER).join("host").display());
    let pids = std::fs::read_dir("/proc").expect("the processes").filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok());
    pids.into_iter().find(|pid: &u32| {
        let told = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
        *pid != std::process::id() && told.split(|byte| *byte == 0).any(|variable| variable == state.as_bytes())
    })
}

/// Wait for her host to answer under the key of `line`, at the port it is bound to, and say which
/// process it is. A device it does not know is told so by the key it dialled, and by no other.
async fn answers(env: &TestEnv, line: &str) -> u32 {
    let (key, stranger) = (InstanceLine::parse(line).expect("a line").key, ed25519_dalek::SigningKey::from_bytes(&[73; 32]));
    let answered = tokio::time::timeout(WITHIN, async {
        loop {
            if let Some((pid, port)) = process(env).and_then(|pid| Some((pid, port_of(&bound(pid))?))) {
                let at = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                let said = kotton_net::transport::quic::connection::dial(at, &stranger, &key, &CircuitOffer::default(), None, WITHIN).await;
                if matches!(said, Err(DialEnded::Answered(TransportError::NotAdmitted))) {
                    return pid;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    answered.await.expect("the host answers under its key")
}

/// The host's row in the readout, once it runs.
async fn running(env: &mut TestEnv) -> SidecarInfo {
    tokio::time::timeout(WITHIN, async {
        loop {
            let rows = env.client.daemon_sidecars().await.expect("the readout");
            match rows.into_iter().find(|row| row.name == "host" && row.running) {
                Some(row) => return row,
                None => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .expect("the host runs")
}

fn is_a_process(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// The inode of every socket of `pid`'s, or none where it has gone.
fn sockets(pid: u32) -> Vec<String> {
    let Ok(descriptors) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return Vec::new() };
    descriptors
        .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']').map(str::to_owned))
        .collect()
}

/// Where a host at home hears what is announced on its link, as the kernel writes it: 224.0.0.251,
/// port 5353. It is called at nothing but its own address.
const HEARS: &str = "FB0000E0:14E9";

/// The port of the one address in `bound` that is the host's own, once there is one.
fn port_of(bound: &[String]) -> Option<u16> {
    u16::from_str_radix(bound.iter().find(|at| *at != HEARS)?.split_once(':')?.1, 16).ok()
}

/// Every name on this computer that a socket of `pid`'s is at: a Unix socket's path.
fn doors(pid: u32) -> Vec<String> {
    let its = sockets(pid);
    let table = std::fs::read_to_string("/proc/net/unix").expect("the sockets of this computer");
    let rows = table.lines().skip(1).map(|row| row.split_whitespace().collect::<Vec<_>>());
    rows.filter(|columns| columns.len() > 7 && its.iter().any(|inode| inode == columns[6])).map(|columns| columns[7].to_owned()).collect()
}

/// The address of every socket of `pid`'s that is bound to one, as the kernel writes it.
fn bound(pid: u32) -> Vec<String> {
    let its = sockets(pid);
    let mut bound = Vec::new();
    for table in ["udp", "udp6", "tcp", "tcp6"] {
        for row in std::fs::read_to_string(format!("/proc/net/{table}")).unwrap_or_default().lines().skip(1) {
            let columns: Vec<&str> = row.split_whitespace().collect();
            if its.iter().any(|inode| inode == columns[9]) {
                bound.push(columns[1].to_owned());
            }
        }
    }
    bound
}

/// **A host that was set up is up after the daemon starts**, with nobody unlocked, under the key
/// its line names. It listens at 127.0.0.1 and nowhere else.
#[tokio::test]
#[serial]
async fn a_host_that_was_set_up_is_up_after_the_daemon_starts() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    answers(&env, &line).await;

    env.restarts().await;
    answers(&env, &line).await;
    env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks, to read the readout");
    let pid = running(&mut env).await.pid.expect("it is a process");
    let bound = bound(pid);
    assert!(!bound.is_empty() && bound.iter().all(|at| at.starts_with("0100007F:")), "{bound:?}");
}

/// **No host outlives the daemon**: once it has stopped, what was the host is no process, and no other
/// runs its state.
#[tokio::test]
#[serial]
async fn the_host_is_gone_once_the_daemon_stops() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    answers(&env, &line).await;
    let pid = running(&mut env).await.pid.expect("it is a process");
    assert!(is_a_process(pid));

    env.daemon.shutdown().await;
    assert!(!is_a_process(pid));
    assert_eq!(process(&env), None);
}

/// **No door of the host is on this computer**: nothing of its process has a name another program
/// could open. Its daemon, read the same way, has one.
#[tokio::test]
#[serial]
async fn no_door_of_the_host_is_on_this_computer() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    let pid = answers(&env, &line).await;
    assert_eq!(doors(pid), Vec::<String>::new());
    assert_ne!(doors(std::process::id()), Vec::<String>::new(), "the daemon's own door was not seen");
}

/// **The host's channel cannot be opened by a path**: its standard input and output are one end of
/// a socket pair, and the path a process has for each of its descriptors opens neither.
#[tokio::test]
#[serial]
async fn the_hosts_channel_cannot_be_opened_by_path() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    let pid = answers(&env, &line).await;
    for descriptor in [0, 1] {
        let path = format!("/proc/{pid}/fd/{descriptor}");
        let is = std::fs::read_link(&path).expect("it has the descriptor");
        assert!(is.to_string_lossy().starts_with("socket:["), "{path} is {}", is.display());
        for (reads, writes) in [(true, false), (false, true), (true, true)] {
            let opened = std::fs::OpenOptions::new().read(reads).write(writes).open(&path);
            // No such device or address: what the kernel says of a socket.
            assert_eq!(opened.err().and_then(|e| e.raw_os_error()), Some(6), "{path} read {reads} write {writes}");
        }
    }
}

/// **On another network the host's process is gone and its port is free, and back on the home
/// network it answers again under the same key**, at that network's address and no other. Beside
/// it the host hears what is announced on that link, and nothing else. The network is handed in,
/// and its address is one that every machine has. Nothing here asks for a look: the daemon's own
/// timer finds each change.
#[tokio::test]
#[serial]
async fn on_another_network_the_host_is_gone_and_back_home_it_answers_again() {
    let network = |last| HomeNetworkHere {
        router: Some(RouterKey::of_gateway_mac([2, 0, 0, 0, 0, last])),
        on: Some("127.0.0.1/8".parse().unwrap()),
    };
    let (home, elsewhere) = (network(1), network(2));
    let mut env = alice().await;
    env.daemon.is_on_the_network(home);
    let made = set_up(&mut env).await;
    assert_eq!(process(&env), None, "no network was said to be home");
    assert_eq!(env.client.host_home(USER, None).await.unwrap(), (made.clone(), HostNetwork::NotSaid));

    let (line, said) = env.client.host_home(USER, Some(true)).await.expect("this is home");
    assert_eq!(said, HostNetwork::Home);
    answers(&env, &line).await;
    let named = |line: &str| InstanceLine::parse(line).expect("a line");
    assert_eq!(named(&line).key, named(&made).key);
    let at: std::net::SocketAddr = named(&line).hint().parse().expect("its line names its address");
    assert_eq!(at.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
    let pid = running(&mut env).await.pid.expect("it is a process");
    let mut bound_at = bound(pid);
    bound_at.sort();
    assert_eq!(bound_at, [format!("0100007F:{:04X}", at.port()), HEARS.to_owned()]);

    env.daemon.is_on_the_network(elsewhere);
    let gone = tokio::time::timeout(WITHIN, async {
        while is_a_process(pid) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    gone.await.expect("the timer ends it");
    assert_eq!(process(&env), None);
    drop(std::net::UdpSocket::bind(("0.0.0.0", at.port())).expect("its port is free at every address"));
    assert_eq!(env.client.host_home(USER, None).await.unwrap(), (line.clone(), HostNetwork::Elsewhere));

    env.daemon.is_on_the_network(home);
    answers(&env, &line).await;
}

/// **A host that ends by itself is started again**, and the readout says why it ended.
#[tokio::test]
#[serial]
async fn a_host_that_dies_is_started_again() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    answers(&env, &line).await;
    let first = running(&mut env).await;
    let pid = first.pid.expect("it is a process");
    assert_eq!((first.restart_count, first.failed), (0, None));

    assert!(std::process::Command::new("kill").args(["-9", &pid.to_string()]).status().unwrap().success());
    let again = tokio::time::timeout(WITHIN, async {
        loop {
            let row = running(&mut env).await;
            if row.pid != Some(pid) {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let again = again.await.expect("it is started again");
    assert_eq!((again.restart_count, again.failed.as_deref()), (1, Some("was killed by a signal")));
    answers(&env, &line).await;
}

/// **A second setup makes no second host**, and says the line of the one there is.
#[tokio::test]
#[serial]
async fn a_second_setup_makes_no_second_host() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    let pid = running(&mut env).await.pid;
    assert_eq!(env.client.host_set_up(USER).await.expect("said again"), (line.clone(), false));
    assert_eq!(running(&mut env).await.pid, pid);
    let waiting = env.client.operator_mints(USER).await.expect("the keys that wait");
    let names: Vec<_> = waiting.iter().map(|waits| waits.name.as_str()).collect();
    assert_eq!(names, ["this-computer"]);
    let rows = env.client.daemon_sidecars().await.expect("the readout");
    assert_eq!(rows.iter().filter(|row| row.name.starts_with("host")).count(), 1);
    answers(&env, &line).await;
}

/// **A Kotton started for this computer alone reads no network**: its host stays as it was set up,
/// and a yes marks nothing. Its line names this computer, where it listens.
#[tokio::test]
#[serial]
async fn a_same_machine_run_reads_no_network_and_keeps_the_host_up() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    let (_, at) = InstanceLine::vault(&line).expect("a line a device can reach it by");
    assert_eq!(at.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
    let pid = running(&mut env).await.pid;
    assert_eq!(env.client.host_home(USER, Some(true)).await.unwrap(), (line.clone(), HostNetwork::SameMachine));
    assert_eq!(running(&mut env).await.pid, pid);
    answers(&env, &line).await;
}

/// **The host's real program refuses to make a host again, and a setup that stopped just after it
/// was made is finished by the next**: the same host, for the same key.
#[tokio::test]
#[serial]
async fn a_setup_that_stopped_after_the_host_was_made_is_finished_by_the_next() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    env.daemon.shutdown().await;
    let db = kotton_record::open_sqlite(&env.base_dir.join("system").join("device.db")).await.expect("the device's rows");
    let undone = "UPDATE device_config SET value = json_replace(value, '$[0].line', NULL) WHERE key = 'home-hosts'";
    assert_eq!(sqlx::query(undone).execute(&db).await.expect("the setup is undone").rows_affected(), 1);
    db.close().await;

    env.restarts().await;
    env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks");
    let again = set_up(&mut env).await;
    assert_eq!(again, line);
    answers(&env, &line).await;
}

/// **The window is told that closing asks where a host is kept, nothing where none is**: at once
/// when one is set up, and each window that attaches after.
#[tokio::test]
#[serial]
async fn the_window_is_told_closing_asks_with_a_host_and_not_without() {
    let mut env = alice().await;
    let mut window = Window::open(&env.daemon).await;
    assert!(window.next_within("ClosingAsks", A_WHILE).await.is_none(), "there is no host");
    set_up(&mut env).await;
    assert_eq!(window.next("ClosingAsks").await, json!({ "why": "KeepsAHost" }));

    drop(window);
    env.restarts().await;
    let mut window = Window::open(&env.daemon).await;
    assert_eq!(window.next("ClosingAsks").await, json!({ "why": "KeepsAHost" }));
}

/// **A window that cannot read the question goes on, and still closes Kotton**, and the host stops.
#[tokio::test]
#[serial]
async fn a_window_that_cannot_read_the_question_still_closes_kotton() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    answers(&env, &line).await;
    let pid = running(&mut env).await.pid.expect("it is a process");
    let mut window = Window::open_not_knowing(&env.daemon, Some("ClosingAsks")).await;
    window.next("ClosingAsks").await;

    window.say(CompositorEvent::QuitRequested).await;
    let gone = tokio::time::timeout(WITHIN, async {
        while is_a_process(pid) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    gone.await.expect("the host stops with Kotton");
    assert_eq!(process(&env), None);
}

/// **A person who leaves this computer takes their host with them**: its process, its state and the
/// reason to ask.
#[tokio::test]
#[serial]
async fn a_person_who_leaves_takes_their_host_with_them() {
    let mut env = alice().await;
    let line = set_up(&mut env).await;
    answers(&env, &line).await;
    let pid = running(&mut env).await.pid.expect("it is a process");
    let mut window = Window::open(&env.daemon).await;
    assert_eq!(window.next("ClosingAsks").await, json!({ "why": "KeepsAHost" }));

    env.client.logout_user(USER).await.expect("she leaves");
    assert!(!is_a_process(pid));
    assert!(!env.base_dir.join("users").join(USER).exists());
    assert_eq!(window.next("ClosingAsks").await, json!({ "why": null }));
}

/// Alice at her window, with an app open that asks for the New drive card when a key is struck.
struct AtHerWindow {
    env: TestEnv,
    window: Window,
    app: SurfaceHandle,
    /// Every question she has been asked, in order.
    asked: Vec<Value>,
}

/// The one keeper that is this computer's host, and the one that is this device alone.
const EITHER: [&str; 2] = ["ThisComputer", "OnlyThisComputer"];

impl AtHerWindow {
    async fn sits_down() -> Self {
        let mut env = TestEnv::spawn_with_real_runner().await;
        env.client.create_user(USER, TEST_PASSPHRASE).await.expect("she is made");
        let mut window = Window::open(&env.daemon).await;
        let app = installed(&mut env, "sh.kotton.test-maker", true).await;
        let (app, _) = opened(&mut env, &mut window, &app, &[("new-drive", "")]).await;
        Self { env, window, app, asked: Vec::new() }
    }

    /// Ask for the New drive card: its id, and who it lists.
    async fn new_drive(&mut self) -> (Value, Value) {
        strikes(&self.window, self.app, "Enter").await;
        let mut raised = self.window.next("DriveCardRaise").await;
        (raised["id"].take(), raised["card"]["New"]["keepers"].take())
    }

    /// Choose this computer for a new drive called `name`; the card is taken down.
    async fn presses(&mut self, name: &str) {
        let (id, keepers) = self.new_drive().await;
        assert_eq!(keepers, json!(EITHER));
        let named = DriveCardAnswer::NamedFor { name: SecretText::new(name), keeper: DriveKeeper::ThisComputer };
        answers_the_card(&self.window, &id, named).await;
        assert_eq!(self.window.next("DriveCardWithdraw").await["id"], id);
    }

    /// The next question she is asked that is not only word of what is being done.
    async fn is_asked(&mut self) -> (u64, Value) {
        loop {
            let (id, asked) = self.window.asked().await;
            self.asked.push(asked.clone());
            if asked.get("Working").is_none() {
                return (id, asked);
            }
        }
    }

    /// She is asked `question`, and says `answer`.
    async fn says(&mut self, question: Value, answer: PromptAnswer) {
        let (id, asked) = self.is_asked().await;
        assert_eq!(asked, question);
        self.window.answer(id, answer).await;
    }

    /// Her host is ready: what its line is, once she has seen it.
    async fn is_ready(&mut self) -> String {
        let (id, asked) = self.is_asked().await;
        let line = asked["HostReady"]["line"].as_str().unwrap_or_else(|| panic!("her host is not ready: {asked}")).to_owned();
        self.window.answer(id, PromptAnswer::Seen).await;
        line
    }

    async fn nodes(&mut self) -> Vec<PairedNode> {
        self.env.client.list_nodes(USER).await.expect("her nodes").rows
    }

    /// Her drives at a host, by its name.
    async fn drives_at_a_host(&mut self) -> Vec<String> {
        let drives = self.env.client.drive_list_beside(USER).await.expect("her drives").rows;
        let at_a_host = drives.into_iter().filter(|drive| !matches!(drive.kept_by, kotton_wire::ipc::DriveKeeper::ThisDevice));
        at_a_host.map(|drive| drive.name).collect()
    }

    async fn has_nothing_of_a_host(&mut self) {
        assert!(self.nodes().await.is_empty());
        assert_eq!(self.drives_at_a_host().await, Vec::<String>::new());
    }

    /// A storage of hers that answers nobody: no first drive is made while it is on the record.
    async fn a_storage_that_does_not_answer(&self) {
        use kotton_peer::daemon::{db, drives};
        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[41; 32]));
        let machine = self.env.daemon.machine_db();
        db::insert_paired_node(&machine, "attic", USER, &key, "[]", 0, Some("blind-storage")).await.expect("a storage");
        drives::record(&machine, USER, key.as_bytes()).await.expect("it keeps drives");
    }

    /// The device's own rows.
    async fn device_db(&self) -> sqlx::SqlitePool {
        kotton_record::open_sqlite(&self.env.base_dir.join("system").join("device.db")).await.expect("the device's rows")
    }
}

fn stopped(why: &str) -> Value {
    json!({ "HostStopped": { "why": why } })
}

fn at_home(last: u8) -> HomeNetworkHere {
    HomeNetworkHere { router: Some(RouterKey::of_gateway_mac([2, 0, 0, 0, 0, last])), on: Some("127.0.0.1/8".parse().unwrap()) }
}

/// **A person at a window makes a drive that their host on this computer keeps**: with this computer
/// chosen and a name typed the host runs, it is their one node, under the key of its line and with
/// no relay, and it keeps the drive. An app is told the drive by that name, as kept by this computer,
/// one copy. No relay is among what the daemon runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_person_at_a_window_makes_a_shared_drive_and_the_host_keeps_it() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.presses("  Family   things ").await;
    let line = alice.is_ready().await;
    answers(&alice.env, &line).await;
    assert_eq!(alice.env.client.host_set_up(USER).await.expect("it is kept"), (line.clone(), false));

    let nodes = alice.nodes().await;
    let [node] = nodes.as_slice() else { panic!("not one node: {nodes:?}") };
    assert_eq!((node.public_key, node.relay_url.as_deref()), (InstanceLine::parse(&line).unwrap().key, None));
    assert_eq!(alice.drives_at_a_host().await, ["personal"]);

    let looker = installed(&mut alice.env, "sh.kotton.test-looker", true).await;
    let (_, report) = opened(&mut alice.env, &mut alice.window, &looker, &[]).await;
    let here = kotton_device::config::ops::resolve_device_name(&alice.device_db().await).await;
    let told = report["drives"].as_array().expect("its drives").iter().find(|drive| drive["name"] == "Family things");
    assert_eq!(told, Some(&json!({ "name": "Family things", "kept-by": "own-computer", "keeper": here, "copies": 1 })), "{report}");

    let rows = alice.env.client.daemon_sidecars().await.expect("the readout");
    assert!(rows.iter().any(|row| row.name == "host" && row.running));
    assert!(!rows.iter().any(|row| row.name.contains("relay")), "{rows:?}");
}

/// **No code is typed and no digits are shown**: all the window is asked in the whole of it is that
/// the host is being set up, and then that it is ready. The app is gone meanwhile, and the setup goes
/// on: it is the person's and not the app's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn no_code_is_typed_and_no_digits_are_shown() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.presses("Family").await;
    alice.window.say(CompositorEvent::SurfaceClosed { handle: alice.app }).await;
    let line = alice.is_ready().await;
    let working = json!({ "Working": { "doing": "SettingUpYourHost" } });
    let ready = json!({ "HostReady": { "line": line } });
    assert_eq!(alice.asked, [working, ready]);
    assert_eq!(alice.nodes().await.len(), 1);
    assert!(alice.window.asks_nothing(A_WHILE).await);
}

/// **A host under another key than the one set up is refused**: it is ended, and no node, no drive
/// and no change to the record follow. It is a real host, made for the same person's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_host_under_another_key_is_refused_and_nothing_is_recorded() {
    let mut alice = AtHerWindow::sits_down().await;
    let line = set_up(&mut alice.env).await;
    let operator = alice.env.client.operator_mints(USER).await.expect("the keys that wait").remove(0).key;
    alice.env.daemon.shutdown().await;
    let state = alice.env.base_dir.join("users").join(USER).join("host");
    std::fs::remove_dir_all(&state).expect("its state goes");
    let made = std::process::Command::new(bins::require(Bin::Kvaultd))
        .env("KOTTON_BASE_DIR", &state)
        .env("KOTTON_PAIR_LOCAL_ONLY", "1")
        .args(["create", "--state-dir", state.to_str().unwrap(), "--operator", &operator])
        .output()
        .expect("another is made");
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));

    alice.env.restarts().await;
    alice.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks");
    alice.window = Window::open(&alice.env.daemon).await;
    let (app, _) = opened(&mut alice.env, &mut alice.window, "sh.kotton.test-maker", &[("new-drive", "")]).await;
    alice.app = app;
    alice.presses("Family").await;
    alice.says(stopped("NotYourHost"), PromptAnswer::Seen).await;
    alice.has_nothing_of_a_host().await;
    let gone = tokio::time::timeout(WITHIN, async {
        while process(&alice.env).is_some() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    gone.await.expect("it is ended");
    let kept = kotton_device::config::db::get_key(&alice.device_db().await, "home-hosts").await.unwrap().expect("the record");
    assert_eq!(serde_json::from_str::<Value>(&kept).unwrap()[0]["line"], json!(line));
}

/// **The network is asked about where it was not said, and not again after a yes.** A no makes no
/// drive and admits nothing, and is asked again at the next press.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_network_is_asked_about_once_and_a_no_makes_no_drive() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.env.daemon.is_on_the_network(at_home(1));
    alice.presses("Family").await;
    alice.says(json!("HomeNetwork"), PromptAnswer::No).await;
    alice.says(stopped("NotHome"), PromptAnswer::Seen).await;
    alice.has_nothing_of_a_host().await;
    assert_eq!(process(&alice.env), None);

    // The drive is not made this time, so that there is another press after the yes.
    alice.a_storage_that_does_not_answer().await;
    alice.presses("Family").await;
    alice.says(json!("HomeNetwork"), PromptAnswer::Yes).await;
    alice.says(stopped("NotReached"), PromptAnswer::Seen).await;
    alice.env.client.node_revoke(USER, "attic").await.expect("it goes");
    alice.presses("Family").await;
    let line = alice.is_ready().await;
    answers(&alice.env, &line).await;
    assert_eq!(alice.asked.iter().filter(|asked| **asked == json!("HomeNetwork")).count(), 2);
}

/// **Away from home the host is down and nothing is admitted, and the same press at home finishes.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn away_from_home_nothing_is_admitted_and_the_same_press_at_home_finishes() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.env.daemon.is_on_the_network(at_home(1));
    set_up(&mut alice.env).await;
    alice.env.client.host_home(USER, Some(true)).await.expect("this is home");
    alice.env.daemon.is_on_the_network(at_home(2));
    alice.presses("Family").await;
    alice.says(stopped("NotHome"), PromptAnswer::Seen).await;
    alice.has_nothing_of_a_host().await;
    assert_eq!(process(&alice.env), None);

    alice.env.daemon.is_on_the_network(at_home(1));
    alice.presses("Family").await;
    let line = alice.is_ready().await;
    answers(&alice.env, &line).await;
    assert_eq!(alice.drives_at_a_host().await, ["personal"]);
}

/// **This computer's own record of its host says where the host listens**: given another address on
/// its home network, the host is started there and is recorded there, at the port it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_record_of_a_host_kept_here_follows_where_it_listens() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.env.daemon.is_on_the_network(at_home(1));
    set_up(&mut alice.env).await;
    alice.env.client.host_home(USER, Some(true)).await.expect("this is home");
    alice.presses("Family").await;
    alice.is_ready().await;
    let was = alice.nodes().await[0].addresses.clone();
    assert_eq!(was[0].ip(), std::net::IpAddr::from([127, 0, 0, 1]));

    alice.env.daemon.is_on_the_network(HomeNetworkHere { on: Some("127.0.0.2/8".parse().unwrap()), ..at_home(1) });
    let now = [std::net::SocketAddr::from(([127, 0, 0, 2], was[0].port()))];
    let recorded = tokio::time::timeout(WITHIN, async {
        while alice.nodes().await[0].addresses != now {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    recorded.await.expect("the record follows the host");
}

/// **A setup that stopped after the host was admitted is finished by the next press**, with no second
/// ceremony: the node is the row it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_setup_stopped_after_the_host_was_admitted_is_finished_by_the_next_press() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.a_storage_that_does_not_answer().await;
    alice.presses("Family").await;
    let (id, asked) = alice.is_asked().await;
    assert_eq!(asked, stopped("NotReached"));
    assert_eq!(alice.drives_at_a_host().await, Vec::<String>::new());
    alice.env.client.node_revoke(USER, "attic").await.expect("it goes");
    let nodes = alice.nodes().await;
    assert_eq!(nodes.len(), 1, "the host was admitted: {nodes:?}");
    // A row a second ceremony wrote would say another second.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    alice.window.answer(id, PromptAnswer::Again).await;
    alice.is_ready().await;
    assert_eq!(format!("{:?}", alice.nodes().await), format!("{nodes:?}"));
    assert_eq!(alice.drives_at_a_host().await, ["personal"]);
}

/// **The sync helper starts when the host is admitted**, with no restart of Kotton: none is there
/// before the press, and its real program runs after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_sync_helper_starts_when_the_host_is_admitted() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.env.daemon.keep_level_with(bins::require(Bin::Ksyncd).to_path_buf());
    let helper = |rows: Vec<SidecarInfo>| rows.into_iter().find(|row| row.name == "ksyncd");
    assert!(helper(alice.env.client.daemon_sidecars().await.expect("the readout")).is_none());
    alice.presses("Family").await;
    alice.is_ready().await;
    let pid = tokio::time::timeout(WITHIN, async {
        loop {
            let row = helper(alice.env.client.daemon_sidecars().await.expect("the readout"));
            if let Some(pid) = row.filter(|row| row.running).and_then(|row| row.pid) {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let pid = pid.await.expect("it runs");
    tokio::time::sleep(A_WHILE).await;
    let row = helper(alice.env.client.daemon_sidecars().await.expect("the readout")).expect("its row");
    assert_eq!((row.pid, row.running, row.restart_count), (Some(pid), true, 0), "it did not stay up: {:?}", row.failed);
    assert!(is_a_process(pid));
}

/// **Once the host keeps its drive this computer is not listed**: it keeps one for now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn once_the_host_keeps_its_drive_this_computer_is_not_listed() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.presses("Family").await;
    alice.is_ready().await;
    let (id, keepers) = alice.new_drive().await;
    assert_eq!(keepers, json!(["OnlyThisComputer"]));
    answers_the_card(&alice.window, &id, DriveCardAnswer::Closed).await;
}

/// **The computer whose host keeps a drive holds all of it, and cannot eject it**: its card offers no
/// Eject, and an Eject answered all the same changes nothing. Neither does closing the card.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_computer_whose_host_keeps_a_drive_cannot_eject_it() {
    let mut alice = AtHerWindow::sits_down().await;
    alice.presses("Family").await;
    alice.is_ready().await;
    let here = kotton_device::config::ops::resolve_device_name(&alice.device_db().await).await;
    let settings = installed(&mut alice.env, "sh.kotton.test-settings", true).await;
    let (settings, before) = opened(&mut alice.env, &mut alice.window, &settings, &[("in", "Family"), ("settings", "")]).await;
    assert!(before["drives"].as_array().unwrap().iter().any(|drive| drive["name"] == "Family"), "{before}");
    for answer in [DriveCardAnswer::Closed, DriveCardAnswer::Eject, DriveCardAnswer::Closed] {
        strikes(&alice.window, settings, "Enter").await;
        let raised = alice.window.next("DriveCardRaise").await;
        let shared = &raised["card"]["Shared"];
        let said = [&shared["name"], &shared["kept_by"], &shared["on_now"], &shared["holds"], &shared["copies"], &shared["can_eject"]];
        assert_eq!(said, [&json!("Family"), &json!(here), &json!(true), &json!("All"), &json!(1), &json!(false)], "{raised}");
        answers_the_card(&alice.window, &raised["id"], answer).await;
    }
    let looker = installed(&mut alice.env, "sh.kotton.test-looker", true).await;
    let (_, after) = opened(&mut alice.env, &mut alice.window, &looker, &[]).await;
    assert_eq!(after["drives"], before["drives"]);
}

/// **A window that knows no keepers makes a drive on this computer as before**: it answers with a
/// name alone, and no host is set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_window_that_knows_no_keepers_makes_a_drive_on_this_computer_as_before() {
    let mut alice = AtHerWindow::sits_down().await;
    let (id, _) = alice.new_drive().await;
    answers_the_card(&alice.window, &id, DriveCardAnswer::Named(SecretText::new("Family"))).await;
    assert_eq!(alice.window.next("DriveCardWithdraw").await["id"], id);
    let own = alice.env.users.get(USER).expect("she is in").own_drives().expect("her drives are open");
    assert!(own.iter().any(|drive| drive.name == "Family"));
    assert_eq!(process(&alice.env), None);
    alice.has_nothing_of_a_host().await;
    assert!(alice.window.asks_nothing(A_WHILE).await);
}
