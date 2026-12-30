// SPDX-License-Identifier: AGPL-3.0-or-later
//! A host kept on this computer, through a real daemon and the host's real program: that it is up
//! while Kotton is and gone when it is not, that there is one, and what the window is told of it.

use std::time::Duration;

use kotton_ipc::{IpcClient, OsConnection, PeerUsers};
use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::ipc::{SidecarInfo, UserResponse, VaultRequest};
use kotton_wire::line::InstanceLine;
use kotton_wire::CompositorEvent;
use serde_json::json;
use serial_test::serial;

use crate::common::window::Window;
use crate::common::{TestEnv, TEST_PASSPHRASE};

const USER: &str = "alice";

/// Longer than a host takes to start, and than the supervisor waits to start one again.
const WITHIN: Duration = Duration::from_secs(60);

/// Long enough to say that the window was told nothing.
const A_WHILE: Duration = Duration::from_secs(2);

/// Where a host's door is, whose directory goes with the test where the product had to put it
/// outside the test's own.
struct Door(IpcEndpoint);

#[cfg(unix)]
impl Drop for Door {
    fn drop(&mut self) {
        let IpcEndpoint::UnixSocket(path) = &self.0;
        if let Some(dir) = kotton_common::paths::daemon_socket_fallback_dir(path) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// A daemon that holds alice, unlocked.
async fn alice() -> TestEnv {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("she is made");
    env
}

/// Set up her host, and answer its line and its door.
async fn set_up(env: &mut TestEnv) -> (String, Door) {
    let (line, made) = env.client.host_set_up(USER).await.expect("a host is set up");
    assert!(made);
    (line, Door(env.daemon.home_host_door(USER).await.expect("she keeps one")))
}

/// The key the host answers its door under, or none where nothing answers there.
async fn key_at(door: &Door) -> Option<String> {
    let connection = OsConnection::connect_holding(&door.0, PeerUsers::OwnUser).await.ok()?;
    let mut client = IpcClient::<VaultRequest, UserResponse>::from_connection(connection);
    match client.send(&VaultRequest::GetNodeIdentity).await.ok()? {
        UserResponse::NodeIdentity { signing_pubkey_hex, .. } => Some(signing_pubkey_hex),
        other => panic!("it did not say who it is: {}", other.name()),
    }
}

/// Wait for the host of `line` to answer at `door`.
async fn answers(door: &Door, line: &str) {
    let key = hex::encode(InstanceLine::parse(line).expect("a line").key);
    let answered = tokio::time::timeout(WITHIN, async {
        loop {
            match key_at(door).await {
                Some(said) => return said,
                None => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    });
    assert_eq!(answered.await.expect("the host answers its door"), key);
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

/// The address of every socket of `pid`'s that is bound to one, as the kernel writes it.
fn bound(pid: u32) -> Vec<String> {
    let descriptors = std::fs::read_dir(format!("/proc/{pid}/fd")).expect("its descriptors");
    let its: Vec<String> = descriptors
        .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']').map(str::to_owned))
        .collect();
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
    let (line, door) = set_up(&mut env).await;
    answers(&door, &line).await;

    env.restarts().await;
    answers(&door, &line).await;
    env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks, to read the readout");
    let pid = running(&mut env).await.pid.expect("it is a process");
    let bound = bound(pid);
    assert!(!bound.is_empty() && bound.iter().all(|at| at.starts_with("0100007F:")), "{bound:?}");
}

/// **No host outlives the daemon**: once it has stopped nothing answers at the door, and what was
/// the host is no process.
#[tokio::test]
#[serial]
async fn the_host_is_gone_once_the_daemon_stops() {
    let mut env = alice().await;
    let (line, door) = set_up(&mut env).await;
    answers(&door, &line).await;
    let pid = running(&mut env).await.pid.expect("it is a process");
    assert!(is_a_process(pid));

    env.daemon.shutdown().await;
    assert!(!is_a_process(pid));
    assert_eq!(key_at(&door).await, None);
}

/// **A host that ends by itself is started again**, and the readout says why it ended.
#[tokio::test]
#[serial]
async fn a_host_that_dies_is_started_again() {
    let mut env = alice().await;
    let (line, door) = set_up(&mut env).await;
    answers(&door, &line).await;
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
    answers(&door, &line).await;
}

/// **A second setup makes no second host**, and says the line of the one there is.
#[tokio::test]
#[serial]
async fn a_second_setup_makes_no_second_host() {
    let mut env = alice().await;
    let (line, door) = set_up(&mut env).await;
    let pid = running(&mut env).await.pid;
    assert_eq!(env.client.host_set_up(USER).await.expect("said again"), (line.clone(), false));
    assert_eq!(running(&mut env).await.pid, pid);
    let waiting = env.client.operator_mints(USER).await.expect("the keys that wait");
    let names: Vec<_> = waiting.iter().map(|waits| waits.name.as_str()).collect();
    assert_eq!(names, ["this-computer"]);
    let rows = env.client.daemon_sidecars().await.expect("the readout");
    assert_eq!(rows.iter().filter(|row| row.name.starts_with("host")).count(), 1);
    answers(&door, &line).await;
}

/// **The host's real program refuses to make a host again, and a setup that stopped just after it
/// was made is finished by the next**: the same host, for the same key.
#[tokio::test]
#[serial]
async fn a_setup_that_stopped_after_the_host_was_made_is_finished_by_the_next() {
    let mut env = alice().await;
    let (line, door) = set_up(&mut env).await;
    env.daemon.shutdown().await;
    let db = kotton_record::open_sqlite(&env.base_dir.join("system").join("device.db")).await.expect("the device's rows");
    let undone = "UPDATE device_config SET value = json_replace(value, '$[0].line', NULL) WHERE key = 'home-hosts'";
    assert_eq!(sqlx::query(undone).execute(&db).await.expect("the setup is undone").rows_affected(), 1);
    db.close().await;

    env.restarts().await;
    env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks");
    let (again, _door) = set_up(&mut env).await;
    assert_eq!(again, line);
    answers(&door, &line).await;
}

/// **The window is told that closing asks where a host is kept, nothing where none is**: at once
/// when one is set up, and each window that attaches after.
#[tokio::test]
#[serial]
async fn the_window_is_told_closing_asks_with_a_host_and_not_without() {
    let mut env = alice().await;
    let mut window = Window::open(&env.daemon).await;
    assert!(window.next_within("ClosingAsks", A_WHILE).await.is_none(), "there is no host");
    let (_, _door) = set_up(&mut env).await;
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
    let (line, door) = set_up(&mut env).await;
    answers(&door, &line).await;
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
    assert_eq!(key_at(&door).await, None);
}

/// **A person who leaves this computer takes their host with them**: its process, its state and the
/// reason to ask.
#[tokio::test]
#[serial]
async fn a_person_who_leaves_takes_their_host_with_them() {
    let mut env = alice().await;
    let (line, door) = set_up(&mut env).await;
    answers(&door, &line).await;
    let pid = running(&mut env).await.pid.expect("it is a process");
    let mut window = Window::open(&env.daemon).await;
    assert_eq!(window.next("ClosingAsks").await, json!({ "why": "KeepsAHost" }));

    env.client.logout_user(USER).await.expect("she leaves");
    assert!(!is_a_process(pid));
    assert!(!env.base_dir.join("users").join(USER).exists());
    assert_eq!(window.next("ClosingAsks").await, json!({ "why": null }));
}
