// SPDX-License-Identifier: AGPL-3.0-or-later
//! An app copies and moves a thing from one drive of its person's to another: through a real daemon,
//! the real runner and the sealed stores, with the test playing the window. Each case of the mover's own
//! is held beside it, in `core/app/src/daemon/transfers/across.rs`.

use super::*;
use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_store::runtime::user::files::PersonTree;
use kotton_store::runtime::user::UserStore;
use kotton_wire::ipc::{DrivePlace, FIRST_DRIVE_NAME};
use std::collections::HashSet;
use std::path::PathBuf;

/// A second drive of the device's own.
const DESK: &str = "Desk";

/// A person and the probe, which holds every drive of theirs to read and to write.
async fn a_person_whose_probe_holds_every_drive() -> (TestEnv, String) {
    let folder = "[capabilities]\n\"files.read\" = [\"/Notebook\"]\n";
    let every = "[[capabilities]]\nid = \"all\"\ntype = \"vfs-tree\"\ndrives = \"all\"\naccess = [\"read\", \"write\"]\ndefault = \"/\"\n";
    let asks = |manifest: String| {
        assert!(manifest.contains(folder), "{manifest}");
        manifest.replace(folder, every)
    };
    a_person_with_the_probe(asks, false).await
}

/// The probe open, where each key asks for `verb` of `thing`: what is where in the drive `from`, the drive
/// it goes to, and the folder there.
fn args(from: &str, verb: &str, thing: &str) -> Vec<(String, String)> {
    [("in", from), (verb, thing)].map(|(key, value)| (key.to_string(), value.to_string())).to_vec()
}

fn tree<'a>(store: &'a UserStore, drive: &str) -> PersonTree<'a> {
    let own = store.own_drives().expect("their drives are open").into_iter().find(|own| own.name == drive);
    match own {
        Some(own) => store.own_drive(&own.id).expect("it is open"),
        None => store.tree_in_data(),
    }
}

fn store(env: &TestEnv) -> std::sync::Arc<UserStore> {
    env.users.get(USER).expect("they are in")
}

async fn deleted(env: &TestEnv, drive: &str) -> Vec<String> {
    let mut paths: Vec<_> =
        tree(&store(env), drive).deleted_files().await.expect("it lists").into_iter().map(|file| file.path).collect();
    paths.sort();
    paths
}

/// The content id of each of `names` in `folder` of `drive`.
async fn ids(env: &TestEnv, drive: &str, folder: &str, names: &[&str]) -> Vec<Option<String>> {
    let store = store(env);
    let tree = tree(&store, drive);
    let mut ids = Vec::new();
    for name in names {
        ids.push(tree.content_id(&format!("{folder}/{name}")).await.expect("it is asked"));
    }
    ids
}

impl Saving {
    /// The app's window is closed and it is started again, with other arguments.
    async fn starts_again(&mut self, args: Vec<(String, String)>) {
        self.window.say(CompositorEvent::SurfaceClosed { handle: self.surface }).await;
        // Launched before the daemon has read that its window closed, it is raised and not started.
        let opened = loop {
            self.env.client.app_launch(&self.app_id, args.clone()).await.expect("it starts again");
            if let Some(opened) = self.window.next_within("SurfaceOpen", Duration::from_secs(1)).await {
                break opened;
            }
        };
        self.surface = serde_json::from_value(opened["handle"].clone()).expect("a handle");
    }

    /// Press a key, and answer what the app is told once it is told that the transfer started.
    async fn begins(&mut self) -> Value {
        press(&self.window, self.surface).await;
        let pressed = self.reported().await;
        assert_eq!(pressed["asked"], json!([null]), "{pressed}");
        self.told().await
    }

    async fn told(&mut self) -> Value {
        let told = self.reported().await;
        assert_eq!(told["told"], json!({"kind": "kotton:transfer-changed", "body": null}), "{told}");
        told["transfer"].clone()
    }

    /// What the app is told when the transfer is over, after what it is told of the files left.
    async fn ends(&mut self) -> Value {
        loop {
            let told = self.told().await;
            if told["state"] != "running" {
                return told;
            }
        }
    }

    /// [`Self::begins`], and what the app is told when it is over.
    async fn crosses(&mut self) -> Value {
        let running = self.begins().await;
        assert_eq!(running["state"], "running", "{running}");
        self.ends().await
    }
}

/// The outcome of one that copied `copied` files and left none out, where the thing is now `kept_as`.
fn over(direction: &str, copied: usize, kept_both: usize, removed: bool, kept_as: &str) -> Value {
    json!({
        "direction": format!("TransferDirection::{direction}"), "state": "over", "picked": true, "copied": copied,
        "kept-both": kept_both, "left-out": [], "left-out-count": 0, "cut-short": false, "refused": null, "removed": removed,
        "kept-as": kept_as,
    })
}

/// Every file beneath `at`.
fn files_beneath(at: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(at).into_iter().flatten().flatten().map(|entry| entry.path());
    entries.flat_map(|path| if path.is_dir() { files_beneath(&path) } else { vec![path] }).collect()
}

/// **Two drives hold one thing in nothing they share**: after a copy from one to the other each file has
/// the content id it had, a folder that was empty is there, no pack of one store is in the other, and no
/// run of sealed bytes is. An ask at the launch, which answers nothing the person did, copies nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_drives_share_no_pack_after_a_copy() {
    const FILES: [&str; 3] = ["a.txt", "in/b.txt", "in/film.mov"];
    let (mut env, app_id) = a_person_whose_probe_holds_every_drive().await;
    env.client.drive_create(USER, DESK, Some(DrivePlace::Here)).await.expect("a second drive");
    let film: Vec<u8> = (0..17 * 1024 * 1024).map(|n: u32| (n / 5) as u8).collect();
    {
        let store = store(&env);
        let first = tree(&store, STARTING_NAME);
        for (name, bytes) in FILES.iter().zip([b"one".as_slice(), b"two", &film]) {
            first.write_file(&format!("/trip/{name}"), bytes).await.expect("it is written");
        }
        first.create_dir("/trip/empty").await.expect("it is made");
    }
    let mut asking = Saving::launched((env, app_id), args(STARTING_NAME, "copy-to", "trip|Desk|"), "").await;
    let launched = asking.reported().await;
    assert!(launched["asked"][0].as_str().is_some_and(|words| words.starts_with("permission denied: ")), "{launched}");
    assert_eq!(asking.crosses().await, over("CopyingAcross", 3, 0, false, "trip"));

    let was = ids(&asking.env, STARTING_NAME, "/trip", &FILES).await;
    assert!(was.iter().all(Option::is_some));
    assert_eq!(ids(&asking.env, DESK, "/trip", &FILES).await, was);
    let store = store(&asking.env);
    let empty = tree(&store, DESK).path_kind("/trip/empty").await.expect("it is asked");
    assert!(empty.is_some(), "the empty folder did not come");
    for id in was.iter().flatten() {
        let digest = id.rsplit('-').next().unwrap();
        assert!(!asking.window.every_frame().iter().any(|frame| frame.contains(digest)), "the window was told a content id");
    }

    let drives = asking.env.base_dir.join("users").join(USER).join("drives");
    let shelves: Vec<_> = std::fs::read_dir(drives).unwrap().map(|entry| entry.unwrap().path()).filter(|path| path.is_dir()).collect();
    let [one, other] = &shelves[..] else { panic!("{shelves:?}") };
    let packs = |shelf: &Path| -> Vec<PathBuf> {
        let mut packs = files_beneath(shelf);
        packs.retain(|path| path.parent().and_then(Path::file_name).is_some_and(|above| above == "_pack"));
        assert!(packs.len() > 1, "{shelf:?} holds {} packs", packs.len());
        packs
    };
    let (one, other) = (packs(one), packs(other));
    let named = |packs: &[PathBuf]| -> HashSet<_> { packs.iter().map(|path| path.file_name().unwrap().to_owned()).collect() };
    assert!(named(&one).is_disjoint(&named(&other)), "a pack is in both");
    // Eight bytes from each 512 of one, looked for at every place in the other: a sealed
    // chunk is longer than that, wherever in a pack it lies.
    let mut runs = HashSet::new();
    for pack in &one {
        runs.extend(std::fs::read(pack).unwrap().chunks(512).filter_map(|chunk| chunk.first_chunk::<8>().copied()));
    }
    for pack in &other {
        let bytes = std::fs::read(pack).unwrap();
        assert!(!bytes.windows(8).any(|run| runs.contains(run)), "a run of sealed bytes is in both");
    }
}

/// **A move into the drive a host keeps waits for nothing of the host's**: with the host away it ends, the
/// thing has left the drive it was in, and it reads where it went. A move the other way does too. This
/// device was told to hold the host's drive on demand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_into_the_drive_a_host_keeps_ends_with_the_host_away() {
    use kotton_wire::ipc::{PinScope, PinValue};
    const FILES: [&str; 2] = ["a.txt", "in/b.txt"];
    let (env, app_id) = a_person_whose_probe_holds_every_drive().await;
    let vault = crate::vault::spawn_vault("vault").await;
    let token = env.client.session_token.clone().expect("she is in");
    let mut enrols = crate::common::connect_when_ready(&env.endpoint, "her device").await;
    enrols.authenticate(&token).await.expect("her session");
    let (mut enrols, _) = crate::vault::enrol_vault_from(enrols, "device-a", &vault, USER, "vault").await;
    enrols.pin_set(USER, PinScope::Drive { drive: FIRST_DRIVE_NAME.into() }, Some(PinValue::OnDemand)).await.expect("on demand");
    vault.stop().await;

    {
        let store = store(&env);
        let own = tree(&store, STARTING_NAME);
        own.write_file("/trip/a.txt", b"one").await.expect("it is written");
        own.write_file("/trip/in/b.txt", b"two").await.expect("it is written");
    }
    let was = ids(&env, STARTING_NAME, "/trip", &FILES).await;
    let mut asking = Saving::launched((env, app_id), args(STARTING_NAME, "move-to", "trip|personal|"), "").await;
    asking.reported().await;
    assert_eq!(asking.crosses().await, over("MovingAcross", 2, 0, true, "trip"));
    assert_eq!(ids(&asking.env, FIRST_DRIVE_NAME, "/trip", &FILES).await, was);
    for (name, bytes) in FILES.iter().zip([b"one", b"two"]) {
        assert_eq!(asking.env.client.read_file(USER, &format!("/trip/{name}")).await.expect("it reads"), bytes);
    }
    assert_eq!(ids(&asking.env, STARTING_NAME, "/trip", &FILES).await, [None, None]);
    assert_eq!(deleted(&asking.env, STARTING_NAME).await, ["trip/a.txt", "trip/in/b.txt"]);

    asking.starts_again(args(FIRST_DRIVE_NAME, "move-to", &format!("trip/in|{STARTING_NAME}|"))).await;
    asking.reported().await;
    assert_eq!(asking.crosses().await, over("MovingAcross", 1, 0, true, "in"));
    assert_eq!(ids(&asking.env, STARTING_NAME, "/in", &["b.txt"]).await, was[1..]);
    assert_eq!(ids(&asking.env, FIRST_DRIVE_NAME, "/trip", &FILES).await, [was[0].clone(), None]);
    assert_eq!(deleted(&asking.env, FIRST_DRIVE_NAME).await, ["trip/in/b.txt"]);
}

/// **A move the daemon stops in the middle of leaves the folder whole where it was**, and the app is told at
/// its next start that it was cut short. Asked again, it ends with the folder beside what came before, as
/// `name (2)`, and in the trash of the drive it was in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_the_daemon_stops_in_leaves_the_folder_whole_and_ends_when_asked_again() {
    const FILES: [&str; 4] = ["1.txt", "2.txt", "3.mov", "4.txt"];
    let (mut env, app_id) = a_person_whose_probe_holds_every_drive().await;
    env.client.drive_create(USER, DESK, Some(DrivePlace::Here)).await.expect("a second drive");
    // Long enough in coming that the daemon stops before it is there.
    let film: Vec<u8> = (0..48 * 1024 * 1024).map(|n: u32| (n / 7) as u8).collect();
    {
        let store = store(&env);
        let first = tree(&store, STARTING_NAME);
        for (name, bytes) in FILES.iter().zip([b"one".as_slice(), b"two", &film, b"four"]) {
            first.write_file(&format!("/trip/{name}"), bytes).await.expect("it is written");
        }
    }
    let asks = || args(STARTING_NAME, "move-to", "trip|Desk|");
    let mut asking = Saving::launched((env, app_id), asks(), "").await;
    asking.reported().await;
    let was = ids(&asking.env, STARTING_NAME, "/trip", &FILES).await;
    asking.begins().await;
    while ids(&asking.env, DESK, "/trip", &["2.txt"]).await == [None] {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    asking.env.restarts().await;
    asking.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("they unlock");
    asking.window = Window::open(&asking.env.daemon).await;

    assert_eq!(ids(&asking.env, STARTING_NAME, "/trip", &FILES).await, was, "the folder is not whole where it was");
    assert!(deleted(&asking.env, STARTING_NAME).await.is_empty());
    assert_eq!(ids(&asking.env, DESK, "/trip", &FILES).await[2..], [None, None], "it was over before the daemon stopped");
    asking.env.client.app_launch(&asking.app_id, asks()).await.expect("it starts again");
    let opened = asking.window.next("SurfaceOpen").await["handle"].clone();
    asking.surface = serde_json::from_value(opened).expect("a handle");
    let told = asking.reported().await["transfer"].clone();
    let said = (&told["direction"], &told["state"], &told["cut-short"], &told["removed"]);
    assert_eq!(said, (&json!("TransferDirection::MovingAcross"), &json!("over"), &json!(true), &json!(false)), "{told}");

    assert_eq!(asking.crosses().await, over("MovingAcross", 4, 1, true, "trip (2)"));
    assert_eq!(ids(&asking.env, DESK, "/trip (2)", &FILES).await, was);
    assert_eq!(ids(&asking.env, STARTING_NAME, "/trip", &FILES).await, [None, None, None, None]);
    assert_eq!(deleted(&asking.env, STARTING_NAME).await, FILES.map(|name| format!("trip/{name}")));
}

/// **A move the app stops leaves nothing where it was going**, in the drive or in its trash, and everything
/// where it was. With nothing under way there is nothing to stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_an_app_stops_leaves_nothing_where_it_was_going() {
    const FILES: [&str; 2] = ["1.txt", "2.mov"];
    let (mut env, app_id) = a_person_whose_probe_holds_every_drive().await;
    env.client.drive_create(USER, DESK, Some(DrivePlace::Here)).await.expect("a second drive");
    let film: Vec<u8> = (0..48 * 1024 * 1024).map(|n: u32| (n / 7) as u8).collect();
    {
        let store = store(&env);
        let first = tree(&store, STARTING_NAME);
        first.write_file("/trip/1.txt", b"one").await.expect("it is written");
        first.write_file("/trip/2.mov", &film).await.expect("it is written");
    }
    let was = ids(&env, STARTING_NAME, "/trip", &FILES).await;
    let mut asking = Saving::launched((env, app_id), args(STARTING_NAME, "move-to", "trip|Desk|"), "").await;
    asking.reported().await;
    let stop = async |asking: &mut Saving| asking.env.client.app_message(&asking.app_id, "stop".into()).await.expect("it is delivered");
    stop(&mut asking).await;
    assert!(asking.reported().await["stopped"].is_string(), "there was something to stop");
    asking.begins().await;
    while ids(&asking.env, DESK, "/trip", &["1.txt"]).await == [None] {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    stop(&mut asking).await;
    let mut stopped = asking.reported().await;
    while stopped["transfer"]["state"] == "running" {
        stopped = asking.reported().await;
    }
    assert_eq!(stopped, json!({"stopped": null}));
    let told = asking.ends().await;
    let said = (&told["state"], &told["copied"], &told["cut-short"], &told["removed"]);
    assert_eq!(said, (&json!("over"), &json!(0), &json!(false), &json!(false)), "{told}");
    assert_eq!(ids(&asking.env, STARTING_NAME, "/trip", &FILES).await, was);
    let store = store(&asking.env);
    assert!(tree(&store, DESK).list_children("/").await.expect("it lists").is_empty(), "something of it is there");
    assert!(deleted(&asking.env, DESK).await.is_empty(), "something of it is in the trash");
}
