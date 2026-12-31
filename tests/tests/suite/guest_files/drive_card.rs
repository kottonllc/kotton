// SPDX-License-Identifier: AGPL-3.0-or-later
//! A drive is made and renamed on Kotton's own card, which an app asks for: through a real daemon
//! and the real runner, with the test playing the window.

use super::*;
use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_wire::ipc::types::InputEventPayload;
use kotton_wire::DriveCardAnswer;

/// The probe called `id`, given every drive to read and to write, or its folder alone.
pub(crate) async fn installed(env: &mut TestEnv, id: &str, every_drive: bool) -> String {
    let (manifest, wasm) = probe();
    let folder = "[capabilities]\n\"files.read\" = [\"/Notebook\"]\n";
    let every = "[[capabilities]]\nid = \"all\"\ntype = \"vfs-tree\"\ndrives = \"all\"\naccess = [\"read\", \"write\"]\ndefault = \"/\"\n";
    assert!(manifest.contains(folder) && manifest.contains(PROBE), "{manifest}");
    let manifest = manifest.replace(PROBE, id);
    let manifest = if every_drive { manifest.replace(folder, every) } else { manifest };
    env.client.app_install_approving_all(USER, manifest, wasm).await.expect("it is installed").0
}

/// Launch `app_id`, and answer its window once it has reported.
pub(crate) async fn opened(env: &mut TestEnv, window: &mut Window, app_id: &str, args: &[(&str, &str)]) -> (SurfaceHandle, Value) {
    let args = args.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect();
    env.client.app_launch(app_id, args).await.expect("the probe launches");
    let handle = window.next("SurfaceOpen").await["handle"].clone();
    let report = reported(window, &handle).await;
    (serde_json::from_value(handle).expect("a handle"), report)
}

pub(crate) async fn strikes(window: &Window, surface: SurfaceHandle, key: &str) {
    let event = InputEventPayload::Key { key: key.into(), pressed: true, shift: false, ctrl: false, alt: false };
    window.say(CompositorEvent::SurfaceInputEvent { handle: surface, event }).await;
}

pub(crate) async fn answers(window: &Window, id: &Value, answer: DriveCardAnswer) {
    window.say(CompositorEvent::DriveCardAnswered { id: id.as_u64().expect("an id"), answer }).await;
}

fn named(name: &str) -> DriveCardAnswer {
    DriveCardAnswer::Named(SecretText::new(name))
}

/// How many times the app on `surface` was told that its drives changed.
pub(crate) fn told(window: &Window, surface: SurfaceHandle) -> usize {
    let changed = |frame: &String| {
        let frame: Value = serde_json::from_str(frame).expect("a frame is JSON");
        let patch = frame["SurfaceCommit"]["patch"].as_str().map(|text| BASE64_STANDARD.decode(text).expect("base64"));
        let report = patch.and_then(|patch| serde_json::from_slice::<Value>(&patch[1..]).ok()).unwrap_or_default();
        frame["SurfaceCommit"]["handle"] == json!(surface) && report["told"]["kind"] == "kotton:drives-changed"
    };
    window.every_frame().iter().filter(|frame| changed(frame)).count()
}

pub(crate) async fn is_told(window: &Window, surface: SurfaceHandle, times: usize) {
    let telling = async {
        while told(window, surface) < times {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), telling).await.expect("the app is told");
}

fn own(env: &TestEnv) -> Vec<String> {
    let own = env.users.get(USER).expect("they are in").own_drives().expect("their drives are open");
    own.into_iter().map(|drive| drive.name).collect()
}

/// **What the person does on the card makes and renames a drive, and the apps that hold it are told
/// after**, the one that asked as the others and no sooner. A name they have makes nothing and is said
/// on the card. An app that does not hold the drive is told nothing. No frame says a drive's id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apps_are_told_drives_changed_after_the_card_and_the_asker_no_sooner() {
    let mut env = TestEnv::spawn_with_real_runner().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let mut window = Window::open(&env.daemon).await;
    let maker = installed(&mut env, "sh.kotton.test-maker", true).await;
    let settings = installed(&mut env, "sh.kotton.test-settings", true).await;
    let folder = installed(&mut env, "sh.kotton.test-folder", false).await;
    let (maker, launched) = opened(&mut env, &mut window, &maker, &[("new-drive", ""), ("settings", "")]).await;
    let (settings, _) = opened(&mut env, &mut window, &settings, &[("in", STARTING_NAME), ("settings", "")]).await;
    let (folder, _) = opened(&mut env, &mut window, &folder, &[]).await;

    strikes(&window, maker, "a").await;
    for report in [launched, reported(&mut window, &json!(maker)).await] {
        for refused in report["asked"].as_array().expect("it asked") {
            assert!(refused.as_str().is_some_and(|words| words.starts_with("permission denied: ")), "{report}");
        }
    }
    strikes(&window, maker, "Enter").await;
    let asked = reported(&mut window, &json!(maker)).await["asked"].clone();
    assert!(asked[0].is_null() && asked[1].is_string(), "once in a call: {asked}");
    let raised = window.next("DriveCardRaise").await;
    let id = &raised["id"];
    let can_keep = json!(if cfg!(target_os = "macos") { &["OnlyThisComputer"][..] } else { &["ThisComputer", "OnlyThisComputer"] });
    let new = |refused: Value| json!({ "New": { "refused": refused, "keepers": can_keep } });
    assert_eq!(raised, json!({ "id": id, "handle": maker, "card": new(Value::Null) }));
    answers(&window, id, named(STARTING_NAME)).await;
    let taken = json!({ "id": id, "card": new(json!("Taken")) });
    assert_eq!(window.next("DriveCardNow").await, taken);
    assert_eq!(own(&env), [STARTING_NAME]);
    assert_eq!((told(&window, maker), told(&window, settings)), (0, 0), "an app was told before anything changed");
    answers(&window, id, named("  My   things ")).await;
    assert_eq!(window.next("DriveCardWithdraw").await, json!({ "id": id }));
    assert_eq!(own(&env), [STARTING_NAME, "My things"]);
    is_told(&window, maker, 1).await;
    is_told(&window, settings, 1).await;

    {
        let store = env.users.get(USER).expect("they are in");
        let starting = store.own_drives().expect("their drives are open").remove(0);
        store.own_drive(&starting.id).expect("it is open").write_file("/note", &[7; 46]).await.expect("it is written");
    }
    strikes(&window, settings, " ").await;
    let raised = window.next("DriveCardRaise").await;
    let id = &raised["id"];
    let card = |name: &str, space: &Value| json!({ "OneComputer": { "name": name, "space_used": space, "refused": null } });
    assert_eq!(raised, json!({ "id": id, "handle": settings, "card": card(STARTING_NAME, &Value::Null) }));
    let space = &json!(46);
    assert_eq!(window.next("DriveCardNow").await, json!({ "id": id, "card": card(STARTING_NAME, space) }));
    answers(&window, id, named("Desk")).await;
    assert_eq!(window.next("DriveCardNow").await, json!({ "id": id, "card": card("Desk", space) }));
    assert_eq!(own(&env), ["Desk", "My things"]);
    is_told(&window, maker, 2).await;
    is_told(&window, settings, 2).await;

    assert_eq!(told(&window, folder), 0, "an app was told of a drive it does not hold");
    let ids = env.users.get(USER).unwrap().own_drives().unwrap().into_iter().map(|drive| drive.id);
    for id in ids {
        assert!(!window.every_frame().iter().any(|frame| frame.contains(&id)), "the window was told a drive's id");
    }
}

/// **A name nobody waits on makes nothing**: one for a card that was never up, one after the person
/// closed the card, one after its window closed, and one after they locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_nobody_waits_on_makes_nothing() {
    for way in ["never up", "closed", "its window closed", "locked"] {
        let mut env = TestEnv::spawn_with_real_runner().await;
        env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
        let mut window = Window::open(&env.daemon).await;
        let app_id = installed(&mut env, "sh.kotton.test-maker", true).await;
        let (surface, _) = opened(&mut env, &mut window, &app_id, &[("new-drive", "")]).await;
        strikes(&window, surface, "Enter").await;
        let mut id = window.next("DriveCardRaise").await["id"].clone();
        match way {
            "never up" => id = json!(id.as_u64().unwrap() + 1),
            "closed" => answers(&window, &id, DriveCardAnswer::Closed).await,
            "its window closed" => window.say(CompositorEvent::SurfaceClosed { handle: surface }).await,
            _ => env.client.lock_custody(USER).await.expect("they lock"),
        }
        if matches!(way, "its window closed" | "locked") {
            assert_eq!(window.next("DriveCardWithdraw").await["id"], id, "{way}");
        }
        answers(&window, &id, named("Late")).await;
        if way == "locked" {
            env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("they unlock");
        }
        // A make takes a small part of this.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(own(&env), [STARTING_NAME], "{way}");
    }
}
