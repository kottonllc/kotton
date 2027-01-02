// SPDX-License-Identifier: AGPL-3.0-or-later
//! The front door, met from the window's side of the channel: what the daemon asks before a
//! person is unlocked, what it does with each answer, and the desk it starts after.
//!
//! [`Window`] stands where `kuid` does, and the mock runner where the desk's program runs.
//! That no line of the daemon's log holds a passphrase or a word is `kuserd`'s own test, in
//! `agent::front_door_tests`, where the log can be read.

use std::time::Duration;

use kotton_wire::ipc::SecretText;
use kotton_wire::{CompositorEvent, PromptAnswer};
use serde_json::{json, Value};

use crate::common::window::{put_a_desk_at, Window};
use crate::common::{InstallApprovingAll as _, TestEnv, TEST_PASSPHRASE};

/// Long enough to say that a question was not asked, or an app not started.
const A_WHILE: Duration = Duration::from_secs(2);

pub(crate) fn typed(passphrase: &str) -> PromptAnswer {
    PromptAnswer::Typed(SecretText::new(passphrase))
}

fn new_identity(name: &str, passphrase: &str) -> PromptAnswer {
    PromptAnswer::NewIdentity { name: name.into(), passphrase: SecretText::new(passphrase) }
}

/// Who this device holds: each id, and the name beside it.
pub(crate) fn people(env: &TestEnv) -> Vec<(String, Option<String>)> {
    let held = kuserd::device_users::load(&env.base_dir).expect("the device's list reads");
    held.into_iter().map(|(id, record)| (id, record.display_name)).collect()
}

/// How many recovery authorities `user_id`'s identity commits to.
fn ways_back(env: &TestEnv, user_id: &str) -> usize {
    let chain = kotton_identity::kel_store::load_chain(&env.base_dir, user_id).expect("their key log");
    chain.last().expect("an identity has a first event").recovery_set.len()
}

/// Answer the welcome as Ana does, and return the id of the offer that follows.
async fn welcome_ana(window: &mut Window) -> u64 {
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Welcome": { "refused": null } }));
    window.answer(id, new_identity("Ana", TEST_PASSPHRASE)).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!("RecoveryOffer"));
    id
}

/// **A device that holds nobody welcomes a person, and an answer it cannot use makes
/// nothing.** A passphrase too weak and a name that cannot be shown are each asked again with
/// why. The good answer makes one identity, unlocked, and is followed by the offer of recovery
/// words, which `Later` leaves unmade. No surface is opened until then: what a person meets
/// before their desk is no app's.
#[tokio::test]
#[serial_test::serial]
async fn a_fresh_device_welcomes_a_person_and_later_starts_the_desk_with_no_words_made() {
    let env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;

    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Welcome": { "refused": null } }));
    window.answer(id, new_identity("Ana", "weak")).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Welcome": { "refused": "WeakPassphrase" } }));
    window.answer(id, new_identity("Ana\u{7}", TEST_PASSPHRASE)).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Welcome": { "refused": "NameNotUsable" } }));
    assert_eq!(people(&env), [], "an answer that was refused made somebody");

    window.answer(id, new_identity("Ana", TEST_PASSPHRASE)).await;
    let (offer, asked) = window.asked().await;
    assert_eq!(asked, json!("RecoveryOffer"));
    let held = people(&env);
    let [(ana, Some(name))] = held.as_slice() else { panic!("one person, with a name: {held:?}") };
    assert_eq!(name, "Ana");
    assert!(env.users.get(ana).is_some_and(|store| store.sealing_keys().is_some()), "made, and not unlocked");
    assert!(!window.every_frame().iter().any(|f| f.contains("SurfaceOpen")), "an app was drawn before the desk");

    window.answer(offer, PromptAnswer::Later).await;
    window.the_desk().await;
    assert_eq!(ways_back(&env, ana), 0, "words were made for a person who said later");
    assert!(window.asks_nothing(A_WHILE).await);
    for frame in window.every_frame() {
        assert!(!frame.contains("RecoveryWords") && !frame.contains(TEST_PASSPHRASE), "{frame}");
    }
}

/// **A person who asks to see their recovery words now is shown twenty-four, once, and they
/// recover the identity.** The desk starts once they have been seen, and the one frame that
/// carried them is the prompt that showed them.
#[tokio::test]
#[serial_test::serial]
async fn words_asked_for_now_are_shown_once_and_recover_the_identity() {
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Now).await;

    let (id, asked) = window.asked().await;
    let words = asked["RecoveryWords"]["words"].as_str().expect("the words").to_owned();
    assert_eq!(words.split_whitespace().count(), 24);
    let (ana, _) = people(&env).remove(0);
    assert_eq!(ways_back(&env, &ana), 1, "one set was asked for");
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "the desk started over the words");

    window.answer(id, PromptAnswer::Seen).await;
    window.the_desk().await;
    let carried: Vec<_> = window.every_frame().into_iter().filter(|f| f.contains(&words)).collect();
    assert_eq!(carried.len(), 1, "the words crossed more than once");
    assert!(carried[0].contains("RecoveryWords"));

    let (recovered, _) = env
        .client
        .login_with_recovery_key(&words, Some(ana.clone()), None)
        .await
        .expect("the words recover the identity they were made for");
    assert_eq!(recovered, ana);
}

/// **A device that holds somebody asks for their passphrase, by the name they gave.** A wrong
/// one, and an answer of a kind the question does not take, are asked again; nothing is drawn
/// until the right one, and then it is the desk.
#[tokio::test]
#[serial_test::serial]
async fn a_person_is_asked_for_their_passphrase_until_it_is_right_and_then_drawn_their_desk() {
    let env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let (first, ana) = {
        let mut window = Window::open(&env.daemon).await;
        let offer = welcome_ana(&mut window).await;
        window.answer(offer, PromptAnswer::Later).await;
        (window.the_desk().await, people(&env).remove(0).0)
    };

    // She locks, and the next window finds nobody in.
    let mut client = kotton::KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    client.lock_custody(&ana).await.expect("and locks");
    let mut window = Window::open(&env.daemon).await;

    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Unlock": { "name": "Ana", "refused": null } }));
    window.answer(id, typed("not her passphrase")).await;
    let (id, asked) = window.asked().await;
    assert!(asked["Unlock"]["refused"]["Wrong"]["attempts_remaining"].is_u64(), "{asked}");
    window.answer(id, PromptAnswer::Now).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Unlock": { "name": "Ana", "refused": null } }), "an answer of another kind is none");

    window.answer(id, typed(TEST_PASSPHRASE)).await;
    assert_ne!(window.the_desk().await, first, "a desk is started, and not the one before drawn again");
    assert!(!window.every_frame().iter().any(|f| f.contains(TEST_PASSPHRASE)), "it came back");
}

/// **A question whose window went is asked of the next one, and a person who is in is not
/// asked again.** The window that comes after they are let in is drawn a desk and asks nothing.
#[tokio::test]
#[serial_test::serial]
async fn the_next_window_is_asked_what_the_last_one_left_and_nothing_once_a_person_is_in() {
    let env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);

    let mut gone = Window::open(&env.daemon).await;
    assert!(gone.asked().await.1.get("Welcome").is_some());
    drop(gone);

    let mut gone = Window::open(&env.daemon).await;
    welcome_ana(&mut gone).await;
    drop(gone);

    let mut window = Window::open(&env.daemon).await;
    let (offer, asked) = window.asked().await;
    assert_eq!(asked, json!("RecoveryOffer"), "she is in, and has not answered this");
    window.answer(offer, PromptAnswer::Later).await;
    window.the_desk().await;
    drop(window);

    let mut window = Window::open(&env.daemon).await;
    window.the_desk().await;
    assert!(window.asks_nothing(A_WHILE).await, "a person who is in was asked again");
    assert_eq!(people(&env).len(), 1);
}

/// The launch argument that has the mock runner behave as `mode` for this one launch.
fn as_the_mock(mode: &str) -> (String, String) {
    ("mock-mode".into(), mode.into())
}

/// Install `name` for the person signed in, from the desk's own manifest under an id of its own.
async fn install(env: &mut TestEnv, ana: &str, name: &str) -> String {
    let manifest = std::fs::read_to_string(env.desk.join("manifest.toml")).expect("the desk's manifest");
    let id = format!("sh.kotton.{name}");
    let manifest = manifest.replace("\"sh.kotton.shell\"", &format!("\"{id}\""));
    let (app, _, _) = env
        .client
        .app_install_approving_all(ana, manifest, b"not a component".to_vec())
        .await
        .expect("it installs");
    assert_eq!(app, id);
    app
}

/// **A locked person's desk has ended, and so has every app started for them, and then the
/// window asks for their passphrase.** The close of every surface of theirs is written before
/// the question, though one of the apps takes longer to end than the daemon waits. She unlocks
/// at the terminal: no app of hers is live, and the window goes on asking, since a session
/// opened anywhere else does not open the desk. Her passphrase at the window starts a new one.
#[tokio::test]
#[serial_test::serial]
async fn a_lock_ends_the_desk_and_the_apps_and_then_the_window_asks_again() {
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    let desk = window.the_desk().await;

    let (ana, _) = people(&env).remove(0);
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    let quick = install(&mut env, &ana, "quick").await;
    let slow = install(&mut env, &ana, "slow").await;
    let mut theirs = vec![json!(desk)];
    env.client.app_launch(&quick, vec![]).await.expect("it launches");
    theirs.push(window.next("SurfaceOpen").await["handle"].clone());
    env.client.app_launch(&slow, vec![as_the_mock("slow-end")]).await.expect("it launches");
    theirs.push(window.next("SurfaceOpen").await["handle"].clone());
    let live = |apps: Vec<kotton_wire::ipc::types::InstalledApp>| apps.iter().filter(|a| a.running).count();
    assert_eq!(live(env.client.app_list().await.expect("her apps")), 2, "the premise: both are running");

    env.client.lock_custody(&ana).await.expect("she locks");
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Unlock": { "name": "Ana", "refused": null } }));
    let sent = sent_before(&window, id);
    for held in &theirs {
        assert!(
            sent.iter().any(|f| f["SurfaceClose"]["handle"] == *held),
            "asked with {held} of {theirs:?} not closed: {sent:?}"
        );
    }

    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks again");
    assert_eq!(live(env.client.app_list().await.expect("her apps")), 0, "an app of hers outlived the lock");
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "the terminal's session opened a desk");
    window.answer(id, typed(TEST_PASSPHRASE)).await;
    assert_ne!(window.the_desk().await, desk);
}

/// A key pressed at the surface `handle` names.
fn typed_at(handle: &Value) -> CompositorEvent {
    let event = kotton_wire::ipc::types::InputEventPayload::Key {
        key: "a".into(),
        pressed: true,
        shift: false,
        ctrl: false,
        alt: false,
    };
    CompositorEvent::SurfaceInputEvent { handle: serde_json::from_value(handle.clone()).expect("a handle"), event }
}

/// The frames `window` was sent before it was asked question `id`.
fn sent_before(window: &Window, id: u64) -> Vec<Value> {
    let mut sent: Vec<Value> = window.every_frame().iter().map(|f| serde_json::from_str(f).unwrap()).collect();
    let at = sent.iter().position(|f| f["PromptRaise"]["id"] == json!(id)).expect("the question is a frame");
    sent.truncate(at);
    sent
}

/// **The question waits on no app, and none that was starting is drawn over it.** She locks
/// while one app of hers is answering a click and another has not answered its launch, each for
/// longer than this gives the question. Both have their surfaces closed before it, the launch
/// fails, and nothing is drawn after.
#[tokio::test]
#[serial_test::serial]
async fn the_question_waits_on_no_app_and_one_still_starting_is_not_shown() {
    const PROMPTLY: Duration = Duration::from_secs(12);
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    window.the_desk().await;

    let (ana, _) = people(&env).remove(0);
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    let busy = install(&mut env, &ana, "busy").await;
    let starting = install(&mut env, &ana, "starting").await;
    env.client.app_launch(&busy, vec![as_the_mock("slow-input")]).await.expect("it launches");
    let clicked = window.next("SurfaceOpen").await["handle"].clone();
    let mut other = kotton::KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    other.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("another terminal of hers unlocks");
    let launch = tokio::spawn(async move { other.app_launch(&starting, vec![as_the_mock("slow-start")]).await });
    let opened = window.next("SurfaceOpen").await["handle"].clone();
    window.say(typed_at(&clicked)).await;
    let mut asks = kotton::KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    asks.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("a third terminal unlocks");
    let listed = tokio::time::timeout(A_WHILE, asks.app_list()).await;
    assert!(listed.is_err() && !launch.is_finished(), "the premise: one is answering, and one has not started");

    env.client.lock_custody(&ana).await.expect("she locks");
    let raised = window.next_within("PromptRaise", PROMPTLY).await.expect("the question waited on an app");
    assert_eq!(raised["prompt"], json!({ "Unlock": { "name": "Ana", "refused": null } }));
    let sent = sent_before(&window, raised["id"].as_u64().expect("a prompt has an id"));
    for held in [&clicked, &opened] {
        assert!(sent.iter().any(|f| f["SurfaceClose"]["handle"] == *held), "asked with {held} not closed: {sent:?}");
    }
    let launched = tokio::time::timeout(PROMPTLY, launch).await.expect("the launch waited on its app").unwrap();
    assert!(launched.is_err(), "it was launched for a person who had locked");
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "an app was drawn over the question");
}

/// **An app whose window is closed while it is starting has ended**: its launch fails at once, and
/// it is not kept running with nothing on screen.
#[tokio::test]
#[serial_test::serial]
async fn an_app_whose_window_is_closed_while_it_starts_is_not_kept() {
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    window.the_desk().await;
    let (ana, _) = people(&env).remove(0);
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    let app = install(&mut env, &ana, "starting").await;

    let closes = async {
        let opened = window.next("SurfaceOpen").await["handle"].clone();
        let handle = serde_json::from_value(opened).expect("a handle");
        window.say(CompositorEvent::SurfaceClosed { handle }).await;
    };
    let launch = tokio::time::timeout(Duration::from_secs(12), env.client.app_launch(&app, vec![as_the_mock("slow-start")]));
    let (launched, ()) = tokio::join!(launch, closes);
    launched.expect("the launch waited on its app").expect_err("its window was closed");
    assert!(env.client.app_list().await.expect("her apps").iter().all(|app| !app.running));
}

/// **A desk that ends while its person is in is started again, and one that does not stay up is
/// said to be none.** It ends when its surface is closed at the glass and when its process does.
/// The second that ends within ten seconds of its start is not started again until its person has
/// answered that there is none; one that stayed longer has not used that up. Each desk that
/// ended has its surface closed before the next is drawn.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn a_desk_that_ends_is_started_again_and_one_that_does_not_stay_is_said_to_be_none() {
    struct Mode;
    impl Drop for Mode {
        fn drop(&mut self) {
            // SAFETY: serialised by `#[serial]`.
            unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
        }
    }
    // SAFETY: serialised by `#[serial]`, and removed when the test ends, however it does.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "ends-on-input") };
    let _mode = Mode;
    let env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    let questions = |window: &Window| window.every_frame().iter().filter(|f| f.contains("PromptRaise")).count();
    let asked = questions(&window);

    /// The next desk, once it has answered its launch: its surface opens before, and what is
    /// typed at it by then reaches nothing.
    async fn up(window: &mut Window) -> Value {
        let desk = window.the_desk().await;
        tokio::time::sleep(A_WHILE).await;
        json!(desk)
    }

    let first = up(&mut window).await;
    window.say(CompositorEvent::SurfaceClosed { handle: serde_json::from_value(first).expect("a handle") }).await;
    let second = up(&mut window).await;
    window.say(typed_at(&second)).await;
    let closed = window.next("SurfaceClose").await;
    assert_eq!(closed["handle"], second);
    let (id, none) = window.asked().await;
    assert_eq!(none, json!("NoDesk"), "two in a row did not stay up");
    assert_eq!(questions(&window), asked + 1, "something was asked while a desk was being started again");

    window.answer(id, PromptAnswer::Seen).await;
    let third = up(&mut window).await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    window.say(typed_at(&third)).await;
    let fourth = up(&mut window).await;
    window.say(typed_at(&fourth)).await;
    window.the_desk().await;
    assert!(window.asks_nothing(A_WHILE).await, "the desk that stayed up was counted with the one that did not");
}

/// **No question is up over a desk.** The session her window let her in on ends while another of
/// hers lives, and then she is taken off the device: she is asked for her passphrase, and then
/// nobody is welcomed, each after the desk and the app started for her are closed.
#[tokio::test]
#[serial_test::serial]
async fn what_was_started_for_the_person_before_is_closed_before_any_question() {
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    let mut desk = json!(window.the_desk().await);
    let (ana, _) = people(&env).remove(0);
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    let app = install(&mut env, &ana, "reader").await;

    for next in ["Unlock", "Welcome"] {
        env.client.app_launch(&app, vec![]).await.expect("it launches");
        let drawn = window.next("SurfaceOpen").await["handle"].clone();
        if next == "Unlock" {
            env.daemon.end_every_session_but(env.client.session_token.as_deref().expect("her terminal's session"));
        } else {
            env.client.logout_user(&ana).await.expect("she is taken off the device");
        }
        let (id, asked) = window.asked().await;
        assert!(asked.get(next).is_some(), "{asked}");
        let sent = sent_before(&window, id);
        for held in [&desk, &drawn] {
            assert!(sent.iter().any(|f| f["SurfaceClose"]["handle"] == *held), "{next} with {held} not closed: {sent:?}");
        }
        if next == "Unlock" {
            env.client.app_list().await.expect("the premise: her terminal's session lives on");
            window.answer(id, typed(TEST_PASSPHRASE)).await;
            desk = json!(window.the_desk().await);
        }
    }
}

/// **A file a person opened with an app is the app's until that app ends, and a lock ends it.**
/// The app started after she unlocks again, with no file picked, is started with no grant that
/// names the one before.
#[tokio::test]
#[serial_test::serial]
async fn a_file_opened_with_an_app_is_not_its_own_after_a_lock() {
    const FILE: &str = "/notes/trip.md";
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    env.client.create_user("ana", TEST_PASSPHRASE).await.expect("she is made");
    let (ana, _) = people(&env).remove(0);
    env.a_storage_keeps_personal(&ana).await;
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("she unlocks");
    env.client.write_file(&ana, FILE, b"packed").await.expect("she keeps a file");
    let app = install(&mut env, &ana, "reader").await;

    let granted = |launched: kotton::AppLaunchOutput| -> Value {
        let report: Value = serde_json::from_slice(&launched.patches[0][1..]).expect("the report is a raw-json patch");
        assert!(report["granted"].as_array().is_some_and(|all| !all.is_empty()), "what she approved stands: {report}");
        report["granted"].clone()
    };
    let on_the_file = vec![as_the_mock("report-input"), ("path".into(), FILE.into())];
    let with_the_file = env.client.app_launch(&app, on_the_file).await;
    env.client.lock_custody(&ana).await.expect("she locks");
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("and unlocks");
    let after = env.client.app_launch(&app, vec![as_the_mock("report-input")]).await;

    let before = granted(with_the_file.expect("it launches on the file"));
    assert!(before.to_string().contains(FILE), "the premise: it is granted the file: {before}");
    let after = granted(after.expect("it launches again"));
    assert!(!after.to_string().contains(FILE), "the file is still its own: {after}");
}

/// **A session opened outside the window does not open the desk.** She is made and unlocked at
/// the terminal before any window is there, and the first one asks for her passphrase.
#[tokio::test]
#[serial_test::serial]
async fn a_session_opened_at_the_terminal_does_not_open_the_desk() {
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    env.client.create_user("ana", TEST_PASSPHRASE).await.expect("her own terminal makes her");
    let mut window = Window::open(&env.daemon).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Unlock": { "name": "", "refused": null } }), "she gave no name");
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "a desk was started for a session not opened here");
    window.answer(id, typed(TEST_PASSPHRASE)).await;
    window.the_desk().await;
}

/// **The welcome is up only while the device holds nobody.** A person made at the terminal
/// takes it down and is asked for in its place, and an answer to it makes no second one.
#[tokio::test]
#[serial_test::serial]
async fn a_person_made_at_the_terminal_is_asked_for_in_place_of_the_welcome_that_is_up() {
    let mut env = TestEnv::spawn().await;
    let mut window = Window::open(&env.daemon).await;
    let (welcome, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Welcome": { "refused": null } }));
    env.client.create_user("ana", TEST_PASSPHRASE).await.expect("her own terminal makes her");
    assert_eq!(window.next("PromptWithdraw").await["id"], welcome);
    window.answer(welcome, new_identity("Bo", TEST_PASSPHRASE)).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "Unlock": { "name": "", "refused": null } }));
    window.answer(id, typed(TEST_PASSPHRASE)).await;
    assert_eq!(window.asked().await.1, json!("NoDesk"));
    assert_eq!(people(&env), [("ana".to_owned(), None)]);
}

/// **With no desk beside the daemon, the window says so, and no program in the daemon's own
/// directory is run in its place.** A desk put beside it is started for the next window.
#[tokio::test]
#[serial_test::serial]
async fn with_no_desk_beside_the_daemon_the_window_says_so_and_nothing_else_is_run() {
    let env = TestEnv::spawn().await;
    for elsewhere in ["desk", "system/shell", "app_data/desk"] {
        put_a_desk_at(&env.base_dir.join(elsewhere));
    }
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!("NoDesk"));
    window.answer(id, PromptAnswer::Seen).await;
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "a program from the base directory ran");
    drop(window);

    put_a_desk_at(&env.desk);
    Window::open(&env.daemon).await.the_desk().await;
}

/// **An installed app is an app, whatever id it carries and whatever role names it.** This one
/// carries the desk's id and holds the `shell` role. It is drawn as a window and not as the
/// desk, it does not take the desk's place, and nothing it does raises a question.
#[tokio::test]
#[serial_test::serial]
async fn an_installed_app_with_the_desks_id_is_not_the_desk_and_raises_no_question() {
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let offer = welcome_ana(&mut window).await;
    window.answer(offer, PromptAnswer::Later).await;
    let desk = window.the_desk().await;

    let (ana, _) = people(&env).remove(0);
    env.client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    let manifest = std::fs::read_to_string(env.desk.join("manifest.toml")).expect("the desk's manifest");
    let (app, _, _) = env
        .client
        .app_install_approving_all(&ana, manifest, b"not a component".to_vec())
        .await
        .expect("it installs as any app does");
    assert_eq!(app, "sh.kotton.shell");
    env.client.app_set_role("shell", &app).await.expect("the role is hers to give");
    env.client.app_launch(&app, vec![]).await.expect("it launches as any app does");

    let opened: Value = window.next("SurfaceOpen").await;
    assert_eq!(opened["role"], json!(kotton_wire::SurfaceRole::Window), "{opened}");
    let desk = json!(desk);
    assert!(
        !window.every_frame().iter().any(|f| {
            let frame: Value = serde_json::from_str(f).unwrap();
            frame["SurfaceClose"]["handle"] == desk
        }),
        "the app took the desk's place"
    );
    assert!(window.asks_nothing(A_WHILE).await);
}

/// **Closing the window quits Kotton.** The daemon stops serving, from the front door as from
/// the desk.
#[tokio::test]
#[serial_test::serial]
async fn closing_the_window_stops_the_daemon() {
    let env = TestEnv::spawn().await;
    let mut window = Window::open(&env.daemon).await;
    window.asked().await;
    window.say(CompositorEvent::QuitRequested).await;

    let until = std::time::Instant::now() + Duration::from_secs(30);
    while kotton::KottonClient::connect_to(env.endpoint.clone()).await.is_ok() {
        assert!(std::time::Instant::now() < until, "the window was closed and the daemon still answers");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The passphrase chosen where an identity is got back.
pub(crate) const NEW_PASSPHRASE: &str = "abandon-ability-able-about-above";
const NOTE: &[u8] = b"what Ana kept";
/// A whole set of recovery words that is nobody's here.
pub(crate) const NOBODYS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                       abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                       abandon abandon abandon art";

/// A line of the service `kind` at `at`.
fn a_line(kind: kotton_wire::ipc::OperatedService, at: &str) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    kotton_wire::line::InstanceLine::new(kind, at, key).unwrap().to_text()
}

pub(crate) fn words(words: &str) -> PromptAnswer {
    PromptAnswer::Words(SecretText::new(words))
}

/// Ana made at the window of `device`, with a file kept at `host`: her words, her id and the
/// host's line.
pub(crate) async fn ana_with_a_host(
    device: &crate::vault::RunningDevice,
    window: &mut Window,
    host: &crate::vault::RunningVault,
) -> (String, String, String) {
    let offer = welcome_ana(window).await;
    window.answer(offer, PromptAnswer::Now).await;
    let (shown, asked) = window.asked().await;
    let hers = asked["RecoveryWords"]["words"].as_str().expect("the words").to_owned();
    window.answer(shown, PromptAnswer::Seen).await;
    let ana = device.daemon.users().ids().remove(0);
    let mut client = kotton::KottonClient::connect_to((*device.ipc).clone()).await.expect("connect");
    client.unlock_with_pin(&ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    let (mut client, host) = crate::vault::enrol_vault(client, host, &ana, "vault").await;
    client.write_file(&ana, "notes.txt", NOTE).await.expect("write");
    let (job, drives) = client.sync_drives(&ana).await.expect("sync");
    assert_eq!(drives, 1, "her host keeps her drive");
    client.sync_await(&ana, job, 60).await.expect("synced");
    (hers, ana, host.line())
}

/// Answer `id`, and read the next question, which is `want`.
pub(crate) async fn then(window: &mut Window, id: u64, answer: PromptAnswer, want: Value) -> u64 {
    window.answer(id, answer).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, want);
    id
}

/// Answer the questions a recovery needs, from the one that asks for the words, and read that the
/// daemon is working. The person is somewhere else than at home.
async fn all_three(window: &mut Window, id: u64, hers: &str, line: &str) {
    let id = then(window, id, words(hers), json!("HostWhere")).await;
    let id = then(window, id, PromptAnswer::Elsewhere, host_line(Value::Null, Value::Null)).await;
    let line = PromptAnswer::Line(line.to_owned());
    let id = then(window, id, line, json!({ "NewPassphrase": { "why_asked": "GetItBack", "refused": null } })).await;
    then(window, id, typed(NEW_PASSPHRASE), json!({ "Working": { "doing": "AskingYourHost" } })).await;
}

/// Read what follows a recovery that went well, and answer it: `name` is what Ana is called,
/// and `coming` whether her things are still to come. With her host off both they are, and she is
/// told that it was from this computer alone.
pub(crate) async fn came_back(window: &mut Window, name: &str, things: bool, coming: bool) {
    assert_eq!(window.asked().await.1, json!({ "Working": { "doing": "BringingThingsBack" } }));
    let (id, asked) = window.asked().await;
    let said = &asked["Recovered"];
    assert_eq!((&said["name"], &said["words_retired"], &said["still_coming"]), (&json!(name), &json!(0), &json!(coming)));
    assert_eq!(said["alone"], if coming { json!(true) } else { Value::Null }, "{asked}");
    assert_eq!(said["things"].as_u64().is_some_and(|n| n > 0), things, "{asked}");
    window.answer(id, PromptAnswer::Seen).await;
}

/// The question of the host's line, where what was typed before was `refused` and the network was
/// `looked` through.
pub(crate) fn host_line(refused: Value, looked: Value) -> Value {
    json!({ "HostLine": { "refused": refused, "looked": looked } })
}

/// The question of the words with nothing typed yet.
pub(crate) fn empty_words() -> Value {
    json!({ "RecoverWords": { "words": "", "refused": null } })
}

/// **A person who lost the device they were made on gets their identity back at another
/// window**, from the welcome, with the words and the host's line, is greeted by the name that
/// came back with their things, and goes on to their desk. A word that is not one is named by
/// its number, with what was typed kept; words that are no set, a line that is not a whole
/// host's line and a weak passphrase are each asked again, with nobody dialled. The passphrase
/// never comes back down, and the words only in the question that asks for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_person_who_lost_their_device_gets_their_identity_back_at_another_window() {
    use kotton_wire::ipc::OperatedService::{Relay, Vault};
    crate::common::init_crypto();
    let host = crate::vault::spawn_vault("vault").await;
    let (hers, ana, line) = {
        let device = crate::vault::spawn_device("the device she loses").await;
        let mut window = Window::open(&device.daemon).await;
        ana_with_a_host(&device, &mut window, &host).await
    };

    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let (id, asked) = window.asked().await;
    assert!(asked.get("Welcome").is_some(), "{asked}");
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;

    let mut wrong: Vec<&str> = hers.split_whitespace().collect();
    wrong[6] = "kotton";
    let wrong = wrong.join(" ");
    let refused = json!({ "RecoverWords": { "words": wrong, "refused": { "NotAWord": { "number": 7 } } } });
    let id = then(&mut window, id, words(&wrong), refused).await;
    let no_set = NOBODYS.replace("art", "abandon");
    let refused = json!({ "RecoverWords": { "words": no_set, "refused": "DoNotFit" } });
    let mut id = then(&mut window, id, words(&no_set), refused).await;

    id = then(&mut window, id, words(&hers), json!("HostWhere")).await;
    id = then(&mut window, id, PromptAnswer::Elsewhere, host_line(Value::Null, Value::Null)).await;
    let headless = line.rsplit_once("vault:").expect("a host's line").1.to_owned();
    for (given, why) in [
        (a_line(Relay, "http://203.0.113.9:7700"), "AnotherKind"),
        (a_line(Vault, "host.example:7710"), "NoAddress"),
        (line[..line.len() - 3].to_owned(), "NotWhole"),
        (headless, "NotWhole"),
        (format!("my host: {line}"), "NotWhole"),
        (String::new(), "NotWhole"),
    ] {
        id = then(&mut window, id, PromptAnswer::Line(given), host_line(json!(why), Value::Null)).await;
    }
    let passphrase = |refused: Value| json!({ "NewPassphrase": { "why_asked": "GetItBack", "refused": refused } });
    let id = then(&mut window, id, PromptAnswer::Line(line.clone()), passphrase(Value::Null)).await;
    let id = then(&mut window, id, typed("weak"), passphrase(json!("Weak"))).await;
    assert!(env.daemon.runtime().recovery_dials.came("").is_empty(), "the host was dialled before all three were in hand");
    assert_eq!(people(&env), [], "somebody was made before all three were in hand");

    then(&mut window, id, typed(NEW_PASSPHRASE), json!({ "Working": { "doing": "AskingYourHost" } })).await;
    came_back(&mut window, "Ana", true, false).await;
    window.the_desk().await;
    assert_eq!(people(&env).into_iter().map(|(id, _)| id).collect::<Vec<_>>(), std::slice::from_ref(&ana));
    env.client.unlock_with_pin(&ana, NEW_PASSPHRASE).await.expect("her own terminal unlocks");
    assert_eq!(env.client.read_file(&ana, "notes.txt").await.expect("her file"), NOTE);
    for frame in window.every_frame() {
        assert!(!frame.contains(NEW_PASSPHRASE), "the passphrase came back down");
        assert!(!frame.contains(&hers) || frame.contains("RecoverWords"), "the words are in another question");
    }
}

/// **After a recovery the window asks how the drive is held, and nothing answers for the person**: the
/// card that adds it is raised over the desk with no app asking. Closed, the drive waits, and it is
/// asked again when they are next in; answered, it is added, and asked no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn after_a_recovery_the_window_asks_how_the_drive_is_held_until_it_is_answered() {
    use kotton_wire::{DriveCardAnswer, DriveHolds};
    crate::common::init_crypto();
    let host = crate::vault::spawn_vault("vault").await;
    let (hers, ana, line) = {
        let device = crate::vault::spawn_device("the device she loses").await;
        let mut window = Window::open(&device.daemon).await;
        ana_with_a_host(&device, &mut window, &host).await
    };
    let mut env = TestEnv::spawn().await;
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let (id, _) = window.asked().await;
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    all_three(&mut window, id, &hers, &line).await;
    came_back(&mut window, "Ana", true, false).await;

    let keeps = |status: kotton_wire::ipc::DeviceStatus| status.drives.into_iter().find(|d| d.name == "personal").expect("it is listed").keeps;
    for answer in [DriveCardAnswer::Closed, DriveCardAnswer::Add(DriveHolds::All)] {
        let desk = window.the_desk().await;
        let raised = window.next("DriveCardRaise").await;
        let card = json!({ "Add": { "name": "personal", "kept_by": "vault", "keeps_unsent": false, "after_recovery": true } });
        assert_eq!(raised, json!({ "id": raised["id"], "handle": desk, "card": card }));
        let id = raised["id"].as_u64().unwrap();
        let adds = answer != DriveCardAnswer::Closed;
        window.say(kotton_wire::CompositorEvent::DriveCardAnswered { id, answer }).await;
        env.client.unlock_with_pin(&ana, NEW_PASSPHRASE).await.expect("her own terminal unlocks");
        match adds {
            true => {
                let holds = async {
                    while keeps(env.client.status(&ana).await.expect("status")) != Some(kotton_wire::ipc::PinValue::Whole) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(60), holds).await.expect("it is added");
            }
            false => assert_eq!(keeps(env.client.status(&ana).await.expect("status")), None),
        }
        env.client.lock_custody(&ana).await.expect("she locks");
        let (id, asked) = window.asked().await;
        assert!(asked.get("Unlock").is_some(), "{asked}");
        window.answer(id, typed(NEW_PASSPHRASE)).await;
    }
    window.the_desk().await;
    assert!(window.next_within("DriveCardRaise", Duration::from_secs(2)).await.is_none(), "it is asked once answered");
}

/// **An address nothing answers at is said as a host not reached**, and *again* asks it once
/// more with what was given. *Back* goes to the line, then the words, still filled in, then the
/// welcome. Nobody was made.
#[tokio::test]
#[serial_test::serial]
async fn a_host_nothing_answers_as_is_said_and_every_step_goes_back_to_the_one_before() {
    let env = TestEnv::spawn().await;
    let mut window = Window::open(&env.daemon).await;
    let (id, _) = window.asked().await;
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    all_three(&mut window, id, NOBODYS, &a_line(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9")).await;

    let not_reached = json!({ "RecoverStopped": { "why": "NotReached" } });
    let (id, asked) = window.asked().await;
    assert_eq!(asked, not_reached);
    then(&mut window, id, PromptAnswer::Again, json!({ "Working": { "doing": "AskingYourHost" } })).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, not_reached);
    assert_eq!(env.daemon.runtime().recovery_dials.came("").len(), 2, "one dial each time it was asked");

    let id = then(&mut window, id, PromptAnswer::Back, host_line(Value::Null, Value::Null)).await;
    let filled = json!({ "RecoverWords": { "words": NOBODYS, "refused": null } });
    let id = then(&mut window, id, PromptAnswer::Back, filled).await;
    then(&mut window, id, PromptAnswer::Back, json!({ "Welcome": { "refused": null } })).await;
    assert_eq!(people(&env), []);
}

/// **Good words at a host that answers and holds nothing for them are said as that**, and not as
/// a host not reached; *again* asks for the words, still filled in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn good_words_at_a_host_that_holds_nothing_for_them_are_said_as_that() {
    crate::common::init_crypto();
    let host = crate::vault::spawn_vault("vault").await;
    let line = {
        let device = crate::vault::spawn_device("somebody else's device").await;
        let mut window = Window::open(&device.daemon).await;
        ana_with_a_host(&device, &mut window, &host).await.2
    };
    let env = TestEnv::spawn().await;
    let mut window = Window::open(&env.daemon).await;
    let (id, _) = window.asked().await;
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    all_three(&mut window, id, NOBODYS, &line).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, json!({ "RecoverStopped": { "why": "NothingForTheseWords" } }));
    let filled = json!({ "RecoverWords": { "words": NOBODYS, "refused": null } });
    then(&mut window, id, PromptAnswer::Again, filled).await;
    assert_eq!(people(&env), []);
}

/// Lock Ana from her own terminal, and read the unlock her window then asks: its id, and it.
async fn locked(device: &crate::vault::RunningDevice, window: &mut Window, ana: &str) -> (u64, Value) {
    let mut client = kotton::KottonClient::connect_to((*device.ipc).clone()).await.expect("connect");
    client.unlock_with_pin(ana, TEST_PASSPHRASE).await.expect("her own terminal unlocks");
    client.lock_custody(ana).await.expect("and locks");
    let unlock = json!({ "Unlock": { "name": "Ana", "refused": null } });
    loop {
        let (id, asked) = window.asked().await;
        if asked == unlock {
            return (id, unlock);
        }
    }
}

/// **The unlock is of one person, and so is a recovery begun at it.** Somebody else's words, good
/// ones at the host they name, get nobody back there: she is asked where she is, as for any words,
/// since hers may be newer than the device, and there is said to be nothing for them once the host
/// has answered. With the host off it is said that it was not reached. Somewhere else than at home
/// no network is asked; the host is dialled for her alone, and nobody is put on the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn another_persons_words_at_an_unlock_get_nobody_back_once_the_host_is_asked() {
    crate::common::init_crypto();
    let host = crate::vault::spawn_vault("vault").await;
    let (theirs, them, line) = {
        let device = crate::vault::spawn_device("somebody else's device").await;
        let mut window = Window::open(&device.daemon).await;
        ana_with_a_host(&device, &mut window, &host).await
    };
    let device = crate::vault::spawn_device("her device").await;
    let mut window = Window::open(&device.daemon).await;
    let (_, ana, _) = ana_with_a_host(&device, &mut window, &host).await;
    let (id, _) = locked(&device, &mut window, &ana).await;

    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    let room = kotton_peer::local_network::Room::new();
    device.daemon.runtime().use_local_network(std::sync::Arc::new(room.clone()));
    let mut heard = kotton_peer::local_network::LocalNetwork::hear(&room, "127.0.0.1/8".parse().unwrap());
    let nothing = || json!({ "RecoverStopped": { "why": "NothingForTheseWords" } });
    all_three(&mut window, id, &theirs, &line).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, nothing());

    host.stop().await;
    let filled = json!({ "RecoverWords": { "words": theirs, "refused": null } });
    let id = then(&mut window, id, PromptAnswer::Again, filled).await;
    let id = then(&mut window, id, words(&theirs), host_line(Value::Null, Value::Null)).await;
    let passphrase = json!({ "NewPassphrase": { "why_asked": "GetItBack", "refused": null } });
    let id = then(&mut window, id, PromptAnswer::Line(line), passphrase).await;
    then(&mut window, id, typed(NEW_PASSPHRASE), json!({ "Working": { "doing": "AskingYourHost" } })).await;
    assert_eq!(window.asked().await.1, json!({ "RecoverStopped": { "why": "NotReached" } }));
    // The room gives no word once it is gone: nothing was announced in it.
    device.daemon.runtime().use_local_network(std::sync::Arc::new(kotton_peer::local_network::Mdns));
    drop(room);
    assert_eq!(heard.next().await, None, "the network was asked for a host");
    let dials = &device.daemon.runtime().recovery_dials;
    assert!(!dials.came(&ana).is_empty(), "the host was not asked");
    for who in ["", them.as_str()] {
        assert!(dials.came(who).is_empty(), "the host was dialled for somebody else");
    }
    assert_eq!(device.daemon.users().ids(), [ana], "somebody was put on her device");
}

/// **A person whose host is off gets back in from the unlock, and is told that their things are
/// still to come**, and not that none did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_person_whose_host_is_off_is_told_that_their_things_are_still_coming() {
    crate::common::init_crypto();
    let host = crate::vault::spawn_vault("vault").await;
    let device = crate::vault::spawn_device("the device she still has").await;
    let mut window = Window::open(&device.daemon).await;
    let (hers, ana, line) = ana_with_a_host(&device, &mut window, &host).await;
    let (id, _) = locked(&device, &mut window, &ana).await;
    host.stop().await;
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    all_three(&mut window, id, &hers, &line).await;
    came_back(&mut window, "Ana", false, true).await;
}

/// **A person who forgot their passphrase gets back in from the unlock** with their words, on the
/// device that still holds them: greeted by their name, under the passphrase they chose and
/// under the old one no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_person_who_forgot_their_passphrase_gets_back_in_from_the_unlock() {
    crate::common::init_crypto();
    let host = crate::vault::spawn_vault("vault").await;
    let device = crate::vault::spawn_device("the device she still has").await;
    let mut window = Window::open(&device.daemon).await;
    let (hers, ana, line) = ana_with_a_host(&device, &mut window, &host).await;
    let (id, unlock) = locked(&device, &mut window, &ana).await;
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    let id = then(&mut window, id, PromptAnswer::Back, unlock.clone()).await;
    let id = then(&mut window, id, PromptAnswer::AnotherWay, empty_words()).await;
    all_three(&mut window, id, &hers, &line).await;
    came_back(&mut window, "Ana", false, false).await;
    assert_eq!(window.asked().await.1, json!("NoDesk"), "she is in, and there is no desk here to start");

    let mut client = kotton::KottonClient::connect_to((*device.ipc).clone()).await.expect("connect");
    client.unlock_with_pin(&ana, NEW_PASSPHRASE).await.expect("the passphrase she chose");
    assert_eq!(client.read_file(&ana, "notes.txt").await.expect("her file"), NOTE);
    let old = client.unlock_with_pin(&ana, TEST_PASSPHRASE).await;
    assert!(!matches!(old, Ok(kotton::PinUnlock::Unlocked)), "the old passphrase opens her still");
}
