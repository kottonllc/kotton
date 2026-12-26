// SPDX-License-Identifier: AGPL-3.0-or-later
//! An app reads what a person keeps, and nothing beside what it was granted.
//!
//! What is real: `kotton keep`, a process of its own; the person's store, sealed on disk; the
//! `kotton-runner` the daemon starts, a process of its own; and the component it runs, built
//! from Rust (`tests/fixtures/files-probe`). What is not: the daemon is the real code run
//! inside this process and not as `kuserd`, and the person is made, and the app installed and launched, through the
//! client library.
//!
//! No `kuid` is beside this daemon, so it starts no window and the app has none: what the app
//! commits to its surface comes back in the launch's answer.
//!
//! Three run a desk too, with a window that a test plays: the desk is a small component
//! made here, and the app it asks for is the same probe, put beside the daemon and installed by
//! nobody.
//!
//! These hold the clause *never weaken capability confinement*.

#[path = "../../../core/wasm/tests/guest/mod.rs"]
#[allow(dead_code)] // Of the apps it makes, only one that acts on an input event is wanted here.
mod guest;

use std::path::Path;
use std::time::Duration;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use kotton_wire::ipc::SecretText;
use kotton_wire::{CompositorEvent, PromptAnswer, SurfaceHandle};
use serde_json::Value;

use crate::common::cli::{said, Cli};
use crate::common::window::{put_a_desk_at, Window};
use crate::common::{InstallApprovingAll as _, TestEnv, TEST_PASSPHRASE};

const USER: &str = "alice";

/// The folder the probe's manifest asks to read.
const GRANTED: &str = "Notebook";
/// The files in it: one at its root, holding every byte value there is, and one nested.
const NOTE: &str = "today.txt";
const NESTED: &str = "2026/lake.txt";
const NESTED_BYTES: &[u8] = b"a lake, nested a folder down\n";
/// A folder kept beside it, which the probe is granted nothing of.
const UNGRANTED: &str = "Diary";
const SECRET: &str = "secret.txt";
const SECRET_BYTES: &[u8] = b"for nobody's app to read\n";

fn note_bytes() -> Vec<u8> {
    (0..=u8::MAX).collect()
}

/// The probe as `just test` builds it, or a failure that says how to.
fn probe() -> (String, Vec<u8>) {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/files-probe/manifest.toml");
    let manifest = std::fs::read_to_string(&manifest).expect("the probe's manifest");
    let wasm = Path::new(env!("FILES_PROBE_WASM"));
    let wasm = std::fs::read(wasm).unwrap_or_else(|e| {
        panic!(
            "the files probe is not built ({}: {e}). Build it from the repository root: cargo build --locked \
             --release --target wasm32-wasip2 --manifest-path tests/fixtures/files-probe/Cargo.toml",
            wasm.display()
        )
    });
    (manifest, wasm)
}

/// A daemon whose apps run in the real runner, a person on it who has kept both folders with
/// `kotton keep`, and the probe installed with their approval to read one. The probe's id is
/// the second of the pair.
async fn a_person_who_keeps_two_folders() -> (TestEnv, String) {
    a_person_whose_probe_asks(|manifest| manifest).await
}

/// [`a_person_who_keeps_two_folders`], with the probe's manifest as `asks` makes it.
async fn a_person_whose_probe_asks(asks: impl Fn(String) -> String) -> (TestEnv, String) {
    let (manifest, wasm) = probe();
    let manifest = asks(manifest);
    let mut env = TestEnv::spawn_with_real_runner().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, env.client.session_token.as_deref().expect("create_user binds a session"));

    let home = tempfile::tempdir().expect("the person's own computer");
    for (folder, file, bytes) in [
        (GRANTED, NOTE, note_bytes().as_slice()),
        (GRANTED, NESTED, NESTED_BYTES),
        (UNGRANTED, SECRET, SECRET_BYTES),
    ] {
        let path = home.path().join(folder).join(file);
        std::fs::create_dir_all(path.parent().expect("a file is in a folder")).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    for folder in [GRANTED, UNGRANTED] {
        let folder = home.path().join(folder);
        let kept = cli.run(&["keep", "--user", USER, folder.to_str().expect("a UTF-8 path")]);
        assert!(kept.status.success(), "`kotton keep` failed.\n{}", said(&kept));
    }

    let (app_id, _, _) = env
        .client
        .app_install_approving_all(USER, manifest, wasm)
        .await
        .expect("install the probe, approving what its manifest asks");
    (env, app_id)
}

/// Launch the probe to read `names`, and return what it reported.
async fn asked_to_read(env: &mut TestEnv, app_id: &str, names: &[&str]) -> Value {
    let args = names.iter().map(|name| ("read".to_string(), name.to_string())).collect();
    let launched = env.client.app_launch(app_id, args).await.expect("the probe launches");
    let patch = launched.patches.first().expect("the probe commits its report as it launches");
    let report: Value = serde_json::from_slice(&patch[1..]).expect("the report is JSON after its format byte");
    assert_eq!(report["directories"], 1, "one grant is one directory: {report}");
    let answered: Vec<&str> = report["reads"].as_array().unwrap().iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(answered, names, "the probe answers for each name it was given: {report}");
    report
}

/// **The bytes an app reads are the bytes the person kept**, in the folder it was granted and
/// in a folder inside that one, and they are what the person's own read of the file answers. The
/// probe asks for 100 bytes at a time, so the first file is read in three ranges.
///
/// Multi-threaded because `Cli::run` blocks until its child exits, and the daemon the child
/// talks to is in this process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_reads_the_bytes_a_person_kept() {
    let (mut env, app_id) = a_person_who_keeps_two_folders().await;

    let report = asked_to_read(&mut env, &app_id, &[NOTE, NESTED]).await;
    for (i, (name, kept)) in [(NOTE, note_bytes()), (NESTED, NESTED_BYTES.to_vec())].into_iter().enumerate() {
        assert_eq!(report["reads"][i]["bytes"], serde_json::json!(kept), "{name}: {report}");
        let own = env.client.read_file(USER, &format!("/{GRANTED}/{name}")).await.expect("the person's own read");
        assert_eq!(own, kept, "{name}, as the person reads it");
    }
    assert_eq!(report["reads"][0]["ranges"], 3, "{report}");
    assert_eq!(report["reads"][1]["ranges"], 1, "{report}");
}

/// **A file outside the granted folder is not an app's to read**, by a name that climbs out of
/// the folder or by its place in the person's tree. The file is there, and the person reads it.
///
/// The sandbox resolves each of these names beneath the folder's handle, so what the daemon is
/// asked for is a path inside the folder, and nothing is found there. The daemon's own check of
/// a path against the grant is therefore not reached here. `files_call_tests` in
/// `core/app/src/daemon/apps.rs` holds it, in
/// `a_files_call_reaches_the_tree_only_inside_the_instances_grant` and
/// `a_read_grant_does_not_write`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_reads_no_file_outside_the_folder_it_was_granted() {
    let (mut env, app_id) = a_person_who_keeps_two_folders().await;
    let secret = format!("/{UNGRANTED}/{SECRET}");
    assert_eq!(env.client.read_file(USER, &secret).await.expect("the person's own read"), SECRET_BYTES);

    let climbing = format!("..{secret}");
    let nested = format!("2026/../..{secret}");
    // The last name is inside the grant, so an error before it is not an app that reads nothing.
    let report = asked_to_read(&mut env, &app_id, &[&climbing, &nested, &secret, NESTED]).await;
    for i in 0..3 {
        assert!(report["reads"][i]["error"].is_string(), "read a file it was not granted: {report}");
        assert!(report["reads"][i].get("bytes").is_none(), "{report}");
    }
    assert_eq!(report["reads"][3]["bytes"], serde_json::json!(NESTED_BYTES), "{report}");
}

/// Launch the probe to do each of `acts`, and return what each answered.
async fn asked_to_do(env: &mut TestEnv, app_id: &str, acts: &[(&str, &str)]) -> Vec<Value> {
    let args = acts.iter().map(|(act, name)| (act.to_string(), name.to_string())).collect();
    let launched = env.client.app_launch(app_id, args).await.expect("the probe launches");
    let patch = launched.patches.first().expect("the probe commits its report as it launches");
    let report: Value = serde_json::from_slice(&patch[1..]).expect("the report is JSON after its format byte");
    let answered = report["acts"].as_array().unwrap_or_else(|| panic!("nothing was done: {report}")).clone();
    assert_eq!(answered.len(), acts.len(), "{report}");
    answered
}

/// **An app the person gave their whole tree deletes a folder, lists what was deleted, and puts
/// it back**, through the real runner: at its place, beside what is there now, and never over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_given_the_whole_tree_puts_back_what_it_deleted() {
    let (mut env, app_id) = a_person_whose_probe_asks(|manifest| {
        let folder = r#""files.read" = ["/Notebook"]"#;
        assert!(manifest.contains(folder), "{manifest}");
        manifest.replace(folder, "\"files.read\" = [\"/\"]\n\"files.write\" = [\"/\"]")
    })
    .await;
    let (note, nested, secret) =
        (format!("{GRANTED}/{NOTE}"), format!("{GRANTED}/{NESTED}"), format!("{UNGRANTED}/{SECRET}"));
    let beside = format!("{note}>today 2.txt");
    let (both, one_unknown) = (format!("{nested}|{note}"), format!("{nested}|del-none"));
    let did = asked_to_do(
        &mut env,
        &app_id,
        &[
            ("delete-dir", GRANTED),
            ("deleted", ""),
            ("put-back", &one_unknown),
            ("delete-now", &one_unknown),
            ("put-back", &both),
            ("replace", &note),
            ("put-back", &note),
            ("put-back", &beside),
            ("delete", &secret),
            ("delete-now", &secret),
            ("put-back", &secret),
            ("deleted", ""),
        ],
    )
    .await;
    let errors: Vec<_> = did.iter().map(|act| act.get("error").and_then(Value::as_str)).collect();
    let (taken, gone) = (format!("already exists: {note}"), format!("not found: {secret}"));
    let (taken, gone, unknown) = (Some(&*taken), Some(&*gone), Some("not found: del-none"));
    let expected = [None, None, unknown, unknown, None, None, taken, None, None, None, gone, None];
    assert_eq!(errors, expected, "{did:?}");
    let mut listed: Vec<&str> = did[1]["names"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    listed.sort_unstable();
    assert_eq!(listed, [nested.as_str(), note.as_str()]);
    assert_eq!(did[11]["names"], serde_json::json!([]), "{did:?}");

    for (path, bytes) in [
        (nested, NESTED_BYTES.to_vec()),
        (note, b"replaced".to_vec()),
        (format!("{GRANTED}/today 2.txt"), note_bytes()),
    ] {
        let own = env.client.read_file(USER, &format!("/{path}")).await.expect("the person's own read");
        assert_eq!(own, bytes, "{path}");
    }
    env.client.read_file(USER, &format!("/{secret}")).await.expect_err("a file let go of was read");
}

/// **An app granted a folder is told nothing of what was deleted**, a file it deleted from that
/// folder itself among it: the three calls answer the same refusal before the delete and after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_granted_a_folder_is_told_nothing_of_what_was_deleted() {
    let (mut env, app_id) = a_person_whose_probe_asks(|manifest| {
        format!("{manifest}\"files.write\" = [\"/{GRANTED}\"]\n")
    })
    .await;
    let asks = [("deleted", ""), ("put-back", NESTED), ("delete-now", NESTED)];
    let mut acts = asks.to_vec();
    acts.push(("delete", NESTED));
    acts.extend(asks);
    let did = asked_to_do(&mut env, &app_id, &acts).await;
    assert_eq!(did[3].get("error"), None, "its own file was not deleted: {did:?}");
    for answer in &did[..3] {
        let error = answer["error"].as_str().unwrap_or_else(|| panic!("it was answered: {answer}"));
        assert!(error.starts_with("permission denied: "), "{error}");
    }
    assert_eq!(did[4..], did[..3]);
}

/// **The runner that read the file is confined by the kernel.** The daemon's confinement ends
/// by installing a seccomp filter, after the Landlock rules and only if they held, so a runner
/// under one more filter than this process, which started it, is under both.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runner_an_app_reads_through_is_confined_by_the_kernel() {
    let (mut env, app_id) = a_person_who_keeps_two_folders().await;
    let report = asked_to_read(&mut env, &app_id, &[NOTE]).await;
    assert_eq!(report["reads"][0]["bytes"], serde_json::json!(note_bytes()), "{report}");

    let field = |status: &str, name: &str| -> Option<String> {
        status.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':')).map(|v| v.trim().to_string())
    };
    let filters = |status: &str| -> u32 {
        field(status, "Seccomp_filters").and_then(|n| n.parse().ok()).expect("the kernel counts seccomp filters")
    };
    let this = std::fs::read_to_string("/proc/self/status").expect("this process's status");
    let runners: Vec<String> = std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|p| std::fs::read_to_string(p.path().join("status")).ok())
        .filter(|s| field(s, "Name").as_deref() == Some("kotton-runner"))
        .filter(|s| field(s, "PPid") == Some(std::process::id().to_string()))
        .collect();
    assert!(!runners.is_empty(), "the daemon keeps the probe's runner, and none is a child of this process");
    for status in &runners {
        assert_eq!(field(status, "NoNewPrivs").as_deref(), Some("1"), "{status}");
        assert_eq!(field(status, "Seccomp").as_deref(), Some("2"), "{status}");
        assert_eq!(filters(status), filters(&this) + 1, "{status}");
    }
}

// ── An app that ships beside the daemon, asked for by the desk ───────────────

/// The probe's id, as its manifest has it.
const PROBE: &str = "sh.kotton.test-files-probe";

/// Long enough to say that nothing was started.
const A_WHILE: Duration = Duration::from_secs(2);

/// A desk that asks for `app` with `args` at every input event on its surface, through the
/// contract's `apps`. It imports nothing else a desk may be given.
fn a_desk_that_asks_for(app: &str, args: &[(&str, &str)]) -> Vec<u8> {
    /// Where the words begin in the desk's memory, below what its allocator hands out.
    const WORDS: usize = 1024;
    let mut words = String::new();
    let mut put = |word: &str| {
        let at = WORDS + words.len();
        words.push_str(word);
        [at as u32, word.len() as u32]
    };
    let [app_at, app_len] = put(app);
    let table: Vec<u32> = args.iter().flat_map(|(key, value)| [put(key), put(value)]).flatten().collect();
    let table_at = (WORDS + words.len()).next_multiple_of(4);
    let table: String = table.iter().flat_map(|word| word.to_le_bytes()).map(|byte| format!("\\{byte:02x}")).collect();
    let imports = format!(
        r#"(import "kotton:app/apps" "launch-with-args" (func $ask (param i32 i32 i32 i32 i32 i32 i32 i32)))
           (data (i32.const {WORDS}) "{words}")
           (data (i32.const {table_at}) "{table}")"#
    );
    let asks = format!(
        "(call $ask (i32.const {app_at}) (i32.const {app_len}) (i32.const 0) (i32.const 0) (i32.const 0) \
         (i32.const {table_at}) (i32.const {}) (global.get $ret))",
        args.len()
    );
    guest::app_on_input(&imports, &asks)
}

/// A daemon with a desk and the probe beside it, and a person who has kept two files, is in at
/// the window, and has given the probe nothing. Answers the desk's surface too.
async fn a_person_at_their_desk() -> (TestEnv, Cli, Window, SurfaceHandle) {
    let mut env = TestEnv::spawn_with_real_runner().await;
    put_a_desk_at(&env.desk);
    let desk = a_desk_that_asks_for(PROBE, &[("list", ""), ("read", NOTE)]);
    std::fs::write(env.desk.join("app.wasm"), desk).expect("the desk's program");
    let (manifest, wasm) = probe();
    let ships = env.desk.with_file_name("apps").join(PROBE);
    std::fs::create_dir_all(&ships).unwrap();
    std::fs::write(ships.join("manifest.toml"), manifest).unwrap();
    std::fs::write(ships.join("app.wasm"), wasm).unwrap();

    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, env.client.session_token.as_deref().expect("create_user binds a session"));
    for (file, bytes) in [(NOTE, note_bytes().as_slice()), (NESTED, NESTED_BYTES)] {
        env.client.write_file(USER, &format!("/{GRANTED}/{file}"), bytes).await.expect("the person keeps a file");
    }
    let mut window = Window::open(&env.daemon).await;
    let asked = asked_to_unlock(&mut window).await;
    let desk = let_in(&mut window, asked).await;
    (env, cli, window, desk)
}

/// The window's question for the person's passphrase.
async fn asked_to_unlock(window: &mut Window) -> u64 {
    let (id, asked) = window.asked().await;
    assert!(asked["Unlock"].is_object(), "{asked}");
    id
}

/// Answer it, and return their desk's surface once the desk has drawn on it: an event for an app
/// that is still starting reaches nobody.
async fn let_in(window: &mut Window, asked: u64) -> SurfaceHandle {
    window.answer(asked, PromptAnswer::Typed(SecretText::new(TEST_PASSPHRASE))).await;
    let desk = window.the_desk().await;
    let drawn = window.next("SurfaceCommit").await;
    assert_eq!(drawn["handle"], serde_json::to_value(desk).unwrap(), "{drawn}");
    desk
}

/// Press a key at `surface`. At the desk's it has the desk ask for the probe, and at the probe's it
/// has the probe list and read again what it was launched to.
async fn press(window: &Window, surface: SurfaceHandle) {
    let event = kotton_wire::ipc::types::InputEventPayload::Key {
        key: "a".into(),
        pressed: true,
        shift: false,
        ctrl: false,
        alt: false,
    };
    window.say(CompositorEvent::SurfaceInputEvent { handle: surface, event }).await;
}

/// Give the probe what its manifest asks, by its id, as the person does at their terminal.
fn give_the_probe_what_it_asks(cli: &Cli) {
    let shown = cli.run(&["app", "--user", USER, "sideload", PROBE]);
    assert!(shown.status.success(), "{}", said(&shown));
    let shown = said(&shown);
    for line in ["ships with Kotton", GRANTED, "To approve:  app sideload sh.kotton.test-files-probe --approve\n"] {
        assert!(shown.contains(line), "the preview says nothing of `{line}`:\n{shown}");
    }
    let given = cli.run(&["app", "--user", USER, "sideload", PROBE, "--approve"]);
    assert!(given.status.success(), "{}", said(&given));
}

/// The next patch on `surface`, which is the probe's report.
async fn reported(window: &mut Window, surface: &Value) -> Value {
    loop {
        let commit = window.next("SurfaceCommit").await;
        if commit["handle"] == *surface {
            let patch = commit["patch"].as_str().and_then(|text| BASE64_STANDARD.decode(text).ok());
            let patch = patch.expect("a patch is bytes, in base64");
            return serde_json::from_slice(&patch[1..]).expect("the report is JSON after its format byte");
        }
    }
}

/// **The desk opens an app that ships beside the daemon, and the app lists and reads what its
/// person keeps**, in the real runner, with no install and no approval: its first opening gives
/// it what its manifest asks. Asked for again while it is open, its window is brought forward and
/// nothing is started. The grant is theirs to list and to revoke as any other is, and with it
/// revoked the app has no files and does not start, however often it is asked for. Given again by
/// its id at their terminal, it reads them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_desk_opens_an_app_that_ships_and_it_reads_what_its_person_keeps() {
    let (mut env, cli, mut window, desk) = a_person_at_their_desk().await;

    press(&window, desk).await;
    let opened = window.next("SurfaceOpen").await;
    assert_eq!(opened["role"], serde_json::json!("Window"), "{opened}");
    let report = reported(&mut window, &opened["handle"]).await;
    assert_eq!(report["directories"], 1, "one grant is one directory: {report}");
    assert_eq!(report["lists"][0]["entries"], serde_json::json!(["2026", NOTE]), "{report}");
    assert_eq!(report["reads"][0]["bytes"], serde_json::json!(note_bytes()), "{report}");
    let installed = env.client.app_list().await.expect("the person's apps");
    assert!(installed.is_empty(), "opening or giving it installed it: {installed:?}");

    press(&window, desk).await;
    assert_eq!(window.next("SurfaceRestore").await["handle"], opened["handle"]);
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "a second one was started");

    let held = env.client.app_grants(PROBE).await.expect("what it holds");
    let [envelope] = held.envelopes.as_slice() else { panic!("one giving is one grant: {:?}", held.envelopes) };
    let revoked = cli.run(&["grant", "revoke", &envelope.id, "--user", USER]);
    assert!(revoked.status.success(), "{}", said(&revoked));
    assert_eq!(window.next("SurfaceClose").await["handle"], opened["handle"], "its window stayed open");
    for _ in 0..2 {
        press(&window, desk).await;
        let refused = window.next("SurfaceOpen").await["handle"].clone();
        assert_eq!(window.next("SurfaceClose").await["handle"], refused, "it started with its grant revoked");
    }
    let held = env.client.app_grants(PROBE).await.expect("what it holds");
    assert!(held.envelopes.iter().all(|e| e.revoked), "a later opening gave it a grant: {:?}", held.envelopes);

    give_the_probe_what_it_asks(&cli);
    press(&window, desk).await;
    let again = window.next("SurfaceOpen").await["handle"].clone();
    assert_eq!(reported(&mut window, &again).await["reads"][0]["bytes"], serde_json::json!(note_bytes()));
}

/// Whether the daemon has asked the window to close `surface`, by what it has sent so far.
fn is_closed(window: &Window, surface: &Value) -> bool {
    window.every_frame().iter().any(|frame| {
        let frame: Value = serde_json::from_str(frame).expect("a frame is JSON");
        frame["SurfaceClose"]["handle"] == *surface
    })
}

/// **An app whose grant is taken back is closed when the taking back answers**, and reads nothing
/// after. The app ships, is open at the desk, and lists its person's files again at each key. Its
/// grant revoked at their terminal, a file kept after is listed to nobody, and no instance of it
/// runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_whose_grant_is_taken_back_closes_and_reads_nothing_after() {
    let (mut env, cli, mut window, desk) = a_person_at_their_desk().await;
    press(&window, desk).await;
    let opened = window.next("SurfaceOpen").await["handle"].clone();
    reported(&mut window, &opened).await;

    let probe: SurfaceHandle = serde_json::from_value(opened.clone()).expect("a handle");
    env.client.write_file(USER, &format!("/{GRANTED}/before.txt"), b"kept before").await.expect("the person keeps a file");
    press(&window, probe).await;
    let report = reported(&mut window, &opened).await;
    assert_eq!(report["lists"][0]["entries"], serde_json::json!(["2026", "before.txt", NOTE]), "it is reading: {report}");

    let held = env.client.app_grants(PROBE).await.expect("what it holds");
    let revoked = cli.run(&["grant", "revoke", &held.envelopes[0].id, "--user", USER]);
    assert!(revoked.status.success(), "{}", said(&revoked));
    assert!(is_closed(&window, &opened), "the revoke answered with the app's window open");

    env.client.write_file(USER, &format!("/{GRANTED}/after.txt"), b"kept after").await.expect("the person keeps a file");
    press(&window, probe).await;
    assert!(window.next_within("SurfaceCommit", A_WHILE).await.is_none(), "it went on, and listed what was kept after");
}

/// **An app that is uninstalled is closed when the uninstall answers.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_is_uninstalled_closes() {
    let (mut env, app_id) = a_person_who_keeps_two_folders().await;
    let mut window = Window::open(&env.daemon).await;
    asked_to_read(&mut env, &app_id, &[NOTE]).await;
    let opened = window.next("SurfaceOpen").await["handle"].clone();
    assert!(!is_closed(&window, &opened));
    env.client.app_uninstall(&app_id).await.expect("it is uninstalled");
    assert!(is_closed(&window, &opened), "the uninstall answered with the app's window open");
}

/// **With the person locked, the app is not started**: not for the desk they had, which has
/// ended, and not for their terminal. Let in again, their new desk opens it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_person_locked_an_app_that_ships_is_not_started() {
    let (mut env, cli, mut window, desk) = a_person_at_their_desk().await;
    give_the_probe_what_it_asks(&cli);
    env.client.lock_custody(USER).await.expect("they lock");
    let asked = asked_to_unlock(&mut window).await;

    press(&window, desk).await;
    env.client.app_launch(PROBE, vec![]).await.expect_err("it was launched for a person who had locked");
    assert!(window.next_within("SurfaceOpen", A_WHILE).await.is_none(), "an app was started for a locked person");

    let desk = let_in(&mut window, asked).await;
    press(&window, desk).await;
    let opened = window.next("SurfaceOpen").await["handle"].clone();
    assert_eq!(reported(&mut window, &opened).await["directories"], 1);
}
