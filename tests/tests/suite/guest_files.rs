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
mod across;
pub(crate) mod drive_card;

use std::path::Path;
use std::time::Duration;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use kotton_wire::ipc::SecretText;
use kotton_wire::{CompositorEvent, OutsideAnswer, PromptAnswer, SurfaceHandle};
use serde_json::{json, Value};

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
    a_person_with_the_probe(asks, true).await
}

/// [`a_person_whose_probe_asks`], where a storage keeps the tree both folders are in only if
/// `stored`: with none the probe is told of the device's own drive alone.
async fn a_person_with_the_probe(asks: impl Fn(String) -> String, stored: bool) -> (TestEnv, String) {
    let (manifest, wasm) = probe();
    let manifest = asks(manifest);
    let mut env = TestEnv::spawn_with_real_runner().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    if stored {
        env.a_storage_keeps_personal(USER).await;
    }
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
/// What cannot go back is left and named, and the rest go.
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
    let one_unknown = format!("{nested}|del-none|{note}");
    let one_taken = format!("{note}|{nested}");
    let did = asked_to_do(
        &mut env,
        &app_id,
        &[
            ("delete-dir", GRANTED),
            ("deleted", ""),
            ("put-back", &one_unknown),
            ("replace", &note),
            ("delete", &nested),
            ("put-back", &one_taken),
            ("put-back", &beside),
            ("delete", &secret),
            ("delete-now", &secret),
            ("delete-now", &secret),
            ("put-back", &secret),
            ("deleted", ""),
        ],
    )
    .await;
    assert!(did.iter().all(|act| act.get("error").is_none()), "{did:?}");
    let left: Vec<&Value> = did.iter().filter_map(|act| act.get("left")).collect();
    assert_eq!(left, [&json!(["del-none"]), &json!([note]), &json!([]), &json!([secret])], "{did:?}");
    let mut listed: Vec<&str> = did[1]["names"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    listed.sort_unstable();
    assert_eq!(listed, [nested.as_str(), note.as_str()]);
    assert_eq!(did[11]["names"], json!([]), "{did:?}");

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

/// **An app granted a folder renames a file and a folder in it**, through the real runner. The person
/// reads each at its new name and nothing at the old one, and the folder that was granted, a name that
/// is taken and one that climbs are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_renames_what_is_in_the_folder_it_was_granted() {
    let (mut env, app_id) = a_person_whose_probe_asks(|manifest| {
        format!("{manifest}\"files.write\" = [\"/{GRANTED}\"]\n")
    })
    .await;
    let (folder, file) = NESTED.split_once('/').expect("it is in a folder");
    let asks = [
        (format!("{folder}>last year"), None),
        (format!("last year/{file}>kept.txt"), None),
        (format!("{NOTE}>last year"), Some("already exists")),
        (format!("{folder}>again"), Some("not found")),
        (format!("{NOTE}>../{NOTE}"), Some("permission denied: ")),
        (">Other".to_string(), Some("permission denied: ")),
    ];
    let acts: Vec<_> = asks.iter().map(|(names, _)| ("rename", names.as_str())).collect();
    let did = asked_to_do(&mut env, &app_id, &acts).await;
    for (answer, (names, refused)) in did.iter().zip(&asks) {
        match (answer.get("error").and_then(Value::as_str), refused) {
            (None, None) => {}
            (Some(error), Some(words)) if error.starts_with(words) => {}
            _ => panic!("{names}: {answer}"),
        }
    }
    assert_eq!(env.client.read_file(USER, &format!("/{GRANTED}/last year/kept.txt")).await.expect("at its new name"), NESTED_BYTES);
    assert_eq!(env.client.read_file(USER, &format!("/{GRANTED}/{NOTE}")).await.expect("where it was"), note_bytes());
    env.client.read_file(USER, &format!("/{GRANTED}/{NESTED}")).await.expect_err("nothing is at the old name");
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
    env.a_storage_keeps_personal(USER).await;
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
pub(crate) async fn reported(window: &mut Window, surface: &Value) -> Value {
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

// ── Copies saved out to the computer ─────────────────────────────────────────

/// In the path of every folder a person here picks, so that a trace of where it was is found.
const MARKER: &str = "a-place-of-theirs-7f3a";

/// The probe open in a window, where each key asks to save copies of files, or to bring files in.
struct Saving {
    env: TestEnv,
    app_id: String,
    window: Window,
    surface: SurfaceHandle,
    /// The person's own computer. [`Self::picked`] is a folder in it.
    computer: tempfile::TempDir,
    /// The dialog a key raises.
    pick: &'static str,
}

impl Saving {
    async fn of(named: &[&str]) -> Self {
        let args = named.iter().map(|names| ("export".to_string(), names.to_string())).collect();
        Self::launched(a_person_who_keeps_two_folders().await, args, "SaveInto").await
    }

    /// Where each key asks to bring files into the folder granted, which the probe lists too.
    async fn into_the_folder() -> Self {
        let may_write = |manifest| format!("{manifest}\"files.write\" = [\"/{GRANTED}\"]\n");
        let args = ["import", "list"].map(|asked| (asked.to_string(), String::new())).to_vec();
        Self::launched(a_person_whose_probe_asks(may_write).await, args, "Files").await
    }

    async fn launched((mut env, app_id): (TestEnv, String), args: Vec<(String, String)>, pick: &'static str) -> Self {
        let mut window = Window::open(&env.daemon).await;
        env.client.app_launch(&app_id, args).await.expect("the probe launches");
        let opened = window.next("SurfaceOpen").await["handle"].clone();
        let surface = serde_json::from_value(opened).expect("a handle");
        let computer = tempfile::tempdir().expect("the person's own computer");
        std::fs::create_dir(computer.path().join(MARKER)).unwrap();
        Self { env, app_id, window, surface, computer, pick }
    }

    fn picked(&self) -> std::path::PathBuf {
        self.computer.path().join(MARKER)
    }

    /// Put `files` on the computer, and answer where each is, as the compositor says it.
    fn on_the_computer<'a>(&self, files: impl IntoIterator<Item = (String, &'a [u8])>) -> Vec<String> {
        let put = |(name, bytes): (String, &[u8])| {
            let path = self.picked().join(name);
            std::fs::write(&path, bytes).unwrap();
            path.to_str().unwrap().to_owned()
        };
        files.into_iter().map(put).collect()
    }

    async fn reported(&mut self) -> Value {
        reported(&mut self.window, &json!(self.surface)).await
    }

    /// Answer the dialog that is open, and what the app then says of its transfer at each frame,
    /// until it says that it is over.
    async fn answered(&mut self, id: u64, shown: bool, paths: Vec<String>) -> Vec<Value> {
        self.window.say(CompositorEvent::Picked { id, shown, paths, dropped: 0 }).await;
        let mut said = Vec::new();
        loop {
            let told = self.reported().await;
            assert_eq!(told["told"], json!({"kind": "kotton:transfer-changed", "body": null}), "{told}");
            said.push(told["transfer"].clone());
            if told["transfer"]["state"] == "over" {
                return said;
            }
        }
    }

    /// Press a key, and answer what the app then says and the id of the dialog it raises.
    async fn asks(&mut self) -> (Value, u64) {
        let (pressed, raised) = self.raises().await;
        (pressed, raised["id"].as_u64().expect("a pick has an id"))
    }

    /// [`Self::asks`], with the whole of what the window was sent.
    async fn raises(&mut self) -> (Value, Value) {
        press(&self.window, self.surface).await;
        let pressed = self.reported().await;
        let raised = self.window.next("PickRaise").await;
        assert_eq!((&raised["handle"], &raised["pick"]), (&json!(self.surface), &json!(self.pick)), "{raised}");
        (pressed, raised)
    }
}

fn names_in(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> =
        std::fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

/// Whether any file under `folder` holds `marker`, or has it in its path.
fn holds(folder: &Path, marker: &str) -> bool {
    std::fs::read_dir(folder).into_iter().flatten().flatten().any(|entry| {
        let path = entry.path();
        entry.file_name().to_string_lossy().contains(marker)
            || holds(&path, marker)
            || std::fs::read(&path).is_ok_and(|bytes| bytes.windows(marker.len()).any(|at| at == marker.as_bytes()))
    })
}

/// **A person saves copies of their files out to a folder they pick**, through the real runner,
/// byte for byte. A name taken there stays as it was, and the copy is beside it as `(2)`. Nothing is
/// written beside the folder, the files are still the person's, and the app is told what came of it
/// and not where. The window is told what is saved, by how many and every name. Asked at its launch, which is no act of the person's, or twice in one call, the
/// app is refused.
///
/// Where they picked is in no patch of the app's and no file of the daemon's. That no log line has
/// it is held where the lines are written, by `core/app/src/daemon/transfers.rs` and
/// `core/kuserd/src/surface_proxy.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_are_saved_out_whole_to_the_folder_a_person_picks_and_nowhere_else() {
    let mut saving = Saving::of(&[&format!("{NOTE}|{NESTED}|2026|none.txt"), NOTE]).await;
    let launched = saving.reported().await;
    for refused in launched["asked"].as_array().expect("it asked at its launch") {
        assert!(refused.as_str().is_some_and(|words| words.starts_with("permission denied: ")), "{launched}");
    }
    assert_eq!(launched["transfer"], Value::Null);
    std::fs::write(saving.picked().join(NOTE), "theirs already").unwrap();

    let (pressed, raised) = saving.raises().await;
    let id = raised["id"].as_u64().expect("a pick has an id");
    assert_eq!((&raised["count"], &raised["names"]), (&json!(4), &json!([NOTE, "lake.txt", "2026", "none.txt"])), "{raised}");
    assert_eq!(pressed["asked"][0], Value::Null, "{pressed}");
    assert!(pressed["asked"][1].is_string(), "two asks in one call were taken: {pressed}");
    // One nobody waits on, and one after the pick is answered, move nothing.
    let elsewhere = saving.computer.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let stray = |id| CompositorEvent::Picked { id, shown: true, paths: vec![elsewhere.to_str().unwrap().into()], dropped: 0 };
    saving.window.say(stray(id + 1)).await;
    let said = saving.answered(id, true, vec![saving.picked().to_str().unwrap().into()]).await;
    saving.window.say(stray(id)).await;

    let over = json!({
        "direction": "TransferDirection::SavingOut", "state": "over", "picked": true, "copied": 2, "kept-both": 1,
        "left-out": [["2026", "LeftOutReason::NotAFile"], ["none.txt", "LeftOutReason::NotReadable"]],
        "left-out-count": 2, "cut-short": false, "refused": null,
    });
    assert_eq!(said.last(), Some(&over), "{said:?}");
    assert_eq!(said.len(), 2, "one frame when the pick was answered and one when it was over: {said:?}");

    assert_eq!(names_in(&saving.picked()), ["lake.txt", "today (2).txt", NOTE]);
    let copy = |name: &str| std::fs::read(saving.picked().join(name)).unwrap();
    assert_eq!(copy("lake.txt"), NESTED_BYTES);
    assert_eq!(copy("today (2).txt"), note_bytes());
    assert_eq!(copy(NOTE), b"theirs already");
    assert_eq!(names_in(saving.computer.path()), [MARKER, "elsewhere"]);
    assert!(names_in(&elsewhere).is_empty(), "a pick nobody waited on was written to");
    let own = saving.env.client.read_file(USER, &format!("/{GRANTED}/{NOTE}")).await.expect("the person's own read");
    assert_eq!(own, note_bytes());

    assert!(!saving.window.every_frame().iter().any(|frame| frame.contains(MARKER)), "the app was told where");
    assert!(!holds(&saving.env.base_dir, MARKER), "the daemon kept where");
}

/// **A dialog closed with no pick copies nothing and is told of in one frame**, and so is one that
/// could not be shown, with words for the person. The app may ask again after either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dialog_closed_or_not_shown_copies_nothing() {
    let mut saving = Saving::of(&[NOTE]).await;
    saving.reported().await;
    for (shown, refused) in [(true, Value::Null), (false, json!("This computer has no file picker Kotton can open."))] {
        let (pressed, id) = saving.asks().await;
        assert_eq!(pressed["asked"], json!([null]));
        let said = saving.answered(id, shown, vec![]).await;
        let over = json!({
            "direction": "TransferDirection::SavingOut", "state": "over", "picked": false, "copied": 0, "kept-both": 0,
            "left-out": [], "left-out-count": 0, "cut-short": false, "refused": refused,
        });
        assert_eq!(said, [over]);
    }
    assert!(names_in(&saving.picked()).is_empty());
}

/// **An ask that answers nothing the person did is refused, and the window is asked for no dialog**:
/// one made at a message, and one at each input that is not a click, a pointer release or a key. The
/// same ask at a key is served after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_that_answers_no_act_of_the_persons_raises_no_dialog() {
    use kotton_wire::ipc::types::{InputEventPayload as Input, PasteOrigin, PointerAction};
    let mut saving = Saving::of(&[NOTE]).await;
    saving.reported().await;
    let refused = |report: &Value| {
        let words = report["asked"][0].as_str().unwrap_or_else(|| panic!("it was taken: {report}"));
        assert!(words.starts_with("permission denied: "), "{report}");
        assert_eq!(report["transfer"], Value::Null, "{report}");
    };
    saving.env.client.app_message(&saving.app_id, "ask".into()).await.expect("it is delivered");
    refused(&saving.reported().await);
    let pointer = |action| Input::Pointer { x: 0.0, y: 0.0, button_pressed: true, action };
    for event in [
        pointer(PointerAction::Down),
        pointer(PointerAction::Move),
        Input::Dom { element_id: 1, event_type: "input".into(), x: 0.0, y: 0.0, value: Some("a".into()) },
        Input::Paste { text: "a".into(), origin: PasteOrigin::HostClipboard },
        Input::Resize { width: 640, height: 480 },
        Input::CloseRequest,
    ] {
        saving.window.say(CompositorEvent::SurfaceInputEvent { handle: saving.surface, event }).await;
        refused(&saving.reported().await);
    }
    assert!(!saving.window.every_frame().iter().any(|frame| frame.contains("PickRaise")), "a dialog was raised");
    let (pressed, _) = saving.asks().await;
    assert_eq!(pressed["asked"], json!([null]));
}

/// The probe given all of the person's files to read and to change, where each key asks to open `name`
/// outside and then says that they are done with it. It lists what was deleted at its launch.
async fn asking_outside(name: &str) -> Saving {
    let everything = |manifest: String| {
        let folder = r#""files.read" = ["/Notebook"]"#;
        assert!(manifest.contains(folder), "{manifest}");
        manifest.replace(folder, "\"files.read\" = [\"/\"]\n\"files.write\" = [\"/\"]")
    };
    Saving::launched(a_person_whose_probe_asks(everything).await, outside_args(name), "").await
}

fn outside_args(name: &str) -> Vec<(String, String)> {
    [("open", name), ("close", name), ("deleted", "")].map(|(asked, name)| (asked.to_string(), name.to_string())).to_vec()
}

impl Saving {
    /// Press a key, and say `answer` to the card it raises. The card's id. The card is told the file's
    /// name and no place, and nothing is on the computer while it is up.
    async fn answers_the_card(&mut self, answer: OutsideAnswer) -> u64 {
        press(&self.window, self.surface).await;
        let raised = self.window.next("OutsideRaise").await;
        let id = raised["id"].as_u64().expect("an id");
        assert_eq!(raised, json!({"id": id, "handle": self.surface, "name": NOTE, "how": "Default"}));
        assert_eq!(self.copies_outside(), 0, "a copy was written before the person chose");
        self.window.say(CompositorEvent::OutsideAnswered { id, answer }).await;
        id
    }

    /// Press a key, choose Open on the card it raises, and answer the start with `answer`. Where the copy
    /// is.
    async fn opens_outside(&mut self, name: &str, answer: OutsideAnswer) -> std::path::PathBuf {
        let id = self.answers_the_card(OutsideAnswer::Open).await;
        let start = self.window.next("OutsideStart").await;
        let copy = std::path::PathBuf::from(start["path"].as_str().expect("a path"));
        assert_eq!(start, json!({"id": id, "path": copy}));
        let own = self.env.client.read_file(USER, &format!("/{name}")).await.expect("the person's own read");
        assert_eq!(std::fs::read(&copy).expect("the copy is there when it is to be opened"), own);
        self.window.say(CompositorEvent::OutsideAnswered { id, answer }).await;
        copy
    }

    /// The folders of copies in Kotton's folder for them, or 0 where there is no such folder.
    fn copies_outside(&self) -> usize {
        let folders = |at: &Path| std::fs::read_dir(at).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|path| path.is_dir()).collect::<Vec<_>>();
        folders(&self.env.base_dir.join("outside")).iter().map(|daemons| folders(daemons).len()).sum()
    }

    /// The one file the app says it asked for outside, once a frame has it as `is` says.
    async fn outside(&mut self, is: impl Fn(&Value) -> bool) -> Value {
        loop {
            let report = self.reported().await;
            if let Some(told) = report.get("told") {
                assert_eq!(*told, json!({"kind": "kotton:outside-changed", "body": null}), "{report}");
            }
            if is(&report["outside"][0]) {
                return report["outside"][0].clone();
            }
        }
    }

    /// Wait until the person's own read of `name` answers `bytes`.
    async fn holds(&mut self, name: &str, bytes: &[u8]) {
        let read = async {
            while self.env.client.read_file(USER, &format!("/{name}")).await.expect("the person's own read") != bytes {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), read).await.expect("the save comes back");
    }
}

async fn is_gone(copy: &Path) {
    let gone = async {
        while copy.parent().expect("it is in a folder").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), gone).await.expect("the copy is removed");
}

/// **An app asks for a file to be opened outside in answer to the person**, through the real runner,
/// and at a message or its launch is refused, with no card.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_to_open_outside_that_answers_nobody_shows_no_card() {
    let mut asking = asking_outside("run.exe").await;
    let launched = asking.reported().await;
    asking.env.client.app_message(&asking.app_id, "ask".into()).await.expect("it is delivered");
    for report in [launched, asking.reported().await] {
        let words = report["asked"][0].as_str().unwrap_or_else(|| panic!("it was taken: {report}"));
        assert!(words.starts_with("permission denied: "), "{report}");
        assert_eq!(report["outside"], json!([]), "{report}");
    }
    press(&asking.window, asking.surface).await;
    let pressed = asking.reported().await;
    assert!(pressed["asked"][0].as_str().is_some_and(|words| words.contains("this kind of file")), "{pressed}");
    assert_eq!(pressed["asked"][1], "not open outside", "{pressed}");
    assert!(!asking.window.every_frame().iter().any(|frame| frame.contains("OutsideRaise")), "the window was asked");
    assert!(!asking.env.base_dir.join("outside").exists(), "something was written");
}

/// **A person opens a file in another program and its saves come back**, through the real runner and
/// into the sealed store. The file as it was when it was opened is in Trash, once, after more than one
/// save. The open outlives the app's window, and the app's next start closes it. The copy is gone then,
/// and where it was is in nothing the app was told or drew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_opened_outside_brings_its_saves_back_and_keeps_the_version_before_once() {
    let name = format!("{GRANTED}/{NOTE}");
    let mut asking = asking_outside(&name).await;
    let launched = asking.reported().await;
    assert_eq!(launched["acts"][0]["names"], json!([]), "{launched}");
    let copy = asking.opens_outside(&name, OutsideAnswer::Started).await;
    let under = copy.strip_prefix(asking.env.base_dir.join("outside")).expect("it is in Kotton's own folder");
    assert_eq!(under.components().count(), 3, "{under:?}");
    assert_eq!(copy.file_name().unwrap(), NOTE);
    let told = asking.outside(|file| file["state"] == "OutsideState::Open").await;
    assert_eq!((&told["path"], &told["saves"], &told["trouble"]), (&json!(name), &json!(0), &Value::Null), "{told}");

    std::fs::write(&copy, "saved once").unwrap();
    let told = asking.outside(|file| file["state"] == "OutsideState::Saving").await;
    assert_eq!((&told["saves"], &told["trouble"]), (&json!(0), &Value::Null), "it is told as it comes in: {told}");
    let told = asking.outside(|file| file["saves"] == 1 && file["state"] == "OutsideState::Open").await;
    assert_eq!((&told["kept-before"], &told["trouble"]), (&json!(true), &Value::Null), "{told}");
    asking.holds(&name, b"saved once").await;
    let new = copy.with_extension("tmp");
    std::fs::write(&new, "saved twice").unwrap();
    std::fs::rename(&new, &copy).unwrap();
    asking.outside(|file| file["saves"] == 2).await;

    asking.window.say(CompositorEvent::SurfaceClosed { handle: asking.surface }).await;
    std::fs::write(&copy, "saved after its window closed").unwrap();
    asking.holds(&name, b"saved after its window closed").await;
    // Launched before the daemon has read that its window closed, it is raised and not started.
    let opened = loop {
        asking.env.client.app_launch(&asking.app_id, outside_args(&name)).await.expect("it starts again");
        if let Some(opened) = asking.window.next_within("SurfaceOpen", Duration::from_secs(1)).await {
            break opened;
        }
    };
    asking.surface = serde_json::from_value(opened["handle"].clone()).expect("a handle");
    let relaunched = asking.reported().await;
    assert_eq!(relaunched["acts"][0]["names"], json!([name]), "{relaunched}");
    assert_eq!(relaunched["asked"][1], Value::Null, "it closes what the earlier start opened: {relaunched}");
    is_gone(&copy).await;

    let folder = copy.parent().unwrap().file_name().unwrap().to_str().unwrap();
    let frames = asking.window.every_frame();
    let naming: Vec<_> = frames.iter().filter(|frame| frame.contains(folder)).collect();
    assert!(matches!(naming[..], [start] if start.contains("OutsideStart")), "{naming:?}");
    assert!(!holds(&asking.env.base_dir, folder), "the daemon kept where");
}

/// **A card the person declines leaves no copy**, and the app is told that the file was not opened. It
/// may be asked for again, and an app's done closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_was_not_opened_outside_leaves_no_copy_and_may_be_asked_for_again() {
    let name = format!("{GRANTED}/{NOTE}");
    let mut asking = asking_outside(&name).await;
    asking.reported().await;
    for (answer, words) in [
        (OutsideAnswer::Declined, "You chose not to open this file in another program."),
        (OutsideAnswer::NoProgram, "This computer has no program that opens this file."),
        (OutsideAnswer::NotShown, "Kotton could not ask you about this file, so it was not opened."),
    ] {
        if answer == OutsideAnswer::NoProgram {
            is_gone(&asking.opens_outside(&name, answer).await).await;
        } else {
            asking.answers_the_card(answer).await;
        }
        let told = asking.outside(|file| file["trouble"] == words).await;
        assert_eq!(told["state"], "OutsideState::NotOpened", "{told}");
        assert_eq!(asking.copies_outside(), 0, "{told}");
    }
    let copy = asking.opens_outside(&name, OutsideAnswer::Started).await;
    asking.outside(|file| file["state"] == "OutsideState::Open").await;
    std::fs::write(&copy, "the last save").unwrap();
    press(&asking.window, asking.surface).await;
    let told = asking.outside(|file| file["state"] == "OutsideState::Closed").await;
    assert_eq!((&told["saves"], &told["trouble"]), (&json!(1), &Value::Null), "{told}");
    is_gone(&copy).await;
    asking.holds(&name, b"the last save").await;
}

/// `name` as the first beside it is named.
fn beside(name: &str) -> String {
    let (stem, end) = name.rsplit_once('.').expect("it has an extension");
    format!("{stem} (2).{end}")
}

/// **An edit of a file that changed in Kotton while it was open outside is kept beside it**, and so is
/// each later save, the last one among them. The app is told the name and why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_outside_of_a_file_changed_meanwhile_is_kept_beside_it() {
    let name = format!("{GRANTED}/{NOTE}");
    let mut asking = asking_outside(&name).await;
    asking.reported().await;
    let copy = asking.opens_outside(&name, OutsideAnswer::Started).await;
    asking.outside(|file| file["state"] == "OutsideState::Open").await;
    asking.env.client.write_file(USER, &format!("/{name}"), b"from the phone").await.expect("the person's own write");
    std::fs::write(&copy, "from the program").unwrap();
    let told = asking.outside(|file| file["saves"] == 1).await;
    assert_eq!(told["beside"], beside(NOTE), "{told}");
    assert!(told["trouble"].as_str().is_some_and(|words| words.contains("kept beside it")), "{told}");
    asking.holds(&beside(&name), b"from the program").await;
    std::fs::write(&copy, "a second save").unwrap();
    asking.outside(|file| file["saves"] == 2).await;
    asking.holds(&beside(&name), b"a second save").await;
    std::fs::write(&copy, "the last save").unwrap();
    press(&asking.window, asking.surface).await;
    asking.outside(|file| file["state"] == "OutsideState::Closed").await;
    is_gone(&copy).await;
    asking.holds(&beside(&name), b"the last save").await;
    asking.holds(&name, b"from the phone").await;
}

/// **A grant taken back, an uninstall and a lock each end what the app has open outside**, and its copy
/// is gone when each answers, with the last save brought back, beside a file that was changed in Kotton
/// meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_takes_the_app_or_the_person_away_removes_the_copy() {
    for ends in ["revoke", "uninstall", "lock"] {
        let name = format!("{GRANTED}/{NOTE}");
        let mut asking = asking_outside(&name).await;
        asking.reported().await;
        let copy = asking.opens_outside(&name, OutsideAnswer::Started).await;
        asking.outside(|file| file["state"] == "OutsideState::Open").await;
        let app_id = asking.app_id.clone();
        if ends == "uninstall" {
            asking.env.client.write_file(USER, &format!("/{name}"), b"from the phone").await.expect("the person's own write");
        }
        std::fs::write(&copy, "the last save").unwrap();
        match ends {
            "revoke" => {
                let held = asking.env.client.app_grants(&app_id).await.expect("what it holds");
                for envelope in &held.envelopes {
                    asking.env.client.grant_revoke(USER, &envelope.id).await.expect("it is revoked");
                }
            }
            "uninstall" => asking.env.client.app_uninstall(&app_id).await.expect("it is uninstalled"),
            _ => asking.env.client.lock_custody(USER).await.expect("they lock"),
        }
        assert!(!copy.exists(), "{ends}: it answered with the copy there");
        match ends {
            "revoke" => asking.holds(&name, b"the last save").await,
            "uninstall" => {
                asking.holds(&name, b"from the phone").await;
                asking.holds(&beside(&name), b"the last save").await;
            }
            _ => {
                asking.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("they unlock");
                asking.holds(&name, b"the last save").await;
            }
        }
    }
}

/// **A save made one second before a lock is in Kotton after the lock**, and so is one made a second
/// before the keys' time runs out, and one made a second before a quit. Each is long before a save comes
/// back by itself, and each leaves no copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_save_made_one_second_before_a_lock_is_in_kotton_after_it() {
    for ends in ["lock", "time", "quit"] {
        let name = format!("{GRANTED}/{NOTE}");
        let mut asking = asking_outside(&name).await;
        asking.reported().await;
        let copy = asking.opens_outside(&name, OutsideAnswer::Started).await;
        asking.outside(|file| file["state"] == "OutsideState::Open").await;
        // Read through what was opened before the end, so that a quit has something to be read by.
        let store = asking.env.users.get(USER).expect("they are resident");
        std::fs::write(&copy, "the last save").unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        match ends {
            "lock" => {
                asking.env.client.lock_custody(USER).await.expect("they lock");
                assert!(!copy.exists(), "it answered with the copy there");
            }
            "time" => {
                let now = kotton_common::time::now_secs();
                assert!(asking.env.runtime.custody().set_open_until(USER, now - 1));
                asking.env.daemon.close_expired_custody(now).await;
                is_gone(&copy).await;
            }
            _ => {
                asking.env.daemon.shutdown().await;
                assert!(!copy.exists(), "it quit with the copy there");
                assert_eq!(store.read_file(&format!("/{name}")).await.expect("it reads"), b"the last save", "{ends}");
                continue;
            }
        }
        drop(store);
        assert!(asking.env.client.read_file(USER, &format!("/{name}")).await.is_err(), "{ends}: it reads with the keys closed");
        asking.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("they unlock");
        let own = asking.env.client.read_file(USER, &format!("/{name}")).await.expect("the person's own read");
        assert_eq!(own, b"the last save", "{ends}");
    }
}

/// **An open that a lock, the keys' time running out or a quit ended is told of at the app's next start,
/// once**, through the real runner, and one that the person was done with is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_that_kotton_ended_is_told_of_at_the_next_start_only() {
    for ends in ["lock", "time", "quit", "done"] {
        let name = format!("{GRANTED}/{NOTE}");
        let mut asking = asking_outside(&name).await;
        let launched = asking.reported().await;
        assert_eq!(launched["cut-short"], false, "{ends}: {launched}");
        let copy = asking.opens_outside(&name, OutsideAnswer::Started).await;
        asking.outside(|file| file["state"] == "OutsideState::Open").await;
        match ends {
            "lock" => asking.env.client.lock_custody(USER).await.expect("they lock"),
            "time" => {
                let now = kotton_common::time::now_secs();
                assert!(asking.env.runtime.custody().set_open_until(USER, now - 1));
                asking.env.daemon.close_expired_custody(now).await;
            }
            "quit" => {
                asking.env.restarts().await;
                asking.window = Window::open(&asking.env.daemon).await;
            }
            _ => {
                press(&asking.window, asking.surface).await;
                asking.outside(|file| file["state"] == "OutsideState::Closed").await;
                asking.window.say(CompositorEvent::SurfaceClosed { handle: asking.surface }).await;
            }
        }
        is_gone(&copy).await;
        if ends != "done" {
            asking.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("they unlock");
        }
        for told in [ends != "done", false] {
            // Launched before the daemon has read that its window closed, it is raised and not started.
            let opened = loop {
                asking.env.client.app_launch(&asking.app_id, outside_args(&name)).await.expect("it starts again");
                if let Some(opened) = asking.window.next_within("SurfaceOpen", Duration::from_secs(1)).await {
                    break opened;
                }
            };
            asking.surface = serde_json::from_value(opened["handle"].clone()).expect("a handle");
            let report = asking.reported().await;
            assert_eq!((&report["cut-short"], &report["outside"]), (&json!(told), &json!([])), "{ends}: {report}");
            asking.window.say(CompositorEvent::SurfaceClosed { handle: asking.surface }).await;
        }
    }
}

/// **A second ask while the dialog is open is refused to the app, raises no dialog, and holds up
/// nothing**: the app goes on answering its person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_goes_on_while_the_dialog_is_open_and_asks_for_no_second() {
    let mut saving = Saving::of(&[NOTE]).await;
    saving.reported().await;
    let (_, id) = saving.asks().await;
    press(&saving.window, saving.surface).await;
    let pressed = saving.reported().await;
    assert!(pressed["asked"][0].is_string(), "{pressed}");
    assert_eq!(pressed["transfer"]["state"], "choosing", "{pressed}");
    assert!(saving.window.next_within("PickRaise", A_WHILE).await.is_none(), "a second dialog was raised");
    let said = saving.answered(id, true, vec![saving.picked().to_str().unwrap().into()]).await;
    assert_eq!(said.last().unwrap()["copied"], 1);
}

/// **A transfer whose window closes in the middle leaves whole files and no part of one, and is told
/// of at the app's next start, once.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_cut_short_leaves_whole_files_and_is_told_of_at_the_next_start_only() {
    // As many as one ask may name, so that the window closes with most of them to go.
    const MANY: usize = 1024;
    let mut saving = Saving::of(&[&[NOTE; MANY].join("|")]).await;
    saving.reported().await;
    let (_, id) = saving.asks().await;
    let picked = vec![saving.picked().to_str().unwrap().into()];
    saving.window.say(CompositorEvent::Picked { id, shown: true, paths: picked, dropped: 0 }).await;
    while !saving.picked().join(NOTE).exists() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    for cut_short in [true, false] {
        saving.window.say(CompositorEvent::SurfaceClosed { handle: saving.surface }).await;
        // Launched before the daemon has read that its window closed, it is raised and not started.
        let opened = loop {
            let args = vec![("export".to_string(), NOTE.to_string())];
            saving.env.client.app_launch(&saving.app_id, args).await.expect("it starts again");
            if let Some(opened) = saving.window.next_within("SurfaceOpen", Duration::from_secs(1)).await {
                break opened;
            }
        };
        saving.surface = serde_json::from_value(opened["handle"].clone()).expect("a handle");
        let transfer = saving.reported().await["transfer"].clone();
        if cut_short {
            let told = (&transfer["state"], &transfer["picked"], &transfer["cut-short"], &transfer["copied"]);
            assert_eq!(told, (&json!("over"), &json!(true), &json!(true), &json!(0)), "{transfer}");
            let names = names_in(&saving.picked());
            assert!(names.len() < MANY, "it was over before the window closed");
            for name in names {
                assert!(!name.ends_with(".kotton-part"), "{name}");
                assert_eq!(std::fs::read(saving.picked().join(&name)).unwrap(), note_bytes(), "{name}");
            }
        } else {
            assert_eq!(transfer, Value::Null, "it is told of again");
        }
    }
}

// ── Files brought in from the computer ───────────────────────────────────────

/// **A person brings files they pick into a folder of theirs**, through the real runner and into the
/// sealed store, byte for byte, one of 17 MiB among them. A name taken there stays as it was, and a
/// link is left out, whatever it names. The files stay where they were on the computer.
///
/// Where they were is in no patch of the app's and no file of the daemon's. That no log line has it
/// is held in `core/app/src/daemon/transfers/bringing_in.rs`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_picked_are_brought_in_whole_and_nothing_a_link_names_is() {
    let mut bringing = Saving::into_the_folder().await;
    let launched = bringing.reported().await;
    assert!(launched["asked"][0].as_str().is_some_and(|words| words.starts_with("permission denied: ")), "{launched}");
    let film: Vec<u8> = (0..17 * 1024 * 1024).map(|n: u32| (n / 5) as u8).collect();
    let mut picks = bringing.on_the_computer([(NOTE.to_string(), &b"theirs"[..]), ("film.mov".into(), &film)]);
    let elsewhere = bringing.computer.path().join("elsewhere");
    std::fs::write(&elsewhere, "nobody picked this").unwrap();
    std::os::unix::fs::symlink(&elsewhere, bringing.picked().join("link")).unwrap();
    picks.push(bringing.picked().join("link").to_str().unwrap().to_owned());

    let (pressed, raised) = bringing.raises().await;
    assert_eq!(pressed["asked"], json!([null]));
    assert_eq!(raised.as_object().unwrap().len(), 3, "the dialog is sent more than which it is: {raised}");
    let said = bringing.answered(raised["id"].as_u64().unwrap(), true, picks).await;
    let over = json!({
        "direction": "TransferDirection::BringingIn", "state": "over", "picked": true, "copied": 2, "kept-both": 1,
        "left-out": [["link", "LeftOutReason::NotAFile"]], "left-out-count": 1, "cut-short": false, "refused": null,
    });
    assert_eq!(said.last(), Some(&over), "{said:?}");

    let client = &mut bringing.env.client;
    let mut own = async |name: &str| client.read_file(USER, &format!("/{GRANTED}/{name}")).await;
    assert_eq!(own(NOTE).await.unwrap(), note_bytes());
    assert_eq!(own("today (2).txt").await.unwrap(), b"theirs");
    assert!(own("film.mov").await.unwrap() == film, "the film is not as it was");
    own("link").await.expect_err("what a link names was brought in");
    assert_eq!(names_in(&bringing.picked()), ["film.mov", "link", NOTE]);
    assert!(!bringing.window.every_frame().iter().any(|frame| frame.contains(MARKER)), "the app was told where");
    assert!(!holds(&bringing.env.base_dir, MARKER), "the daemon kept where");
}

/// **A folder is listed all the while files come into it.** With most of what a listing may open
/// there already, 500 more would be past it, and are packed as they come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_is_listed_all_the_while_many_files_come_into_it() {
    const THERE: usize = 3900;
    const MANY: usize = 500;
    let mut bringing = Saving::into_the_folder().await;
    for n in 0..THERE {
        let path = format!("/{GRANTED}/there/{n}");
        bringing.env.client.write_file(USER, &path, b"kept").await.expect("the person keeps a file");
    }
    bringing.reported().await;
    let picks = bringing.on_the_computer((0..MANY).map(|n| (format!("new {n:03}"), &b"small"[..])));
    let (_, id) = bringing.asks().await;
    bringing.window.say(CompositorEvent::Picked { id, shown: true, paths: picks, dropped: 0 }).await;
    let mut listed = 0;
    let over = loop {
        let report = bringing.reported().await;
        if report["transfer"]["state"] == "over" {
            break report["transfer"].clone();
        }
        if report.get("told").is_none() {
            assert!(report["lists"][0]["entries"].is_array(), "it was not listed: {report}");
            listed += 1;
        }
        press(&bringing.window, bringing.surface).await;
    };
    assert_eq!((&over["copied"], &over["left-out-count"]), (&json!(MANY), &json!(0)), "{over}");
    press(&bringing.window, bringing.surface).await;
    let after = loop {
        let report = bringing.reported().await;
        if report.get("told").is_none() {
            break report;
        }
    };
    // The folder's own, and as many of the new as the probe asks for at once.
    let first: Vec<_> = std::iter::once("2026".to_string()).chain((0..99).map(|n| format!("new {n:03}"))).collect();
    assert_eq!(after["lists"][0]["entries"], json!(first), "it is not listed once they are in");
    assert!(listed > 1, "it was not asked for while they came in");
}

/// **An import whose window closes in the middle leaves whole files, and is told of at the app's
/// next start.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_cut_short_leaves_whole_files_and_is_told_of_at_the_next_start() {
    const MANY: usize = 3000;
    let mut bringing = Saving::into_the_folder().await;
    bringing.reported().await;
    let picks = bringing.on_the_computer((0..MANY).map(|n| (format!("new {n:04}"), &b"whole"[..])));
    let (_, id) = bringing.asks().await;
    bringing.window.say(CompositorEvent::Picked { id, shown: true, paths: picks, dropped: 0 }).await;
    let first = format!("/{GRANTED}/new 0000");
    while bringing.env.client.read_file(USER, &first).await.is_err() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bringing.window.say(CompositorEvent::SurfaceClosed { handle: bringing.surface }).await;
    let opened = loop {
        bringing.env.client.app_launch(&bringing.app_id, vec![("import".into(), String::new())]).await.expect("it starts again");
        if let Some(opened) = bringing.window.next_within("SurfaceOpen", Duration::from_secs(1)).await {
            break opened;
        }
    };
    bringing.surface = serde_json::from_value(opened["handle"].clone()).expect("a handle");
    let transfer = bringing.reported().await["transfer"].clone();
    let told = (&transfer["direction"], &transfer["picked"], &transfer["cut-short"], &transfer["copied"]);
    assert_eq!(told, (&json!("TransferDirection::BringingIn"), &json!(true), &json!(true), &json!(0)), "{transfer}");

    let mut came = 0;
    for n in 0..MANY {
        match bringing.env.client.read_file(USER, &format!("/{GRANTED}/new {n:04}")).await {
            Ok(bytes) => assert_eq!(bytes, b"whole", "{n}"),
            Err(_) => break,
        }
        came += 1;
    }
    assert!((1..MANY).contains(&came), "{came} came in before the window closed");
    let next = format!("/{GRANTED}/new {:04}", came + 1);
    if came + 1 < MANY {
        bringing.env.client.read_file(USER, &next).await.expect_err("files came in out of turn, or after the window closed");
    }
}

/// **A running app is told when a storage begins to keep its person's drive.** The app holds the
/// whole of every drive and is open while its person enrols their first storage from this device: at
/// its start it is told of the device's own drive alone, and at the enrolment it is sent the one
/// constant line. Asking for its directories again, it says that the storage keeps `personal`. A sync
/// the person asks for after tells it what the pass wrote: this device keeps the drive whole too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrolment_of_the_first_storage_tells_a_running_app() {
    let folder = "[capabilities]\n\"files.read\" = [\"/Notebook\"]\n";
    let every = "[[capabilities]]\nid = \"all\"\ntype = \"vfs-tree\"\ndrives = \"all\"\naccess = [\"read\"]\ndefault = \"/\"\n";
    let asks = |manifest: String| {
        assert!(manifest.contains(folder), "{manifest}");
        manifest.replace(folder, every)
    };
    let mut saving = Saving::launched(a_person_with_the_probe(asks, false).await, vec![], "SaveInto").await;
    let opened = saving.reported().await;
    assert_eq!(opened["drives"].as_array().map(Vec::len), Some(1), "{opened}");
    let own = json!(kotton_device::users::drive_verbs::STARTING_NAME);
    assert_eq!((&opened["drives"][0]["name"], &opened["drives"][0]["kept-by"]), (&own, &json!("this-device")), "{opened}");

    let vault = crate::vault::spawn_vault("vault").await;
    let token = saving.env.client.session_token.clone().expect("she is in");
    let mut enrols = crate::common::connect_when_ready(&saving.env.endpoint, "her device").await;
    enrols.authenticate(&token).await.expect("her session");
    let (mut enrols, _) = crate::vault::enrol_vault_from(enrols, "device-a", &vault, USER, "vault").await;
    let changed = json!({"kind": "kotton:drives-changed", "body": null});
    let told = saving.reported().await;
    assert_eq!(told["told"], changed, "{told}");
    saving.env.client.app_message(&saving.app_id, "ask-again".into()).await.expect("it answers");
    let now = saving.reported().await;
    let kept = |report: &Value| (report["drives"][0]["name"].clone(), report["drives"][0]["kept-by"].clone(), report["drives"][0]["copies"].clone());
    assert_eq!(kept(&now), (json!("personal"), json!("host"), json!(1)), "{now}");
    assert_eq!((now["drives"].as_array().map(Vec::len), &now["drives"][1]["name"]), (Some(2), &own), "{now}");

    let (job, _) = enrols.sync_drives(USER).await.expect("she syncs");
    enrols.sync_await(USER, job, 120).await.expect("the pass ends");
    let told = saving.reported().await;
    assert_eq!(told["told"], changed, "{told}");
    saving.env.client.app_message(&saving.app_id, "ask-again".into()).await.expect("it answers");
    let now = saving.reported().await;
    assert_eq!(kept(&now), (json!("personal"), json!("host"), json!(2)), "{now}");
}
