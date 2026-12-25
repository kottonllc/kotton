// SPDX-License-Identifier: AGPL-3.0-or-later
//! An app reads what a person keeps, and nothing beside what it was granted.
//!
//! What is real: `kotton keep`, a process of its own; the person's store, sealed on disk; the
//! `kotton-runner` the daemon starts, a process of its own; and the component it runs, built
//! from Rust (`tests/fixtures/files-probe`). What is not: the daemon is the real code run
//! inside this process and not as `kuserd`, it keeps its secrets in memory and not in the
//! platform's store, and the person is made, and the app installed and launched, through the
//! client library.
//!
//! The display server is off, as it is unless a person sets it, so the app has no window: what
//! it commits to its surface comes back in the launch's answer.
//!
//! These hold the clause *never weaken capability confinement*.

use std::path::Path;

use serde_json::Value;

use crate::common::cli::{said, Cli};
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
    let (manifest, wasm) = probe();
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
