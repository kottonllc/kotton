// SPDX-License-Identifier: AGPL-3.0-or-later
// Windows alone: the integration suite holds the same launch on Linux, with a person's real
// store behind it, and does not run on the Windows job.
#![cfg(windows)]

//! The daemon's own launch on Windows, end to end: `app_install` and `app_launch` as `kuserd`
//! calls them, the real `kotton-runner` started inside the Windows sandbox, a component built
//! from Rust (`tests/fixtures/files-probe`), and its file calls answered over the pipes.
//!
//! What is not real is the store. The files an app asks for are answered here from a map of
//! path to bytes, where `kuserd` answers from the person's sealed one; that half is held by
//! `tests/tests/suite/guest_files.rs`, on Linux.
//!
//! A failure prints what the daemon logged, the runner's standard error and exit code included.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kotton_app::daemon::apps::{app_install, app_launch, AppHost, PersonalTree};
use kotton_app::daemon::started::{LiveInstances, OpenApps};
use kotton_diag::service::EventBus;
use kotton_schemas::{AppManifest, ApprovedCapabilities};
use kotton_wire::ipc::UserResponse;
use kotton_wire::runner::{
    RootsUnread, RunnerDeletedEntry, RunnerDirEntry, RunnerPathKind, RunnerPutBackAsk, RunnerRoot,
};
use kotton_wire::{GrantEnvelope, HostWindow, SurfaceHandle, SurfaceSpec};
use serde_json::Value;
use sqlx::SqlitePool;

const USER: &str = "alice";
const NOTE: &str = "/Notebook/today.txt";
const SECRET: &str = "/Diary/secret.txt";
const SECRET_BYTES: &[u8] = b"for nobody's app to read\n";

/// Longer than a debug runner takes to compile a component on a busy machine.
const PATIENCE: Duration = Duration::from_secs(120);

/// Every byte value there is, so that no translation of a line ending or an encoding passes.
fn note_bytes() -> Vec<u8> {
    (0..=u8::MAX).collect()
}

// ── What the daemon logs ─────────────────────────────────────────────────────

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Log;

impl Write for Log {
    fn write(&mut self, said: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(said);
        Ok(said.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn keep_the_log() {
    static KEPT: OnceLock<()> = OnceLock::new();
    KEPT.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
            .with_ansi(false)
            .with_writer(|| Log)
            .init();
    });
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

/// Wait until the daemon has logged `what`, and return the whole log. The runner's end is
/// logged by another thread, after whatever dropped it.
async fn once_logged(what: &str) -> Result<String, String> {
    let begun = Instant::now();
    loop {
        let log = logged();
        if log.contains(what) {
            return Ok(log);
        }
        if begun.elapsed() > PATIENCE {
            return Err(log);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ── The host ─────────────────────────────────────────────────────────────────

/// The person's files, and every path the daemon asked for on an app's behalf.
struct Files {
    kept: BTreeMap<String, Vec<u8>>,
    asked: Mutex<Vec<String>>,
}

impl Files {
    fn asked(&self, path: &str) {
        self.asked.lock().unwrap().push(path.to_owned());
    }
}

#[async_trait::async_trait]
impl PersonalTree for Files {
    async fn read(&self, path: &str, offset: u64, length: u32) -> Result<Vec<u8>, String> {
        self.asked(path);
        let kept = self.kept.get(path).ok_or_else(|| "not found".to_owned())?;
        Ok(kept.iter().skip(offset as usize).take(length as usize).copied().collect())
    }
    async fn write(&self, path: &str, _: &[u8]) -> Result<(), String> {
        self.asked(path);
        Err("this tree is only read".to_owned())
    }
    async fn delete(&self, path: &str) -> Result<(), String> {
        self.asked(path);
        Err("this tree is only read".to_owned())
    }
    async fn create_dir(&self, path: &str) -> Result<(), String> {
        self.asked(path);
        Err("this tree is only read".to_owned())
    }
    async fn list(&self, path: &str, _: Option<&str>, _: usize) -> Result<Vec<RunnerDirEntry>, String> {
        self.asked(path);
        Err("this tree lists nothing".to_owned())
    }
    async fn replace(&self, path: &str, _: &[u8]) -> Result<(), String> {
        self.asked(path);
        Err("this tree is only read".to_owned())
    }
    async fn delete_dir(&self, path: &str) -> Result<(), String> {
        self.asked(path);
        Err("this tree is only read".to_owned())
    }
    async fn rename(&self, path: &str, _: &str, _: usize) -> Result<(), String> {
        self.asked(path);
        Err("this tree is only read".to_owned())
    }
    async fn deleted(&self) -> Result<Vec<RunnerDeletedEntry>, String> {
        Err("this tree lists nothing".to_owned())
    }
    async fn put_back(&self, _: &[RunnerPutBackAsk]) -> Result<Vec<String>, String> {
        Err("this tree is only read".to_owned())
    }
    async fn delete_now(&self, _: &[String]) -> Result<(), String> {
        Err("this tree is only read".to_owned())
    }
    async fn kind(&self, path: &str) -> Result<Option<RunnerPathKind>, String> {
        self.asked(path);
        let beneath = format!("{}/", path.trim_end_matches('/'));
        Ok(if self.kept.contains_key(path) {
            Some(RunnerPathKind::File)
        } else if self.kept.keys().any(|kept| kept.starts_with(&beneath)) {
            Some(RunnerPathKind::Dir)
        } else {
            None
        })
    }
}

/// The person's device key here, which signs what they grant an app.
fn device() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7; 32])
}

/// The person's key log on this device: a grant names the identifier it stands for, and an
/// install is refused where none reads.
fn a_key_log(base: &Path) {
    use kotton_wire::kel::{Aid, Authorization, EventKind, KelEvent, KeyState};

    kotton_identity::kel_store::save_chain(
        base,
        USER,
        &[KelEvent {
            aid: Aid("did:kel:EAliceInception".to_owned()),
            seq: 0,
            prev_event_digest: None,
            kind: EventKind::Inception,
            key_state: KeyState { group_key: [7u8; 32], threshold: 1, participants: 1 },
            recovery_commitment: [0u8; 32],
            recovery_set: Vec::new(),
            authorization: Authorization::Quorum { sig: vec![0u8; 64] },
            contest_window: None,
        }],
    )
    .expect("their key log is kept");
}

struct Host {
    events: Arc<EventBus>,
    runner: PathBuf,
    files: Arc<Files>,
}

#[async_trait::async_trait]
impl AppHost for Host {
    fn events(&self) -> &Arc<EventBus> {
        &self.events
    }
    fn sign_app_grant(&self, _: &str, envelope: GrantEnvelope) -> std::io::Result<GrantEnvelope> {
        Ok(kotton_crypto::app_grant::sign(envelope, &[9; 32], &device())?)
    }
    fn device_public_key(&self, _: &str) -> Option<[u8; 32]> {
        Some(device().verifying_key().to_bytes())
    }
    fn runner(&self) -> &Path {
        &self.runner
    }
    fn shipped_apps(&self) -> &Path {
        Path::new("no-app-ships")
    }
    fn user_roots(&self, _: &Path, _: &str, _: &str) -> Result<Vec<RunnerRoot>, RootsUnread> {
        Err(RootsUnread::StoreNotLoaded)
    }
    fn keys_loaded(&self, _: &str) -> bool {
        true
    }
    fn personal_tree(&self, _: &str, _: &str) -> Option<Arc<dyn PersonalTree>> {
        Some(self.files.clone())
    }
    async fn surface_open(&self, _: SurfaceHandle, _: &str, _: SurfaceSpec) {}
    async fn surface_commit(&self, _: SurfaceHandle, _: Vec<u8>) {}
    async fn surface_close(&self, _: SurfaceHandle) {}
    async fn surface_resize(&self, _: SurfaceHandle, _: u32, _: u32) {}
    async fn surface_set_title(&self, _: SurfaceHandle, _: String) {}
    async fn surface_raise(&self, _: SurfaceHandle) {}
    async fn surface_windows(&self) -> Vec<HostWindow> {
        vec![]
    }
    async fn surface_restore(&self, _: SurfaceHandle) {}
}

// ── What is built ────────────────────────────────────────────────────────────

/// The runner the workspace build put beside this test's own directory.
fn runner() -> PathBuf {
    let this = std::env::current_exe().expect("this test's own path");
    let built = this.parent().and_then(Path::parent).expect("a test is built into <target>/<profile>/deps");
    let runner = built.join(format!("kotton-runner{}", std::env::consts::EXE_SUFFIX));
    assert!(
        runner.is_file(),
        "kotton-runner is not built at {}. Build it first, from the repository root: cargo build \
         --locked --bin kotton-runner",
        runner.display()
    );
    runner
}

/// The files probe's manifest and body, built here because the Windows job builds no app.
fn probe() -> (String, Vec<u8>) {
    static BODY: OnceLock<Vec<u8>> = OnceLock::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = Path::new("tests/fixtures/files-probe");
    let body = BODY.get_or_init(|| {
        // A target directory of its own, so that it waits on no lock another build holds.
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("files-probe");
        let built = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .args(["build", "--locked", "--release", "--target", "wasm32-wasip2", "--manifest-path"])
            .arg(source.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .current_dir(&root)
            .output()
            .expect("cargo starts");
        assert!(
            built.status.success(),
            "the files probe did not build ({}):\n{}",
            built.status,
            String::from_utf8_lossy(&built.stderr)
        );
        std::fs::read(target.join("wasm32-wasip2/release/kotton_files_probe.wasm")).expect("its body")
    });
    let manifest = std::fs::read_to_string(root.join(source).join("manifest.toml")).expect("its manifest");
    (manifest, body.clone())
}

// ── A person, and the probe installed ────────────────────────────────────────

/// One test at a time: they read one log, and one of them sets the runner's deadline.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Desk {
    base: tempfile::TempDir,
    db: Arc<SqlitePool>,
    host: Host,
    live: Arc<LiveInstances>,
    app_id: String,
    _alone: tokio::sync::MutexGuard<'static, ()>,
}

impl Desk {
    /// The probe installed with everything its manifest asks approved: to read `/Notebook`.
    /// `manifest` is given the probe's own to change.
    async fn with_the_probe(manifest: impl FnOnce(String) -> String) -> Self {
        let alone = ONE_AT_A_TIME.lock().await;
        keep_the_log();
        LOG.lock().unwrap().clear();
        let (toml, body) = probe();
        let toml = manifest(toml);
        let base = tempfile::tempdir().unwrap();
        a_key_log(base.path());
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kuserd/migrations_user");
        sqlx::migrate::Migrator::new(migrations).await.unwrap().run(&db).await.unwrap();
        let db = Arc::new(db);

        let asked = AppManifest::from_toml(&toml).unwrap().requested(&kotton_schemas::GrantDrive::first());
        let approved = ApprovedCapabilities::approved_by_user(asked);
        let files = Files {
            kept: [(NOTE, note_bytes()), (SECRET, SECRET_BYTES.to_vec())]
                .map(|(path, bytes)| (path.to_owned(), bytes))
                .into(),
            asked: Mutex::default(),
        };
        let host = Host {
            events: Arc::new(EventBus::with_default_capacity()),
            runner: runner(),
            files: Arc::new(files),
        };
        let live = Arc::default();
        let open = OpenApps { host: &host, live: &live, person: Some(USER) };
        let installed = app_install(&open, &db, base.path(), Path::new("no-app-ships"), USER, toml, body, None, approved)
            .await
            .expect("the probe installs");
        let UserResponse::AppInstalled { app_id, .. } = installed else {
            panic!("an install answers that the app is installed");
        };
        Self { base, db, host, live, app_id, _alone: alone }
    }

    async fn launch(&self, read: &[&str]) -> std::io::Result<UserResponse> {
        let args = read.iter().map(|name| ("read".to_owned(), (*name).to_owned())).collect();
        let launched = app_launch(
            &self.host,
            &self.db,
            self.base.path(),
            self.live.clone(),
            self.app_id.clone(),
            args,
            Some(USER.to_owned()),
        );
        tokio::time::timeout(PATIENCE, launched)
            .await
            .unwrap_or_else(|_| panic!("the launch did not answer. The daemon logged:\n{}", logged()))
    }
}

/// **An app the daemon launches reads the file it was granted, byte for byte, and no other.**
///
/// The daemon starts the runner in the container, the component loads there, and each read
/// crosses the pipes to the daemon and back. The names tried for the other file, climbing and
/// absolute, are refused to the app; the daemon is asked for nothing outside the grant.
///
/// The instance is then dropped, and its process ends with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_the_daemon_launches_reads_its_granted_file_and_no_other() {
    let desk = Desk::with_the_probe(|manifest| manifest).await;
    let climbing = format!("..{SECRET}");
    let launched = match desk.launch(&["today.txt", &climbing, SECRET, "today.txt"]).await {
        Ok(launched) => launched,
        Err(e) => {
            let log = once_logged("kotton-runner ended").await.unwrap_or_else(|log| log);
            panic!("the probe did not launch: {e}\nThe daemon logged:\n{log}");
        }
    };
    let UserResponse::AppLaunched { patches, .. } = launched else {
        panic!("a launch answers that the app is launched");
    };
    let patch = patches.first().expect("the probe commits its report as it launches");
    let report: Value = serde_json::from_slice(&patch[1..]).expect("the report is JSON after its format byte");
    let context = format!("{report}\nThe daemon logged:\n{}", logged());

    assert_eq!(report["directories"], 1, "one grant is one directory: {context}");
    let kept = serde_json::json!(note_bytes());
    assert_eq!(report["reads"][0]["bytes"], kept, "not the bytes that were kept: {context}");
    for i in [1, 2] {
        assert!(report["reads"][i]["error"].is_string(), "read a file it was not granted: {context}");
        assert!(report["reads"][i].get("bytes").is_none(), "{context}");
    }
    // Inside the grant again, so an error before it is not an app that stopped reading.
    assert_eq!(report["reads"][3]["bytes"], kept, "{context}");

    let asked = desk.host.files.asked.lock().unwrap().clone();
    assert!(asked.iter().any(|path| path == NOTE), "the file was not read through the daemon: {asked:?}");
    assert!(
        asked.iter().all(|path| path == "/Notebook" || path.starts_with("/Notebook/")),
        "the daemon was asked outside the grant: {asked:?}"
    );

    assert_eq!(desk.live.lock().await.len(), 1, "the daemon keeps the instance");
    assert!(!logged().contains("kotton-runner ended"), "it is still running: {context}");
    desk.live.lock().await.clear();
    if let Err(log) = once_logged("kotton-runner ended").await {
        panic!("dropping the instance did not end its runner. The daemon logged:\n{log}");
    }
}

/// **A runner that takes one op answers and ends, and one past its deadline is killed.**
///
/// The other place the daemon starts a runner. The first launch is given time and answers;
/// the second is given a millisecond, less than the runner takes to start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_op_runner_answers_and_one_past_its_deadline_is_killed() {
    const DEADLINE: &str = "KOTTON_RUNNER_DEADLINE_MS";
    let desk = Desk::with_the_probe(|manifest| {
        let one_op = manifest.replace("kind    = \"long-lived\"", "");
        assert_ne!(one_op, manifest, "the probe's manifest says it is long-lived");
        one_op
    })
    .await;

    std::env::set_var(DEADLINE, PATIENCE.as_millis().to_string());
    let launched = desk.launch(&[]).await;
    // Its window is closed, so the second launch is not an ask for one that is open.
    desk.live.end_what_is_over(&desk.host, |_| true).await;
    std::env::set_var(DEADLINE, "1");
    let late = desk.launch(&[]).await;
    std::env::remove_var(DEADLINE);

    let launched = launched.unwrap_or_else(|e| panic!("the probe did not launch: {e}\nThe daemon logged:\n{}", logged()));
    let UserResponse::AppLaunched { patches, .. } = launched else {
        panic!("a launch answers that the app is launched");
    };
    let report: Value = serde_json::from_slice(&patches.first().expect("the report")[1..]).expect("JSON");
    // One op leaves no channel to ask on, so such an app is handed no folder, and there is no drive to say anything of.
    assert_eq!(report, serde_json::json!({ "directories": 0, "drives": [], "reads": [] }));

    let late = late.expect_err("a launch past its deadline is refused").to_string();
    assert!(late.contains("exceeded its 1ms time budget and was killed"), "{late}\n{}", logged());
    // The first ended well by itself, and the second when the daemon killed it.
    for code in ["code=0x0", "code=0x1"] {
        if let Err(log) = once_logged(code).await {
            panic!("no runner ended with {code}. The daemon logged:\n{log}");
        }
    }
    assert!(desk.live.lock().await.is_empty(), "neither is kept");
}

/// **A runner that cannot be confined is not started, and the launch says why.** The body its
/// profile grants is gone, so the container cannot be made as the profile says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_that_cannot_be_confined_is_not_started() {
    let desk = Desk::with_the_probe(|manifest| manifest).await;
    std::fs::remove_file(desk.base.path().join("apps").join(&desk.app_id).join("app.wasm")).unwrap();

    let refused = desk.launch(&["today.txt"]).await.expect_err("nothing confines it").to_string();
    assert!(refused.contains("app.wasm, which does not exist"), "{refused}");
    assert!(desk.live.lock().await.is_empty(), "no instance is kept");
    assert!(desk.host.files.asked.lock().unwrap().is_empty(), "no app asked for a file");
}
