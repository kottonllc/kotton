// SPDX-License-Identifier: AGPL-3.0-or-later
//! The host a person keeps on their own computer: set up once, and run for as long as Kotton is.
//!
//! **A host is a process of its own, under a key of its own.** Its program is started beside this
//! daemon's; it makes that key in its own state, `host` in the person's directory
//! ([`HOME_HOST_DIR`]), and no key of the person's reaches it. It is made for the operator key
//! minted here as `mint` mints one ([`operator::mint`]), which stays sealed in the person's store:
//! what the host is handed is its public half, in the arguments of its `create`.
//!
//! **It listens on this computer alone**, whatever this daemon was started with ([`command`]).
//!
//! **It ends with its starter.** It serves until its standard input ends, and [`Keeper::stop`] and
//! the end of this process both end that: so no host outlives the daemon that started it.
//!
//! What is kept of it here is a row of `device_config` ([`HOME_HOSTS_KEY`]), which is read before
//! anyone is unlocked: a host serves the person's other devices while nobody sits here.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kotton_device::config::db as device_config_db;
use kotton_sync::engine::HOME_HOST_DIR;
use kotton_wire::ipc::{OperatedService, UserResponse, CREATED_ALREADY};
use kotton_wire::line::InstanceLine;
use kotton_wire::ClosingWhy;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{give_up, liveness, note_failure, operator, SidecarState, SidecarStates};
use crate::residency::UserRegistry;
use crate::surface_proxy::SurfaceProxy;

/// `device_config` key holding every host kept on this computer, as JSON ([`Kept`]).
const HOME_HOSTS_KEY: &str = "home-hosts";

/// What the operator key is minted under: a name a person did not pick, so not one they might.
const NAME: &str = "this-computer";

/// The ports a host listens on, of which it takes the first free one when it is set up.
const PORTS: std::ops::RangeInclusive<u16> = 7710..=7719;

/// How long a host has to be made, and then to say its line.
const WITHIN: Duration = Duration::from_secs(30);

/// How long a host has to close what it holds once its input has ended.
const TO_CLOSE: Duration = Duration::from_secs(5);

/// One host kept on this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    /// Whose it is.
    user_id: String,
    /// The name of its door, drawn at random: on some computers every program sees the name.
    door: String,
    /// The port it listens on, on this computer alone.
    port: u16,
    /// Its line, or none where the setup that wrote this did not finish.
    line: Option<String>,
}

impl Kept {
    /// A host for `user_id` that shares no door and no port with those of `others`.
    fn draw(user_id: &str, others: &[Kept]) -> Option<Self> {
        let free = |port: &u16| {
            let ours = others.iter().any(|other| other.port == *port);
            !ours && std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, *port)).is_ok()
        };
        let door = format!("khost-{}", hex::encode(rand::random::<[u8; 8]>()));
        Some(Self { user_id: user_id.to_owned(), door, port: PORTS.clone().find(free)?, line: None })
    }

    /// Its state directory, under this daemon's `base`.
    fn dir(&self, base: &Path) -> PathBuf {
        base.join("users").join(&self.user_id).join(HOME_HOST_DIR)
    }
}

/// The hosts kept on this computer. A record that does not read is an error, never written over.
async fn kept(device_db: &SqlitePool) -> std::io::Result<Vec<Kept>> {
    match device_config_db::get_key(device_db, HOME_HOSTS_KEY).await? {
        Some(row) => Ok(serde_json::from_str(&row)?),
        None => Ok(Vec::new()),
    }
}

async fn keep(device_db: &SqlitePool, all: &[Kept]) -> std::io::Result<()> {
    let row = if all.is_empty() { None } else { Some(serde_json::to_string(all)?) };
    device_config_db::set_key(device_db, HOME_HOSTS_KEY, row.as_deref()).await
}

/// The host's program at `program`, over the state in `dir`, from an environment of the variables
/// `named`. Of Kotton's own it is given these four and no other: the daemon's say where the
/// daemon's state and door are, and what the daemon listens on.
fn command(program: &Path, dir: &Path, kept: &Kept, named: impl Iterator<Item = OsString>) -> Command {
    let mut command = Command::new(program);
    super::leave_out_kottons(&mut command, named, &["KUID_"]);
    command
        .env("KOTTON_BASE_DIR", dir)
        .env("KVAULTD_IPC_NAME", &kept.door)
        .env("KOTTON_PEER_LISTEN_PORT", kept.port.to_string())
        .env("KOTTON_PAIR_LOCAL_ONLY", "1");
    command
}

/// [`command`], to create the host for the operator whose public half is `operator`.
fn create_command(program: &Path, dir: &Path, kept: &Kept, operator: &str, named: impl Iterator<Item = OsString>) -> Command {
    let mut command = command(program, dir, kept, named);
    command.arg("create").arg("--state-dir").arg(dir).args(["--operator", operator]);
    command
}

fn environment() -> impl Iterator<Item = OsString> {
    std::env::vars_os().map(|(name, _)| name)
}

/// The hosts this daemon runs, one for each person who keeps one here.
#[derive(Clone)]
pub(crate) struct Keeper(Arc<Inner>);

struct Inner {
    /// The host's program. Changed by a test alone.
    program: std::sync::Mutex<PathBuf>,
    base: PathBuf,
    device_db: Arc<SqlitePool>,
    states: SidecarStates,
    window: Arc<SurfaceProxy>,
    /// Set once, when the daemon stops: a setup under way ends, and none begins.
    stopping: watch::Sender<bool>,
    /// Those that run, by person. Held for the whole of a setup, a start and a stop, so there is
    /// one of these at a time and the record is changed by one.
    running: tokio::sync::Mutex<HashMap<String, Running>>,
}

/// One host under supervision.
struct Running {
    /// Its row in `kotton sidecars`.
    row: String,
    stop: watch::Sender<bool>,
    supervised: JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        self.stop.send_replace(true);
        let _ = self.supervised.await;
    }
}

impl Keeper {
    pub(super) fn new(
        program: PathBuf,
        base: PathBuf,
        device_db: Arc<SqlitePool>,
        states: SidecarStates,
        window: Arc<SurfaceProxy>,
    ) -> Self {
        Self(Arc::new(Inner {
            program: std::sync::Mutex::new(program),
            base,
            device_db,
            states,
            window,
            stopping: watch::Sender::new(false),
            running: Default::default(),
        }))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn run_with(&self, program: PathBuf) {
        *self.0.program.lock().unwrap() = program;
    }

    /// Start every host whose setup finished.
    pub(super) async fn start_kept(&self) {
        let mut running = self.0.running.lock().await;
        if *self.0.stopping.borrow() {
            return;
        }
        match kept(&self.0.device_db).await {
            Ok(all) => {
                for host in all.iter().filter(|host| host.line.is_some()) {
                    self.start(&mut running, host);
                }
            }
            Err(e) => tracing::error!("the record of the hosts kept here does not read, so none is started: {e}"),
        }
    }

    /// Set up a host for `user_id` and run it, or answer the line of the one they have. A setup
    /// that stopped part of the way is finished by the next.
    pub(super) async fn set_up(&self, users: &UserRegistry, user_id: &str) -> UserResponse {
        if cfg!(target_os = "macos") {
            return UserResponse::Error { message: "A Mac keeps no host yet, so none was made.".into() };
        }
        let mut stopping = self.0.stopping.subscribe();
        let mut running = self.0.running.lock().await;
        let set_up = tokio::select! {
            biased;
            _ = stopping.wait_for(|stopping| *stopping) => Err("Kotton is closing, so no host was set up.".to_owned()),
            set_up = self.set_up_among(&mut running, users, user_id) => set_up,
        };
        drop(running);
        match set_up {
            Ok((line, made)) => {
                if made {
                    self.0.window.closing_asks(Some(ClosingWhy::KeepsAHost)).await;
                }
                UserResponse::HostKept { line, made }
            }
            Err(message) => UserResponse::Error { message },
        }
    }

    async fn set_up_among(
        &self,
        running: &mut HashMap<String, Running>,
        users: &UserRegistry,
        user_id: &str,
    ) -> Result<(String, bool), String> {
        let unkept = |e: std::io::Error| format!("The record of the hosts kept here could not be read or written: {e}");
        let mut all = kept(&self.0.device_db).await.map_err(unkept)?;
        let at = all.iter().position(|host| host.user_id == user_id);
        if let Some(line) = at.and_then(|at| all[at].line.clone()) {
            return Ok((line, false));
        }
        let operator = operator_key(users, user_id)?;
        // On disk before the host is made, so that a setup stopped here is finished with the same
        // door and port.
        let at = match at {
            Some(at) => at,
            None => {
                let none_free = || format!("No port from {} to {} is free for a host.", PORTS.start(), PORTS.end());
                all.push(Kept::draw(user_id, &all).ok_or_else(none_free)?);
                keep(&self.0.device_db, &all).await.map_err(unkept)?;
                all.len() - 1
            }
        };
        self.create(&all[at], &operator).await.map_err(|e| {
            tracing::error!("a host was not made: {e}");
            "The host was not made. Kotton's log says why.".to_owned()
        })?;
        let mut says = self.start(running, &all[at]);
        let said = tokio::time::timeout(WITHIN, says.wait_for(Option::is_some)).await;
        let line = said.ok().and_then(Result::ok).and_then(|line| line.clone());
        all[at].line = line.clone();
        let kept = match line {
            Some(line) => keep(&self.0.device_db, &all).await.map_err(unkept).map(|()| (line, true)),
            None => Err("The host was made and did not start. Kotton's log says why.".to_owned()),
        };
        if kept.is_err() {
            self.end(running, user_id).await;
        }
        kept
    }

    /// Have the host's program make `kept`'s state for `operator`, where an earlier setup did not.
    async fn create(&self, kept: &Kept, operator: &str) -> std::io::Result<()> {
        let program = self.0.program.lock().unwrap().clone();
        let mut create = create_command(&program, &kept.dir(&self.0.base), kept, operator, environment());
        create.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
        let making = kotton_proc::spawn_serialised(&mut create)?.wait_with_output();
        let made = tokio::time::timeout(WITHIN, making).await.map_err(|_| std::io::Error::other("it took too long"))??;
        if made.status.success() || made.status.code() == Some(CREATED_ALREADY) {
            return Ok(());
        }
        Err(std::io::Error::other(format!("{}: {}", ending(&Ok(made.status)), String::from_utf8_lossy(&made.stderr).trim())))
    }

    /// Run `kept`'s host. What is returned is told its line at each start, and closes where it is
    /// given up on.
    fn start(&self, running: &mut HashMap<String, Running>, kept: &Kept) -> watch::Receiver<Option<String>> {
        let named = |n: usize| if n == 1 { "host".to_owned() } else { format!("host {n}") };
        let mut rows = (1..).map(named);
        let row = rows.find(|row| !running.values().any(|other| other.row == *row)).expect("the names have no end");
        let ((says, line), (stop, stopped)) = (watch::channel(None), watch::channel(false));
        let program = self.0.program.lock().unwrap().clone();
        let start = {
            let (kept, dir) = (kept.clone(), kept.dir(&self.0.base));
            move || {
                let mut command = command(&program, &dir, &kept, environment());
                command.arg("--until-input-ends").stdin(Stdio::piped());
                command.stdout(Stdio::piped()).stderr(Stdio::piped());
                command
            }
        };
        let supervised = tokio::spawn(supervise(row.clone(), start, Arc::clone(&self.0.states), says, stopped));
        running.insert(kept.user_id.clone(), Running { row, stop, supervised });
        line
    }

    /// End `user_id`'s host, and its row with it.
    async fn end(&self, running: &mut HashMap<String, Running>, user_id: &str) {
        if let Some(host) = running.remove(user_id) {
            let row = host.row.clone();
            host.stop().await;
            self.0.states.write().unwrap().remove(&row);
        }
    }

    /// End `user_id`'s host and forget it, as they leave this computer: its state is in the
    /// directory that is about to go.
    pub(crate) async fn let_go(&self, user_id: &str) {
        let mut running = self.0.running.lock().await;
        self.end(&mut running, user_id).await;
        let mut all = match kept(&self.0.device_db).await {
            Ok(all) => all,
            Err(e) => return tracing::error!("the record of the hosts kept here does not read, so it stays: {e}"),
        };
        let before = all.len();
        all.retain(|host| host.user_id != user_id);
        if all.len() == before {
            return;
        }
        if let Err(e) = keep(&self.0.device_db, &all).await {
            tracing::error!("a host that was let go is on the record still: {e}");
        }
        drop(running);
        if all.is_empty() {
            self.0.window.closing_asks(None).await;
        }
    }

    /// End every host, awaited to the end of each process. None is started after.
    pub(super) async fn stop(&self) {
        self.0.stopping.send_replace(true);
        let running = std::mem::take(&mut *self.0.running.lock().await);
        for host in running.values() {
            host.stop.send_replace(true);
        }
        for host in running.into_values() {
            host.stop().await;
        }
    }

    /// Tell each window that attaches that closing asks, where a host is kept here. A window told
    /// nothing asks nothing.
    pub(super) async fn tell_each_window(self) {
        let mut attachments = self.0.window.attachments();
        let mut told = 0;
        while attachments.wait_for(|attached| *attached > told).await.is_ok() {
            told = *attachments.borrow_and_update();
            let all = kept(&self.0.device_db).await.unwrap_or_default();
            if all.iter().any(|host| host.line.is_some()) {
                self.0.window.closing_asks(Some(ClosingWhy::KeepsAHost)).await;
            }
        }
    }

    /// Where `user_id`'s host answers its own computer's callers, for a case that asks it.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) async fn door(&self, user_id: &str) -> Option<kotton_sys::ipc::IpcEndpoint> {
        let host = kept(&self.0.device_db).await.ok()?.into_iter().find(|host| host.user_id == user_id)?;
        #[cfg(windows)]
        return Some(kotton_sys::ipc::IpcEndpoint::NamedPipe(host.door));
        #[cfg(unix)]
        {
            let dir = host.dir(&self.0.base).to_string_lossy().into_owned();
            let env = |name: &str| if name == "KOTTON_BASE_DIR" { Some(dir.clone()) } else { std::env::var(name).ok() };
            let path = kotton_common::paths::daemon_socket_path_in(&env, &host.door).ok()?;
            Some(kotton_sys::ipc::IpcEndpoint::UnixSocket(path))
        }
    }
}

/// The public half of the key `user_id`'s host is made for: the one that waits under [`NAME`], and
/// a new one only where none does. A mint under a name that waits replaces its key, and a host made
/// for the key before would be left with an operator nobody holds.
fn operator_key(users: &UserRegistry, user_id: &str) -> Result<String, String> {
    match operator::mints(users, user_id) {
        UserResponse::OperatorMints { mints } => {
            if let Some(waits) = mints.into_iter().find(|m| m.service == OperatedService::Vault && m.name == NAME) {
                return Ok(waits.key);
            }
        }
        refused => return Err(kotton_wire::ipc::own_daemon_said(&refused)),
    }
    if let UserResponse::OperatorHeld { names } = operator::held_of(users, user_id, OperatedService::Vault) {
        if names.iter().any(|name| name == NAME) {
            return Err(format!(
                "You already keep the key of a host called {NAME}, so none was set up here. Forget that key, then \
                 say `host here` again."
            ));
        }
    }
    match operator::mint(users, user_id, OperatedService::Vault, Some(NAME), None) {
        UserResponse::OperatorMinted { key, .. } => Ok(key),
        refused => {
            tracing::error!("no key was made for a host: {}", kotton_wire::ipc::own_daemon_said(&refused));
            Err("No key could be made for the host, so none was set up. Kotton's log says why.".to_owned())
        }
    }
}

/// How a process ended, in the words the readout gives.
fn ending(ended: &std::io::Result<std::process::ExitStatus>) -> String {
    match ended.as_ref().map(std::process::ExitStatus::code) {
        Ok(Some(code)) => format!("exited with code {code}"),
        Ok(None) => "was killed by a signal".to_owned(),
        Err(e) => format!("could not be started: {e}"),
    }
}

/// Run the host `start` makes the command of until `stop` says to end it, as the row `row` of the
/// readout. **Any end that was not asked for is started again**, a clean one too, since a host that
/// is kept is meant to be up; one that never got going is given up on ([`liveness`]), and `says` is
/// let go. `says` is told the line of each start.
async fn supervise(
    row: String,
    start: impl Fn() -> Command,
    states: SidecarStates,
    says: watch::Sender<Option<String>>,
    mut stop: watch::Receiver<bool>,
) {
    const FIRST_WAIT: Duration = Duration::from_secs(1);
    let mut wait = FIRST_WAIT;
    let mut restart_count = 0;
    let mut liveness = liveness::Liveness::default();
    loop {
        let began = Instant::now();
        let mut started = kotton_proc::spawn_serialised(&mut start());
        {
            let mut states = states.write().unwrap();
            let last = states.get(&row).and_then(|before| before.failed.clone());
            let state = SidecarState {
                failed: last,
                enabled: true,
                running: started.is_ok(),
                pid: started.as_ref().ok().and_then(tokio::process::Child::id),
                port: None,
                restart_count,
                started_at: started.is_ok().then(|| chrono::Utc::now().timestamp()),
                acts_for: None,
            };
            states.insert(row.clone(), state);
        }
        // Held to the child's end: it serves for as long as this is open.
        let input = started.as_mut().ok().and_then(|child| child.stdin.take());
        if let Some(output) = started.as_mut().ok().and_then(|child| child.stdout.take()) {
            tokio::spawn(read_from_the_host(output, row.clone(), says.clone()));
        }
        if let Some(log) = started.as_mut().ok().and_then(|child| child.stderr.take()) {
            tokio::spawn(log_of_the_host(log, row.clone()));
        }
        let ended = match started {
            Ok(mut child) => {
                let ended = tokio::select! {
                    ended = child.wait() => Some(ended),
                    _ = stop.wait_for(|stop| *stop) => None,
                };
                if ended.is_none() {
                    drop(input);
                    if tokio::time::timeout(TO_CLOSE, child.wait()).await.is_err() {
                        tracing::warn!("{row} did not close in {}s, so it was killed", TO_CLOSE.as_secs());
                        let _ = child.kill().await;
                    }
                }
                ended
            }
            Err(e) => Some(Err(e)),
        };
        if let Some(state) = states.write().unwrap().get_mut(&row) {
            state.running = false;
            state.pid = None;
        }
        let Some(ended) = ended else { return };
        restart_count += 1;
        if let Some(reason) = liveness.exited(began.elapsed(), &ended) {
            return give_up(&row, &states, reason);
        }
        note_failure(&row, &states, ending(&ended));
        if began.elapsed() >= liveness::EARLY {
            wait = FIRST_WAIT;
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.wait_for(|stop| *stop) => return,
        }
        wait = (wait * 2).min(Duration::from_secs(60));
    }
}

/// Tell `says` the host's line, which is the first line of its standard output. Started by Kotton,
/// the host writes its log to standard error; standard output carries its line and nothing else.
/// What else comes is read to its end and dropped, so that the host never waits on a full pipe.
async fn read_from_the_host(output: impl AsyncRead + Unpin, row: String, says: watch::Sender<Option<String>>) {
    let mut output = BufReader::new(output);
    let mut line = Vec::new();
    if matches!(output.read_until(b'\n', &mut line).await, Ok(read) if read > 0) {
        match a_hosts_line(&String::from_utf8_lossy(&line)) {
            Ok(line) => drop(says.send_replace(Some(line))),
            Err(why) => tracing::error!("{row}: {why}"),
        }
    }
    let _ = tokio::io::copy(&mut output, &mut tokio::io::sink()).await;
}

/// `text` as the line of a host, and of nothing else that prints one.
fn a_hosts_line(text: &str) -> Result<String, &'static str> {
    match InstanceLine::parse(text.trim()) {
        Ok(line) if line.kind == OperatedService::Vault => Ok(text.trim().to_owned()),
        _ => Err("what it printed first is not a host's line, so it was not taken."),
    }
}

/// Put a host's log in this daemon's, line by line to its end, so that the host never waits on a
/// full pipe.
async fn log_of_the_host(log: impl AsyncRead + Unpin, row: String) {
    let mut lines = BufReader::new(log).split(b'\n');
    while let Ok(Some(line)) = lines.next_segment().await {
        tracing::info!("{row}: {}", String::from_utf8_lossy(&line).trim());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_store::runtime::user::UserStore;

    /// This device, with `people` resident, and a keeper whose program is one that is not there.
    async fn a_keeper(base: &Path, people: &[&str]) -> (Keeper, UserRegistry) {
        let db = kotton_record::open_sqlite(&base.join("device.db")).await.unwrap();
        sqlx::query("CREATE TABLE device_config (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&db).await.unwrap();
        let users = UserRegistry::new();
        for id in people {
            let keys = kotton_store::runtime::UserKeys::new(Some([7u8; 32]));
            let shelves = kotton_store::LocalShelves(kotton_fs::OsFilesystem);
            let store = UserStore::create(id, "did:key:z6MkLeeDesk", base.join("users").join(id), keys, &shelves).unwrap();
            users.install_for_a_case(id.to_string(), Arc::new(store));
        }
        let (program, window) = (base.join("no-such-host"), Arc::new(SurfaceProxy::new()));
        (Keeper::new(program, base.to_owned(), Arc::new(db), Default::default(), window), users)
    }

    fn a_host_of(user_id: &str) -> Kept {
        Kept { user_id: user_id.into(), door: "khost-0011223344556677".into(), port: 7710, line: None }
    }

    fn waiting(users: &UserRegistry, user_id: &str) -> Vec<String> {
        let UserResponse::OperatorMints { mints } = operator::mints(users, user_id) else { panic!("they are open") };
        mints.into_iter().map(|waits| waits.key).collect()
    }

    /// Every variable a command sets or leaves out, by name.
    fn environment_of(command: &Command) -> std::collections::BTreeMap<String, Option<String>> {
        let text = |text: &std::ffi::OsStr| text.to_str().unwrap().to_owned();
        command.as_std().get_envs().map(|(name, value)| (text(name), value.map(text))).collect()
    }

    /// **The host is started on this computer alone whatever this daemon was started with, and with
    /// no variable of Kotton's but its own four.** What is not Kotton's it keeps.
    #[test]
    fn the_host_is_started_same_machine_only_whatever_the_daemon_was_started_with() {
        let kottons = ["KOTTON_PAIR_LOCAL_ONLY", "KOTTON_SECRETS", "KOTTON_BASE_DIR", "KUSERD_IPC_NAME", "KVAULTD_QUOTA_BYTES", "KUID_X"];
        let named = kottons.iter().chain(&["SystemRoot", "PATH", "XDG_RUNTIME_DIR"]).map(OsString::from);
        let command = command(Path::new("host"), Path::new("state"), &a_host_of("lee"), named);
        let mut expected: std::collections::BTreeMap<_, _> = kottons.map(|name| (name.to_owned(), None)).into();
        for (name, value) in [
            ("KOTTON_BASE_DIR", "state"),
            ("KVAULTD_IPC_NAME", "khost-0011223344556677"),
            ("KOTTON_PEER_LISTEN_PORT", "7710"),
            ("KOTTON_PAIR_LOCAL_ONLY", "1"),
        ] {
            expected.insert(name.into(), Some(value.into()));
        }
        assert_eq!(environment_of(&command), expected);
    }

    /// **The host is handed the public half of the key minted for it, and never the secret**, in
    /// its arguments and in its environment. It has no input when it is made.
    #[tokio::test]
    async fn the_host_is_handed_the_public_half_and_never_the_secret() {
        let base = tempfile::tempdir().unwrap();
        let (_, users) = a_keeper(base.path(), &["lee"]).await;
        let public = operator_key(&users, "lee").unwrap();
        let store = users.get("lee").unwrap();
        let minted = operator::minted(&store).unwrap();
        let secret = minted[0].lines().find_map(|line| line.strip_prefix("operator=")).expect("the store holds the secret").to_owned();
        assert_eq!(secret.len(), 64);
        assert_ne!(public, secret);

        let command = create_command(Path::new("host"), Path::new("state"), &a_host_of("lee"), &public, environment());
        let arguments: Vec<_> = command.as_std().get_args().map(|a| a.to_str().unwrap().to_owned()).collect();
        assert_eq!(arguments, ["create", "--state-dir", "state", "--operator", public.as_str()]);
        assert!(!format!("{command:?} {:?}", environment_of(&command)).contains(&secret));
    }

    /// A second mint under a name that waits would replace the key a host may already be made for.
    #[tokio::test]
    async fn a_key_is_minted_only_where_none_waits() {
        let base = tempfile::tempdir().unwrap();
        let (_, users) = a_keeper(base.path(), &["lee"]).await;
        let key = operator_key(&users, "lee").unwrap();
        assert_eq!(operator_key(&users, "lee").unwrap(), key);
        assert_eq!(waiting(&users, "lee"), [key]);
    }

    /// A key kept already under the name a host here takes is answered in words of this verb's own,
    /// and nothing is minted, kept or started.
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_key_kept_under_the_hosts_name_is_answered_with_what_to_do() {
        use kotton_peer::operator::{Operates, OperatorCredential};
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        let kept_already = OperatorCredential {
            name: NAME.into(),
            key: ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]),
            operates: Operates::Vault { vault: [2u8; 32], addr: Some("192.0.2.1:7710".parse().unwrap()) },
        };
        operator::keep_credentials(&users.get("lee").unwrap(), &[kept_already]).unwrap();
        let UserResponse::Error { message } = keeper.set_up(&users, "lee").await else { panic!("it was set up") };
        assert_eq!(
            message,
            "You already keep the key of a host called this-computer, so none was set up here. Forget that key, then \
             say `host here` again."
        );
        assert_eq!(waiting(&users, "lee"), Vec::<String>::new());
        assert_eq!(kept(&keeper.0.device_db).await.unwrap(), []);
        assert!(keeper.0.running.lock().await.is_empty());
    }

    /// **The first line of a host's output is its line or nothing is**: the line of another kind is
    /// refused, and so is anything that is no line, whatever comes after.
    #[tokio::test]
    async fn a_first_line_of_another_kind_is_refused() {
        let of = |kind| InstanceLine::new(kind, "", [9u8; 32]).unwrap().to_text();
        let (host, relay) = (of(OperatedService::Vault), of(OperatedService::Relay));
        for (printed, taken) in [
            (format!("{host}\n"), Some(host.clone())),
            (format!("{host}\n{relay}\n"), Some(host.clone())),
            (format!("{relay}\n{host}\n"), None),
            (format!("a word\n{host}\n"), None),
            (String::new(), None),
        ] {
            let (says, line) = watch::channel(None);
            read_from_the_host(printed.as_bytes(), "host".into(), says).await;
            assert_eq!(*line.borrow(), taken, "{printed:?}");
        }
    }

    #[test]
    fn two_people_get_two_doors_two_ports_and_two_directories() {
        let ana = Kept::draw("ana", &[]).expect("a port is free");
        let ben = Kept::draw("ben", std::slice::from_ref(&ana)).expect("and another");
        assert_ne!(ana.door, ben.door);
        assert_ne!(ana.port, ben.port);
        assert_ne!(ana.dir(Path::new("base")), ben.dir(Path::new("base")));
        assert!(!ana.door.contains("ana") && ana.door.len() == "khost-".len() + 16, "{}", ana.door);
        let every_port: Vec<_> = PORTS.map(|port| Kept { port, ..ana.clone() }).collect();
        assert_eq!(Kept::draw("ben", &every_port), None);
    }

    #[tokio::test]
    async fn the_record_reads_back_what_was_kept() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &[]).await;
        let db = &keeper.0.device_db;
        assert_eq!(kept(db).await.unwrap(), []);
        let all = [a_host_of("ana"), Kept { line: Some("a line".into()), ..a_host_of("ben") }];
        keep(db, &all).await.unwrap();
        assert_eq!(kept(db).await.unwrap(), all);
        keep(db, &[]).await.unwrap();
        assert_eq!(kept(db).await.unwrap(), []);
    }

    /// A record that does not read starts no host, and no setup writes over it.
    #[tokio::test]
    async fn a_record_that_does_not_read_starts_no_host() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        let row = || device_config_db::get_key(&keeper.0.device_db, HOME_HOSTS_KEY);
        device_config_db::set_key(&keeper.0.device_db, HOME_HOSTS_KEY, Some("not a record")).await.unwrap();
        keeper.start_kept().await;
        assert!(keeper.0.running.lock().await.is_empty());
        let refused = keeper.set_up(&users, "lee").await;
        assert!(matches!(refused, UserResponse::Error { .. }), "{refused:?}");
        assert_eq!(row().await.unwrap().as_deref(), Some("not a record"));
        assert_eq!(waiting(&users, "lee"), Vec::<String>::new());
    }

    /// A Mac is told in a sentence and nothing is minted, kept or started. Everywhere else a
    /// program that is not there is a host that was not made, and the key that was minted waits.
    #[tokio::test]
    async fn on_a_mac_setup_makes_nothing() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        let UserResponse::Error { message } = keeper.set_up(&users, "lee").await else { panic!("there is no program") };
        assert!(keeper.0.running.lock().await.is_empty());
        if cfg!(target_os = "macos") {
            assert_eq!(message, "A Mac keeps no host yet, so none was made.");
            assert_eq!(kept(&keeper.0.device_db).await.unwrap(), []);
            assert_eq!(waiting(&users, "lee"), Vec::<String>::new());
        } else {
            assert_eq!(message, "The host was not made. Kotton's log says why.");
        }
    }

    /// Once the daemon stops, a setup makes nothing and what is on the record is not started.
    #[tokio::test]
    async fn nothing_is_set_up_or_started_once_the_daemon_stops() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        keep(&keeper.0.device_db, &[Kept { line: Some("a line".into()), ..a_host_of("ana") }]).await.unwrap();
        keeper.stop().await;
        keeper.start_kept().await;
        assert!(matches!(keeper.set_up(&users, "lee").await, UserResponse::Error { .. }));
        assert!(keeper.0.running.lock().await.is_empty());
        assert_eq!(waiting(&users, "lee"), Vec::<String>::new());
    }

    /// A program at `dir` that writes down each `create` it is asked, answers it with `status`, and
    /// serves as a host does: it says a line, then reads its input to the end. Every start writes
    /// down what it was given as input, in `input`.
    #[cfg(all(unix, not(target_os = "macos")))]
    fn a_program_in(dir: &Path, status: i32) -> (PathBuf, PathBuf, String) {
        use std::os::unix::fs::PermissionsExt as _;
        let (program, asked) = (dir.join("a-host"), dir.join("asked"));
        let line = InstanceLine::new(OperatedService::Vault, "", [9u8; 32]).unwrap().to_text();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = create ]; then echo \"$5\" >> '{}'; cat >> '{input}'; exit {status}; fi\n\
             echo a word of its log >&2\necho '{line}'\nexec cat >> '{input}'\n",
            asked.display(),
            input = dir.join("input").display(),
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        (program, asked, line)
    }

    /// **A setup that stopped after the host was made is finished by the next**, with the key that
    /// waits, the door and the port of the first. The program refuses to make a host again, and
    /// says that the one there is this key's. Neither start is given a word on its input.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_setup_that_stopped_after_create_finishes_with_the_key_that_waits() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        let key = operator_key(&users, "lee").unwrap();
        let begun = a_host_of("lee");
        keep(&keeper.0.device_db, std::slice::from_ref(&begun)).await.unwrap();
        keeper.start_kept().await;
        assert!(keeper.0.running.lock().await.is_empty(), "one that was not finished was started");

        let (program, asked, line) = a_program_in(base.path(), CREATED_ALREADY);
        keeper.run_with(program);
        let UserResponse::HostKept { line: said, made: true } = keeper.set_up(&users, "lee").await else { panic!("not made") };
        assert_eq!(said, line);
        assert_eq!(kept(&keeper.0.device_db).await.unwrap(), [Kept { line: Some(line), ..begun }]);
        assert_eq!(std::fs::read_to_string(asked).unwrap().trim(), key);
        assert_eq!(waiting(&users, "lee"), [key], "a second key was minted");

        let running = |states: &SidecarStates| states.read().unwrap().get("host").map(|host| host.running);
        assert_eq!(running(&keeper.0.states), Some(true));
        keeper.stop().await;
        assert_eq!(running(&keeper.0.states), Some(false));
        assert_eq!(std::fs::read_to_string(base.path().join("input")).unwrap(), "", "the host was given input");
    }

    /// A state that holds a host of another key is no host of this person's: it is not started, and
    /// the setup is not finished.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_host_made_for_another_key_is_not_taken_for_this_ones() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        keeper.run_with(a_program_in(base.path(), 1).0);
        assert!(matches!(keeper.set_up(&users, "lee").await, UserResponse::Error { .. }));
        assert!(keeper.0.running.lock().await.is_empty());
        assert_eq!(kept(&keeper.0.device_db).await.unwrap()[0].line, None);
    }

    /// A person who leaves this computer takes their host with them, and nobody else's.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_person_who_leaves_takes_their_host_and_nobody_elses() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["ana", "ben"]).await;
        keeper.run_with(a_program_in(base.path(), 0).0);
        for person in ["ana", "ben"] {
            assert!(matches!(keeper.set_up(&users, person).await, UserResponse::HostKept { made: true, .. }), "{person}");
        }
        let rows = || keeper.0.states.read().unwrap().keys().cloned().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(rows(), ["host".to_owned(), "host 2".to_owned()].into());
        keeper.let_go("ana").await;
        assert_eq!(rows(), ["host 2".to_owned()].into());
        let left: Vec<_> = kept(&keeper.0.device_db).await.unwrap().into_iter().map(|host| host.user_id).collect();
        assert_eq!(left, ["ben"]);
        keeper.stop().await;
    }

    /// A host that never gets going is given up on, with why on its row, and whoever waited for its
    /// line is told that none is coming.
    #[tokio::test]
    async fn a_host_that_never_starts_is_given_up_on_and_says_why() {
        let (says, line) = watch::channel(None);
        let (_stop, stopped) = watch::channel(false);
        let states = SidecarStates::default();
        let start = || Command::new("/no/such/host");
        supervise("host".into(), start, Arc::clone(&states), says, stopped).await;
        assert!(line.has_changed().is_err(), "it may still say its line");
        let states = states.read().unwrap();
        assert!(!states["host"].running);
        assert!(states["host"].failed.as_deref().is_some_and(|why| why.contains("could not be spawned")), "{:?}", states["host"].failed);
    }
}
