// SPDX-License-Identifier: AGPL-3.0-or-later
//! The host a person keeps on their own computer: set up once, and run for as long as Kotton is.
//!
//! **A host is a process of its own, under a key of its own.** Its program is started beside this
//! daemon's; it makes that key in its own state, `host` in the person's directory
//! ([`HOME_HOST_DIR`]), and no key of the person's reaches it. It is made for the operator key
//! minted here as `mint` mints one ([`operator::mint`]), which stays sealed in the person's store:
//! what the host is handed is its public half, in the arguments of its `create`.
//!
//! **It is up on the person's home network and on no other.** Which network that is they say, once
//! for each host ([`Keeper::home`]), and what is kept of it is the mark of its router, here and
//! nowhere else: the host is told the address to listen at and the network to answer
//! ([`command`]), never the mark. Every five seconds the network is read again ([`Keeper::look`]).
//! On another, or on none that can be told, the host's process is ended, so nothing of it listens;
//! back on the home network it is started again, and at a new address it is moved there
//! ([`stands`] is the whole rule). A Kotton started for this computer alone reads no network, and
//! its host listens on this computer alone.
//!
//! **It is told what to do on its standard input and nowhere else on this computer**
//! ([`Running::tell`]): it makes no door here. On Unix the channel is a connected socket pair
//! ([`on_a_channel`]).
//!
//! **It ends with its starter.** It serves until its standard input ends, and [`Keeper::stop`] and
//! the end of this process both end that: so no host outlives the daemon that started it.
//!
//! **A person makes their first drive on it from the New drive card** ([`Keeper::share`]): one press
//! sets the host up, asks whether this network is home where that is not said, admits the host by a
//! ceremony on this computer alone ([`admit_host_here`]) and makes the drive. The key it is held to
//! is that of the line kept here since it was set up, and a start under any other key is ended
//! ([`Keeper::line`]). Nothing records how far a press came: the next reads what is there, and does
//! the rest.
//!
//! What is kept of it here is a row of `device_config` ([`HOME_HOSTS_KEY`]), which is read before
//! anyone is unlocked: a host serves the person's other devices while nobody sits here.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use kotton_device::config::db as device_config_db;
use kotton_device::users::drive_verbs::{finish_first, make_first, MadeFirst};
use kotton_device::users::pairing::{admit_host_here, HostAtStart, NotAdmitted};
use kotton_ipc::FrameRead;
use kotton_net::transport::quic::OnLink;
use kotton_peer::home_network::{home_network_here, HomeNetworkHere};
use kotton_peer::local_door::RouterKey;
use kotton_sync::engine::HOME_HOST_DIR;
use kotton_wire::ipc::{HostNetwork, HostStarterRequest, OperatedService, UserResponse, CREATED_ALREADY};
use kotton_wire::line::InstanceLine;
use kotton_wire::{ClosingWhy, Doing, HostStop, PlatformPrompt, PromptAnswer};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use super::change_host::Change;
use super::{drives_told, get_it_back, give_up, liveness, note_failure, operator, AgentContext, SidecarState, SidecarStates};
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

/// How often the network is read again.
pub(super) const LOOK_EVERY: Duration = Duration::from_secs(5);

/// One host kept on this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    /// Whose it is.
    user_id: String,
    /// The port it listens on.
    port: u16,
    /// Its line as it last said it, or none where the setup that wrote this did not finish.
    line: Option<String>,
    /// The mark of its person's home network ([`RouterKey`], in hex), or none where they have said
    /// of no network that it is home. It is kept here and goes nowhere.
    #[serde(default)]
    home: Option<String>,
}

/// What this computer is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Here {
    /// Not read: this daemon was started for this computer alone.
    SameMachine,
    Network(HomeNetworkHere),
}

/// Where a host listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listens {
    OnThisComputer,
    At(OnLink),
}

/// What `here` is to a host whose home is marked `home`, and where the host listens there, or none
/// where it is down. **It is up on the home network, at the address held there, and nowhere else.**
fn stands(home: Option<&str>, here: Here) -> (HostNetwork, Option<Listens>) {
    let Here::Network(here) = here else { return (HostNetwork::SameMachine, Some(Listens::OnThisComputer)) };
    match (home, here.router.map(RouterKey::to_hex), here.on) {
        (_, None, _) => (HostNetwork::CannotTell, None),
        (None, Some(_), _) => (HostNetwork::NotSaid, None),
        (Some(home), Some(router), _) if home != router => (HostNetwork::Elsewhere, None),
        (_, _, None) => (HostNetwork::CannotTell, None),
        (_, _, Some(on)) => (HostNetwork::Home, Some(Listens::At(on))),
    }
}

impl Kept {
    /// A host for `user_id` that shares no port with those of `others`.
    fn draw(user_id: &str, others: &[Kept]) -> Option<Self> {
        let free = |port: &u16| {
            let ours = others.iter().any(|other| other.port == *port);
            !ours && std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, *port)).is_ok()
        };
        Some(Self { user_id: user_id.to_owned(), port: PORTS.clone().find(free)?, line: None, home: None })
    }

    /// The key of its line, or none where it has no line.
    fn key(&self) -> Option<[u8; 32]> {
        key_of(self.line.as_deref()?)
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

fn unkept(e: std::io::Error) -> String {
    format!("The record of the hosts kept here could not be read or written: {e}")
}

/// The host's program at `program`, over the state in `dir`, listening as `listens` says, from an
/// environment of the variables `named`. Of Kotton's own it is given these and no other: the
/// daemon's say where the daemon's state and door are, and what the daemon listens on.
fn command(program: &Path, dir: &Path, kept: &Kept, listens: Listens, named: impl Iterator<Item = OsString>) -> Command {
    let mut command = Command::new(program);
    super::leave_out_kottons(&mut command, named, &["KUID_"]);
    command
        .env("KOTTON_BASE_DIR", dir)
        .env("KOTTON_PEER_LISTEN_PORT", kept.port.to_string());
    // `KOTTON_PUBLIC_ADDR` is the address its line names: where it listens, and so where whoever has
    // the line finds it.
    match listens {
        Listens::OnThisComputer => command.env("KOTTON_PAIR_LOCAL_ONLY", "1").env("KOTTON_PUBLIC_ADDR", "127.0.0.1"),
        Listens::At(on) => command.env("KVAULTD_LISTEN_ADDR", on.to_string()).env("KOTTON_PUBLIC_ADDR", on.ip().to_string()),
    };
    command
}

/// [`command`], to create the host for the operator whose public half is `operator`.
fn create_command(program: &Path, dir: &Path, kept: &Kept, operator: &str, named: impl Iterator<Item = OsString>) -> Command {
    let mut command = command(program, dir, kept, Listens::OnThisComputer, named);
    // Made, it listens nowhere yet, and its line says so until it is started.
    command.env_remove("KOTTON_PUBLIC_ADDR").arg("create").arg("--state-dir").arg(dir).args(["--operator", operator]);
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
    /// What this computer is on, where a test says it instead of the network, and how often that
    /// was read.
    told: std::sync::Mutex<Option<(Here, usize)>>,
    /// The daemon's context, bound once it is built and held weakly ([`Keeper::bind`]).
    ctx: OnceLock<Weak<AgentContext>>,
    /// Those whose first drive is being made on their host ([`Keeper::share`]).
    sharing: std::sync::Mutex<HashSet<String>>,
    /// Whose drives are being given another host, each by its id ([`Keeper::change_host`]).
    changing: std::sync::Mutex<HashSet<(String, String)>>,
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
    listens: Listens,
    /// Its line at each start, closed where it was given up on.
    line: watch::Receiver<Option<String>>,
    channel: Channel,
    stop: watch::Sender<bool>,
    supervised: JoinHandle<()>,
}

/// What a host is told on, as this end of its channel holds it.
#[cfg(unix)]
type Tells = tokio::net::unix::OwnedWriteHalf;
#[cfg(not(unix))]
type Tells = tokio::process::ChildStdin;

/// Start the host of `command` on a channel of its own, whose one end is its standard input and its
/// standard output and whose other is returned: what it is told on, and what it answers on. **On
/// Unix the channel is a connected socket pair**: neither end has a name, and neither can be opened
/// again by a path. On Windows it is two unnamed pipes.
#[cfg(unix)]
fn on_a_channel(mut command: Command) -> std::io::Result<(Child, Tells, impl AsyncRead + Unpin + Send + 'static)> {
    let (ours, its) = std::os::unix::net::UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    let (hears, tells) = tokio::net::UnixStream::from_std(ours)?.into_split();
    command.stdin(std::os::fd::OwnedFd::from(its.try_clone()?)).stdout(std::os::fd::OwnedFd::from(its));
    // `command` holds the host's end too, and is dropped here: this end then hears the host go.
    Ok((kotton_proc::spawn_serialised(&mut command)?, tells, hears))
}

#[cfg(not(unix))]
fn on_a_channel(mut command: Command) -> std::io::Result<(Child, Tells, impl AsyncRead + Unpin + Send + 'static)> {
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = kotton_proc::spawn_serialised(&mut command)?;
    let ends = child.stdin.take().zip(child.stdout.take());
    let (tells, hears) = ends.ok_or_else(|| std::io::Error::other("it was given no channel"))?;
    Ok((child, tells, hears))
}

/// The channel to a host under supervision: what the one that runs is told on, which is closed to
/// end it and is none where none runs, and what each start answers after its line, for whoever
/// listens then.
#[derive(Clone)]
struct Channel {
    input: Arc<tokio::sync::Mutex<Option<Tells>>>,
    said: broadcast::Sender<UserResponse>,
}

#[async_trait::async_trait]
impl HostAtStart for Running {
    async fn tell(&self, request: &HostStarterRequest) -> std::io::Result<broadcast::Receiver<UserResponse>> {
        let mut input = self.channel.input.lock().await;
        let input = input.as_mut().ok_or(std::io::ErrorKind::NotConnected)?;
        let hears = self.channel.said.subscribe();
        kotton_ipc::write_frame_within(input, request, HostStarterRequest::MOST).await?;
        Ok(hears)
    }
}

/// Why something asked of a host did not come about: the word a card has for it, and the sentence
/// the terminal prints.
#[derive(Debug)]
struct Stopped {
    why: HostStop,
    said: String,
}

impl Stopped {
    fn new(why: HostStop, said: impl Into<String>) -> Self {
        Self { why, said: said.into() }
    }
}

/// What has no word of its own on a card.
impl<T: Into<String>> From<T> for Stopped {
    fn from(said: T) -> Self {
        Self::new(HostStop::Failed, said)
    }
}

/// How far a press on the New drive card came ([`Keeper::press`]).
enum Pressed {
    /// The host keeps the drive, and this is its line.
    Made(String),
    /// Whether this network is home is the person's to say.
    Asks(Here),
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
            told: Default::default(),
            ctx: OnceLock::new(),
            sharing: Default::default(),
            changing: Default::default(),
            stopping: watch::Sender::new(false),
            running: Default::default(),
        }))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn run_with(&self, program: PathBuf) {
        *self.0.program.lock().unwrap() = program;
    }

    /// Say what this computer is on, from now, in place of the network's own answer.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_on(&self, here: Here) {
        let mut told = self.0.told.lock().unwrap();
        *told = Some((here, told.map_or(0, |(_, reads)| reads)));
    }

    /// Whether this daemon was started for this computer alone. Reads no network.
    fn same_machine(&self) -> bool {
        match &*self.0.told.lock().unwrap() {
            Some((here, _)) => *here == Here::SameMachine,
            None => kotton_peer::local_only(),
        }
    }

    /// Record a host of `user_id`'s here under `key`, which runs nowhere.
    #[cfg(test)]
    pub(super) async fn keeps_a_host_for_a_case(&self, user_id: &str, key: &[u8; 32]) {
        let line = InstanceLine::new(OperatedService::Vault, "", *key).unwrap().to_text();
        let host = Kept { user_id: user_id.into(), port: *PORTS.start(), line: Some(line), home: None };
        keep(&self.0.device_db, &[host]).await.unwrap();
    }

    /// What this computer is on now. Its address is read only on a router of one of `marks`, or on
    /// any with none given. On a thread of its own: the read can wait for the network to answer.
    async fn here(&self, marks: Option<Vec<String>>) -> Here {
        if self.same_machine() {
            return Here::SameMachine;
        }
        if let Some((here, reads)) = &mut *self.0.told.lock().unwrap() {
            *reads += 1;
            return *here;
        }
        let is_home = move |router: RouterKey| marks.is_none_or(|marks| marks.contains(&router.to_hex()));
        let read = tokio::task::spawn_blocking(|| home_network_here(is_home)).await;
        Here::Network(read.unwrap_or_default())
    }

    /// The network this computer is on now, for what seeks a host elsewhere on it: nothing where
    /// this daemon was started for this computer alone. Its address is read only on the router
    /// `mark`, or on any with none given.
    pub(super) async fn network(&self, mark: Option<RouterKey>) -> HomeNetworkHere {
        match self.here(mark.map(|mark| vec![mark.to_hex()])).await {
            Here::Network(here) => here,
            Here::SameMachine => HomeNetworkHere::default(),
        }
    }

    /// Start every host whose setup finished and that is up where this computer is.
    pub(super) async fn start_kept(&self) {
        if let Err(e) = self.look().await {
            tracing::error!("the record of the hosts kept here does not read, so none is started: {e}");
        }
    }

    /// Look each time `every` has passed, until the daemon stops. A daemon started for this
    /// computer alone has nothing to look at.
    pub(super) async fn keep_looking(self, every: Duration) {
        let mut stopping = self.0.stopping.subscribe();
        loop {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                _ = stopping.wait_for(|stopping| *stopping) => return,
            }
            if !self.same_machine() {
                // Said where a host was up; with none it changes nothing, and is not said each time.
                let _ = self.look().await;
            }
        }
    }

    /// Read what this computer is on, and bring every host level with it. Where the record does not
    /// read, no host has a home that can be told, so none is up.
    pub(super) async fn look(&self) -> std::io::Result<()> {
        let mut running = self.0.running.lock().await;
        if *self.0.stopping.borrow() {
            return Ok(());
        }
        let all = match kept(&self.0.device_db).await {
            Ok(all) => all,
            Err(e) => {
                for user_id in running.keys().cloned().collect::<Vec<_>>() {
                    tracing::error!("a host is ended, since the record of the hosts kept here does not read: {e}");
                    self.end(&mut running, &user_id).await;
                }
                return Err(e);
            }
        };
        if all.is_empty() {
            return Ok(());
        }
        let here = self.here(Some(all.iter().filter_map(|host| host.home.clone()).collect())).await;
        self.level(&mut running, &all, here).await;
        Ok(())
    }

    /// Bring the hosts of `these` whose setup finished level with `here`. One that is up where it
    /// should not be has ended before any is started.
    async fn level(&self, running: &mut HashMap<String, Running>, these: &[Kept], here: Here) {
        let mut to_start = Vec::new();
        for host in these.iter().filter(|host| host.line.is_some()) {
            let (network, listens) = stands(host.home.as_deref(), here);
            let is_at = running.get(&host.user_id).map(|host| host.listens);
            if is_at == listens {
                continue;
            }
            if is_at.is_some() {
                tracing::info!("a host is ended where it was: {network:?}");
                self.end(running, &host.user_id).await;
            }
            to_start.extend(listens.map(|listens| (host, listens)));
        }
        for (host, listens) in to_start {
            self.is_reached_where_it_listens(host, listens).await;
            self.start(running, host, listens);
        }
    }

    /// Point what this computer's own record of `host` says of where it is reached at where it
    /// `listens`, where its person has admitted it.
    async fn is_reached_where_it_listens(&self, host: &Kept, listens: Listens) {
        let (Some(ctx), Some(key)) = (self.0.ctx.get().and_then(Weak::upgrade), host.key()) else { return };
        let ip = match listens {
            Listens::OnThisComputer => std::net::Ipv4Addr::LOCALHOST,
            Listens::At(on) => on.ip(),
        };
        if let Err(e) = kotton_peer::daemon::db::move_paired_node(&ctx.db, &host.user_id, &key, (ip, host.port).into()).await {
            tracing::warn!("where a host kept here is reached could not be written: {e}");
        }
    }

    /// Say whether the network this computer is on is home to `user_id`'s host, or with none only
    /// how that stands, and bring the host level with it.
    pub(super) async fn home(&self, user_id: &str, home: Option<bool>) -> UserResponse {
        let mut running = self.0.running.lock().await;
        let here = self.here(None).await;
        match self.home_among(&mut running, user_id, home, here).await {
            Ok((line, network)) => UserResponse::HostHome { line, network },
            Err(stopped) => UserResponse::Error { message: stopped.said },
        }
    }

    async fn home_among(
        &self,
        running: &mut HashMap<String, Running>,
        user_id: &str,
        home: Option<bool>,
        here: Here,
    ) -> Result<(String, HostNetwork), Stopped> {
        if *self.0.stopping.borrow() {
            return Err("Kotton is closing, so nothing of the host was changed.".into());
        }
        let mut all = kept(&self.0.device_db).await.map_err(unkept)?;
        let at = all.iter().position(|host| host.user_id == user_id && host.line.is_some());
        let at = at.ok_or("You keep no host on this computer. `host here` sets one up.")?;
        if let (Some(is_home), Here::Network(HomeNetworkHere { router: Some(router), .. })) = (home, here) {
            // A no is said of this network alone: the mark of another stays.
            let this = Some(router.to_hex());
            if is_home != (all[at].home == this) {
                all[at].home = this.filter(|_| is_home);
                keep(&self.0.device_db, &all).await.map_err(unkept)?;
            }
        }
        // One that was given up on is tried again when the person says it is home.
        if home == Some(true) && running.get(user_id).is_some_and(|host| host.supervised.is_finished()) {
            self.end(running, user_id).await;
        }
        self.level(running, &all[at..=at], here).await;
        let line = self.line(running, &mut all, at).await?;
        Ok((line, stands(all[at].home.as_deref(), here).0))
    }

    /// The line of the host `all[at]`: what it says where it runs, kept where that is new, and what
    /// it last said where it does not. **A start under another key than that line's is not taken**:
    /// its process is ended, and the line kept stays.
    async fn line(&self, running: &HashMap<String, Running>, all: &mut [Kept], at: usize) -> Result<String, Stopped> {
        if let Some(host) = running.get(&all[at].user_id) {
            let mut says = host.line.clone();
            let mut stopping = self.0.stopping.subscribe();
            let said = tokio::select! {
                biased;
                _ = stopping.wait_for(|stopping| *stopping) => return Err("Kotton is closing.".into()),
                said = tokio::time::timeout(WITHIN, says.wait_for(Option::is_some)) => said,
            };
            let line = said.ok().and_then(Result::ok).and_then(|line| line.clone());
            let line = line.ok_or_else(|| Stopped::new(HostStop::NotStarted, "The host did not start. Kotton's log says why."))?;
            if all[at].line.is_some() && (all[at].key().is_none() || all[at].key() != key_of(&line)) {
                host.stop.send_replace(true);
                give_up(&host.row, &self.0.states, "said another key than the host set up here has, so it was ended".into());
                return Err(Stopped::new(HostStop::NotYourHost, "What started is not the host that was set up here, so it was ended."));
            }
            if all[at].line.replace(line.clone()).as_ref() != Some(&line) {
                keep(&self.0.device_db, all).await.map_err(unkept)?;
            }
        }
        all[at].line.clone().ok_or_else(|| "The host was not started.".into())
    }

    /// Set up a host for `user_id`, and run it where it is up here, or answer the line of the one
    /// they have. A setup that stopped part of the way is finished by the next.
    pub(super) async fn set_up(&self, users: &UserRegistry, user_id: &str) -> UserResponse {
        if cfg!(target_os = "macos") {
            return UserResponse::Error { message: "A Mac keeps no host yet, so none was made.".into() };
        }
        let mut stopping = self.0.stopping.subscribe();
        let mut running = self.0.running.lock().await;
        let set_up = tokio::select! {
            biased;
            _ = stopping.wait_for(|stopping| *stopping) => Err("Kotton is closing, so no host was set up.".into()),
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
            Err(stopped) => UserResponse::Error { message: stopped.said },
        }
    }

    async fn set_up_among(
        &self,
        running: &mut HashMap<String, Running>,
        users: &UserRegistry,
        user_id: &str,
    ) -> Result<(String, bool), Stopped> {
        let mut all = kept(&self.0.device_db).await.map_err(unkept)?;
        let at = all.iter().position(|host| host.user_id == user_id);
        if let Some((at, line)) = at.and_then(|at| Some((at, all[at].line.clone()?))) {
            return Ok((self.line(running, &mut all, at).await.unwrap_or(line), false));
        }
        let operator = operator_key(users, user_id)?;
        // On disk before the host is made, so that a setup stopped here is finished with the same
        // port.
        let at = match at {
            Some(at) => at,
            None => {
                let none_free =
                    || Stopped::new(HostStop::NotStarted, format!("No port from {} to {} is free for a host.", PORTS.start(), PORTS.end()));
                all.push(Kept::draw(user_id, &all).ok_or_else(none_free)?);
                keep(&self.0.device_db, &all).await.map_err(unkept)?;
                all.len() - 1
            }
        };
        let made = self.create(&all[at], &operator).await.map_err(|e| {
            tracing::error!("a host was not made: {e}");
            Stopped::new(HostStop::NotStarted, "The host was not made. Kotton's log says why.")
        })?;
        if let (_, Some(listens)) = stands(all[at].home.as_deref(), self.here(None).await) {
            self.start(running, &all[at], listens);
            let line = self.line(running, &mut all, at).await;
            if line.is_err() {
                self.end(running, user_id).await;
            }
            return line.map(|line| (line, true)).map_err(|e| {
                tracing::error!("a host was made and is not kept: {}", e.said);
                Stopped::new(e.why, "The host was made and did not start. Kotton's log says why.")
            });
        }
        let line = made.ok_or("The host was made and did not say its line, so it is not kept.")?;
        all[at].line = Some(line.clone());
        keep(&self.0.device_db, &all).await.map_err(unkept)?;
        Ok((line, true))
    }

    /// Bind the daemon's context, once: what a press reaches the person's store and drives by.
    pub(super) fn bind(&self, ctx: &Arc<AgentContext>) {
        let _ = self.0.ctx.set(Arc::downgrade(ctx));
    }

    /// The key of the host `user_id` keeps on this computer, if they keep one.
    pub(super) async fn keeps_for(&self, user_id: &str) -> Option<[u8; 32]> {
        kept(&self.0.device_db).await.ok()?.iter().find(|host| host.user_id == user_id)?.key()
    }

    /// Whether a drive of `user_id`'s is being made on their host now.
    pub(super) fn is_sharing(&self, user_id: &str) -> bool {
        self.0.sharing.lock().unwrap().contains(user_id)
    }

    /// Make `user_id`'s first drive, called `name`, on their host on this computer, on a task of its
    /// own: what the window shows meanwhile are the cards about a host, and closing the app's
    /// window ends nothing. One at a time for each person.
    pub(super) fn share(&self, user_id: &str, name: &str) {
        let Some(ctx) = self.0.ctx.get().and_then(Weak::upgrade) else { return };
        if !self.0.sharing.lock().unwrap().insert(user_id.to_owned()) {
            return;
        }
        let (keeper, user_id, name) = (self.clone(), user_id.to_owned(), name.to_owned());
        tokio::spawn(async move {
            keeper.show(&ctx, &user_id, &name).await;
            keeper.0.sharing.lock().unwrap().remove(&user_id);
        });
    }

    /// Have `drive`, by its id, kept for `user_id` by the host they say, on a task of its own as
    /// [`Self::share`] is: closing the app's window ends nothing. One at a time for each drive.
    pub(super) fn change_host(&self, user_id: &str, drive: &str) {
        let Some(ctx) = self.0.ctx.get().and_then(Weak::upgrade) else { return };
        let whose = (user_id.to_owned(), drive.to_owned());
        if !self.0.changing.lock().unwrap().insert(whose.clone()) {
            return;
        }
        let keeper = self.clone();
        tokio::spawn(async move {
            Change::of(&ctx, &whose.0, &whose.1).walk().await;
            keeper.0.changing.lock().unwrap().remove(&whose);
        });
    }

    /// Press, and press again as the person answers, until the drive is made or they are told why
    /// it is not. Nothing is asked or said once they have locked.
    async fn show(&self, ctx: &Arc<AgentContext>, user_id: &str, name: &str) {
        let is_in = || ctx.users.get(user_id).is_some_and(|store| store.sealing_keys().is_some());
        let mut yes_to = None;
        loop {
            let press = {
                let (keeper, ctx, user_id, name) = (self.clone(), Arc::clone(ctx), user_id.to_owned(), name.to_owned());
                async move { keeper.press(&ctx, &user_id, &name, yes_to).await }
            };
            let Ok(pressed) = get_it_back::working(&self.0.window, Doing::SettingUpYourHost, is_in, press).await else { return };
            if !is_in() {
                return;
            }
            let why = match pressed.unwrap_or_else(|| Err("it ended with no answer".into())) {
                Ok(Pressed::Made(line)) => {
                    let _ = self.0.window.ask(PlatformPrompt::HostReady { line }, None).await;
                    return;
                }
                Ok(Pressed::Asks(here)) => match self.0.window.ask(PlatformPrompt::HomeNetwork, None).await {
                    Ok(Some(PromptAnswer::Yes)) => {
                        yes_to = Some(here);
                        continue;
                    }
                    // Closed is a no too, for this press.
                    Ok(_) => HostStop::NotHome,
                    Err(_) => return,
                },
                Err(stopped) => {
                    tracing::warn!("no drive was made on the host on this computer: {}", stopped.said);
                    stopped.why
                }
            };
            if !is_in() || !matches!(self.0.window.ask(PlatformPrompt::HostStopped { why }, None).await, Ok(Some(PromptAnswer::Again))) {
                return;
            }
        }
    }

    /// Do what is left of making `user_id`'s first drive, called `name`, on their host here. `yes_to`
    /// is the network they said is home, which counts while this computer is on it still.
    async fn press(&self, ctx: &AgentContext, user_id: &str, name: &str, yes_to: Option<Here>) -> Result<Pressed, Stopped> {
        // Let go of at the end, when the apps are told and the sync helper is started.
        let _ended = drives_told::at_the_end_of_a_ceremony(ctx, user_id).await;
        let store = ctx.users.get(user_id).ok_or("they are not in")?;
        let mut stopping = self.0.stopping.subscribe();
        let line = {
            let mut running = self.0.running.lock().await;
            let admitted = tokio::select! {
                biased;
                _ = stopping.wait_for(|stopping| *stopping) => return Err("Kotton is closing".into()),
                admitted = self.admitted(&mut running, ctx, &store, user_id, yes_to) => admitted?,
            };
            match admitted {
                Pressed::Made(line) => line,
                asks => return Ok(asks),
            }
        };
        let key = key_of(&line).ok_or("the host's line does not read")?;
        let not_reached = |why: String| Stopped::new(HostStop::NotReached, why);
        match make_first(&ctx.runtime, &store, &ctx.db, user_id, &key, Some(name)).await.map_err(|e| not_reached(e.to_string()))? {
            MadeFirst::Made => Ok(Pressed::Made(line)),
            // Made by a press that was stopped before it said so, under the name of that one.
            MadeFirst::Kept if finish_first(&ctx.runtime, &ctx.db, user_id, &key).await.map_err(|e| e.to_string())? => Ok(Pressed::Made(line)),
            MadeFirst::Kept => Err("another host keeps the first drive".into()),
            MadeFirst::Unanswered(hosts) => Err(not_reached(format!("no answer from {}", hosts.join(", ")))),
            MadeFirst::Making(why) => Err(why.into()),
        }
    }

    /// Have `user_id`'s host up here and admitted, and answer its line; or what the person is to be
    /// asked first. The lock is held throughout, and let go of before anyone is asked.
    async fn admitted(
        &self,
        running: &mut HashMap<String, Running>,
        ctx: &AgentContext,
        store: &kotton_store::runtime::user::UserStore,
        user_id: &str,
        yes_to: Option<Here>,
    ) -> Result<Pressed, Stopped> {
        // One that was given up on is tried again.
        if running.get(user_id).is_some_and(|host| host.supervised.is_finished()) {
            self.end(running, user_id).await;
        }
        let (_, made) = self.set_up_among(running, &ctx.users, user_id).await?;
        if made {
            self.0.window.closing_asks(Some(ClosingWhy::KeepsAHost)).await;
        }
        let here = self.here(None).await;
        let is_home = yes_to.filter(|asked| *asked == here).map(|_| true);
        let (line, network) = self.home_among(running, user_id, is_home, here).await?;
        match network {
            HostNetwork::Home | HostNetwork::SameMachine => {}
            HostNetwork::NotSaid => return Ok(Pressed::Asks(here)),
            HostNetwork::Elsewhere => return Err(Stopped::new(HostStop::NotHome, "this is not their home network")),
            HostNetwork::CannotTell => return Err(Stopped::new(HostStop::CannotTellNetwork, "which network this is cannot be told")),
        }
        let key = key_of(&line).ok_or("the host's line does not read")?;
        let nodes = kotton_peer::daemon::db::list_paired_nodes(&ctx.db, user_id).await.map_err(|e| e.to_string())?;
        if nodes.iter().any(|node| node.public_key == key) {
            return Ok(Pressed::Made(line));
        }
        let host = running.get(user_id).ok_or("the host does not run")?;
        let admits = ctx.runtime.set_for(user_id).unwrap_or_default();
        if let Err(why) = admit_host_here(&ctx.runtime, store, &ctx.db, &ctx.device_db, &admits, user_id, key, host).await {
            // Its join may be under way still, and ends with it. The next press starts it again.
            self.end(running, user_id).await;
            return Err(match why {
                NotAdmitted::AnotherKey => Stopped::new(HostStop::NotYourHost, "the host proved another key"),
                NotAdmitted::DigitsDiffer => Stopped::new(HostStop::DigitsDiffer, "the digits of the two ends differ"),
                NotAdmitted::Failed(why) => why.into(),
            });
        }
        Ok(Pressed::Made(line))
    }

    /// Have the host's program make `kept`'s state for `operator`, where an earlier setup did not.
    /// What is returned is the line it printed last, which names no address.
    async fn create(&self, kept: &Kept, operator: &str) -> std::io::Result<Option<String>> {
        let program = self.0.program.lock().unwrap().clone();
        let mut create = create_command(&program, &kept.dir(&self.0.base), kept, operator, environment());
        create.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let making = kotton_proc::spawn_serialised(&mut create)?.wait_with_output();
        let made = tokio::time::timeout(WITHIN, making).await.map_err(|_| std::io::Error::other("it took too long"))??;
        if made.status.success() || made.status.code() == Some(CREATED_ALREADY) {
            return Ok(String::from_utf8_lossy(&made.stdout).lines().last().and_then(|line| a_hosts_line(line).ok()));
        }
        Err(std::io::Error::other(format!("{}: {}", ending(&Ok(made.status)), String::from_utf8_lossy(&made.stderr).trim())))
    }

    /// Run `kept`'s host, listening as `listens` says.
    fn start(&self, running: &mut HashMap<String, Running>, kept: &Kept, listens: Listens) {
        let named = |n: usize| if n == 1 { "host".to_owned() } else { format!("host {n}") };
        let mut rows = (1..).map(named);
        let row = rows.find(|row| !running.values().any(|other| other.row == *row)).expect("the names have no end");
        let ((says, line), (stop, stopped)) = (watch::channel(None), watch::channel(false));
        let channel = Channel { input: Default::default(), said: broadcast::channel(16).0 };
        let program = self.0.program.lock().unwrap().clone();
        let start = {
            let (kept, dir) = (kept.clone(), kept.dir(&self.0.base));
            move || {
                let mut command = command(&program, &dir, &kept, listens, environment());
                command.arg("--until-input-ends").stderr(Stdio::piped());
                command
            }
        };
        let supervised = tokio::spawn(supervise(row.clone(), start, Arc::clone(&self.0.states), says, channel.clone(), stopped));
        running.insert(kept.user_id.clone(), Running { row, listens, line, channel, stop, supervised });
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
/// let go. `says` is told the line of each start, and `channel` is each start's in turn.
async fn supervise(
    row: String,
    start: impl Fn() -> Command,
    states: SidecarStates,
    says: watch::Sender<Option<String>>,
    channel: Channel,
    mut stop: watch::Receiver<bool>,
) {
    const FIRST_WAIT: Duration = Duration::from_secs(1);
    let mut wait = FIRST_WAIT;
    let mut restart_count = 0;
    let mut liveness = liveness::Liveness::default();
    loop {
        let began = Instant::now();
        let (mut started, tells, hears) = match on_a_channel(start()) {
            Ok((child, tells, hears)) => (Ok(child), Some(tells), Some(hears)),
            Err(e) => (Err(e), None, None),
        };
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
        *channel.input.lock().await = tells;
        if let Some(output) = hears {
            tokio::spawn(read_from_the_host(output, row.clone(), says.clone(), channel.said.clone()));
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
                    let closed = async {
                        channel.input.lock().await.take();
                        child.wait().await
                    };
                    if tokio::time::timeout(TO_CLOSE, closed).await.is_err() {
                        tracing::warn!("{row} did not close in {}s, so it was killed", TO_CLOSE.as_secs());
                        let _ = child.kill().await;
                    }
                }
                // One that has ended is told nothing while the next is waited for.
                channel.input.lock().await.take();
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
/// the host writes its log to standard error; standard output carries its line, then the frames of
/// what it answers, which are told to `said`. All of it is read to its end, whoever listens, so
/// that the host never waits on a full pipe.
async fn read_from_the_host(
    output: impl AsyncRead + Unpin,
    row: String,
    says: watch::Sender<Option<String>>,
    said: broadcast::Sender<UserResponse>,
) {
    let mut output = BufReader::new(output);
    let mut line = Vec::new();
    if matches!(output.read_until(b'\n', &mut line).await, Ok(read) if read > 0) {
        match a_hosts_line(&String::from_utf8_lossy(&line)) {
            Ok(line) => drop(says.send_replace(Some(line))),
            Err(why) => tracing::error!("{row}: {why}"),
        }
    }
    while let FrameRead::Frame(frame) = kotton_ipc::read_frame(&mut output).await {
        let _ = said.send(frame);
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

/// The key `line` names, where it is a line.
fn key_of(line: &str) -> Option<[u8; 32]> {
    InstanceLine::parse(line).ok().map(|line| line.key)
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
        let keeper = Keeper::new(program, base.to_owned(), Arc::new(db), Default::default(), window);
        keeper.is_on(Here::SameMachine);
        (keeper, users)
    }

    fn a_host_of(user_id: &str) -> Kept {
        Kept { user_id: user_id.into(), port: 7710, line: None, home: None }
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
    /// no variable of Kotton's but its own four**: it is given no name for a
    /// door. What is not Kotton's it keeps. Its line is to name this computer, where it listens; that
    /// of a host that is made and not started names no address.
    #[test]
    fn the_host_is_started_same_machine_only_and_with_no_door_name() {
        let kottons = ["KOTTON_PAIR_LOCAL_ONLY", "KOTTON_SECRETS", "KOTTON_BASE_DIR", "KUSERD_IPC_NAME", "KVAULTD_IPC_NAME", "KUID_X"];
        let named = kottons.iter().chain(&["SystemRoot", "PATH", "XDG_RUNTIME_DIR"]).map(OsString::from);
        let created = create_command(Path::new("host"), Path::new("state"), &a_host_of("lee"), "a key", named.clone());
        assert_eq!(environment_of(&created)["KOTTON_PUBLIC_ADDR"], None);
        let command = command(Path::new("host"), Path::new("state"), &a_host_of("lee"), Listens::OnThisComputer, named);
        let mut expected: std::collections::BTreeMap<_, _> = kottons.map(|name| (name.to_owned(), None)).into();
        for (name, value) in [
            ("KOTTON_BASE_DIR", "state"),
            ("KOTTON_PEER_LISTEN_PORT", "7710"),
            ("KOTTON_PAIR_LOCAL_ONLY", "1"),
            ("KOTTON_PUBLIC_ADDR", "127.0.0.1"),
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
            read_from_the_host(printed.as_bytes(), "host".into(), says, broadcast::channel(1).0).await;
            assert_eq!(*line.borrow(), taken, "{printed:?}");
        }
    }

    #[test]
    fn two_people_get_two_ports_and_two_directories() {
        let ana = Kept::draw("ana", &[]).expect("a port is free");
        let ben = Kept::draw("ben", std::slice::from_ref(&ana)).expect("and another");
        assert_ne!(ana.port, ben.port);
        assert_ne!(ana.dir(Path::new("base")), ben.dir(Path::new("base")));
        let every_port: Vec<_> = PORTS.map(|port| Kept { port, ..ana.clone() }).collect();
        assert_eq!(Kept::draw("ben", &every_port), None);
    }

    #[tokio::test]
    async fn the_record_reads_back_what_was_kept() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &[]).await;
        let db = &keeper.0.device_db;
        assert_eq!(kept(db).await.unwrap(), []);
        let all = [a_host_of("ana"), Kept { line: Some("a line".into()), home: Some("a mark".into()), ..a_host_of("ben") }];
        keep(db, &all).await.unwrap();
        assert_eq!(kept(db).await.unwrap(), all);
        keep(db, &[]).await.unwrap();
        assert_eq!(kept(db).await.unwrap(), []);
    }

    /// A row that names a door is read, and is kept again without one.
    #[tokio::test]
    async fn a_record_kept_with_a_door_still_reads() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &[]).await;
        let db = &keeper.0.device_db;
        let row = r#"[{"user_id":"lee","door":"khost-0011223344556677","port":7710,"line":null}]"#;
        device_config_db::set_key(db, HOME_HOSTS_KEY, Some(row)).await.unwrap();
        let all = kept(db).await.unwrap();
        assert_eq!(all, [a_host_of("lee")]);
        keep(db, &all).await.unwrap();
        assert!(!device_config_db::get_key(db, HOME_HOSTS_KEY).await.unwrap().unwrap().contains("door"));
    }

    /// **What a host writes after its line is read as frames**, each told to whoever listens, and
    /// what comes after one that is no frame is passed over.
    #[tokio::test]
    async fn what_the_host_writes_after_its_line_is_read_as_frames() {
        let line = InstanceLine::new(OperatedService::Vault, "", [9u8; 32]).unwrap().to_text();
        let mut printed = format!("{line}\n").into_bytes();
        for frame in [UserResponse::PairConnecting, UserResponse::PairConfirmAck] {
            kotton_ipc::write_frame(&mut printed, &frame).await.unwrap();
        }
        printed.extend(b"no frame at all");
        let ((says, said_line), (said, mut hears)) = (watch::channel(None), broadcast::channel(4));
        read_from_the_host(&*printed, "host".into(), says, said).await;
        assert_eq!(*said_line.borrow(), Some(line));
        assert!(matches!(hears.recv().await, Ok(UserResponse::PairConnecting)));
        assert!(matches!(hears.recv().await, Ok(UserResponse::PairConfirmAck)));
        assert!(hears.recv().await.is_err(), "more was told");
    }

    /// **A host that runs is told a request on its input, and its answer is heard**; one that was
    /// ended is told nothing.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_host_that_runs_is_told_on_its_input_and_is_heard() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &["lee"]).await;
        let (program, _, line) = a_program_in(base.path(), 0);
        let request = HostStarterRequest::Digits { token: kotton_wire::ipc::SecretText::new("a token"), matches: true };
        let (mut asked, mut answer) = (Vec::new(), Vec::new());
        kotton_ipc::write_frame(&mut asked, &request).await.unwrap();
        kotton_ipc::write_frame(&mut answer, &UserResponse::PairConfirmAck).await.unwrap();
        let answer_at = base.path().join("answer");
        std::fs::write(&answer_at, answer).unwrap();
        let answers = format!("head -c {} > /dev/null; cat '{}'; exec cat", asked.len(), answer_at.display());
        std::fs::write(&program, std::fs::read_to_string(&program).unwrap().replace("exec cat", &answers)).unwrap();
        keeper.run_with(program);
        keep(&keeper.0.device_db, &[Kept { line: Some(line), ..a_host_of("lee") }]).await.unwrap();
        keeper.start_kept().await;
        let lees = keeper.0.running.lock().await.remove("lee").expect("it runs");
        lees.line.clone().wait_for(Option::is_some).await.expect("it starts");
        let mut hears = lees.tell(&request).await.expect("it is told");
        let heard = tokio::time::timeout(WITHIN, hears.recv()).await.expect("it answers");
        assert!(matches!(heard, Ok(UserResponse::PairConfirmAck)));

        let (channel, never) = (lees.channel.clone(), watch::channel(false).0);
        lees.stop().await;
        let ended = Running { row: "host".into(), listens: Listens::OnThisComputer, line: watch::channel(None).1, channel, stop: never, supervised: tokio::spawn(async {}) };
        assert_eq!(ended.tell(&request).await.unwrap_err().kind(), std::io::ErrorKind::NotConnected);
    }

    /// **A host that ended by itself is told nothing while the next start is waited for.**
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_host_that_has_ended_is_told_nothing_until_it_is_started_again() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &["lee"]).await;
        let (program, _, line) = a_program_in(base.path(), 0);
        std::fs::write(&program, std::fs::read_to_string(&program).unwrap().replace("exec cat", "exit 0; cat")).unwrap();
        keeper.run_with(program);
        keep(&keeper.0.device_db, &[Kept { line: Some(line), ..a_host_of("lee") }]).await.unwrap();
        keeper.start_kept().await;
        let ended = || keeper.0.states.read().unwrap().get("host").is_some_and(|host| host.failed.is_some() && !host.running);
        let waits = async {
            while !ended() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(WITHIN, waits).await.expect("it ends");
        let request = HostStarterRequest::Digits { token: kotton_wire::ipc::SecretText::new("a token"), matches: true };
        let told = keeper.0.running.lock().await["lee"].tell(&request).await;
        assert_eq!(told.unwrap_err().kind(), std::io::ErrorKind::NotConnected);
        keeper.stop().await;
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

    /// A program at `dir` that writes down each `create` it is asked, answers it with its line and `status`, and
    /// serves as a host does: it says a line, then reads its input to the end. Every start writes
    /// down what it was given as input, in `input`.
    #[cfg(all(unix, not(target_os = "macos")))]
    fn a_program_in(dir: &Path, status: i32) -> (PathBuf, PathBuf, String) {
        use std::os::unix::fs::PermissionsExt as _;
        let (program, asked) = (dir.join("a-host"), dir.join("asked"));
        let line = InstanceLine::new(OperatedService::Vault, "", [9u8; 32]).unwrap().to_text();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = create ]; then echo \"$5\" >> '{}'; cat >> '{input}'; echo '{line}'; exit {status}; fi\n\
             echo a word of its log >&2\necho '{line}'\nexec cat >> '{input}'\n",
            asked.display(),
            input = dir.join("input").display(),
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        (program, asked, line)
    }

    /// **A setup that stopped after the host was made is finished by the next**, with the key that
    /// waits and the port of the first. The program refuses to make a host again, and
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

    /// What the person's host says on a start at SameMachine, where its record says `kept_line`: what
    /// `host home` answers them, and the record after.
    #[cfg(all(unix, not(target_os = "macos")))]
    async fn started_over(kept_line: String) -> (UserResponse, Vec<Kept>, Keeper, String, tempfile::TempDir) {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &["lee"]).await;
        let (program, _, line) = a_program_in(base.path(), 0);
        keeper.run_with(program);
        keep(&keeper.0.device_db, &[Kept { line: Some(kept_line), ..a_host_of("lee") }]).await.unwrap();
        let said = keeper.home("lee", None).await;
        let after = kept(&keeper.0.device_db).await.unwrap();
        (said, after, keeper, line, base)
    }

    /// **A start under another key than the record's is not taken**: its process is ended and says why,
    /// and the line kept stays.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_start_under_another_key_is_not_taken_and_the_line_kept_stays() {
        let hers = InstanceLine::new(OperatedService::Vault, "", [8u8; 32]).unwrap().to_text();
        let (said, after, keeper, _, _base) = started_over(hers.clone()).await;
        let UserResponse::Error { message } = said else { panic!("it was taken: {said:?}") };
        assert_eq!(message, "What started is not the host that was set up here, so it was ended.");
        assert_eq!(after, [Kept { line: Some(hers), ..a_host_of("lee") }]);
        let running = keeper.0.running.lock().await.remove("lee").expect("its row stays, to say why");
        tokio::time::timeout(WITHIN, running.supervised).await.expect("its process ends").unwrap();
        let why = keeper.0.states.read().unwrap()["host"].failed.clone();
        assert!(why.as_deref().is_some_and(|why| why.contains("another key")), "{why:?}");
    }

    /// **A new address under the same key replaces the line.**
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_new_address_under_the_same_key_replaces_the_line() {
        let before = InstanceLine::new(OperatedService::Vault, "192.0.2.1:7710", [9u8; 32]).unwrap().to_text();
        let (said, after, keeper, line, _base) = started_over(before.clone()).await;
        assert_ne!(line, before);
        assert!(matches!(said, UserResponse::HostHome { line: ref said, .. } if *said == line), "{said:?}");
        assert_eq!(after, [Kept { line: Some(line), ..a_host_of("lee") }]);
        keeper.stop().await;
    }

    /// A daemon that holds ana, open, and a host's program that never answers a request. What its
    /// host was told is in `input` at the base.
    #[cfg(all(unix, not(target_os = "macos")))]
    async fn anas_daemon(base: &Path) -> crate::agent::DeviceDaemon {
        use crate::agent::store_lock_tests::created_then_booted;
        let daemon = created_then_booted(base, &["ana"]).await;
        let (seat, passphrase) = (Default::default(), kotton_wire::ipc::SecretText::new("canyon-orbit-velvet-fish-hospital"));
        let unlock = kotton_wire::ipc::UserRequest::UnlockWithPin { user_id: "ana".into(), pin: passphrase, repair: false };
        let said = crate::agent::dispatch::handle_request(&daemon.agent_context(), unlock, kotton_ipc::Caller::anonymous(), seat).await;
        assert!(matches!(said, Ok(UserResponse::UnlockOk { .. })), "{said:?}");
        daemon.home_hosts.run_with(a_program_in(base, 0).0);
        daemon.home_hosts.is_on(Here::SameMachine);
        daemon
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    async fn presses(daemon: &crate::agent::DeviceDaemon, yes_to: Option<Here>) -> Result<Pressed, HostStop> {
        let ctx = daemon.agent_context();
        let store = ctx.users.get("ana").expect("she is in");
        let mut running = daemon.home_hosts.0.running.lock().await;
        daemon.home_hosts.admitted(&mut running, &ctx, &store, "ana", yes_to).await.map_err(|stopped| stopped.why)
    }

    /// **A host that is among the person's nodes already is not admitted again**: a press sets it up,
    /// and tells it nothing.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_host_admitted_already_is_not_admitted_again() {
        let base = tempfile::tempdir().unwrap();
        let daemon = anas_daemon(base.path()).await;
        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[4; 32]));
        let line = InstanceLine::new(OperatedService::Vault, "", *key.as_bytes()).unwrap().to_text();
        let (program, _, was) = a_program_in(base.path(), 0);
        std::fs::write(&program, std::fs::read_to_string(&program).unwrap().replace(&was, &line)).unwrap();
        kotton_peer::daemon::db::insert_paired_node(&daemon.db, "host", "ana", &key, "[]", 0, Some("blind-storage")).await.unwrap();
        assert!(matches!(presses(&daemon, None).await, Ok(Pressed::Made(said)) if said == line));
        assert!(matches!(presses(&daemon, None).await, Ok(Pressed::Made(said)) if said == line));
        daemon.home_hosts.stop().await;
        assert_eq!(std::fs::read_to_string(base.path().join("input")).unwrap(), "", "the host was told something");
    }

    /// **Each network a press meets says its own word**: one nobody spoke of is asked about, and any
    /// but home stops it, with no host up. A yes said of another network than this one is no yes.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn each_network_says_its_stop() {
        let base = tempfile::tempdir().unwrap();
        let daemon = anas_daemon(base.path()).await;
        let (here, other) = (network(1, Some("127.0.0.1/8")), network(2, Some("127.0.0.1/8")));
        daemon.home_hosts.is_on(here);
        for yes_to in [None, Some(other)] {
            assert!(matches!(presses(&daemon, yes_to).await, Ok(Pressed::Asks(asked)) if asked == here));
        }
        assert_eq!(kept(&daemon.device_db).await.unwrap()[0].home, None);
        let mut hers = kept(&daemon.device_db).await.unwrap();
        hers[0].home = Some(router(1).to_hex());
        keep(&daemon.device_db, &hers).await.unwrap();
        for (on, word) in [
            (other, HostStop::NotHome),
            (network(1, None), HostStop::CannotTellNetwork),
            (Here::Network(HomeNetworkHere::default()), HostStop::CannotTellNetwork),
        ] {
            daemon.home_hosts.is_on(on);
            assert!(matches!(presses(&daemon, None).await, Err(why) if why == word), "{on:?}");
            assert!(daemon.home_hosts.0.running.lock().await.is_empty(), "{on:?}");
        }
    }

    /// **The question about the network is asked with the lock let go**: while one person reads it, the
    /// look at the network goes on for every host. A no answers with why no drive was made, and marks
    /// no network.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn the_question_is_asked_with_the_lock_let_go() {
        use crate::agent::front_door_tests::Window;
        let base = tempfile::tempdir().unwrap();
        let daemon = Arc::new(anas_daemon(base.path()).await);
        daemon.start_compositor_events();
        daemon.home_hosts.bind(&Arc::new(daemon.agent_context()));
        daemon.home_hosts.is_on(network(1, Some("127.0.0.1/8")));
        let mut window = Window::attached_to(&daemon).await;
        // The keeper holds the context weakly, as the daemon's own is held for its life.
        let ctx = Arc::new(daemon.agent_context());
        let keeper = daemon.home_hosts.clone();
        let shown = tokio::spawn(async move { keeper.show(&ctx, "ana", "Family").await });
        let (question, asked) = window.asked_past_the_work().await;
        assert_eq!(asked, "HomeNetwork");
        tokio::time::timeout(WITHIN, daemon.home_hosts.look()).await.expect("the look waits on a card").unwrap();
        window.answer(question, PromptAnswer::No).await;
        let (stopped, said) = window.asked_past_the_work().await;
        assert_eq!(said, serde_json::json!({ "HostStopped": { "why": "NotHome" } }));
        window.answer(stopped, PromptAnswer::Seen).await;
        shown.await.unwrap();
        assert_eq!(kept(&daemon.device_db).await.unwrap()[0].home, None);
        daemon.home_hosts.stop().await;
    }

    fn router(last: u8) -> RouterKey {
        RouterKey::of_gateway_mac([0x3c, 0x22, 0xfb, 1, 2, last])
    }

    /// The network of the router `last` names, this computer holding `on` there.
    fn network(last: u8, on: Option<&str>) -> Here {
        Here::Network(HomeNetworkHere { router: Some(router(last)), on: on.map(|on| on.parse().unwrap()) })
    }

    /// **A host is up on its home network, at the address held there, and nowhere else**: not on
    /// another router's, nor where the router or the address cannot be read, nor where no network
    /// was said to be home. Kept to this computer, it is up there whatever is marked.
    #[test]
    fn the_host_is_wanted_up_only_on_the_home_router_with_an_address() {
        let home = router(1).to_hex();
        let at = |on: &str| Some(Listens::At(on.parse().unwrap()));
        let nowhere = Here::Network(HomeNetworkHere::default());
        for (marked, here, expected) in [
            (Some(&*home), network(1, Some("192.168.4.31/22")), (HostNetwork::Home, at("192.168.4.31/22"))),
            (Some(&*home), network(1, None), (HostNetwork::CannotTell, None)),
            (Some(&*home), network(2, Some("192.168.4.31/22")), (HostNetwork::Elsewhere, None)),
            (Some(&*home), nowhere, (HostNetwork::CannotTell, None)),
            (None, network(1, Some("192.168.4.31/22")), (HostNetwork::NotSaid, None)),
            (None, nowhere, (HostNetwork::CannotTell, None)),
            (Some("no mark"), network(1, Some("192.168.4.31/22")), (HostNetwork::Elsewhere, None)),
            (Some(&*home), Here::SameMachine, (HostNetwork::SameMachine, Some(Listens::OnThisComputer))),
            (None, Here::SameMachine, (HostNetwork::SameMachine, Some(Listens::OnThisComputer))),
        ] {
            assert_eq!(stands(marked, here), expected, "{marked:?} {here:?}");
        }
    }

    /// **The host is told an address and its network, and never the mark of either router**, and
    /// is told no longer that it is for this computer alone.
    #[test]
    fn the_host_is_told_an_address_and_never_the_mark() {
        let kept = Kept { home: Some(router(1).to_hex()), ..a_host_of("lee") };
        let listens = Listens::At("192.168.4.31/22".parse().unwrap());
        let named = ["KOTTON_PAIR_LOCAL_ONLY", "PATH"].map(OsString::from);
        let command = command(Path::new("host"), Path::new("state"), &kept, listens, named.into_iter());
        let told = environment_of(&command);
        let expected = [
            ("KOTTON_BASE_DIR", Some("state")),
            ("KOTTON_PAIR_LOCAL_ONLY", None),
            ("KOTTON_PEER_LISTEN_PORT", Some("7710")),
            ("KOTTON_PUBLIC_ADDR", Some("192.168.4.31")),
            ("KVAULTD_LISTEN_ADDR", Some("192.168.4.31/22")),
        ];
        assert_eq!(told, expected.map(|(name, value)| (name.to_owned(), value.map(str::to_owned))).into());
        assert!(!format!("{command:?} {told:?}").contains(&router(1).to_hex()));
    }

    /// A keeper of lee's host at `base`, whose program writes to `ran` where it was told to listen
    /// as it starts, and `end` as it ends: `slow` seconds after it is told to.
    #[cfg(all(unix, not(target_os = "macos")))]
    async fn a_keeper_whose_host_writes_down(base: &Path, slow: u8) -> (Keeper, impl Fn() -> Vec<String>) {
        use std::os::unix::fs::PermissionsExt as _;
        let (keeper, _) = a_keeper(base, &[]).await;
        let (program, ran) = (base.join("a-host"), base.join("ran"));
        let line = InstanceLine::new(OperatedService::Vault, "", [9u8; 32]).unwrap().to_text();
        let ran_at = ran.display();
        let script = format!(
            "#!/bin/sh\necho \"${{KVAULTD_LISTEN_ADDR-this computer}}\" >> '{ran_at}'\necho '{line}'\n\
             cat > /dev/null\nsleep {slow}\necho end >> '{ran_at}'\n"
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        keeper.run_with(program);
        let lees = Kept { line: Some(line), home: Some(router(1).to_hex()), ..a_host_of("lee") };
        keep(&keeper.0.device_db, &[lees]).await.unwrap();
        (keeper, move || std::fs::read_to_string(&ran).unwrap_or_default().lines().map(str::to_owned).collect())
    }

    /// Look on `here`, then wait for the host to say its line where one is up.
    #[cfg(all(unix, not(target_os = "macos")))]
    async fn look_on(keeper: &Keeper, here: Here) {
        keeper.is_on(here);
        keeper.look().await.unwrap();
        let line = keeper.0.running.lock().await.get("lee").map(|host| host.line.clone());
        if let Some(mut line) = line {
            line.wait_for(Option::is_some).await.expect("it starts");
        }
    }

    /// **On the home router the host is up at that network's address, on a second it is down, and on
    /// the first again it is up**, with nothing of it running between; and no more is started by a
    /// look that finds it where it should be.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn down_on_a_second_router_and_up_again_on_the_first() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, ran) = a_keeper_whose_host_writes_down(base.path(), 0).await;
        let home = network(1, Some("192.168.4.31/22"));
        look_on(&keeper, home).await;
        look_on(&keeper, home).await;
        assert_eq!(ran(), ["192.168.4.31/22"]);
        look_on(&keeper, network(2, Some("192.168.4.31/22"))).await;
        assert!(keeper.0.running.lock().await.is_empty() && keeper.0.states.read().unwrap().is_empty());
        assert_eq!(ran(), ["192.168.4.31/22", "end"]);
        look_on(&keeper, home).await;
        assert_eq!(ran(), ["192.168.4.31/22", "end", "192.168.4.31/22"]);
        keeper.stop().await;
    }

    /// **The timer alone takes the host down on a second router and up again on the first**: nothing
    /// here asks for a look. What starts it in a daemon is held by the suite's case.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn the_timer_alone_takes_the_host_down_and_up_again() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, ran) = a_keeper_whose_host_writes_down(base.path(), 0).await;
        let comes_to = async |expected: &[&str]| {
            let came = tokio::time::timeout(WITHIN, async {
                while ran() != expected {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            came.await.unwrap_or_else(|_| panic!("{:?} is not {expected:?}", ran()));
        };
        let home = network(1, Some("192.168.4.31/22"));
        keeper.is_on(home);
        let looking = tokio::spawn(keeper.clone().keep_looking(Duration::from_millis(5)));
        comes_to(&["192.168.4.31/22"]).await;
        keeper.is_on(network(2, Some("192.168.4.31/22")));
        comes_to(&["192.168.4.31/22", "end"]).await;
        keeper.is_on(home);
        comes_to(&["192.168.4.31/22", "end", "192.168.4.31/22"]).await;
        keeper.stop().await;
        looking.await.expect("it ends with the daemon");
    }

    /// **Where no host is kept no look reads the network, and a daemon started for this computer
    /// alone never does**, a host kept or not. One look with a host kept is one read.
    #[tokio::test]
    async fn the_network_is_not_read_with_no_host_kept_or_on_this_computer_alone() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper(base.path(), &[]).await;
        let reads = || keeper.0.told.lock().unwrap().unwrap().1;
        let elsewhere = network(2, Some("192.168.4.31/22"));
        let looks = async || {
            let looking = tokio::spawn(keeper.clone().keep_looking(Duration::from_millis(1)));
            tokio::time::sleep(Duration::from_millis(200)).await;
            looking.abort();
            let _ = looking.await;
        };
        keeper.is_on(elsewhere);
        looks().await;
        for _ in 0..3 {
            keeper.look().await.unwrap();
        }
        assert_eq!(reads(), 0, "no host is kept");

        let lees = Kept { line: Some("a line".into()), home: Some(router(1).to_hex()), ..a_host_of("lee") };
        keep(&keeper.0.device_db, &[lees]).await.unwrap();
        keeper.is_on(Here::SameMachine);
        looks().await;
        assert!(keeper.0.running.lock().await.is_empty(), "the timer looked on this computer alone");
        assert_eq!(keeper.here(None).await, Here::SameMachine);
        assert_eq!(reads(), 0, "this computer alone");

        keeper.is_on(elsewhere);
        keeper.look().await.unwrap();
        assert_eq!(reads(), 1);
        looks().await;
        assert!(reads() > 1, "the timer looks where a host is kept");
    }

    /// **A network whose router cannot be read ends the host, and starts none.**
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_network_that_cannot_be_read_keeps_the_host_down() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, ran) = a_keeper_whose_host_writes_down(base.path(), 0).await;
        let nowhere = Here::Network(HomeNetworkHere::default());
        look_on(&keeper, nowhere).await;
        assert_eq!(ran(), Vec::<String>::new());
        look_on(&keeper, network(1, Some("192.168.4.31/22"))).await;
        look_on(&keeper, nowhere).await;
        assert!(keeper.0.running.lock().await.is_empty());
        assert_eq!(ran(), ["192.168.4.31/22", "end"]);
    }

    /// **An address that changes on the home network moves the host to it**, and none is started
    /// until the one before has ended, however long that takes.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_new_address_moves_the_host_once_the_one_before_has_ended() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, ran) = a_keeper_whose_host_writes_down(base.path(), 1).await;
        look_on(&keeper, network(1, Some("192.168.4.31/22"))).await;
        look_on(&keeper, network(1, Some("192.168.4.77/22"))).await;
        assert_eq!(ran(), ["192.168.4.31/22", "end", "192.168.4.77/22"]);
        keeper.stop().await;
    }

    /// Where the record stops reading, no host has a home that can be told, so the one that runs
    /// is ended.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_record_that_stops_reading_ends_the_host() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper_whose_host_writes_down(base.path(), 0).await;
        look_on(&keeper, network(1, Some("192.168.4.31/22"))).await;
        device_config_db::set_key(&keeper.0.device_db, HOME_HOSTS_KEY, Some("not a record")).await.unwrap();
        assert!(keeper.look().await.is_err());
        assert!(keeper.0.running.lock().await.is_empty());
    }

    /// **A yes marks the network this computer is on in place of any before, and a no lets go of
    /// the mark of this one alone**; the host is up or down as it is said. Where the router cannot
    /// be read, or none is read, nothing is marked.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn saying_home_again_replaces_the_mark() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, _) = a_keeper_whose_host_writes_down(base.path(), 0).await;
        let on = Some("192.168.4.31/22");
        let nowhere = Here::Network(HomeNetworkHere::default());
        for (here, said, network, marked) in [
            (network(1, on), None, HostNetwork::Home, Some(1)),
            (network(2, on), None, HostNetwork::Elsewhere, Some(1)),
            (network(2, on), Some(false), HostNetwork::Elsewhere, Some(1)),
            (nowhere, Some(true), HostNetwork::CannotTell, Some(1)),
            (Here::SameMachine, Some(true), HostNetwork::SameMachine, Some(1)),
            (network(2, on), Some(true), HostNetwork::Home, Some(2)),
            (network(1, on), None, HostNetwork::Elsewhere, Some(2)),
            (network(2, on), Some(false), HostNetwork::NotSaid, None),
        ] {
            keeper.is_on(here);
            let UserResponse::HostHome { network: is, .. } = keeper.home("lee", said).await else { panic!("{here:?}") };
            assert_eq!(is, network, "{here:?} {said:?}");
            assert_eq!(kept(&keeper.0.device_db).await.unwrap()[0].home, marked.map(|last| router(last).to_hex()));
            let up = matches!(is, HostNetwork::Home | HostNetwork::SameMachine);
            assert_eq!(keeper.0.running.lock().await.contains_key("lee"), up, "{here:?} {said:?}");
        }
        assert!(matches!(keeper.home("ana", Some(true)).await, UserResponse::Error { .. }), "she keeps no host");
    }

    /// **A host set up where no network was said to be home is made and is not up**: its line is the
    /// one it was made with, and nothing of it runs.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn a_host_set_up_with_no_home_said_is_made_and_stays_down() {
        let base = tempfile::tempdir().unwrap();
        let (keeper, users) = a_keeper(base.path(), &["lee"]).await;
        let (program, asked, line) = a_program_in(base.path(), 0);
        let says_its_line = std::fs::read_to_string(&program).unwrap().replace("exit 0", &format!("echo '{line}'; exit 0"));
        std::fs::write(&program, says_its_line).unwrap();
        keeper.run_with(program);
        keeper.is_on(network(1, Some("192.168.4.31/22")));
        let UserResponse::HostKept { line: said, made: true } = keeper.set_up(&users, "lee").await else { panic!("not made") };
        assert_eq!(said, line);
        assert!(asked.exists() && keeper.0.running.lock().await.is_empty());
        let UserResponse::HostHome { network, .. } = keeper.home("lee", Some(false)).await else { panic!("not asked") };
        assert_eq!(network, HostNetwork::NotSaid);
        assert_eq!(kept(&keeper.0.device_db).await.unwrap()[0].home, None);
        assert!(keeper.0.running.lock().await.is_empty());
    }

    /// The real read of this computer's network comes back, and an address it gives is a private
    /// one, with its router. A read that answers nothing passes: what network a test's machine is
    /// on is not this test's to say.
    #[test]
    fn the_read_of_the_network_comes_back() {
        let here = home_network_here(|_| true);
        assert!(here.on.is_none_or(|on| on.ip().is_private() || on.ip().is_link_local()), "{here:?}");
        assert_eq!(here.on.is_some(), here.router.is_some(), "{here:?}");
        assert_eq!(home_network_here(|_| false).on, None);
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
        let channel = Channel { input: Default::default(), said: broadcast::channel(1).0 };
        supervise("host".into(), start, Arc::clone(&states), says, channel, stopped).await;
        assert!(line.has_changed().is_err(), "it may still say its line");
        let states = states.read().unwrap();
        assert!(!states["host"].running);
        assert!(states["host"].failed.as_deref().is_some_and(|why| why.contains("could not be spawned")), "{:?}", states["host"].failed);
    }
}
