// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::event_log::SqliteEventLog;
use crate::infer_proxy::InferProxy;
use crate::surface_proxy::SurfaceProxy;
use crate::device_users::UserId;
use handlers::CallerContext;
use kotton_app::daemon::db::app_registry_db;
use kotton_common::base_dir;
#[cfg(any(test, feature = "test-support"))]
use kotton_device::config::db::RelayChoice;
use kotton_device::config::RuntimeConfig;
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_diag::service::spawn_subscriber_task;
use kotton_diag::service::EventScope;
use kotton_ipc::{ChannelAcceptor, HandlerOutput, PeerUsers};
use kotton_peer::door::Peer;
use kotton_session::service::tokens as sessions;
use kotton_sys::ipc::IpcEndpoint;
#[cfg(any(test, feature = "test-support"))]
use kotton_sys::secret::SecretsStore;
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use kotton_crypto::ed25519::VerifyingKey;
use std::time::Instant;
use tokio::task::JoinHandle;

mod app_host;
mod browser_channel;
mod carrier_link;
mod compositor;
mod device_operator;
pub mod custody_window;
mod dispatch;
mod drives_told;
mod file_host;
mod front_door;
mod find_host;
mod change_host;
mod get_it_back;
mod home_host;
#[cfg(test)]
mod front_door_tests;
mod peer_reach;
mod handlers;
mod held_channel;
mod liveness;
mod mailbox;
mod message_host;
mod mount_pins;
pub(crate) mod network_readout;
/// **`pub` so the suite can ask what the desk asks, through the host that answers it.**
/// `DaemonOccupantHost` is the only answer to a desk's calls. Nothing here is authority a
/// caller did not already hold — the struct is a bundle of borrows of a `DeviceDaemon`'s own
/// state, and only a caller with that state can build one.
pub mod occupant_host;
mod operator;
pub use operator::commands_the_copy_tells_a_person_to_type;
mod protocol;
mod outbox_keeper;
mod outbox_shelf;
mod reach_keeper;
mod read_mark_host;
mod record_access;
mod sealed_read;
mod sidecar_token;
pub mod standing;
mod streamed;
mod vault_doors;
pub use protocol::{UserRequest, UserResponse};
use kotton_wire::ipc::PeerRequest;
pub use vault_doors::doors_for;

/// Per-connection session state stored by the IPC server's session slot.
///
/// Replaces the bare `Option<String>` token so that the connection's scope
/// allow-list can be stored alongside the token.
///
/// Not `Clone`: it now carries the live browser channel, which owns one
/// ceremony's ephemeral secret and must not be duplicated. Nothing cloned it.
struct ConnSessionData {
    /// The session token bound to this connection.
    token: String,
    /// Optional allow-list of `UserRequest` variant names.  `None` or empty
    /// means full access (the default for CLI and Tauri host connections).
    scope: Option<Vec<String>>,
    /// Whether this node has a CEK available for the authenticated user.
    ///
    /// `false` on blind relay nodes (paired via `PairingPayload::BlindRelay`);
    /// any request requiring decryption returns `UserResponse::Error` with a
    /// message starting with `"NoCek:"`.  Set at `Authenticate` time by
    /// checking whether `seed32` is held in custody.
    cek_available: bool,
    /// The connection's trust origin, bound here at `Authenticate` from the credential
    /// kuserd issued, by way of `Principal::trust_origin` — a gateway or a device the
    /// handshake admitted is `Remote`, a browser admitted by ceremony is `Paired`,
    /// a direct local client is `Local`.
    /// The dispatch floor enforces `origin >= required_trust(req)`.
    origin: kotton_wire::ConnTrustOrigin,
    /// **Whose** authority this connection carries.
    ///
    /// Bound here at `Authenticate` from the credential, exactly as `origin` is,
    /// and never settable by the caller. A gateway acting for a third party
    /// authenticates with a token kuserd minted *for that party*, so handlers can
    /// ask who is calling instead of seeing only the sidecar.
    principal: kotton_wire::ipc::Principal,
    /// The sealed browser channel this connection is carrying, if any.
    ///
    /// The name of this connection's browser channel, when the gateway did not
    /// give one.
    ///
    /// The channel itself lives in the node's registry, because two connections
    /// reach it — one carrying calls in, one carrying frames out. A gateway
    /// that names its channel needs nothing here. One that does not gets a name
    /// minted on its first frame and remembered for the connection's life, so
    /// two browsers on two connections are two channels rather than one they
    /// both corrupt.
    browser_key: Option<String>,
}

impl ConnSessionData {
    /// The session a browser's inner request is dispatched under: a `Browser`
    /// principal at `Paired` origin, so it faces the ordinary floor
    /// and scope. Origin is read off the principal rather than passed in, so
    /// this mint site cannot disagree with `Authenticate`'s.
    fn browser_session(token: String, cek_available: bool, credential_id: String) -> Self {
        let principal = kotton_wire::ipc::Principal::Browser { credential_id };
        Self {
            origin: principal.trust_origin(),
            token,
            scope: None,
            cek_available,
            principal,
            browser_key: None,
        }
    }
}

// -- Runtime inspection state -----------------------------------------------

/// Live state of a sidecar process supervised by kuserd.
///
/// `pub` rather than `pub(crate)`: `supervise_kinferd` takes the map, and the
/// integration suite runs that supervisor rather than a copy of it. Every field
/// here but `acts_for` already crosses the wire as `SidecarInfo`, so
/// this widens no fact — only who may name the struct carrying it.
#[derive(Debug, Clone)]
pub struct SidecarState {
    /// **The last thing that went wrong, and why** — not a live state.
    /// `running` says whether a process is up now; this says what the last
    /// ending was, and it outlives a restart on purpose.
    ///
    /// It carries the terminal case — a process that never ran past its first
    /// moments, reported here once instead of restarted forever — and the
    /// ordinary failure too: a sidecar that exited non-zero and is being
    /// restarted. Without the second, `kotton sidecars` would show a rising
    /// `restart_count` and no cause, and a sidecar that refused a frame would
    /// look exactly like one that had been asked to stop. A restart is not a
    /// reason to forget what happened; supervision that ends in silence is the
    /// half-design this field closes.
    pub failed: Option<String>,
    pub enabled: bool,
    pub running: bool,
    /// OS PID of the current process, if running.
    pub pid: Option<u32>,
    /// Listening port, if known from config.
    pub port: Option<u16>,
    /// Number of times the supervisor has restarted this process.
    pub restart_count: u32,
    /// Unix timestamp (seconds) of the most recent successful spawn.
    pub started_at: Option<i64>,
    /// **Whom this sidecar's token acts for, while it is supervised**, and only
    /// for a sidecar that can be started for more than one person: the web-shell
    /// gateway, which a session's `WebShellSet` starts ([`ensure_khttpd`]).
    /// Set when supervision is claimed and cleared when it ends, so a second
    /// person's `WebShellSet` can be told whose gateway it is rather than start
    /// one acting for somebody else (#432). Not on the wire: `SidecarInfo` does
    /// not carry it, and `kotton sidecars` names no user.
    pub acts_for: Option<String>,
}

/// Every sidecar's live state, by the name of its row in the readout.
type SidecarStates = Arc<RwLock<HashMap<String, SidecarState>>>;

/// Per-connection session record for `IpcSessions` introspection.
pub(crate) struct IpcSessionRecord {
    pub user_id: String,
    pub scope: Option<Vec<String>>,
    pub authenticated_at: i64,
    pub request_count: Arc<std::sync::atomic::AtomicU64>,
}

/// System daemon  wraps DeviceRuntime and routes IPC requests
/// The daemon's shared state, as one value.
///
/// **It exists because clippy counted to 22.** `handle_request` took
/// twenty-two arguments, and they were not an argument list — they were
/// `DeviceDaemon`'s fields, splatted. The same list appeared three times: cloned
/// out of `self`, cloned again per connection, then passed positionally. A
/// signature that size is not a lint problem; it is a type that has not been
/// named yet, and this is the type.
///
/// Every field is an `Arc` or equally cheap to clone, which is what makes one
/// value per connection the same cost as twenty-two were.
///
/// It is also where the user-runtime registry lives: the registry is the
/// daemon's bookkeeping of lifetimes the daemon owns, and "the daemon's shared
/// state" is exactly this struct. The
/// design decision and the lint turned out to be naming the same absence.
#[derive(Clone)]
pub(super) struct AgentContext {
    pub(super) runtime: Arc<DeviceRuntime>,
    /// Where this daemon listens — what a sidecar it spawns is told to dial.
    pub(super) endpoint: IpcEndpoint,
    /// Which users are resident in this daemon.
    ///
    /// The daemon's, not the machine's: this is bookkeeping of
    /// lifetimes the daemon creates and ends, and `device` keeps only
    /// fingerprint -> user_id. Cloneable and `Arc`-backed, so every holder sees
    /// the same registry rather than a snapshot.
    pub(super) users: crate::residency::UserRegistry,
    /// The same per-user seam the sync engine holds — `users` and `record_stores`
    /// behind one trait, so `file_host` can be built without naming either. Both
    /// remain above because other arms still resolve residency directly.
    pub(super) sync_resources: Arc<dyn kotton_sync::SyncHost>,
    /// Which record stores are open in this daemon.
    ///
    /// The second residency map, held by the daemon and not by `DeviceRuntime`.
    /// A cache of open per-user stores is a path to user data, and the machine
    /// handle lives in `core/device`, which states that nothing in it may reach
    /// any.
    pub(super) record_stores: crate::residency::RecordStores,
    pub(super) db: Arc<SqlitePool>,
    pub(super) device_db: Arc<SqlitePool>,
    pub(super) user_dbs: crate::db::user_db::UserDbMap,
    pub(super) event_log_tasks: crate::event_log::EventLogTasks,
    /// Each person's lock, the daemon's (`custody_window::PersonGates`): every
    /// close of a person and every door that opens, seals for, recovers,
    /// rotates or removes them takes theirs. Handed to every holder as the
    /// registry is, so two daemons in one process share none.
    pub(super) gates: custody_window::PersonGates,
    pub(super) base: PathBuf,
    pub(super) started_at: Instant,
    pub(super) sessions: sessions::SessionMap,
    pub(super) gateway_tokens: Arc<RwLock<HashSet<String>>>,
    pub(super) principal_sessions: Arc<RwLock<HashMap<String, kotton_wire::ipc::Principal>>>,
    /// How a person comes to stand (`standing::stands`), bound to this daemon's context.
    pub(super) stands: standing::Stands,
    pub(super) sync_engine: Arc<kotton_sync::engine::SyncEngine>,
    pub(super) live_instances: Arc<kotton_app::daemon::started::LiveInstances>,
    pub(super) revoked_sessions: Arc<RwLock<HashSet<String>>>,
    pub(super) pending_confirms: kotton_peer::daemon::nodes::PendingConfirms,
    pub(super) browser_desks: browser_channel::BrowserDesks,
    pub(super) browser_channels: browser_channel::BrowserChannels,
    /// A carrier's links to the peer listener's door, by name (`carrier_link`).
    pub(super) carrier_links: carrier_link::CarrierLinks,
    /// The one lock every change to the web-shell gateway is made under:
    /// `WebShellSet`'s holder check and its write of the device-wide
    /// `web-shell.*` settings, and the claim [`ensure_khttpd`] takes. See
    /// [`WebShellSetting`].
    pub(super) web_shell_setting: WebShellSetting,
    pub(super) sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
    pub(super) ipc_sessions: Arc<RwLock<HashMap<String, IpcSessionRecord>>>,
    pub(super) connected_peers: Arc<RwLock<HashSet<String>>>,
    pub(super) surface_proxy: Arc<SurfaceProxy>,
    /// Which app windows are open, per owner. The daemon's, not the device
    /// runtime's: a window is a thing the surface domain has, and a runtime
    /// carrying one would make a vault link `surface`, which a vault does not.
    pub(super) window_registry: Arc<dyn kotton_surface::WindowRegistry>,
    pub(super) file_reassembly: kotton_device::users::files::SealedReassembly,
    /// The binary that runs an app. See [`DeviceDaemon::runner`].
    pub(super) runner: PathBuf,
    /// The apps that ship with Kotton. See [`DeviceDaemon::shipped_apps`].
    pub(super) shipped_apps: PathBuf,
    /// The hosts kept on this computer. See [`DeviceDaemon::home_hosts`].
    pub(super) home_hosts: home_host::Keeper,
    /// The channels held open to storages, to be told of a change ([`held_channel`]).
    pub(super) holding: held_channel::Holding,
    /// The sync helper's program, where a test says it. See [`DeviceDaemon::keep_level_with`].
    pub(super) sync_helper: Arc<std::sync::OnceLock<PathBuf>>,
}

impl AgentContext {
    /// What app lifecycle asks of this daemon, borrowed for one call.
    pub(super) fn app_host(&self) -> app_host::DaemonAppHost<'_> {
        app_host::DaemonAppHost {
            events: self.runtime.event_bus(),
            surface: &self.surface_proxy,
            runner: &self.runner,
            shipped_apps: &self.shipped_apps,
            runtime: &self.runtime,
            users: &self.users,
            record_stores: &self.record_stores,
            db: &self.db,
            device_db: &self.device_db,
            hand_overs: self.sync_engine.hand_over_signal(),
            engine: &self.sync_engine,
            home_hosts: &self.home_hosts,
            holding: &self.holding,
        }
    }
}

impl AgentContext {
    /// What a close or an unlock changes beside custody, borrowed for one call.
    pub(super) fn residence(&self) -> custody_window::Residence<'_> {
        custody_window::Residence {
            runtime: &self.runtime,
            users: &self.users,
            user_dbs: &self.user_dbs,
            record_stores: &self.record_stores,
            event_log_tasks: &self.event_log_tasks,
            gates: &self.gates,
            stands: &self.stands,
            live: &self.live_instances,
        }
    }
}

/// Who a daemon serves and who supervises it: the one person it is
/// for, and where their machine's `kdeviced` listens. See
/// [`DeviceDaemon::new_supervised`].
#[derive(Debug, Clone, Default)]
pub struct Supervision {
    /// The person's DID (or user id), as `kdeviced` names them at spawn.
    pub principal: Option<String>,
    /// `kdeviced`'s socket; `None` is the machine's own.
    pub kdeviced: Option<IpcEndpoint>,
}

/// **kuserd admits only its own OS user, at accept.** kdeviced starts it with no
/// change of user, and every client of its door — kctl, the desktop, kuid, ksyncd,
/// kquicd — runs as that user; on Unix a connection whose peer the kernel names as
/// any other uid, or does not name, is closed as it is accepted, before a frame is
/// read and with no reply (`kotton_ipc::ChannelAcceptor`). The rule is kdeviced's
/// (`kotton_wire::sys_ipc`), and every client holds kuserd to it as well
/// (`kotton_ipc::IpcClient::connect_to_own_user`). On Windows the pipe is
/// made for that user and opened to no other (`kotton_ipc::OsListener::bind`), and a
/// client holds the pipe's owner to its own user.
pub(crate) const ADMITS: PeerUsers = PeerUsers::OwnUser;

pub struct DeviceDaemon {
    runtime: Arc<DeviceRuntime>,
    /// Which users are resident in this daemon. See [`AgentContext::users`].
    users: crate::residency::UserRegistry,
    /// Which record stores are open. See [`AgentContext::record_stores`].
    record_stores: crate::residency::RecordStores,
    endpoint: IpcEndpoint,
    db: Arc<SqlitePool>,
    /// The device-scope database (`system/device.db`, owned by kdeviced).
    /// `device_config` reads and the interim config writes go here — never to
    /// `agent.db`.
    device_db: Arc<SqlitePool>,
    /// Per-user agent databases (`users/{id}/agent.db`), opened lazily and
    /// encrypted from the user's master secret.
    user_dbs: crate::db::user_db::UserDbMap,
    /// Live per-user event-log tasks. Held so logout can stop a user's log
    /// before closing the pool that log writes through.
    event_log_tasks: crate::event_log::EventLogTasks,
    /// Each person's lock. See [`AgentContext::gates`].
    gates: custody_window::PersonGates,
    /// The device log's task. Held for the same reason the per-user handles are:
    /// it owns a clone of `db`, so shutdown has to stop it before closing that
    /// pool, or the log writes into a closed one.
    device_log_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    /// **Stop serving.** Notified when the person quits Kotton: quitting stops
    /// the daemon, and closing the window does not.
    ///
    /// It does not tear anything down and it does not end the process. All it
    /// does is end [`Self::serve`], which returns to [`Self::run`] — the one
    /// place that owns the teardown — so quitting and a failed listener leave
    /// through the same door. A second shutdown path is the thing this field is
    /// shaped to avoid: `shutdown` is ordered, innermost holder first, and a
    /// caller that ended the process itself would skip every step of it.
    quit: Arc<tokio::sync::watch::Sender<bool>>,
    /// The base directory for all daemon-managed files (agent.db, apps/, etc.).
    base: PathBuf,
    /// When the daemon process started (used to compute uptime for `DaemonStatus`).
    started_at: Instant,
    /// Active session tokens — maps token string to the session it names.
    ///
    /// A token is inserted when `CreateUser` or `LoginWithRecoveryKey` succeeds
    /// and removed when `LockSession` is called, the connection drops, or the
    /// session expires. Resolve one through [`sessions::live_user`] rather than
    /// indexing the map, so expiry is applied on every lookup.
    sessions: sessions::SessionMap,
    /// Bootstrap tokens minted for **gateway** sidecars (kquicd / khttpd). A session
    /// authenticating with one of these is `Remote`; every other token is
    /// `Local`. Gateways cannot self-elevate — kuserd mints these, not them.
    gateway_tokens: Arc<RwLock<HashSet<String>>>,
    /// Sessions kuserd minted **for a third party** on a gateway's request:
    /// token → the principal it was minted for.
    ///
    /// A gateway holds no authority of its own beyond asking for one of these, so
    /// a compromised gateway inherits the principals currently connected rather
    /// than the whole account.
    principal_sessions: Arc<RwLock<HashMap<String, kotton_wire::ipc::Principal>>>,
    /// How a person comes to stand (`standing::stands`): one handle, shared by
    /// every holder, bound to [`Self::standing_context`] once the daemon is built.
    stands: standing::Stands,
    /// The context [`Self::stands`] is bound to, held here so the handle's weak
    /// reference reaches it for the daemon's life.
    standing_context: std::sync::OnceLock<Arc<AgentContext>>,
    /// Parked SAS confirmations for the streamed pairing ceremony.
    ///
    /// Maps a ceremony token → the oneshot a `PairConfirmCode` request fires with
    /// the human's verdict, so the parked `DeviceAdd`/`DeviceJoin` stream can
    /// proceed.
    pending_confirms: kotton_peer::daemon::nodes::PendingConfirms,
    /// Open `WebShellPair` desks, by user: a browser with an unknown key is
    /// admitted only if a human has one open on a trusted screen.
    browser_desks: browser_channel::BrowserDesks,
    /// See [`AgentContext::web_shell_setting`].
    web_shell_setting: WebShellSetting,
    /// Browser channels reached through a gateway device over the relay,
    /// keyed by gateway and channel name.
    browser_channels: browser_channel::BrowserChannels,
    /// A carrier's links to the peer listener's door (`carrier_link`).
    carrier_links: carrier_link::CarrierLinks,
    /// Reassembly buffers for chunked local `WriteFile`s — a large
    /// file arrives from the client as a run of chunks accumulated here until
    /// complete. Content-hash-keyed like the peer sealed-write buffers.
    file_reassembly: kotton_device::users::files::SealedReassembly,
    /// In-memory revocation set for ephemeral guest sessions.
    ///
    /// Seeded from `ephemeral_sessions` (revoked = 1) at startup; updated
    /// in-place when `SessionEnd` is processed.  Allows `handle_peer_request`
    /// to reject revoked sessions without a DB round-trip.
    revoked_sessions: Arc<RwLock<HashSet<String>>>,
    /// Sync engine — coalescing scheduler, job registry, background loop.
    ///
    /// Holds the `wake_background` notifier used by the VFS watcher and peer-push
    /// handlers to trigger the background poll without waiting for the 5-minute tick.
    sync_engine: Arc<kotton_sync::engine::SyncEngine>,
    /// The same per-user seam the sync engine holds, kept so dispatch can lend it
    /// to `file_host` without rebuilding one per request. All four locators behind
    /// it are `Arc`-backed, so this is the same bookkeeping, not a copy of it.
    sync_resources: Arc<dyn kotton_sync::SyncHost>,
    /// Broadcast channel for VFS filesystem-change notifications.
    ///
    /// Sent by `spawn_fs_watcher` on every notify event; subscribed by
    /// `handle_vfs_watch` per active `VfsWatch` IPC connection.
    vfs_watch_tx: tokio::sync::broadcast::Sender<kotton_sync::engine::VfsChangeFrame>,
    /// Persistent long-lived runner processes, keyed by app_id.
    live_instances: Arc<kotton_app::daemon::started::LiveInstances>,
    /// Of each person's closes ([`custody_window::PersonGates::closes`]), how many have had
    /// what was started for them ended. Held for the whole of each ending.
    closes_ended: tokio::sync::Mutex<HashMap<String, u64>>,
    /// Live sidecar process state, keyed by process name (e.g. `"ksyncd"`).
    ///
    /// Pre-populated at startup with a `"kuserd"` entry (self).
    sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
    /// The hosts people keep on this computer, which run for as long as this daemon does.
    home_hosts: home_host::Keeper,
    /// The channels held open to storages. See [`AgentContext::holding`].
    holding: held_channel::Holding,
    /// Live IPC session records, keyed by session token.
    ///
    /// Inserted on successful `Authenticate`; removed on `LockSession` or connection drop.
    ipc_sessions: Arc<RwLock<HashMap<String, IpcSessionRecord>>>,
    /// Currently connected peer DIDs, as last reported by ksyncd via `VfsReport`.
    ///
    /// Updated atomically when a `VfsReport` IPC message arrives from ksyncd.
    /// Used by `SyncStatus` and `NetworkStatus` to report live connectivity.
    connected_peers: Arc<RwLock<HashSet<String>>>,
    /// Proxy for forwarding surface patches and lifecycle events to `kuid`.
    ///
    /// All calls are fire-and-forget: if `kuid` is not running the proxy
    /// logs a warning and returns `Ok`.
    surface_proxy: Arc<SurfaceProxy>,
    /// The daemon's end of the inference channel to `kinferd`.
    ///
    /// Unlike [`Self::surface_proxy`], a call on this one that finds no runtime
    /// **fails** rather than warning: a dropped surface patch is a frame nobody
    /// drew, and a dropped question is a person waiting.
    infer_proxy: Arc<InferProxy>,
    /// Which app windows are open, per owner. See [`AgentContext::window_registry`].
    window_registry: Arc<dyn kotton_surface::WindowRegistry>,
    /// The binary that runs an app — `kotton-runner`, the sandbox as a process.
    ///
    /// Resolved once, at construction, beside the daemon's own executable
    /// ([`beside_the_daemon`]) and nowhere else: *which process is the sandbox*
    /// is a fact the install holds, and nothing in the daemon's environment
    /// says otherwise. The suite names another to a daemon it builds with
    /// `with_runner`, which is compiled for tests alone.
    runner: PathBuf,
    /// The sync helper's program, where a test says it, in place of the one beside the daemon.
    sync_helper: Arc<std::sync::OnceLock<PathBuf>>,
    /// The folder of the apps that ship with Kotton: `apps`, beside `desk` and the daemon's own
    /// executable, for the reason [`Self::runner`] is. It may not be there, and then none ships.
    shipped_apps: PathBuf,
    /// What Kotton's window is started from, the desk among it.
    ///
    /// Beside the daemon's own executable for the reason [`Self::runner`] is, and *the
    /// program there is the desk* is a fact of the same kind. It may not be there, which
    /// the window says when a person is let in. The suite names another desk with `with_desk`.
    window: WindowParts,
}

/// The readout as a daemon starts it: a row for itself.
fn states_of_this_process() -> SidecarStates {
    let itself = SidecarState {
        enabled: true,
        running: true,
        pid: Some(std::process::id()),
        port: None,
        restart_count: 0,
        started_at: Some(chrono::Utc::now().timestamp()),
        failed: None,
        acts_for: None,
    };
    Arc::new(RwLock::new(HashMap::from([("kuserd".to_string(), itself)])))
}

impl DeviceDaemon {
    /// Run apps with this binary instead of the one beside the daemon.
    ///
    /// For a harness that builds a daemon in its own process, whose executable
    /// has no runner beside it. Compiled for tests alone: no binary an archive
    /// packs turns `test-support` on (`cargo xtask ship-check`), so in a build
    /// a person runs there is no way to name another runner.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_runner(mut self, runner: PathBuf) -> Self {
        self.runner = runner;
        self
    }

    /// Start the desk from this directory instead of the one beside the daemon, and take the
    /// apps that ship from `apps` beside it. For the reason, and with the reach, of
    /// [`Self::with_runner`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_desk(mut self, body: PathBuf) -> Self {
        self.shipped_apps = body.with_file_name("apps");
        self.window.desk = body;
        self
    }

    /// Start the window from these parts instead of the ones beside the daemon. For the reason
    /// of [`Self::with_runner`], and for this crate's own tests alone.
    #[cfg(all(test, unix))]
    fn with_window(mut self, parts: WindowParts) -> Self {
        self.window = parts;
        self
    }

    /// Keep hosts with this program instead of the one beside the daemon. For the reason, and with
    /// the reach, of [`Self::with_runner`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_host_program(self, program: PathBuf) -> Self {
        self.home_hosts.run_with(program);
        self
    }

    /// Start this program as the sync helper instead of the one beside the daemon. For the reason, and
    /// with the reach, of [`Self::with_runner`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn keep_level_with(&self, program: PathBuf) {
        self.sync_helper.set(program).expect("it is said once");
    }

    /// Say that this computer is on the network `here`, in place of what it reads, for the keeper's
    /// next look to find: for a case, which has one network and no other to go to.
    #[cfg(any(test, feature = "test-support"))]
    pub fn is_on_the_network(&self, here: kotton_peer::home_network::HomeNetworkHere) {
        self.home_hosts.is_on(home_host::Here::Network(here));
    }

    /// Have each ask for a host end as `told` is, in place of after its time: for a case, which
    /// waits for no clock.
    #[cfg(any(test, feature = "test-support"))]
    pub fn asks_end_as(&self, told: Arc<tokio::sync::Notify>) {
        self.holding.asks_end_as(told);
    }

    /// The binary this daemon runs apps with.
    pub fn runner(&self) -> &Path {
        &self.runner
    }

    /// The runtime this daemon serves.
    ///
    /// For tests and in-process tooling that need to reach runtime state the
    /// IPC surface deliberately does not expose — notably store-addressed
    /// access, which no protocol verb offers.
    pub fn runtime(&self) -> Arc<DeviceRuntime> {
        Arc::clone(&self.runtime)
    }

    /// The machine-wide pool, for a caller that needs to observe its state.
    ///
    /// Exists for `the_daemons_pools_are_closed_when_a_test_env_drops`, which
    /// holds that a test binary does not crash at exit with a pool still open.
    /// Counting clean full runs would not show it: at the crash rate once
    /// measured, five in a row happen by luck about 13% of the time. A closed
    /// pool is a fact about one run.
    pub fn machine_db(&self) -> Arc<SqlitePool> {
        Arc::clone(&self.db)
    }

    /// Which users are resident in this daemon.
    ///
    /// The counterpart to [`Self::runtime`], and the reason it exists: residency
    /// is the daemon's bookkeeping, so the machine cannot be asked. A caller
    /// that wants a resident user's runtime asks this, not `runtime()`.
    pub fn users(&self) -> crate::residency::UserRegistry {
        self.users.clone()
    }

    /// The user this daemon's boot sidecars (ksyncd, kquicd) act for: the one
    /// loaded, or nobody.
    ///
    /// Under supervision by `kdeviced` exactly one user is loaded — the
    /// process's principal — so this names them. On an unsupervised boot
    /// holding two identities there is no principal, and it is `None`: no
    /// sidecar starts, and the boot says why, rather than act for whichever
    /// user the registry yields first (#432).
    fn sidecar_user(&self) -> Option<String> {
        let one = self.users.the_one_loaded();
        if one.is_none() && self.users.count() > 1 {
            tracing::info!(
                loaded = self.users.count(),
                "several users are loaded and a boot names none of them; no boot sidecar starts"
            );
        }
        one
    }

    /// Create a new system daemon, initialising DeviceRuntime from the platform base directory.
    ///
    /// The base directory is resolved via [`kotton_common::base_dir`] (falls back
    /// to the `KOTTON_BASE_DIR` environment variable for dev overrides).
    pub async fn new(endpoint: IpcEndpoint) -> io::Result<Self> {
        let base = base_dir().map_err(|e| io::Error::other(e.to_string()))?;
        Self::new_with_base(base, endpoint).await
    }

    /// Create a daemon initialised from an explicit `base` directory.
    ///
    /// Bypasses the `KOTTON_BASE_DIR` environment-variable lookup so each
    /// integration-test instance can use its own isolated [`tempfile::TempDir`]
    /// without environment-variable races between parallel tests.
    ///
    /// `KOTTON_SECRETS` is not read; a value other than `file` is refused by name,
    /// here, where every start of a shipped daemon comes.
    ///
    /// # Startup order
    /// 1. Open & migrate `agent.db` first so `device_config` rows are available.
    /// 2. Load NAT settings (relay_url, relay_key, â€¦) from `device_config`.
    /// 3. Build `RuntimeConfig` with the persisted NAT settings.
    /// 4. Create `DeviceRuntime` with that config.
    pub async fn new_with_base(base: PathBuf, endpoint: IpcEndpoint) -> io::Result<Self> {
        refuse_unless_secrets_is_file(std::env::var_os("KOTTON_SECRETS").as_deref())?;
        // â”€â”€ Step 1: open the machine DB and run its migrations, once â”€â”€
        let events_db = base.join("system").join("agent.db");
        let db = crate::event_log::open_machine_db(&events_db)
            .await
            .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
        // Device-scope config lives in device.db; opening it
        // also imports any legacy rows still sitting in agent.db.
        let device_db = kotton_device::db::open_device_db(&base, &db).await?;
        let nat = kotton_device::config::db::load_nat_config(&device_db).await?;
        let peer_listen_port_db =
            kotton_device::config::db::load_peer_listen_port(&device_db).await?;
        let peer_listen_port = peer_listen_port_db.or_else(|| {
            std::env::var("KOTTON_PEER_LISTEN_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
        });

        // â”€â”€ Step 3: build RuntimeConfig with persisted NAT settings â”€â”€
        let config = RuntimeConfig {
            nat,
            peer_listen_port,
            // When kdeviced spawned this process for one user, that
            // user is the only one this daemon loads or resolves keys for.
            principal: std::env::var("KOTTON_USER_DID").ok(),
            ..RuntimeConfig::default()
        };

        // â”€â”€ Step 4: create DeviceRuntime â”€â”€
        // Loading users is a daemon startup step, not part of building the
        // machine — see DeviceRuntime::load_users.
        // The runtime is handed what a key is to a person, asked of this
        // daemon's rows, and not the store it is read from.
        let db = Arc::new(db);
        let runtime = machine_runtime(base.clone(), config, &db).await?;
        // Once the device's store is open: an install this build does not start
        // keeps its file for the build that made it.
        remove_an_earlier_builds_file(&base, &db).await;
        // The daemon's registry of who is resident. It is created here, by the
        // daemon, rather than found on the machine: residency is the daemon's
        // bookkeeping, not the machine's.
        let users = crate::residency::UserRegistry::new();

        // Loading answers *which users may this process serve* (its principal
        // scoping); making them resident is this daemon's, so the
        // returned set is registered here rather than inside the load.
        //
        // Discarding this `Vec` compiles perfectly and starts a daemon with no
        // resident users: once an act becomes a return value, `?` stops the
        // compiler helping, so the registration below is the act.
        for (user_id, user_rt) in runtime
            .load_users()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
        {
            say_where_no_sealed_copy_is(&base, &user_id);
            // At start, before any door is served: no lock (`install_at_start`).
            users.install_at_start(user_id, user_rt);
        }

        // â”€â”€ Step 6: per-user databases; roles per user â”€â”€â”€â”€â”€â”€â”€â”€
        // One loaded principal under supervision, every
        // loaded user on a legacy unsupervised boot. A user whose database
        // fails to open still gets a running daemon — their apps simply are
        // not seeded until the cause is fixed.
        let user_dbs: crate::db::user_db::UserDbMap = Arc::new(RwLock::new(HashMap::new()));
        let loaded_users: Vec<String> = users.ids();
        let mut apps_installed = 0u32;
        let mut revoked_ids: HashSet<String> = HashSet::new();
        for uid in &loaded_users {
            match crate::db::user_db::user_agent_db(
                &user_dbs,
                &base,
                runtime.secrets(),
                uid,
                &runtime.schema_registry,
            )
            .await
            {
                Ok(user_db) => {
                    // Default roles are seeded by the open itself (user_db.rs).
                    apps_installed += app_registry_db::count_apps(&user_db).await.unwrap_or(0);
                    // Revoked guest-session ids live per-user now (3b-v); the
                    // in-memory rejection set is the union over loaded users.
                    revoked_ids.extend(
                        kotton_peer::daemon::db::list_revoked_session_ids(&user_db)
                            .await
                            .unwrap_or_default(),
                    );
                }
                Err(e) => {
                    eprintln!("[daemon] warning: user agent db for '{uid}' failed to open: {e}")
                }
            }
        }

        // Per-principal event logs, each chained under
        // its own user's key — armed for the first time in production; the old
        // machine log only ever wrote unsigned cold-start sentinels. Device
        // lifecycle keeps a log of its own, which no user's key chains.
        let event_log_tasks: crate::event_log::EventLogTasks = Default::default();
        let device_log_task = spawn_device_event_log(&runtime, &db);
        for uid in &loaded_users {
            spawn_user_event_log(&runtime, &user_dbs, &base, &event_log_tasks, uid).await;
        }

        // Emit startup event now that the subscriber is wired.
        let _ = runtime
            .event_bus()
            .publish(kotton_diag::service::Event::with_payload(
                kotton_diag::service::EventCategory::System,
                kotton_diag::service::EventLevel::Info,
                "Daemon started",
                serde_json::json!({
                    "base_dir": base.display().to_string(),
                    "apps_installed": apps_installed,
                }),
            ));

        // A node that holds people, told so before anything is served: it holds
        // no node's standing from now on, and every door built from its standings
        // hands the responder a door's bound in trials, whatever the table holds.
        // Each person's standing has a set and an admission of its own, seeded
        // from that person's rows and chain alone when they come to stand
        // (`standing::stands`); nothing is seeded across people.
        runtime.reachability().holds_people();

        // â”€â”€ Step 8: seed revoked session IDs from DB â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        let revoked_sessions = Arc::new(RwLock::new(revoked_ids));

        let runtime = Arc::new(runtime);
        // The daemon's second residency map. Built here so the sync engine and
        // the context share one cache rather than opening a store each.
        let record_stores = crate::residency::RecordStores::new();
        // The daemon lends the engine its three locators through one seam, so the
        // engine names no daemon type. See `residency::DaemonUserResources`.
        let sync_resources: Arc<dyn kotton_sync::SyncHost> =
            crate::residency::DaemonUserResources::new(
                users.clone(),
                record_stores.clone(),
                Arc::clone(&user_dbs),
                Arc::clone(&runtime),
                Some(Arc::clone(&db)),
            );
        let sync_engine = kotton_sync::engine::SyncEngine::new(
            Arc::clone(&db),
            Arc::clone(&runtime),
            Arc::clone(&sync_resources),
        );
        // A record write wakes a pass by its schema, not by the file changing, and one landing
        // during a pass is followed by one more (kotton #450).
        let wake = sync_engine.waker();
        record_stores.wake_on_write(Arc::new(move || wake.wake_pending()));
        // A pack a device does not keep is fetched from the person's drives
        // when something reads it (kotton #55).
        users.lend_packs(sync_engine.pack_source());
        // A file deleted for good is off this device's shelf within seconds.
        users.on_removal_owed(sync_engine.removal_signal());
        let sessions: sessions::SessionMap = Arc::new(RwLock::new(HashMap::new()));
        let live_instances = Arc::new(kotton_app::daemon::started::LiveInstances::copying_outside_under(&base));
        // Before anyone is let in. One a program still holds is tried again once this serves.
        live_instances.remove_copies_left_outside().await;
        let pending_confirms: kotton_peer::daemon::nodes::PendingConfirms =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let runner = beside_the_daemon("kotton-runner")?;
        let window = WindowParts::here()?;
        let shipped_apps = window.desk.with_file_name("apps");
        let device_db = Arc::new(device_db);
        let connected_peers: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(HashSet::new()));
        // Each person's lock, one set for this daemon.
        let gates = custody_window::PersonGates::default();
        // How a person comes to stand: one handle for this daemon, bound to its
        // context once the daemon is built (`Self::bind_stands`).
        let stands = standing::Stands::default();
        let sidecar_states = states_of_this_process();
        let surface_proxy = Arc::new(SurfaceProxy::new());
        let home_hosts = home_host::Keeper::new(
            beside_the_daemon("kvaultd")?,
            base.clone(),
            Arc::clone(&device_db),
            Arc::clone(&sidecar_states),
            Arc::clone(&surface_proxy),
        );
        let daemon = Self {
            web_shell_setting: WebShellSetting::default(),
            users: users.clone(),
            record_stores: record_stores.clone(),
            runtime: Arc::clone(&runtime),
            endpoint,
            db,
            device_db,
            user_dbs,
            event_log_tasks,
            gates,
            base,
            started_at: Instant::now(),
            sessions,
            gateway_tokens: Arc::new(RwLock::new(HashSet::new())),
            principal_sessions: Arc::new(RwLock::new(HashMap::new())),
            stands,
            standing_context: std::sync::OnceLock::new(),
            pending_confirms,
            browser_desks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            browser_channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            carrier_links: Arc::new(std::sync::Mutex::new(HashMap::new())),
            file_reassembly: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            sync_engine,
            sync_resources,
            vfs_watch_tx: tokio::sync::broadcast::channel(64).0,
            live_instances,
            closes_ended: Default::default(),
            revoked_sessions,
            sidecar_states,
            home_hosts,
            holding: held_channel::Holding::default(),
            ipc_sessions: Arc::new(RwLock::new(HashMap::new())),
            connected_peers,
            surface_proxy,
            infer_proxy: Arc::new(InferProxy::new()),
            window_registry: kotton_surface::InMemoryWindowRegistry::new(),
            runner,
            sync_helper: Default::default(),
            shipped_apps,
            window,
            device_log_task: std::sync::Mutex::new(Some(device_log_task)),
            quit: Arc::new(tokio::sync::watch::channel(false).0),
        };
        daemon.bind_stands();
        Ok(daemon)
    }

    /// Like [`new_with_base`] but injects a custom secrets store.
    ///
    /// For a case: the device's store is under `base` as [`Self::new_with_base`]
    /// has it, and `secrets` is beneath custody for what is not the device's.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_with_base_and_secrets(
        base: PathBuf,
        endpoint: IpcEndpoint,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
    ) -> io::Result<Self> {
        Self::new_with_base_secrets_and_relay(base, endpoint, secrets, RelayChoice::Configured)
            .await
    }

    /// Like [`new_with_base_and_secrets`](Self::new_with_base_and_secrets) but
    /// with the relay this daemon reserves at handed in.
    ///
    /// `RelayChoice::Configured` is the deployment path and what every binary
    /// entry point uses: the device's own row, and a device nobody told has no
    /// relay — nothing fills one from the environment. Naming one here is for a
    /// caller that builds several daemons in one process and says, of each,
    /// which relay *this* daemon reserves at. The base dir, the endpoint and the
    /// secrets store are handed in for the same reason, so tests that run in
    /// parallel share no process-global state.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_with_base_secrets_and_relay(
        base: PathBuf,
        endpoint: IpcEndpoint,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
        relay: RelayChoice,
    ) -> io::Result<Self> {
        Self::new_supervised(
            base,
            endpoint,
            secrets,
            relay,
            Supervision {
                principal: std::env::var("KOTTON_USER_DID").ok(),
                kdeviced: None,
            },
        )
        .await
    }

    /// Like [`new_with_base_secrets_and_relay`](Self::new_with_base_secrets_and_relay),
    /// with **who this process serves and who supervises it** handed in rather
    /// than read from `KOTTON_USER_DID` and the machine's `kdeviced` socket —
    /// both process-wide, so a caller building several daemons in one process
    /// (the suite, standing up one person's daemon beside another's on one
    /// machine, as `kdeviced` spawns them) says it to each.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_supervised(
        base: PathBuf,
        endpoint: IpcEndpoint,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
        relay: RelayChoice,
        supervision: Supervision,
    ) -> io::Result<Self> {
        let events_db = base.join("system").join("agent.db");
        let db = crate::event_log::open_machine_db(&events_db)
            .await
            .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
        // Device-scope config lives in device.db; opening it
        // also imports any legacy rows still sitting in agent.db.
        let device_db = kotton_device::db::open_device_db(&base, &db).await?;
        let nat = kotton_device::config::db::load_nat_config_with(&device_db, relay).await?;
        let peer_listen_port_db =
            kotton_device::config::db::load_peer_listen_port(&device_db).await?;
        let peer_listen_port = peer_listen_port_db.or_else(|| {
            std::env::var("KOTTON_PEER_LISTEN_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
        });

        let config = RuntimeConfig {
            nat,
            peer_listen_port,
            // When kdeviced spawned this process for one user, that
            // user is the only one this daemon loads or resolves keys for.
            principal: supervision.principal,
            kdeviced: supervision.kdeviced,
            ..RuntimeConfig::default()
        };

        let db = Arc::new(db);
        let runtime = machine_runtime_over(base.clone(), config, secrets, &db).await?;
        // The daemon's registry of who is resident. It is created here, by the
        // daemon, rather than found on the machine: residency is the daemon's
        // bookkeeping, not the machine's.
        let users = crate::residency::UserRegistry::new();

        // Loading answers *which users may this process serve* (its principal
        // scoping); making them resident is this daemon's, so the
        // returned set is registered here rather than inside the load.
        //
        // Discarding this `Vec` compiles perfectly and starts a daemon with no
        // resident users: once an act becomes a return value, `?` stops the
        // compiler helping, so the registration below is the act.
        for (user_id, user_rt) in runtime
            .load_users()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
        {
            say_where_no_sealed_copy_is(&base, &user_id);
            // At start, before any door is served: no lock (`install_at_start`).
            users.install_at_start(user_id, user_rt);
        }

        // Per-user databases; roles per user.
        let user_dbs: crate::db::user_db::UserDbMap = Arc::new(RwLock::new(HashMap::new()));
        let loaded_users: Vec<String> = users.ids();
        let mut apps_installed = 0u32;
        let mut revoked_ids: HashSet<String> = HashSet::new();
        for uid in &loaded_users {
            match crate::db::user_db::user_agent_db(
                &user_dbs,
                &base,
                runtime.secrets(),
                uid,
                &runtime.schema_registry,
            )
            .await
            {
                Ok(user_db) => {
                    // Default roles are seeded by the open itself (user_db.rs).
                    apps_installed += app_registry_db::count_apps(&user_db).await.unwrap_or(0);
                    // Revoked guest-session ids live per-user now (3b-v); the
                    // in-memory rejection set is the union over loaded users.
                    revoked_ids.extend(
                        kotton_peer::daemon::db::list_revoked_session_ids(&user_db)
                            .await
                            .unwrap_or_default(),
                    );
                }
                Err(e) => {
                    eprintln!("[daemon] warning: user agent db for '{uid}' failed to open: {e}")
                }
            }
        }

        let event_log_tasks: crate::event_log::EventLogTasks = Default::default();
        let device_log_task = spawn_device_event_log(&runtime, &db);
        for uid in &loaded_users {
            spawn_user_event_log(&runtime, &user_dbs, &base, &event_log_tasks, uid).await;
        }

        let _ = runtime
            .event_bus()
            .publish(kotton_diag::service::Event::with_payload(
                kotton_diag::service::EventCategory::System,
                kotton_diag::service::EventLevel::Info,
                "Daemon started",
                serde_json::json!({
                    "base_dir": base.display().to_string(),
                    "apps_installed": apps_installed,
                }),
            ));

        // A node that holds people, told so before anything is served: it holds
        // no node's standing from now on, and every door built from its standings
        // hands the responder a door's bound in trials, whatever the table holds.
        // Each person's standing has a set and an admission of its own, seeded
        // from that person's rows and chain alone when they come to stand
        // (`standing::stands`); nothing is seeded across people.
        runtime.reachability().holds_people();

        let revoked_sessions = Arc::new(RwLock::new(revoked_ids));

        let runtime = Arc::new(runtime);
        // The daemon's second residency map. Built here so the sync engine and
        // the context share one cache rather than opening a store each.
        let record_stores = crate::residency::RecordStores::new();
        // One seam, as above — see `residency::DaemonUserResources`.
        let sync_resources: Arc<dyn kotton_sync::SyncHost> =
            crate::residency::DaemonUserResources::new(
                users.clone(),
                record_stores.clone(),
                Arc::clone(&user_dbs),
                Arc::clone(&runtime),
                Some(Arc::clone(&db)),
            );
        let sync_engine = kotton_sync::engine::SyncEngine::new(
            Arc::clone(&db),
            Arc::clone(&runtime),
            Arc::clone(&sync_resources),
        );
        // A record write wakes a pass by its schema, not by the file changing, and one landing
        // during a pass is followed by one more (kotton #450).
        let wake = sync_engine.waker();
        record_stores.wake_on_write(Arc::new(move || wake.wake_pending()));
        // A pack a device does not keep is fetched from the person's drives
        // when something reads it (kotton #55).
        users.lend_packs(sync_engine.pack_source());
        // A file deleted for good is off this device's shelf within seconds.
        users.on_removal_owed(sync_engine.removal_signal());
        let sessions: sessions::SessionMap = Arc::new(RwLock::new(HashMap::new()));
        let live_instances = Arc::new(kotton_app::daemon::started::LiveInstances::copying_outside_under(&base));
        // Before anyone is let in. One a program still holds is tried again once this serves.
        live_instances.remove_copies_left_outside().await;
        let pending_confirms: kotton_peer::daemon::nodes::PendingConfirms =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let runner = beside_the_daemon("kotton-runner")?;
        let window = WindowParts::here()?;
        let shipped_apps = window.desk.with_file_name("apps");
        let device_db = Arc::new(device_db);
        let connected_peers: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(HashSet::new()));
        // Each person's lock, one set for this daemon.
        let gates = custody_window::PersonGates::default();
        // How a person comes to stand: one handle for this daemon, bound to its
        // context once the daemon is built (`Self::bind_stands`).
        let stands = standing::Stands::default();
        let sidecar_states = states_of_this_process();
        let surface_proxy = Arc::new(SurfaceProxy::new());
        let home_hosts = home_host::Keeper::new(
            beside_the_daemon("kvaultd")?,
            base.clone(),
            Arc::clone(&device_db),
            Arc::clone(&sidecar_states),
            Arc::clone(&surface_proxy),
        );
        let daemon = Self {
            web_shell_setting: WebShellSetting::default(),
            users: users.clone(),
            record_stores: record_stores.clone(),
            runtime: Arc::clone(&runtime),
            endpoint,
            db,
            device_db,
            user_dbs,
            event_log_tasks,
            gates,
            base,
            started_at: Instant::now(),
            sessions,
            gateway_tokens: Arc::new(RwLock::new(HashSet::new())),
            principal_sessions: Arc::new(RwLock::new(HashMap::new())),
            stands,
            standing_context: std::sync::OnceLock::new(),
            pending_confirms,
            browser_desks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            browser_channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            carrier_links: Arc::new(std::sync::Mutex::new(HashMap::new())),
            file_reassembly: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            sync_engine,
            sync_resources,
            vfs_watch_tx: tokio::sync::broadcast::channel(64).0,
            live_instances,
            closes_ended: Default::default(),
            revoked_sessions,
            sidecar_states,
            home_hosts,
            holding: held_channel::Holding::default(),
            ipc_sessions: Arc::new(RwLock::new(HashMap::new())),
            connected_peers,
            surface_proxy,
            infer_proxy: Arc::new(InferProxy::new()),
            window_registry: kotton_surface::InMemoryWindowRegistry::new(),
            runner,
            sync_helper: Default::default(),
            shipped_apps,
            window,
            device_log_task: std::sync::Mutex::new(Some(device_log_task)),
            quit: Arc::new(tokio::sync::watch::channel(false).0),
        };
        daemon.bind_stands();
        Ok(daemon)
    }

    /// Run the daemon, and close what it holds when serving ends.
    ///
    /// Taken as `Arc<Self>` rather than `self` so a caller can keep a handle
    /// while the daemon runs. The integration harness needs one: it ends a test
    /// by aborting this task, and an aborted future never reaches the teardown
    /// below — so without a handle the pools would stay live until process exit,
    /// and a test binary would crash at exit tearing them down.
    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        let outcome = Arc::clone(&self).serve().await;
        self.shutdown().await;
        outcome
    }

    /// Close every custody window that has ended by `now`, as the sweep's timer
    /// does — for a caller that cannot wait for the timer. The daemon holds the
    /// caches a close must also forget, so the one-call form lives here.
    pub async fn close_expired_custody(&self, now: i64) -> Vec<String> {
        custody_window::close_expired(
            &self.runtime,
            &self.users,
            &self.user_dbs,
            &self.record_stores,
            &self.event_log_tasks,
            &self.gates,
            &self.live_instances,
            now,
        )
        .await
    }

    /// Close `user_id`'s custody now, as a lock on request does
    /// ([`custody_window::lock_now`]): under their lock, their roots are taken from custody,
    /// they leave their standing, and their stores are rebuilt with no key and forgotten. The
    /// state a restart leaves them in, for a caller that cannot restart the process. Returns
    /// whether anything was held.
    pub async fn lock_custody(&self, user_id: &str) -> bool {
        let residence = custody_window::Residence {
            runtime: &self.runtime,
            users: &self.users,
            user_dbs: &self.user_dbs,
            record_stores: &self.record_stores,
            event_log_tasks: &self.event_log_tasks,
            gates: &self.gates,
            stands: &self.stands,
            live: &self.live_instances,
        };
        custody_window::lock_now(residence, user_id).await
    }

    /// Drop this user's open databases — the cached `agent.db` pool and the open
    /// `records.db` store — the way stopping the daemon does.
    ///
    /// **This exists because the suite's model of a restart was missing half of one,
    /// and then a third of one.** `TestEnv::lock_as_a_restart_would` locks memory
    /// custody and rebuilds the resident user, which is the object store's part — and
    /// leaves every *other* keyed handle this daemon opened while the key was there
    /// sitting in its cache, where every later read finds it and succeeds. A process
    /// that actually restarted would hold none of them.
    ///
    /// After that helper alone, `app_list` still answers with every app installed,
    /// because the `agent.db` pool is still in `user_dbs`; with the `agent.db` half
    /// and not the rest, the inbox and the unread count still answer, because
    /// `RecordStores` holds the `records.db` handle the message host opened while
    /// the account was open. Same shape each time — *looks
    /// like it produces this state and does not* — one cache further out.
    ///
    /// Not a test-only hook in disguise: `shutdown` performs exactly this for every
    /// user, and this names the one-user case so a caller that is modelling a restart
    /// can reach it. The suite never restarts a real daemon; a test that did
    /// would make the modelling unnecessary.
    pub async fn evict_open_databases(&self, user_id: &str) {
        // Close the pool, then **drop the marker too**. `evict` alone leaves `Closing`
        // behind, which is right for a logout — it stops a background pass reopening the
        // file mid-teardown — and wrong for this, because the next read then answers
        // *"being logged out; their database is closed"* rather than going through
        // `resolve_master` and finding no key. A restarted process holds neither the pool
        // nor the marker, and it is the *second* absence that makes the account read as
        // locked.
        //
        // The event-log task first, for the reason `LogoutUser` stops it first: it
        // owns a clone of the pool `evict` is about to close, and a restarted
        // process that has not been unlocked runs no log for this account.
        crate::event_log::stop_user_log(&self.event_log_tasks, user_id).await;
        crate::db::user_db::evict(&self.user_dbs, user_id).await;
        crate::db::user_db::release(&self.user_dbs, user_id);
        // The record store opens with the key it resolves at open time and keeps it,
        // so the next reach for it after this reopens and finds none.
        self.record_stores.remove(user_id);
    }

    /// Close what this daemon holds, innermost holder first, before the process
    /// reaches `exit()`.
    ///
    /// The order is `LogoutUser`'s, for the same reason: a holder that still owns
    /// a pool clone when that pool closes is a race, and the event-log task is
    /// the holder no eviction path reaches. Producers stop first so nothing new
    /// arrives mid-teardown, then per-user state, then the machine pools
    /// everything above writes through.
    ///
    /// Deliberately not `Drop`: every step here awaits, and a `Drop` that cannot
    /// await is how the ordering silently degrades back into the race it
    /// replaces.
    ///
    /// **It closes the locks, then takes each person off under theirs.** From
    /// the moment it begins no door is given a person's lock
    /// (`PersonGates::close`): a call that asks is answered that the daemon is
    /// shutting down and has changed nothing, and so is a call that was waiting
    /// when its turn comes. A call that holds one finishes. Then the shutdown
    /// takes one person's lock at a time: each person leaves under theirs before
    /// the runtime stops, and each person's log is stopped and their stores
    /// removed under theirs after it. No task holds two people's locks at once.
    /// When it returns the registry holds no store and the table no person.
    pub async fn shutdown(&self) {
        let locked = self.gates.close();
        // First, while everyone's keys are there still: a save that has finished comes back, and then
        // no copy of a person's file is on the computer once their stores close.
        self.live_instances.look_once_more_outside().await;
        self.live_instances.end_all_outside().await;
        // Everyone the daemon could hold anything for: a person with a lock, a
        // person who stands and a person resident. Read after the locks closed,
        // so no door adds one; a call that holds a lock now finishes before the
        // shutdown takes that person's.
        let mut people: std::collections::BTreeSet<String> = locked.into_iter().collect();
        people.extend(self.runtime.reachability().people());
        people.extend(self.users.ids());
        // Every person leaves first, before anything is stopped or closed: no
        // door, reservation or introduced listener answers under a person's key
        // while their stores close beneath it.
        for person in &people {
            let held = self.gates.hold_at_shutdown(person).await;
            self.runtime.person_leaves(person);
            drop(held);
        }
        // The hosts kept here, each to the end of its process.
        self.home_hosts.stop().await;
        // Producers next: background accept tasks would otherwise keep handing
        // work to stores being closed underneath them.
        if let Err(e) = self.runtime.shutdown().await {
            // "Runtime not started" is the ordinary answer when `run` failed
            // before `start`, so this is debug rather than a warning.
            tracing::debug!("runtime shutdown: {e}");
        }

        people.extend(self.users.ids());
        for user_id in &people {
            let held = self.gates.hold_at_shutdown(user_id).await;
            // Awaited, not merely aborted: `abort` only *requests* cancellation,
            // and the pool clone the task owns outlives the request.
            crate::event_log::stop_user_log(&self.event_log_tasks, user_id).await;
            self.record_stores.remove(user_id);
            self.users.remove(&held);
            crate::db::user_db::evict(&self.user_dbs, user_id).await;
            drop(held);
        }

        // The device log writes into `db`, so it stops before `db` closes — the
        // machine-scope twin of `stop_user_log` above.
        let device_log = self.device_log_task.lock().unwrap().take();
        if let Some(handle) = device_log {
            handle.abort();
            let _ = handle.await;
        }

        // Machine pools last. Closing these first would pull the floor out from
        // under the per-user teardown above, which reads and writes through them.
        crate::db::close_pool(&self.db).await;
        crate::db::close_pool(&self.device_db).await;

        tracing::info!("shutdown complete");
    }

    /// Start services, then serve until the listener fails. Errors return to
    /// [`Self::run`], which owns the teardown.
    async fn serve(self: Arc<Self>) -> io::Result<()> {
        let this = self;

        // Install the compositor's event sink before anything can supervise a
        // `kuid`. An event arriving with no sink is dropped, and the window
        // between spawning a compositor and being ready to hear from it is
        // exactly when its first frames land.
        this.start_compositor_events();
        // Waits for a compositor, at boot or whenever the display server is switched on.
        this.start_front_door();
        tokio::spawn(this.home_hosts.clone().tell_each_window());
        this.start_ending_what_was_started_for_a_person();
        let live_instances = Arc::clone(&this.live_instances);
        tokio::spawn(async move { live_instances.keep_removing_copies_left_outside().await });

        // Start the runtime. The accept loops do not read this: each ends when
        // its listener closes or its handle is aborted, which shutdown does.
        this.runtime.start().await.map_err(io::Error::other)?;

        // â”€â”€ Auto-start peer listener if configured â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        //
        // The QUIC socket is optional — plenty of machines cannot bind one
        // anybody can reach. The relay reservations are not: they are the
        // inbound path for exactly those machines, and a contact's mailbox
        // is one of them, so they start either way.
        //
        // Each resident stands where their key reads, before the listener is
        // bound and before the sweep starts.
        this.stand_residents().await;
        if let Some(port) = this.runtime.config().peer_listen_port {
            this.runtime
                .start_peer_listener(port)
                .await
                .map_err(io::Error::other)?;
        } else {
            this.runtime.start_relay_reservations();
        }

        // ── The local-network door ─────────────────────────────────────────
        // Closed unless the person opened it: the keeper holds nothing until the
        // row says *10 minutes*, or this is the network *Always* is kept for:
        // the local network is a door opened on purpose, for ten minutes.
        handlers::device_config::restore_local_door(&this.runtime, &this.device_db).await?;
        this.runtime.spawn_local_door_keeper();

        // â”€â”€ Spawn background sync engine â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        // ── The contact mailboxes ───────────────────────────────────────────
        // Built before anything can be delivered, and rebuilt when a pairing
        // admits someone. Reachability turns the registry into reservations on
        // its next pass, so a mailbox opens about a second after its pairing.
        // A pass that could not read everything keeps the doors it would have
        // replaced and is tried again on a backoff until one can
        // (`mailbox::keep_rebuilt`).
        {
            let mut rebuild = mailbox::Mailboxes {
                runtime: Arc::clone(&this.runtime),
                users: this.users.clone(),
                record_stores: this.record_stores.clone(),
                db: Arc::clone(&this.db),
                kept: mailbox::Kept::default(),
            };
            let held = mailbox::Rebuild::rebuild(&mut rebuild).await;
            let changed = this.runtime.contacts_changed();
            tokio::spawn(mailbox::keep_rebuilt(changed, held, mailbox::RETRY, rebuild));
        }
        // Each person's reach note: re-signed when this device's relays change
        // and sent sealed to every contact, so a card follows a move. The note is
        // signed by its person, and it is what a contact reaches them by.
        // A pair one of a person's own devices handed, which the relay they stand
        // at admitted in place of the invite it refused, is sealed in that
        // invite's place before it is held.
        operator::seal_what_relays_admit(&this.runtime, this.users.clone());
        reach_keeper::spawn(
            Arc::clone(&this.runtime),
            this.users.clone(),
            this.record_stores.clone(),
        );
        // The outbox: a direct message a device of the recipient's has not yet
        // signed for is tried again until one does.
        outbox_keeper::spawn(
            Arc::clone(&this.runtime),
            this.users.clone(),
            this.record_stores.clone(),
        );
        // Custody's end: identities whose window has closed are locked, and
        // their stores rebuilt without a key, on a timer, so an unlock ends and
        // its end is reported.
        custody_window::spawn(
            Arc::clone(&this.runtime),
            this.users.clone(),
            this.user_dbs.clone(),
            this.record_stores.clone(),
            Arc::clone(&this.event_log_tasks),
            this.gates.clone(),
            this.stands.clone(),
            Arc::clone(&this.live_instances),
        );
        // The vault's doors: topped up and picked up on a timer.
        vault_doors::spawn(
            Arc::clone(&this.runtime),
            Arc::clone(&this.db),
            this.users.clone(),
            this.record_stores.clone(),
        );

        // -- Spawn background sync engine ----------------------------------------------------
        Arc::clone(&this.sync_engine).spawn_background();

        // â"€â"€ Spawn filesystem watch â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
        // Bound to a name, not `let _ =`. `let _ =` drops the handle immediately,
        // which stops the watcher before the first request — the binding is what
        // keeps the watch alive, and it lives until this function returns, which
        // is daemon shutdown.
        let fs_watcher = kotton_sync::engine::spawn_fs_watcher(
            this.runtime.base_dir().clone(),
            Arc::clone(&this.sync_engine),
            this.vfs_watch_tx.clone(),
        );
        // Whether that thread has registered its watch yet. `VfsWatch`'s first
        // frame is derived from it, so a subscriber learns the watch is live
        // instead of guessing from a silence.
        let fs_watch_state = fs_watcher.state();

        let server =
            ChannelAcceptor::<UserRequest, UserResponse>::listen(this.endpoint.clone(), ADMITS).await?;

        // â"€â"€ Spawn ksyncd sidecar if paired nodes exist â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
        {
            // The daemon's own user, not an arbitrary row from a machine-wide
            // table: under supervision exactly one user is loaded, and the
            // sidecar acts for that principal only.
            if let Some(user_id) = this.sidecar_user() {
                ensure_ksyncd(&this.agent_context(), &user_id).await;
            }
        }
        // The hosts kept here, by the record alone: nobody has to be unlocked for theirs to serve.
        this.home_hosts.start_kept().await;
        tokio::spawn(this.home_hosts.clone().keep_looking(home_host::LOOK_EVERY));
        // ── Spawn kquicd sidecar if quic-gateway.enabled = "true" ─────────────────────
        {
            let gw_enabled =
                kotton_device::config::db::get_key(this.device_db.as_ref(), "quic-gateway.enabled")
                    .await
                    .ok()
                    .flatten()
                    .map(|v| v == "true")
                    .unwrap_or(false);

            if gw_enabled {
                // The daemon's own user, not an arbitrary user_id out of the
                // machine-wide paired_nodes.
                let first_user = this.sidecar_user();

                if let Some(user_id) = first_user {
                    // kquicd is a carrier: its session is `Principal::Carrier`.
                    let token = sidecar_token::SidecarToken::new(
                        Arc::clone(&this.sessions),
                        Arc::clone(&this.ipc_sessions),
                        Some(sidecar_token::Listed::Carrier(Arc::clone(&this.principal_sessions))),
                        user_id,
                    );
                    let endpoint = this.endpoint.clone();
                    tokio::spawn(supervise_kquicd(
                        token,
                        endpoint,
                        Arc::clone(&this.device_db),
                        Arc::clone(&this.sidecar_states),
                    ));
                }
            }
        }
        // ── Spawn khttpd sidecar if web-shell.enabled = "true" ─────────────
        // A boot names no user, so this is the one loaded, or nobody (#432).
        {
            let ctx = this.agent_context();
            let _setting = ctx.web_shell_setting.lock().await;
            ensure_khttpd(&ctx, None).await;
        }

        // ── Spawn kinferd if inference.enabled = "true" ─────────────────────
        //
        // Off by default, on the `quic-gateway.enabled` pattern: a gateway earns
        // its process when the person turns it on, and so does this. Until `kotton model add` exists
        // there is nothing for the runtime to load, so the default costs a process
        // and buys nothing.
        //
        // **This gate is a placeholder for a better one**, and the better one is
        // named: once a model is a record in the person's store, "is a model
        // installed?" is the condition that should start the runtime, exactly as
        // "are there paired nodes?" starts `ksyncd`. Named here so the swap is a
        // step rather than a discovery.
        {
            // `ops::inference`, not a raw `get_key`: the key has one reader and
            // one writer and they are the same three lines, which is what
            // `set_inference`'s doc means by a named wrapper.
            let inference_enabled = kotton_device::config::ops::inference(this.device_db.as_ref())
                .await
                .unwrap_or(false);

            if inference_enabled {
                if let Some(kinferd_bin) = sidecar_bin("kinferd", &this.sidecar_states) {
                    tokio::spawn(supervise_kinferd(
                        kinferd_bin,
                        Arc::clone(&this.sidecar_states),
                        Arc::clone(&this.infer_proxy),
                    ));
                }
            } else {
                // A row that says "off" rather than no row at all. `kotton
                // sidecars` lists what it finds in this map, so a sidecar that
                // is switched off and a sidecar that does not exist read
                // identically without this — and "off" is the state a person
                // most needs to be told about, because it is the one they can
                // change.
                this.sidecar_states.write().unwrap().insert(
                    "kinferd".to_string(),
                    SidecarState {
                        enabled: false,
                        running: false,
                        pid: None,
                        port: None,
                        restart_count: 0,
                        started_at: None,
                        failed: None,
                        acts_for: None,
                    },
                );
            }
        }

        // ── Spawn kuid compositor sidecar ───────────────────────────────────────────
        // Nothing about a person is read to decide it: a machine nobody has used yet is
        // welcomed on its window, and kuid needs no session, since it is authorised by the
        // descriptor it is handed.
        ensure_kuid_running(
            this.device_db.as_ref(),
            this.window.clone(),
            this.runtime.config().principal.is_some(),
            &this.sidecar_states,
            &this.surface_proxy,
            &this.quit,
            true,
        )
        .await;
        println!("System daemon listening on {:?}", this.endpoint);

        // The socket's context answers a carrier's links, at the peer listener's
        // door: an admitted link is served by the handler of the device's standing,
        // given above.
        let ctx = this.agent_context();
        // Still bound separately: these are used by the connection closure
        // itself rather than by request handling.
        let sessions = Arc::clone(&this.sessions);
        let sidecar_states = Arc::clone(&this.sidecar_states);
        let pending_confirms = Arc::clone(&this.pending_confirms);
        let browser_desks = Arc::clone(&this.browser_desks);
        let vfs_watch_tx = this.vfs_watch_tx.clone();
        // Bound out here for the same reason as the rest: the connection
        // closure hands it to `ensure_kuid_running`, which needs somewhere to
        // attach the surface channel when it starts kuid.
        let surface_proxy_for_kuid = Arc::clone(&this.surface_proxy);
        let window_for_kuid = this.window.clone();
        // **The one way out of serving that is not a failure.**
        //
        // Closing Kotton's window stops the daemon.
        // The accept loop below runs until the listener fails; quitting is the
        // other end of the same `serve`, so it is raced here rather than given
        // a path of its own. Whichever finishes, [`Self::run`] performs the
        // teardown, which is what *the same shutdown, not a second one* has to
        // mean in code.
        //
        // Cancelling the accept future drops whatever connections it was
        // driving, and that is right for this gesture: the person said they are
        // done, and a quit that waited for every open stream to close would
        // wait on a guest's convenience.
        // Subscribed before the accept future is built, so a quit that arrives
        // during startup is not missed: `wait_for` reads the current value
        // first, and the value is the whole state — a `Notify` would have to
        // store a permit for the same case.
        let mut quitting = this.quit.subscribe();
        // A second handle, for the supervision a late `AppInstall` may start.
        let quit_for_kuid = Arc::clone(&this.quit);
        let accepting =
            server.accept_with_session_streaming(move |request, caller, conn_session| {
                let ctx = ctx.clone();
                let surface_proxy_for_kuid = Arc::clone(&surface_proxy_for_kuid);
                let quit_for_kuid = Arc::clone(&quit_for_kuid);
                let window_for_kuid = window_for_kuid.clone();
                let sessions = Arc::clone(&sessions);
                let sidecar_states = Arc::clone(&sidecar_states);
                let pending_confirms = Arc::clone(&pending_confirms);
                let browser_desks = Arc::clone(&browser_desks);
                let vfs_watch_tx = vfs_watch_tx.clone();
                let fs_watch_state = fs_watch_state.clone();
                async move {
                    // A verb its client reads as a stream is answered as one,
                    // refusal included: `streamed::answer`'s type is the stream,
                    // so no answer to it can be one frame left open (#120).
                    if let Some(stream) = streamed::answer(
                        &ctx,
                        &request,
                        &conn_session,
                        streamed::VfsWatchSource {
                            changes: &vfs_watch_tx,
                            watcher: &fs_watch_state,
                        },
                    )
                    .await
                    {
                        return stream.map(HandlerOutput::Stream);
                    }
                    // The same gate for a verb answered in one frame, before
                    // anything below runs; `handle_request` reads it again.
                    if let dispatch::Entry::Refused(refusal) =
                        dispatch::stream_entry(&sessions, &conn_session, &request)
                    {
                        return Ok(HandlerOutput::Single(*refusal));
                    }
                    // A link's bytes, from the carrier session that opened it.
                    if let UserRequest::GatewayBytes { link, bytes } = request {
                        let carrier = conn_session.lock().unwrap().as_ref().map(|s| s.token.clone());
                        let resp = match carrier {
                            Some(carrier) => carrier_link::hand_in(&ctx.carrier_links, &carrier, &link, bytes).await,
                            None => UserResponse::GatewayEnded,
                        };
                        return Ok(HandlerOutput::Single(resp));
                    }
                    // One relayed frame of a browser's sealed channel.
                    if let UserRequest::BrowserFrame { bytes, channel, user_id } = request {
                        let resp = browser_channel::handle_frame(
                            &ctx,
                            caller,
                            &conn_session,
                            &pending_confirms,
                            &browser_desks,
                            user_id,
                            channel,
                            bytes,
                        )
                        .await;
                        return Ok(HandlerOutput::Single(resp));
                    }
                    // Where there is a window to start, kuid is running before any app install
                    // or launch, also when it was put there, or switched on, after the daemon
                    // booted.
                    if matches!(
                        request,
                        UserRequest::AppInstall { .. } | UserRequest::AppLaunch { .. }
                    ) {
                        ensure_kuid_running(
                            ctx.device_db.as_ref(),
                            window_for_kuid.clone(),
                            ctx.runtime.config().principal.is_some(),
                            &sidecar_states,
                            &surface_proxy_for_kuid,
                            &quit_for_kuid,
                            false,
                        )
                        .await;
                    }
                    let resp =
                        match dispatch::handle_request(&ctx, request, caller, conn_session).await {
                            Ok(r) => r,
                            Err(e) => UserResponse::Error {
                                message: e.to_string(),
                            },
                        };
                    Ok(HandlerOutput::Single(resp))
                }
            });
        tokio::select! {
            outcome = accepting => outcome,
            _ = quitting.wait_for(|asked| *asked) => {
                tracing::info!("{}", kotton_common::DAEMON_QUIT_LINE);
                Ok(())
            }
        }
    }

    /// **Stop serving, and let `run` close what this daemon holds.**
    ///
    /// The person closed Kotton's window. `kuid` reported that up the surface
    /// channel it already holds, or left with status 0, and this is kuserd deciding
    /// what the gesture costs.
    ///
    /// Returns immediately — the teardown happens where every other teardown
    /// happens. Nothing here ends the process either: `serve` returns to `run`,
    /// `run` returns to `main`, and `main` returning is the exit status the
    /// recipe reads.
    pub fn quit(&self) {
        // Idempotent by construction: the flag is a value, so a second quit
        // says the same thing as the first. A send fails only when nothing is
        // subscribed, which means `serve` never started — there is then nothing
        // to stop, and the daemon is already on its way out.
        let _ = self.quit.send(true);
    }

    // â”€â”€ Peer-listener helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    /// The request-handling context: every shared handle a verb may need, bound
    /// once. Built for the IPC loop and for the peer path alike, so a verb that
    /// arrives over a relayed circuit is dispatched with the same state.
    fn agent_context(&self) -> AgentContext {
        let this = self;
        AgentContext {
            sync_resources: Arc::clone(&this.sync_resources),
            runtime: Arc::clone(&this.runtime),
            endpoint: this.endpoint.clone(),
            users: this.users.clone(),
            record_stores: this.record_stores.clone(),
            db: Arc::clone(&this.db),
            device_db: Arc::clone(&this.device_db),
            user_dbs: Arc::clone(&this.user_dbs),
            event_log_tasks: Arc::clone(&this.event_log_tasks),
            gates: this.gates.clone(),
            base: this.base.clone(),
            started_at: this.started_at,
            sessions: Arc::clone(&this.sessions),
            gateway_tokens: Arc::clone(&this.gateway_tokens),
            principal_sessions: Arc::clone(&this.principal_sessions),
            stands: this.stands.clone(),
            sync_engine: Arc::clone(&this.sync_engine),
            live_instances: Arc::clone(&this.live_instances),
            revoked_sessions: Arc::clone(&this.revoked_sessions),
            sidecar_states: Arc::clone(&this.sidecar_states),
            ipc_sessions: Arc::clone(&this.ipc_sessions),
            connected_peers: Arc::clone(&this.connected_peers),
            surface_proxy: Arc::clone(&this.surface_proxy),
            window_registry: Arc::clone(&this.window_registry),
            file_reassembly: Arc::clone(&this.file_reassembly),
            runner: this.runner.clone(),
            shipped_apps: this.shipped_apps.clone(),
            home_hosts: this.home_hosts.clone(),
            holding: this.holding.clone(),
            sync_helper: Arc::clone(&this.sync_helper),
            pending_confirms: Arc::clone(&this.pending_confirms),
            browser_desks: Arc::clone(&this.browser_desks),
            browser_channels: Arc::clone(&this.browser_channels),
            carrier_links: Arc::clone(&this.carrier_links),
            web_shell_setting: this.web_shell_setting.clone(),
        }
    }

    /// The environment `kuserd` would hand `khttpd` at spawn, read from the
    /// device configuration exactly as `supervise_khttpd` reads it.
    ///
    /// For integration tests that start the real `khttpd` binary themselves and
    /// want to prove the stored configuration reaches its socket — the same
    /// hand-over, not a test-only shortcut.
    pub async fn khttpd_spawn_env(&self) -> io::Result<Vec<(&'static str, String)>> {
        Ok(
            kotton_device::config::ops::web_shell(self.device_db.as_ref())
                .await?
                .spawn_env(),
        )
    }

    /// Mint a token for `user_id` as `khttpd`'s spawn does.
    ///
    /// It authenticates as `Principal::Gateway`, which is answered the verbs on
    /// a gateway's list (`dispatch::GATEWAY_VERBS`) and refused every other. For
    /// integration tests that exercise the browser gateway's credential without
    /// running `khttpd`.
    pub fn mint_gateway_bootstrap_token(&self, user_id: &str) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        // Process-scoped for the same reason a real sidecar's token is: this
        // stands in for one.
        sessions::insert_process_scoped(&self.sessions, token.clone(), user_id.to_string());
        self.gateway_tokens.write().unwrap().insert(token.clone());
        token
    }

    /// Mint a token for `user_id` as `kquicd`'s spawn does.
    ///
    /// It authenticates as `Principal::Carrier`, which is answered the verbs on
    /// a carrier's list (`dispatch::CARRIER_VERBS`): `Authenticate`,
    /// `CallerInfo`, `GatewayOpen` and `GatewayBytes`, and refused every other. For integration tests that carry a peer's link as the
    /// QUIC gateway does, or run `kquicd` against this daemon.
    pub fn mint_carrier_token(&self, user_id: &str) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        sessions::insert_process_scoped(&self.sessions, token.clone(), user_id.to_string());
        self.principal_sessions
            .write()
            .unwrap()
            .insert(token.clone(), kotton_wire::ipc::Principal::Carrier);
        token
    }

    /// How many live sessions a browser admission minted for `user_id` — a
    /// count, for the suite to see a revoke end the session itself and not only
    /// the channel carrying it. Reads the two maps the channel's calls resolve
    /// through; changes nothing, and hands out no token.
    pub fn live_browser_sessions(&self, user_id: &str) -> usize {
        let principals = self.principal_sessions.read().unwrap();
        principals
            .iter()
            .filter(|(_, p)| matches!(p, kotton_wire::ipc::Principal::Browser { .. }))
            .filter(|(t, _)| sessions::live_user(&self.sessions, t).as_deref() == Some(user_id))
            .count()
    }

    /// Insert a paired-node record directly into the daemon's database.
    ///
    /// Bypasses the full pair handshake.  Intended for integration tests that
    /// need to pre-configure pairing relationships between two in-process
    /// daemon instances.
    ///
    /// **It takes a key and no DID**, and writes through the store's one writer
    /// ([`kotton_peer::daemon::db::insert_paired_node`]), which names the row
    /// (kottonllc/kotton#597, 27A): it stores nothing the writer would not.
    pub async fn insert_paired_node(
        &self,
        user_id: &str,
        key: VerifyingKey,
        addr: std::net::SocketAddr,
    ) -> io::Result<()> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let id = uuid::Uuid::new_v4().to_string();
        let addresses_json = serde_json::to_string(&[addr]).map_err(io::Error::other)?;
        kotton_peer::daemon::db::insert_paired_node(&self.db, &id, user_id, &key, &addresses_json, now, None).await?;
        // The person's live set, where they stand, so the peer can connect
        // immediately; where they do not, the row seeds it when they next stand.
        if let Some(set) = self.runtime.set_for(user_id) {
            set.write().unwrap().insert(key);
        }
        // A new node may be a vault that should hold this user's doors;
        // the same wake the contact registry listens for.
        self.runtime.contacts_changed().notify_one();
        Ok(())
    }

    /// Every drive this device records for `user_id`
    /// ([`kotton_peer::daemon::drives::all`]): each vault's own row and each
    /// drive made there, `personal` among them. For a caller that holds the daemon — an
    /// integration test that asks what enrolment, recovery, or following a
    /// vault's listing recorded.
    pub async fn drives(&self, user_id: &str) -> io::Result<Vec<kotton_peer::daemon::drives::Drive>> {
        kotton_peer::daemon::drives::all(&self.db, user_id).await
    }

    /// Whether this device holds, here, the content of the file at `path` in
    /// `user_id`'s tree — kept whole by its pins, or fetched since it was
    /// opened (`kotton_store::runtime::user::UserStore::kept_here`). For a
    /// caller that holds the daemon — an integration test that asks what a
    /// pass kept (kotton #55).
    pub async fn kept_here(&self, user_id: &str, path: &str) -> io::Result<bool> {
        let Some(store) = self.users.get(user_id) else {
            return Err(io::Error::other(format!("'{user_id}' is not resident")));
        };
        store.kept_here(kotton_common::LOCAL_MOUNT, path).await.map_err(|e| io::Error::other(format!("{e:#}")))
    }

    /// The user ids this daemon holds an agent-database slot for
    /// (`user_db::UserDbMap`), sorted. For a caller that holds the daemon — an
    /// integration test asking whether a peer's request added one (kotton
    /// #262). Reads the map; opens nothing.
    pub fn agent_db_slots(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.user_dbs.read().unwrap().keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Start the QUIC peer listener on `port` ([`DeviceRuntime::start_peer_listener`]).
    ///
    /// It answers under the standings the table holds: the people who stand
    /// here (`standing::stands`), each served by their own handler. It stands
    /// nobody itself; with nobody standing it is bound and answers no one.
    pub async fn start_peer_listener_background(self: &Arc<Self>, port: u16) -> anyhow::Result<()> {
        self.runtime.start_peer_listener(port).await
    }

    /// The handler `user_id`'s standing is given (`standing::handler_for`), built again, for a
    /// case that serves a request at it directly. `None` where they do not stand.
    #[cfg(test)]
    pub(crate) fn peer_handler_for(&self, user_id: &str) -> Option<kotton_peer::PeerHandler> {
        standing::handler_for(self.standing_context.get()?, user_id)
    }

    /// Have each resident person whose device key reads stand under it, served by a handler of
    /// their own (`standing::stands`): what a start does before its listener is bound and its
    /// sweep starts. At start custody holds nothing in memory, so nobody with a sealed copy
    /// stands until their unlock; a person with none here (a device that joined) stands from
    /// now. The machine's key stands for nobody: this node holds people, and no node's standing.
    async fn stand_residents(&self) {
        for (user_id, _) in self.users.all() {
            self.stands.stands(&user_id).await;
        }
    }

    /// Bind [`Self::stands`] and the keeper of the hosts here to this daemon's context, held for
    /// the daemon's life.
    fn bind_stands(&self) {
        let ctx = Arc::new(self.agent_context());
        self.stands.bind(&ctx);
        self.home_hosts.bind(&ctx);
        let _ = self.standing_context.set(ctx);
    }
}

// â”€â”€ Peer request handler â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

/// What a peer's request is served with on its own standing (kotton #222, #242).
///
/// Every field is something a peer verb uses, and nothing else is here. None is
/// the machine (`DeviceRuntime`): each is a handle with private fields and the
/// methods its verbs ask ([`peer_reach`], [`file_host::PeerStoreHost`]).
///
/// Three things hold three different claims, and they are not the same
/// strength. **The field types** hold that no record store, sync host, sync
/// engine or `DeviceRuntime` is here. **Module privacy** holds that this
/// function's module cannot read a handle's fields. **Method discipline** —
/// what the methods in `peer_reach.rs` and `file_host.rs` choose to do with
/// those fields — holds the rest: `stores` holds the whole secrets store,
/// `Arc<dyn SecretsStore>`, and that it reads only its labels is true of its
/// methods, not of its type (kotton #256).
/// `guests` holds a read-only view of the agent databases the daemon already
/// opened and nothing one opens from, so it cannot open, create or migrate a
/// database, nor add a slot to the map, on a peer's request — held by its
/// field types (kotton #262). The secrets store and
/// a base directory, the inputs a record store opens from
/// (`kotton_record::open`), still sit together in one handle: `stores` holds
/// the secrets store beside the resident stores, and a resident store answers its
/// base directory (`UserStore::base_dir`). That `stores` opens no record store
/// is its methods' discipline (kotton #256).
///
/// - `person` — the one person this context serves, whose standing the handler is
///   given to: every handle below reads that person's set, admission, chain and
///   standing, and a request naming another is refused first.
/// - `standing` — who the peer is to a person: the paired-node rows, the live
///   allowlist, and the identity chains a proof-admitted peer is replayed
///   against (`Chains`: the base directory's chains and the admission table,
///   no secrets store).
/// - `guests` — the guest session a stranger's key may hold, found in the
///   person's own database when the daemon already has it open, and the
///   sessions revoked since they were read.
/// - `stores` — the resident object stores, which the file verbs at a path and
///   the sealed-replication verbs read and write, a mount's key domain, and
///   the event bus; each store fetches a pack it does not keep through the
///   `PackSource` the registry lent it.
/// - `relay` — where this node reserves, and what it presents there.
/// - `introducer` — the device's lent handle that opens an introduced
///   listener for the standing this handler serves, the node's
///   (`kotton_device::Introducer`).
/// - `recovery` — a person's public chain and phrase-sealed copy.
/// - `db` — the paired-node rows a posture is read from.
/// - `sync_wake` — the two wakes: it starts a pass sooner, and reaches nothing
///   a pass reaches.
/// - `sealed_reassembly` — the state a chunked sealed write keeps between
///   requests.
///
/// **What is not here, by type:** the machine; the record stores, the sync
/// host that opens them, the sync engine, the sessions and every other field
/// of [`AgentContext`]; and, in `guests`, anything an agent database opens
/// from (kotton #262). The secrets store is still whole inside `stores`, and `stores`
/// reaches a base directory through the resident stores (kotton #256). In no
/// build does a field here answer a signing round on the person's key.
pub(super) struct PeerContext {
    /// The person whose standing this handler serves: a request that names another is
    /// refused before anything of theirs is read ([`serve_peer_request`]).
    person: UserId,
    standing: peer_reach::Standing,
    guests: peer_reach::GuestSessions,
    stores: file_host::PeerStoreHost,
    relay: peer_reach::NodeRelay,
    introducer: kotton_device::Introducer,
    recovery: peer_reach::Recovery,
    db: Arc<SqlitePool>,
    sync_wake: kotton_sync::engine::SyncWake,
    sealed_reassembly: kotton_device::users::files::SealedReassembly,
}

/// Serve one peer request: decide who it is for and what the key is to that
/// person ([`peer_ask`]), then hand it to the one path that answers it.
///
/// Two paths, by what the person's row says the key is, and two contexts:
/// a gateway's request goes to [`handle_gateway_request`] with the agent, and
/// every other to [`handle_peer_request`] with [`PeerContext`] alone, once
/// [`may_ask`] has held a paired key to the verbs its kind allows. The
/// agent is passed through here and nowhere below the person's path.
///
/// A peer admitted on a recovery claim names no key (#511), so it is neither
/// path's: it is answered by [`serve_claim_request`], from its standing alone.
async fn serve_peer_request(
    peer: &PeerContext,
    gateway: &AgentContext,
    from: &Peer,
    request: PeerRequest,
) -> UserResponse {
    use kotton_crypto::did::DidKeyMethod;
    use kotton_wire::did::Did;
    // A claim is served by what it claims, so the name its request carries is not read.
    let peer_did = match from {
        Peer::Key(did) => did.as_str(),
        Peer::Claim { .. } => return serve_claim_request(peer, from, request).await,
    };
    // A handler serves one person's standing: a request that names anyone else is refused
    // here, before any row, chain or store of theirs is read, in the words a key with no row
    // is answered. A request that names no one is refused below, by the parse that finds so.
    if named(&request).is_ok_and(|named| named != peer.person) {
        return UserResponse::Error { message: "peer not authorized for this user".to_string() };
    }
    let peer_pubkey_bytes: Option<[u8; 32]> = Did::parse(peer_did)
        .ok()
        .and_then(|d| DidKeyMethod::to_public_key(&d).ok())
        .map(|vk| *vk.as_bytes());

    // A gateway device is paired so the relay carries it and the handshake
    // admits it; its *posture* is what keeps pairing from being reach. It
    // speaks one verb of a person's, for the person whose row pairs it as
    // their gateway, and the frames it carries are dispatched as that
    // person's browser — so this is decided, for the person the request
    // names, before the person's path can treat it as a device.
    match peer_ask(&peer.db, peer_pubkey_bytes.as_ref(), &request).await {
        Ok(PeerAsk::Person(user_id)) => {
            handle_peer_request(peer, peer_did, peer_pubkey_bytes, user_id, request).await
        }
        Ok(PeerAsk::Gateway(gateway_user)) => {
            handle_gateway_request(gateway, peer_did, gateway_user.as_str(), request).await
        }
        Err(message) => UserResponse::Error { message },
    }
}

/// A request from a peer admitted on a recovery claim, which the connection
/// carries and which names no key: the recovery fetch of the identity it
/// claimed, where that is the person this door serves, and nothing else. The
/// name in the request is not read. No line here names the identity or a key.
async fn serve_claim_request(peer: &PeerContext, from: &Peer, request: PeerRequest) -> UserResponse {
    let aid = match peer.standing.of(from, &peer.person).await {
        Ok(kotton_device::users::admission::PeerStanding::Claim { aid }) => aid,
        Ok(_) => return claim_refusal(),
        Err(e) => {
            return UserResponse::Error {
                message: format!("authorization check failed: {e}"),
            }
        }
    };
    if !claim_reaches(&peer.standing, &aid, &peer.person, &request) {
        return claim_refusal();
    }
    peer.recovery.fetch(&peer.person)
}

/// Whether a peer admitted on a claim for `aid` may say `request` at the door of
/// `user_id`: the recovery fetch, where `user_id` is exactly the identity it claimed.
fn claim_reaches(standing: &peer_reach::Standing, aid: &str, user_id: &UserId, request: &PeerRequest) -> bool {
    matches!(request, PeerRequest::RecoveryFetch { .. }) && standing.aid_of(user_id).as_deref() == Some(aid)
}

/// What a guest holding a session may ask, before its grant is read: the four
/// file verbs, each with the path and the kind of capability its grant must
/// cover. `None` for every other verb, which needs a key the person's rows pair.
fn guest_reaches(request: &PeerRequest) -> Option<(&str, kotton_schemas::CapabilityKind)> {
    use kotton_schemas::CapabilityKind;
    match request {
        PeerRequest::ReadFile { path, .. } | PeerRequest::ListFiles { prefix: path, .. } => {
            Some((path.as_str(), CapabilityKind::Read))
        }
        PeerRequest::WriteFile { path, .. } | PeerRequest::DeleteFile { path, .. } => {
            Some((path.as_str(), CapabilityKind::Write))
        }
        _ => None,
    }
}

/// What a peer admitted on a claim reads for anything but its fetch.
fn claim_refusal() -> UserResponse {
    UserResponse::Error {
        message: kotton_wire::ipc::CLAIM_REFUSAL.to_string(),
    }
}

/// A request from a key that `gateway_user`'s row pairs as their gateway.
///
/// **This path's reach is the person's own, through their browser, and it is
/// the whole agent.** A gateway speaks one verb, `BrowserFrame`, and may ask
/// `NodeRelay` — where this node reserves, nothing of the person's. A frame is
/// ciphertext the gateway cannot open: the pairing ceremony runs over the
/// first frames (a browser this node has never seen waits for the person at
/// their desk), and once it establishes, each frame carries one of the
/// person's own door verbs — `RecordInsert` and `RecordQuery` among them —
/// which `browser_channel` dispatches through the local door's
/// `dispatch::handle_request` under the browser's session minted at that
/// admission, at `Paired` origin, against the same guard every caller faces.
/// So the agent, record stores included, is reachable from here: not by the
/// gateway on its own standing, which asks nothing but frames, but by the
/// person's browser, which is the person. Narrowing what a browser's session
/// may reach is that session's scope, not this path's type, and is not done
/// here (kotton #222 stays open for it).
async fn handle_gateway_request(
    agent: &AgentContext,
    peer_did: &str,
    gateway_user: &str,
    request: PeerRequest,
) -> UserResponse {
    match request {
        PeerRequest::BrowserFrame { bytes, channel, .. } => {
            browser_channel::handle_gateway_frame(agent, peer_did, gateway_user, channel, bytes).await
        }
        PeerRequest::NodeRelay { .. } => UserResponse::NodeRelayResult {
            relay_url: Some(agent.runtime.reachability().nat().relay_url).filter(|u| !u.is_empty()),
            relay_key: agent.runtime.reachability().nat().relay_key,
            // A gateway is not one of the person's devices, and is
            // handed no relay's key.
            admission: None,
            opens_held: false,
        },
        other => UserResponse::Error {
            message: format!(
                "a gateway speaks one verb, BrowserFrame, and may ask NodeRelay; {} is refused",
                other.variant_name()
            ),
        },
    }
}

/// Who a peer's request is for, and what the peer is to that person — read
/// from **that person's** row for the key the handshake proved
/// ([`peer_ask`]).
#[derive(Debug, PartialEq, Eq)]
enum PeerAsk {
    /// The person's row pairs the key as their gateway (`Posture::Gateway`):
    /// for them it speaks a gateway's one verb, `BrowserFrame`, and may ask
    /// `NodeRelay`, and the frames it carries are their browser's.
    Gateway(UserId),
    /// One of the person's own devices, or a key no row of theirs pairs (a
    /// guest, a stranger), which `peer_standing` classifies next. A key any
    /// other row of theirs pairs, a blind storage's among them, is refused
    /// before this ([`may_ask`]).
    Person(UserId),
}

/// The person a peer's request names, and whether the key that sent it is
/// that person's gateway: the peer path's one decision about a gateway, made
/// for a person and never across persons.
///
/// The handshake proves a key and nothing else, and rows are each person's
/// (`kotton_peer::daemon::db`), so one key may be one person's gateway and
/// another's device, or two people's gateway. Every verb a peer may ask names
/// its person — `BrowserFrame` too, in its `user_id` — and that person's
/// posture for the key decides what the key is *to them*
/// (`paired_posture_for_user`). The name selects among the reach the key's own
/// rows grant and adds none: a frame naming a person who does not pair the
/// key as their gateway is refused, and another verb naming a person whose
/// row says gateway is held to the gateway's verbs.
///
/// A `BrowserFrame` naming no one is refused, never resolved to the one person
/// who pairs the key as a gateway: that fallback is the person-less read
/// kotton #119 removes, narrowed to the unambiguous case. So a relayed gateway
/// that does not yet send `user_id` is refused on every frame, naming the
/// field, until it does (kotton-ahead#339); the local path never comes here.
///
/// `Err` is the refusal to send back.
async fn peer_ask(
    db: &Arc<SqlitePool>,
    pk: Option<&[u8; 32]>,
    request: &PeerRequest,
) -> Result<PeerAsk, String> {
    let user_id = named(request)?;
    // One read of the person's rows for this key answers every question. A row
    // of theirs paired as a kind of device this build does not have is answered
    // nothing, before anything else of theirs is read; the key is told so in a
    // sentence that names no row, and `device list` names the row.
    let kind = match pk {
        Some(pk) => {
            let postures = kotton_peer::daemon::db::paired_postures_for_user(db, pk, user_id.as_str())
                .await
                .map_err(|e| format!("authorization check failed: {e}"))?;
            if kotton_peer::daemon::db::kind_not_known_among(postures.iter().map(Option::as_deref)) {
                return Err(kotton_wire::note::kind_not_known_to_its_key(PEER_REFUSAL_REVOKE));
            }
            kotton_peer::daemon::db::narrowest(postures.iter().map(Option::as_deref)).map(RowKind::of)
        }
        None => None,
    };
    // A key the person's rows pair is answered only the verbs its kind allows
    // ([`may_ask`]), and refused here, before anything else of theirs is read.
    // A key with no row of theirs is not decided here: its standing is (a
    // guest's session, a recovery claim, or none), on the person's path.
    if let Some(kind) = kind {
        if !may_ask(kind, request) {
            return Err(refused(kind, request, &user_id));
        }
        if kind == RowKind::Is(kotton_schemas::membership::Posture::Gateway) {
            return Ok(PeerAsk::Gateway(user_id));
        }
    }
    if matches!(request, PeerRequest::BrowserFrame { .. }) {
        return Err(format!(
            "BrowserFrame over a peer connection is the verb of a gateway '{user_id}' pairs, \
             and '{user_id}' does not pair this key as one"
        ));
    }
    Ok(PeerAsk::Person(user_id))
}

/// What a person's rows say a key is, by the narrowest of them
/// (`kotton_peer::daemon::db::narrowest`): the kind [`may_ask`] decides by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowKind {
    /// A row that names no kind: one of the person's own devices, as it is
    /// everywhere in the tree.
    Unstated,
    /// A row that names a kind this build has.
    Is(kotton_schemas::membership::Posture),
    /// A row that names a kind this build does not have.
    NotKnown,
}

impl RowKind {
    fn of(posture: Option<&str>) -> Self {
        match posture {
            None => Self::Unstated,
            Some(text) => kotton_schemas::membership::Posture::parse(text).map_or(Self::NotKnown, Self::Is),
        }
    }
}

/// Whether a key whose narrowest row for the person says `kind` may ask
/// `request` of them. Each is answered only the verbs its tier allows (the
/// processes design, `design/processes.md`):
///
/// | the key's row says | it may ask |
/// |---|---|
/// | `full`, or no kind: one of the person's own devices | every verb of the person's path |
/// | `blind-storage` | nothing: a blind storage is handed no key of the person's, and a vault does not dial a device |
/// | `gateway` | `BrowserFrame`, and `NodeRelay`, which hands it no key ([`handle_gateway_request`]) |
/// | a kind this build does not have | nothing |
///
/// A guest and a recovery claim hold no row for the person, so they are not
/// decided here: a guest is answered the four file verbs within its grant
/// ([`guest_reaches`]), and a claim the recovery fetch of its own identity
/// ([`claim_reaches`]), by their standing on the person's path.
///
/// Every match here and in the two it asks is exhaustive, with no catch-all:
/// a verb or a kind without a row does not compile.
fn may_ask(kind: RowKind, request: &PeerRequest) -> bool {
    match request {
        PeerRequest::ReadFile { .. }
        | PeerRequest::WriteFile { .. }
        | PeerRequest::ListFiles { .. }
        | PeerRequest::DeleteFile { .. }
        | PeerRequest::ReadSealed { .. }
        | PeerRequest::ListSealed { .. }
        | PeerRequest::WriteSealed { .. }
        | PeerRequest::SyncAvailable { .. }
        | PeerRequest::RecordSyncAvailable { .. }
        | PeerRequest::RecoveryFetch { .. }
        | PeerRequest::RecoveryStore { .. }
        | PeerRequest::Introduce { .. } => is_own_device(kind),
        PeerRequest::NodeRelay { .. } => is_own_device(kind) || is_gateway(kind),
        PeerRequest::BrowserFrame { .. } => is_gateway(kind),
    }
}

/// Whether `kind` is one of the person's own devices: a row that says `full`,
/// or one that names no kind.
fn is_own_device(kind: RowKind) -> bool {
    use kotton_schemas::membership::Posture;
    match kind {
        RowKind::Unstated | RowKind::Is(Posture::Full) => true,
        RowKind::Is(Posture::BlindStorage) | RowKind::Is(Posture::Gateway) | RowKind::NotKnown => false,
    }
}

/// Whether `kind` is the person's gateway.
fn is_gateway(kind: RowKind) -> bool {
    use kotton_schemas::membership::Posture;
    match kind {
        RowKind::Is(Posture::Gateway) => true,
        RowKind::Unstated | RowKind::Is(Posture::Full) | RowKind::Is(Posture::BlindStorage) | RowKind::NotKnown => {
            false
        }
    }
}

/// The sentence a key whose row says `kind` is refused `request` in, where
/// [`may_ask`] says no.
fn refused(kind: RowKind, request: &PeerRequest, user_id: &UserId) -> String {
    use kotton_schemas::membership::Posture;
    match kind {
        // An own device is refused one verb, a gateway's frame.
        RowKind::Unstated | RowKind::Is(Posture::Full) => format!(
            "BrowserFrame over a peer connection is the verb of a gateway '{user_id}' pairs, \
             and '{user_id}' does not pair this key as one"
        ),
        RowKind::Is(Posture::BlindStorage) => format!(
            "a blind storage is answered nothing by a device; {} is refused",
            request.variant_name()
        ),
        RowKind::Is(Posture::Gateway) => format!(
            "a gateway speaks one verb, BrowserFrame, and may ask NodeRelay; {} is refused",
            request.variant_name()
        ),
        RowKind::NotKnown => kotton_wire::note::kind_not_known_to_its_key(PEER_REFUSAL_REVOKE),
    }
}

/// The verb a peer's refusal names for removing the row it was refused under,
/// run on the device that paired it: the one `device list` names in that row's
/// note.
const PEER_REFUSAL_REVOKE: &str = "device revoke";

/// The person a peer's request names, parsed once: everything below — a row, a chain, a
/// database, a keychain label, a path — is reached with a `UserId`, never the wire's string.
/// `Err` is the refusal to send back.
fn named(request: &PeerRequest) -> Result<UserId, String> {
    let user_id = match request {
        PeerRequest::ReadFile { user_id, .. }
        | PeerRequest::WriteFile { user_id, .. }
        | PeerRequest::ListFiles { user_id, .. }
        | PeerRequest::DeleteFile { user_id, .. }
        | PeerRequest::SyncAvailable { user_id, .. }
        | PeerRequest::RecordSyncAvailable { user_id, .. }
        | PeerRequest::ReadSealed { user_id, .. }
        | PeerRequest::ListSealed { user_id, .. }
        | PeerRequest::WriteSealed { user_id, .. }
        | PeerRequest::RecoveryFetch { user_id }
        | PeerRequest::RecoveryStore { user_id, .. }
        | PeerRequest::NodeRelay { user_id }
        | PeerRequest::Introduce { user_id, .. }
        | PeerRequest::BrowserFrame { user_id: Some(user_id), .. } => user_id.as_str(),
        PeerRequest::BrowserFrame { user_id: None, .. } => {
            return Err("a gateway's BrowserFrame over a peer connection names the person it is for \
                        (`user_id`); this one names no one"
                .to_string())
        }
    };
    UserId::parse(user_id).map_err(|e| format!("the request names {user_id:?}, which is not a user id: {e}"))
}

/// Whether the peer asking `NodeRelay` for `user_id` is one of that person's
/// own devices that holds their keys (`Posture::Full`, or a row from before
/// postures), and so is handed what this node presents at its relay. Read
/// from **this person's** row for the key, not any person's: rows are each
/// person's (`kotton_peer::daemon::db`), and another person's row for the same
/// key says nothing of what it is to this one. Unreadable reads as no.
async fn asks_as_own_device(db: &Arc<SqlitePool>, pk: &[u8; 32], user_id: &str) -> bool {
    offers_learned(db, pk, user_id).await.unwrap_or(false)
}

/// Whether `user_id`'s rows say `pk` is one of their own devices that holds
/// their keys, by the narrowest of those rows: one answer for a key, read by
/// both ends. The listening end hands such a key what it presents at its relay
/// ([`asks_as_own_device`]); the dialling end learns an `offer` only from such
/// a key ([`MachineRows`]).
async fn offers_learned(db: &Arc<SqlitePool>, pk: &[u8; 32], user_id: &str) -> io::Result<bool> {
    let answer = kotton_peer::daemon::db::paired_posture_for_user(db, pk, user_id).await?;
    Ok(kotton_peer::relay_keys::offers_from(answer.as_ref().map(Option::as_deref)))
}

/// The machine's runtime, as every [`DeviceDaemon`] builds it: handed what a
/// key is to a person, asked of this daemon's rows ([`MachineRows`]), so every
/// dialler it hands out asks it before it learns an `offer`. The daemon's
/// constructors build their runtime here and nowhere else; a runtime built
/// without the question learns no `offer` from any key.
///
/// Its custody is over the device's store under `base` ([`DeviceRuntime::new_asking`]).
async fn machine_runtime(
    base: PathBuf,
    config: RuntimeConfig,
    db: &Arc<SqlitePool>,
) -> io::Result<DeviceRuntime> {
    let asks = Arc::new(MachineRows(Arc::clone(db)));
    let runtime = DeviceRuntime::new_asking(base, config, asks).await.map_err(|e| io::Error::other(e.to_string()))?;
    kotton_device::users::added::read(&runtime, db).await?;
    Ok(runtime)
}

/// [`machine_runtime`] over a store a case hands in.
#[cfg(any(test, feature = "test-support"))]
async fn machine_runtime_over(
    base: PathBuf,
    config: RuntimeConfig,
    secrets: Arc<dyn SecretsStore + Send + Sync>,
    db: &Arc<SqlitePool>,
) -> io::Result<DeviceRuntime> {
    let asks = Arc::new(MachineRows(Arc::clone(db)));
    let runtime = DeviceRuntime::new_with_secrets_asking(base, config, secrets, asks).await;
    let runtime = runtime.map_err(|e| io::Error::other(e.to_string()))?;
    kotton_device::users::added::read(&runtime, db).await?;
    Ok(runtime)
}

/// `KOTTON_SECRETS`, as this daemon answers it: not read, and refused by name where set to
/// anything but `file`, since a person who set it expects a store this device no longer
/// chooses. A device keeps its own keys in the device's store, a file, and a person's in
/// memory under their unlock, on every host. The refusal names the variable, not its value.
fn refuse_unless_secrets_is_file(set: Option<&std::ffi::OsStr>) -> io::Result<()> {
    match set {
        None => Ok(()),
        Some(set) if set == "file" => Ok(()),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "KOTTON_SECRETS is set, and kuserd does not read it, so it does not start: this device's own keys are \
             in the device's store (system/device-store in the Kotton directory) and a person's are in memory while \
             they are unlocked. The way on: unset KOTTON_SECRETS, or set it to `file`, and start again",
        )),
    }
}

/// Remove `system/secrets.json`, which an earlier build may have left on this device with
/// entries in the clear and which nothing here reads, without reading it, and say so. A
/// vault still keeps its own there: a state whose rows name an operator is a vault's, and one
/// whose rows cannot be read may be, so neither is touched. A file that cannot be removed is
/// said, and does not stop the start.
async fn remove_an_earlier_builds_file(base: &std::path::Path, db: &SqlitePool) {
    if !matches!(kotton_peer::daemon::db::operator_keys(db).await, Ok(operators) if operators.is_empty()) {
        return;
    }
    match kotton_secret::remove_an_earlier_builds_file(base) {
        Ok(false) => {}
        Ok(true) => tracing::warn!(
            "removed system/secrets.json, which an earlier build left, without reading it; keys sealed under a \
             passphrase are unaffected"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "system/secrets.json, which an earlier build left and nothing reads, could not be removed; delete it by hand"
        ),
    }
}

/// Say, at the daemon's start, that this device records `user_id` and keeps no sealed copy
/// of their keys, and how their keys come here again. Their keys are looked for nowhere else.
fn say_where_no_sealed_copy_is(base: &std::path::Path, user_id: &str) {
    if let Some(said) = kotton_identity::provisioning::no_sealed_copy(base, user_id) {
        tracing::warn!(user_id = %user_id, "{said}");
    }
}

/// What a key is to a person, asked of this daemon's own rows: the one answer
/// the machine's runtime is handed for its dialler
/// ([`kotton_peer::dialer::WhatKeyIs`]). It holds the machine store and answers
/// one question of it; the runtime holds the question, not the store.
pub(crate) struct MachineRows(pub(crate) Arc<SqlitePool>);

#[async_trait::async_trait]
impl kotton_peer::dialer::WhatKeyIs for MachineRows {
    async fn to_person(&self, key: &[u8; 32], user: &str) -> kotton_peer::dialer::RowsSay {
        use kotton_peer::dialer::RowsSay;
        match offers_learned(&self.0, key, user).await {
            Ok(true) => RowsSay::Offer,
            Ok(false) => RowsSay::NoOffer,
            Err(e) => {
                tracing::warn!(error = %e, "the rows for a paired node's key could not be read");
                RowsSay::Unreadable
            }
        }
    }
}

/// Serve one request a peer asks on its own standing, for `user_id`, from a key
/// the handshake proved and [`peer_ask`] found is not that person's
/// gateway.
///
/// `peer_did` is the connecting device's `did:key:…` string, of the key its
/// handshake proved.  Before serving any request we verify that `peer_did` is
/// either permanently paired with the `user_id` named in the request, or holds
/// an active (non-revoked, non-expired) `EphemeralSession` scoped to that user.
/// For ephemeral sessions, path-level grant enforcement is also applied.
///
/// **What a request can reach from here is [`PeerContext`], and that is all.**
/// The request is a [`PeerRequest`], so no door verb arrives (kotton #231); the
/// context holds no record store, no sync host and no sync engine (kotton
/// #222); and it holds no `DeviceRuntime` (kotton #242). Those three are held
/// by [`PeerContext`]'s field types.
///
/// The person the request names arrives as a [`UserId`], parsed once in
/// [`peer_ask`]: a name that is not a user id (`..`, `/`, empty, over-long) is
/// refused there, before any row, chain, path or keychain label is built from
/// it, and every arm below uses the parsed id, not the variant's own string
/// (kotton #262). The request type still carries a `String`; whether the wire
/// should carry the parsed type is kotton #283.
///
/// **The guest lookup cannot open a database, and that is held by type.**
/// [`peer_reach::GuestSessions`] holds only a read-only view of the agent
/// databases the daemon already opened (`user_db::OpenAgentDbs`, whose one
/// method reads) and the revoked set — no base directory, no secrets store, no way
/// to write the map — so on a stranger's request this node opens, creates and
/// migrates nothing, adds no slot for the name it gives, and reads no secret
/// for it (kotton #262; the suite case
/// `peer_sync::a_peer_naming_a_user_it_has_no_standing_with_leaves_no_directory_and_no_slot`
/// holds the effects). [`peer_reach::Recovery`] holds the base directory and no
/// secrets store.
///
/// **Reach to a record store is not yet absent; it is held by method
/// discipline**, in one handle now rather than two: [`file_host::PeerStoreHost`]
/// holds the whole secrets store beside the resident stores, and a resident store
/// answers its base directory (`UserStore::base_dir`) — together, what
/// `kotton_record::open` takes. The secrets store itself is whole in that handle,
/// which reads only its labels because its methods do. Lending each only its labels, and no handle
/// a base directory beside them, is kotton #256. What remains, and what holds
/// each:
///
/// - the person's resident **object stores**, at a path for a paired device or
///   a guest within its grant, and as sealed objects for a paired device —
///   through [`file_host::PeerStoreHost`], a `StoreHost` with no sync host and
///   no machine behind it. A resident store fetches a pack it does not keep
///   from the person's drives when it is read (kotton #55) through the
///   `PackSource` the registry lent it, whose one verb is fetching a sealed
///   pack by key (the sync host's absence is held by type). The host holds the
///   whole secrets store, and its methods read and write `sealed_mount_domain` (a
///   mount's pinned key domain) and read `operational_cek` (the CEK whose
///   domain this node advertises when the person's store is not resident) —
///   and, when no CEK is stored, **the person's root seed** (`seed32`), which
///   `resolve_operational_cek` falls back to and derives the CEK from. So a
///   peer's file or sealed request can make this host read a root secret
///   (method discipline);
/// - the person's **database**, when the daemon already has it open, for the
///   one question of which guest session a stranger's key holds — read by
///   [`peer_reach::GuestSessions`] through its read-only view, never opened
///   by it; a database not open reads as no session, and the pool is not
///   handed out (held by type: the handle holds nothing a database opens from
///   and nothing that writes the map);
/// - the **identity chains** and the admission table (`Chains`), to classify
///   the peer and to keep a delivered recovery copy's events, and the
///   phrase-sealed copy itself ([`peer_reach::Recovery`]);
/// - the machine's **relay** configuration and keyring
///   ([`peer_reach::NodeRelay`]), and its **introductions**
///   (`kotton_device::Introducer`): the listeners open now and the device key
///   they present;
/// - the paired-node rows.
///
/// **Records do not arrive here as rows.** The record log over sealed segments
/// is the one path a record takes between devices: the sync engine seals
/// changes with `kotton_record::replication::log_records`, the pack moves like
/// any other, and `apply_record_segments` merges what it carries on the far
/// side. A peer's only record verb on its own standing is
/// `RecordSyncAvailable`, which wakes that pass and carries no record; a
/// gateway's frame carries the person's own verbs under the browser's session,
/// and is [`handle_gateway_request`]'s, not this function's. The verb that let
/// a paired peer hand this device plaintext rows to merge
/// (`ApplyRecordChangeset`) is retired (kotton #173).
async fn handle_peer_request(
    peer: &PeerContext,
    peer_did: &str,
    peer_pubkey_bytes: Option<[u8; 32]>,
    user_id: UserId,
    request: PeerRequest,
) -> UserResponse {
    let PeerContext {
        // Refused before here where another person is named ([`serve_peer_request`]).
        person: _,
        standing: standing_of,
        guests,
        stores,
        relay,
        introducer,
        recovery,
        db,
        sync_wake,
        sealed_reassembly,
    } = peer;

    // Who is this peer to this user? Paired, admitted on proof (and written
    // down here, on its first request), admitted on a recovery claim, or none
    // of those. The classification is the device crate's — a vault makes the
    // same call — and what follows a `Stranger` is this daemon's alone: a
    // guest session, which a vault never grants.
    let standing = match standing_of.of(&Peer::Key(peer_did.to_string()), &user_id).await {
        Ok(s) => s,
        Err(e) => {
            return UserResponse::Error {
                message: format!("authorization check failed: {e}"),
            }
        }
    };
    use kotton_device::users::admission::PeerStanding;
    let paired = matches!(standing, PeerStanding::Paired);
    let claim_for: Option<String> = match &standing {
        PeerStanding::Claim { aid } => Some(aid.clone()),
        _ => None,
    };
    if let (Some(aid), false) = (&claim_for, paired) {
        if !claim_reaches(standing_of, aid, &user_id, &request) {
            return claim_refusal();
        }
    }

    if !paired && claim_for.is_none() {
        // Not in paired_nodes â€” check for a valid ephemeral session.
        use kotton_schemas::{CapabilitySet, CapabilityTarget};
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        // Guest sessions live in the target user's database (3b-v), read only
        // when the daemon already has it open: a database not open reads as
        // "no session", the same refusal shape, and nothing is opened, created
        // or remembered for the name on this peer's standing (kotton #262).
        let session_lookup = guests.find(peer_did, &user_id).await;
        match session_lookup {
            Ok(Some(session)) => {
                // In-memory revocation check (fast path â€” DB query already filters revoked=0,
                // but the in-memory set avoids a second DB lookup race).
                if guests.revoked(&session.id) {
                    tracing::warn!(
                        peer_did = %peer_did,
                        session_id = %session.id,
                        "peer ephemeral session is revoked (in-memory set)"
                    );
                    return UserResponse::Error {
                        message: "ephemeral session revoked".to_string(),
                    };
                }

                // Issuer signature verification.
                if !kotton_grant::daemon::grants::verify_envelope_signature(&session.grant) {
                    tracing::warn!(
                        peer_did = %peer_did,
                        session_id = %session.id,
                        "peer ephemeral session has invalid issuer signature"
                    );
                    return UserResponse::Error {
                        message: "invalid guest token signature".to_string(),
                    };
                }

                // Expiry check.
                if let Some(exp) = session.grant.expires_at {
                    if now > exp {
                        tracing::warn!(
                            peer_did = %peer_did,
                            "peer ephemeral session has expired"
                        );
                        return UserResponse::Error {
                            message: "ephemeral session expired".to_string(),
                        };
                    }
                }

                // Path-level grant check: the requested path must be covered by
                // a Vfs grant with the appropriate kind.
                let Some((req_path, req_kind)) = guest_reaches(&request) else {
                    return UserResponse::Error {
                        message: "sync operations require a paired connection".to_string(),
                    };
                };

                // Enforce path scoping through the hardened `CapabilitySet::allows`
                // (normalizes `.`/`..` and requires a `/` boundary), not a raw
                // `starts_with`. A raw prefix check let `/shared` admit
                // `/shared/../../etc/identity` (traversal) and `/shared-private`
                // (sibling prefix) — a network-facing confinement break (audit H3).
                let requested = CapabilityTarget::Vfs {
                    // The tree a peer's request is answered from.
                    drive: kotton_schemas::GrantDrive::first(),
                    path: req_path.to_string(),
                };
                if !CapabilitySet::new(session.grant.grants.clone()).allows(&req_kind, &requested) {
                    tracing::warn!(
                        peer_did = %peer_did,
                        req_path = %req_path,
                        "peer ephemeral session does not cover this path/operation"
                    );
                    return UserResponse::Error {
                        message: "ephemeral session does not grant access to this path".to_string(),
                    };
                }
            }
            Ok(None) => {
                tracing::warn!(
                    peer_did = %peer_did,
                    user_id = %user_id,
                    "peer attempted to access user data but is not paired to that user"
                );
                return UserResponse::Error {
                    message: "peer not authorized for this user".to_string(),
                };
            }
            Err(e) => {
                return UserResponse::Error {
                    message: format!("authorization check failed: {e}"),
                };
            }
        }
    }

    // Sealed replication is an **own-device** operation and is refused to an
    // ephemeral guest even when its grant covers the path. `ReadSealed` hands back
    // the raw envelope rather than the path-scoped plaintext a guest is entitled
    // to, and `WriteSealed` writes bytes that bypass sealing entirely — neither
    // belongs to a principal holding only a path-scoped grant. Permanent pairing
    // is the check: a key the person's rows pair reaches here only where its
    // kind is one of their own devices ([`may_ask`], in [`peer_ask`]), so a peer
    // that clears it is one of the user's own devices.
    if !paired
        && claim_for.is_none()
        && matches!(
            request,
            PeerRequest::ReadSealed { .. }
                | PeerRequest::ListSealed { .. }
                | PeerRequest::WriteSealed { .. }
                | PeerRequest::RecoveryFetch { .. }
                | PeerRequest::RecoveryStore { .. }
        )
    {
        tracing::warn!(
            peer_did = %peer_did,
            user_id = %user_id,
            "ephemeral guest attempted sealed replication"
        );
        return UserResponse::Error {
            message: "sealed replication requires a paired device".to_string(),
        };
    }

    let _caller = if paired {
        CallerContext::PairedDevice {
            peer_did: peer_did.to_string(),
        }
    } else {
        CallerContext::EphemeralGuest {
            peer_did: peer_did.to_string(),
        }
    };

    // Each variant's own `user_id` is the string `peer_ask` parsed; the arms
    // use the parsed `user_id` and bind the string to nothing (kotton #262).
    let result: io::Result<UserResponse> = match request {
        PeerRequest::ReadFile {
            user_id: _,
            path,
            offset,
            length,
        } => {
            kotton_device::users::files::read_file(
                stores,
                user_id.to_string(),
                path,
                offset,
                length,
            )
            .await
        }
        PeerRequest::WriteFile {
            user_id: _,
            path,
            data,
            offset,
            total_size,
            content_hash,
        } => {
            kotton_device::users::files::write_file(
                stores,
                user_id.to_string(),
                path,
                data,
                offset,
                total_size,
                content_hash,
                Some((sealed_reassembly, Some(peer_did))),
            )
            .await
        }
        PeerRequest::ListFiles { user_id: _, prefix } => {
            kotton_device::users::files::list_files(
                stores,
                user_id.to_string(),
                prefix,
            )
            .await
        }
        PeerRequest::DeleteFile { user_id: _, path } => {
            kotton_device::users::files::delete_file(
                stores,
                user_id.to_string(),
                path,
            )
            .await
        }

        // -- Where this node reserves ----------------------------------------
        // Asked by every paired peer after a connect, so a relay change follows
        // the pair. One URL of this node's own configuration, nothing of the
        // user's; a peer that is not paired never reaches this arm.
        // And the key this node presents there, when it holds one: the asker
        // is one of the same person's own devices (every other standing was
        // refused above), so it is handed what this one presents — and, on the
        // relay's operator's own devices, the invited key their reach note
        // offers on: a device presents its relay's admission tag, and the reach
        // row sets the rule.
        //
        // Only to a device that holds the person's keys (`Posture::Full`, or a
        // row from before postures, which is one). A gateway may be a host's
        // machine, and is told where this node reserves and handed no key of
        // the person's on its own path ([`handle_gateway_request`]); a blind
        // storage is answered nothing ([`may_ask`]). The read stays so the
        // answer here is decided by the same rows whatever reaches it.
        PeerRequest::NodeRelay { .. } => {
            let own_device = match peer_pubkey_bytes {
                Some(pk) => asks_as_own_device(db, &pk, user_id.as_str()).await,
                None => false,
            };
            Ok(relay.answer(&user_id, own_device))
        }

        // -- A relay introduces your devices ---------------------------------
        // One of the person's own devices (a claim, a guest, a gateway and a blind
        // storage are each refused above: a claim may only fetch, a guest's
        // path-grant check answers every verb but the four file verbs with a
        // refusal, a gateway speaks two verbs and a blind storage none) asks for a
        // listener that hears its address and its token
        // and nothing else, for one session. The ask arrived over a sealed channel;
        // the answer goes back over it, and the relay carried both unread.
        PeerRequest::Introduce { addr, token, router, .. } => {
            let (Some(peer_key), Ok(addr), Some(token)) = (
                peer_pubkey_bytes,
                addr.parse::<std::net::SocketAddr>(),
                kotton_peer::introduction::parse_token(token.expose()),
            ) else {
                return UserResponse::Error {
                    message: "an introduction names an ip:port and a 16-byte token".to_string(),
                };
            };
            match introducer
                .open(
                    peer_key,
                    kotton_net::transport::quic::introduced::IntroducedPeer { addr, token },
                    router.as_deref().and_then(kotton_peer::local_door::RouterKey::from_hex),
                    kotton_peer::introduction::TOKEN_LIFETIME,
                )
                .await
            {
                Ok(at) => Ok(UserResponse::Introduced {
                    addr: at.to_string(),
                }),
                Err(e) => Ok(UserResponse::Error {
                    message: format!("no introduction: {e}"),
                }),
            }
        }

        // -- Recovery ---------------------------------------------------------
        // Reached by a paired device, or by one admitted on a recovery claim for
        // exactly this identity (checked above). Serves the public chain and the
        // phrase-sealed copy verbatim; this node can open neither.
        PeerRequest::RecoveryFetch { .. } => Ok(recovery.fetch(&user_id)),
        // A paired device delivers the phrase-sealed copy after the fact. Only a
        // *paired* device reaches here (a claim-admitted one is refused above),
        // and the node keeps the bytes it cannot open, exactly as at enrolment.
        PeerRequest::RecoveryStore {
            user_id: _,
            bundle,
            kel,
        } => {
            if claim_for.is_some() {
                return UserResponse::Error {
                    message: "a device admitted on a recovery claim may not store a copy"
                        .to_string(),
                };
            }
            Ok(recovery.store(peer_did, &user_id, &bundle, &kel))
        }

        // -- Sealed replication -----------------------------------------------
        PeerRequest::ReadSealed {
            user_id: _,
            mount,
            path,
            offset,
            length,
        } => {
            kotton_device::users::files::read_sealed(
                stores,
                user_id.to_string(),
                mount,
                path,
                offset,
                length,
            )
            .await
        }
        PeerRequest::ListSealed {
            user_id: _,
            mount,
            prefix,
        } => {
            kotton_device::users::files::list_sealed(
                stores,
                user_id.to_string(),
                mount,
                prefix,
            )
            .await
        }
        PeerRequest::WriteSealed {
            user_id: _,
            mount,
            path,
            blob,
            domain_id,
            offset,
            total_size,
            content_hash,
        } => {
            kotton_device::users::files::write_sealed(
                stores,
                user_id.to_string(),
                mount,
                path,
                blob,
                domain_id,
                offset,
                total_size,
                content_hash,
                Some((sealed_reassembly, peer_did, None)),
            )
            .await
        }

        // -- Device sync notifications ----------------------------------------
        PeerRequest::SyncAvailable { paths, .. } => {
            tracing::debug!(
                peer_did = %peer_did,
                user_id = %user_id,
                paths = ?paths,
                "sync_engine: peer pushed file changes â€” waking local sync pass"
            );
            sync_wake.wake();
            Ok(UserResponse::SyncAck)
        }

        PeerRequest::RecordSyncAvailable { nsids, .. } => {
            tracing::debug!(
                peer_did = %peer_did,
                user_id = %user_id,
                nsids = ?nsids,
                "sync_engine: peer pushed record changes â€” waking local record sync pass"
            );
            sync_wake.wake();
            Ok(UserResponse::SyncAck)
        }

        // A frame is a gateway's verb: `peer_ask` sent each one to the
        // gateway's path or back refused, before this function was entered.
        // Named here because the type has the variant, not because a frame can
        // arrive; the catch-all that stood here answered every door verb.
        PeerRequest::BrowserFrame { .. } => Ok(UserResponse::Error {
            message: "BrowserFrame over a peer connection is a gateway's verb".to_string(),
        }),
    };
    result.unwrap_or_else(|e| UserResponse::Error {
        message: e.to_string(),
    })
}

/// Where a binary the daemon starts is: beside the daemon's own executable, and
/// nowhere else. An installed Kotton is one directory, and the binaries in it are
/// the ones built against each other.
///
/// Absolute, because the sandbox grants the runner its own program by opening it
/// (`runner_profile` in `kotton-app`). A process that cannot say where its own
/// executable is has nothing to look beside, and that is an error rather than a
/// bare name for a search to resolve.
///
/// Where the executable is, and not where a link to it is: the path is resolved
/// first, so a daemon started through a symlink looks beside its own file.
///
/// The platform's executable suffix is appended: `CreateProcess` adds none to a
/// full path.
fn beside_the_daemon(name: &str) -> io::Result<PathBuf> {
    beside(std::env::current_exe(), name)
}

/// [`beside_the_daemon`], for the executable `exe` names.
fn beside(exe: io::Result<PathBuf>, name: &str) -> io::Result<PathBuf> {
    Ok(dir_of(exe, name)?.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
}

/// The directory the executable `exe` names is in, where `name` is looked for.
fn dir_of(exe: io::Result<PathBuf>, name: &str) -> io::Result<PathBuf> {
    let unknown = |why: String| io::Error::other(format!("cannot look for {name} beside this daemon: {why}"));
    let exe = exe.map_err(|e| unknown(format!("where its executable is cannot be read: {e}")))?;
    if !exe.is_absolute() {
        return Err(unknown(format!("{} is not an absolute path", exe.display())));
    }
    let resolved = std::fs::canonicalize(&exe)
        .map_err(|e| unknown(format!("{} does not resolve to a file: {e}", exe.display())))?;
    match resolved.parent() {
        Some(dir) => Ok(dir.to_path_buf()),
        None => Err(unknown(format!("{} is not a path to a file", resolved.display()))),
    }
}

/// [`beside_the_daemon`] for a supervised sidecar: `None`, with the reason said and
/// kept as its state ([`give_up`]), when there is nowhere to look.
fn sidecar_bin(name: &str, sidecar_states: &Arc<RwLock<HashMap<String, SidecarState>>>) -> Option<PathBuf> {
    beside_the_daemon(name)
        .map_err(|e| give_up(name, sidecar_states, format!("was not started: {e}")))
        .ok()
}

/// Give `user_id` their own event log, chained under their key when it is
/// resolvable, and register the task so logout can stop it.
///
/// One log per loaded principal — not one log for "the principal", which is
/// what an earlier pass did by taking `loaded_users.first()`. The event bus is
/// device-wide, so that arrangement wrote *every* user's events into the first
/// user's database, sealed under the first user's HMAC chain: a cross-principal
/// write, and the defect class per-user daemons exist to remove. Attribution rides
/// on the event itself ([`EventScope`]) and each log takes only its own.
///
/// Called at boot for every resident account and again by
/// [`custody_window::rekey_resident_store`] when a credential reopens one, since a
/// lock stops the task: an account's event log lives by the lock, not by the process.
/// A second call while this account's task is live does nothing: two logs would
/// write every event twice, and replacing the handle would detach a task that
/// still owns a pool clone.
async fn spawn_user_event_log(
    runtime: &DeviceRuntime,
    user_dbs: &crate::db::user_db::UserDbMap,
    base: &Path,
    tasks: &crate::event_log::EventLogTasks,
    user_id: &str,
) {
    if tasks
        .lock()
        .unwrap()
        .get(user_id)
        .is_some_and(|handle| !handle.is_finished())
    {
        return;
    }
    match crate::db::user_db::user_agent_db(
        user_dbs,
        base,
        runtime.secrets(),
        user_id,
        &runtime.schema_registry,
    )
    .await
    {
        Ok(pool) => {
            // A master secret the store could not read starts no log, as an
            // `agent.db` that would not open starts none — never a log chained
            // under no key, or under a key derived from another root.
            let hmac_key = match crate::db::user_db::resolve_master(runtime.secrets(), user_id) {
                Ok(master) => master.map(|m| {
                    kotton_crypto::derive_db_key(&m, kotton_common::crypto::kdf_labels::HMAC_EVENTS)
                }),
                Err(e) => {
                    eprintln!("[daemon] warning: event log unavailable for '{user_id}': {e}");
                    return;
                }
            };
            let receiver = runtime.event_bus().subscribe();
            let handle = spawn_subscriber_task(
                Arc::new(SqliteEventLog::from_pool(
                    (*pool).clone(),
                    hmac_key,
                    EventScope::User(user_id.to_string()),
                )),
                receiver,
            );
            // Keeping the handle is not bookkeeping: the task owns a clone of
            // this user's pool, so an unheld handle is a file this daemon can
            // never close.
            tasks.lock().unwrap().insert(user_id.to_string(), handle);
        }
        Err(e) => eprintln!("[daemon] warning: event log unavailable for '{user_id}': {e}"),
    }
}

/// The device's own log: everything not attributable to a principal — boot,
/// transport, discovery, pairing. It writes to the machine-wide `agent.db`,
/// which no user's key chains and which `kotton events` already reads.
///
/// Returns the task handle for the same reason [`spawn_user_event_log`] keeps
/// one: the task owns a clone of the machine pool, so an unheld handle is a pool
/// this daemon can never close. Dropping it here is what let the device log keep
/// writing into `agent.db` after shutdown had closed it — two "attempted to
/// acquire a connection on a closed pool" warnings on every stop.
fn spawn_device_event_log(runtime: &DeviceRuntime, db: &SqlitePool) -> JoinHandle<()> {
    let receiver = runtime.event_bus().subscribe();
    spawn_subscriber_task(
        Arc::new(SqliteEventLog::from_pool(
            db.clone(),
            None,
            EventScope::Device,
        )),
        receiver,
    )
}

// â"€â"€ ksyncd supervision â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

/// Stop supervising `name` and say why — once, at error, and on the readout
/// `kotton sidecars` gives. See [`liveness`].
fn give_up(
    name: &str,
    sidecar_states: &Arc<RwLock<HashMap<String, SidecarState>>>,
    reason: String,
) {
    tracing::error!(sidecar = name, "{name} {reason}");
    if let Some(state) = sidecar_states.write().unwrap().get_mut(name) {
        state.running = false;
        state.pid = None;
        state.failed = Some(reason);
    }
}

/// Record why a supervised process last ended, without ending supervision.
///
/// The counterpart to [`give_up`]: that one is the terminal case and this one
/// is the ordinary one — a sidecar that exited non-zero and is about to be
/// restarted. Written to the log and nowhere else, `kotton sidecars` would show
/// the restart count rising with no cause beside it, and a person could not tell
/// a crash from a refused frame from a machine under load.
///
/// `running` and `pid` are not touched: the caller has already cleared them,
/// and this says what happened rather than what is happening.
fn note_failure(
    name: &str,
    sidecar_states: &Arc<RwLock<HashMap<String, SidecarState>>>,
    reason: String,
) {
    tracing::warn!(sidecar = name, "{name} {reason}");
    if let Some(state) = sidecar_states.write().unwrap().get_mut(name) {
        state.failed = Some(reason);
    }
}

/// How much of a sidecar's last stderr line is kept as the reason.
///
/// Bounded because the line comes from the process on the other side of a
/// containment boundary. `kinferd` parses weights an attacker may have written,
/// so its diagnostics are attacker-influenced in the limit, and
/// this string is shown to a person by `kotton sidecars` and held in the
/// daemon's memory. A refusal names a length or a decoder's complaint and fits
/// easily; anything longer is a process that has stopped explaining itself.
///
/// It counts **characters of the child's line as the child wrote it**, which for
/// a `tracing` sidecar includes that line's own timestamp and level — about
/// forty of the 512. `note_failure` then prefixes the sidecar's name when it
/// logs, so the daemon's log line carries two prefixes and the recorded reason
/// carries one. Stated rather than trimmed: parsing a child's log format to
/// strip it would be this end deciding what the other end's diagnostics mean.
const STDERR_REASON_MAX: usize = 512;

/// Why a device with no relay mints no invite, in the device's own words: the
/// verb that sets its relay. A vault says the same thing about its settings
/// file (`kvaultd`'s `NO_RELAY`); the ceremony in `pairing.rs` cannot know
/// which it is, and an IPC door that answers a handler's error by closing says
/// nothing, so it is handed the relay and refuses none of its own.
const NO_RELAY_FOR_AN_INVITE: &str = "an invite meets at a relay and this device has none — \
     `relay set <its line>` first";

/// Start the sync helper for `user_id`, once: where they are the one person loaded, since it acts
/// for one and nobody else, and a node of theirs is paired for it to reach. It is asked for as the
/// daemon starts and at the end of each ceremony that may pair one.
async fn ensure_ksyncd(ctx: &AgentContext, user_id: &str) {
    if ctx.users.the_one_loaded().as_deref() != Some(user_id) {
        tracing::info!(loaded = ctx.users.count(), "the sync helper acts for the one person loaded, and starts for nobody now");
        return;
    }
    // One that cannot be read is no node: the helper is asked for again as the daemon starts.
    let nodes = kotton_peer::daemon::db::list_paired_nodes(&ctx.db, user_id).await.unwrap_or_default();
    if nodes.is_empty() || !claim_ksyncd(&ctx.sidecar_states, user_id) {
        return;
    }
    let token = sidecar_token::SidecarToken::new(Arc::clone(&ctx.sessions), Arc::clone(&ctx.ipc_sessions), None, user_id.to_owned());
    let (endpoint, states) = (ctx.endpoint.clone(), Arc::clone(&ctx.sidecar_states));
    let said = ctx.sync_helper.get().cloned();
    tokio::spawn(async move {
        // Beside the current process, unless a test said another.
        if let Some(program) = said.or_else(|| sidecar_bin("ksyncd", &states)) {
            supervise_ksyncd(program, token, endpoint, Arc::clone(&states)).await;
        }
        if let Some(state) = states.write().unwrap().get_mut("ksyncd") {
            state.acts_for = None;
        }
    });
}

/// Claim the sync helper's supervision for `user_id`: `false` where it is supervised already.
/// Taken under the write lock, so of two that ask at once one starts it.
fn claim_ksyncd(sidecar_states: &RwLock<HashMap<String, SidecarState>>, user_id: &str) -> bool {
    let mut states = sidecar_states.write().unwrap();
    if states.get("ksyncd").is_some_and(|state| state.acts_for.is_some()) {
        return false;
    }
    let claimed = SidecarState {
        failed: None,
        enabled: true,
        running: false,
        pid: None,
        port: None,
        restart_count: 0,
        started_at: None,
        acts_for: Some(user_id.to_owned()),
    };
    states.insert("ksyncd".to_string(), claimed);
    true
}

/// Spawn and supervise the `ksyncd` sidecar process.
///
/// If `ksyncd` exits unexpectedly it is restarted with exponential backoff
/// (1 s â†' 2 s â†' â€¦ â†' 60 s).  A clean exit (status 0) is interpreted as an
/// intentional shutdown (e.g. when `kuserd` signals shutdown) and supervision
/// stops.
async fn supervise_ksyncd(
    ksyncd_bin: PathBuf,
    token: Arc<sidecar_token::SidecarToken>,
    endpoint: IpcEndpoint,
    sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
) {
    // A socket is passed as a socket and a name as a name: the sidecar resolves
    // `KUSERD_IPC_SOCKET` as a path and `KUSERD_IPC_NAME` through the guard that
    // refuses one (`kotton_common::kuserd_socket_from_env`).
    let (ipc_var, ipc_value): (&str, String) = match &endpoint {
        #[cfg(windows)]
        IpcEndpoint::NamedPipe(name) => ("KUSERD_IPC_NAME", name.clone()),
        #[cfg(unix)]
        IpcEndpoint::UnixSocket(path) => ("KUSERD_IPC_SOCKET", path.to_string_lossy().into_owned()),
    };

    let mut backoff = std::time::Duration::from_secs(1);
    let mut restart_count: u32 = 0;
    let mut liveness = liveness::Liveness::default();
    loop {
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            // Its row is there from the claim on ([`ensure_ksyncd`]).
            if let Some(entry) = sidecar_states.write().unwrap().get_mut("ksyncd") {
                entry.running = true;
                entry.pid = None;
                entry.restart_count = restart_count;
                entry.started_at = Some(now);
            }
        }

        // A token per start: the one before is bound to a pid that is gone.
        let bootstrap_token = token.mint();
        let started = std::time::Instant::now();
        let result = kotton_proc::spawn_serialised(
            tokio::process::Command::new(&ksyncd_bin)
                .env("KSYNCD_BOOTSTRAP_TOKEN", &bootstrap_token)
                .env(ipc_var, &ipc_value),
        );
        // The child's pid, for the readout: `kotton sidecars` showed a dash here
        // while the process it described was running.
        let result = match result {
            Ok(mut child) => {
                if let Some(state) = sidecar_states.write().unwrap().get_mut("ksyncd") {
                    state.pid = child.id();
                }
                let reaped = child.wait().await;
                // Reaped: the start's token ends with it.
                token.reaped();
                reaped
            }
            Err(e) => Err(e),
        };

        {
            let mut guard = sidecar_states.write().unwrap();
            if let Some(state) = guard.get_mut("ksyncd") {
                state.running = false;
                state.pid = None;
            }
        }

        match &result {
            Ok(status) if status.success() => {
                tracing::info!("ksyncd exited cleanly; stopping supervision");
                return;
            }
            Ok(status) => {
                restart_count += 1;
                tracing::warn!(
                    code = ?status.code(),
                    "ksyncd exited unexpectedly; restarting in {backoff:?}"
                );
            }
            Err(e) => {
                restart_count += 1;
                tracing::warn!(
                    error = %e,
                    "ksyncd failed to spawn; retrying in {backoff:?}"
                );
            }
        }

        if let Some(reason) = liveness.exited(started.elapsed(), &result) {
            // No start follows: a token minted for a spawn that failed ends here.
            token.reaped();
            give_up("ksyncd", &sidecar_states, reason);
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
    }
}

/// Supervise the `kquicd` QUIC gateway sidecar.
///
/// If `kquicd` exits unexpectedly it is restarted with exponential backoff
/// (1 s → 2 s → … → 60 s).  A clean exit (status 0) is interpreted as an
/// intentional shutdown and supervision stops.
async fn supervise_kquicd(
    token: Arc<sidecar_token::SidecarToken>,
    endpoint: IpcEndpoint,
    device_db: Arc<SqlitePool>,
    sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
) {
    let Some(kquicd_bin) = sidecar_bin("kquicd", &sidecar_states) else {
        return;
    };

    // A socket is passed as a socket and a name as a name: the sidecar resolves
    // `KUSERD_IPC_SOCKET` as a path and `KUSERD_IPC_NAME` through the guard that
    // refuses one (`kotton_common::kuserd_socket_from_env`).
    let (ipc_var, ipc_value): (&str, String) = match &endpoint {
        #[cfg(windows)]
        IpcEndpoint::NamedPipe(name) => ("KUSERD_IPC_NAME", name.clone()),
        #[cfg(unix)]
        IpcEndpoint::UnixSocket(path) => ("KUSERD_IPC_SOCKET", path.to_string_lossy().into_owned()),
    };

    let mut backoff = std::time::Duration::from_secs(1);
    let mut restart_count: u32 = 0;
    let mut liveness = liveness::Liveness::default();
    loop {
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut guard = sidecar_states.write().unwrap();
            let entry = guard.entry("kquicd".to_string()).or_insert(SidecarState {
                enabled: true,
                running: false,
                pid: None,
                port: None,
                restart_count: 0,
                started_at: None,
                failed: None,
                acts_for: None,
            });
            entry.running = true;
            entry.pid = None;
            entry.restart_count = restart_count;
            entry.started_at = Some(now);
        }

        let gateway = kotton_device::config::ops::quic_gateway(device_db.as_ref()).await;
        // A token per start: the one before is bound to a pid that is gone.
        let bootstrap_token = token.mint();
        let started = std::time::Instant::now();
        let result = kotton_proc::spawn_serialised(&mut kquicd_command(
            &kquicd_bin,
            &bootstrap_token,
            ipc_var,
            &ipc_value,
            gateway.as_ref().ok(),
        ));
        // The child's pid, for the readout: `kotton sidecars` showed a dash here
        // while the process it described was running.
        let result = match result {
            Ok(mut child) => {
                if let Some(state) = sidecar_states.write().unwrap().get_mut("kquicd") {
                    state.pid = child.id();
                }
                let reaped = child.wait().await;
                // Reaped: the start's token ends with it.
                token.reaped();
                reaped
            }
            Err(e) => Err(e),
        };

        {
            let mut guard = sidecar_states.write().unwrap();
            if let Some(state) = guard.get_mut("kquicd") {
                state.running = false;
                state.pid = None;
            }
        }

        match &result {
            Ok(status) if status.success() => {
                tracing::info!("kquicd exited cleanly; stopping supervision");
                return;
            }
            Ok(status) => {
                restart_count += 1;
                tracing::warn!(
                    code = ?status.code(),
                    "kquicd exited unexpectedly; restarting in {backoff:?}"
                );
            }
            Err(e) => {
                restart_count += 1;
                tracing::warn!(
                    error = %e,
                    "kquicd failed to spawn; retrying in {backoff:?}"
                );
            }
        }

        if let Some(reason) = liveness.exited(started.elapsed(), &result) {
            // No start follows: a token minted for a spawn that failed ends here.
            token.reaped();
            give_up("kquicd", &sidecar_states, reason);
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
    }
}

/// The command that starts `kquicd`: its token, the daemon's socket, and where it listens and
/// whom it admits, read at this start and handed over here and from nowhere else. The three
/// are removed from what it would inherit before `gateway`'s are set, so where the device
/// configuration was not read it is handed no port and no bind, and does not start.
fn kquicd_command(
    bin: &std::path::Path,
    bootstrap_token: &str,
    ipc_var: &str,
    ipc_value: &str,
    gateway: Option<&kotton_device::config::ops::QuicGateway>,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(bin);
    command
        .env("KQUICD_BOOTSTRAP_TOKEN", bootstrap_token)
        .env(ipc_var, ipc_value)
        .env_remove("KQUICD_PORT")
        .env_remove("KQUICD_BIND")
        .env_remove("KQUICD_ALLOW");
    if let Some(g) = gateway {
        command.env("KQUICD_PORT", g.port.to_string()).env("KQUICD_BIND", &g.bind);
        if let Some(allow) = &g.allow {
            command.env("KQUICD_ALLOW", allow);
        }
    }
    command
}

/// Supervise the `khttpd` HTTP/WebSocket gateway sidecar.
///
/// Mirrors `supervise_kquicd`. Loops until `khttpd` exits with status 0 --
/// an intentional shutdown -- then stops supervision.
///
/// The gateway's configuration is read here and handed over at spawn
/// ([`kotton_device::config::ops::WebShell::spawn_env`]), and re-read on every
/// restart so a `WebShellSet` takes effect the next time the sidecar comes up.
/// `khttpd` holds a `Remote`-origin token and can reach no `Local`-tier verb, so
/// this is the only way its port and bind scope can reach it — by design, not
/// by exception: a gateway sidecar cannot reach its own bootstrap.
/// Start supervising the web-shell gateway if it is switched on and not
/// already running. Called at boot and by `WebShellSet`, so switching the
/// gateway on takes effect now rather than at the next restart — the setting
/// used to be read once at boot, and a person who flipped it saw nothing until
/// they rebooted, which the first container run of the harness found.
///
/// Switching it *off* live is not yet honoured: the supervision loop keeps the
/// process it holds until restart. Named here rather than hidden.
///
/// **Whom it acts for** (#432). `for_user` is the user it was given: the
/// session's, from `WebShellSet`, whose gate handed it on. At boot nobody is
/// given, and it acts for the one loaded user; with several loaded and none
/// given it starts nothing and says why, rather than act for whichever user
/// the registry yields first. One gateway runs at a time, for one person: a
/// second person's `WebShellSet` while it serves somebody is answered
/// [`Gateway::ServesAnother`], naming them, and nothing is started or changed.
/// The claim is taken under the state map's write lock before the supervisor
/// is spawned, and every caller holds [`WebShellSetting`]'s lock across the
/// call, so two requests cannot both start one and no setting lands between a
/// holder check and a claim.
pub(super) async fn ensure_khttpd(ctx: &AgentContext, for_user: Option<&str>) -> Gateway {
    let enabled = kotton_device::config::db::get_key(ctx.device_db.as_ref(), "web-shell.enabled")
        .await
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return Gateway::Off;
    }
    // The user it was given, or at boot the one loaded: never a pick between two.
    let user_id = match for_user {
        Some(user) => user.to_owned(),
        None => match ctx.users.the_one_loaded() {
            Some(user) => user,
            None if ctx.users.count() == 0 => {
                tracing::info!("web shell is on but no user is resident yet; the gateway waits for one");
                return Gateway::NobodyToServe;
            }
            None => {
                tracing::info!(
                    loaded = ctx.users.count(),
                    "web shell is on but several users are loaded and a boot names none of them; \
                     the gateway starts when one of them switches it on (WebShellSet)"
                );
                return Gateway::NobodyToServe;
            }
        },
    };
    if let Some(serving) = claim_khttpd(&ctx.sidecar_states, &user_id) {
        return serving;
    }
    let token = sidecar_token::SidecarToken::new(
        Arc::clone(&ctx.sessions),
        Arc::clone(&ctx.ipc_sessions),
        Some(sidecar_token::Listed::Gateway(Arc::clone(&ctx.gateway_tokens))),
        user_id.clone(),
    );
    // khttpd is a gateway → its sessions are Remote.
    tokio::spawn(supervise_khttpd(
        token,
        ctx.endpoint.clone(),
        Arc::clone(&ctx.sidecar_states),
        Arc::clone(&ctx.device_db),
    ));
    Gateway::Started(user_id)
}

/// The lock the web-shell gateway's holder and its settings are changed under.
///
/// The settings are device-wide rows in `device_db` (`web-shell.port`, `.bind`,
/// `.allow`, `.static_dir`), and `supervise_khttpd` re-reads them on every
/// spawn, so whoever writes them is configuring the running gateway. They are
/// its holder's alone (#432): a `WebShellSet` checks who holds the gateway and
/// writes under this one lock, so no other person's write can land between
/// the check and the write, or between the write and a claim. Async, because
/// the write is; one per daemon.
#[derive(Clone, Default)]
pub(super) struct WebShellSetting(Arc<tokio::sync::Mutex<()>>);

impl WebShellSetting {
    /// Hold the lock. [`ensure_khttpd`] is called with it held.
    pub(super) async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.lock().await
    }
}

/// What [`ensure_khttpd`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Gateway {
    /// The web shell is switched off, so nothing is started.
    Off,
    /// Nobody was given and there is not exactly one user loaded.
    NobodyToServe,
    /// Supervision started, for this user.
    Started(String),
    /// Already supervised for this same user; nothing changed.
    AlreadyServing(String),
    /// Supervised for this other user; nothing started or changed.
    ServesAnother(String),
}

/// Whom the web-shell gateway is supervised for, if anyone.
pub(super) fn khttpd_acts_for(
    sidecar_states: &RwLock<HashMap<String, SidecarState>>,
) -> Option<String> {
    sidecar_states.read().unwrap().get("khttpd").and_then(|s| s.acts_for.clone())
}

/// Claim the gateway's supervision for `user_id`, or say whom it already serves.
///
/// `None` means the claim is taken and the caller spawns the supervisor; it is
/// taken under the write lock, so a second caller sees it at once rather than
/// after the supervisor's first iteration.
fn claim_khttpd(
    sidecar_states: &RwLock<HashMap<String, SidecarState>>,
    user_id: &str,
) -> Option<Gateway> {
    let mut states = sidecar_states.write().unwrap();
    let entry = states.entry("khttpd".to_string()).or_insert(SidecarState {
        enabled: true,
        running: false,
        pid: None,
        port: None,
        restart_count: 0,
        started_at: None,
        failed: None,
        acts_for: None,
    });
    match entry.acts_for.clone() {
        Some(serving) if serving == user_id => Some(Gateway::AlreadyServing(serving)),
        Some(serving) => Some(Gateway::ServesAnother(serving)),
        None => {
            entry.acts_for = Some(user_id.to_owned());
            None
        }
    }
}

/// Supervision of the gateway has ended: nobody is served, so the next
/// `WebShellSet` may start it again, for whoever asks.
fn release_khttpd(sidecar_states: &RwLock<HashMap<String, SidecarState>>) {
    if let Some(state) = sidecar_states.write().unwrap().get_mut("khttpd") {
        state.acts_for = None;
    }
}

async fn supervise_khttpd(
    token: Arc<sidecar_token::SidecarToken>,
    endpoint: IpcEndpoint,
    sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
    device_db: Arc<SqlitePool>,
) {
    let Some(khttpd_bin) = sidecar_bin("khttpd", &sidecar_states) else {
        release_khttpd(&sidecar_states);
        return;
    };

    // A socket is passed as a socket and a name as a name: the sidecar resolves
    // `KUSERD_IPC_SOCKET` as a path and `KUSERD_IPC_NAME` through the guard that
    // refuses one (`kotton_common::kuserd_socket_from_env`).
    let (ipc_var, ipc_value): (&str, String) = match &endpoint {
        #[cfg(windows)]
        IpcEndpoint::NamedPipe(name) => ("KUSERD_IPC_NAME", name.clone()),
        #[cfg(unix)]
        IpcEndpoint::UnixSocket(path) => ("KUSERD_IPC_SOCKET", path.to_string_lossy().into_owned()),
    };

    let mut backoff = std::time::Duration::from_secs(1);
    let mut restart_count: u32 = 0;
    let mut liveness = liveness::Liveness::default();
    loop {
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut guard = sidecar_states.write().unwrap();
            let entry = guard.entry("khttpd".to_string()).or_insert(SidecarState {
                enabled: true,
                running: false,
                pid: None,
                port: None,
                restart_count: 0,
                started_at: None,
                failed: None,
                acts_for: None,
            });
            entry.running = true;
            entry.pid = None;
            entry.restart_count = restart_count;
            entry.started_at = Some(now);
        }

        let web_shell = match kotton_device::config::ops::web_shell(device_db.as_ref()).await {
            Ok(w) => w,
            Err(e) => {
                // Spawning without a configuration would put the daemon back on
                // guessed defaults, which is the defect this hand-over removed.
                restart_count += 1;
                tracing::warn!(error = %e, "could not read web-shell config; retrying in {backoff:?}");
                {
                    let mut guard = sidecar_states.write().unwrap();
                    if let Some(state) = guard.get_mut("khttpd") {
                        state.running = false;
                    }
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
                continue;
            }
        };
        if let Some(state) = sidecar_states.write().unwrap().get_mut("khttpd") {
            state.port = Some(web_shell.port);
        }

        // A token per start: the one before is bound to a pid that is gone.
        let bootstrap_token = token.mint();
        let started = std::time::Instant::now();
        let result = kotton_proc::spawn_serialised(
            tokio::process::Command::new(&khttpd_bin)
                .env("KHTTPD_BOOTSTRAP_TOKEN", &bootstrap_token)
                .env(ipc_var, &ipc_value)
                .envs(web_shell.spawn_env()),
        );
        // The child's pid, for the readout: `kotton sidecars` showed a dash here
        // while the process it described was running.
        let result = match result {
            Ok(mut child) => {
                if let Some(state) = sidecar_states.write().unwrap().get_mut("khttpd") {
                    state.pid = child.id();
                }
                let reaped = child.wait().await;
                // Reaped: the start's token ends with it.
                token.reaped();
                reaped
            }
            Err(e) => Err(e),
        };

        {
            let mut guard = sidecar_states.write().unwrap();
            if let Some(state) = guard.get_mut("khttpd") {
                state.running = false;
                state.pid = None;
            }
        }

        match &result {
            Ok(status) if status.success() => {
                tracing::info!("khttpd exited cleanly; stopping supervision");
                release_khttpd(&sidecar_states);
                return;
            }
            Ok(status) => {
                restart_count += 1;
                tracing::warn!(
                    code = ?status.code(),
                    "khttpd exited unexpectedly; restarting in {backoff:?}"
                );
            }
            Err(e) => {
                restart_count += 1;
                tracing::warn!(
                    error = %e,
                    "khttpd failed to spawn; retrying in {backoff:?}"
                );
            }
        }

        if let Some(reason) = liveness.exited(started.elapsed(), &result) {
            // No start follows: a token minted for a spawn that failed ends here.
            token.reaped();
            give_up("khttpd", &sidecar_states, reason);
            release_khttpd(&sidecar_states);
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
    }
}

// -- kuid supervision ---------------------------------------------------------

/// What Kotton's window is started from. Read where the daemon runs, and handed in by a test.
#[derive(Clone)]
struct WindowParts {
    /// Where `kuid` is looked for: beside the daemon's own executable.
    kuid: PathBuf,
    /// The directory that holds the desk, beside the daemon too.
    desk: PathBuf,
    /// Whether this machine has a display.
    display: bool,
}

impl WindowParts {
    fn here() -> io::Result<Self> {
        let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        Ok(Self {
            kuid: beside_the_daemon("kuid")?,
            desk: dir_of(std::env::current_exe(), "the desk")?.join("desk"),
            display: a_display_is_there(cfg!(target_os = "linux"), set),
        })
    }

    /// The compositor to start, or what is missing for a window.
    fn whole(self) -> Result<PathBuf, String> {
        let files = [self.kuid.clone(), self.desk.join("app.wasm"), self.desk.join("manifest.toml")];
        let mut missing: Vec<_> =
            files.iter().filter(|file| !file.is_file()).map(|file| format!("no {}", file.display())).collect();
        if !self.display {
            missing.push("no display: neither DISPLAY nor WAYLAND_DISPLAY is set".to_string());
        }
        if missing.is_empty() {
            Ok(self.kuid)
        } else {
            Err(missing.join("; "))
        }
    }
}

/// Whether there is a display to show a window on: on Linux where `set` says that one of the two
/// variables that name one is, and everywhere else always.
fn a_display_is_there(linux: bool, set: impl Fn(&str) -> bool) -> bool {
    !linux || set("DISPLAY") || set("WAYLAND_DISPLAY")
}

/// A state for `kuid`, which has not been started.
fn kuid_not_started() -> SidecarState {
    SidecarState {
        enabled: true,
        running: false,
        pid: None,
        port: None,
        restart_count: 0,
        started_at: None,
        failed: None,
        acts_for: None,
    }
}

/// Start Kotton's window, unless it is switched off, cannot be shown or is running already.
///
/// `display-server.enabled` is the switch. With nothing recorded the window is started where
/// everything it needs is there ([`WindowParts`]), and where something is not the daemon runs
/// without one and says so in one line of its log as it starts. Recorded `false`, none is
/// started. Any other value asks for one, so what is missing is an error, on the sidecars'
/// readout too, and the daemon runs on without it.
///
/// `for_one_person` is a daemon that was started for one named person, as `kdeviced` starts one
/// for each on a device. With nothing recorded it starts no window, and its line of the log says
/// that.
///
/// Called `at_boot`, and at an app's install and launch, so a window whose parts were put there
/// since is there for the next app. Safe to call repeatedly: a `kuid` that is supervised already,
/// or that said this machine cannot show a window, is not started again.
async fn ensure_kuid_running(
    device_db: &SqlitePool,
    parts: WindowParts,
    for_one_person: bool,
    sidecar_states: &Arc<RwLock<HashMap<String, SidecarState>>>,
    surface_proxy: &Arc<SurfaceProxy>,
    quit: &Arc<tokio::sync::watch::Sender<bool>>,
    at_boot: bool,
) {
    let recorded = match kotton_device::config::db::get_key(device_db, "display-server.enabled").await {
        Ok(recorded) => recorded,
        // It may say `false`, so no window is started over it.
        Err(e) => {
            tracing::error!(error = %e, "whether to start the window cannot be read, so it is not started");
            return;
        }
    };
    if recorded.as_deref() == Some("false") {
        return;
    }
    if recorded.is_none() && for_one_person {
        if at_boot {
            tracing::info!("Kotton runs without its window: this daemon was started for one person, and no window was asked for");
        }
        return;
    }
    // Before the parts are looked at, so what a running window says of itself is left as it is.
    if sidecar_states.read().unwrap().get("kuid").is_some_and(|kuid| kuid.running || !kuid.enabled) {
        return;
    }
    let kuid_bin = match parts.whole() {
        Ok(kuid_bin) => kuid_bin,
        Err(missing) if recorded.is_some() => {
            sidecar_states.write().unwrap().entry("kuid".to_string()).or_insert_with(kuid_not_started);
            give_up("kuid", sidecar_states, format!("was not started, and Kotton runs without its window: {missing}"));
            return;
        }
        Err(missing) => {
            if at_boot {
                tracing::info!("Kotton runs without its window: {missing}");
            }
            return;
        }
    };
    tokio::spawn(supervise_kuid(
        kuid_bin,
        Arc::clone(sidecar_states),
        Arc::clone(surface_proxy),
        Arc::clone(quit),
    ));
}

/// What the names of the environment variables that Kotton's processes read start with, but for
/// kuid's own, `KUID_`.
const NOT_KUIDS: [&str; 7] = ["KOTTON_", "KUSERD_", "KHTTPD_", "KDEVICED_", "KQUICD_", "KSYNCD_", "KVAULTD_"];

/// The command that starts `kuid`, from an environment of the variables `named`. It is given none of
/// [`NOT_KUIDS`]: it reads none, and what it starts for a person is given what it has. Windows does
/// not tell the case of a name.
fn kuid_command(kuid: &Path, named: impl Iterator<Item = std::ffi::OsString>) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(kuid);
    leave_out_kottons(&mut command, named, &[]);
    command
}

/// Leave out of `command`'s environment every variable of those `named` that starts as one of
/// [`NOT_KUIDS`] or of `too` does.
fn leave_out_kottons(command: &mut tokio::process::Command, named: impl Iterator<Item = std::ffi::OsString>, too: &[&str]) {
    let is_kottons = |name: &std::ffi::OsString| {
        let name = name.as_encoded_bytes().to_ascii_uppercase();
        NOT_KUIDS.iter().chain(too).any(|start| name.starts_with(start.as_bytes()))
    };
    for name in named.filter(is_kottons) {
        command.env_remove(name);
    }
}

/// Run `kuid` ([`ensure_kuid_running`]) and see to its end, as `kotton_wire::kuid_ipc` states it
/// under *How the compositor ends*. Exponential backoff (1 s → 2 s → … → 60 s) on crash.
///
/// A clean exit (status 0) is the person closing Kotton's window, so it stops the daemon,
/// whether or not kuid said so first ([`CompositorEvent::QuitRequested`](kotton_wire::CompositorEvent)).
/// Status 4 ([`KUID_NO_WINDOW`](kotton_wire::kuid_ipc::KUID_NO_WINDOW)) is a machine that cannot
/// show a window: it is not started again, and the daemon runs on without it.
/// Any other exit is a failure of the compositor, which is started again; the front door then
/// asks again, or starts the desk again, of the one that attaches.
///
/// Not `#[cfg]`-split. The channel underneath it is a pair of pipes, and pipes
/// exist identically on both platforms, so there is one function — and no
/// guarantee is true on one platform and asserted on both, by construction
/// rather than by a guard.
async fn supervise_kuid(
    // A parameter for the reason `supervise_kinferd`'s is one: a test hands it a path.
    kuid_bin: PathBuf,
    sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
    surface_proxy: Arc<SurfaceProxy>,
    // What stops the daemon: see [`DeviceDaemon::quit`].
    quit: Arc<tokio::sync::watch::Sender<bool>>,
) {
    // kuid is told nothing about how to reach kuserd, because it has no reason
    // to reach it: the pair handed in below is the whole conversation, both
    // directions.
    //
    // There used to be a `KUSERD_ENDPOINT` here, and a long note about how it
    // came to be passed verbatim — kuid had derived the path itself and derived
    // it wrongly, joining an absolute path onto a directory and crash-looping on
    // a plausible-looking path nothing binds. The note ended by saying the end
    // state is no path at all. This is that state; the note is kept in the git
    // history rather than describing a variable that no longer exists.

    // One compositor at a time, also while a failed one waits to be started again.
    let Some(_only) = surface_proxy.supervise() else { return };
    tracing::info!("starting Kotton's window");

    let mut backoff = std::time::Duration::from_secs(1);
    let mut restart_count: u32 = 0;
    loop {
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut guard = sidecar_states.write().unwrap();
            let entry = guard.entry("kuid".to_string()).or_insert_with(kuid_not_started);
            entry.running = true;
            entry.pid = None;
            entry.restart_count = restart_count;
            entry.started_at = Some(now);
            // Why an earlier one was not started, which is no longer so.
            entry.failed = None;
        }

        // The surface channel is a pair of pipes made here, by the spawn. kuid
        // binds nothing and there is no path, so the only process that can speak
        // on it is the one holding the other end — us. That is why kuid has no
        // admission check: there is no question to ask, and no socket to
        // connect to.
        //
        // Two anonymous pipes, created by the spawn itself. `Stdio::piped()` is
        // the same mechanism the guest runner uses, and it is the reason there
        // is nothing to name: a pipe has no filesystem presence at all, so the
        // question of who may open it does not arise.
        //
        // Not a `socketpair`, which would be a Windows build error --
        // `std::os::unix::net::UnixStream::pair` and `tokio::net::unix` do not
        // exist there. A socket would buy nothing over a pair of pipes: the child reads stdin and writes stdout either way,
        // and this version needs no `try_clone`, no `OwnedFd` conversion, and no
        // reasoning about whether a child can rebuild a socket from a bare
        // descriptor. Every security property is unchanged, because they all
        // came from *handing the child its ends at spawn*, not from the socket.

        let mut command = kuid_command(&kuid_bin, std::env::vars_os().map(|(name, _)| name));
        command
            // Nothing is *added* to the environment here. A bootstrap token and an
            // endpoint used to go in, and between them they were kuid's entire
            // ability to act as a client of this daemon. Deleting the two variables
            // is what deleting that reach looks like at the spawn site.
            //
            // Kotton's own variables are left out of it, but for kuid's (`kuid_command`).
            // It is not `env_clear()`, and the difference is load-bearing: kuid
            // inherits the rest of this process's environment, which is how it sees the display
            // variables and `WSL_DISTRO_NAME` that decide which display server it
            // talks to and whether it draws its own window frame
            // (`wants_client_decorations`, `core/kuid/src/main.rs`). Anything added
            // here reaches the compositor, so add nothing without asking what it
            // lets the compositor do.
            //
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        let result = kotton_proc::spawn_serialised(&mut command);

        let mut child = match result {
            Ok(c) => c,
            Err(e) => {
                // Said as down, so the next install or launch may start it again
                // (`ensure_kuid_running`).
                give_up("kuid", &sidecar_states, format!("could not spawn: {e}"));
                return;
            }
        };

        // Attach before awaiting the child, so a surface event racing its
        // startup finds a channel rather than a missing one.
        match (child.stdin.take(), child.stdout.take()) {
            (Some(w), Some(r)) => surface_proxy.attach(w, r).await,
            _ => {
                give_up("kuid", &sidecar_states, "was spawned with no pipes".to_string());
                return;
            }
        }

        let result = child.wait().await;

        // The child is gone, so the pair is broken. Drop our end so a caller
        // gets a clear failure rather than writing into a dead socket.
        surface_proxy.detach().await;

        {
            let mut guard = sidecar_states.write().unwrap();
            if let Some(state) = guard.get_mut("kuid") {
                state.running = false;
                state.pid = None;
            }
        }

        match result {
            Ok(status) if status.success() => {
                tracing::info!("kuid exited cleanly: the window was closed, so the daemon stops");
                quit.send_replace(true);
                return;
            }
            Ok(status) if status.code() == Some(kotton_wire::kuid_ipc::KUID_NO_WINDOW) => {
                tracing::warn!("this machine cannot show a window, so Kotton runs without one; the terminal works as before");
                if let Some(state) = sidecar_states.write().unwrap().get_mut("kuid") {
                    state.enabled = false;
                    state.failed = Some("said that this machine cannot show a window".to_string());
                }
                return;
            }
            Ok(status) => {
                restart_count += 1;
                tracing::warn!(
                    code = ?status.code(),
                    "kuid exited unexpectedly; restarting in {backoff:?}"
                );
            }
            Err(e) => {
                restart_count += 1;
                tracing::warn!(
                    error = %e,
                    "kuid failed to spawn; retrying in {backoff:?}"
                );
            }
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
    }
}

// -- kinferd supervision ------------------------------------------------------

/// Spawn and supervise the `kinferd` inference runtime.
///
/// The same shape as [`supervise_kuid`] and for the same reason: the channel is
/// a pair of pipes made *by this spawn*, so there is no path, nothing for a
/// third process to open, and no admission check to write. A model server on a
/// loopback port is refused as the design — a port on the loopback interface is
/// reachable by every process of that user — and that refusal is only worth
/// anything if the daemon's own runtime does not quietly take it.
///
/// **The environment is cleared** — `.env_clear()` on the spawn below, not just
/// an absence of `.env()` calls. `kinferd` is told nothing about how to reach
/// `kuserd`, because the pair handed in below is the whole conversation, both
/// directions. Nothing about a session, a user or a key goes in, and nothing
/// `kuserd` itself was started with is passed along.
///
/// One cost, stated because it is invisible otherwise: `kinferd` reads
/// `RUST_LOG` through `EnvFilter::try_from_default_env`, so with the environment
/// cleared that lookup always fails and the sidecar logs at its own default
/// (`kinferd=info,warn`). Raising its verbosity means changing that default, not
/// exporting a variable. Forwarding the one variable was the alternative and was
/// not taken: "no environment" that a reader can check against a single line is
/// worth more than a log filter, and this is the one process in the tree that
/// parses a file an attacker may have written.
///
/// Exponential backoff (1 s → 2 s → … → 60 s) on crash; a clean exit (status 0)
/// stops supervision. A weights file is untrusted input, so a crash here is the
/// expected failure mode rather than a surprise — and it is a crash of a keyless
/// process, which is what the separation bought.
///
/// **And an unclean exit is written down.** The child's stderr is piped and
/// drained, and the last line it said goes into `SidecarState.failed` beside its
/// exit code — because the failure this supervisor most needs to survive is a
/// refused frame, which `kinferd` reports on stderr and nowhere else.
/// Containment that ends in silence is half a design: the person is told how
/// long and how many, and that needs the daemon to know the runtime stopped and
/// why.
///
/// # Why the binary is a parameter, and why this is public
///
/// The other `supervise_*` functions call `sidecar_bin` themselves, which
/// resolves a name beside the *current* executable. That is right for a daemon
/// and unusable from a test, whose current executable is a hashed binary under
/// `target/debug/deps`. Resolving once at the call site and handing the path
/// down is the move the daemon's constructor makes for the sandbox —
/// *which process is this* becomes a thing the caller holds rather than an
/// ambient fact re-derived at every spawn.
///
/// Public so a test can prove the pipe by running **this** function, not a copy
/// of it: a supervisor exercised only by a re-implementation of itself proves the
/// re-implementation. No case in this repository's suite does, since it builds no
/// `kinferd` (kottonllc/kotton#24, #16).
pub async fn supervise_kinferd(
    kinferd_bin: PathBuf,
    sidecar_states: Arc<RwLock<HashMap<String, SidecarState>>>,
    infer_proxy: Arc<InferProxy>,
) {
    let mut backoff = std::time::Duration::from_secs(1);
    let mut restart_count: u32 = 0;
    loop {
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut guard = sidecar_states.write().unwrap();
            let entry = guard.entry("kinferd".to_string()).or_insert(SidecarState {
                enabled: true,
                running: false,
                pid: None,
                port: None,
                restart_count: 0,
                started_at: None,
                failed: None,
                acts_for: None,
            });
            entry.running = true;
            entry.pid = None;
            entry.restart_count = restart_count;
            entry.started_at = Some(now);
        }

        let mut command = tokio::process::Command::new(&kinferd_bin);
        command
            // Cleared, not merely unset: without this the child inherits every
            // variable `kuserd` holds, and "no environment" above would be a
            // claim the code did not keep. Nothing in the
            // process tree is a capability by itself, but an operator's exported
            // secret is not this process's business, and a promise a reader can
            // check against one line is worth more than one they cannot.
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            // Piped rather than inherited, because this is where the child says
            // *why* it stopped. Every line is re-emitted through the daemon's
            // own logging below, so nothing a person could read before is lost;
            // what is gained is that the last one is still in hand when the exit
            // status arrives.
            .stderr(std::process::Stdio::piped());

        // The operating system's half of the weights parser's confinement
        // (`docs/design/processes.md`). Everything above is
        // what this process is *given*; this is what it may reach, and the
        // answer is its own program and nothing else. The weights arrive as
        // `Load` frames down the pipe already attached, so `kinferd` needs no
        // path at all — which is why its profile is two lines and why that was
        // worth checking before a backend was chosen rather than after.
        if let Err(e) = kotton_proc::confine(
            &mut command,
            &kotton_proc::Profile::nothing("kinferd").executing(&kinferd_bin),
        ) {
            // Not a warning and not a fallback. An engine that cannot be
            // confined does not run, and that is the whole of why the
            // `Unsupported` variant exists.
            give_up("kinferd", &sidecar_states, format!("is not confined: {e}"));
            return;
        }

        let result = kotton_proc::spawn_serialised(&mut command);

        let mut child = match result {
            Ok(c) => c,
            Err(e) => {
                give_up("kinferd", &sidecar_states, format!("could not spawn: {e}"));
                return;
            }
        };

        if let Some(state) = sidecar_states.write().unwrap().get_mut("kinferd") {
            state.pid = child.id();
        }

        // Attach before awaiting the child, so a question racing its startup
        // finds a channel rather than a missing one.
        match (child.stdin.take(), child.stdout.take()) {
            (Some(w), Some(r)) => infer_proxy.attach(w, r).await,
            _ => {
                give_up(
                    "kinferd",
                    &sidecar_states,
                    "spawn returned no pipes".to_string(),
                );
                return;
            }
        }

        // Drain stderr as it is written, not after the child exits. A pipe
        // nobody reads fills, and a child that blocks writing to it never
        // reaches the exit whose status this loop is waiting for — the deadlock
        // is silent and looks like a hung sidecar.
        let last_line = Arc::new(std::sync::Mutex::new(String::new()));
        let drain = child.stderr.take().map(|stderr| {
            let last_line = Arc::clone(&last_line);
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = tokio::io::BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    // Re-emitted so piping it costs a reader nothing, and
                    // through `tracing` rather than to raw stderr so it is
                    // escaped and attributed to the child that said it.
                    tracing::info!(sidecar = "kinferd", "{line}");
                    let kept: String = line.chars().take(STDERR_REASON_MAX).collect();
                    *last_line.lock().unwrap() = kept;
                }
            })
        });

        let result = child.wait().await;

        // The child is gone, so its stderr is at EOF and the drain is about to
        // finish. Bounded anyway: a supervisor that can be made to wait forever
        // by a child that will not close a descriptor is a supervisor a child
        // can switch off.
        if let Some(drain) = drain {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), drain).await;
        }
        let last_line = last_line.lock().unwrap().clone();

        // What **this end** refused, if it refused anything. Taken before the
        // next spawn, because it explains the exit that just happened and
        // nothing after it.
        //
        // This is the half the exit code cannot carry. Refusing a frame from the
        // runtime drops the daemon's end of the pair, which closes the child's
        // stdin, so the child reads end-of-stream and exits **0** — and 0 is how
        // a sidecar says it was asked to stop. Read on its own, that status sent
        // supervision home with nothing recorded, which is exactly the scenario
        // the weights parser is put in its own process to survive: a
        // parser made to emit one bad byte would end inference for the daemon's
        // lifetime, unreported.
        let refused = infer_proxy.take_refusal();

        // The child is gone, so the pair is broken. Drop our end so a caller
        // gets a clear failure rather than writing into a dead pipe.
        infer_proxy.detach().await;

        {
            let mut guard = sidecar_states.write().unwrap();
            if let Some(state) = guard.get_mut("kinferd") {
                state.running = false;
                state.pid = None;
            }
        }

        match result {
            // A clean exit stops supervision — but only when nothing on this end
            // caused it. `refused.is_none()` is the whole of that condition, and
            // it is load-bearing: a refusal here produces a status of 0, and
            // reading the status alone cannot tell *it was asked to stop* from
            // *it said something this end would not accept*.
            Ok(status) if status.success() && refused.is_none() => {
                tracing::info!("kinferd exited cleanly; stopping supervision");
                return;
            }
            // Everything else is a failure to **report**. Either the runtime
            // refused what the daemon sent — undecodable, or over the frame
            // ceiling — and said so on stderr before exiting non-zero, or the
            // daemon refused what the runtime sent and closed the pair. The person
            // is told how long and how many, which needs the daemon
            // to know the runtime stopped and why.
            Ok(status) => {
                restart_count += 1;
                let code = status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "a signal".to_string());
                // A refusal on this end explains the exit better than the status
                // does, so it is preferred to both the status and the child's
                // own last words.
                let reason = match (&refused, last_line.is_empty()) {
                    (Some(refusal), _) => format!(
                        "exited with status {code} because this end refused what it sent: {refusal}"
                    ),
                    (None, true) => {
                        format!("exited with status {code} and said nothing on stderr")
                    }
                    (None, false) => format!("exited with status {code}: {last_line}"),
                };
                note_failure("kinferd", &sidecar_states, reason);
                tracing::warn!("kinferd restarting in {backoff:?}");
            }
            Err(e) => {
                restart_count += 1;
                note_failure(
                    "kinferd",
                    &sidecar_states,
                    format!("could not be waited on: {e}"),
                );
                tracing::warn!("kinferd retrying in {backoff:?}");
            }
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(60));
    }
}

#[cfg(test)]
mod unlock_tests;

#[cfg(test)]
mod first_drive_tests;

/// **kuserd's door admits its own uid and no other**: another uid, root when this
/// is not root, and a caller the kernel did not name are refused at accept.
#[cfg(all(test, unix))]
#[test]
fn the_door_admits_its_own_uid_and_no_other() {
    use kotton_ipc::{Caller, OsUserId};
    let me = kotton_ipc::own_uid();
    let at = |user| Caller { user, pid: Some(1), gid: None };
    assert_eq!(ADMITS, PeerUsers::OwnUser);
    assert!(ADMITS.require(&at(OsUserId::Uid(me))).is_ok());
    let other = ADMITS.require(&at(OsUserId::Uid(me.wrapping_add(1)))).unwrap_err();
    assert_eq!(other.kind(), std::io::ErrorKind::PermissionDenied);
    if me != 0 {
        assert!(ADMITS.require(&at(OsUserId::Uid(0))).is_err(), "root was admitted");
    }
    assert!(ADMITS.require(&Caller::anonymous()).is_err(), "an unnamed caller was admitted");
}

/// **`KOTTON_SECRETS` chooses nothing.** Unset and `file` start; anything else is refused by
/// the variable's name and with the way on, and its value is not said.
#[cfg(test)]
#[test]
fn kotton_secrets_is_refused_by_name_unless_it_says_file() {
    let answered = |set: Option<&str>| refuse_unless_secrets_is_file(set.map(std::ffi::OsStr::new));
    assert!(answered(None).is_ok(), "unset is refused");
    assert!(answered(Some("file")).is_ok(), "`file` is refused");
    for set in ["keychain", "FILE", "", "memory-zz"] {
        let said = answered(Some(set)).expect_err("anything else starts").to_string();
        assert!(said.starts_with("KOTTON_SECRETS is set") && said.contains("unset KOTTON_SECRETS"), "{set:?}: {said}");
        assert!(set.len() < 5 || !said.contains(set), "the value is said: {said}");
    }
}

/// **An earlier build's `system/secrets.json` is removed from a person's device and left at a
/// vault**, whose rows name an operator, and where the rows do not answer.
#[cfg(test)]
#[tokio::test]
async fn an_earlier_builds_file_goes_from_a_persons_device_and_stays_at_a_vault() {
    let dir = tempfile::tempdir().unwrap();
    let db = crate::event_log::open_machine_db(&dir.path().join("system").join("agent.db")).await.unwrap();
    let file = dir.path().join("system").join("secrets.json");

    std::fs::write(&file, "not a store").unwrap();
    remove_an_earlier_builds_file(dir.path(), &db).await;
    assert!(!file.exists(), "the file stayed on a person's device");

    std::fs::write(&file, "not a store").unwrap();
    kotton_peer::daemon::db::enrol_operator_key(&db, &[7; 32]).await.unwrap();
    remove_an_earlier_builds_file(dir.path(), &db).await;
    assert!(file.exists(), "a vault's file was removed");

    kotton_record::close_sqlite(&db).await;
    remove_an_earlier_builds_file(dir.path(), &db).await;
    assert!(file.exists(), "a file was removed where the rows did not answer");
}

#[cfg(test)]
mod set_lock_policy_tests;

#[cfg(test)]
mod message_open_tests;

#[cfg(test)]
mod revoke_device_tests;

#[cfg(test)]
mod peer_key_tests;

#[cfg(test)]
mod claim_request_tests;

#[cfg(test)]
mod kind_door_tests;

#[cfg(test)]
mod standing_tests;

#[cfg(test)]
mod store_lock_tests;

#[cfg(test)]
mod co_member_tests;

#[cfg(test)]
mod ceremony_ends_tests;

#[cfg(test)]
mod what_the_daemon_starts {
    use super::*;
    #[cfg(unix)]
    use super::front_door_tests::Log;

    /// The one place a binary is looked for is the daemon's own directory, by its
    /// name with the platform's suffix, whether or not a file is there: a search
    /// elsewhere would have to be asked for, and nothing here asks.
    #[test]
    fn a_binary_is_looked_for_beside_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = dir.path().canonicalize().unwrap();
        let file = format!("kotton-runner{}", std::env::consts::EXE_SUFFIX);
        let kuserd = dir.path().join("kuserd");
        std::fs::write(&kuserd, b"").unwrap();
        assert_eq!(beside(Ok(kuserd), "kotton-runner").unwrap(), resolved.join(&file));

        let here = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert_eq!(beside_the_daemon("kotton-runner").unwrap(), here.parent().unwrap().join(file));
    }

    /// **The sync helper is started once, however often it is asked for**: not while its person has no
    /// node, once when they have, and again only after it has ended.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_sync_helper_is_started_once_however_often_it_is_asked_for() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tempfile::tempdir().unwrap();
        let daemon = store_lock_tests::created_then_booted(base.path(), &["ana"]).await;
        let (program, starts, ends) = (base.path().join("a-helper"), base.path().join("starts"), base.path().join("ends"));
        let script = format!("#!/bin/sh\necho start >> '{}'\nwhile [ ! -e '{}' ]; do sleep 0.02; done\n", starts.display(), ends.display());
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        daemon.keep_level_with(program);
        let ctx = daemon.agent_context();
        let started = || std::fs::read_to_string(&starts).unwrap_or_default().lines().count();
        let asked_thrice = || async { tokio::join!(ensure_ksyncd(&ctx, "ana"), ensure_ksyncd(&ctx, "ana"), ensure_ksyncd(&ctx, "ana")) };
        let comes = |what: &'static str, is: Box<dyn Fn() -> bool>| async move {
            let waits = async {
                while !is() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(30), waits).await.expect(what);
        };
        asked_thrice().await;
        assert!(!ctx.sidecar_states.read().unwrap().contains_key("ksyncd"), "she has no node");

        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[4; 32]));
        kotton_peer::daemon::db::insert_paired_node(&daemon.db, "host", "ana", &key, "[]", 0, None).await.unwrap();
        ensure_ksyncd(&ctx, "ben").await;
        assert!(!ctx.sidecar_states.read().unwrap().contains_key("ksyncd"), "it acts for the one person loaded");
        asked_thrice().await;
        let at = starts.clone();
        comes("it starts", Box::new(move || at.exists())).await;
        asked_thrice().await;
        assert_eq!(started(), 1);
        assert!(ctx.sidecar_states.read().unwrap()["ksyncd"].running);

        std::fs::write(&ends, "").unwrap();
        let states = Arc::clone(&ctx.sidecar_states);
        comes("it ends", Box::new(move || states.read().unwrap()["ksyncd"].acts_for.is_none())).await;
        asked_thrice().await;
        let states = Arc::clone(&ctx.sidecar_states);
        comes("it ends again", Box::new(move || states.read().unwrap()["ksyncd"].acts_for.is_none())).await;
        assert_eq!(started(), 2);
    }

    /// A daemon started through a symlink looks beside its own file, not beside
    /// the link.
    #[cfg(unix)]
    #[test]
    fn a_daemon_started_through_a_link_looks_beside_its_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let (installed, linked) = (dir.path().join("installed"), dir.path().join("bin"));
        std::fs::create_dir(&installed).unwrap();
        std::fs::create_dir(&linked).unwrap();
        std::fs::write(installed.join("kuserd"), b"").unwrap();
        std::os::unix::fs::symlink(installed.join("kuserd"), linked.join("kuserd")).unwrap();

        let found = beside(Ok(linked.join("kuserd")), "kotton-runner").unwrap();
        assert_eq!(found, installed.canonicalize().unwrap().join("kotton-runner"));
    }

    /// A daemon that cannot say where it is gets an error naming what it looked
    /// for, and no name a search could resolve.
    #[test]
    fn a_daemon_that_cannot_say_where_it_is_starts_nothing() {
        let unread = beside(Err(io::Error::other("no /proc")), "kotton-runner").unwrap_err().to_string();
        assert!(unread.contains("kotton-runner") && unread.contains("no /proc"), "{unread}");
        assert!(beside(Ok("kuserd".into()), "kotton-runner").is_err(), "a bare name was looked beside");
        assert!(beside(Ok("bin/kuserd".into()), "kotton-runner").is_err(), "a relative path was looked beside");
        let gone = tempfile::tempdir().unwrap().path().join("kuserd");
        assert!(beside(Ok(gone), "kotton-runner").is_err(), "a file that is not there was looked beside");
    }

    /// A compositor that could not be spawned is not running, and its state says
    /// why, so the next launch may start it.
    #[tokio::test]
    async fn a_kuid_that_did_not_spawn_is_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        supervise_kuid(dir.path().join("kuid"), Arc::clone(&states), Arc::new(SurfaceProxy::new()), Arc::clone(&quit)).await;
        assert!(!*quit.borrow(), "a window that never was is not one the person closed");

        let states = states.read().unwrap();
        let kuid = states.get("kuid").expect("its state is kept");
        assert!(!kuid.running, "a kuid that never ran is said to run");
        assert!(kuid.failed.as_deref().is_some_and(|why| why.contains("could not spawn")), "{:?}", kuid.failed);
    }

    /// **A kuid that exits with status 0 stops the daemon, and one that exits with another is
    /// started again.** This one exits 3 the first time it runs and 0 the second, so the daemon
    /// is stopped once and by the second, and each run had a channel attached.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kuid_that_exits_cleanly_stops_the_daemon_and_one_that_fails_is_started_again() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (kuid, ran) = (dir.path().join("kuid"), dir.path().join("ran"));
        std::fs::write(&kuid, format!("#!/bin/sh\n[ -e '{0}' ] && exit 0\n: > '{0}'\nexit 3\n", ran.display())).unwrap();
        std::fs::set_permissions(&kuid, std::fs::Permissions::from_mode(0o700)).unwrap();

        let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
        let surface = Arc::new(SurfaceProxy::new());
        let attachments = surface.attachments();
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        let supervised = supervise_kuid(kuid, Arc::clone(&states), Arc::clone(&surface), Arc::clone(&quit));
        tokio::time::timeout(std::time::Duration::from_secs(30), supervised)
            .await
            .expect("supervision went on past a clean exit");

        assert!(*quit.borrow(), "the window was closed and the daemon was not stopped");
        assert_eq!(*attachments.borrow(), 2, "the kuid that failed was not started again");
        assert_eq!(states.read().unwrap()["kuid"].restart_count, 1);
    }

    /// **The compositor is started without Kotton's own environment variables**, and with every other,
    /// its own among them.
    #[test]
    fn a_kuid_is_given_no_variable_of_kottons_but_its_own() {
        let given = ["KOTTON_SECRETS", "kotton_base_dir", "KUSERD_IPC_SOCKET", "KHTTPD_X", "KDEVICED_IPC_NAME", "KQUICD_ALLOW"];
        let kept = ["KUID_DECORATIONS", "DISPLAY", "WAYLAND_DISPLAY", "WSL_DISTRO_NAME", "RUST_LOG", "PATH", "MY_KOTTON_"];
        let named = given.iter().chain(&kept).map(std::ffi::OsString::from);
        let command = kuid_command("kuid".as_ref(), named);
        let mut left_out: Vec<_> = command.as_std().get_envs().map(|(name, value)| (name.to_str().unwrap(), value)).collect();
        left_out.sort();
        let mut expected = given.map(|name| (name, None));
        expected.sort();
        assert_eq!(left_out, expected);
    }

    /// A `kuid` at `dir` that says it ran and exits with `status`, and a desk beside it.
    #[cfg(unix)]
    fn a_window_in(dir: &Path, status: i32) -> WindowParts {
        use std::os::unix::fs::PermissionsExt as _;
        let kuid = dir.join("kuid");
        std::fs::write(&kuid, format!("#!/bin/sh\necho >> '{}'\nexit {status}\n", dir.join("ran").display())).unwrap();
        std::fs::set_permissions(&kuid, std::fs::Permissions::from_mode(0o700)).unwrap();
        let desk = dir.join("desk");
        std::fs::create_dir_all(&desk).unwrap();
        for part in ["app.wasm", "manifest.toml"] {
            std::fs::write(desk.join(part), b"").unwrap();
        }
        WindowParts { kuid, desk, display: true }
    }

    /// How many times the `kuid` of [`a_window_in`] ran.
    #[cfg(unix)]
    fn runs(dir: &Path) -> usize {
        std::fs::read(dir.join("ran")).map_or(0, |ran| ran.len())
    }

    /// The device's settings, with the switch recorded as `switch`.
    #[cfg(unix)]
    async fn settings(switch: Option<&str>) -> SqlitePool {
        let db = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE device_config (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&db).await.unwrap();
        if let Some(value) = switch {
            sqlx::query("INSERT INTO device_config VALUES ('display-server.enabled', ?)").bind(value).execute(&db).await.unwrap();
        }
        db
    }

    /// **A kuid that exits with status 4 says that this machine shows no window.** It is not
    /// started again, by its supervisor or by a later launch, and the daemon runs on.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kuid_that_can_show_no_window_is_not_started_again_and_the_daemon_runs_on() {
        let dir = tempfile::tempdir().unwrap();
        let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
        let surface = Arc::new(SurfaceProxy::new());
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        let WindowParts { kuid, .. } = a_window_in(dir.path(), kotton_wire::kuid_ipc::KUID_NO_WINDOW);
        let supervised = supervise_kuid(kuid, Arc::clone(&states), Arc::clone(&surface), Arc::clone(&quit));
        tokio::time::timeout(std::time::Duration::from_secs(30), supervised).await.expect("it was started again");
        assert!(!*quit.borrow(), "the daemon was stopped, and nobody closed a window");
        {
            let states = states.read().unwrap();
            let kuid = &states["kuid"];
            assert!(!kuid.running && !kuid.enabled && kuid.restart_count == 0);
            assert!(kuid.failed.as_deref().is_some_and(|why| why.contains("cannot show a window")), "{:?}", kuid.failed);
        }

        let parts = a_window_in(dir.path(), 0);
        ensure_kuid_running(&settings(None).await, parts, false, &states, &surface, &quit, false).await;
        assert!(!states.read().unwrap()["kuid"].running, "a launch started it again");
        assert_eq!(runs(dir.path()), 1);
    }

    /// One compositor is supervised at a time, though the one that is has failed and waits to be
    /// started again, and so does not run.
    #[cfg(unix)]
    #[tokio::test]
    async fn one_kuid_is_supervised_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
        let surface = Arc::new(SurfaceProxy::new());
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        let waits = surface.supervise().expect("none is supervised yet");
        let again = || {
            let kuid = a_window_in(dir.path(), 0).kuid;
            supervise_kuid(kuid, Arc::clone(&states), Arc::clone(&surface), Arc::clone(&quit))
        };
        again().await;
        assert_eq!(runs(dir.path()), 0, "a second was started beside it");
        drop(waits);
        again().await;
        assert_eq!(runs(dir.path()), 1);
    }

    /// **The window is started where it can be, unless it is switched off.** With nothing
    /// recorded, and with `true`, a whole set of parts starts it; `false` starts none. With
    /// one part missing none is started: nothing recorded says no more of it on the readout, and
    /// `true` is answered there with what is missing.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_window_is_started_where_it_can_be_unless_it_is_switched_off() {
        let states = || -> Arc<RwLock<HashMap<String, SidecarState>>> { Default::default() };
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        for (switch, starts) in [(None, true), (Some("true"), true), (Some("false"), false)] {
            let dir = tempfile::tempdir().unwrap();
            let (states, surface) = (states(), Arc::new(SurfaceProxy::new()));
            let db = settings(switch).await;
            let quit = Arc::new(tokio::sync::watch::Sender::new(false));
            let mut closed = quit.subscribe();
            ensure_kuid_running(&db, a_window_in(dir.path(), 0), false, &states, &surface, &quit, true).await;
            if starts {
                let ran = closed.wait_for(|closed| *closed);
                tokio::time::timeout(std::time::Duration::from_secs(30), ran).await.expect("it was started").unwrap();
            }
            assert_eq!(runs(dir.path()), usize::from(starts), "{switch:?}");
            assert_eq!(states.read().unwrap().contains_key("kuid"), starts, "{switch:?}");
        }

        for missing in ["kuid", "app.wasm", "manifest.toml", "DISPLAY"] {
            for switch in [None, Some("true"), Some("false")] {
                let dir = tempfile::tempdir().unwrap();
                let (states, surface) = (states(), Arc::new(SurfaceProxy::new()));
                let mut parts = a_window_in(dir.path(), 0);
                match missing {
                    "kuid" => std::fs::remove_file(dir.path().join("kuid")).unwrap(),
                    "DISPLAY" => parts.display = false,
                    part => std::fs::remove_file(parts.desk.join(part)).unwrap(),
                }
                ensure_kuid_running(&settings(switch).await, parts, false, &states, &surface, &quit, true).await;
                assert_eq!(runs(dir.path()), 0, "{switch:?} without {missing}");
                let states = states.read().unwrap();
                let said = states.get("kuid").and_then(|kuid| kuid.failed.as_deref());
                assert_eq!(said.is_some(), switch == Some("true"), "{switch:?} without {missing}: {said:?}");
                assert!(said.is_none_or(|why| why.contains(missing)), "without {missing}: {said:?}");
                assert!(states.get("kuid").is_none_or(|kuid| !kuid.running));
            }
        }
        assert!(!*quit.borrow());
    }

    /// **A daemon started for one named person starts a window only where one is asked for.** With
    /// nothing recorded it starts none and says so in its log; with `true` it starts one.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_for_one_person_starts_a_window_only_where_one_is_asked_for() {
        for (switch, starts) in [(None, false), (Some("true"), true), (Some("false"), false)] {
            let dir = tempfile::tempdir().unwrap();
            let log = Log::default();
            let _logging = log.subscribe();
            let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
            let surface = Arc::new(SurfaceProxy::new());
            let quit = Arc::new(tokio::sync::watch::Sender::new(false));
            let mut closed = quit.subscribe();
            let parts = a_window_in(dir.path(), 0);
            ensure_kuid_running(&settings(switch).await, parts, true, &states, &surface, &quit, true).await;
            if starts {
                let ran = closed.wait_for(|closed| *closed);
                tokio::time::timeout(std::time::Duration::from_secs(30), ran).await.expect("it was started").unwrap();
            }
            assert_eq!(runs(dir.path()), usize::from(starts), "{switch:?}");
            assert_eq!(states.read().unwrap().contains_key("kuid"), starts, "{switch:?}");
            let said = log.read();
            assert_eq!(said.contains("this daemon was started for one person"), switch.is_none(), "{switch:?}: {said}");
        }
    }

    /// A switch that cannot be read may say `false`, so no window is started, and the log says why.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_switch_that_cannot_be_read_starts_no_window() {
        let dir = tempfile::tempdir().unwrap();
        let log = Log::default();
        let _logging = log.subscribe();
        let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        let surface = Arc::new(SurfaceProxy::new());
        let no_settings = SqlitePool::connect("sqlite::memory:").await.unwrap();
        ensure_kuid_running(&no_settings, a_window_in(dir.path(), 0), false, &states, &surface, &quit, true).await;
        assert!(surface.supervise().is_some(), "a window was started");
        assert!(states.read().unwrap().is_empty());
        assert!(log.read().contains("whether to start the window cannot be read, so it is not started"), "{}", log.read());
    }

    /// **What the readout says of a window that was not started goes once one is.** Its parts are
    /// missing at first and are there at a later launch; and a launch that finds one of them gone
    /// says nothing of the window that is running.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_window_that_is_started_is_no_longer_said_not_to_have_been() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let states: Arc<RwLock<HashMap<String, SidecarState>>> = Default::default();
        let surface = Arc::new(SurfaceProxy::new());
        let mut attachments = surface.attachments();
        let quit = Arc::new(tokio::sync::watch::Sender::new(false));
        let mut closed = quit.subscribe();
        let db = settings(Some("true")).await;
        let kuid_now = || {
            let states = states.read().unwrap();
            (states["kuid"].running, states["kuid"].failed.clone())
        };

        let mut parts = a_window_in(dir.path(), 0);
        // It runs until its channel ends or `stop` is there.
        let stop = dir.path().join("stop");
        std::fs::write(&parts.kuid, format!("#!/bin/sh\nuntil [ -e '{}' ]; do sleep 0.05; done\n", stop.display())).unwrap();
        std::fs::set_permissions(&parts.kuid, std::fs::Permissions::from_mode(0o700)).unwrap();
        parts.display = false;
        ensure_kuid_running(&db, parts.clone(), false, &states, &surface, &quit, true).await;
        assert!(matches!(kuid_now(), (false, Some(why)) if why.contains("was not started")));

        parts.display = true;
        ensure_kuid_running(&db, parts.clone(), false, &states, &surface, &quit, false).await;
        let attached = attachments.wait_for(|attached| *attached == 1);
        tokio::time::timeout(std::time::Duration::from_secs(30), attached).await.expect("it was started").unwrap();
        assert_eq!(kuid_now(), (true, None));

        parts.display = false;
        ensure_kuid_running(&db, parts, false, &states, &surface, &quit, false).await;
        assert_eq!(kuid_now(), (true, None), "a running window was said not to have been started");

        std::fs::write(stop, b"").unwrap();
        let ended = closed.wait_for(|closed| *closed);
        tokio::time::timeout(std::time::Duration::from_secs(30), ended).await.expect("it ended").unwrap();
    }

    /// **A daemon starts its window as it starts, asked by nobody**, and one that has none to
    /// start, or that serves one named person, says so in its log and serves on.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_starts_its_window_as_it_starts_and_says_where_it_runs_without_one() {
        use std::os::unix::fs::PermissionsExt as _;
        for (display, person, without) in [
            (true, None, None),
            (false, None, Some("no display")),
            (true, Some("did:key:z6MkAna"), Some("this daemon was started for one person")),
        ] {
            // Short, so a socket in it fits, and this user's alone, or none is bound in it.
            let dir = tempfile::tempdir_in("/tmp").unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let log = Log::default();
            let _logging = log.subscribe();
            let mut parts = a_window_in(dir.path(), 0);
            parts.display = display;
            let door = IpcEndpoint::UnixSocket(dir.path().join("kuserd.sock"));
            let secrets = Arc::new(kotton_secret::MemorySecrets::new());
            let supervision = Supervision { principal: person.map(str::to_string), kdeviced: None };
            let daemon =
                DeviceDaemon::new_supervised(dir.path().to_owned(), door, secrets, RelayChoice::None, supervision)
                    .await
                    .unwrap();
            let daemon = Arc::new(daemon.with_window(parts));
            let mut serving = tokio::spawn(Arc::clone(&daemon).run());
            // The window that is there closes at once, which stops the daemon.
            let stopped = tokio::time::timeout(std::time::Duration::from_secs(60), async {
                loop {
                    tokio::select! {
                        ended = &mut serving => break ended.unwrap().unwrap(),
                        () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
                    }
                    if without.is_some_and(|why| log.read().contains(&format!("Kotton runs without its window: {why}"))) {
                        daemon.quit();
                    }
                }
            });
            stopped.await.expect("no window was started as the daemon started, or its log does not say why");
            assert_eq!(runs(dir.path()), usize::from(without.is_none()), "{without:?}");
            assert_eq!(log.read().contains("Kotton runs without its window"), without.is_some(), "{without:?}");
        }
    }

    /// **A copy an earlier daemon left of a file open outside is gone once the next is made**, which is
    /// before it serves anybody.
    #[tokio::test]
    async fn a_daemon_is_made_with_no_copy_left_outside() {
        let dir = tempfile::tempdir().unwrap();
        let left = dir.path().join("outside").join("5f0c").join("91ab");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::write(left.join("letter.pdf"), "left").unwrap();
        #[cfg(unix)]
        let door = IpcEndpoint::UnixSocket(dir.path().join("kuserd.sock"));
        #[cfg(windows)]
        let door = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        let supervision = Supervision { principal: None, kdeviced: None };
        let daemon = DeviceDaemon::new_supervised(dir.path().to_owned(), door, secrets, RelayChoice::None, supervision).await.unwrap();
        assert!(!dir.path().join("outside").join("5f0c").exists());
        daemon.shutdown().await;
    }

    /// A display is one of two variables set to something on Linux, and is taken to be there on
    /// Windows and macOS.
    #[test]
    fn a_display_is_there_where_either_variable_names_one() {
        for (set, there) in [(&[][..], false), (&["DISPLAY"], true), (&["WAYLAND_DISPLAY"], true)] {
            assert_eq!(a_display_is_there(true, |name| set.contains(&name)), there, "{set:?}");
            assert!(a_display_is_there(false, |name| set.contains(&name)));
        }
    }
}

#[cfg(test)]
mod kquicd_spawn {
    use super::kquicd_command;
    use kotton_device::config::ops::QuicGateway;

    /// What the command sets each of the gateway's three variables to: `None` where it is
    /// removed from what the child inherits.
    fn handed(command: &tokio::process::Command) -> Vec<(String, Option<String>)> {
        let mut handed: Vec<_> = command
            .as_std()
            .get_envs()
            .filter(|(k, _)| k.to_str().is_some_and(|k| k.starts_with("KQUICD_") && k != "KQUICD_BOOTSTRAP_TOKEN"))
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned())))
            .collect();
        handed.sort();
        handed
    }

    /// **Where the gateway listens and whom it admits are handed at spawn and from nowhere
    /// else.** With the device configuration read, the port and bind it holds are set and an
    /// allow value it does not hold is removed; with none read, all three are removed from
    /// what the child would inherit, so the gateway does not start.
    #[test]
    fn port_bind_and_allow_are_handed_at_spawn_and_from_nowhere_else() {
        let unread = kquicd_command("kquicd".as_ref(), "t", "KUSERD_IPC_SOCKET", "s", None);
        assert_eq!(
            handed(&unread),
            [("KQUICD_ALLOW".into(), None), ("KQUICD_BIND".into(), None), ("KQUICD_PORT".into(), None)],
            "with no configuration read, one of the three could be inherited"
        );

        let gateway = QuicGateway { enabled: true, port: 4433, bind: "loopback".into(), allow: None };
        let read = kquicd_command("kquicd".as_ref(), "t", "KUSERD_IPC_SOCKET", "s", Some(&gateway));
        assert_eq!(
            handed(&read),
            [
                ("KQUICD_ALLOW".into(), None),
                ("KQUICD_BIND".into(), Some("loopback".into())),
                ("KQUICD_PORT".into(), Some("4433".into())),
            ]
        );

        let gateway = QuicGateway { allow: Some("10.0.0.0/8".into()), ..gateway };
        let read = kquicd_command("kquicd".as_ref(), "t", "KUSERD_IPC_SOCKET", "s", Some(&gateway));
        assert!(handed(&read).contains(&("KQUICD_ALLOW".into(), Some("10.0.0.0/8".into()))));
    }
}
