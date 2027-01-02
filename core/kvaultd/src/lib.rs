// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kvaultd` — the vault: the node a person rents to keep their data (RFC-0084).
//!
//! It keeps sealed packs it cannot open, admits the person's devices — the one
//! that enrolled it, and each other one the identity introduces under its
//! signature (`devices`) — holds the
//! sealed recovery copy a phrase-only device needs, and reserves at the person's
//! relay so they are reachable when nothing of theirs is awake. It is paid by
//! the byte and it has one meter. Many people's pools live in one process, and
//! each pool holds that person's drives here: the tenancy's own tree, and each
//! drive made beside it (`drives`).
//!
//! What is *not* here is the point: no apps, no sandbox, no display, no
//! plaintext verb. The full daemon enrolled blind is correct because a node
//! with no key cannot answer a plaintext verb; this binary is the shape in which
//! that reliance is unnecessary, and `cargo xtask vault-check` keeps it so.

pub mod carry;
pub mod control;
pub mod devices;
mod disk;
pub mod doors;
pub mod drives;
mod finding;
pub mod host;
pub mod instance;
pub mod meter;
pub mod operator;
pub mod peer;
pub mod reach;
pub mod residency;
pub mod settings;
pub mod shelf;
mod starter;
pub mod telling;
pub mod tenancy;

use kotton_device::users::files::InFlight;
use kotton_device::users::DeviceUsers as _;
use kotton_device::{DeviceRuntime, RuntimeConfig};
use kotton_net::transport::quic::OnLink;
use kotton_sys::ipc::IpcEndpoint;
#[cfg(any(test, feature = "test-support"))]
use kotton_sys::secret::SecretsStore;
use meter::Meter;
use peer::PeerContext;
use residency::Pools;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;

pub struct Vault {
    peer: Arc<PeerContext>,
    control: Arc<control::ControlContext>,
    /// Where its door is, or none where its starter alone tells it what to do.
    endpoint: Option<IpcEndpoint>,
    device_db: Arc<SqlitePool>,
    /// The state directory's exclusive lock, held from before the machine db
    /// is opened until [`Self::shutdown`], so `kvaultd create` cannot write
    /// the operator set under a serving vault (`instance::StateLock`).
    held: std::sync::Mutex<Option<instance::StateLock>>,
    /// The one task that answers what is asked of this host on its home network ([`finding`]),
    /// where it has one.
    finding: std::sync::Mutex<JoinSet<()>>,
}

impl Vault {
    /// A vault at the base directory the environment names, on the shelves
    /// the environment names (`KVAULTD_SHELF`): its own key in the device's
    /// store of that directory, its other entries in `system/secrets.json`
    /// beside it, on every host (`instance`). `KOTTON_SECRETS` is not read; a
    /// value other than `file` is refused by name. One that serves no door is given none.
    pub async fn new(endpoint: Option<IpcEndpoint>) -> io::Result<Self> {
        instance::refuse_unless_the_environments_secrets_is_file(instance::Act::Start)?;
        let base = kotton_common::base_dir().map_err(|e| io::Error::other(e.to_string()))?;
        // The state directory checked before anything in it is opened: the
        // open of its other entries reads `system/secrets.json`, and its error
        // would otherwise be what a refused directory prints.
        instance::check_state_dir(&base)?;
        tracing::info!(
            base_dir = %base.display(),
            "secrets: the vault's own key in the device's store (system/device-store), its other entries in \
             system/secrets.json, on every host"
        );
        let custody = instance::custody(&base)?;
        let shelves = shelf::from_env()?;
        Self::open(base, endpoint, custody, shelves, listen_on(std::env::var_os("KVAULTD_LISTEN_ADDR").as_deref())?).await
    }

    /// A vault at an explicit `base`, with an injected store for its other
    /// entries, on the local disk — what a test constructs, one per temporary
    /// directory. Its own key is read from the device's store of `base`, as
    /// [`Self::new`] reads it.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_with_base_and_secrets(
        base: PathBuf,
        endpoint: IpcEndpoint,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
    ) -> io::Result<Self> {
        Self::new_with_shelves(base, endpoint, secrets, shelf::local()).await
    }

    /// How many requests to be told wait here now: the channels devices hold to this host.
    #[cfg(any(test, feature = "test-support"))]
    pub fn requests_waiting(&self) -> usize {
        self.peer.waiting.waiting()
    }

    /// Pause the next retire of a drive here before it has done anything. The first receiver fires
    /// when one is asked for; sending on the second lets it go on, and dropping it has
    /// this host refuse every retire from then until it is started again.
    #[cfg(any(test, feature = "test-support"))]
    pub fn pause_next_retire(&self) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
        let ((reached, at), (go, release)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel());
        *self.peer.trees.retire_pauses.lock().unwrap() = Some((reached, release));
        (at, go)
    }

    /// [`Self::new_with_base_and_secrets`] with its pools on `shelves`, as
    /// [`Self::new`] takes them from the environment.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_with_shelves(
        base: PathBuf,
        endpoint: IpcEndpoint,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
        shelves: Arc<dyn kotton_sys::store::Shelves>,
    ) -> io::Result<Self> {
        Self::new_listening_on(base, endpoint, secrets, shelves, None).await
    }

    /// [`Self::new_with_shelves`], told to listen at the address of `on` and answer its network, as
    /// `KVAULTD_LISTEN_ADDR` tells a host, or not told with none.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_listening_on(
        base: PathBuf,
        endpoint: IpcEndpoint,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
        shelves: Arc<dyn kotton_sys::store::Shelves>,
        on: Option<OnLink>,
    ) -> io::Result<Self> {
        let devices = kotton_secret::DeviceStore::for_base_dir(&base);
        let custody = kotton_secret::custody_for_a_case(devices, Some(secrets));
        Self::open(base, Some(endpoint), custody, shelves, on).await
    }

    /// The vault: its own key read from the device's store of `base`, which
    /// is opened and never made, and `custody` for every entry. Its pools rest on
    /// `shelves` — a bucket, when the landlord has one (RFC-0084 V5). Everything it
    /// keeps beside the pools (its own key, each person's chain and sealed recovery
    /// copy, the paired-nodes table) stays under `base` on its disk: small, and the
    /// vault's own.
    async fn open(
        base: PathBuf,
        endpoint: Option<IpcEndpoint>,
        custody: kotton_device::runtime::Custody,
        shelves: Arc<dyn kotton_sys::store::Shelves>,
        peer_listen_on: Option<OnLink>,
    ) -> io::Result<Self> {
        // No vault exists unowned (RFC-0084 V19): before anything is opened,
        // bound or made, the state must be this process's alone and name an
        // operator. A state directory that is not there names none, and is not
        // made here — `kvaultd create` makes it.
        // Held first, before the machine db is opened: a `create` mid-run is
        // never read half-written. Before the lock, the state directory is
        // checked and never made: one that is not there was never created, and
        // one that is not this user's and closed is refused unchanged
        // (`instance::check_state_dir`). Nothing under it is checked.
        instance::check_state_dir(&base)?;
        let held = instance::StateLock::take(&base)?;
        instance::refuse_unless_operated(&base).await?;
        // The device's store, opened and never made, and the vault's own key
        // in it: the runtime below would make a key where there is none, which
        // a device may and a vault may not (`instance::refuse_unless_keyed`).
        instance::refuse_unless_keyed(&base, &instance::the_vaults_key(&base)?)?;
        let db = kotton_device::db::open_machine_db(instance::machine_db(&base))
            .await
            .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
        let device_db = kotton_device::db::open_device_db(&base, &db).await?;
        // The device's own rows — the forwarding relay and its window — and
        // nothing that names a relay: where this vault stands is its reach set,
        // stood at below (`reach::restore`).
        let nat = kotton_device::config::db::load_nat_config(&device_db).await?;
        let nat_at_start = nat.clone();
        let peer_listen_port = kotton_device::config::db::load_peer_listen_port(&device_db)
            .await?
            .or_else(|| {
                std::env::var("KOTTON_PEER_LISTEN_PORT")
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok())
            });
        // The host's one address (`TASK-a-box-has-one-public-address`), resolved
        // once, here: a name a person mistyped is an error at startup rather
        // than a silent nothing announced in a ceremony a day later — the
        // failure `resolve_advertise` exists to refuse.
        let public_ip = match std::env::var("KOTTON_PUBLIC_ADDR") {
            Ok(v) if !v.trim().is_empty() => {
                Some(kotton_net::resolve_advertise(&format!("{}:0", v.trim())).await?.ip())
            }
            _ => None,
        };
        let config = RuntimeConfig {
            nat,
            peer_listen_port,
            peer_listen_on,
            public_ip,
            principal: None,
            ..RuntimeConfig::default()
        };
        let runtime = DeviceRuntime::new_for_a_vault(base.clone(), config, custody, shelves)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        // Every pool this vault keeps, made resident. A keeper serves all of
        // them at once (RFC-0084 V6); there is no principal to scope to.
        let pools = Pools::new();
        for (user_id, store) in runtime
            .load_users()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
        {
            pools.insert(user_id, store);
        }
        let ids = pools.ids();

        // What each pool's chain lets this vault admit (a recovered device on
        // proof, a phrase-only one on a claim), learned before the listener is up.
        kotton_device::users::admission::reproject(&base, &ids, &runtime.node_admission());

        let db = Arc::new(db);
        let paired_keys = runtime.node_set();
        {
            let resolved: Vec<(String, Arc<dyn kotton_peer::membership::MemberStore>)> = pools
                .all()
                .into_iter()
                .map(|(id, s)| (id, s as Arc<dyn kotton_peer::membership::MemberStore>))
                .collect();
            kotton_peer::daemon::nodes::reproject_allowlist(&resolved, &db, &paired_keys).await;
        }

        // The meter, seeded by measuring what is already on the shelf, with
        // each pool's own quota read back from beside the doors (`pool_quotas`).
        let meter = Arc::new(Meter::from_env(&base));
        meter::init(&db).await?;
        meter.load(&db).await?;
        for (id, store) in pools.all() {
            meter.set(&id, peer::measure_pool(&store).await);
        }

        let runtime = Arc::new(runtime);
        // Where this vault stands, as its operator's desktop last told it, so a
        // restart reserves where it reserved before with the keys it presented.
        reach::init(&db).await?;
        reach::restore(&runtime, &db, nat_at_start).await?;
        doors::init(&db).await?;
        carry::init(&db).await?;
        devices::init(&db).await?;
        drives::init(&db).await?;
        let peer = Arc::new(PeerContext {
            runtime: Arc::clone(&runtime),
            pools,
            db,
            meter,
            reassembly: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            in_flight: InFlight::new(meter::number_set("KVAULTD_INFLIGHT_BYTES", InFlight::DEFAULT)),
            tenancy: tokio::sync::RwLock::new(()),
            drops: tokio::sync::Mutex::new(()),
            trees: Default::default(),
            waiting: telling::Waiting::new(
                meter::number_set("KVAULTD_HELD_PER_PERSON", 8),
                meter::number_set("KVAULTD_HELD", 64),
            ),
        });
        // The doors held for the people this vault keeps for (`DEC-0056`),
        // reloaded so a restart answers the same doors it did before.
        doors::refresh(&runtime, &peer.room()).await;
        let device_db = Arc::new(device_db);
        let control = Arc::new(control::ControlContext {
            peer: Arc::clone(&peer),
            device_db: Arc::clone(&device_db),
            sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pending_confirms: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            shown: control::Shown::default(),
        });
        Ok(Self {
            peer,
            control,
            endpoint,
            device_db,
            held: std::sync::Mutex::new(Some(held)),
            finding: Default::default(),
        })
    }

    /// This vault's line (RFC-0084 V20): its kind, the address it announces
    /// and its key. Printed at every start; it carries no secret, so the
    /// journal may keep it.
    pub fn line(&self) -> kotton_wire::line::InstanceLine {
        let config = self.peer.runtime.config();
        instance::line(
            instance::hint(config.public_ip, config.peer_listen_port),
            self.peer.runtime.machine_key_bytes(),
        )
    }

    /// Take `set` as this vault's reach set — what its operator's `StandAt`
    /// reaches (`reach::stand_at`), for a caller that holds the vault in
    /// process and so already holds every authority over it: the suite.
    pub async fn stand_at(&self, set: Vec<kotton_wire::rendezvous::Stand>) -> Result<(), String> {
        reach::stand_at(&self.peer.runtime, &self.peer.db, &self.device_db, set).await
    }

    pub fn runtime(&self) -> &Arc<DeviceRuntime> {
        &self.peer.runtime
    }

    pub fn pools(&self) -> &Pools {
        &self.peer.pools
    }

    pub fn meter(&self) -> &Arc<Meter> {
        &self.peer.meter
    }

    /// Every act an operator key said over the wire, oldest first, each under
    /// the key that said it (`TASK-a-device-has-operators-not-an-operator`) —
    /// a readout, as `doors_held` is.
    pub async fn operator_acts(&self) -> io::Result<Vec<kotton_peer::daemon::db::OperatorAct>> {
        kotton_peer::daemon::db::operator_acts(&self.peer.db).await
    }

    /// How many doors this vault holds for `user_id` right now — a readout,
    /// for the landlord's door and for a test that must not race the device
    /// handing them over.
    pub async fn doors_held(&self, user_id: &str) -> u32 {
        use sqlx::Row as _;
        sqlx::query("SELECT COUNT(*) AS n FROM held_doors WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(self.peer.db.as_ref())
            .await
            .map(|r| r.get::<i64, _>("n") as u32)
            .unwrap_or(0)
    }

    /// How many messages this vault carries for `user_id` right now — a
    /// readout, as `doors_held` is.
    pub async fn carried(&self, user_id: &str) -> u32 {
        carry::count(&self.peer.db, user_id).await
    }

    /// How many sealed deliveries this vault holds for `user_id` right now,
    /// waiting for a device of theirs to take them — a readout.
    pub async fn deliveries_held(&self, user_id: &str) -> u32 {
        use sqlx::Row as _;
        sqlx::query("SELECT COUNT(*) AS n FROM held_deliveries WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(self.peer.db.as_ref())
            .await
            .map(|r| r.get::<i64, _>("n") as u32)
            .unwrap_or(0)
    }

    /// Start the authenticated peer listener on `port`, and the relay-side
    /// listener beside it, both serving the vault's verbs and nothing else. Where the vault's
    /// standing has no handler yet it is given one; a handler already given is kept, so the
    /// listener and the reservations are served by one.
    pub async fn start_peer_listener_background(self: &Arc<Self>, port: u16) -> anyhow::Result<()> {
        if !self.peer.runtime.node_is_served() {
            self.peer.runtime.stand_node(self.peer_handler());
        }
        self.peer.runtime.start_peer_listener(port).await
    }

    /// The vault's verbs, as the handler every door serves. It holds the
    /// landlord's door's context because the operator's key reaches the
    /// landlord's six verbs (`control::landlord`), four of which the door
    /// answers too; what reaches what is `peer::reaches`.
    ///
    /// A peer's bytes decode as `VaultPeerRequest` and as nothing else: a verb
    /// that is not the vault's — a plaintext read, a record insert — is an
    /// unknown variant here, answered before any standing is read (`peer`).
    ///
    /// The request to be told waits (`telling`) where it has a turn to give back while it does:
    /// on a connection to the peer listener, and on none that a relay carries.
    fn peer_handler(&self) -> kotton_peer::PeerHandler {
        let ctx = Arc::clone(&self.control);
        kotton_peer::door::PeerDoor::<kotton_wire::ipc::VaultPeerRequest, kotton_wire::ipc::UserResponse>::serving_in_turn(
            move |from, request, turn| {
                let ctx = Arc::clone(&ctx);
                async move {
                    match (request, turn) {
                        (kotton_wire::ipc::VaultPeerRequest::BeTold, Some(turn)) => {
                            telling::be_told(&ctx.peer, &from, || turn.give_back()).await
                        }
                        (request, _) => Some(peer::handle(&ctx, &from, request).await),
                    }
                }
            },
            |e| kotton_wire::ipc::UserResponse::Error {
                message: format!("{}: {e}", kotton_wire::ipc::NOT_KNOWN),
            },
        )
    }

    /// Start, serve the door until it fails, then close what is held.
    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        let served = async {
            let endpoint = self.endpoint.clone().ok_or_else(|| io::Error::other("this host was given no door to serve"))?;
            self.start().await?;
            control::serve(endpoint, Arc::clone(&self.control)).await
        };
        let outcome = served.await;
        self.shutdown().await;
        outcome
    }

    /// Start, serve what `input` asks to `output` until `input` ends, then close what is held. The
    /// channel this host was started with is all that is served on this computer: no door is made
    /// ([`starter`]).
    pub async fn run_for_its_starter(self: Arc<Self>, input: impl AsyncRead + Unpin, output: impl AsyncWrite + Unpin) -> io::Result<()> {
        let served = async {
            self.start().await?;
            starter::serve(&self.control, input, output).await
        };
        let outcome = served.await;
        self.shutdown().await;
        outcome
    }

    /// Begin serving the network: the relay, the peer port, and what is carried.
    async fn start(&self) -> io::Result<()> {
        self.peer.runtime.start().await.map_err(io::Error::other)?;
        // Reserve at the relay: one handle per paired device, and every door
        // held for a person (`DEC-0056`). This is what makes a vault reachable
        // when every device of theirs is asleep (RFC-0084, "the vault holds a
        // reservation"); the device-side handler answers its verbs there too.
        // The vault's one standing, under its key, is served by one handler, at the
        // relay and at the peer listener alike.
        self.peer.runtime.stand_node(self.peer_handler());
        self.peer.runtime.start_relay_reservations();
        // Carry what each person's outbox handed here, while no device of
        // theirs is awake to try it.
        let _carrying = carry::spawn(Arc::clone(&self.peer.runtime), self.peer.room());
        if let Some(port) = self.peer.runtime.config().peer_listen_port {
            self.peer.runtime.start_peer_listener(port).await.map_err(io::Error::other)?;
        }
        if let Some(on) = self.peer.runtime.config().peer_listen_on {
            self.finding.lock().unwrap().spawn(finding::answer_asks(Arc::clone(&self.peer), on));
        }
        tracing::info!(
            pools = self.peer.pools.count(),
            default_quota = ?self.peer.meter.default_quota(),
            "vault serving"
        );
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.finding.lock().unwrap().abort_all();
        if let Err(e) = self.peer.runtime.shutdown().await {
            tracing::debug!("runtime shutdown: {e}");
        }
        for (id, _) in self.peer.pools.all() {
            self.peer.pools.remove(&id);
        }
        kotton_record::close_sqlite(&self.peer.db).await;
        kotton_record::close_sqlite(&self.device_db).await;
        // The state is free for another vault, or for `create`, only now.
        self.held.lock().unwrap().take();
        tracing::info!("vault shutdown complete");
    }
}

/// The address a host is told to listen at and the network it answers, as `KVAULTD_LISTEN_ADDR`
/// says them (`192.168.4.31/22`). Unset, the listener is where it always was; set to anything
/// that does not read, an empty value too, it is a start that ends.
fn listen_on(said: Option<&std::ffi::OsStr>) -> io::Result<Option<OnLink>> {
    let Some(said) = said else { return Ok(None) };
    said.to_str().and_then(|said| said.parse().ok()).map(Some).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "KVAULTD_LISTEN_ADDR is '{}', which is no IPv4 address with its network, such as 192.168.4.31/22, \
                 so the host does not start",
                said.display()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listen_address_that_does_not_parse_ends_the_start() {
        assert_eq!(listen_on(None).unwrap(), None);
        let read = listen_on(Some("192.168.4.31/22".as_ref())).unwrap().unwrap();
        assert_eq!(read.to_string(), "192.168.4.31/22");
        for said in ["", " ", "192.168.4.31", "192.168.4.31/0", "0.0.0.0/0", "::/0", "home"] {
            let why = listen_on(Some(said.as_ref())).unwrap_err().to_string();
            assert!(why.starts_with(&format!("KVAULTD_LISTEN_ADDR is '{said}'")), "{why}");
        }
    }

    /// **What `infra/vault/README.md` says a host keeps, and the tables a host makes, are one
    /// list.** Every table of a host just started is named in "What you keep, stated plainly",
    /// and every table named there is one a host makes. A name in that section written in
    /// backticks with small letters and `_` alone is a table's.
    #[tokio::test]
    async fn the_list_of_what_a_host_keeps_names_every_table_it_makes() {
        let dir = instance::tests::a_state_dir();
        instance::tests::created(dir.path()).await;
        let (_door_dir, endpoint) = control::tests::a_door();
        let vault = Vault::new_with_base_and_secrets(dir.path().into(), endpoint, Arc::new(kotton_secret::MemorySecrets::new()))
            .await
            .unwrap();
        let mut made = std::collections::BTreeSet::new();
        for db in [&vault.peer.db, &vault.device_db] {
            let tables: Vec<String> = sqlx::query_scalar(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'",
            )
            .fetch_all(db.as_ref())
            .await
            .unwrap();
            made.extend(tables);
        }
        vault.shutdown().await;

        let pages = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/vault");
        let pages = std::fs::read_dir(pages).unwrap().map(|page| page.unwrap().path());
        let readme: String =
            pages.filter(|page| page.extension().is_some_and(|e| e == "md")).map(|page| std::fs::read_to_string(page).unwrap()).collect();
        let (_, list) = readme.split_once("\n## What you keep, stated plainly").expect("the README says what a host keeps");
        let list = list.split("\n## ").next().unwrap();
        let said: std::collections::BTreeSet<String> = list
            .split('`')
            .skip(1)
            .step_by(2)
            .filter(|word| word.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
            .map(str::to_string)
            .collect();
        assert!(made.contains("paired_nodes") && made.contains("held_doors"), "the premise: {made:?}");
        assert_eq!(said, made, "left: what the README names; right: the tables a host makes");
    }

    /// The lines of `source` at `info`, `warn` and `error`, each as its macro's arguments.
    fn shipped_lines(source: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for level in ["info!(", "warn!(", "error!("] {
            for (at, _) in source.match_indices(level) {
                let (mut depth, mut quoted, mut escaped) = (1, false, false);
                let args = &source[at + level.len()..];
                let end = args.find(|c| {
                    match c {
                        _ if escaped => escaped = false,
                        '\\' if quoted => escaped = true,
                        '"' => quoted = !quoted,
                        '(' if !quoted => depth += 1,
                        ')' if !quoted => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                });
                lines.push(args[..end.expect("the macro ends")].to_string());
            }
        }
        lines
    }

    /// The first word of `line`, outside its text or captured into it, that is one of the names
    /// this crate gives a person, a device of theirs or a drive.
    fn names_a_person(line: &str) -> Option<&str> {
        const NAMES: &[&str] = &[
            "user_id", "user", "tenant", "pool", "person", "peer_did", "did", "device", "device_did", "peer", "node",
            "public_key", "peer_pubkey", "handle_did", "aid", "tree", "drive", "mount", "path", "caller",
        ];
        let words = |text| str::split(text, |c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        line.split('"')
            .enumerate()
            .flat_map(|(n, part)| match n % 2 {
                0 => vec![part],
                _ => part.split('{').skip(1).filter_map(|c| c.split('}').next()).collect(),
            })
            .flat_map(words)
            .find(|word| NAMES.contains(word))
    }

    /// **No line a host writes at the shipped level names a person, a device of theirs or a
    /// drive**: read over this crate's source, `info` and the levels above it. A line that does
    /// is written at `debug`.
    #[test]
    fn no_line_at_the_shipped_level_names_a_person() {
        for (line, name) in [
            (r#"tracing::info!(user_id, "made a drive");"#, Some("user_id")),
            (r#"tracing::warn!(key = %change.device_did, "x (y");"#, Some("device_did")),
            (r#"tracing::error!("kept for {tree}");"#, Some("tree")),
            (r#"tracing::info!(count, "a tenant's drive");"#, None),
        ] {
            let read = shipped_lines(line);
            assert_eq!((read.len(), names_a_person(&read[0])), (1, name), "{line}");
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut read = 0;
        for file in std::fs::read_dir(src).unwrap() {
            let file = file.unwrap().path();
            // This file's fixtures are above; its own lines end where its tests begin.
            let source = std::fs::read_to_string(&file).unwrap();
            let source = if file.ends_with("lib.rs") { source.split("\nmod tests {").next().unwrap() } else { &source };
            for line in shipped_lines(source) {
                read += 1;
                // `self.peer` is what the host serves its peers with, and nobody's name.
                assert_eq!(names_a_person(&line.replace("self.peer.", "")), None, "{}: {line}", file.display());
            }
        }
        assert!(read > 30, "the premise: the source was read, {read} lines");
    }
}
