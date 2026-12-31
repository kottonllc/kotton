// SPDX-License-Identifier: AGPL-3.0-or-later
//! `DeviceRuntime` — the machine, running.
//!
//! It holds what a node *is while switched on*: its identity and
//! configuration, the fingerprint → user_id routing table, the mount locks, and
//! the lifecycle that starts and stops all of it.
//!
//! **It reaches no user's data, and that is checkable rather than asserted:**
//! this crate does not depend on `kotton-store` and names no `UserStore`
//! anywhere. Three things are not on this struct — the user-runtime registry,
//! the record-store cache, and the user-lifecycle methods — because each would
//! be a path from the machine to a user's contents, and the invariant in this
//! crate's `lib.rs` admits none.
//!
//! The user-lifecycle methods are `crate::users::DeviceUsers`, a trait
//! implemented for this struct. An inherent impl must live with its type; a
//! trait impl need not.

pub use crate::config;
/// Re-exported from [`kotton_device`], where the machine's own identity now lives.
pub(crate) use crate::identity;
pub(crate) mod lifecycle;
mod provisioning;
#[cfg(feature = "test-support")]
pub mod test_hooks;
#[cfg(test)]
mod boot_announces_nothing_tests;
pub(crate) mod network;
pub(crate) mod people;
pub(crate) mod routing;
use crate::config::RuntimeConfig;
use kotton_peer::Reachability;
use kotton_record::SchemaRegistry;
use anyhow::Result;
use kotton_sys::secret::SecretsStore;
use kotton_secret::SealedCustody;
use kotton_diag::EventBus;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;

/// System-level runtime (one per machine)
///
/// Manages system-wide services and routes connections to appropriate UserRuntimes.
/// One mutex per `(user_id, mount)`. Named because the shape is load-bearing:
/// the key is the *mount*, not whoever is touching it, which is what makes the
/// lock outlive any single writer. See [`DeviceRuntime::lock_mount`].
pub type MountLocks = Arc<RwLock<HashMap<(String, String), Arc<Mutex<()>>>>>;

/// One lock per person, keyed by their `user_id`, held across a read of their device key and
/// the change of the table it makes (`runtime::people`). Shaped as [`MountLocks`]: an entry is
/// made at a person's first read and kept, and a stale entry is an idle mutex.
pub(crate) type StandingReads = RwLock<HashMap<String, Arc<std::sync::Mutex<()>>>>;

pub struct DeviceRuntime {
    pub(crate) base_dir: PathBuf,
    pub(crate) config: RuntimeConfig,
    pub(crate) event_bus: Arc<EventBus>,

    /// Poked when a user's contact set changes — see [`Self::contacts_changed`].
    contacts_changed: Arc<tokio::sync::Notify>,

    /// Poked when the relays this device holds at change — see
    /// [`Self::reach_changed`].
    reach_changed: Arc<tokio::sync::Notify>,

    // Stable per-machine identity -- generated once, persisted to device/identity.json
    pub(crate) device_fingerprint: String,

    /// The device's operational Ed25519 signing key.
    ///
    /// The node's own key: what a node that holds no people (a vault) answers
    /// under at its peer listener and its doors, and proves on its dials. A node
    /// told it holds people stands under it for nobody and dials under it for
    /// nobody; each person stands and dials under their own device key. Loaded
    /// from — or created and persisted to — the secrets store on startup
    /// ([`load_or_create_machine_key`]), so it is **stable across restarts**.
    pub(crate) machine_key: ed25519_dalek::SigningKey,

    // Network infrastructure
    pub(crate) accept_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>, // Accept loop tasks

    /// How this device is reached by the other devices its user owns: the live
    /// reachability config and the relay reservation.
    ///
    /// One handle rather than several fields — reachability
    /// is peer authority, and the state has one lifetime and three readers.
    pub(crate) reachability: Arc<Reachability>,

    /// The local-network door (`network::local_door`): closed unless the person
    /// opened it, and holding its socket only while it is open.
    pub(crate) local_door: network::local_door::DoorKeeper,

    /// The listeners introductions opened (`network::introduction`), each for one standing: one per
    /// session one of the person's devices asked for, none otherwise.
    pub(crate) introductions: Arc<network::introduction::Introductions>,

    /// One lock for each person, held across a read of their device key and the change of the
    /// table it makes, so two reads of one person are applied in the order they were made and
    /// no person's read waits on another's (`runtime::people`).
    pub(crate) standing_reads: StandingReads,

    /// The ceremonies people opened here that hold a key of theirs, each ended when its person
    /// leaves (`runtime::people`, `CeremonyEnd`).
    pub(crate) ceremonies: people::Ceremonies,

    /// Where a test holds one person's read, once their lock is taken and before their key is
    /// read (`runtime::people`). Compiled for this crate's tests only.
    #[cfg(test)]
    pub(crate) read_holds: people::ReadHolds,

    // Multi-user support
    pub(crate) device_routing: Arc<RwLock<HashMap<String, String>>>, // device_fingerprint → user_id
    /// One lock per mount, keyed `(user_id, mount)` — see [`DeviceRuntime::lock_mount`].
    ///
    /// A mount is one manifest and one superblock, and its writers are not
    /// idempotent against each other: a compaction that retires a pack a sync is
    /// mid-write on loses what was in it. Everything that writes a mount takes
    /// this for the whole operation.
    ///
    /// It lives on the runtime, beside the mounts themselves, because the lock
    /// belongs to the *mount* rather than to whoever happens to be touching it.
    /// The sync engine's `running` set is not this: it is a coalescing set that
    /// dedupes work the engine itself dispatched, and is blind to a sync the
    /// user started — the gap that lost a record (STATUS, later¹⁰).
    ///
    /// Entries are created on first use and kept; the map is bounded by users ×
    /// mounts, and a stale entry is an idle mutex.
    pub(crate) mount_locks: MountLocks,

    /// The drives each person has added on this device, as its rows say (`users::added`), held here
    /// so that what answers an app a drive's tree reads no database.
    pub(crate) drives_added: crate::users::added::Held,

    // Schema Layer
    /// In-memory registry of all known schema definitions (core + app).
    pub schema_registry: Arc<RwLock<SchemaRegistry>>,

    // Window Registry

    // Lifecycle state
    pub(crate) started: Arc<RwLock<bool>>,

    /// This device's custody, by the general calls every store has.
    pub(crate) secrets: Arc<dyn SecretsStore + Send + Sync>,

    /// What each person's last unlock in this process found of their device key:
    /// the words of what kept it from being held, where something did
    /// (`kotton_identity::provisioning::device_key_not_opened_here`). Words only:
    /// no key, label or secret.
    pub(crate) device_key_at_unlock: std::sync::Mutex<HashMap<String, &'static str>>,

    /// The shelves this node's mounts rest on: the host
    /// filesystem unless the process that built this runtime said otherwise —
    /// a vault does, when its landlord has a bucket. Decided once, here, and
    /// never named below this type.
    pub(crate) shelves: Arc<dyn kotton_sys::store::Shelves>,

    /// What a key is to a person, which every dialler this runtime hands out
    /// asks before it learns from a peer's answer ([`Self::dialer`]). One
    /// question, made by the daemon that holds the person's rows and handed in
    /// when the runtime is built; the runtime holds no store to read it from.
    /// `None` reads as no row.
    what_key_is: Option<Arc<dyn kotton_peer::dialer::WhatKeyIs>>,

    /// Pauses a test sets, to order two devices' verbs (under the
    /// `test-support` feature;
    /// [`test_hooks`]).
    #[cfg(feature = "test-support")]
    pub test_hooks: test_hooks::TestHooks,

    /// Where a case holds a recovery at its dials (compiled for cases alone;
    /// [`crate::users::recover::dial_holds`]).
    #[cfg(any(test, feature = "test-support"))]
    pub recovery_dials: crate::users::recover::dial_holds::DialHolds,

    /// The same object as [`Self::secrets`], typed, so the credential-gated
    /// operations can reach custody's own calls: `take_from_copy` and `lock`. It has no call for a person's device key.
    ///
    /// Two handles to one store rather than two stores: every read still goes
    /// through `secrets`, and this only exposes the custody decisions that a
    /// bare `SecretsStore` cannot express.
    pub(crate) custody: Arc<SealedCustody>,

    /// Custody's calls for a person's device key, the only ones
    /// ([`kotton_secret::DeviceKeyCalls`]), answered beside `custody` when it was
    /// built. Not public: reached from this runtime's `ProvisioningHost` impl,
    /// whose calls for the key are each handed a token only `core/identity`'s
    /// provisioning makes (the read's own, and the others'), and from its source of people's keys
    /// ([`people::PeoplesKeys`]), and from nowhere else.
    device_keys: Arc<kotton_secret::DeviceKeyCalls>,
}

/// The device's operational signing key as `secrets` holds it — read, never
/// made. `Ok(None)` only when the store answered that it holds none. A store
/// that could not be read is an error, and so is a value that reads but does
/// not decode as a key: neither is a store with no key, and a caller that took
/// either for one would mint over the key the node's chain admits.
/// What a vault's `create` asks of a state it would adopt, so it never mints a
/// key over existing state.
pub fn stored_machine_key(
    secrets: &(dyn SecretsStore + Send + Sync),
) -> Result<Option<ed25519_dalek::SigningKey>> {
    use kotton_common::crypto::kdf_labels;
    let label = kdf_labels::device_operational_key();
    let Some(hex_seed) = secrets
        .get_secret(&label)
        .map_err(|e| anyhow::anyhow!("could not read the device operational key ({label}) from the secrets store: {e}"))?
    else {
        return Ok(None);
    };
    // Refused, not replaced: a value that is there and is not a key is the
    // record's open half, answered with its default — the file store's open
    // refuses a file it cannot parse in the same words. The value is not echoed.
    let seed = hex::decode(&hex_seed)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "the device operational key ({label}) in the secrets store does not read as a key, \
                 so nothing was made over it"
            )
        })?;
    Ok(Some(ed25519_dalek::SigningKey::from_bytes(&seed)))
}

/// Make a fresh operational signing key and keep it in `secrets`, under
/// [`kdf_labels::device_operational_key`] as a lowercase-hex 32-byte Ed25519
/// seed — the one form [`stored_machine_key`] reads.
///
/// [`kdf_labels::device_operational_key`]: kotton_common::crypto::kdf_labels::device_operational_key
pub fn make_machine_key(secrets: &(dyn SecretsStore + Send + Sync)) -> Result<ed25519_dalek::SigningKey> {
    use kotton_common::crypto::kdf_labels;
    let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    secrets
        .set_secret(&kdf_labels::device_operational_key(), &hex::encode(key.to_bytes()))
        .map_err(|e| anyhow::anyhow!("persist device operational key: {e}"))?;
    tracing::info!("generated and persisted a new device operational signing key");
    Ok(key)
}

/// Load the device's persistent operational signing key from `secrets`, or
/// generate and persist a fresh one on first start.
///
/// Stored as a lowercase-hex 32-byte Ed25519 seed under
/// `kdf_labels::device_operational_key`. This makes the device's operational
/// identity stable across restarts (a per-process random key would break the
/// allowlist and every paired node's record of it on every restart).
///
/// A key is made only when the store answered that it holds none. One it could
/// not read, or one that does not decode, stops the start
/// ([`stored_machine_key`]); neither is replaced, the first by reading
/// `get_secret(..).ok()` nor the second with a warning.
fn load_or_create_machine_key(
    secrets: &(dyn SecretsStore + Send + Sync),
) -> Result<ed25519_dalek::SigningKey> {
    match stored_machine_key(secrets)? {
        Some(key) => Ok(key),
        None => make_machine_key(secrets),
    }
}

/// Custody and the handle that alone reaches a person's device key and their copy
/// secret in it, as one of `kotton_secret`'s doors answers them.
pub type Custody = (SealedCustody, kotton_secret::DeviceKeyCalls);

impl DeviceRuntime {
    /// A person's device's runtime, for a case that asks no dialler what a key is to
    /// a person: [`Self::new_asking`] is `kuserd`'s.
    ///
    /// Does not start services - call `start()` to begin operation.
    #[cfg(test)]
    pub async fn new(base_dir: PathBuf, config: RuntimeConfig) -> Result<Self> {
        let custody = Self::a_persons_custody(&base_dir)?;
        Self::build(base_dir, config, custody, Self::local_shelves(), None).await
    }

    /// Custody on a person's device, over the device's store under `base_dir`, open, or made
    /// where the install holds nothing a store was made for
    /// ([`kotton_secret::custody_on_a_persons_device`]). Absent where it holds something,
    /// closed, newer and unreadable each stop the start, before anything is made and with the
    /// way on said; none is answered by making a key.
    fn a_persons_custody(base_dir: &std::path::Path) -> Result<Custody> {
        kotton_secret::custody_on_a_persons_device(base_dir).map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// A person's device's runtime, handed what a key is to a person (`what_key_is`), which
    /// every dialler this runtime hands out asks ([`Self::dialer`]). The daemon
    /// that holds the person's rows makes it; the runtime holds the question
    /// and nothing it is read from.
    ///
    /// What the device keeps is in the device's store under `base_dir`, and what is a
    /// person's is in custody's memory under their unlock; nothing is kept outside the base
    /// directory, whichever directory it is. Does not start services.
    pub async fn new_asking(
        base_dir: PathBuf,
        config: RuntimeConfig,
        what_key_is: Arc<dyn kotton_peer::dialer::WhatKeyIs>,
    ) -> Result<Self> {
        let custody = Self::a_persons_custody(&base_dir)?;
        Self::build(base_dir, config, custody, Self::local_shelves(), Some(what_key_is)).await
    }

    /// The shelves a device has unless told otherwise: directories, through
    /// the host filesystem. Named here, in the layer that knows there is one.
    fn local_shelves() -> Arc<dyn kotton_sys::store::Shelves> {
        Arc::new(kotton_store::LocalShelves(kotton_fs::OsFilesystem))
    }

    async fn build(
        base_dir: PathBuf,
        config: RuntimeConfig,
        (custody, device_keys): Custody,
        shelves: Arc<dyn kotton_sys::store::Shelves>,
        what_key_is: Option<Arc<dyn kotton_peer::dialer::WhatKeyIs>>,
    ) -> Result<Self> {
        // Every secrets read in this process goes through custody: a person's roots
        // are held in memory there and nowhere else, and the device's entries are in
        // the device's store beneath it. The runtime is handed custody and never a
        // store, so there is no other way to one from here.
        let device_keys = Arc::new(device_keys);
        let custody = Arc::new(custody);
        let secrets: Arc<dyn SecretsStore + Send + Sync> = custody.clone();

        // Create event bus
        let event_bus = Arc::new(EventBus::default());


        // Load or generate stable device identity (device/identity.json)
        let device_identity = identity::ensure_device_identity(&base_dir)
            .map_err(|e| anyhow::anyhow!("Device identity error: {}", e))?;

        // Load (or create + persist) the device's operational signing key. This
        // is the stable, device-level identity that authenticates operational
        // peer connections, kept across restarts.
        let machine_key = load_or_create_machine_key(secrets.as_ref())?;

        // Seed reachability from the boot config before `config` is moved. A
        // runtime `relay set` moves it on from there without a restart.
        // It holds the node's own standing, under the operational key, with a live set and an
        // admission of its own, until it is told it holds people
        // (`Reachability::holds_people`), which withdraws it while it is unserved.
        let reachability = Arc::new(Reachability::new(config.nat.clone()));
        reachability
            .stand_node(machine_key.clone())
            .map_err(|e| anyhow::anyhow!("the device's standing: {e}"))?;

        let introductions = Arc::new(network::introduction::Introductions::new(&reachability));

        let runtime = Self {
            base_dir,
            config,
            event_bus: event_bus.clone(),
            contacts_changed: Arc::new(tokio::sync::Notify::new()),
            reach_changed: Arc::new(tokio::sync::Notify::new()),
            device_fingerprint: device_identity.fingerprint,
            machine_key,
            accept_tasks: Arc::new(Mutex::new(Vec::new())),
            reachability,
            local_door: Default::default(),
            introductions,
            standing_reads: RwLock::new(HashMap::new()),
            ceremonies: Default::default(),
            #[cfg(test)]
            read_holds: Default::default(),
            device_routing: Arc::new(RwLock::new(HashMap::new())),
            mount_locks: Arc::new(RwLock::new(HashMap::new())),
            drives_added: Default::default(),
            schema_registry: Arc::new(RwLock::new(SchemaRegistry::new())),
            started: Arc::new(RwLock::new(false)),
            secrets,
            shelves,
            what_key_is,
            #[cfg(feature = "test-support")]
            test_hooks: Default::default(),
            #[cfg(any(test, feature = "test-support"))]
            recovery_dials: Default::default(),
            custody,
            device_keys,
            device_key_at_unlock: Default::default(),
        };

        Ok(runtime)
    }



    // ── The machine half, not `DeviceUsers`'s ──────────────────────────────────
    //
    // These nine are not in the user-lifecycle trait, because by authority they
    // are the machine's: a routing table, mount locks, a dialer, and the
    // machine's own paths and fingerprint. None reaches a user's data, so
    // they are inherent and travel with the struct to `core/device`.
    //
    // A test of them that had to import `DeviceUsers` would be a file asking
    // why its own state needs someone else's trait.

    /// Whether this machine can bind a vault to hardware at all.
    pub fn hardware_binding_available(&self) -> bool {
        kotton_secret::PlatformBinding::is_available()
    }

    /// Which user owns the device with this fingerprint, if any.
    ///
    /// **Returns an id, not a runtime.** The routing table
    /// answers a question about *the machine* — which of the users on this machine a
    /// paired device belongs to — and that answer is a user id. Resolving that id
    /// to a live runtime and acting on it is the daemon's hop, not this one
    /// ("who is asking?" versus "what is running?").
    ///
    /// It is the one method that answers it: two methods doing the same thing,
    /// neither with a production caller, is how a boundary stays undecided,
    /// with no single place to change.
    pub fn route_device(&self, device_fingerprint: &str) -> Option<String> {
        self.device_routing
            .read()
            .unwrap()
            .get(device_fingerprint)
            .cloned()
    }

    /// Claim a mount for writing, waiting for whoever holds it.
    ///
    /// **Every writer of a mount must hold this for the whole operation** — both
    /// sync directions and maintenance alike. A mount is one manifest and one
    /// superblock; two writers interleaving on it is how a compaction retires a
    /// pack a sync has written but not yet committed.
    ///
    /// The guard is owned, so it can be held across the awaits of a long sync.
    pub async fn lock_mount(&self, user_id: &str, mount: &str) -> tokio::sync::OwnedMutexGuard<()> {
        self.mount_lock(user_id, mount).lock_owned().await
    }

    /// Claim a mount only if it is free, for work that is never urgent.
    ///
    /// Maintenance uses this: packing and compaction can always happen on the
    /// next pass, so they yield to real work rather than queueing ahead of it.
    pub fn try_lock_mount(
        &self,
        user_id: &str,
        mount: &str,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        self.mount_lock(user_id, mount).try_lock_owned().ok()
    }

    pub fn base_dir(&self) -> &std::path::PathBuf {
        &self.base_dir
    }

    /// The stable per-machine device fingerprint (a `did:key:…` DID).
    ///
    /// This is generated once on first daemon startup and persisted to
    /// `device/identity.json`. All users on the same device share this fingerprint.
    pub fn device_fingerprint(&self) -> &str {
        &self.device_fingerprint
    }


    /// A dialer for people, built on demand from `Arc` clones: each dial asks this device's
    /// source for the device key of the person the connect names ([`people::PeoplesKeys`]),
    /// and is refused before any address is dialled where none reads for them. It asks what a
    /// key is to the person a connect names of the question this runtime was built with; a
    /// runtime built with none hands out a dialer that reads every node as one the person has
    /// no row for. A door that asks is offered the latest events of that person's key log.
    pub fn dialer(&self) -> kotton_peer::dialer::Dialer {
        self.asking(kotton_peer::dialer::Dialer::for_people(
            Arc::new(self.peoples_keys()),
            Arc::clone(&self.reachability),
            Arc::clone(&self.event_bus),
        ))
        .offering(Arc::new(people::KeyLogs(self.base_dir.clone())))
    }

    /// A dialer that proves `key` for `user_id` alone, for a step that holds a person's key
    /// before custody does (a recovery's fetch, before anything is written): a dial for another
    /// person is refused, and where a relay carries a dial it presents what a dial for
    /// `user_id` presents. It holds the key for as long as it is held, so the step that builds
    /// it drops it before it returns. A recovery's admissions, after its install, dial with
    /// [`Self::dialer`], which reads the key custody holds.
    /// The crate's own: built in the three crates that may name the key, and here alone.
    pub(crate) fn dialer_with_key_in_hand(&self, key: Arc<kotton_device_key::DeviceKey>, user_id: &str) -> kotton_peer::dialer::Dialer {
        self.asking(kotton_peer::dialer::Dialer::for_person_with_key_in_hand(
            key,
            user_id,
            Arc::clone(&self.reachability),
            Arc::clone(&self.event_bus),
        ))
    }

    /// `dialer`, asking what a key is of the question this runtime was built with, if any.
    fn asking(&self, dialer: kotton_peer::dialer::Dialer) -> kotton_peer::dialer::Dialer {
        match &self.what_key_is {
            Some(asked) => dialer.asking(Arc::clone(asked)),
            None => dialer,
        }
    }


    /// The lock protecting one mount, created on first use.
    ///
    /// The registry lock is released before the returned handle is awaited on,
    /// so a caller waiting for a mount never blocks another user's lookup.
    fn mount_lock(&self, user_id: &str, mount: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = (user_id.to_string(), mount.to_string());
        let mut locks = self.mount_locks.write().unwrap();
        locks.entry(key).or_default().clone()
    }

    // ── Accessors ────────────────────────────────────────────────────────────
    //
    // These fields are `pub(crate)`, so without an accessor every one of their
    // readers would have to live in this crate. Naming them here is what lets those readers sit
    // outside it — and it narrows what they can reach: a caller asks for the
    // mount locks, not for the machine.
    /// The machine's operational Ed25519 signing key: the node's own, which a node that
    /// holds people presents to no peer.
    pub fn machine_key(&self) -> &ed25519_dalek::SigningKey {
        &self.machine_key
    }

    /// Poked when a user's contact set changes, so whoever keeps the contact
    /// mailboxes rebuilds them from membership rather than polling
    /// it. The ceremony that admits a contact is here; the registry it feeds is
    /// the daemon's, and this is the whole of what passes between them.
    pub fn contacts_changed(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.contacts_changed)
    }

    /// Poked whenever the relays this device holds reservations at change, so
    /// whoever keeps each person's reach note re-signs it and sends it to their
    /// contacts at once rather than on its next timer.
    /// Its own signal, not the reservation listener's: that one is taken by one
    /// waiter, and sharing it would starve one of the two.
    pub fn reach_changed(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.reach_changed)
    }

    pub fn reachability(&self) -> &Arc<Reachability> {
        &self.reachability
    }

    /// One lock per mount, keyed `(user_id, mount)`. See [`Self::lock_mount`].
    pub fn mount_locks(&self) -> &MountLocks {
        &self.mount_locks
    }

    /// The fingerprint → user_id routing table.
    pub fn device_routing(&self) -> &Arc<RwLock<HashMap<String, String>>> {
        &self.device_routing
    }

    /// Live accept-loop tasks, so a listener can register the one it spawned.
    pub fn accept_tasks(&self) -> &Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> {
        &self.accept_tasks
    }

    /// The typed custody handle, for the credential-gated operations a bare
    /// `SecretsStore` cannot express. It answers nothing that answers a person's
    /// device key: custody's calls for that are not its own.
    pub fn custody(&self) -> &Arc<SealedCustody> {
        &self.custody
    }

    /// Get the event bus for subscribing to events
    pub fn event_bus(&self) -> &Arc<EventBus> {
        &self.event_bus
    }

    /// Get the runtime configuration
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// This device's custody, by the general calls every store has.
    pub fn secrets(&self) -> &(dyn SecretsStore + Send + Sync) {
        self.secrets.as_ref()
    }

    /// An owned, cloneable handle to [`Self::secrets`].
    ///
    /// Use when a `'static` background task must outlive the borrow from
    /// [`secrets`](Self::secrets) — e.g. a background task that reads the
    /// person's keys after the call that started it has returned.
    pub fn secrets_arc(&self) -> Arc<dyn SecretsStore + Send + Sync> {
        self.secrets.clone()
    }

    /// A runtime over a store handed in, for a case: custody over the device's store under
    /// `base_dir`, made as `kuserd` makes it, with `secrets` where a vault's file is. The
    /// device's entries are in the device's store and a person's roots in memory, as on every
    /// device, so `secrets` is asked for neither.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_with_secrets(
        base_dir: PathBuf,
        config: RuntimeConfig,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
    ) -> Result<Self> {
        let custody = Self::custody_for_a_case(&base_dir, secrets)?;
        Self::build(base_dir, config, custody, Self::local_shelves(), None).await
    }

    /// [`Self::new_asking`] over a store handed in ([`Self::new_with_secrets`]).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn new_with_secrets_asking(
        base_dir: PathBuf,
        config: RuntimeConfig,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
        what_key_is: Arc<dyn kotton_peer::dialer::WhatKeyIs>,
    ) -> Result<Self> {
        let custody = Self::custody_for_a_case(&base_dir, secrets)?;
        Self::build(base_dir, config, custody, Self::local_shelves(), Some(what_key_is)).await
    }

    #[cfg(any(test, feature = "test-support"))]
    fn custody_for_a_case(base_dir: &std::path::Path, secrets: Arc<dyn SecretsStore + Send + Sync>) -> Result<Custody> {
        drop(Self::a_persons_custody(base_dir)?);
        Ok(kotton_secret::custody_for_a_case(kotton_secret::DeviceStore::for_base_dir(base_dir), Some(secrets)))
    }

    /// A vault's runtime, over the custody of its state directory
    /// ([`kotton_secret::custody_at_a_vault`]), which `kvaultd` opens once it has found its
    /// key in the device's store there; the mounts rest on `shelves`, the host
    /// filesystem or the landlord's bucket. It makes no store: a vault's is
    /// made by `kvaultd create`.
    pub async fn new_for_a_vault(
        base_dir: PathBuf,
        config: RuntimeConfig,
        custody: Custody,
        shelves: Arc<dyn kotton_sys::store::Shelves>,
    ) -> Result<Self> {
        Self::build(base_dir, config, custody, shelves, None).await
    }

    /// This runtime with its mounts on `shelves`, for a case of a device that rests them elsewhere
    /// than its own disk.
    #[cfg(any(test, feature = "test-support"))]
    pub fn on_shelves_for_a_case(mut self, shelves: Arc<dyn kotton_sys::store::Shelves>) -> Self {
        self.shelves = shelves;
        self
    }

    /// Where this node's mounts rest.
    pub fn shelves(&self) -> &dyn kotton_sys::store::Shelves {
        self.shelves.as_ref()
    }

    /// Bytes of the machine's Ed25519 verifying key: the node's own. A peer
    /// pairs a vault under it; a person's device is paired under that person's
    /// device key, never this one.
    pub fn machine_key_bytes(&self) -> [u8; 32] {
        self.machine_key.verifying_key().to_bytes()
    }

    /// The routing fingerprint from `device/identity.json`, as a DID — **the
    /// scope of this device's key labels**, and nothing else.
    ///
    /// It is a name, and nothing is keyed by it: the key behind it was
    /// generated once and its private half discarded, so it names a key nobody
    /// can present. No store's keys are built from it and no store's history is
    /// written under it; a person's store is written under the `did:key` of
    /// their device key ([`Self::device_did_of`]).
    pub fn device_did(&self) -> &str {
        &self.device_fingerprint
    }

    /// The DID of the key this node presents: `did:key:` over the operational
    /// signing key, the same string a peer derives from the key this node
    /// proves in the handshake: what a vault is named by. A node that holds
    /// people names itself to a peer by each person's device key instead
    /// ([`Self::device_did_of`]).
    pub fn machine_did(&self) -> String {
        kotton_crypto::DidKeyMethod::from_public_key(&self.machine_public_key()).to_string()
    }

    /// The key this node presents, as the Ed25519 rule's type: what
    /// [`Self::machine_did`] names, and what a reader that finds this
    /// device among the person's compares by its bytes.
    pub fn machine_public_key(&self) -> kotton_crypto::ed25519::VerifyingKey {
        kotton_crypto::ed25519::verifying_key(&self.machine_key)
    }

    /// Check if runtime is started
    pub fn is_started(&self) -> bool {
        *self.started.read().unwrap()
    }
}

/// Make the device's store under `base` with `seed` as the machine's own key, for a case that
/// starts a runtime under a key it names.
#[cfg(test)]
pub(crate) fn plant_the_machines_key(base: &std::path::Path, seed: &[u8; 32]) {
    let store = kotton_secret::DeviceStore::for_base_dir(base);
    store.make().unwrap();
    store.set_secret(&kotton_common::crypto::kdf_labels::device_operational_key(), &hex::encode(seed)).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn runtime_for_locks(temp: &tempfile::TempDir) -> DeviceRuntime {
        DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap()
    }

    /// The property the mount lock exists for: two writers of one mount cannot
    /// hold it at once. A sync and a compaction overlapping here is how a pack
    /// that one has written but not committed gets reclaimed by the other.
    #[tokio::test]
    async fn one_mount_admits_one_writer() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime_for_locks(&temp).await;

        let held = rt.lock_mount("alice", "local").await;
        assert!(
            rt.try_lock_mount("alice", "local").is_none(),
            "a second writer must not get the mount while the first holds it"
        );

        // Releasing hands it to the next writer — the lock defers work, it does
        // not drop it.
        drop(held);
        assert!(
            rt.try_lock_mount("alice", "local").is_some(),
            "the mount must be claimable again once released"
        );
    }

    /// And it locks a *mount*, not the world: unrelated mounts stay concurrent,
    /// which is why this is not simply a global sync lock.
    #[tokio::test]
    async fn different_mounts_do_not_contend() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime_for_locks(&temp).await;

        let _alice_local = rt.lock_mount("alice", "local").await;
        assert!(
            rt.try_lock_mount("alice", "backup").is_some(),
            "another mount of the same user must stay independent"
        );
        assert!(
            rt.try_lock_mount("bob", "local").is_some(),
            "another user's mount must stay independent"
        );
    }

    /// **The runtime keeps the machine's key in the device's store.** Started
    /// where the install holds nothing, it makes the store and the key in it, and the
    /// key it holds is the store's: a second runtime over the same directory holds
    /// the same key.
    #[tokio::test]
    async fn a_runtime_keeps_its_machine_key_in_the_devices_store() {
        use kotton_common::crypto::kdf_labels;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let first = DeviceRuntime::new(base.clone(), RuntimeConfig::default()).await.unwrap();
        let store = kotton_secret::DeviceStore::for_base_dir(&base);
        assert_eq!(
            store.get_secret(&kdf_labels::device_operational_key()).map_err(|e| e.to_string()),
            Ok(Some(hex::encode(first.machine_key.to_bytes()))),
            "the machine's key is not the device's store's"
        );
        drop(first);
        let again = DeviceRuntime::new(base.clone(), RuntimeConfig::default()).await.unwrap();
        assert_eq!(again.machine_key_bytes(), store_key_public(&store), "a restart read another key");
    }

    fn store_key_public(store: &kotton_secret::DeviceStore) -> [u8; 32] {
        let hex_seed = store
            .get_secret(&kotton_common::crypto::kdf_labels::device_operational_key())
            .unwrap()
            .unwrap();
        let seed: [u8; 32] = hex::decode(hex_seed).unwrap().try_into().unwrap();
        ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes()
    }

    /// **A start that finds what a store was made for and no device's store
    /// does not start**, and makes nothing: no store, no lock, no device
    /// identity, no key. That is people on the device, or the device's identity
    /// a runtime wrote once its store had opened. A store that is there and does
    /// not open stops it the same way, left as it is.
    #[tokio::test]
    async fn a_runtime_does_not_start_where_a_store_was_made_for_and_none_opens() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        std::fs::create_dir_all(base.join("users").join("avery")).unwrap();
        let answer = DeviceRuntime::new(base.clone(), RuntimeConfig::default()).await;
        let said = answer.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(said.contains("made before the device's store, or its store is gone"), "the start answered {said:?}");
        assert!(said.contains("kotton device reset"), "the way on is not said: {said:?}");
        assert!(!base.join("system").exists(), "the refused start made system/");
        assert!(!base.join("device").exists(), "the refused start made the device's identity");

        // The device's identity, written by a start whose store then went.
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        drop(DeviceRuntime::new(base.clone(), RuntimeConfig::default()).await.unwrap());
        let store = kotton_secret::DeviceStore::for_base_dir(&base);
        std::fs::remove_file(store.path()).unwrap();
        let answer = DeviceRuntime::new(base.clone(), RuntimeConfig::default()).await;
        let said = answer.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(said.contains("the device's identity"), "the start answered {said:?}");
        assert!(!store.path().exists(), "the refused start made a store");

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let store = kotton_secret::DeviceStore::for_base_dir(&base);
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        let flat = br#"{"kotton:device_operational_key":"00"}"#;
        std::fs::write(store.path(), flat).unwrap();
        let answer = DeviceRuntime::new(base.clone(), RuntimeConfig::default()).await;
        let said = answer.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(said.contains("does not read"), "the start answered {said:?}");
        assert_eq!(std::fs::read(store.path()).unwrap(), flat, "the store was written");
        assert!(!base.join("device").exists(), "the refused start made the device's identity");
    }

    #[tokio::test]
    async fn test_system_runtime_creation() {
        let config = RuntimeConfig::default();
        let temp = tempfile::tempdir().unwrap();
        let runtime = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, std::sync::Arc::new(kotton_secret::MemorySecrets::new())).await;
        assert!(runtime.is_ok());
    }

    /// **The device's key is its store's**: a restart over one base directory reads the key
    /// the first start made, and another base directory has another.
    #[tokio::test]
    async fn device_operational_key_is_stable_across_restarts() {
        let temp = tempfile::tempdir().unwrap();
        let first = DeviceRuntime::new(temp.path().join("one"), RuntimeConfig::default()).await.unwrap().machine_key_bytes();
        let again = DeviceRuntime::new(temp.path().join("one"), RuntimeConfig::default()).await.unwrap().machine_key_bytes();
        assert_eq!(first, again, "the key persists across restarts");
        let other = DeviceRuntime::new(temp.path().join("two"), RuntimeConfig::default()).await.unwrap().machine_key_bytes();
        assert_ne!(first, other, "a distinct device has a distinct operational key");
    }

    /// **A stored key that does not read as a key is refused, naming the label,
    /// and never replaced** — the open half of the record, answered with its
    /// default, as the device's store answers a file it cannot read.
    #[tokio::test]
    async fn a_stored_key_that_does_not_read_as_a_key_is_refused_not_replaced() {
        let label = kotton_common::crypto::kdf_labels::device_operational_key();
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        std::fs::create_dir_all(&base).unwrap();
        let store = kotton_secret::DeviceStore::for_base_dir(&base);
        store.make().unwrap();
        store.set_secret(&label, "not a key").unwrap();
        let err = match DeviceRuntime::new(base, RuntimeConfig::default()).await {
            Ok(_) => panic!("a runtime whose stored key does not decode must not start"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains(&label), "the label is named: {err}");
        assert_eq!(store.get_secret(&label).unwrap().as_deref(), Some("not a key"), "the stored value is as it was");
    }

    #[tokio::test]
    async fn test_event_bus_access() {
        let config = RuntimeConfig::default();
        let temp = tempfile::tempdir().unwrap();
        let runtime = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, std::sync::Arc::new(kotton_secret::MemorySecrets::new()))
            .await
            .unwrap();

        let event_bus = runtime.event_bus();
        assert_eq!(event_bus.subscriber_count(), 0);

        // Subscribe and verify it works
        let _receiver = event_bus.subscribe();
        assert_eq!(event_bus.subscriber_count(), 1);
    }

    #[tokio::test]
    async fn test_config_access() {
        let config = RuntimeConfig { peer_listen_port: Some(7734), ..RuntimeConfig::default() };
        let temp = tempfile::tempdir().unwrap();
        let runtime = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, std::sync::Arc::new(kotton_secret::MemorySecrets::new()))
            .await
            .unwrap();

        assert_eq!(runtime.config().peer_listen_port, Some(7734));
    }
}
