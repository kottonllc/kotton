// SPDX-License-Identifier: AGPL-3.0-or-later
//! User lifecycle commands
//!
//! Free functions that implement user-level operations against a
//! [`kotton_identity::ProvisioningHost`] — named capabilities, not a machine
//! handle. **This file does not reference `DeviceRuntime` in production**,
//! which is what frees it to reach `core/identity`.
//!
//! Some are narrow on purpose: `principal()` is the one field of a
//! `RuntimeConfig` that is read, and custody is reached by its operations one
//! by one, not as the entire sealed-custody handle; the four for a person's
//! device key take a token only `core/identity`'s provisioning makes, so this
//! file reaches the key through provisioning's functions alone. That is the
//! difference between a trait that *relocates* a reach and one that *shrinks*
//! it, which is the test for these.
//! The runtime is passed by reference; all writes go through its interior-mutable fields.

use kotton_identity::provisioning::{delete_all_user_secrets, resolve_master_secret, resolve_operational_cek, write_recovery_bundle, write_recovery_bundle_after_a_rotation};
use kotton_identity::ProvisioningHost;
use crate::registry as storage;
use kotton_peer::devices::DeviceInfo;
use crate::registry::{ComponentVersions, UserRecord};
use kotton_identity::kel_store;
use kotton_store::runtime::UserKeys;
use kotton_store::runtime::user::UserStore;
use anyhow::{anyhow, Context, Result};
use kotton_sys::crypto::MnemonicProvider;
use kotton_sys::secret::SecretsStore;
use std::path::PathBuf;
use kotton_crypto::{
    generate_cek,
    try_mnemonic_to_seed32, Bip39MnemonicProvider,
    OperationalRoots,
};
use kotton_common::crypto::kdf_labels;
use kotton_crypto::daily_credential;
use kotton_session::lock_policy::{self, required_entropy_bits};
use kotton_wire::ipc::LockMode;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

// -- Operational roots & mnemonic-sealed recovery -------------------------------

// -- Public commands -----------------------------------------------------------

/// Create a new user on this machine (first device).
///
/// Generates a new DID, recovery key, and user directory structure.
/// The caller MUST save the recovery key — it's the only way to add devices later.
///
/// ## Returns the runtime; does not make it resident
///
/// Registering the runtime here would make **creating a user and deciding a
/// user is live on this machine the same act** — and the second of those is
/// the daemon's, since the daemon is what owns and ends those lifetimes.
///
/// So creation yields two things and the caller decides what to do with each:
/// the [`kotton_identity::provisioning::UserCreationResult`], which is facts a human must keep, and the
/// runtime, which is a lifetime the machine must decide about. A caller that
/// wants the user resident registers it and says so in a line, rather than the
/// work being hidden inside here.
/// Build a brand-new user's store.
///
/// It lays down no app directory: that would mean calling into the app domain,
/// and so making a *vault* link the app domain. An app directory is the app
/// domain's, and the daemon that has apps lays it down when it makes a user
/// resident (`kuserd`'s residency); a vault has no apps and lays down none.
///
/// The shelves arrive from the host rather than being named here, so a vault
/// can put the same store over a bucket. The daemon that knows it runs on an OS says so once, when it builds
/// its runtime, and nothing below it names a backend.
pub(crate) fn create_user_store(
    shelves: &dyn kotton_sys::store::Shelves,
    user_id: &str,
    did: &str,
    user_dir: PathBuf,
    keys: UserKeys,
) -> Result<kotton_store::runtime::user::UserStore> {
    kotton_store::runtime::user::UserStore::create(user_id, did, user_dir, keys, shelves)
}

/// Reopen an existing user's store. Replaces `UserStore::load`; see the note
/// on [`create_user_store`] about the shelves.
pub(crate) async fn load_user_store(
    shelves: &dyn kotton_sys::store::Shelves,
    user_id: &str,
    did: &str,
    user_dir: PathBuf,
    keys: UserKeys,
) -> Result<kotton_store::runtime::user::UserStore> {
    kotton_store::runtime::user::UserStore::load(user_id, did, user_dir, keys, shelves).await
}

/// Create `user_id` under `passphrase`: a new identity, its keys made here and sealed here.
///
/// **The person and the passphrase are one act.** Their roots and their device key are made in
/// memory, held there, and sealed under the passphrase
/// ([`kotton_identity::provisioning::seal_a_new_person`]) before the device records anyone:
/// no store is written any of them, and none is read back from one. A passphrase below the bar
/// is refused with nothing made, and a create that fails at any step after, the seal among
/// them, is taken back whole, so it leaves no person and no key ([`take_back_a_create`]).
/// A name this device already holds a sealed copy or a key log under is refused before
/// anything is written.
pub async fn create_user(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    passphrase: &str,
) -> Result<(kotton_identity::provisioning::UserCreationResult, Arc<UserStore>)> {
    if user_id.is_empty() {
        return Err(anyhow!("user_id cannot be empty"));
    }
    if user_id.contains('/') || user_id.contains('\\') {
        return Err(anyhow!("user_id cannot contain path separators"));
    }
    // A process spawned for one principal does not mint others.
    // Creating a user is device authority — it belongs to the supervisor's
    // topology, not to some other user's daemon.
    if let Some(principal) = rt.principal() {
        if principal != user_id {
            return Err(anyhow!(
                "this daemon serves '{principal}' and cannot create user '{user_id}' — \
                 user creation on a supervised device goes through kdeviced"
            ));
        }
    }

    // **The credential is assessed here, and here is the only place it can be.**
    //
    // This check used to live in `occupant_host::create_identity`, one layer up,
    // which meant it guarded the guest shell and nothing else: `kotton id create`
    // and `kctl` call this function directly and minted identities with no
    // credential at all — and, since creation stopped minting a recovery phrase,
    // with no way back in either. Two of the three doors were open.
    //
    // The fix was not a third check. `create_user` is what all three doors pass
    // through, so the requirement belongs where the identity is actually made and
    // the guard above it can be deleted. What made the check necessary was that
    // this function was reachable without one.
    //
    // Assessed *before* the registry is touched, so "too weak" is a refusal with
    // nothing created rather than an account that exists and cannot be sealed.
    daily_credential::assess(passphrase, required_entropy_bits())
        .map_err(anyhow::Error::new)?;

    let system_dir = rt.base_dir().join("system");
    let registry = storage::load_users(&system_dir)?;

    if registry.users.iter().any(|u| u.user_id == user_id) {
        return Err(anyhow!("User '{}' already exists", user_id));
    }

    // A directory of the name with no record of it, as an interrupted removal leaves: a sealed
    // copy or a key log there is someone's, and a create writes over neither.
    let user_dir = user_dir_for(rt, user_id);
    if kotton_identity::provisioning::pin_is_set(&user_dir) || !kel_store::load_chain(rt.base_dir(), user_id)?.is_empty() {
        return Err(anyhow!(
            "this device records no user '{user_id}', and keeps keys or a key history under that name, so \
             nothing was created; `kotton id recover {user_id}` restores that identity from its recovery \
             words, or create under another name"
        ));
    }
    let stood = user_dir.exists();

    match make_the_person(rt, user_id, passphrase).await {
        Ok(created) => Ok(created),
        Err(e) => match take_back_a_create(rt, user_id, stood) {
            Ok(()) => Err(anyhow!("'{user_id}' was not created, and nothing of them is kept: {e:#}")),
            Err(left) => Err(anyhow!("'{user_id}' was not created ({e:#}), and not all of it could be removed: {left:#}")),
        },
    }
}

/// [`create_user`]'s writes, in order, from a name this device holds nothing under. Its
/// caller takes them back where one fails.
async fn make_the_person(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    passphrase: &str,
) -> Result<(kotton_identity::provisioning::UserCreationResult, Arc<UserStore>)> {
    let system_dir = rt.base_dir().join("system");
    let user_dir = user_dir_for(rt, user_id);

    // What can refuse goes before any key is made: the directory, and the passphrase's policy.
    storage::create_user_directory(rt.base_dir(), user_id)
        .with_context(|| format!("Failed to create directory for user '{}'", user_id))?;

    // The passphrase is judged before the seal and recorded after it, the order
    // every door that sets one keeps: the record never names a passphrase this
    // device holds nothing under. No binding exists at creation, so nothing
    // counts: the passphrase bar.
    let policy = lock_policy::prepare_policy(
        LockMode::Passphrase,
        0,
        Some(passphrase),
        kotton_sys::secret::AttemptLimiting::None,
    )
    .map_err(|e| anyhow!("{e}"))?;

    // A new identity is a `did:kel` AID whose inception installs a **random**
    // operational key and commits **no recovery authority**. The AID is the
    // self-addressing digest of that inception — the user's DID.
    //
    // All three operational roots are random and independent of the mnemonic,
    // the identity key included.
    //
    // **No mnemonic is minted.** First run asks for nothing at the moment a person
    // has least to lose; recovery is set up afterwards with `add_recovery_phrase`,
    // which grows the committed set. An account with none says so —
    // `empty_recovery_root()` is distinguishable, so the product can tell a person
    // they have no way back in yet rather than implying they do.
    //
    // Made in place, in a value that is zeroed when dropped: where one cannot be made,
    // those made before it are zeroed.
    let mut roots = OperationalRoots { master_secret: [0; 32], identity_key: [0; 32], cek: [0; 32] };
    roots.master_secret = generate_cek()?; // cryptographically-random 32 bytes
    roots.identity_key = generate_cek()?; // cryptographically-random 32 bytes
    roots.cek = generate_cek()?; // cryptographically-random 32 bytes
    // The person's device key on this device: made with the roots, from the system's
    // randomness, and none of them nor the machine's key.
    let device_key = kotton_identity::provisioning::make_device_key();
    let inception = kotton_crypto::kel_verify::build_fresh_inception(
        &ed25519_dalek::SigningKey::from_bytes(&roots.identity_key),
    );
    let did = inception.aid.to_string();

    // The seal, from memory: the copy is written and custody holds what it seals. An
    // account is locked from the moment it exists, so a restart needs the credential.
    //
    // It rests on two things: the doors that take the credential, and `records.db` and `agent.db`
    // refusing when the master is unresolvable rather than opening *unencrypted*,
    // which would make a locked account read as a corrupt one.
    kotton_identity::provisioning::seal_a_new_person(rt, user_id, passphrase, roots, device_key).await?;
    policy.record(rt.base_dir(), user_id).map_err(|e| anyhow!("{e}"))?;

    // Persist the head of the user's KEL. Own-identity resolution
    // (grant issuance/verification via `KelResolver`) replays this locally — no
    // network — honoring the machine-count invariant.
    kel_store::extend(rt.base_dir(), user_id, std::slice::from_ref(&inception))?;

    // No recovery bundle here: there is no phrase yet to seal one under.
    // `add_recovery_phrase` writes it when a person sets recovery up.

    let user_runtime = create_user_store(
        rt.shelves(),
        user_id,
        &did,
        user_dir.clone(),
        // The canonical key assembly, exactly as the load/unlock path does it,
        // so a freshly created user's mount carries the history log from the
        // start rather than only after its first reload. Hand-
        // rolling `UserKeys::new(Some(cek))` here dropped the log key — the very
        // "a call site builds a runtime with a key missing" slip that
        // `resolve_user_keys` exists to prevent.
        resolve_user_keys(rt.secrets(), user_id, history_writer(rt, user_id)?.as_deref())?,
    )?;

    let now = SystemTime::now();
    // Use the stable device-level fingerprint (not per-user).
    let device_fingerprint = rt.device_fingerprint().to_string();
    let device_info = DeviceInfo {
        device_id: format!("device_{}", user_id),
        device_name: hostname::get()
            .ok()
            .and_then(|h| h.to_str().map(String::from))
            .unwrap_or_else(|| "Unknown Device".to_string()),
        fingerprint: device_fingerprint.clone(),
        added_at: now,
        last_seen: now,
    };

    // The device list is `peer`'s and the config is the store's: two files,
    // no shared state, so two calls. `UserStore` bundled them behind one
    // `save()`, which is what made a device list look like store business.
    let mut devices = kotton_peer::devices::DeviceList::load(&user_dir)?;
    devices.add(device_info)?;
    devices.save(&user_dir)?;
    user_runtime.save_config()?;

    // The device records the person last, once everything of theirs stands.
    let mut registry = storage::load_users(&system_dir)?;
    registry.users.push(UserRecord {
        user_id: user_id.to_string(),
        did: did.clone(),
        did_method: "kel".to_string(),
        aliases: vec![],
        created_at: now,
        last_active: now,
        versions: ComponentVersions::default(),
    });
    storage::save_users(&system_dir, &registry)?;

    let mut routing = storage::load_device_routing(&system_dir)?;
    routing
        .routes
        .insert(device_fingerprint.clone(), user_id.to_string());
    storage::save_device_routing(&system_dir, &routing)?;

    rt.register_device(device_fingerprint.clone(), user_id.to_string());

    Ok((
        kotton_identity::provisioning::UserCreationResult {
            user_id: user_id.to_string(),
            did,
            device_fingerprint,
        },
        Arc::new(user_runtime),
    ))
}

/// Take back a create that failed. The keys custody holds are let go of first, whatever else
/// refuses, with the copy secrets their copies name; then the record, the routes, the sealed
/// copy, the key log, the directory and the lock policy. Every removal is asked, whichever one
/// refuses, and every refusal is answered. A directory that stood before the create (`stood`)
/// is not the create's to delete: the sealed copy and the key log go from it, and the rest
/// stays, what the create wrote there after the seal (its store, config and device list)
/// included.
fn take_back_a_create(rt: &dyn ProvisioningHost, user_id: &str, stood: bool) -> Result<()> {
    let base = rt.base_dir();
    let system_dir = base.join("system");
    let mut asked = vec![
        remove_person_secrets(rt, user_id),
        unrecord(&system_dir, user_id),
        unroute(&system_dir, user_id),
    ];
    rt.unregister_user_devices(user_id);
    asked.push(kotton_identity::provisioning::remove_sealed_copy(rt, user_id).map(drop));
    asked.push(kel_store::remove_begun(base, user_id));
    if !stood {
        asked.push(remove_the_directory(&user_dir_for(rt, user_id)));
    }
    asked.push(remove_the_policy(base, user_id));

    let refused: Vec<String> = asked.into_iter().filter_map(Result::err).map(|e| format!("{e:#}")).collect();
    if refused.is_empty() {
        return Ok(());
    }
    Err(anyhow!("{}", refused.join("; ")))
}

/// The person on this device whose key log commits `recovery_key` as an
/// authority: the lookup a login by recovery key with no name makes, by itself, so
/// a door can learn the name before it takes that person's lock and then make the
/// login with the name, which checks the phrase against that name's log again. It
/// reads the device's list of people and their key logs, and writes nothing.
pub fn whose_log_commits(base_dir: &Path, recovery_key: &str) -> Result<String> {
    let seed32 = try_mnemonic_to_seed32(recovery_key).map_err(|e| anyhow!(e))?;
    let registry = storage::load_users(&base_dir.join("system"))?;
    whose_log_commits_seed(base_dir, &registry, &seed32)
}

/// [`whose_log_commits`] for a phrase already turned into its seed: the first
/// person on `registry` whose key log commits it.
fn whose_log_commits_seed(base_dir: &Path, registry: &storage::UsersRegistry, seed32: &[u8; 32]) -> Result<String> {
    registry
        .users
        .iter()
        .find(|u| kel_store::load_chain(base_dir, &u.user_id).is_ok_and(|chain| phrase_holds_authority(&chain, seed32)))
        .map(|u| u.user_id.clone())
        .ok_or_else(|| {
            anyhow!(
                "No identity on this device has this recovery phrase as an authority. \
                 If this device has never held the identity, its key history is not here \
                 to check the phrase against yet."
            )
        })
}

/// Login with a recovery key (BIP39 mnemonic) on a new or existing device.
///
/// **A phrase is checked against a key log, never taken on a name's word.** The
/// DID is not derived from the phrase, which cannot compute it. What a phrase can
/// do is reveal the reserve key a log commits, and [`phrase_holds_authority`] asks
/// exactly that of a log: the question `recover` asks before it installs anything,
/// and the one a node asks before it serves a chain. Which log is asked is what
/// `user_id_hint` says:
///
/// - **A name** names the log. If this device holds anything under that name (a
///   record, a resident store, a key log, a copy of a root), the phrase must be an
///   authority in that name's log, or the login is refused and nothing is written.
///   A name this device holds nothing under has no log here to check the phrase
///   against: it is claimed locked, with no DID and no key, and only `recover`
///   proves the phrase, against a chain fetched from a paired node, before
///   installing anything.
/// - **No name** asks every local log, and the user whose log commits the phrase
///   is the one logged in.
///
/// **A login by recovery key keeps no key.** A phrase that proves opens a session
/// for a person resident here whose roots are open, and does nothing else: it
/// opens no copy sealed under the phrase and writes no root, so no key of the
/// person's is kept that no passphrase seals. Where their roots are not open here,
/// or they are not resident, it refuses in one sentence, with nothing opened or
/// written, naming what opens or restores their keys under a passphrase
/// ([`keeps_no_key`]). A claim keeps no key either.
///
/// Returns `(user_id, device_fingerprint, runtime)` on success.
///
/// Like [`create_user`], it hands back the runtime rather than making it
/// resident, so the daemon has the handle it needs to read the DID rather than
/// re-resolving the user from the registry. `resident` is the caller's answer to
/// "is the user the name names already live here?": the registry of live users is
/// the daemon's, so only the caller can know.
pub async fn login_with_recovery_key(
    rt: &dyn ProvisioningHost,
    recovery_key: &str,
    user_id_hint: Option<&str>,
    device_name: Option<String>,
    resident: Option<Arc<UserStore>>,
) -> Result<(String, String, Arc<UserStore>)> {
    let seed32 = try_mnemonic_to_seed32(recovery_key).map_err(|e| anyhow!(e))?;

    let system_dir = rt.base_dir().join("system");
    let mut registry = storage::load_users(&system_dir)?;

    // Which log the phrase is checked against: the one the name names, or, with
    // no name, the local log that commits it.
    let user_id = match user_id_hint {
        Some(name) => name.to_string(),
        None => whose_log_commits_seed(rt.base_dir(), &registry, &seed32)?,
    };
    let user_id = &user_id;
    let chain = kel_store::load_chain(rt.base_dir(), user_id)?;

    if !phrase_holds_authority(&chain, &seed32) {
        // The phrase is no authority in this name's log, and an empty log commits
        // nothing. That refuses the login whenever this device holds anything under
        // the name: what it holds is someone's, and a phrase that does not prove
        // gets none of it.
        let held = registry.users.iter().any(|u| &u.user_id == user_id)
            || resident.is_some()
            || user_dir_for(rt, user_id).exists()
            || stored_identity_key(rt, user_id)?.is_some()
            || resolve_master_secret(rt.secrets(), user_id)?.is_some();
        if held {
            return Err(anyhow!(
                "this recovery phrase is not an authority in '{user_id}'s key log on this \
                 device, so nothing was opened or written"
            ));
        }
        return claim_locked(rt, &system_dir, &mut registry, user_id, device_name);
    }

    // Resident is not the same as open. A person loaded at daemon start has a
    // `UserStore` and may hold no roots, which is the state a locked account boots
    // into. Where their roots are open, the login is a re-authentication, after a
    // session lock or expiry, and the daemon handler issues a fresh session token;
    // the device, already registered, is not registered again. Where they are not,
    // or the person is not resident, the login refuses: a login by recovery key
    // keeps no key. "Not open" is the store answering that it holds no master
    // secret; a store that could not answer is its own error.
    let open = resolve_master_secret(rt.secrets(), user_id)
        .with_context(|| format!("'{user_id}'s roots could not be read on this device, so nothing was opened"))?
        .is_some();
    match resident {
        Some(existing) if open => Ok((user_id.clone(), rt.device_fingerprint().to_string(), existing)),
        Some(_) => Err(keeps_no_key(rt, user_id, Resident::Yes)),
        None => Err(keeps_no_key(rt, user_id, Resident::No)),
    }
}

/// Whether the person a refused login names has a store resident here: what the
/// refusal says is not open.
#[derive(Clone, Copy)]
enum Resident {
    Yes,
    No,
}

/// The refusal of a login by recovery key for a person whose phrase proves and
/// whose roots are not open here, or who is not resident: one sentence, with
/// nothing opened or written, naming what opens or restores their keys under a
/// passphrase. It reads whether a sealed copy of theirs stands, and writes
/// nothing:
///
/// - where one stands, `kotton id unlock`, which opens it under the passphrase it
///   is sealed under, or `kotton id recover`, which restores their keys under a
///   new one, for a person who no longer has that passphrase;
/// - otherwise `kotton id recover`.
///
/// Each runs with no session: an unlock and a recovery each establish one.
fn keeps_no_key(rt: &dyn ProvisioningHost, user_id: &str, resident: Resident) -> anyhow::Error {
    let what = match resident {
        Resident::Yes => format!("'{user_id}'s keys are not open on this device"),
        Resident::No => format!("'{user_id}' is not loaded on this device"),
    };
    let remedy = if kotton_identity::provisioning::pin_is_set(&user_dir_for(rt, user_id)) {
        format!(
            "`kotton id unlock {user_id}` opens their keys under the passphrase they are sealed under, \
             or `kotton id recover {user_id}` restores them under a new one"
        )
    } else {
        format!("`kotton id recover {user_id}` restores their keys under a passphrase")
    };
    anyhow!("{what} and a login by recovery key keeps no key, so nothing was opened or written; {remedy}")
}

/// Claim `user_id` **locked** on a device that holds nothing under that name: a
/// registered user with no DID and no roots, the state a locked account boots
/// into. There is no log here to check a phrase against, so nothing is installed;
/// `recover` fetches the chain and the sealed copy from a paired node, proves the
/// phrase against the chain, and only then installs anything. Until it runs, this
/// device holds a name and no key.
fn claim_locked(
    rt: &dyn ProvisioningHost,
    system_dir: &Path,
    registry: &mut storage::UsersRegistry,
    user_id: &str,
    device_name: Option<String>,
) -> Result<(String, String, Arc<UserStore>)> {
    let now = SystemTime::now();
    registry.users.push(UserRecord {
        user_id: user_id.to_string(),
        did: String::new(),
        did_method: "kel".to_string(),
        aliases: vec![],
        created_at: now,
        last_active: now,
        versions: ComponentVersions::default(),
    });
    storage::save_users(system_dir, registry)?;
    storage::create_user_directory(rt.base_dir(), user_id)
        .with_context(|| format!("Failed to create directory for '{}'", user_id))?;

    tracing::info!(
        user_id = %user_id,
        "identity claimed on a device that has never held it; locked until `recover`"
    );
    let user_runtime =
        create_user_store(rt.shelves(), user_id, "", user_dir_for(rt, user_id), UserKeys::new(None))
            .with_context(|| format!("Failed to initialise user runtime for '{}'", user_id))?;
    let device_fingerprint = register_this_device(rt, user_id, device_name)?;
    user_runtime.save_config()?;
    Ok((user_id.to_string(), device_fingerprint, Arc::new(user_runtime)))
}

/// The identity signing key this device already holds for `user_id`, if any,
/// through the general read. A login by recovery key asks it only whether this
/// device holds something under a name; it takes no key from it.
///
/// `Ok(None)` only when the store answered that it holds none; a store that
/// could not be read is its error.
fn stored_identity_key(rt: &dyn ProvisioningHost, user_id: &str) -> Result<Option<[u8; 32]>> {
    let label = kdf_labels::identity_signing_key(user_id);
    Ok(rt
        .secrets()
        .get_secret(&label)
        .map_err(|e| anyhow!("could not read {label} from the secrets store: {e}"))?
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok()))
}

fn user_dir_for(rt: &dyn ProvisioningHost, user_id: &str) -> PathBuf {
    rt.base_dir().join("users").join(user_id)
}

/// Record this machine as one of `user_id`'s devices: the device list in the
/// user directory, the fingerprint → user route, and the runtime's routing table.
/// Returns the fingerprint. Shared by every path that brings an identity onto a
/// device, including the locked claim a cold `login` makes.
pub(crate) fn register_this_device(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    device_name: Option<String>,
) -> Result<String> {
    let user_dir = user_dir_for(rt, user_id);
    let system_dir = rt.base_dir().join("system");
    let device_fingerprint = rt.device_fingerprint().to_string();
    let now = SystemTime::now();

    let mut devices = kotton_peer::devices::DeviceList::load(&user_dir)?;
    devices.add(DeviceInfo {
        device_id: format!("device_{}_{}", user_id, device_fingerprint),
        device_name: device_name.unwrap_or_else(|| {
            hostname::get()
                .ok()
                .and_then(|h| h.to_str().map(String::from))
                .unwrap_or_else(|| "Unknown Device".to_string())
        }),
        fingerprint: device_fingerprint.clone(),
        added_at: now,
        last_seen: now,
    })?;
    devices.save(&user_dir)?;

    let mut routing = storage::load_device_routing(&system_dir)?;
    routing
        .routes
        .insert(device_fingerprint.clone(), user_id.to_string());
    storage::save_device_routing(&system_dir, &routing)?;

    rt.register_device(device_fingerprint.clone(), user_id.to_string());
    Ok(device_fingerprint)
}

/// Does this phrase hold recovery authority over `chain`?
///
/// Whether the set the tip commits holds the phrase on any rung it can stand on
/// (`kel_verify::phrase_rung`), which is what [`rotate_identity_to_key`] then reveals, so a
/// phrase that passes here produces an event that is accepted rather than one that looks right
/// and is rejected. Verifies rather than derives: the AID is random and the phrase cannot
/// compute it, and this is the stronger question anyway ("may this phrase act for it?").
pub fn phrase_holds_authority(chain: &[kotton_wire::kel::KelEvent], seed32: &[u8; 32]) -> bool {
    kotton_crypto::kel_verify::phrase_rung(chain, seed32).is_some()
}

/// Whether the words whose seed is `seed32` would recover the identity whose log is `log`, by
/// making the recovery: the rotation [`rotate_identity_to_key`] would write, onto a key made
/// for this and dropped, and the whole log replayed with it on the end. Answers that rotation,
/// which is written nowhere.
pub(super) fn would_recover(log: &[kotton_wire::kel::KelEvent], seed32: &[u8; 32]) -> Result<kotton_wire::kel::KelEvent> {
    use kotton_crypto::kel_verify::{resolve_current_key, rotation_by_phrase, LocalArbiter};
    let onto = ed25519_dalek::SigningKey::from_bytes(&generate_cek()?);
    let rotation = rotation_by_phrase(log, seed32, &onto, RECOVERY_CONTEST_MIN_SECONDS).map_err(|why| anyhow!(why))?;
    let recovered = [log, std::slice::from_ref(&rotation)].concat();
    let speaks = resolve_current_key(&recovered, &LocalArbiter, false).map_err(|why| anyhow!(why))?;
    if speaks.as_bytes() != &onto.verifying_key().to_bytes() {
        return Err(anyhow!("a recovery by them does not install the key it names"));
    }
    Ok(rotation)
}

// ── Key health and migration — `core/crypto`'s ────────────────────────────────
//
// The wrappers resolve what the domain deliberately does not know: whether a PIN
// is set (the runtime owns the vault filename — see `pin_is_set`) and which DID
// this user has (reading the registry would make `crypto` depend on the
// runtime's storage module).

pub use kotton_crypto::key_health::{KeyHealthResult, RecoveryLayerStatusResult};

// ── Recovery status and mnemonic confirmation — moved to `core/identity` ──────
//
// The wrappers supply the one thing the domain deliberately does not know:
// whether a PIN vault exists. The runtime owns that filename (see `pin_is_set`),
// and duplicating the probe is how it was wrong before.

pub use kotton_identity::recovery::RecoveryStatus;

/// Load existing users from disk into the runtime.
///
/// Called once at startup when the machine is built. When the config names a
/// [`principal`](crate::config::RuntimeConfig::principal) (this process was
/// spawned for one user), only that user is loaded and only that user's keys
/// are resolved; everyone else on the device stays out of this process's
/// memory. With no principal (unsupervised dev/compat mode) every user loads,
/// as one daemon always has.
/// Load every user this process is permitted to serve, and **return** them.
///
/// Returns rather than registers: which users a process loads is a question
/// about principal scoping, answered here from the on-disk registry and
/// `config.principal`; which loaded users are
/// *resident* is the daemon's bookkeeping. Splitting them also makes the
/// principal-scoping tests assert on a returned set rather than on hidden state,
/// which is the stronger assertion — a load that silently registered nobody used
/// to look identical to one that registered everybody until something else
/// asked.
pub(crate) async fn load_users_on_startup(
    rt: &dyn ProvisioningHost,
) -> Result<Vec<(String, Arc<UserStore>)>> {
    let system_dir = rt.base_dir().join("system");

    let registry = storage::load_users(&system_dir).context("Failed to load users registry")?;

    let routing_data =
        storage::load_device_routing(&system_dir).context("Failed to load device routing")?;

    rt.restore_device_routes(routing_data.routes);

    let principal = rt.principal();
    let serving = |record: &UserRecord| match principal {
        // Matched by DID (what kdeviced spawns with) or user id (dev launches).
        Some(p) => record.did == p || record.user_id == p,
        None => true,
    };
    if let Some(p) = principal {
        let others = registry.users.iter().filter(|u| !serving(u)).count();
        if !registry.users.iter().any(&serving) {
            // Not fatal: a joining device starts with no record for its user
            // (DeviceJoin creates it), and the strict fail-without-it form is
            // not built. Nothing loads meanwhile.
            tracing::warn!(principal = %p, "no user record matches this daemon's principal yet");
        } else if others > 0 {
            tracing::info!(
                principal = %p,
                skipped = others,
                "serving one principal; other users on this device are not loaded into this process"
            );
        }
    }

    // The copy secrets no copy names, removed before this process can seal. Only
    // where this process serves the whole device: a process spawned for one
    // principal shares the device's store with the others, and one of them may
    // have kept a secret for a copy it has not written yet.
    if principal.is_none() {
        match kotton_identity::provisioning::sweep_copy_secrets(rt) {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "removed the copy secrets no copy on this device names"),
            Err(e) => tracing::warn!("the copy secrets no copy names were not swept: {e:#}"),
        }
    }

    let mut loaded = Vec::new();
    for user_record in registry.users.iter().filter(|u| serving(u)) {
        // No device keeps a share of the identity's key: the names written for a
        // share, a package, a join's key and its delegation are deleted as the
        // person is loaded, and nothing reads or writes them.
        kotton_identity::provisioning::delete_what_an_earlier_build_wrote(rt.secrets(), &user_record.user_id);
        let user_dir = rt.base_dir().join("users").join(&user_record.user_id);
        // Keys the store could not read load the user **keyless** — the state a
        // locked account boots into, and nothing in it writes or
        // mints: a keyless store migrates nothing and opens no database, and the
        // resolvers no longer fall back to a key derived from another root, so
        // keyless means no keys, never wrong ones. A locked keychain is
        // transient; the next unlock's `rekey_resident_store` rebuilds this
        // store with the roots it restores. Skipping the user instead left no
        // resident store for any unlock to rekey until the daemon restarted.
        let writer = match history_writer(rt, &user_record.user_id) {
            Ok(writer) => writer,
            Err(e) => {
                tracing::warn!(user_id = %user_record.user_id, "the device key could not be read: {e:#}");
                None
            }
        };
        let keys = match resolve_user_keys(rt.secrets(), &user_record.user_id, writer.as_deref()) {
            Ok(keys) => keys,
            Err(e) => {
                tracing::warn!(
                    user_id = %user_record.user_id,
                    "the secrets store could not be read; loaded keyless until the next unlock: {e:#}"
                );
                UserKeys::new(None)
            }
        };
        // A person whose content key reads here and whose device key does not holds no device
        // key on this device: an identity made before device keys, or one an earlier build's
        // login with a recovery key brought here. Said once, at load.
        if keys.cek.is_some() && writer.is_none() {
            tracing::warn!(
                user_id = %user_record.user_id,
                "this device holds no device key of this person's: they are answered by nobody here, \
                 dial nobody and write no history until `kotton id recover` gives them one"
            );
        }
        match load_user_store(
            rt.shelves(),
            &user_record.user_id,
            &user_record.did,
            user_dir,
            keys,
        )
        .await
        {
            Ok(user_runtime) => {
                // Bring a pre-blinding store up to blinded keys before it
                // serves anything. Best-effort — a failure leaves the mount Plain
                // with plaintext fallback (still readable), and the resumable pass
                // retries next startup.
                if let Err(e) = user_runtime.migrate_pending_mounts().await {
                    tracing::warn!(
                        user_id = %user_record.user_id,
                        "RFC-0044 mount migration deferred: {e}"
                    );
                }
                loaded.push((user_record.user_id.clone(), user_runtime));
            }
            Err(e) => {
                eprintln!(
                    "Warning: Failed to load user '{}': {}",
                    user_record.user_id, e
                );
            }
        }
    }

    Ok(loaded
        .into_iter()
        .map(|(user_id, runtime)| (user_id, Arc::new(runtime)))
        .collect())
}

// -- Recovery status ----------------------------------------------------------

// -- Key health ---------------------------------------------------------------

// -- Post-quantum migration ---------------------------------------------------

// -- Private helpers -----------------------------------------------------------

/// The minimum contest window carried on a mnemonic recovery rotation.
/// For a lone factor it is moot — the recovery finalizes immediately — but it is
/// committed (signed) now so it becomes load-bearing the moment the witnessed
/// multi-factor arbiter lands (`RECOVERY-ARBITER.md`), with no schema change.
const RECOVERY_CONTEST_MIN_SECONDS: u64 = 7 * 24 * 60 * 60;

// -- Tests ---------------------------------------------------------------------

/// Resolve every leaf key a [`UserKeys`] carries, from the secrets store.
///
/// The single place a runtime's keys are assembled, so a new key (the pack
/// key, the log key) is added here rather than at each call site —
/// and so no call site can accidentally build a runtime with one key missing.
///
/// A root the store could not read is an error, not a key the user lacks: a
/// runtime built keyless over it would read as locked, and one created over it
/// would carry no CEK for data that has one.
///
/// `device_did` is the `did:key` of the person's device key on this device
/// ([`history_writer`]), which writes their history; with none, the store
/// appends no history.
pub(crate) fn resolve_user_keys(
    secrets: &(dyn SecretsStore + Send + Sync),
    user_id: &str,
    device_did: Option<&str>,
) -> Result<UserKeys> {
    let keys = UserKeys::new(resolve_operational_cek(secrets, user_id)?);
    // History is db-domain, so it needs `master_secret` rather than the CEK. A
    // node that holds the CEK but not `master_secret` therefore packs and reads
    // objects but appends no history, which is the correct behaviour rather than a degradation: it
    // could not open a segment it wrote. Nor does a person whose device key does
    // not read here: their history is written under that key's name or not at all.
    Ok(match (resolve_master_secret(secrets, user_id)?, device_did) {
        (Some(ms), Some(writer)) => keys.with_log(writer, &ms),
        _ => keys,
    })
}

/// The `did:key` of `user_id`'s device key on this device, as `core/identity`
/// reads it ([`kotton_identity::provisioning::read_device_key`]): the writer of
/// their store's history. `None` where no key of theirs reads, and an error
/// where the read fails.
pub(crate) fn history_writer(rt: &dyn ProvisioningHost, user_id: &str) -> Result<Option<String>> {
    Ok(kotton_identity::provisioning::read_device_key(rt, user_id)?
        .and_then(|held| held.key.verifying_key().ok())
        .map(|public| kotton_crypto::DidKeyMethod::from_public_key(&public).to_string()))
}

/// Give this identity a recovery phrase — the "set up recovery" action.
///
/// Generates a BIP-39 mnemonic, commits its first reserve key
/// (`pub(K_rec[0])`) by **growing** the identity's recovery set, and seals
/// mnemonic-recoverable copies of the random operational roots. Returns the
/// mnemonic, which is shown once and never stored.
///
/// # Why this exists as its own action
///
/// A fresh identity is minted with **no** recovery authority
/// (`build_fresh_inception`), so first run asks for nothing at the moment a person
/// has least to lose. Recovery is set up afterwards, when they add a device, buy
/// storage, or ask for it — and this is that step.
///
/// The event is `RotationAddRecovery`, authorized by the operational key already on
/// this device. That is safe because the growth rule forbids subtraction: this can
/// add a way in and can never remove one, so it cannot be used to evict an existing
/// authority even by someone holding the device.
///
/// Adding a *second* authority later goes through this same path and costs no more
/// than the first, which is the point — adding devices and storage are ordinary
/// repeated actions, not ceremonies.
///
/// **The words are proved before anyone has them.** What they would do is done, over the
/// log as it will stand with them added ([`would_recover`]), before the log or the copies are
/// written; where they would not recover it the answer is a refusal and nothing is changed.
pub async fn add_recovery_phrase(
    base_dir: &Path,
    secrets: &(dyn SecretsStore + Send + Sync),
    user_id: &str,
) -> Result<String> {
    add_recovery_phrase_proved_by(base_dir, secrets, user_id, |log, seed32| would_recover(log, seed32).map(drop))
}

/// [`add_recovery_phrase`], the proof of the words given by its caller: a case hands one that
/// refuses.
fn add_recovery_phrase_proved_by(
    base_dir: &Path,
    secrets: &(dyn SecretsStore + Send + Sync),
    user_id: &str,
    recovers: impl Fn(&[kotton_wire::kel::KelEvent], &[u8; 32]) -> Result<()>,
) -> Result<String> {
    let chain = kotton_identity::kel_store::load_chain(base_dir, user_id)?;
    let prev = chain
        .last()
        .ok_or_else(|| anyhow!("user '{user_id}' has no KEL (legacy did:key account)"))?;

    // Grow, never replace, and grow from the set the tip committed: the one
    // `committed_set` returns for it. The prior set is carried on the event that
    // committed it, which is why a set travels in the clear — containment is not a
    // property a Merkle root can prove. A tip that commits a set and carries none
    // that makes it has nothing to grow from, and a tip that carries a set its commitment
    // does not make is refused whatever it commits, so nothing is appended or sealed.
    use kotton_crypto::kel_verify::{carried_set, Carried};
    let mut set = match carried_set(prev) {
        Carried::Makes(committed) => committed.to_vec(),
        Carried::Nothing if prev.recovery_commitment == kotton_crypto::kel_verify::empty_recovery_root() => {
            Vec::new()
        }
        Carried::Nothing | Carried::DoesNotMake => {
            return Err(anyhow!(
                "this identity's log does not carry the recovery set its tip commits, so an \
                 authority cannot be added to it"
            ))
        }
    };

    let mnemonic = Bip39MnemonicProvider
        .generate()
        .map_err(|e| anyhow!("Failed to generate mnemonic: {}", e))?;
    let seed32 = try_mnemonic_to_seed32(&mnemonic).map_err(|e| anyhow!(e))?;
    let krec0 = kotton_crypto::kel_verify::kel_recovery_pubkey(
        &kotton_crypto::kdf::derive_kel_recovery_key(&seed32, 0),
    );

    // Not a user-facing refusal: the phrase was generated three lines up, so a
    // collision here means the RNG repeated itself. It is kept as the assertion it
    // actually is, because the failure it catches is one a person could not see —
    // an "added" authority that silently was not.
    if set.contains(&krec0) {
        return Err(anyhow!(
            "generated a recovery phrase already committed for this identity — refusing \
             rather than reporting an authority that was not added"
        ));
    }
    set.push(krec0);

    let signing_hex = secrets
        .get_secret(&kdf_labels::identity_signing_key(user_id))
        .context("reading the operational key")?
        .ok_or_else(|| anyhow!("no operational key for '{user_id}' — cannot authorize"))?;
    let signing_bytes: [u8; 32] = hex::decode(signing_hex)
        .context("identity signing key is not hex")?
        .try_into()
        .map_err(|_| anyhow!("identity signing key is not 32 bytes"))?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&signing_bytes);

    // Everything the words are for is in hand before anything is written: the roots the
    // copy seals, and the proof that the words recover the log as it will stand.
    let master_secret = resolve_master_secret(secrets, user_id)?
        .ok_or_else(|| anyhow!("no master_secret for '{user_id}'"))?;
    let cek = resolve_operational_cek(secrets, user_id)?
        .ok_or_else(|| anyhow!("no CEK for '{user_id}'"))?;
    let event = kotton_crypto::kel_verify::build_add_recovery(prev, &set, &sk);
    let stands = [&chain[..], std::slice::from_ref(&event)].concat();
    recovers(&stands, &seed32).map_err(|why| {
        anyhow!("the words just made would not recover '{user_id}' ({why:#}), so none were added; nothing was changed")
    })?;

    kotton_identity::kel_store::extend(base_dir, user_id, std::slice::from_ref(&event))?;
    // The copies of the random roots this phrase opens, sealed beside the other phrases'.
    write_recovery_bundle(base_dir, user_id, &seed32, &master_secret, &cek)?;

    Ok(mnemonic)
}

/// Rotate the user's operational identity key via a **mnemonic recovery rotation**
/// (the headline "survive key compromise" move).
///
/// Reveals the pre-committed reserve key `K_rec[i]` (mnemonic-derived — an attacker
/// holding the *current* key cannot open it), installs a fresh **random**
/// operational key as the new authoritative key-state, pre-commits the next reserve,
/// and appends the rotation to the user's KEL. The `did:kel` AID is **unchanged** —
/// the identity survives the key change; every future signature uses the new key and
/// signatures by the old (compromised) key stop verifying.
///
/// Single-device (lone factor) today: the rotation finalizes immediately. Returns
/// the new operational verifying key (hex) and how many other sets of words it retired.
/// Errors if the mnemonic does not match this identity or the user has no KEL (a legacy
/// `did:key` account cannot rotate).
///
/// **The vault follows the key.** A person with a vault keeps the durable copy of
/// their roots there, and every unlock restores what it seals; a rotation that
/// left it sealing the retired key would be undone by the next restart. So a
/// staged vault is sealed around the new key under `credential` before the key
/// log is appended. Custody
/// holds the roots and never the credential, nor the key derived from it, so the
/// credential is asked for — the same reason `bind_device` asks — and proved by
/// opening the vault **before** anything irreversible. The new vault is sealed
/// before the key log is appended and renamed into place after, so a rotation
/// either lands with its vault or leaves nothing changed; a crash between the two
/// is finished by the next unlock. Three refusals, each with
/// nothing changed: a person with no vault, a person with one and no credential, and a person with a
/// vault who is locked, for whom memory custody holds no identity key, which
/// would otherwise be kept by nobody.
///
/// **The key it retires is read once.** For a person with a vault it is read
/// from memory custody alone ([`ProvisioningHost::held_identity_key`]), whatever
/// the platform's store holds, and that read is the proof the person is held;
/// a person with none is refused, with nothing changed: this device would have
/// nowhere sealed to keep the new key. It is handed to
/// [`rotate_identity_to_key`], which keeps it sealed to the new key and reads no
/// store for it. **The new key of a person with a vault goes to memory custody
/// alone**, replaced in their entry where custody still holds them
/// ([`NewKeyGoes::MemoryWhereHeld`]), and written nowhere where it does not:
/// their staged vault seals it, the key log decides that vault is the vault, and
/// the next unlock restores it. So whenever custody ends the person's unlock, the
/// rotation is either refused with nothing changed, where the end comes before
/// the staged vault is written, or lands with the key it retired kept, its
/// vault sealing the new key, and nothing of the person's in the platform's
/// store.
///
/// **The recovery copies follow the log.** Once the rotation is in the key log, the file of
/// sealed copies is written with the copy under the words used and those under words the log
/// still answers ([`write_recovery_bundle_after_a_rotation`]). The roots it seals are read before anything
/// is written, and a person whose roots do not read is refused with nothing changed. A
/// write that fails after the key log took the rotation leaves the file as it stood, which
/// is logged and does not undo the rotation.
pub async fn rotate_identity_via_mnemonic(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    recovery_key: &str,
    credential: Option<&str>,
) -> Result<RotatedIdentity> {
    if !kotton_identity::provisioning::pin_is_set(&user_dir_for(rt, user_id)) {
        return Err(anyhow!(
            "this device keeps no sealed copy of your keys, so it has nowhere to keep a new one; \
             the rotation was refused and nothing changed. {}",
            kotton_identity::provisioning::the_way_back(user_id)
        ));
    }
    let credential = credential.ok_or_else(|| {
        anyhow!(
            "'{user_id}' keeps their keys in a vault sealed under their passphrase, and a \
             rotation re-seals it around the new key — give the passphrase with the rotation"
        )
    })?;
    let live = kotton_identity::provisioning::open_vault_under(rt, user_id, credential)
        .context("the rotation was refused and nothing changed")?;
    // A staged vault left by an earlier rotation is settled first — it may
    // be the only sealed copy of the key the log installs, and staging this
    // rotation would overwrite it. What cannot be settled refuses. So does
    // one that was just promoted: custody still holds the key the live vault
    // restored, not the one the log installs, and a rotation from here would
    // retire the wrong key and leave the installed one held nowhere. The
    // unlock is what moves the promoted roots into custody.
    if kotton_identity::provisioning::settle_staged_vault(rt, user_id, credential, &live) {
        return Err(anyhow!(
            "an earlier rotation's vault for '{user_id}' was completed just now; unlock \
             again so this device holds the key it installed, then rotate — nothing else \
             changed"
        ));
    }
    if rt
        .base_dir()
        .join("users")
        .join(user_id)
        .join(kotton_identity::provisioning::STAGED_VAULT_FILE)
        .exists()
    {
        return Err(anyhow!(
            "an earlier rotation's vault for '{user_id}' could not be settled; the rotation \
             was refused and nothing changed"
        ));
    }
    // The one read of the key being retired: from memory custody alone, and
    // the proof the person is held. What it answers is the key kept below.
    let Some((held, _until)) = rt.held_identity_key(user_id) else {
        return Err(anyhow!(
            "'{user_id}' is locked on this device; unlock first — a rotation from here \
             would keep no retired key and seal the vault without one"
        ));
    };
    let retiring = key_being_retired(&held)?;

    // The data roots the copy under these words seals, read while nothing is written yet.
    let refused = "the rotation was refused and nothing changed";
    let master_secret = zeroize::Zeroizing::new(
        resolve_master_secret(rt.secrets(), user_id)
            .context(refused)?
            .ok_or_else(|| anyhow!("no master_secret for '{user_id}'; {refused}"))?,
    );
    let cek = zeroize::Zeroizing::new(
        resolve_operational_cek(rt.secrets(), user_id)
            .context(refused)?
            .ok_or_else(|| anyhow!("no CEK for '{user_id}'; {refused}"))?,
    );

    // A fresh random operational key (operational material is random, not
    // mnemonic-derived — only the reserve lineage is).
    let new_sk = ed25519_dalek::SigningKey::from_bytes(&generate_cek()?);

    // The vault is sealed around the new key **before** the append, because the
    // append cannot be taken back: a re-seal that fails after it has landed the
    // rotation with the vault sealing the retired key, and the next unlock
    // restores that one.
    // Staged beside the vault, under the same credential and against the same
    // binding; the live vault is not touched until the key log names the new key.
    kotton_identity::provisioning::stage_rotated_vault(rt, user_id, credential, &new_sk.to_bytes())
        .context("the rotation was refused and nothing changed: the vault could not be sealed around the new key")?;

    let rotated = rotate_identity_to_key(
        rt.base_dir(),
        rt.secrets(),
        user_id,
        recovery_key,
        &new_sk,
        Some(&retiring),
        NewKeyGoes::MemoryWhereHeld(rt),
    )
    .await;

    // Whatever `rotate_identity_to_key` returned, the key log decides: once it
    // installs the new key, the staged vault is the vault — even when a later
    // step failed, since the next unlock must restore the key the log names.
    // Until then it seals a key nothing installed, and goes.
    match kotton_identity::provisioning::key_log_installs(
        rt.base_dir(),
        user_id,
        &new_sk.to_bytes(),
    ) {
        Ok(true) => {
            if let Err(e) = kotton_identity::provisioning::commit_staged_vault(rt, user_id) {
                // The key log installs the new key, and the staged vault
                // sealing it is whole beside the vault; the next unlock
                // renames it in.
                tracing::warn!(
                    user_id = %user_id,
                    "the key was rotated and its vault is staged; the next unlock \
                     finishes it: {e:#}"
                );
            }
        }
        Ok(false) => kotton_identity::provisioning::discard_staged_vault(rt, user_id),
        // Kept for the unlock to decide: it may be the only sealed copy of
        // the key the log installs.
        Err(e) => tracing::warn!(
            user_id = %user_id,
            "the key log could not be read after a rotation; its staged vault is \
             kept for the next unlock to decide: {e:#}"
        ),
    }
    let Rotation { words_retired, .. } = rotated?;
    let written = try_mnemonic_to_seed32(recovery_key).map_err(|e| anyhow!(e)).and_then(|seed32| {
        let log = kotton_identity::kel_store::load_chain(rt.base_dir(), user_id)?;
        let in_force = kotton_crypto::kel_verify::claimable_authorities(&log);
        write_recovery_bundle_after_a_rotation(rt.base_dir(), user_id, &seed32, &master_secret, &cek, &in_force)
    });
    if let Err(e) = written {
        tracing::warn!(user_id = %user_id, "the key was rotated, and its recovery copy is as it stood: {e:#}");
    }
    Ok(RotatedIdentity { new_key_hex: hex::encode(new_sk.verifying_key().to_bytes()), words_retired })
}

/// A recovery rotation [`rotate_identity_to_key`] wrote.
pub struct Rotation {
    /// The event, as the key log now ends.
    pub event: kotton_wire::kel::KelEvent,
    /// How many other sets of recovery words the log committed until this rotation retired
    /// them (`kel_verify::authorities_retired`).
    pub words_retired: u32,
}

/// What a person's own rotation leaves ([`rotate_identity_via_mnemonic`]).
#[derive(Debug)]
pub struct RotatedIdentity {
    /// The new operational verifying key, hex.
    pub new_key_hex: String,
    /// How many other sets of recovery words the rotation retired.
    pub words_retired: u32,
}

/// Where [`rotate_identity_to_key`] places the new key once the key log names it.
pub enum NewKeyGoes<'a> {
    /// Placed nowhere by the rotation: its caller holds it in memory custody with the
    /// roots it is the identity key of, and seals them in the same act. A recovery.
    WithTheRoots,
    /// Replaced in the person's entry in memory custody where custody still holds
    /// them ([`ProvisioningHost::replace_held_identity_key`]), and written nowhere
    /// where it does not: a person with a sealed copy, whose staged copy seals the
    /// new key and is committed because the key log installs it.
    MemoryWhereHeld(&'a dyn ProvisioningHost),
}

/// The key a rotation retires, from the text a store or custody keeps it as.
pub(crate) fn key_being_retired(text: &str) -> Result<ed25519_dalek::SigningKey> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.trim(), bytes.as_mut())
        .map_err(|_| anyhow!("the identity key being retired is not 32 hex bytes"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

/// The recovery rotation itself: reveal the reserve rung, install `new_sk` as the
/// identity's operational key, append the event, and place the new key where
/// `new_key_goes` says.
///
/// Two callers, one rule. `rotate_identity_via_mnemonic` passes a random key;
/// `recover` passes **this device's own** key, because a node admits a recovered
/// device by comparing the key its handshake proved to the chain's current key
/// (`admits_device`) — the rotation is what turns the device into the identity's
/// signer. Returns the event, which is what the recovering device then offers, and
/// how many other sets of words it retired, which the person is told.
///
/// **It is handed the key it retires and reads no store for it.** Each caller
/// reads that key once, where it proves what it must (`retiring`): `None` is a
/// node that holds no key to retire, such as a recovery onto a new device, and a
/// read that could not answer has already refused the rotation.
pub async fn rotate_identity_to_key(
    base_dir: &Path,
    secrets: &dyn SecretsStore,
    user_id: &str,
    recovery_key: &str,
    new_sk: &ed25519_dalek::SigningKey,
    retiring: Option<&ed25519_dalek::SigningKey>,
    new_key_goes: NewKeyGoes<'_>,
) -> Result<Rotation> {
    Bip39MnemonicProvider
        .validate(recovery_key)
        .map_err(|e| anyhow!("Invalid mnemonic: {}", e))?;
    let seed32 = try_mnemonic_to_seed32(recovery_key).map_err(|e| anyhow!(e))?;

    let chain = kotton_identity::kel_store::load_chain(base_dir, user_id)?;
    if chain.is_empty() {
        return Err(anyhow!("user '{user_id}' has no KEL to rotate (legacy did:key account)"));
    }

    // The phrase must hold recovery authority over *this* identity: it stands on a rung of the
    // set the tip commits, and the rotation it makes there is one the log takes. Built and
    // checked by the one function `add_recovery_phrase` proves new words by.
    let rotation = kotton_crypto::kel_verify::rotation_by_phrase(&chain, &seed32, new_sk, RECOVERY_CONTEST_MIN_SECONDS)
        .map_err(|why| anyhow!(why))?;
    let words_retired = kotton_crypto::kel_verify::authorities_retired(&chain, &rotation) as u32;

    // Keep the key being replaced — sealed to its successor, beside the key log —
    // so that what was sealed to it still opens for the person: every message they
    // received, and their own copy of every one they sent.
    // Before anything irreversible, and refusing the rotation if it cannot be kept:
    // a rotation that costs the person their history is not one to finish quietly.
    // The key is the one the caller read, once; no store is read for it here.
    if let Some(retiring) = retiring.filter(|k| k.to_bytes() != new_sk.to_bytes()) {
        kotton_identity::retired_keys::retire(
            base_dir,
            user_id,
            retiring,
            &new_sk.verifying_key().to_bytes(),
        )
        .map_err(|e| anyhow!("keep the retiring identity key: {e}"))?;
    }

    kotton_identity::kel_store::extend(base_dir, user_id, std::slice::from_ref(&rotation))?;

    // Place the new key so all future signing uses it, where the caller said: in
    // memory custody where it still holds the person, and nowhere else.
    // The AID (UserRecord.did) is unchanged — the identity is continuous.
    let new_identity_key = zeroize::Zeroizing::new(hex::encode(new_sk.to_bytes()));
    match new_key_goes {
        NewKeyGoes::WithTheRoots => {}
        NewKeyGoes::MemoryWhereHeld(rt) => {
            let replaced = rt
                .replace_held_identity_key(user_id, &new_identity_key)
                .map_err(|e| anyhow!("hold the rotated identity key in memory custody: {e}"))?;
            if !replaced {
                tracing::warn!(
                    user_id = %user_id,
                    "this person's unlock ended during their rotation; the new key is held in \
                     their sealed copy alone, and their next unlock restores it"
                );
            }
        }
    }

    // The new key is placed: drop any set of retired keys it does not open, so
    // nothing left on disk opens on a retired key. Best-effort — a set left
    // behind is one no current key reads, and the next rotation drops it.
    if let Err(e) = kotton_identity::retired_keys::settle(base_dir, user_id, new_sk) {
        tracing::warn!(user_id = %user_id, "could not settle retired identity keys: {e}");
    }

    // What an earlier build wrote under for this person is deleted here too, as
    // at a load, an unlock and a removal: nothing reads or writes it.
    for label in kdf_labels::written_by_an_earlier_build(user_id) {
        let _ = secrets.delete_secret(&label);
    }

    Ok(Rotation { event: rotation, words_retired })
}

/// Remove a user from this device (local only).
///
/// Deletes the user's directory and removes them from the on-disk registry.
/// The in-memory `UserStore` is evicted AFTER on-disk work completes so that
/// a failed mid-removal can be retried without leaving the runtime in a stale state.
///
/// WARNING: This permanently deletes all local user data.
pub async fn logout_user(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    let registry = storage::load_users(&rt.base_dir().join("system"))?;
    if !registry.users.iter().any(|u| u.user_id == user_id) {
        return Err(anyhow!("User '{}' not found", user_id));
    }
    forget_the_record(rt, user_id)?;
    remove_what_is_kept(rt, user_id)
}

/// Take `user_id` off this device's record of who is here, and off its routes.
fn forget_the_record(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    let system_dir = rt.base_dir().join("system");
    unrecord(&system_dir, user_id)?;
    unroute(&system_dir, user_id)?;
    rt.unregister_user_devices(user_id);
    Ok(())
}

/// Take `user_id` off the device's list of people.
fn unrecord(system_dir: &Path, user_id: &str) -> Result<()> {
    let mut registry = storage::load_users(system_dir)?;
    if registry.users.iter().any(|u| u.user_id == user_id) {
        registry.users.retain(|u| u.user_id != user_id);
        storage::save_users(system_dir, &registry)?;
    }
    Ok(())
}

/// Take every route to `user_id` off the device's routing table.
fn unroute(system_dir: &Path, user_id: &str) -> Result<()> {
    let mut routing = storage::load_device_routing(system_dir)?;
    routing.routes.retain(|_device, uid| uid != user_id);
    storage::save_device_routing(system_dir, &routing)
}

/// Delete a person's directory. The bounded retry and the naming of what still holds it are
/// `kotton_common::fs::remove_dir_all_retrying`'s, shared with the whole-device form
/// (`kotton device reset`) rather than written out twice.
fn remove_the_directory(user_dir: &Path) -> Result<()> {
    kotton_common::fs::remove_dir_all_retrying(user_dir).map_err(|e| {
        // `Error::new` rather than `anyhow!(e.to_string())`: `HeldOpen` is an
        // `Error` whose `source` is the io error and whose `Display` names the
        // files still open, so the chain keeps both instead of flattening them
        // into one string.
        anyhow::Error::new(e).context(format!("Failed to delete user directory {user_dir:?}"))
    })
}

/// Remove `user_id`'s lock policy, which is kept apart from their directory, under the
/// device's: it goes with them, or it would stand for whoever next holds the name.
fn remove_the_policy(base_dir: &Path, user_id: &str) -> Result<()> {
    lock_policy::remove(base_dir, user_id)
        .map_err(|e| anyhow::Error::new(e).context(format!("the lock policy of '{user_id}' was not removed")))
}

/// Everything of `user_id`'s this device keeps beside its record of them, removed: what a
/// person's removal does once the record is gone ([`logout_user`]). It stops at a directory
/// that will not go, so what is left still opens under the person's passphrase.
fn remove_what_is_kept(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    // Dropping the cached record store BEFORE deleting the directory is
    // load-bearing: an open per-user file handle makes Windows refuse the
    // delete. It is the daemon's call, made in `dispatch` immediately before
    // this one, because the cache of open stores is the daemon's with the rest
    // of residency and this crate cannot reach it. Making the user non-resident is the caller's for the same reason.

    let user_dir = rt.base_dir().join("users").join(user_id);
    // Where the copy secrets of the person's sealed copies are kept, read from
    // their copies before the directory that holds them goes.
    let copy_secrets = kotton_identity::provisioning::copy_secrets_of(rt.base_dir(), user_id);
    remove_the_directory(&user_dir)?;

    // Purge EVERY per-user secret from the keychain, so removing a user leaves no
    // trace (the PIN vault + recovery bundle are files in the user dir, removed
    // above): their device key by its own removal, and then the list. Best-effort
    // per label of the list — a missing entry is not an error. The device-level
    // operational key is intentionally kept (it is not user-scoped; other users
    // share it, and the whole-device wipe that does take it is
    // `kotton device reset`).
    remove_person_secrets_named(rt, user_id, copy_secrets)
        .context("the person's directory was removed and their keys were not all")?;

    remove_the_policy(rt.base_dir(), user_id)
}

/// Remove every secret of `user_id`'s a host keeps: their device key, by its own removal
/// through custody ([`kotton_identity::provisioning::remove_device_key`]), which the general
/// delete refuses; the copy secret each of their sealed copies names, from the device's store,
/// by its own removal ([`kotton_identity::provisioning::remove_copy_secrets`]); and then the
/// list of their other labels ([`kotton_identity::provisioning::delete_all_user_secrets`]),
/// which runs whether the removals did or not. The first removal's error, where the store
/// refused it, after the list has run.
///
/// What a person's removal calls, here and at a vault, with the copy secrets their copies name
/// read from their directory now. A device with no runtime makes the same removals by
/// [`kotton_identity::provisioning::remove_person_secrets_at_rest`], and its wipe removes the
/// device's store, and every copy secret in it, with the base directory.
pub fn remove_person_secrets(rt: &dyn ProvisioningHost, user_id: &str) -> Result<()> {
    remove_person_secrets_named(rt, user_id, kotton_identity::provisioning::copy_secrets_of(rt.base_dir(), user_id))
}

/// [`remove_person_secrets`], with the copy secrets `user_id`'s copies named read before:
/// a person's removal reads them before their directory goes, and removes them after.
fn remove_person_secrets_named(
    rt: &dyn ProvisioningHost,
    user_id: &str,
    copy_secrets: kotton_identity::provisioning::CopySecretsOf,
) -> Result<()> {
    // What the last unlock found of their device key goes with them.
    rt.note_device_key_at_unlock(user_id, None);
    let removed = kotton_identity::provisioning::remove_device_key(rt, user_id);
    let copies_removed = kotton_identity::provisioning::remove_copy_secrets(rt, copy_secrets);
    delete_all_user_secrets(rt.secrets(), user_id);
    removed.and(copies_removed)
}


#[cfg(test)]
mod tests {
    /// The unlock credential these tests create identities with — five BIP-39
    /// words, 55.00 bits by the wordlist path, so it clears the bar
    /// `create_user` now enforces.
    const TEST_PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

    use super::*;
    use crate::registry as storage;
    use tempfile::TempDir;
    use crate::users::DeviceUsers as _;
    use crate::DeviceRuntime;
    use kotton_crypto::derive_cek;

    async fn make_runtime(temp: &TempDir) -> DeviceRuntime {
        let config = crate::config::RuntimeConfig::default();
        // MemorySecrets avoids touching the OS keychain (macOS Keychain requires
        // interactive auth in CI, causing indefinite hangs).
        let secrets = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, secrets)
            .await
            .unwrap()
    }

    /// A runtime built for one principal loads that user and
    /// nobody else — the other user on the device is simply not resident in
    /// this process, by user id or by DID.
    #[tokio::test]
    async fn a_principal_scoped_runtime_loads_only_its_user() {
        let temp = TempDir::new().unwrap();
        let secrets: std::sync::Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> =
            std::sync::Arc::new(kotton_secret::MemorySecrets::new());

        // Unsupervised boot: two users exist on this device.
        let alice_did = {
            let rt = DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                crate::config::RuntimeConfig::default(),
                std::sync::Arc::clone(&secrets),
            )
            .await
            .unwrap();
            let (creation, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
            create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
            // Ask the runtime, not a map the test filled in itself: "loads
            // everyone" is the unsupervised runtime's property, and the old
            // assertion could only restate the line above it.
            let loaded = rt.load_users().await.unwrap();
            assert!(
                loaded.iter().any(|(id, _)| id == "bob"),
                "unsupervised loads everyone"
            );
            creation.did
        };

        // Supervised for alice, named by user id.
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig {
                principal: Some("alice".into()),
                ..Default::default()
            },
            std::sync::Arc::clone(&secrets),
        )
        .await
        .unwrap();
        // Loading is the daemon's startup step now, so the test performs it too —
        // which is the point: the principal filter must apply where the daemon
        // applies it, not as a side effect of construction.
        // Asserts on the set `load_users` *returns*, not on what happens to be
        // resident afterwards. That is the stronger claim and the reason loading
        // returns now: an equality against the whole set cannot pass vacuously,
        // where the old `is_some()`/`is_none()` pair could both hold for a load
        // that silently did nothing at all.
        let loaded = rt.load_users().await.unwrap();
        let ids: Vec<&str> = loaded.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["alice"], "the principal loads, and nobody else");

        // Supervised for alice, named by DID — what kdeviced actually spawns with.
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig {
                principal: Some(alice_did),
                ..Default::default()
            },
            secrets,
        )
        .await
        .unwrap();
        let loaded = rt.load_users().await.unwrap();
        let ids: Vec<&str> = loaded.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["alice"], "matching by DID works, and scopes just as tightly");
    }

    /// No device keeps a share of the identity's key (decision e): what an earlier build
    /// wrote for a person's share, package, join key and delegation is deleted, by name,
    /// when the person is loaded, from the platform's store and from what the running
    /// store reads; an entry under any other name is left as it is.
    #[tokio::test]
    async fn what_an_earlier_build_wrote_for_a_share_is_deleted_when_the_person_is_loaded() {
        let temp = TempDir::new().unwrap();
        let platform: std::sync::Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> =
            std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        {
            let rt = DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                crate::config::RuntimeConfig::default(),
                std::sync::Arc::clone(&platform),
            )
            .await
            .unwrap();
            create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        }
        let earlier = kotton_common::crypto::kdf_labels::written_by_an_earlier_build("alice");
        for label in &earlier {
            platform.set_secret(label, &"5e".repeat(32)).unwrap();
        }
        let other = "kotton:an_entry_of_another_name:alice";
        platform.set_secret(other, "kept").unwrap();

        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            std::sync::Arc::clone(&platform),
        )
        .await
        .unwrap();
        let loaded = rt.load_users().await.unwrap();
        assert!(loaded.iter().any(|(id, _)| id == "alice"), "alice is loaded");
        for label in &earlier {
            assert_eq!(platform.get_secret(label).unwrap(), None, "the platform's store keeps {label}");
            assert_eq!(rt.secrets().get_secret(label).unwrap(), None, "the running store reads {label}");
        }
        assert_eq!(platform.get_secret(other).unwrap().as_deref(), Some("kept"), "only the four names are deleted");
    }

    /// A principal-scoped process does not mint other users.
    /// Creating its own (first boot of a supervised daemon) still works.
    #[tokio::test]
    async fn a_principal_scoped_runtime_refuses_to_create_another_user() {
        let temp = TempDir::new().unwrap();
        let secrets = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig {
                principal: Some("alice".into()),
                ..Default::default()
            },
            secrets,
        )
        .await
        .unwrap();

        create_user(&rt, "alice", TEST_PASSPHRASE)
            .await
            .expect("a supervised daemon may create its own principal");
        // `.map(|_| ())` because the Ok half now carries an `Arc<UserStore>`,
        // which has no `Debug` — deliberately, so a runtime holding key material
        // cannot be logged by accident. Absence over a redacting impl, as
        // everywhere else here.
        let err = create_user(&rt, "mallory", TEST_PASSPHRASE)
            .await
            .map(|_| ())
            .expect_err("and nobody else");
        assert!(
            err.to_string().contains("cannot create"),
            "unhelpful error: {err}"
        );
    }

    #[test]
    fn resolve_cek_prefers_operational_over_legacy_seed32() {
        use kotton_secret::MemorySecrets;
        let s = MemorySecrets::new();

        // Neither present → None (blind relay / locked).
        assert!(resolve_operational_cek(&s, "u").unwrap().is_none());

        // Legacy seed-node: only seed32 → derive_cek(seed32).
        let seed = [7u8; 32];
        s.set_secret(&kdf_labels::seed32_keychain_key("u"), &hex::encode(seed))
            .unwrap();
        assert_eq!(resolve_operational_cek(&s, "u").unwrap(), Some(derive_cek(&seed)));

        // Once a random operational_cek is present it takes precedence (the CEK
        // is random and stored, not seed-derived).
        let random_cek = [5u8; 32];
        s.set_secret(&kdf_labels::operational_cek("u"), &hex::encode(random_cek))
            .unwrap();
        assert_eq!(resolve_operational_cek(&s, "u").unwrap(), Some(random_cek));
    }

    /// The sealed-replication domain gate is only truthful if the advertised domain derives
    /// from the key the stores actually seal with. OS keychain entries are
    /// keyed by user_id alone and machine-global, so a second daemon on the
    /// same machine re-creating the same user_id rewrites them under a live
    /// runtime. If the domain id followed the keychain, this node would
    /// advertise one domain while sealing in another — its blobs would pass a
    /// receiver's domain gate and land unopenable, the exact failure
    /// `two_node_transfer` surfaced.
    #[tokio::test]
    async fn domain_id_follows_the_live_runtime_not_the_keychain() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_, alice_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let alice = Some(alice_rt);
        let before = rt
            .user_cek_domain_id("alice", alice.as_deref())
            .expect("a live user with keys has a domain");

        // Another daemon's create_user("alice") rewrites the shared entry.
        rt.secrets()
            .set_secret(
                &kdf_labels::operational_cek("alice"),
                &hex::encode([0x99u8; 32]),
            )
            .unwrap();

        assert_eq!(
            rt.user_cek_domain_id("alice", alice.as_deref()),
            Some(before.clone()),
            "the advertised domain must derive from the runtime's own CEK, \
             not from whatever the shared keychain currently says"
        );

        // The other half of the same rule, asserted so the precedence is pinned
        // in both directions rather than only the one that broke: with nothing
        // loaded there is no authoritative CEK, so the keychain *is* consulted —
        // and now yields the rewritten value. This is what makes passing `None`
        // while a runtime is live a silent lie rather than a harmless shortcut,
        // which is why the parameter is the runtime and not a bool.
        assert_ne!(
            rt.user_cek_domain_id("alice", None),
            Some(before),
            "with no runtime loaded the keychain is the only source, so a \
             rewritten entry must change the answer"
        );
    }

    /// **Two recovery phrases both open the data, not only the last.** The "set up
    /// recovery" action, driven twice the way a person would: `create_user` mints an
    /// identity with no recovery authority, the first phrase is its first and the
    /// second its second. Each phrase's sealed copy of the data roots is kept beside
    /// the other's, not written over it, so the first phrase — still a committed KEL
    /// authority — both rotates the identity and opens the files. Were the second
    /// copy to replace the first, the first phrase would keep its authority over the
    /// identity and lose the files, and nothing would say so.
    #[tokio::test]
    async fn both_recovery_phrases_open_the_data_not_only_the_last() {
        use kotton_identity::provisioning::read_recovery_bundle;
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        let phrase1 = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("first phrase");
        let phrase2 = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("second phrase");
        assert_ne!(phrase1, phrase2);

        let seed1 = try_mnemonic_to_seed32(&phrase1).unwrap();
        let seed2 = try_mnemonic_to_seed32(&phrase2).unwrap();

        // Both phrases open the same data roots — the sealed set grew with the
        // KEL set instead of being replaced.
        let d1 = read_recovery_bundle(rt.base_dir(), "alice", &seed1)
            .unwrap()
            .expect("the FIRST phrase must still open the data");
        let d2 = read_recovery_bundle(rt.base_dir(), "alice", &seed2)
            .unwrap()
            .expect("the second phrase opens the data");
        assert_eq!(d1.master_secret, d2.master_secret, "same roots for both phrases");
        assert_eq!(d1.cek, d2.cek);

        // And both are committed KEL authorities, so the two halves agree: every
        // phrase in the recovery set can unseal the roots.
        let tip = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice")
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(tip.recovery_set.len(), 2, "two committed authorities");
    }

    #[tokio::test]
    async fn adding_a_recovery_phrase_grows_the_set_and_keeps_the_identity() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_creation, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        let before = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let tip_before = before.last().unwrap().clone();

        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        assert!(!phrase.is_empty());

        let after = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let tip = after.last().unwrap();

        // The identity is the same — this adds a way in, it does not mint a new one.
        assert_eq!(tip.aid, tip_before.aid);
        assert_eq!(tip.key_state, tip_before.key_state, "no key change");
        assert_eq!(after.len(), before.len() + 1);

        // The set grew rather than being replaced.
        assert!(tip.recovery_set.len() > tip_before.recovery_set.len());
        for old in &tip_before.recovery_set {
            assert!(
                tip.recovery_set.contains(old),
                "an existing authority was dropped"
            );
        }

        // And the chain still validates, which is the real assertion — the growth
        // rule is enforced in `validate`, not here.
        assert_eq!(
            kotton_crypto::kel_verify::validate(&tip_before, tip),
            kotton_crypto::kel_verify::Verdict::Valid
        );
    }

    /// The bytes of `alice`'s stored log and of her recovery copy.
    fn stored(base: &Path) -> (Vec<u8>, Vec<u8>) {
        let kel = base.join("users").join("alice").join("identity").join("kel.json");
        let copy = kotton_identity::provisioning::recovery_bundle_path(base, "alice");
        (std::fs::read(kel).unwrap(), std::fs::read(copy).unwrap())
    }

    /// An identity whose stored tip carries a set that does not make the tip's commitment
    /// has no set to grow from: adding a phrase is refused, and the stored log and the
    /// recovery copy are byte for byte as they were.
    #[tokio::test]
    async fn adding_a_phrase_on_a_tip_whose_set_does_not_make_its_commitment_changes_nothing() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("first phrase");
        let honest = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let committed = kotton_crypto::kel_verify::committed_set(honest.last().unwrap()).unwrap().to_vec();
        let x = ed25519_dalek::SigningKey::from_bytes(&[33u8; 32]).verifying_key().to_bytes();

        for carried in [vec![x], vec![committed[0], x]] {
            let mut chain = honest.clone();
            chain.last_mut().unwrap().recovery_set = carried.clone();
            kotton_identity::kel_store::save_chain(rt.base_dir(), "alice", &chain).unwrap();
            let before = stored(rt.base_dir());
            let refused = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await;
            assert!(refused.is_err(), "carrying {carried:?}: a phrase was added");
            assert!(
                refused.unwrap_err().to_string().contains("does not carry the recovery set its tip commits"),
                "the refusal says why"
            );
            assert!(stored(rt.base_dir()) == before, "carrying {carried:?}: the log or the copy changed");
        }
    }

    /// A tip that commits a set and carries none (a cooperative rotation) has no set to grow
    /// from either: adding a phrase is refused, and nothing is written. A chain offered with
    /// such a rotation carrying a set that does not make its commitment is refused at adoption
    /// (an event of any kind that carries a set its commitment does not make is refused): it
    /// teaches the index none of it, and the stored log is as it was.
    #[tokio::test]
    async fn adding_a_phrase_on_a_tip_that_carries_no_set_it_commits_changes_nothing() {
        use kotton_wire::kel::{Authorization, EventKind, KelEvent};
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("first phrase");
        let chain = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let tip = chain.last().unwrap().clone();
        let committed = kotton_crypto::kel_verify::committed_set(&tip).unwrap().to_vec();
        let sk = kotton_identity::identity_signing_key_for("alice", rt.secrets()).expect("the operational key");
        let x = ed25519_dalek::SigningKey::from_bytes(&[33u8; 32]).verifying_key().to_bytes();
        let cooperative = |carried: Vec<[u8; 32]>| {
            let mut e = KelEvent {
                aid: tip.aid.clone(),
                seq: tip.seq + 1,
                prev_event_digest: Some(kotton_crypto::kel_verify::digest(&tip)),
                kind: EventKind::RotationCooperative,
                key_state: tip.key_state.clone(),
                recovery_commitment: tip.recovery_commitment,
                recovery_set: carried,
                authorization: Authorization::Quorum { sig: vec![0u8; 64] },
                contest_window: None,
            };
            use ed25519_dalek::Signer;
            e.authorization = Authorization::Quorum { sig: sk.sign(e.canonical().as_bytes()).to_bytes().to_vec() };
            e
        };

        // Offered by a peer, past the stored tip: the chain does not replay and is not kept.
        let admission = kotton_net::transport::Admission::default();
        let before = stored(rt.base_dir());
        assert!(
            crate::users::admission::Chains::new(rt.base_dir().clone(), admission.clone())
                .adopt("alice", &[cooperative(vec![x])])
                .is_err(),
            "a cooperative rotation carrying a set its commitment does not make is refused at adoption"
        );
        assert!(stored(rt.base_dir()) == before, "the refused chain was written");
        assert_eq!(admission.authority(&x), None, "the carried set taught the index nothing");
        // And the stored chain, read again at the next start, teaches it none either.
        kotton_identity::kel_store::save_chain(rt.base_dir(), "alice", &[chain.clone(), vec![cooperative(vec![x])]].concat()).unwrap();
        let restarted = kotton_net::transport::Admission::default();
        crate::users::admission::reproject(rt.base_dir(), &["alice".to_string()], &restarted);
        assert_eq!(restarted.authority(&x), None, "the stored chain taught the index nothing");
        assert!(restarted.authority(&committed[0]).is_some());
        let before = stored(rt.base_dir());
        assert!(add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.is_err());
        assert!(stored(rt.base_dir()) == before, "the log or the copy changed");

        // An honest cooperative rotation: it carries no set.
        let mut honest = chain.clone();
        honest.push(cooperative(Vec::new()));
        kotton_identity::kel_store::save_chain(rt.base_dir(), "alice", &honest).unwrap();
        let before = stored(rt.base_dir());
        assert!(add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.is_err());
        assert!(stored(rt.base_dir()) == before, "the log or the copy changed");
    }

    /// A tip whose commitment is the empty set's root commits nothing: adding a phrase there
    /// grows from the empty set, and what it appends is what `validate` accepts under its growth
    /// rule. Held on two such tips, a fresh inception and an interaction after it that carries
    /// nothing: the add-recovery installs the phrase's first rung, the stored log replays, and
    /// the phrase is an authority over it. An inception carrying a set its commitment does not
    /// make is refused (kotton-protocol's *One handshake admits a device, by the identity's
    /// log*: an event that sets a commitment is not valid unless what it carries makes it), so
    /// the log does not replay and adding a phrase there is refused and changes nothing.
    #[tokio::test]
    async fn adding_a_phrase_on_a_tip_that_commits_nothing_appends_what_validation_accepts() {
        use kotton_crypto::kel_verify::{committed_set, empty_recovery_root, validate, Verdict};
        use kotton_wire::kel::{Authorization, EventKind, KelEvent};
        let x = ed25519_dalek::SigningKey::from_bytes(&[33u8; 32]).verifying_key().to_bytes();

        for (case, carried, interaction) in [
            ("a fresh inception", Vec::new(), false),
            ("an inception carrying a set it does not commit", vec![x], false),
            ("an interaction carrying nothing", Vec::new(), true),
        ] {
            let temp = TempDir::new().unwrap();
            let rt = make_runtime(&temp).await;
            create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
            let mut chain = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
            assert_eq!(chain.len(), 1, "{case}: the premise, an identity minted with no phrase");
            if interaction {
                let inception = chain[0].clone();
                let sk = kotton_identity::identity_signing_key_for("alice", rt.secrets()).expect("the operational key");
                let mut e = KelEvent {
                    aid: inception.aid.clone(),
                    seq: inception.seq + 1,
                    prev_event_digest: Some(kotton_crypto::kel_verify::digest(&inception)),
                    kind: EventKind::Interaction,
                    key_state: inception.key_state.clone(),
                    recovery_commitment: inception.recovery_commitment,
                    recovery_set: carried.clone(),
                    authorization: Authorization::Quorum { sig: vec![0u8; 64] },
                    contest_window: None,
                };
                use ed25519_dalek::Signer;
                e.authorization = Authorization::Quorum { sig: sk.sign(e.canonical().as_bytes()).to_bytes().to_vec() };
                chain.push(e);
            } else {
                chain[0].recovery_set = carried.clone();
            }
            kotton_identity::kel_store::save_chain(rt.base_dir(), "alice", &chain).unwrap();
            let prev = chain.last().unwrap().clone();
            assert_eq!(prev.recovery_commitment, empty_recovery_root(), "{case}: the premise, a tip that commits nothing");
            assert_eq!(prev.recovery_set, carried, "{case}: the premise, the tip carries what the case says");
            if !carried.is_empty() {
                assert!(
                    kotton_identity::kel_store::resolve_current_key_for(rt.base_dir(), "alice", false).is_err(),
                    "{case}: an event carrying a set its commitment does not make is refused"
                );
                let kel = rt.base_dir().join("users").join("alice").join("identity").join("kel.json");
                let before = std::fs::read(&kel).unwrap();
                assert!(add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.is_err(), "{case}: a phrase was added");
                assert!(std::fs::read(&kel).unwrap() == before, "{case}: the log changed");
                continue;
            }
            kotton_identity::kel_store::resolve_current_key_for(rt.base_dir(), "alice", false)
                .unwrap_or_else(|e| panic!("{case}: the premise, the log before the phrase replays: {e}"));

            let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
                .await
                .unwrap_or_else(|e| panic!("{case}: a phrase was not added: {e}"));

            let after = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
            assert_eq!(after.len(), chain.len() + 1, "{case}: one event appended");
            assert!(after[..chain.len()] == chain[..], "{case}: the log before the phrase changed");
            let added = after.last().unwrap();
            assert_eq!(added.kind, EventKind::RotationAddRecovery, "{case}: the event appended is no add-recovery");
            let seed = try_mnemonic_to_seed32(&phrase).unwrap();
            let rung0 = kotton_crypto::kel_verify::kel_recovery_pubkey(
                &kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0),
            );
            assert!(
                committed_set(added) == Some(&[rung0][..]),
                "{case}: the add-recovery does not commit the phrase's first rung alone"
            );
            assert_eq!(validate(&prev, added), Verdict::Valid, "{case}: validation refuses the add-recovery");
            kotton_identity::kel_store::resolve_current_key_for(rt.base_dir(), "alice", false)
                .unwrap_or_else(|e| panic!("{case}: the stored log does not replay: {e}"));
            assert!(phrase_holds_authority(&after, &seed), "{case}: the phrase is no authority over the log");
        }
    }

    /// **No door reaches a created identity without a credential.**
    ///
    /// This is the regression test for the defect that moved the check here:
    /// `assess` and the vault seal lived in `occupant_host::create_identity`, so
    /// they guarded the guest shell and neither CLI path. Asserting it at
    /// `create_user` is what makes it true for all three, because this is the
    /// function all three call.
    #[tokio::test]
    async fn a_weak_credential_creates_nothing() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        for weak in ["", "123456", "hunter2", "aaaaaaaaaaaaaaaaaaaa"] {
            assert!(
                create_user(&rt, "alice", weak).await.is_err(),
                "{weak:?} should be refused"
            );
            // Refused *before* anything was written — a rejected credential must
            // not leave a half-made account behind, which is why the assessment
            // runs ahead of the registry.
            assert!(
                kotton_identity::kel_store::load_chain(rt.base_dir(), "alice")
                    .map(|c| c.is_empty())
                    .unwrap_or(true),
                "{weak:?} was refused but left a key history behind"
            );
        }

        // And the same identity is creatable once the credential clears.
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
    }

    /// **The full cold-start cycle.** Create with a credential, lose every
    /// plaintext root, unlock with the credential, and read the data back.
    ///
    /// Written to settle whether `create_user` may purge the platform's
    /// plaintext copies the way `set_user_pin` does. The worry was that purging
    /// makes a restart need an unlock that nothing can perform — so this drives
    /// the mechanism directly rather than reasoning about it.
    #[tokio::test]
    async fn a_purged_account_comes_back_with_its_credential() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        let before = kel_store::resolve_current_key_for(rt.base_dir(), "alice", false)
            .unwrap()
            .expect("an inception key");

        // Everything the platform held, gone — the state `adopt_roots_into_memory`
        // produces, and the state a fresh boot of a purged account is in.
        for label in [
            kdf_labels::master_secret_keychain_key("alice"),
            kdf_labels::identity_signing_key("alice"),
            kdf_labels::operational_cek("alice"),
        ] {
            let _ = rt.secrets().delete_secret(&label);
        }
        assert!(
            rt.secrets()
                .get_secret(&kdf_labels::identity_signing_key("alice"))
                .ok()
                .flatten()
                .is_none(),
            "the roots must actually be gone for this to test anything"
        );

        // The credential opens the vault and puts them back.
        kotton_identity::provisioning::unlock_with_pin(&rt, "alice", TEST_PASSPHRASE)
            .await
            .expect("the credential must reopen a purged account");

        let after = kel_store::resolve_current_key_for(rt.base_dir(), "alice", false)
            .unwrap()
            .expect("a key after unlock");
        assert_eq!(before, after, "the same identity came back, not a new one");

        // And a wrong credential does not.
        for label in [
            kdf_labels::master_secret_keychain_key("alice"),
            kdf_labels::identity_signing_key("alice"),
            kdf_labels::operational_cek("alice"),
        ] {
            let _ = rt.secrets().delete_secret(&label);
        }
        assert!(
            kotton_identity::provisioning::unlock_with_pin(&rt, "alice", "canyon-orbit-velvet-fish-orbit")
                .await
                .is_err(),
            "a wrong credential must not open the vault"
        );
    }

    /// **A create and a change of passphrase ask no store for a key of hers.** Alice is created
    /// and her passphrase changed over a store that keeps every read and write asked of it:
    /// none is of a label but the device's own, on custody as `kuserd` has it and on custody
    /// that would let one through. Started again with nobody unlocked, the install holds,
    /// outside her sealed copy, the device's own entry alone, a write of an entry of hers is
    /// refused, and the new passphrase opens her keys, the ones made at the create.
    #[tokio::test]
    async fn a_create_and_a_passphrase_change_ask_no_store_for_a_persons_key() {
        use crate::users::asked_store::{a_persons_device, AskedStore};
        const CHANGED: &str = "velvet-hospital-canyon-fish-orbit";
        for as_kuserd in [true, false] {
            let temp = TempDir::new().unwrap();
            let store = Arc::new(AskedStore::default());
            let rt = if as_kuserd {
                a_persons_device(temp.path(), &store).await
            } else {
                DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), Default::default(), Arc::clone(&store) as _).await.unwrap()
            };
            create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
            kotton_identity::provisioning::set_user_pin(&rt, "alice", CHANGED).await.unwrap();
            assert_eq!(store.asked_of_a_persons(), [], "as kuserd: {as_kuserd}");
            let made = held_roots(&rt, "alice");
            drop(rt);

            let rt = a_persons_device(temp.path(), &store).await;
            assert_eq!(rt.load_users().await.unwrap().len(), 1);
            assert_eq!(store.holds(), [kdf_labels::device_operational_key()], "as kuserd: {as_kuserd}");
            assert_eq!(store.asked_of_a_persons(), [], "a start asked: as kuserd: {as_kuserd}");
            for (label, value) in &made {
                assert_eq!(rt.secrets().get_secret(label).unwrap(), None, "{label} reads with nobody unlocked");
                assert!(rt.secrets().set_secret(label, value).is_err(), "{label} was kept with nobody unlocked");
            }
            assert!(kotton_identity::provisioning::store_device_key(&rt, "alice", &kotton_identity::provisioning::make_device_key()).is_err());
            assert_eq!(store.holds(), [kdf_labels::device_operational_key()]);

            assert!(kotton_identity::provisioning::unlock_with_pin(&rt, "alice", TEST_PASSPHRASE).await.is_err(), "the old one opens");
            kotton_identity::provisioning::unlock_with_pin(&rt, "alice", CHANGED).await.unwrap();
            assert_eq!(held_roots(&rt, "alice"), made, "other keys than the create's");
            assert!(kotton_identity::provisioning::read_device_key(&rt, "alice").unwrap().is_some());
        }
    }

    /// **A create that fails leaves no person and no key**: where the seal cannot be written,
    /// where the passphrase cannot be recorded once it is, and where the record of who is here
    /// cannot be, the device records nobody and routes to nobody, custody holds nothing, no
    /// copy secret and no sealed copy is left, and the same name is created once nothing is in
    /// the way. A directory that stood before the create keeps what it had.
    #[tokio::test]
    async fn a_create_that_fails_leaves_no_person_and_no_key() {
        for (what, in_the_way, stood) in [
            ("the seal", "users/alice/vault.json.tmp", true),
            ("the passphrase's record", "device/users/alice/auth.json.tmp", false),
            ("the key log", "users/alice/identity/kel.json.tmp", true),
            ("the routes", "system/device_routing.json", false),
        ] {
            let temp = TempDir::new().unwrap();
            let rt = make_runtime(&temp).await;
            create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
            let system = temp.path().join("system");
            let blocked = temp.path().join(in_the_way);
            let routes_before = std::fs::read(system.join("device_routing.json")).unwrap();
            if what == "the routes" {
                // A routing table that does not parse: read after the record of who is here is
                // written, so this create fails last.
                std::fs::write(&blocked, b"{not json").unwrap();
            } else {
                std::fs::create_dir_all(blocked.join("x")).unwrap();
            }

            let refused = create_user(&rt, "alice", TEST_PASSPHRASE).await.map(drop);
            let said = refused.expect_err(what).to_string();
            assert!(said.contains("'alice' was not created"), "{what}: {said}");
            std::fs::write(system.join("device_routing.json"), &routes_before).unwrap();

            let recorded = storage::load_users(&system).unwrap();
            assert_eq!(recorded.users.iter().map(|u| u.user_id.as_str()).collect::<Vec<_>>(), ["bob"], "{what}");
            assert!(rt.custody().held(&kdf_labels::operational_cek("alice")).is_none(), "{what}: custody holds a key");
            assert!(kotton_identity::provisioning::read_device_key(&rt, "alice").unwrap().is_none(), "{what}");
            assert_eq!(kotton_identity::provisioning::sweep_copy_secrets(&rt).unwrap(), 0, "{what}: a copy secret was left");
            let hers = temp.path().join("users").join("alice");
            assert_eq!(hers.exists(), stood, "{what}: her directory");
            assert!(!hers.join("vault.json").exists(), "{what}: a sealed copy was left");
            assert!(kel_store::load_chain(temp.path(), "alice").unwrap().is_empty(), "{what}: a key log was left");
            if stood {
                assert!(blocked.join("x").exists(), "{what}: what stood was removed");
                std::fs::remove_dir_all(&blocked).unwrap();
            }
            create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap_or_else(|e| panic!("{what}: the name is not free again: {e:#}"));
        }
    }

    /// **A create that cannot take its directory back leaves custody holding nothing, and asks
    /// every other removal.** As the copy secret is kept, which is once custody holds the keys
    /// and before the copy is written, a file takes the place of Alice's directory: the seal
    /// fails, and so does the removal of the directory. The refusal says so; custody holds
    /// nothing of hers, no copy secret is left, and a lock policy under her name is gone.
    #[tokio::test]
    async fn a_create_whose_directory_will_not_go_leaves_custody_holding_nothing() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let hers = temp.path().join("users").join("alice");
        let policy = temp.path().join("device").join("users").join("alice").join("auth.json");
        std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
        std::fs::write(&policy, b"{}").unwrap();
        let ends = Ends { rt: &rt, user: "alice", end_before: None, calls: Default::default() };
        let in_the_way = || {
            assert!(rt.custody().is_unlocked_for("alice"), "the premise: custody holds her keys");
            std::fs::remove_dir_all(&hers).unwrap();
            std::fs::write(&hers, b"in the way").unwrap();
        };
        let host = CaseHost { at_the_copy_secret: Some(&in_the_way), ..CaseHost::over(&ends) };

        let said = create_user(&host, "alice", TEST_PASSPHRASE).await.map(drop).expect_err("the seal").to_string();
        assert!(said.contains("not all of it could be removed") && said.contains("Failed to delete user directory"), "{said}");
        assert!(hers.is_file(), "the premise: what stands there did not go");
        assert!(!rt.custody().is_unlocked_for("alice"), "custody holds a key of hers");
        assert_eq!(kotton_identity::provisioning::sweep_copy_secrets(&rt).unwrap(), 0, "a copy secret was left");
        assert!(!policy.exists(), "the lock policy was not asked");
        assert!(storage::load_users(&temp.path().join("system")).unwrap().users.is_empty());
    }

    /// **A create writes over nobody's keys**: a directory of the name that holds a sealed copy
    /// or a key log, with no record of the person, refuses it and is as it was.
    #[tokio::test]
    async fn a_create_over_kept_keys_is_refused() {
        for kept in ["vault.json", "identity/kel.json"] {
            let temp = TempDir::new().unwrap();
            let rt = make_runtime(&temp).await;
            create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
            let hers = temp.path().join("users").join("alice");
            let bytes = std::fs::read(hers.join(kept)).unwrap();
            forget_the_record(&rt, "alice").unwrap();
            std::fs::remove_dir_all(&hers).unwrap();
            std::fs::create_dir_all(hers.join(kept).parent().unwrap()).unwrap();
            std::fs::write(hers.join(kept), &bytes).unwrap();
            let said = create_user(&rt, "alice", TEST_PASSPHRASE).await.map(drop).expect_err(kept).to_string();
            assert!(said.contains("nothing was created"), "{kept}: {said}");
            assert_eq!(std::fs::read(hers.join(kept)).unwrap(), bytes, "{kept} changed");
        }
    }

    /// Creation seals the vault, so a cold start can reopen the account.
    ///
    /// The seal used to be the occupant host's, which is why an identity made
    /// with `kotton id create` had its roots in the keychain and nowhere else —
    /// working until the keychain was cleared, and then gone.
    #[tokio::test]
    async fn creation_seals_the_vault_under_the_credential() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        let vault = rt.base_dir().join("users").join("alice").join("vault.json");
        assert!(vault.exists(), "creation must leave a sealed vault at {vault:?}");
    }

    /// **Removal takes the copy secret**: a person's removal from a running device removes the
    /// copy secret their sealed copy names from the device's store, and leaves another
    /// person's; a device's wipe at rest removes the device's store, which holds them, with
    /// the base directory.
    #[tokio::test]
    async fn removal_takes_the_copy_secret() {
        use kotton_sys::secret::SecretsStore as _;
        let copy_secret = |rt: &DeviceRuntime, user: &str| {
            let named = kotton_identity::provisioning::copy_secrets_of(rt.base_dir(), user);
            assert_eq!(named.labels().len(), 1, "the copy seals a device key");
            named.labels()[0].clone()
        };

        // A running device.
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
        let (alices, bobs) = (copy_secret(&rt, "alice"), copy_secret(&rt, "bob"));
        let store = kotton_secret::DeviceStore::for_base_dir(rt.base_dir());
        assert!(store.get_secret(&alices).unwrap().is_some(), "the premise: hers is kept");
        logout_user(&rt, "alice").await.unwrap();
        assert!(store.get_secret(&alices).unwrap().is_none(), "her removal took her copy secret");
        assert!(store.get_secret(&bobs).unwrap().is_some(), "and left his");

        // At rest: the wipe's order, the base directory first.
        drop(rt);
        assert!(store.path().starts_with(temp.path()), "the device's store is under the base directory");
        kotton_common::fs::remove_dir_all_retrying(temp.path()).unwrap();
        assert!(!store.path().exists());
        assert!(matches!(store.open(), Err(kotton_secret::DeviceStoreError::Absent { .. })), "and every copy secret with it");
    }

    /// **A runtime built with secrets handed in reaches the device's store by the one call**:
    /// where the install holds people and its store is gone, the build is refused and no store
    /// is made, as for every process of the device.
    #[tokio::test]
    async fn a_runtime_built_with_secrets_makes_no_store_over_an_install_that_holds_people() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        drop(rt);
        let store = kotton_secret::DeviceStore::for_base_dir(temp.path());
        std::fs::remove_file(store.path()).unwrap();

        let config = crate::config::RuntimeConfig::default();
        let secrets = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let refused = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, secrets).await;
        assert!(refused.is_err(), "an install that holds people and no store is not given a new one");
        assert!(!store.path().exists(), "no store was made");
    }

    /// **Start-up sweeps the copy secrets no copy names**: a secret in the device's store
    /// that no person's copy names is removed when the runtime loads its people, and the one
    /// alice's copy names stays, so her device key still opens.
    #[tokio::test]
    async fn start_up_sweeps_the_copy_secrets_no_copy_names() {
        use kotton_sys::secret::SecretsStore as _;
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let named = kotton_identity::provisioning::copy_secrets_of(rt.base_dir(), "alice");
        let hers = named.labels()[0].clone();
        let orphan = format!("kotton:copy_secret:{}", "ef".repeat(16));
        let store = kotton_secret::DeviceStore::for_base_dir(rt.base_dir());
        store.set_secret(&orphan, &"0c".repeat(32)).unwrap();

        load_users_on_startup(&rt).await.unwrap();

        assert!(store.get_secret(&orphan).unwrap().is_none(), "the secret no copy names is gone");
        assert!(store.get_secret(&hers).unwrap().is_some(), "hers stays");
        kotton_identity::provisioning::unlock_with_pin(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        assert_eq!(kotton_identity::provisioning::device_key_not_opened_here(&rt, "alice"), None, "her key opens");
    }

    /// **A person whose directory is a link keeps their copy secret across a start**: the
    /// sweep counts a person's directory by the tree's one rule, a directory or a link to
    /// one, so the copy behind the link is read and the secret it names stays. Unix only:
    /// a test on Windows cannot count on being allowed to make a link.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_person_whose_directory_is_a_link_keeps_their_copy_secret_across_a_start() {
        use kotton_sys::secret::SecretsStore as _;
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let hers = kotton_identity::provisioning::copy_secrets_of(rt.base_dir(), "alice").labels()[0].clone();
        let orphan = format!("kotton:copy_secret:{}", "ef".repeat(16));
        let store = kotton_secret::DeviceStore::for_base_dir(rt.base_dir());
        store.set_secret(&orphan, &"0c".repeat(32)).unwrap();

        let users = rt.base_dir().join("users");
        let elsewhere = temp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::rename(users.join("alice"), elsewhere.join("alice")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("alice"), users.join("alice")).unwrap();
        assert!(kotton_secret::is_a_persons_directory(&users.join("alice")).unwrap(), "the premise: she is a person here");

        load_users_on_startup(&rt).await.unwrap();

        assert!(store.get_secret(&orphan).unwrap().is_none(), "the sweep ran");
        assert!(store.get_secret(&hers).unwrap().is_some(), "and hers, named by the copy behind the link, stays");
        kotton_identity::provisioning::unlock_with_pin(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        assert_eq!(kotton_identity::provisioning::device_key_not_opened_here(&rt, "alice"), None, "her key opens");
    }

    /// **A person's removal drops what the last unlock found of their device key**: the
    /// runtime keeps no note of a person who is gone.
    #[tokio::test]
    async fn a_persons_removal_drops_the_note_of_their_device_key() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        rt.note_device_key_at_unlock("alice", Some(kotton_identity::provisioning::DEVICE_KEY_NOT_HELD));
        assert!(rt.device_key_at_unlock("alice").is_some(), "the premise: a note is kept");
        logout_user(&rt, "alice").await.unwrap();
        assert_eq!(rt.device_key_at_unlock("alice"), None, "and goes with her");
    }

    /// A fresh identity has no recovery authority, and says so in the chain.
    ///
    /// This is the state a person is in after first run: an account that works and
    /// has no way back in. It is recorded rather than implied, which is what makes
    /// it something the product can tell them.
    #[tokio::test]
    async fn a_fresh_user_has_no_recovery_authority() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_creation, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        let chain = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let tip = chain.last().unwrap();
        assert_eq!(
            tip.recovery_commitment,
            kotton_crypto::kel_verify::empty_recovery_root(),
            "creation must not commit a recovery authority"
        );
        assert!(tip.recovery_set.is_empty());

        // And no recovery bundle was written, because there is no phrase to seal
        // one under. A bundle here would be sealed to nothing.
        assert!(
            !kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice").exists(),
            "a fresh user has no recovery bundle"
        );
    }

    #[tokio::test]
    async fn create_user_mints_a_did_kel_identity() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (creation, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        // The DID is a did:kel AID and the registry records the "kel" method.
        assert!(
            creation.did.starts_with("did:kel:"),
            "new identities are did:kel, got {}",
            creation.did
        );
        let registry = storage::load_users(&temp.path().join("system")).unwrap();
        let record = registry
            .users
            .iter()
            .find(|u| u.user_id == "alice")
            .expect("alice is registered");
        assert_eq!(record.did, creation.did);
        assert_eq!(record.did_method, "kel");

        // The KEL is stored locally (inception is the whole chain at creation) and
        // replays to the mnemonic-derived identity key — no network.
        let chain = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].aid.to_string(), creation.did);
        // The key-state replays to the *random* key stored for this user. It used to
        // replay to one derived from the mnemonic, and the assertion below used to
        // be that the AID was reconstructible from the phrase alone — both of which
        // were the deviation this change closed. The identity is now a public
        // identifier that does not derive from any secret.
        let stored = rt
            .secrets()
            .get_secret(&kdf_labels::identity_signing_key("alice"))
            .unwrap()
            .unwrap();
        let stored_bytes: [u8; 32] = hex::decode(&stored).unwrap().try_into().unwrap();
        let identity_pubkey = ed25519_dalek::SigningKey::from_bytes(&stored_bytes)
            .verifying_key()
            .to_bytes();
        assert_eq!(
            kel_store::resolve_current_key_for(rt.base_dir(), "alice", false).unwrap().map(|key| *key.as_bytes()),
            Some(identity_pubkey),
        );
        assert_eq!(
            chain[0].aid.to_string(),
            creation.did
        );
    }

    /// Recovery rotation (the headline "survive key compromise" property):
    /// a mnemonic rotation changes the authoritative key while the `did:kel` AID —
    /// the identity itself — is unchanged, and the old key stops speaking.
    #[tokio::test]
    async fn mnemonic_rotation_changes_the_key_but_not_the_aid() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (creation, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        // Creation mints no phrase, so the identity is given one first. This is the
        // real sequence a person follows — set up an account, then set up recovery —
        // and a rotation test that skipped it would be testing a state the product
        // no longer produces.
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");

        // Pre-rotation: the authoritative key is the random inception key.
        let old_key = kel_store::resolve_current_key_for(rt.base_dir(), "alice", false)
            .unwrap()
            .expect("an inception key");

        let new_key_hex =
            rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some(TEST_PASSPHRASE))
                .await
                .unwrap()
                .new_key_hex;
        let new_key: [u8; 32] = hex::decode(&new_key_hex).unwrap().try_into().unwrap();

        // The AID (identity) survives; the authoritative key is now the new one.
        let registry = storage::load_users(&temp.path().join("system")).unwrap();
        let record = registry.users.iter().find(|u| u.user_id == "alice").unwrap();
        assert_eq!(record.did, creation.did, "the did:kel AID survives the rotation");
        let current = kel_store::resolve_current_key_for(rt.base_dir(), "alice", false)
            .unwrap()
            .unwrap();
        assert_eq!(*current.as_bytes(), new_key, "the new key now speaks for the identity");
        assert_ne!(current, old_key, "the old (compromised) key no longer speaks");

        // The stored operational signing key (the private scalar) was replaced, and
        // its public half is the new authoritative key.
        let stored = rt
            .secrets()
            .get_secret(&kdf_labels::identity_signing_key("alice"))
            .unwrap()
            .unwrap();
        let stored_bytes: [u8; 32] = hex::decode(&stored).unwrap().try_into().unwrap();
        assert_eq!(
            ed25519_dalek::SigningKey::from_bytes(&stored_bytes)
                .verifying_key()
                .to_bytes(),
            new_key,
        );

        // A different identity's mnemonic cannot rotate alice.
        let (_bob, _bob_rt) = create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
        let bob_phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "bob")
            .await
            .expect("bob's recovery phrase");
        assert!(
            rotate_identity_via_mnemonic(&rt, "alice", &bob_phrase, Some(TEST_PASSPHRASE))
                .await
                .is_err(),
            "a foreign mnemonic must not rotate this identity"
        );
    }

    /// Everything a phrase login for `user` could write, as bytes, each under
    /// its name: the three roots, the users registry, the device routing, the
    /// copy sealed under a phrase, the device list and the key log.
    fn what_a_phrase_login_could_write(
        rt: &DeviceRuntime,
        user: &str,
    ) -> Vec<(&'static str, Option<Vec<u8>>)> {
        use kotton_identity::provisioning::{recovery_bundle_path, resolve_operational_cek};
        let read = |p: PathBuf| std::fs::read(p).ok();
        let user_dir = rt.base_dir().join("users").join(user);
        vec![
            ("master secret", resolve_master_secret(rt.secrets(), user).unwrap().map(|k| k.to_vec())),
            ("cek", resolve_operational_cek(rt.secrets(), user).unwrap().map(|k| k.to_vec())),
            ("identity key", stored_identity_key(rt, user).unwrap().map(|k| k.to_vec())),
            ("users.json", read(rt.base_dir().join("system").join("users.json"))),
            ("device_routing.json", read(rt.base_dir().join("system").join("device_routing.json"))),
            ("recovery.json", read(recovery_bundle_path(rt.base_dir(), user))),
            ("devices.json", read(user_dir.join("devices.json"))),
            ("kel.json", read(user_dir.join("identity").join("kel.json"))),
        ]
    }

    /// Panics naming each thing `after` holds differently from `before`.
    fn assert_nothing_written(
        before: &[(&'static str, Option<Vec<u8>>)],
        after: &[(&'static str, Option<Vec<u8>>)],
    ) {
        let changed: Vec<&str> = before
            .iter()
            .zip(after)
            .filter(|(b, a)| b.1 != a.1)
            .map(|(b, _)| b.0)
            .collect();
        assert!(changed.is_empty(), "a refused phrase login wrote: {changed:?}");
    }

    /// **A phrase no log commits, with a resident user's name, opens nothing.**
    /// The name says which log to check; it is not the answer. The phrase here
    /// is a valid one and nobody's authority, and alice is resident and
    /// unlocked, so a login that took the name for the answer would hand back
    /// her live store.
    #[tokio::test]
    async fn a_phrase_alices_log_does_not_commit_does_not_open_resident_alice() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_, alice) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("alice's own phrase");
        let wrong = Bip39MnemonicProvider.generate().unwrap();
        let before = what_a_phrase_login_could_write(&rt, "alice");
        assert!(before[0].1.is_some(), "alice is unlocked: her master secret is held");

        let refused = login_with_recovery_key(&rt, &wrong, Some("alice"), None, Some(alice)).await;
        assert_nothing_written(&before, &what_a_phrase_login_could_write(&rt, "alice"));
        let err = match refused {
            Ok(_) => panic!("a phrase alice's log does not commit opened her session"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("not an authority in 'alice's key log"), "one sentence says why: {err}");
    }

    /// **A phrase no log commits, with the name of a user this device holds the
    /// key of, writes no root and no sealed copy.** alice is not resident, set
    /// up no phrase, and this device is not in her device list, as a device
    /// that joined her is not: so it holds her key and no copy sealed under any
    /// phrase, the state in which a login that skipped the check made new data
    /// roots over hers and sealed them under the unrelated phrase.
    #[tokio::test]
    async fn a_phrase_alices_log_does_not_commit_writes_nothing_over_her_roots() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_, alice) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        drop(alice);
        std::fs::remove_file(rt.base_dir().join("users").join("alice").join("devices.json"))
            .unwrap();
        let wrong = Bip39MnemonicProvider.generate().unwrap();
        let before = what_a_phrase_login_could_write(&rt, "alice");
        assert!(before[0].1.is_some(), "this device holds alice's master secret");
        assert!(before[2].1.is_some(), "this device holds alice's identity key");
        assert!(before[5].1.is_none(), "alice has no copy sealed under a phrase");

        let refused = login_with_recovery_key(&rt, &wrong, Some("alice"), None, None).await;
        assert_nothing_written(&before, &what_a_phrase_login_could_write(&rt, "alice"));
        let err = match refused {
            Ok(_) => panic!("a phrase alice's log does not commit logged her in"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("not an authority in 'alice's key log"), "one sentence says why: {err}");
    }

    /// **A phrase another local user's log commits does not open alice.** The
    /// name says which log is checked, so bob's phrase with alice's name is
    /// checked against alice's log, and refused, rather than opening bob.
    #[tokio::test]
    async fn bobs_phrase_with_alices_name_opens_neither() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_, alice) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let (_, _bob) = create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
        let bobs = add_recovery_phrase(rt.base_dir(), rt.secrets(), "bob")
            .await
            .expect("bob's phrase");
        let alice_before = what_a_phrase_login_could_write(&rt, "alice");
        let bob_before = what_a_phrase_login_could_write(&rt, "bob");

        let refused = login_with_recovery_key(&rt, &bobs, Some("alice"), None, Some(alice)).await;
        assert!(refused.is_err(), "bob's phrase opened alice");
        assert_nothing_written(&alice_before, &what_a_phrase_login_could_write(&rt, "alice"));
        assert_nothing_written(&bob_before, &what_a_phrase_login_could_write(&rt, "bob"));
    }

    /// **The phrase alice's log commits opens her resident session by name**, and
    /// leaves the roots the device holds as they were.
    #[tokio::test]
    async fn the_phrase_alices_log_commits_opens_her_by_name() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (creation, alice) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("alice's phrase");
        let before = what_a_phrase_login_could_write(&rt, "alice");

        let (uid, _, store) =
            login_with_recovery_key(&rt, &phrase, Some("alice"), None, Some(alice))
                .await
                .expect("alice's own phrase opens her resident session");
        assert_eq!(uid, "alice");
        assert_eq!(store.did(), creation.did);
        assert_nothing_written(&before, &what_a_phrase_login_could_write(&rt, "alice"));
    }

    /// **A phrase login for a resident user whose master secret the store cannot
    /// read refuses, and writes no root over it.** Taking the unreadable read
    /// for "locked" sent this branch to the recovery bundle and
    /// `store_operational_roots`, which writes all three labels — a write under
    /// the label it could not read. A person with no sealed copy on the device,
    /// whose roots are read from the platform's store.
    #[tokio::test]
    async fn a_resident_phrase_login_that_cannot_read_the_master_secret_writes_no_root() {
        use kotton_sys::secret::{SecretsError, SecretsResult, SecretsStore};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex;

        /// A platform store whose master-secret read fails once `broken` is set,
        /// and which records every root label written after that.
        #[derive(Default)]
        struct MasterUnreadable {
            inner: kotton_secret::MemorySecrets,
            broken: AtomicBool,
            written: Mutex<Vec<String>>,
        }
        impl SecretsStore for MasterUnreadable {
            fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
                if self.broken.load(Ordering::SeqCst) && key == kdf_labels::master_secret_keychain_key("alice") {
                    return Err(SecretsError::Storage("the keychain did not answer".into()));
                }
                self.inner.get_secret(key)
            }
            fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
                if self.broken.load(Ordering::SeqCst) {
                    self.written.lock().unwrap().push(key.to_string());
                }
                self.inner.set_secret(key, value)
            }
            fn delete_secret(&self, key: &str) -> SecretsResult<()> {
                self.inner.delete_secret(key)
            }
        }

        let temp = TempDir::new().unwrap();
        let platform = std::sync::Arc::new(MasterUnreadable::default());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            platform.clone(),
        )
        .await
        .unwrap();
        let (_, alice) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let identity_key = rt
            .secrets()
            .get_secret(&kdf_labels::identity_signing_key("alice"))
            .unwrap()
            .expect("the identity key is held");
        // Out of memory custody and with no sealed copy, so every read reaches the
        // platform; the identity key kept there, as a keychain holds it, and the
        // master secret's read failing — a keychain that answers for one entry and
        // not another.
        assert!(rt.custody().lock_identity("alice"));
        assert!(kotton_identity::provisioning::remove_sealed_copy(&rt, "alice").unwrap(), "her copy, the premise");
        platform.inner.set_secret(&kdf_labels::identity_signing_key("alice"), &identity_key).unwrap();
        platform.broken.store(true, Ordering::SeqCst);

        let refused = login_with_recovery_key(&rt, &phrase, None, None, Some(alice)).await;
        let err = match refused {
            Ok(_) => panic!("a master secret the store cannot read must refuse the login"),
            Err(e) => format!("{e:#}"),
        };
        assert!(err.contains("the keychain did not answer"), "the read's error is named: {err}");
        assert_eq!(
            *platform.written.lock().unwrap(),
            Vec::<String>::new(),
            "a root was written over a master secret the store could not read"
        );
    }

    /// What memory custody holds of `user_id`'s three roots, by label, read
    /// through custody's own read of what it holds, which never asks the platform.
    fn held_roots(rt: &DeviceRuntime, user_id: &str) -> Vec<(String, String)> {
        [
            kdf_labels::master_secret_keychain_key(user_id),
            kdf_labels::identity_signing_key(user_id),
            kdf_labels::operational_cek(user_id),
        ]
        .into_iter()
        .map(|label| {
            let value = rt.custody().held(&label).expect("held after the create").0;
            (label, value)
        })
        .collect()
    }

    /// **A store loaded for a person with a sealed copy holds a key only while
    /// custody holds their roots.** Alice has a sealed copy, and bob, whose copy
    /// is removed, as a device that joined him keeps none; both people's three
    /// roots are in the platform's store and memory holds none. A store loaded at
    /// start and one reloaded hold no key for alice and one for bob, from the
    /// platform, as before; once alice's roots are held in memory, hers hold one.
    #[tokio::test]
    async fn a_store_is_keyed_for_a_person_with_a_sealed_copy_only_while_custody_holds_their_roots() {
        use kotton_sys::secret::SecretsStore as _;
        let temp = TempDir::new().unwrap();
        let platform = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            platform.clone(),
        )
        .await
        .unwrap();
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
        let (alice, bob) = (held_roots(&rt, "alice"), held_roots(&rt, "bob"));
        assert!(kotton_identity::provisioning::remove_sealed_copy(&rt, "bob").unwrap(), "bob's copy, the premise");
        assert!(rt.custody().lock_identity("alice") && rt.custody().lock_identity("bob"));
        for (label, value) in alice.iter().chain(&bob) {
            platform.set_secret(label, value).unwrap();
        }
        let keyed_at_load = |loaded: &[(String, Arc<UserStore>)], who: &str| {
            loaded.iter().find(|(id, _)| id == who).expect("loaded").1.sealing_keys().is_some()
        };

        let loaded = rt.load_users().await.unwrap();
        assert!(!keyed_at_load(&loaded, "alice"), "alice's store loaded at start holds a key from the platform");
        assert!(keyed_at_load(&loaded, "bob"), "bob's store loaded at start holds no key");
        assert!(rt.reload_user_runtime("alice").await.unwrap().sealing_keys().is_none(), "alice's reload holds a key");
        assert!(rt.reload_user_runtime("bob").await.unwrap().sealing_keys().is_some(), "bob's reload holds none");

        for (label, value) in &alice {
            rt.custody().take_from_copy(label, value).unwrap();
        }
        let loaded = rt.load_users().await.unwrap();
        assert!(keyed_at_load(&loaded, "alice"), "alice's store loaded while her roots are held holds no key");
        assert!(rt.reload_user_runtime("alice").await.unwrap().sealing_keys().is_some(), "nor her reload");
    }

    /// **A login by recovery key opens no store for a locked person with a sealed
    /// copy.** Alice is locked, with her roots in the platform's store and a copy
    /// sealed under her phrase on the device. The login, with her store resident
    /// and with none, refuses, writes no root label and returns no store.
    #[tokio::test]
    async fn a_phrase_login_for_a_locked_person_with_a_sealed_copy_opens_no_store() {
        let temp = TempDir::new().unwrap();
        let (rt, platform, resident, phrase, roots) = alice_locked_on_a_recording_store(&temp).await;
        for (label, value) in &roots {
            platform.inner.set_secret(label, value).unwrap();
        }
        platform.written.lock().unwrap().clear();

        for (how, resident) in [("resident", Some(resident)), ("not resident", None)] {
            let login = login_with_recovery_key(&rt, &phrase, Some("alice"), None, resident).await;
            assert!(login.is_err(), "{how}: the login opened a store");
            assert_eq!(*platform.written.lock().unwrap(), Vec::<String>::new(), "{how}: a root label was written");
        }
    }

    /// A platform store that records every root label written to it.
    #[derive(Default)]
    struct RecordsRoots {
        inner: kotton_secret::MemorySecrets,
        written: std::sync::Mutex<Vec<String>>,
    }

    impl kotton_sys::secret::SecretsStore for RecordsRoots {
        fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
            if kdf_labels::is_operational_root(key) {
                self.written.lock().unwrap().push(key.to_string());
            }
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.inner.delete_secret(key)
        }
    }

    /// A runtime over a [`RecordsRoots`] store, with alice created on it and given a
    /// recovery phrase, then locked, her three roots out of memory custody and
    /// nothing yet recorded: the runtime, the store, her resident store, her phrase
    /// and her three roots by label.
    async fn alice_locked_on_a_recording_store(
        temp: &TempDir,
    ) -> (DeviceRuntime, Arc<RecordsRoots>, Arc<UserStore>, String, Vec<(String, String)>) {
        let platform = Arc::new(RecordsRoots::default());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            platform.clone(),
        )
        .await
        .unwrap();
        let (_, resident) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("alice's phrase");
        let roots = held_roots(&rt, "alice");
        assert!(rt.custody().lock_identity("alice"));
        platform.written.lock().unwrap().clear();
        (rt, platform, resident, phrase, roots)
    }

    /// Every path under `user`'s directory, with each file's bytes: what a store
    /// loaded for them, or anything else written under their name, would change.
    fn their_directory(rt: &DeviceRuntime, user: &str) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        fn walk(dir: &Path, into: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    into.push((path.clone(), None));
                    walk(&path, into);
                } else {
                    into.push((path.clone(), std::fs::read(&path).ok()));
                }
            }
        }
        let mut found = Vec::new();
        walk(&rt.base_dir().join("users").join(user), &mut found);
        found.sort();
        found
    }

    /// Asserts that the login `refused` writes nothing under a root label, leaves
    /// nothing of alice's in memory custody, makes no store and changes nothing
    /// `before` read or under her directory, and is one sentence saying `what` is not
    /// open and naming each command in `names` and none in `names_not`.
    #[allow(clippy::too_many_arguments)]
    fn refused_keeping_nothing(
        how: &str,
        rt: &DeviceRuntime,
        platform: &RecordsRoots,
        before: &[(&'static str, Option<Vec<u8>>)],
        directory: &[(PathBuf, Option<Vec<u8>>)],
        refused: Result<(String, String, Arc<UserStore>)>,
        what: &str,
        names: &[&str],
        names_not: &[&str],
    ) {
        let err = match refused {
            Ok(_) => panic!("{how}: the login opened a session"),
            Err(e) => e.to_string(),
        };
        assert_eq!(*platform.written.lock().unwrap(), Vec::<String>::new(), "{how}: a root label was written");
        assert!(!rt.custody().is_unlocked_for("alice"), "{how}: memory custody holds a root of alice's");
        assert_nothing_written(before, &what_a_phrase_login_could_write(rt, "alice"));
        assert!(their_directory(rt, "alice") == directory, "{how}: something was written under alice's directory");
        assert!(err.starts_with(what), "{how}: the refusal says what is not open: {err}");
        assert!(err.contains("a login by recovery key keeps no key"), "{how}: the refusal says why: {err}");
        for name in names {
            assert!(err.contains(name), "{how}: the refusal names {name}: {err}");
        }
        for name in names_not {
            assert!(!err.contains(name), "{how}: the refusal names {name}: {err}");
        }
        assert!(!err.contains(". "), "{how}: the refusal is one sentence: {err}");
    }

    const UNLOCK: &str = "`kotton id unlock alice`";
    const RECOVER: &str = "`kotton id recover alice`";
    const SET_PASSPHRASE: &str = "set-passphrase";

    /// **A login by recovery key keeps no key for a resident person whose roots are
    /// not open.** Alice is resident, her phrase proves, and her master secret is not
    /// held: with a sealed copy standing, and, in a run of its own, with no copy and
    /// her identity key and content key in the platform's store as a keychain keeps
    /// them. Each login refuses, writes no root label, takes nothing into custody,
    /// makes no store and changes nothing else a login could write. The first names
    /// the unlock and the recovery, the second the recovery alone.
    #[tokio::test]
    async fn a_login_by_recovery_key_for_a_resident_person_whose_roots_are_not_open_keeps_no_key() {
        let what = "'alice's keys are not open on this device";
        let temp = TempDir::new().unwrap();
        let (rt, platform, resident, phrase, _) = alice_locked_on_a_recording_store(&temp).await;
        let (before, directory) = (what_a_phrase_login_could_write(&rt, "alice"), their_directory(&rt, "alice"));
        let refused = login_with_recovery_key(&rt, &phrase, Some("alice"), None, Some(resident)).await;
        refused_keeping_nothing("a copy stands", &rt, &platform, &before, &directory, refused, what, &[UNLOCK, RECOVER], &[SET_PASSPHRASE]);

        let temp = TempDir::new().unwrap();
        let (rt, platform, resident, phrase, roots) = alice_locked_on_a_recording_store(&temp).await;
        assert!(kotton_identity::provisioning::remove_sealed_copy(&rt, "alice").unwrap(), "her copy, the premise");
        for (label, value) in &roots {
            if *label != kdf_labels::master_secret_keychain_key("alice") {
                platform.inner.set_secret(label, value).unwrap();
            }
        }
        platform.written.lock().unwrap().clear();
        let (before, directory) = (what_a_phrase_login_could_write(&rt, "alice"), their_directory(&rt, "alice"));
        assert!(before[0].1.is_none() && before[2].1.is_some(), "no master secret reads and the identity key does");
        assert!(before[5].1.is_some(), "a copy sealed under her phrase is on the device");
        let refused = login_with_recovery_key(&rt, &phrase, None, None, Some(resident)).await;
        refused_keeping_nothing("no copy", &rt, &platform, &before, &directory, refused, what, &[RECOVER], &[UNLOCK, SET_PASSPHRASE]);
    }

    /// **A login by recovery key keeps no key for a person who is not resident.**
    /// Alice is registered here and not resident, and her phrase proves: with a sealed
    /// copy standing; with no copy and her three roots in the platform's store, as an
    /// install made before a passphrase was asked at create keeps them; and with no
    /// copy and nothing of hers readable. Each login refuses, writes no root label,
    /// takes nothing into custody, makes no store and changes nothing else a login
    /// could write, and says she is not loaded here. The first names the unlock and
    /// the recovery, the other two the recovery alone.
    #[tokio::test]
    async fn a_login_by_recovery_key_for_a_person_not_resident_keeps_no_key() {
        let what = "'alice' is not loaded on this device";
        let temp = TempDir::new().unwrap();
        let (rt, platform, resident, phrase, _) = alice_locked_on_a_recording_store(&temp).await;
        drop(resident);
        let (before, directory) = (what_a_phrase_login_could_write(&rt, "alice"), their_directory(&rt, "alice"));
        let refused = login_with_recovery_key(&rt, &phrase, Some("alice"), None, None).await;
        refused_keeping_nothing("a copy stands", &rt, &platform, &before, &directory, refused, what, &[UNLOCK, RECOVER], &[SET_PASSPHRASE]);

        for unsealed in [true, false] {
            let how = if unsealed { "three roots unsealed" } else { "nothing readable" };
            let temp = TempDir::new().unwrap();
            let (rt, platform, resident, phrase, roots) = alice_locked_on_a_recording_store(&temp).await;
            drop(resident);
            assert!(kotton_identity::provisioning::remove_sealed_copy(&rt, "alice").unwrap(), "her copy, the premise");
            if unsealed {
                for (label, value) in &roots {
                    platform.inner.set_secret(label, value).unwrap();
                }
            }
            platform.written.lock().unwrap().clear();
            let (before, directory) = (what_a_phrase_login_could_write(&rt, "alice"), their_directory(&rt, "alice"));
            assert!(before.iter().take(3).all(|(_, v)| v.is_some() == unsealed), "{how}: what reads of her roots");
            let refused = login_with_recovery_key(&rt, &phrase, Some("alice"), None, None).await;
            refused_keeping_nothing(how, &rt, &platform, &before, &directory, refused, what, &[RECOVER], &[UNLOCK, SET_PASSPHRASE]);
        }
    }

    /// **A login by recovery key claims a name this device holds nothing under and
    /// keeps no key.** The claim is a session for a name with no DID; it writes no
    /// root label, takes nothing into custody, and the device keeps nothing of the
    /// identity.
    #[tokio::test]
    async fn a_login_by_recovery_key_that_claims_a_name_keeps_no_key() {
        let temp = TempDir::new().unwrap();
        let platform = Arc::new(RecordsRoots::default());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            platform.clone(),
        )
        .await
        .unwrap();
        let phrase = Bip39MnemonicProvider.generate().unwrap();
        let (uid, _, store) =
            login_with_recovery_key(&rt, &phrase, Some("carol"), None, None).await.expect("the name is claimed");
        assert_eq!((uid.as_str(), store.did()), ("carol", ""), "a claim names nobody's identity");
        assert_eq!(*platform.written.lock().unwrap(), Vec::<String>::new(), "a root label was written");
        assert!(!rt.custody().is_unlocked_for("carol"), "memory custody holds a root of carol's");
        assert!(kotton_identity::provisioning::nothing_kept(&rt, "carol"), "the device keeps something of carol's");
    }

    /// The identity key memory custody holds for `user`, as the key a rotation retires.
    fn held_signing_key(rt: &DeviceRuntime, user: &str) -> ed25519_dalek::SigningKey {
        let (text, _) = rt.custody().held(&kdf_labels::identity_signing_key(user)).expect("custody holds the identity key");
        key_being_retired(&text).unwrap()
    }

    /// Every call a rotation makes that reaches custody, by name, in order; and
    /// the person whose deadline is set one second into the past before the call
    /// whose number (from 1) is `end_before`, as the daemon's cases meet a deadline.
    struct Ends<'a> {
        rt: &'a DeviceRuntime,
        user: &'static str,
        end_before: Option<usize>,
        calls: std::sync::Mutex<Vec<&'static str>>,
    }

    impl Ends<'_> {
        fn call(&self, name: &'static str) {
            let mut calls = self.calls.lock().unwrap();
            calls.push(name);
            if Some(calls.len()) == self.end_before {
                self.rt.custody().set_open_until(self.user, kotton_common::time::now_secs() - 1);
            }
        }
    }

    /// The runtime's store, each call counted.
    struct CaseStore<'a> {
        ends: &'a Ends<'a>,
    }

    impl kotton_sys::secret::SecretsStore for CaseStore<'_> {
        fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
            self.ends.call("get_secret");
            self.ends.rt.secrets().get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.ends.call("set_secret");
            self.ends.rt.secrets().set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.ends.call("delete_secret");
            self.ends.rt.secrets().delete_secret(key)
        }
    }

    /// A host for cases: every call forwarded to the runtime it wraps, and each
    /// that reaches custody counted by [`Ends`] first.
    struct CaseHost<'a> {
        store: CaseStore<'a>,
        /// What a case does as a copy secret is about to be kept.
        at_the_copy_secret: Option<&'a (dyn Fn() + Sync)>,
    }

    impl<'a> CaseHost<'a> {
        fn over(ends: &'a Ends<'a>) -> Self {
            Self { store: CaseStore { ends }, at_the_copy_secret: None }
        }
        fn rt(&self) -> &'a DeviceRuntime {
            self.store.ends.rt
        }
        fn call(&self, name: &'static str) {
            self.store.ends.call(name)
        }
    }

    impl ProvisioningHost for CaseHost<'_> {
        fn base_dir(&self) -> &Path {
            self.rt().base_dir()
        }
        fn secrets(&self) -> &(dyn SecretsStore + Send + Sync) {
            &self.store
        }
        fn device_fingerprint(&self) -> &str {
            self.rt().device_fingerprint()
        }
        fn shelves(&self) -> &dyn kotton_sys::store::Shelves {
            self.rt().shelves()
        }
        fn principal(&self) -> Option<&str> {
            ProvisioningHost::principal(self.rt())
        }
        fn register_device(&self, fingerprint: String, user_id: String) {
            self.rt().register_device(fingerprint, user_id)
        }
        fn unregister_user_devices(&self, user_id: &str) {
            self.rt().unregister_user_devices(user_id)
        }
        fn restore_device_routes(&self, routes: std::collections::HashMap<String, String>) {
            self.rt().restore_device_routes(routes)
        }
        fn take_from_copy(&self, label: &str, value: &str) -> Result<()> {
            self.call("take_from_copy");
            ProvisioningHost::take_from_copy(self.rt(), label, value)
        }
        fn held_identity_key(&self, user_id: &str) -> Option<(zeroize::Zeroizing<String>, i64)> {
            self.call("held_identity_key");
            self.rt().held_identity_key(user_id)
        }
        fn replace_held_identity_key(&self, user_id: &str, value: &str) -> Result<bool> {
            self.call("replace_held_identity_key");
            self.rt().replace_held_identity_key(user_id, value)
        }
        fn clear_on_platform(&self, label: &str) -> Result<()> {
            self.call("clear_on_platform");
            ProvisioningHost::clear_on_platform(self.rt(), label)
        }
        fn read_device_key_root(
            &self,
            label: &str,
            from: kotton_secret::ReadsFrom,
            token: &kotton_identity::provisioning::ReadFromProvisioning,
        ) -> Result<Option<kotton_secret::DeviceKeyRoot>> {
            self.call("read_device_key_root");
            self.rt().read_device_key_root(label, from, token)
        }
        fn keep_device_key_root(&self, label: &str, value: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<()> {
            self.call("keep_device_key_root");
            self.rt().keep_device_key_root(label, value, token)
        }
        fn adopt_device_key_root(&self, label: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<bool> {
            self.call("adopt_device_key_root");
            self.rt().adopt_device_key_root(label, token)
        }
        fn take_device_key_from_copy(&self, label: &str, value: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<()> {
            self.call("take_device_key_from_copy");
            self.rt().take_device_key_from_copy(label, value, token)
        }
        fn clear_device_key_on_platform(&self, label: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<()> {
            self.call("clear_device_key_on_platform");
            self.rt().clear_device_key_on_platform(label, token)
        }
        fn remove_device_key_root(&self, label: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<()> {
            self.call("remove_device_key_root");
            self.rt().remove_device_key_root(label, token)
        }
        fn read_copy_secret(
            &self,
            label: &str,
            token: &kotton_identity::provisioning::ReadFromProvisioning,
        ) -> Result<Option<kotton_secret::CopySecret>> {
            self.call("read_copy_secret");
            self.rt().read_copy_secret(label, token)
        }
        fn keep_copy_secret(&self, label: &str, value: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<()> {
            self.call("keep_copy_secret");
            if let Some(act) = self.at_the_copy_secret {
                act();
            }
            self.rt().keep_copy_secret(label, value, token)
        }
        fn remove_copy_secret(&self, label: &str, token: &kotton_identity::provisioning::FromProvisioning) -> Result<()> {
            self.call("remove_copy_secret");
            self.rt().remove_copy_secret(label, token)
        }
        fn copy_secret_labels(&self, token: &kotton_identity::provisioning::ReadFromProvisioning) -> Result<Vec<String>> {
            self.call("copy_secret_labels");
            self.rt().copy_secret_labels(token)
        }
        fn device_key_moved(&self, user_id: &str) {
            self.rt().device_key_moved(user_id)
        }
        fn note_device_key_at_unlock(&self, user_id: &str, words: Option<&'static str>) {
            self.rt().note_device_key_at_unlock(user_id, words)
        }
        fn device_key_at_unlock(&self, user_id: &str) -> Option<&'static str> {
            self.rt().device_key_at_unlock(user_id)
        }
    }

    /// A runtime over a platform's store the case keeps, alice created in it with a
    /// recovery phrase; with her copy in the listed form where `listed`.
    async fn alice_with_a_sealed_copy(
        temp: &TempDir,
        listed: bool,
    ) -> (DeviceRuntime, std::sync::Arc<kotton_secret::MemorySecrets>, String) {
        let platform = std::sync::Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            platform.clone(),
        )
        .await
        .unwrap();
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("alice's phrase");
        if listed {
            let roots = kotton_identity::provisioning::open_vault_under(&rt, "alice", TEST_PASSPHRASE).unwrap();
            let device_key = kotton_identity::provisioning::read_device_key(&rt, "alice").unwrap().expect("her device key").key;
            let handed = kotton_identity::provisioning::HandedKeys {
                master_secret: zeroize::Zeroizing::new(roots.master_secret),
                cek: zeroize::Zeroizing::new(roots.cek),
                cek_epoch: 0,
            };
            kotton_identity::provisioning::seal_joined_from_hand(
                &rt,
                "alice",
                TEST_PASSPHRASE,
                Some(handed),
                kotton_identity::provisioning::JoinedUnder::Held(&device_key),
            )
            .map_err(|refused| refused.error)
            .expect("her copy sealed in the listed form")
            .settle(&rt);
        }
        (rt, platform, phrase)
    }

    /// What the platform's store holds of `user`'s identity key, master secret, data
    /// key and device key, read beneath custody.
    fn on_the_platform(platform: &kotton_secret::MemorySecrets, user: &str) -> Vec<String> {
        [
            kdf_labels::identity_signing_key(user),
            kdf_labels::master_secret_keychain_key(user),
            kdf_labels::operational_cek(user),
            format!("{}:{}:{user}", "kotton", "device_key"),
        ]
        .into_iter()
        .filter(|label| platform.get_secret(label).unwrap().is_some())
        .collect()
    }

    /// **A rotation keeps the key it retires whenever the person's unlock ends.**
    /// Alice has a sealed copy, in each form, a recovery phrase and an open
    /// unlock, and the platform's store holds nothing of hers. One run with no end
    /// counts the calls that reach custody, `n`; then, for each `k` from 1 to `n`,
    /// on a device made new, her deadline is set into the past before call `k`.
    /// Each run is refused with nothing changed, or rotated with the key it
    /// retired kept, the sealed copy opening to the key the log installs and an
    /// unlock holding it; in both, the platform's store holds nothing of hers and
    /// her end is named once. Every `k` at or before the read of the key it
    /// retires is refused, every `k` from the placing of the new key on is
    /// rotated, and both occur.
    #[tokio::test]
    async fn a_rotation_keeps_the_key_it_retires_whenever_the_unlock_ends() {
        for listed in [false, true] {
            let form = if listed { "listed" } else { "three roots" };
            let names = {
                let temp = TempDir::new().unwrap();
                let (rt, _, phrase) = alice_with_a_sealed_copy(&temp, listed).await;
                let ends = Ends { rt: &rt, user: "alice", end_before: None, calls: Default::default() };
                rotate_identity_via_mnemonic(&CaseHost::over(&ends), "alice", &phrase, Some(TEST_PASSPHRASE))
                    .await
                    .expect("the rotation with no end");
                ends.calls.into_inner().unwrap()
            };
            let n = names.len();
            // The calls are numbered from 1; a call the rotation does not make is
            // numbered past the last.
            let position = |name: &str| 1 + names.iter().position(|n| *n == name).unwrap_or(n);
            let (read, placed) = (position("held_identity_key"), position("replace_held_identity_key"));
            assert!(read < placed && read <= n, "{form}: {names:?}");
            let (mut refused, mut rotated) = (0, 0);

            for k in 1..=n {
                let run = format!("{form}, the end before call {k} ({})", names[k - 1]);
                let temp = TempDir::new().unwrap();
                let (rt, platform, phrase) = alice_with_a_sealed_copy(&temp, listed).await;
                assert_eq!(on_the_platform(&platform, "alice"), Vec::<String>::new(), "{run}: the premise");
                let held_before = held_signing_key(&rt, "alice");
                let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();
                let user_dir = rt.base_dir().join("users").join("alice");
                let ends = Ends { rt: &rt, user: "alice", end_before: Some(k), calls: Default::default() };
                let answer =
                    rotate_identity_via_mnemonic(&CaseHost::over(&ends), "alice", &phrase, Some(TEST_PASSPHRASE)).await;

                assert_eq!(on_the_platform(&platform, "alice"), Vec::<String>::new(), "{run}: the platform's store");
                assert_eq!(rt.custody().ending(kotton_common::time::now_secs()), vec!["alice".to_string()], "{run}: her end");
                match answer {
                    Err(_) => {
                        refused += 1;
                        assert!(k < placed, "{run}: refused after the new key was placed");
                        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "{run}: the key log");
                        let sealed = kotton_identity::provisioning::open_vault_under(&rt, "alice", TEST_PASSPHRASE).unwrap();
                        assert_eq!(sealed.identity_key, held_before.to_bytes(), "{run}: the sealed copy");
                        assert!(!user_dir.join(kotton_identity::provisioning::STAGED_VAULT_FILE).exists(), "{run}: a staged copy");
                        assert!(!user_dir.join("identity").join("retired-keys.json").exists(), "{run}: retired keys");
                    }
                    Ok(public) => {
                        rotated += 1;
                        assert!(k > read, "{run}: rotated with the end at or before the read of the key it retires");
                        let installed = kel_store::resolve_current_key_for(rt.base_dir(), "alice", false).unwrap().unwrap();
                        assert_eq!(hex::encode(installed.as_bytes()), public.new_key_hex, "{run}: the key the log installs");
                        kotton_identity::provisioning::unlock_with_pin(&rt, "alice", TEST_PASSPHRASE).await.expect("the unlock");
                        let held = held_signing_key(&rt, "alice");
                        assert_eq!(hex::encode(held.verifying_key().to_bytes()), public.new_key_hex, "{run}: the key held after the unlock");
                        let sealed = kotton_identity::provisioning::open_vault_under(&rt, "alice", TEST_PASSPHRASE).unwrap();
                        assert_eq!(sealed.identity_key, held.to_bytes(), "{run}: the sealed copy");
                        let kept = kotton_identity::retired_keys::open(rt.base_dir(), "alice", &held).unwrap();
                        assert!(kept.iter().any(|key| key.to_bytes() == held_before.to_bytes()), "{run}: the key it retired is kept");
                        assert_eq!(on_the_platform(&platform, "alice"), Vec::<String>::new(), "{run}: after the unlock");
                    }
                }
            }
            assert!(refused > 0 && rotated > 0, "{form}: {refused} refused, {rotated} rotated");
        }
    }

    /// **A locked person whose platform's store kept an identity key is refused a
    /// rotation.** Alice is locked, and the platform's store beneath custody holds a
    /// key under her identity key's label. The rotation is refused as locked, the
    /// key log and the sealed copy are as they were, and the rotation asked the
    /// platform's store nothing under that label.
    #[tokio::test]
    async fn a_locked_person_whose_platform_kept_an_identity_key_is_refused_a_rotation() {
        use kotton_sys::secret::{SecretsResult, SecretsStore};
        use std::sync::Mutex;

        /// A platform's store that records the label of every call.
        #[derive(Default)]
        struct Recording {
            inner: kotton_secret::MemorySecrets,
            asked: Mutex<Vec<String>>,
        }
        impl SecretsStore for Recording {
            fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
                self.asked.lock().unwrap().push(key.to_string());
                self.inner.get_secret(key)
            }
            fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
                self.asked.lock().unwrap().push(key.to_string());
                self.inner.set_secret(key, value)
            }
            fn delete_secret(&self, key: &str) -> SecretsResult<()> {
                self.asked.lock().unwrap().push(key.to_string());
                self.inner.delete_secret(key)
            }
        }

        let temp = TempDir::new().unwrap();
        let platform = std::sync::Arc::new(Recording::default());
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            platform.clone(),
        )
        .await
        .unwrap();
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("alice's phrase");
        let label = kdf_labels::identity_signing_key("alice");
        let held = held_signing_key(&rt, "alice");
        assert!(rt.custody().lock_identity("alice"));
        platform.inner.set_secret(&label, &hex::encode(held.to_bytes())).unwrap();
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();
        let vault = rt.base_dir().join("users").join("alice").join(kotton_identity::provisioning::VAULT_FILE);
        let vault_before = std::fs::read(&vault).unwrap();
        platform.asked.lock().unwrap().clear();

        let refused = rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some(TEST_PASSPHRASE)).await;

        let err = refused.expect_err("a locked person is refused a rotation");
        assert!(err.to_string().contains("locked"), "the refusal names the lock: {err}");
        assert!(!platform.asked.lock().unwrap().contains(&label), "the platform's store was asked under her identity key's label");
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "the key log");
        assert_eq!(std::fs::read(&vault).unwrap(), vault_before, "the sealed copy");
        assert_eq!(platform.inner.get_secret(&label).unwrap(), Some(hex::encode(held.to_bytes())), "the platform's key");
    }

    /// Alice with no sealed copy, locked, her three roots in the platform's store
    /// beneath custody, as a device holds a person who never set a credential here.
    async fn alice_with_no_sealed_copy(temp: &TempDir) -> (DeviceRuntime, std::sync::Arc<kotton_secret::MemorySecrets>, String) {
        let (rt, platform, phrase) = alice_with_a_sealed_copy(temp, false).await;
        let roots = held_roots(&rt, "alice");
        assert!(kotton_identity::provisioning::remove_sealed_copy(&rt, "alice").unwrap(), "her copy, the premise");
        assert!(rt.custody().lock_identity("alice"));
        for (label, value) in &roots {
            platform.set_secret(label, value).unwrap();
        }
        (rt, platform, phrase)
    }

    /// **A rotation of a person with no sealed copy is refused, and changes nothing**: the
    /// refusal names the ways back, the key log is as it was, and what the store beneath
    /// custody holds under her identity key's label is as it was.
    #[tokio::test]
    async fn a_rotation_of_a_person_with_no_sealed_copy_is_refused_and_changes_nothing() {
        let temp = TempDir::new().unwrap();
        let (rt, platform, phrase) = alice_with_no_sealed_copy(&temp).await;
        let label = kdf_labels::identity_signing_key("alice");
        let key_before = platform.get_secret(&label).unwrap();
        assert!(key_before.is_some(), "the premise: the store beneath holds a key");
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap();

        for credential in [None, Some(TEST_PASSPHRASE)] {
            let refused = rotate_identity_via_mnemonic(&rt, "alice", &phrase, credential).await;
            let said = refused.expect_err("a rotation with nowhere sealed to keep the key").to_string();
            for says in ["no sealed copy", "nothing changed", "kotton id recover alice", "kotton id join alice"] {
                assert!(said.contains(says), "{said}");
            }
        }
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap(), chain_before);
        assert_eq!(platform.get_secret(&label).unwrap(), key_before);
        assert!(!rt.base_dir().join("users").join("alice").join("identity").join("retired-keys.json").exists());
    }

    /// The vault follows the key: after a rotation, what the vault seals is the new
    /// key, so the unlock that follows a restart restores it rather than the key
    /// the rotation retired.
    #[tokio::test]
    async fn a_rotation_reseals_the_vault_around_the_new_key() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let sealed_before =
            kotton_identity::provisioning::open_vault_under(&rt, "alice", TEST_PASSPHRASE)
                .unwrap();

        let new_key_hex =
            rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some(TEST_PASSPHRASE))
                .await
                .unwrap()
                .new_key_hex;

        let sealed =
            kotton_identity::provisioning::open_vault_under(&rt, "alice", TEST_PASSPHRASE)
                .expect("the vault still opens under the passphrase the person already has");
        assert_eq!(
            hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&sealed.identity_key)
                    .verifying_key()
                    .to_bytes()
            ),
            new_key_hex,
            "the vault seals the rotated key"
        );
        assert_eq!(sealed.master_secret, sealed_before.master_secret, "the other roots are unchanged");
        assert_eq!(sealed.cek, sealed_before.cek);
    }

    /// A person with a vault is refused a rotation that cannot re-seal it — no
    /// credential, the wrong one, or a locked account — and every refusal comes
    /// before anything irreversible: the key, the key log and the vault are as
    /// they were.
    #[tokio::test]
    async fn a_rotation_that_cannot_reseal_the_vault_changes_nothing() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let label = kdf_labels::identity_signing_key("alice");
        let vault_path = rt.base_dir().join("users").join("alice").join("vault.json");
        let key_before = rt.secrets().get_secret(&label).unwrap();
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();
        let vault_before = std::fs::read(&vault_path).unwrap();
        let unchanged = |why: &str| {
            assert_eq!(rt.secrets().get_secret(&label).unwrap(), key_before, "{why}: the key");
            assert_eq!(
                kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(),
                chain_before,
                "{why}: no rotation event"
            );
            assert_eq!(std::fs::read(&vault_path).unwrap(), vault_before, "{why}: the vault");
        };

        let refused = rotate_identity_via_mnemonic(&rt, "alice", &phrase, None).await;
        assert!(refused.is_err(), "no credential: {refused:?}");
        unchanged("no credential");

        let refused =
            rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some("not the passphrase")).await;
        assert!(refused.is_err(), "the wrong credential: {refused:?}");
        unchanged("the wrong credential");

        // Locked, as a restart leaves a person: the roots are in no store at all.
        assert!(rt.custody().lock_identity("alice"), "alice's roots were in custody");
        let refused =
            rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some(TEST_PASSPHRASE)).await;
        let err = refused.expect_err("a locked person keeps no retired key");
        assert!(err.to_string().contains("locked"), "the refusal names the lock: {err}");
        assert_eq!(rt.secrets().get_secret(&label).unwrap(), None, "locked: nothing was written");
        assert_eq!(
            kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(),
            chain_before,
            "locked: no rotation event"
        );
        assert_eq!(std::fs::read(&vault_path).unwrap(), vault_before, "locked: the vault");
    }

    /// The identity key a fresh process restores for `user` from the vault under
    /// `credential` — a restart: memory custody is gone, and the unlock is what
    /// brings the roots back.
    async fn key_after_restart_and_unlock(base: &Path, user: &str, credential: &str) -> String {
        held_key(&restart_and_unlock(base, user, credential).await, user)
    }

    /// A fresh process over `base`, unlocked with `credential`.
    async fn restart_and_unlock(base: &Path, user: &str, credential: &str) -> DeviceRuntime {
        let fresh = DeviceRuntime::new_with_secrets(
            base.to_path_buf(),
            crate::config::RuntimeConfig::default(),
            std::sync::Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        kotton_identity::provisioning::unlock_with_pin(&fresh, user, credential)
            .await
            .expect("the unlock after a restart");
        fresh
    }

    /// The identity key custody holds for `user`.
    fn held_key(rt: &DeviceRuntime, user: &str) -> String {
        rt.secrets()
            .get_secret(&kdf_labels::identity_signing_key(user))
            .unwrap()
            .expect("custody holds the identity key")
    }

    /// A rotation whose vault cannot be sealed around the new key is refused
    /// **before** the key log is appended: the key, the key log and the vault are
    /// as they were, no temporary or staged sealed copy is left, and a restart
    /// and unlock restores the key the log still names.
    ///
    /// The write is made to fail by occupying the staged vault's path with a
    /// directory, so the rename onto it is refused after the sealed bytes were
    /// written to the temporary file.
    #[tokio::test]
    async fn a_rotation_whose_vault_write_fails_changes_nothing() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let label = kdf_labels::identity_signing_key("alice");
        let user_dir = rt.base_dir().join("users").join("alice");
        let vault_path = user_dir.join(kotton_identity::provisioning::VAULT_FILE);
        let staged = user_dir.join(kotton_identity::provisioning::STAGED_VAULT_FILE);
        let key_before = rt.secrets().get_secret(&label).unwrap();
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();
        let vault_before = std::fs::read(&vault_path).unwrap();

        std::fs::create_dir_all(staged.join("occupied")).unwrap();
        let refused =
            rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some(TEST_PASSPHRASE)).await;

        assert!(refused.is_err(), "a vault that cannot be written refuses the rotation");
        assert_eq!(rt.secrets().get_secret(&label).unwrap(), key_before, "the key");
        assert_eq!(
            kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(),
            chain_before,
            "no rotation event"
        );
        assert_eq!(std::fs::read(&vault_path).unwrap(), vault_before, "the vault");
        assert!(
            !staged.with_extension("json.tmp").exists(),
            "no temporary sealed copy is left behind"
        );
        std::fs::remove_dir_all(&staged).unwrap();
        assert_eq!(
            Some(key_after_restart_and_unlock(rt.base_dir(), "alice", TEST_PASSPHRASE).await),
            key_before,
            "a restart and unlock restores the key the key log still names"
        );
    }

    /// The crash window: the rotated vault was staged and the key log appended,
    /// and the process died before the rename. The next unlock finishes it — it
    /// restores the key the log installs, not the one it retired, the vault now
    /// seals that key, and the staged copy is gone.
    #[tokio::test]
    async fn a_rotation_that_dies_before_its_vault_rename_is_finished_by_the_next_unlock() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let user_dir = rt.base_dir().join("users").join("alice");
        let staged = user_dir.join(kotton_identity::provisioning::STAGED_VAULT_FILE);

        // `rotate_identity_via_mnemonic`'s steps up to the rename, and no further.
        let new_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        kotton_identity::provisioning::stage_rotated_vault(
            &rt,
            "alice",
            TEST_PASSPHRASE,
            &new_sk.to_bytes(),
        )
        .unwrap();
        rotate_identity_to_key(
            rt.base_dir(),
            rt.secrets(),
            "alice",
            &phrase,
            &new_sk,
            Some(&held_signing_key(&rt, "alice")),
            NewKeyGoes::MemoryWhereHeld(&rt),
        )
        .await
        .unwrap();
        assert!(staged.exists(), "the crash left the staged vault");

        assert_eq!(
            key_after_restart_and_unlock(rt.base_dir(), "alice", TEST_PASSPHRASE).await,
            hex::encode(new_sk.to_bytes()),
            "the unlock restores the key the key log installs"
        );
        let sealed =
            kotton_identity::provisioning::open_vault_under(&rt, "alice", TEST_PASSPHRASE).unwrap();
        assert_eq!(sealed.identity_key, new_sk.to_bytes(), "the vault seals the rotated key");
        assert!(!staged.exists(), "the staged vault became the vault");
    }

    /// A staged vault that will not open while the key log has moved past the live
    /// vault is **kept**, not dropped: it may be the only sealed copy of the key
    /// the log installs. The unlock after the crash cannot restore that key while
    /// the file will not open, and a later unlock, once it opens again, does. A
    /// rotation meanwhile is refused with nothing changed rather than staging
    /// over it.
    #[tokio::test]
    async fn a_staged_vault_that_will_not_open_after_a_landed_rotation_is_kept() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let staged = rt
            .base_dir()
            .join("users")
            .join("alice")
            .join(kotton_identity::provisioning::STAGED_VAULT_FILE);
        let new_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        kotton_identity::provisioning::stage_rotated_vault(
            &rt,
            "alice",
            TEST_PASSPHRASE,
            &new_sk.to_bytes(),
        )
        .unwrap();
        rotate_identity_to_key(
            rt.base_dir(),
            rt.secrets(),
            "alice",
            &phrase,
            &new_sk,
            Some(&held_signing_key(&rt, "alice")),
            NewKeyGoes::MemoryWhereHeld(&rt),
        )
        .await
        .unwrap();
        let sealed = std::fs::read(&staged).unwrap();
        std::fs::write(&staged, b"not yet readable").unwrap();

        key_after_restart_and_unlock(rt.base_dir(), "alice", TEST_PASSPHRASE).await;
        assert!(staged.exists(), "an unopenable staged vault the log may need is kept");

        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();
        let refused =
            rotate_identity_via_mnemonic(&rt, "alice", &phrase, Some(TEST_PASSPHRASE)).await;
        assert!(refused.is_err(), "a rotation does not stage over it: {refused:?}");
        assert_eq!(std::fs::read(&staged).unwrap(), b"not yet readable", "untouched");
        assert_eq!(
            kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(),
            chain_before,
            "no rotation event"
        );

        std::fs::write(&staged, &sealed).unwrap();
        assert_eq!(
            key_after_restart_and_unlock(rt.base_dir(), "alice", TEST_PASSPHRASE).await,
            hex::encode(new_sk.to_bytes()),
            "once it opens, the unlock restores the key the log installs"
        );
        assert!(!staged.exists());
    }

    /// The state the keep leaves behind: the log installs the rotated key, custody
    /// holds the one the live vault restored, and the staged vault opens again. A
    /// rotation from there finishes the vault and is **refused**: rotating would
    /// retire the key custody holds rather than the one the log installs, and
    /// leave that one held nowhere. The next unlock brings it into custody, and a
    /// rotation after that retires it.
    #[tokio::test]
    async fn a_rotation_that_finds_a_staged_vault_to_promote_is_refused_until_the_unlock() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        let old_key = held_key(&rt, "alice");
        let staged = rt
            .base_dir()
            .join("users")
            .join("alice")
            .join(kotton_identity::provisioning::STAGED_VAULT_FILE);
        let installed = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        kotton_identity::provisioning::stage_rotated_vault(
            &rt,
            "alice",
            TEST_PASSPHRASE,
            &installed.to_bytes(),
        )
        .unwrap();
        rotate_identity_to_key(
            rt.base_dir(),
            rt.secrets(),
            "alice",
            &phrase,
            &installed,
            Some(&held_signing_key(&rt, "alice")),
            NewKeyGoes::MemoryWhereHeld(&rt),
        )
        .await
        .unwrap();
        let sealed = std::fs::read(&staged).unwrap();
        std::fs::write(&staged, b"not yet readable").unwrap();
        let restarted = restart_and_unlock(rt.base_dir(), "alice", TEST_PASSPHRASE).await;
        assert_eq!(held_key(&restarted, "alice"), old_key, "the keep path restores the live vault");
        std::fs::write(&staged, &sealed).unwrap();
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();

        let refused =
            rotate_identity_via_mnemonic(&restarted, "alice", &phrase, Some(TEST_PASSPHRASE)).await;
        assert!(refused.is_err(), "a rotation from the wrong key is refused: {refused:?}");
        assert_eq!(
            kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(),
            chain_before,
            "no rotation event"
        );
        assert!(!staged.exists(), "the staged vault was finished");
        assert_eq!(
            kotton_identity::provisioning::open_vault_under(&restarted, "alice", TEST_PASSPHRASE)
                .unwrap()
                .identity_key,
            installed.to_bytes(),
            "the vault seals the key the log installs"
        );

        kotton_identity::provisioning::unlock_with_pin(&restarted, "alice", TEST_PASSPHRASE)
            .await
            .unwrap();
        assert_eq!(held_key(&restarted, "alice"), hex::encode(installed.to_bytes()));
        let next =
            rotate_identity_via_mnemonic(&restarted, "alice", &phrase, Some(TEST_PASSPHRASE))
                .await
                .expect("the rotation after the unlock");
        let current = ed25519_dalek::SigningKey::from_bytes(
            &<[u8; 32]>::try_from(hex::decode(held_key(&restarted, "alice")).unwrap()).unwrap(),
        );
        assert_eq!(hex::encode(current.verifying_key().to_bytes()), next.new_key_hex);
        let kept = kotton_identity::retired_keys::open(rt.base_dir(), "alice", &current).unwrap();
        assert!(
            kept.iter().any(|k| k.to_bytes() == installed.to_bytes()),
            "the key the log installed is the one retired and kept"
        );
    }

    /// The other side of the crash window: the vault was staged and the process
    /// died before the append. Nothing installed the staged key, so the unlock
    /// restores the key the log names and removes the staged copy.
    #[tokio::test]
    async fn a_staged_vault_the_key_log_never_installed_is_dropped_by_the_next_unlock() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let label = kdf_labels::identity_signing_key("alice");
        let key_before = rt.secrets().get_secret(&label).unwrap();
        let vault_path = rt.base_dir().join("users").join("alice").join("vault.json");
        let vault_before = std::fs::read(&vault_path).unwrap();
        let staged = rt
            .base_dir()
            .join("users")
            .join("alice")
            .join(kotton_identity::provisioning::STAGED_VAULT_FILE);

        kotton_identity::provisioning::stage_rotated_vault(
            &rt,
            "alice",
            TEST_PASSPHRASE,
            &[9u8; 32],
        )
        .unwrap();

        assert_eq!(
            Some(key_after_restart_and_unlock(rt.base_dir(), "alice", TEST_PASSPHRASE).await),
            key_before,
            "the unlock restores the key the key log names"
        );
        assert_eq!(std::fs::read(&vault_path).unwrap(), vault_before, "the vault is untouched");
        assert!(!staged.exists(), "a staged vault nothing installed is removed");
    }

    /// An enrolled node — holding only the delivered `operational_cek`, no
    /// `seed32` — reads data the issuer wrote under `derive_cek(seed32)`.
    #[tokio::test]
    async fn enrolled_node_decrypts_issuer_data_via_resolved_cek() {
        use kotton_sys::store::ObjectStorage;
        use kotton_fs::OsFilesystem;
        use kotton_store::{EncryptedObjectStorage, LocalObjectStorage};
        use kotton_secret::MemorySecrets;
        use std::path::Path;

        let dir = TempDir::new().unwrap();
        let issuer_seed = [7u8; 32];
        let issuer_cek = derive_cek(&issuer_seed);
        let key = Path::new("hello.bin");
        let plaintext = b"sovereign data";

        // Issuer writes an encrypted object under its seed-derived CEK.
        {
            let store = EncryptedObjectStorage::new(
                LocalObjectStorage::new(dir.path().to_path_buf(), OsFilesystem),
                issuer_cek,
            );
            store.put(key, plaintext).await.unwrap();
        }

        // Enrolled node: only operational_cek in the keychain (no seed32), set to
        // the CEK the enrollment ceremony delivered.
        let secrets = MemorySecrets::new();
        secrets
            .set_secret(&kdf_labels::operational_cek("alice"), &hex::encode(issuer_cek))
            .unwrap();
        assert!(secrets
            .get_secret(&kdf_labels::seed32_keychain_key("alice"))
            .unwrap()
            .is_none());

        let resolved =
            resolve_operational_cek(&secrets, "alice").unwrap().expect("CEK resolves from operational_cek");

        // Reading with the resolved CEK yields the issuer's plaintext.
        let store = EncryptedObjectStorage::new(
            LocalObjectStorage::new(dir.path().to_path_buf(), OsFilesystem),
            resolved,
        );
        let got = store.get(key).await.unwrap();
        assert_eq!(got.as_ref(), plaintext);

        // Sanity: encryption is real — a wrong CEK cannot read the object.
        let wrong = EncryptedObjectStorage::new(
            LocalObjectStorage::new(dir.path().to_path_buf(), OsFilesystem),
            [0u8; 32],
        );
        assert!(
            wrong.get(key).await.is_err(),
            "a wrong CEK must not decrypt the issuer's object"
        );
    }

    /// Setting a PIN must make `pin_set` report `true`.
    ///
    /// Regression: `set_user_pin` writes `vault.json`, but the two reporters
    /// probed `wrapped_seed.json` — the older name — so `pin_set` was
    /// `false` for every user who had a PIN. Nothing caught it because writer and
    /// readers named the file independently; they now share [`VAULT_FILE`].
    #[tokio::test]
    async fn setting_a_pin_is_visible_to_recovery_status() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        // Sealing is `create_user`'s, so a fresh user has a PIN vault by
        // construction: there is no window in which an identity exists
        // unsealed.
        assert!(
            rt.get_recovery_status("alice").unwrap().pin_set,
            "creation seals the vault, so a fresh user reports pin_set"
        );

        // Changing it keeps it reported — the regression this test exists for is
        // that the writer and the two readers named the vault file
        // independently, so a re-seal is the case that would catch it again.
        rt.set_user_pin("alice", "correct horse battery staple")
            .await
            .unwrap();

        assert!(
            rt.get_recovery_status("alice").unwrap().pin_set,
            "pin_set must report true once a PIN vault exists"
        );
        assert!(
            rt.get_key_health("alice")
                .unwrap()
                .recovery_layers
                .iter()
                .any(|l| l.layer == "pin_wrap" && l.active),
            "key health must agree with recovery status about the PIN layer"
        );
    }

    /// After create, the CEK is the random `operational_cek` and **no `seed32` is
    /// persisted**. A reload rebuilds the runtime against that resolved
    /// CEK and still decrypts existing data.
    #[tokio::test]
    async fn reload_user_runtime_picks_up_operational_cek() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let (_, urt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        // Invariant: seed32 is never persisted; a random operational CEK is stored.
        assert!(
            rt.secrets()
                .get_secret(&kdf_labels::seed32_keychain_key("alice"))
                .unwrap()
                .is_none(),
            "seed32 must never be persisted (RFC-0039)"
        );
        assert!(
            rt.secrets()
                .get_secret(&kdf_labels::operational_cek("alice"))
                .unwrap()
                .is_some(),
            "a random operational CEK is stored at create"
        );

        // Write a file under the operational CEK.
        urt.write_file("/note.txt", b"hello").await.unwrap();

        // Reload — CEK resolves via operational_cek — and still reads the file.
        // The refreshed handle is what `reload` returns, so read through it
        // directly — the registry still holds the stale one until a caller swaps
        // it in, and reading that would test the opposite of this test's point.
        let urt2 = rt.reload_user_runtime("alice").await.unwrap();
        let got = urt2.read_file("/note.txt").await.unwrap();
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn test_create_user() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (result, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        assert_eq!(result.user_id, "alice");
        assert!(result.did.starts_with("did:kel:")); // new identities are did:kel
        assert!(!result.device_fingerprint.is_empty());

        let user_dir = temp.path().join("users").join("alice");
        assert!(user_dir.exists());
        assert!(user_dir.join("keys").exists());
        assert!(user_dir.join("data").exists());

        let system_dir = temp.path().join("system");
        let registry = storage::load_users(&system_dir).unwrap();
        assert_eq!(registry.users.len(), 1);
        assert_eq!(registry.users[0].user_id, "alice");

        let routing = storage::load_device_routing(&system_dir).unwrap();
        assert_eq!(routing.routes.len(), 1);
        assert_eq!(
            routing.routes.get(&result.device_fingerprint),
            Some(&"alice".to_string())
        );
    }

    #[tokio::test]
    async fn test_create_duplicate_user() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        // `.map(|_| ())` for the same reason as above: the Ok half carries an
        // `Arc<UserStore>`, which has no `Debug` by design.
        let result = create_user(&rt, "alice", TEST_PASSPHRASE).await.map(|_| ());

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("already exists"));
    }

    #[tokio::test]
    async fn provision_joined_user_is_idempotent_but_rejects_a_name_collision() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        let did_a = "did:kel:identity_a";
        let did_b = "did:kel:identity_b";

        // First provision under identity A succeeds; re-provisioning the SAME
        // identity under the SAME name is idempotent (a re-join).
        rt.provision_joined_user("laptop", did_a).unwrap();
        rt.provision_joined_user("laptop", did_a).unwrap();

        // The same local name mapping to a DIFFERENT identity is rejected — not
        // silently skipped — so one identity's keys are never installed under
        // another identity's name.
        let err = rt.provision_joined_user("laptop", did_b).map(|_| ()).unwrap_err();
        assert!(
            err.to_string().contains("different identity"),
            "expected a name-collision error, got: {err}"
        );
        // It names the local name and no identifier of either identity.
        let said = err.to_string();
        assert!(said.contains("laptop"), "names the local name: {said}");
        assert!(
            !said.contains(did_a) && !said.contains(did_b) && !said.contains("did:"),
            "carries no identifier: {said}"
        );

        // The registry still holds exactly one 'laptop', bound to identity A.
        let registry = storage::load_users(&temp.path().join("system")).unwrap();
        let laptops: Vec<_> = registry
            .users
            .iter()
            .filter(|u| u.user_id == "laptop")
            .collect();
        assert_eq!(laptops.len(), 1, "no duplicate registry entry");
        assert_eq!(laptops[0].did, did_a, "still bound to the first identity");
    }

    #[tokio::test]
    async fn test_logout_user() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        logout_user(&rt, "alice").await.unwrap();

        let user_dir = temp.path().join("users").join("alice");
        assert!(!user_dir.exists());

        let system_dir = temp.path().join("system");
        let registry = storage::load_users(&system_dir).unwrap();
        assert_eq!(registry.users.len(), 0);

        let routing = storage::load_device_routing(&system_dir).unwrap();
        assert_eq!(routing.routes.len(), 0);
    }

    /// **A person's removal takes their lock policy with it.** The policy is kept under the
    /// device's directory, apart from the person's; after the removal nothing of it stands
    /// for whoever next holds the name.
    #[tokio::test]
    async fn a_removal_leaves_no_lock_policy_of_the_name() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let kept = temp.path().join("device").join("users").join("alice");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join("auth.json"), br#"{"mode":"none","auto_lock_minutes":15}"#).unwrap();

        logout_user(&rt, "alice").await.unwrap();

        assert!(!kept.exists(), "the lock policy of a removed person stands");
        assert_eq!(
            format!("{:?}", kotton_session::lock_policy::load(temp.path(), "alice").unwrap()),
            format!("{:?}", kotton_session::lock_policy::LockPolicy::default()),
            "the name's lock policy is not the one a name never held has"
        );
    }

    /// Removing a user leaves NO trace in the keychain — every per-user label is
    /// purged, not just the four the old code handled.
    #[tokio::test]
    async fn logout_user_purges_every_per_user_secret() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        // Seed the labels enrollment/join/pin would set beyond what create_user does.
        let labels = [
            kdf_labels::seed32_keychain_key("alice"),
            kdf_labels::identity_signing_key("alice"),
            kdf_labels::master_secret_keychain_key("alice"),
            kdf_labels::operational_cek("alice"),
            kdf_labels::operational_cek_epoch("alice"),
            kdf_labels::user_records_db("alice"),
        ];
        let labels: Vec<String> = labels.into_iter().chain(kdf_labels::written_by_an_earlier_build("alice")).collect();
        for l in &labels {
            rt.secrets().set_secret(l, "sensitive").unwrap();
        }

        logout_user(&rt, "alice").await.unwrap();

        for l in &labels {
            assert_eq!(
                rt.secrets().get_secret(l).unwrap(),
                None,
                "secret '{l}' survived user removal"
            );
        }
    }

    #[tokio::test]
    async fn test_logout_nonexistent_user() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let result = logout_user(&rt, "alice").await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }

    #[tokio::test]
    async fn test_invalid_user_id() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        assert!(create_user(&rt, "", TEST_PASSPHRASE).await.is_err());
        assert!(create_user(&rt, "alice/bob", TEST_PASSPHRASE).await.is_err());
    }

    #[tokio::test]
    async fn test_userruntime_spawned_on_create() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (_, user_runtime) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        assert_eq!(user_runtime.user_id(), "alice");
        assert!(user_runtime.did().starts_with("did:kel:")); // a new identity is did:kel
        // Read back from disk rather than from a field: the device list is
        // `peer`'s and persisted separately now, so this asserts the write
        // happened rather than that a struct was populated.
        let devices =
            kotton_peer::devices::DeviceList::load(user_runtime.base_dir()).unwrap();
        assert_eq!(devices.len(), 1);
    }

    #[tokio::test]
    async fn test_userruntime_removed_on_logout() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (_, alice_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();

        // The daemon's logout is two acts, in this order: stop being resident,
        // then do the disk work (`dispatch` evicts before calling this, because
        // background services enumerate loaded users). `logout_user` cannot
        // reach the daemon's bookkeeping any more, so the caller evicts — this
        // test performs the same sequence, and here evicting is dropping the
        // last handle.
        drop(alice_rt);
        logout_user(&rt, "alice").await.unwrap();

        // The load-bearing assertion is the *on-disk* removal, which is the half
        // this function still owns. Asserting the eviction alone would only be
        // asserting the line above it.
        let on_disk = storage::load_users(&temp.path().join("system")).unwrap();
        assert!(
            !on_disk.users.iter().any(|u| u.user_id == "alice"),
            "logout must remove the user from the on-disk registry"
        );
    }

    #[tokio::test]
    async fn test_users_loaded_on_startup() {
        let temp = TempDir::new().unwrap();

        // First process: create two users on this device.
        {
            let rt = make_runtime(&temp).await;
            create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
            create_user(&rt, "bob", TEST_PASSPHRASE).await.unwrap();
        }

        // Second process: a **fresh** map, because residency does not survive a
        // process — that is the whole claim being tested. Carrying one across
        // both blocks would have asserted the opposite while still passing,
        // which is how this test failed when the field moved. A plain map, not
        // the daemon's type: what is under test is what `load_users` returns.
        let mut resident: std::collections::HashMap<String, std::sync::Arc<UserStore>> =
            std::collections::HashMap::new();
        let rt = make_runtime(&temp).await;
        assert!(
            !resident.contains_key("alice"),
            "nothing is resident before loading"
        );
        for (user_id, user_rt) in rt.load_users().await.unwrap() {
            resident.insert(user_id, user_rt);
        }
        assert!(resident.contains_key("alice"));
        assert!(resident.contains_key("bob"));

        let alice = resident.get("alice").unwrap();
        let devices = kotton_peer::devices::DeviceList::load(alice.base_dir()).unwrap();
        assert_eq!(devices.len(), 1);
    }

    #[tokio::test]
    async fn test_device_routing() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (result, _user_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let fp = result.device_fingerprint;

        assert_eq!(rt.route_device(&fp).as_deref(), Some("alice"));

        assert!(rt.route_device("unknown_fingerprint").is_none());
    }

    /// Ignored because it **fails**, and written down rather than adjusted so that
    /// "can a wiped device recover" has a mechanical answer: remove the `ignore`
    /// and it must go green.
    ///
    /// It logs out — which does `remove_dir_all` on the user directory, taking the
    /// KEL with it — and then logs in with the phrase. That worked while the AID
    /// was reconstructible from the mnemonic. It cannot now: verification needs a
    /// chain to check the phrase against, and this device no longer has one.
    /// Keeping the chain around to make it pass would test a path the product does
    /// not take: fetching a chain for a wiped device is not built.
    #[ignore = "needs the chain-fetch path: a wiped device has nothing to verify the phrase against"]
    #[tokio::test]
    async fn test_login_with_recovery_key() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (creation, alice_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        // Recovery is set up after creation now, so a login-by-phrase test has to
        // set one up before there is a phrase to log in with.
        let recovery_key = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");

        logout_user(&rt, "alice").await.unwrap();
        // Eviction is the caller's now — `logout_user` closes the record store
        // but cannot reach the daemon's bookkeeping. The
        // daemon does both, in this order, in `dispatch`; so does this test.
        // With no map to remove from, evicting is dropping the last handle.
        drop(alice_rt);

        // Simulate data sync from another device: minimal on-disk state
        let user_dir = temp.path().join("users").join("alice");
        std::fs::create_dir_all(user_dir.join("keys")).unwrap();
        std::fs::create_dir_all(user_dir.join("data")).unwrap();

        let config_content = format!(
            "user_id = \"alice\"\ndid = \"{}\"\n\n[remotes.local.backend]\ntype = \"local\"\npath = \"{}\"\n",
            creation.did,
            user_dir.join("data").to_string_lossy().replace('\\', "\\\\")
        );
        std::fs::write(user_dir.join("config.toml"), config_content).unwrap();
        std::fs::write(user_dir.join("devices.json"), r#"{"devices":[]}"#).unwrap();

        // Re-register the user in the system registry
        let system_dir = temp.path().join("system");
        let mut registry = storage::load_users(&system_dir).unwrap();
        registry.users.push(UserRecord {
            user_id: "alice".to_string(),
            did: creation.did.clone(),
            did_method: "kel".to_string(),
            aliases: vec![],
            created_at: SystemTime::now(),
            last_active: SystemTime::now(),
            versions: ComponentVersions::default(),
        });
        storage::save_users(&system_dir, &registry).unwrap();

        let (uid, new_fp, user_runtime) = login_with_recovery_key(
            &rt,
            &recovery_key,
            None,
            Some("New Laptop".into()),
            // Nothing is resident: the eviction above dropped the only handle.
            // The daemon arrives at this call with the same `None`.
            None,
        )
        .await
        .unwrap();

        assert_eq!(uid, "alice");
        assert!(!new_fp.is_empty());
        // Both create and login use the stable device fingerprint -- they must match.
        assert_eq!(new_fp, creation.device_fingerprint);

        // Asserts on the runtime login *returned* — which is the one the daemon
        // will make resident. The registry is deliberately not consulted here:
        // `logout_user` above evicted alice, so a lookup would be asking whether
        // login re-registered her, and it no longer does that by design.
        assert_eq!(user_runtime.user_id(), "alice");
        assert_eq!(user_runtime.did(), creation.did);
        let devices =
            kotton_peer::devices::DeviceList::load(user_runtime.base_dir()).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_name, "New Laptop");

        assert_eq!(rt.route_device(&new_fp).as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn test_login_with_invalid_recovery_key() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let result = login_with_recovery_key(&rt, "invalid mnemonic phrase", None, None, None).await;
        assert!(result.is_err());
        let msg = result.map(|_| ()).unwrap_err().to_string();
        // Wording moved with the identity change — a phrase is no longer turned into
        // an AID, so "failed to derive" is not what happens. It is still rejected
        // before anything is looked up, which is the property.
        assert!(
            msg.to_lowercase().contains("mnemonic") || msg.to_lowercase().contains("phrase"),
            "an invalid phrase should be rejected as such, got: {msg}"
        );
    }

    #[tokio::test]
    async fn test_login_with_unknown_recovery_key() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let mnemonic = Bip39MnemonicProvider.generate().unwrap();
        let result = login_with_recovery_key(&rt, &mnemonic, None, None, None).await;
        assert!(result.is_err());
        // A well-formed phrase that is nobody's authority. It used to fail as "no
        // user found" after reconstructing an AID; it now fails because no local
        // chain commits this phrase's reserve key — same refusal, checked rather
        // than derived.
        let msg = result.map(|_| ()).unwrap_err().to_string();
        assert!(
            msg.contains("recovery phrase as an authority") || msg.contains("key history"),
            "an unknown phrase should be refused, got: {msg}"
        );
    }

    /// The right phrase, with no name, re-opens a resident user: the log that
    /// commits it is found among the local ones.
    #[tokio::test]
    async fn test_reauth_with_correct_mnemonic_succeeds() {
        // After a session lock the UserStore stays loaded but the session token
        // is removed.  Re-authenticating with the correct mnemonic must succeed
        // so the UI can issue a fresh session token.
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;

        let (_result, alice_rt) = create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice")
            .await
            .expect("adding a recovery phrase");
        // Still resident — "the UserStore stays loaded" is the premise here.
        let login_result =
            login_with_recovery_key(&rt, &phrase, None, None, Some(alice_rt)).await;
        assert!(
            login_result.is_ok(),
            "re-auth with correct mnemonic should succeed: {:?}",
            login_result.err()
        );
    }

    /// A key log and its sealed copies as the build of commit 171dc8b wrote them, with the
    /// words it made: `tests/fixtures/key_log_171dc8b/`.
    fn written_by_171dc8b(json: &str) -> (Vec<String>, Vec<kotton_wire::kel::KelEvent>, String) {
        let mut v: serde_json::Value = serde_json::from_str(json).unwrap();
        (
            serde_json::from_value(v["words"].take()).unwrap(),
            serde_json::from_value(v["log"].take()).unwrap(),
            v["copies"].to_string(),
        )
    }

    /// **A log an earlier build wrote recovers with either set of its words.** Two logs that
    /// build wrote: one of two sets of words added in turn, and one of a set added after a
    /// recovery by the first. Each set alone rotates the log onto a new key, the log replays to
    /// that key, and the copy kept for that set opens; words that are nobody's are refused and
    /// leave the log as it was.
    #[tokio::test]
    async fn a_log_an_earlier_build_wrote_recovers_with_either_set() {
        let mut refused = Vec::new();
        for (case, json) in [
            ("two sets of words", include_str!("../../tests/fixtures/key_log_171dc8b/two_sets_of_words.json")),
            ("words added after a recovery", include_str!("../../tests/fixtures/key_log_171dc8b/words_after_a_recovery.json")),
        ] {
            let (words, log, copies) = written_by_171dc8b(json);
            assert_eq!(words.len(), 2, "{case}: the premise");
            for (n, phrase) in words.iter().enumerate() {
                let temp = TempDir::new().unwrap();
                let secrets = kotton_secret::MemorySecrets::new();
                kel_store::save_chain(temp.path(), "alice", &log).unwrap();
                kotton_identity::provisioning::write_recovery_bundle_raw(temp.path(), "alice", &copies).unwrap();
                let new_sk = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
                let onto = |words: String| {
                    let (base, secrets, new_sk) = (temp.path(), &secrets, &new_sk);
                    async move {
                        rotate_identity_to_key(base, secrets, "alice", &words, new_sk, None, NewKeyGoes::WithTheRoots).await.map(|_| ())
                    }
                };

                let stranger = Bip39MnemonicProvider.generate().unwrap();
                assert!(onto(stranger).await.is_err(), "{case}: words that are nobody's rotated the log");
                assert!(kel_store::load_chain(temp.path(), "alice").unwrap() == log, "{case}: a refusal changed the log");

                if let Err(e) = onto(phrase.clone()).await {
                    refused.push(format!("{case}, set {}: {e:#}", n + 1));
                    continue;
                }
                let speaks = kel_store::resolve_current_key_for(temp.path(), "alice", false).unwrap().unwrap();
                assert_eq!(*speaks.as_bytes(), new_sk.verifying_key().to_bytes(), "{case}, set {}", n + 1);
                let seed = try_mnemonic_to_seed32(phrase).unwrap();
                let roots = kotton_identity::provisioning::read_recovery_bundle(temp.path(), "alice", &seed).unwrap();
                assert!(roots.is_some(), "{case}, set {}: no copy opens under these words", n + 1);
            }
        }
        assert!(refused.is_empty(), "sets that do not recover:\n{}", refused.join("\n"));
    }

    /// **Words that would not recover the log are not added, and nothing is changed.** The
    /// proof is handed the log as it will stand, with the words' event on its end, and the
    /// words' own seed; where it refuses, the call refuses and says so, and the key log and the
    /// sealed copies are the bytes they were. The proof itself refuses words the log does not
    /// commit, and takes those it does.
    #[tokio::test]
    async fn words_that_would_not_recover_the_log_are_not_added_and_nothing_is_changed() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let first = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("the first words");
        let files = [
            rt.base_dir().join("users/alice/identity/kel.json"),
            kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice"),
        ];
        let read = || files.clone().map(|p| std::fs::read(p).unwrap());
        let (before, log) = (read(), kel_store::load_chain(rt.base_dir(), "alice").unwrap());

        let refused = add_recovery_phrase_proved_by(rt.base_dir(), rt.secrets(), "alice", |stands, seed| {
            assert_eq!(stands.len(), log.len() + 1, "the proof is not asked of the log as it will stand");
            assert!(phrase_holds_authority(stands, seed), "the proof is asked of other words");
            Err(anyhow!("no recovery"))
        });
        let why = refused.expect_err("words that would not recover were added").to_string();
        assert!(why.contains("no recovery") && why.contains("nothing was changed"), "{why}");
        assert!(read() == before, "a refusal changed the key log or the copies");

        let seed = |words: &str| try_mnemonic_to_seed32(words).unwrap();
        would_recover(&log, &seed(&first)).expect("words the log commits recover it");
        let stranger = Bip39MnemonicProvider.generate().unwrap();
        assert!(would_recover(&log, &seed(&stranger)).is_err(), "words the log does not commit recover it");
    }

    /// **A rotation says how many other sets of words it retired**, and those rotate nothing
    /// after it.
    #[tokio::test]
    async fn a_rotation_counts_the_words_it_retired() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let mut words = Vec::new();
        for _ in 0..3 {
            words.push(add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("words"));
        }
        let rotate = |phrase: String| {
            let rt = &rt;
            async move { rotate_identity_via_mnemonic(rt, "alice", &phrase, Some(TEST_PASSPHRASE)).await }
        };
        assert_eq!(rotate(words[1].clone()).await.expect("the second set rotates").words_retired, 2);
        for retired in [&words[0], &words[2]] {
            assert!(rotate(retired.clone()).await.is_err(), "a retired set rotates the identity");
        }
        assert_eq!(rotate(words[1].clone()).await.expect("the second set again").words_retired, 0);
    }

    /// **After a rotation the recovery copies open under the words used and the words the log
    /// committed before them, and under none it committed after**, and words added then have
    /// one beside them. A rotation that is refused leaves the file the bytes it was.
    #[tokio::test]
    async fn after_a_rotation_the_recovery_copies_open_under_the_words_the_log_answers() {
        let temp = TempDir::new().unwrap();
        let rt = make_runtime(&temp).await;
        create_user(&rt, "alice", TEST_PASSPHRASE).await.unwrap();
        let mut words = Vec::new();
        for _ in 0..3 {
            words.push(add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("words"));
        }
        let opens = |phrase: &String| {
            let seed = try_mnemonic_to_seed32(phrase).unwrap();
            kotton_identity::provisioning::read_recovery_bundle(rt.base_dir(), "alice", &seed).unwrap().is_some()
        };
        let before = stored(rt.base_dir());
        assert!(rotate_identity_via_mnemonic(&rt, "alice", &words[1], Some("not-her-passphrase")).await.is_err());
        assert!(stored(rt.base_dir()) == before, "a refused rotation changed the log or the copy");

        rotate_identity_via_mnemonic(&rt, "alice", &words[1], Some(TEST_PASSPHRASE)).await.expect("the second set rotates");
        assert_eq!([opens(&words[0]), opens(&words[1]), opens(&words[2])], [true, true, false]);
        words.push(add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.expect("words after it"));
        assert_eq!([0, 1, 2, 3].map(|n| opens(&words[n])), [true, true, false, true]);
    }
}
