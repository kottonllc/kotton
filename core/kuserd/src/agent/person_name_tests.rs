// SPDX-License-Identifier: AGPL-3.0-or-later
//! A door that takes a person's lock takes it only for a name
//! `validate_user_id` accepts.
//!
//! A person's lock is found by their name, and their files by a path built
//! from it, so one person has one name and one lock only where every such door
//! refuses a name the rule refuses, before it takes a lock or reads a file.
//! The case asks each door with a name that differs from a registered
//! person's only in case.

use super::*;
use kotton_app::daemon::apps::OccupantHost as _;
use kotton_sys::secret::{SecretsResult, SecretsStore};
use kotton_wire::ipc::SecretText;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";
const NEW_PASSPHRASE: &str = "lantern-quarry-meadow-socket-ribbon";
const REGISTERED: &str = "alice";
const SPELLED: &str = "Alice";

/// A platform store that records every label asked of it.
#[derive(Default)]
struct Recording {
    inner: kotton_secret::MemorySecrets,
    asked: Mutex<Vec<String>>,
}

impl Recording {
    fn asked_under(&self, spelling: &str) -> Vec<String> {
        self.asked.lock().unwrap().iter().filter(|label| label.contains(spelling)).cloned().collect()
    }
}

impl SecretsStore for Recording {
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        self.asked.lock().unwrap().push(key.to_owned());
        self.inner.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        self.asked.lock().unwrap().push(key.to_owned());
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        self.asked.lock().unwrap().push(key.to_owned());
        self.inner.delete_secret(key)
    }
}

/// Alice created over `platform`, the process gone, a daemon booted over the
/// same store, and alice unlocked on a connection of her own. Returns the
/// daemon and that connection.
async fn alice_open(
    base: &Path,
    platform: Arc<Recording>,
) -> (super::super::DeviceDaemon, Arc<Mutex<Option<ConnSessionData>>>) {
    let runtime = DeviceRuntime::new_with_secrets(
        base.to_path_buf(),
        kotton_device::config::RuntimeConfig::default(),
        platform.clone(),
    )
    .await
    .unwrap();
    runtime.create_user(REGISTERED, PASSPHRASE).await.unwrap();
    drop(runtime);
    #[cfg(unix)]
    let endpoint = kotton_sys::ipc::IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = kotton_sys::ipc::IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    let daemon = super::super::DeviceDaemon::new_with_base_secrets_and_relay(
        base.to_path_buf(),
        endpoint,
        platform,
        kotton_device::config::db::RelayChoice::None,
    )
    .await
    .expect("the daemon boots");
    let alices = Arc::new(Mutex::new(None));
    let resp = handle_request(
        &daemon.agent_context(),
        UserRequest::UnlockWithPin {
            user_id: REGISTERED.into(),
            pin: SecretText::new(PASSPHRASE),
            repair: false,
        },
        Caller::anonymous(),
        alices.clone(),
    )
    .await
    .unwrap();
    assert!(matches!(resp, UserResponse::UnlockOk { .. }), "alice unlocks: {resp:?}");
    (daemon, alices)
}

/// The daemon's base, which holds its door. On Unix a directory under `/tmp`
/// the case owns, so the socket's path fits whatever the system's temporary
/// directory is; on Windows the door is a named pipe, and no socket joins the
/// base.
fn a_base() -> tempfile::TempDir {
    #[cfg(unix)]
    let base = tempfile::tempdir_in("/tmp");
    #[cfg(windows)]
    let base = tempfile::TempDir::new();
    base.expect("the case's base is made")
}

/// Every request whose door takes a person's lock, naming `user_id`.
fn doors(user_id: &str) -> Vec<UserRequest> {
    let vault_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
    let vault_line =
        kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9", vault_key)
            .unwrap()
            .to_text();
    vec![
        UserRequest::UnlockWithPin { user_id: user_id.into(), pin: SecretText::new(PASSPHRASE), repair: false },
        UserRequest::GetUnlockState { user_id: user_id.into() },
        UserRequest::LockCustody { user_id: user_id.into() },
        UserRequest::SetLockPolicy {
            user_id: user_id.into(),
            mode: kotton_wire::ipc::LockMode::Passphrase,
            auto_lock_minutes: 0,
            pin: Some(SecretText::new(NEW_PASSPHRASE)),
        },
        UserRequest::BindDeviceHardware { user_id: user_id.into(), credential: SecretText::new(PASSPHRASE) },
        UserRequest::Recover {
            user_id: user_id.into(),
            recovery_key: SecretText::new("abandon ability able about above absent"),
            passphrase: SecretText::new(NEW_PASSPHRASE),
            vault_line,
        },
        UserRequest::RotateIdentity {
            user_id: user_id.into(),
            recovery_key: SecretText::new("abandon ability able about above absent"),
            credential: None,
        },
        UserRequest::AddRecoveryPhrase { user_id: user_id.into() },
        UserRequest::LogoutUser { user_id: user_id.into() },
    ]
}

/// **Every door that takes a person's lock refuses a name that is not a user
/// id, before it takes a lock or reads a file.** Alice is registered and open.
/// Each such door is asked for `Alice`: through the gate, from alice's own
/// connection; past it, as the gate hands a verb on, where the door's own
/// refusal is the rule's; and at the lock screen's door. Each is refused; no
/// lock is made for `Alice`, nothing under `users/Alice` exists, and the
/// platform's store is asked nothing under that spelling. Alice is as she was.
#[tokio::test]
async fn every_door_that_takes_a_persons_lock_refuses_a_name_that_is_not_a_user_id() {
    let temp = a_base();
    let platform = Arc::new(Recording::default());
    let (daemon, alices) = alice_open(temp.path(), platform.clone()).await;
    let ctx = daemon.agent_context();
    let token = alices.lock().unwrap().as_ref().expect("alice's connection holds her session").token.clone();
    let rule = crate::device_users::validate_user_id(SPELLED).expect_err("the rule refuses the spelling").to_string();
    platform.asked.lock().unwrap().clear();

    for request in doors(SPELLED) {
        let door = request.variant_name();
        let through_the_gate = handle_request(&ctx, request, Caller::anonymous(), alices.clone()).await.unwrap();
        assert!(
            matches!(through_the_gate, UserResponse::Error { .. } | UserResponse::NoActiveSession),
            "{door} is refused through the gate: {through_the_gate:?}"
        );
    }
    for request in doors(SPELLED) {
        let door = request.variant_name();
        let handed = request
            .requires_session()
            .then(|| SessionUser { user: REGISTERED.to_owned(), token: token.clone() });
        let past_the_gate = answer_request(&ctx, request, Caller::anonymous(), alices.clone(), handed).await.unwrap();
        match past_the_gate {
            UserResponse::Error { message } => assert_eq!(message, rule, "{door} refuses by the rule"),
            other => panic!("{door} is refused by the rule: {other:?}"),
        }
    }
    let host = super::super::occupant_host::occupant_host(
        &ctx.runtime,
        &ctx.users,
        &ctx.sessions,
        &ctx.base,
        &ctx.db,
        &ctx.record_stores,
        &ctx.ceremonies,
        &ctx.user_dbs,
        &ctx.event_log_tasks,
        &ctx.gates,
        &ctx.device_db,
        &ctx.connected_peers,
        &ctx.surface_proxy,
        ctx.browser_admissions(),
    );
    let err = host
        .unlock_with_pin(SPELLED, PASSPHRASE)
        .await
        .expect_err("the lock screen's door refuses the spelling");
    assert!(format!("{err:?}").contains(&rule), "the lock screen's door refuses by the rule: {err:?}");

    assert!(!ctx.gates.has_lock_for(SPELLED), "no lock is made for the spelling");
    assert!(!named_exactly(&ctx.base.join("users"), SPELLED), "nothing is written under users/{SPELLED}");
    assert_eq!(platform.asked_under(SPELLED), Vec::<String>::new(), "the platform's store is asked nothing under it");
    assert!(ctx.runtime.custody().open_until(REGISTERED).is_some(), "alice is still open");
    assert!(
        ctx.users.get(REGISTERED).is_some_and(|store| store.sealing_keys().is_some()),
        "and her store is keyed"
    );
}

/// The first frame of a streamed door's answer to `request`, on a connection
/// with no session, as the door gives it.
async fn first_frame(ctx: &super::super::AgentContext, request: UserRequest) -> UserResponse {
    let (changes, _) = tokio::sync::broadcast::channel(16);
    let (_watching, watcher) = tokio::sync::watch::channel(kotton_sync::engine::FsWatchState::Watching);
    let vfs = super::super::streamed::VfsWatchSource { changes: &changes, watcher: &watcher };
    let conn: super::super::streamed::ConnSession = Arc::new(Mutex::new(None));
    let mut frames = super::super::streamed::answer(ctx, &request, &conn, vfs)
        .await
        .expect("answered as a stream")
        .expect("the door answers");
    tokio::time::timeout(std::time::Duration::from_secs(30), frames.recv())
        .await
        .expect("the door answers within the bound")
        .expect("the door gives a frame")
}

/// Whether `dir` lists an entry named exactly `name`. A path's existence is
/// not that question on a filesystem that folds case, where `users/Alice`
/// exists because `users/alice` does; the listing keeps the spelling.
fn named_exactly(dir: &Path, name: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| e.file_name() == name)
}

/// Whether the device's list of people names `user_id` exactly.
fn on_the_list(base: &Path, user_id: &str) -> bool {
    kotton_device::registry::load_users(&base.join("system"))
        .unwrap()
        .users
        .iter()
        .any(|u| u.user_id == user_id)
}

/// **A person on the device under a name the rule refuses is removed, and
/// nobody comes onto it under such a name.** `Alice` is registered by the
/// device's runtime directly, a route no door offers. The removal door, handed
/// her name as the gate hands a verb on, removes her: her directory and her
/// entry in the device's list are gone, and so is her lock. A name the rule
/// refuses that the list does not hold, `Bob`, is refused by the removal with
/// the rule's message. A join and an invite under `Bob` are refused with the
/// rule's message, and nothing is written under it: no `users/Bob`, no entry
/// in either list, no lock, and the platform's store is asked nothing.
#[tokio::test]
async fn a_person_under_a_name_the_rule_refuses_is_removed_and_none_joins_under_one() {
    let temp = a_base();
    let base = temp.path();
    let platform = Arc::new(Recording::default());
    let runtime = DeviceRuntime::new_with_secrets(
        base.to_path_buf(),
        kotton_device::config::RuntimeConfig::default(),
        platform.clone(),
    )
    .await
    .unwrap();
    runtime.create_user(SPELLED, PASSPHRASE).await.expect("the runtime registers the spelling");
    drop(runtime);
    assert!(on_the_list(base, SPELLED), "precondition: the device's list names {SPELLED}");
    assert!(named_exactly(&base.join("users"), SPELLED), "precondition: {SPELLED} has a directory");
    #[cfg(unix)]
    let endpoint = kotton_sys::ipc::IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = kotton_sys::ipc::IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    let daemon = super::super::DeviceDaemon::new_with_base_secrets_and_relay(
        base.to_path_buf(),
        endpoint,
        platform.clone(),
        kotton_device::config::db::RelayChoice::None,
    )
    .await
    .expect("the daemon boots");
    let ctx = daemon.agent_context();
    let rule = |name: &str| crate::device_users::validate_user_id(name).expect_err("the rule refuses it").to_string();
    let conn = Arc::new(Mutex::new(None));
    // A live session of the name's, as the gate would have handed it on: the removal reads
    // it again once the person's lock is given (`custody_window::Asking`).
    let removal = |user_id: &str| {
        let token = format!("handed-{user_id}");
        sessions::insert(&ctx.sessions, token.clone(), user_id.to_owned());
        (UserRequest::LogoutUser { user_id: user_id.into() }, Some(SessionUser { user: user_id.to_owned(), token }))
    };

    let (request, handed) = removal(SPELLED);
    let removed = answer_request(&ctx, request, Caller::anonymous(), conn.clone(), handed).await.unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "{SPELLED} is removed: {removed:?}");
    assert!(!on_the_list(base, SPELLED), "the device's list no longer names {SPELLED}");
    assert!(!named_exactly(&base.join("users"), SPELLED), "{SPELLED}'s directory is gone");
    assert!(!ctx.gates.has_lock_for(SPELLED), "and so is her lock");

    const UNHELD: &str = "Bob";
    let (request, handed) = removal(UNHELD);
    match answer_request(&ctx, request, Caller::anonymous(), conn.clone(), handed).await.unwrap() {
        UserResponse::Error { message } => assert_eq!(message, rule(UNHELD), "the removal refuses {UNHELD} by the rule"),
        other => panic!("the removal refuses {UNHELD} by the rule: {other:?}"),
    }

    platform.asked.lock().unwrap().clear();
    let joins = [
        UserRequest::DeviceJoin { user_id: UNHELD.into(), code: SecretText::new("not-a-code"), as_name: None, passphrase: None },
        UserRequest::DeviceInvite { user_id: UNHELD.into(), ttl_seconds: 60, as_name: None, passphrase: None },
    ];
    for request in joins {
        let door = request.variant_name();
        match first_frame(&ctx, request).await {
            UserResponse::Error { message } => assert_eq!(message, rule(UNHELD), "{door} refuses {UNHELD} by the rule"),
            other => panic!("{door} refuses {UNHELD} by the rule: {other:?}"),
        }
    }
    assert!(!named_exactly(&base.join("users"), UNHELD), "nothing is written under users/{UNHELD}");
    assert!(!on_the_list(base, UNHELD), "the device's list does not name {UNHELD}");
    assert!(
        !crate::device_users::user_exists(base, UNHELD).unwrap(),
        "nor does the daemon's own list of people"
    );
    assert!(!ctx.gates.has_lock_for(UNHELD), "no lock is made for {UNHELD}");
    assert_eq!(platform.asked_under(UNHELD), Vec::<String>::new(), "the platform's store is asked nothing under it");
}
