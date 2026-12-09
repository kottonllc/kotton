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
    assert!(!ctx.base.join("users").join(SPELLED).exists(), "nothing is written under users/{SPELLED}");
    assert_eq!(platform.asked_under(SPELLED), Vec::<String>::new(), "the platform's store is asked nothing under it");
    assert!(ctx.runtime.custody().open_until(REGISTERED).is_some(), "alice is still open");
    assert!(
        ctx.users.get(REGISTERED).is_some_and(|store| store.sealing_keys().is_some()),
        "and her store is keyed"
    );
}
