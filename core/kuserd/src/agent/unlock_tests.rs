// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person after a restart, at the two unlock doors: their roots are in their
//! sealed copy on this device and nowhere else, so the boot loads them keyless —
//! loaded is not unlocked — and their unlock opens them from the copy into
//! memory. The store a case hands in for what is neither a root nor the
//! device's own is asked for none of them and written none.

use super::*;
use kotton_common::crypto::kdf_labels;
use kotton_sys::secret::{SecretsError, SecretsResult};
use std::sync::Mutex as StdMutex;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// The store a case hands in for a label that is neither a root nor the
/// device's own: a read of one of alice's roots from it fails, so a case that
/// asks it for one is red, and every write is recorded.
#[derive(Default)]
struct Beneath {
    inner: kotton_secret::MemorySecrets,
    written: StdMutex<Vec<String>>,
}

impl Beneath {
    fn is_alices_root(key: &str) -> bool {
        [
            kdf_labels::master_secret_keychain_key("alice"),
            kdf_labels::identity_signing_key("alice"),
            kdf_labels::operational_cek("alice"),
            kdf_labels::seed32_keychain_key("alice"),
        ]
        .iter()
        .any(|l| l == key)
    }
    fn written(&self) -> Vec<String> {
        self.written.lock().unwrap().clone()
    }
}

impl SecretsStore for Beneath {
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        if Self::is_alices_root(key) {
            return Err(SecretsError::Storage("asked for a root".into()));
        }
        self.inner.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        self.written.lock().unwrap().push(key.to_string());
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        self.inner.delete_secret(key)
    }
}

/// Alice created at `base` over `beneath` with a sealed copy, then the process
/// gone — her roots are in the copy and nowhere else, as a person's are after a
/// restart.
async fn alice_created(base: &Path, beneath: &Arc<Beneath>) {
    let runtime = DeviceRuntime::new_with_secrets(
        base.to_path_buf(),
        kotton_device::config::RuntimeConfig::default(),
        beneath.clone(),
    )
    .await
    .unwrap();
    runtime.create_user("alice", PASSPHRASE).await.unwrap();
}

/// A daemon booting at `base` over `beneath`, the way a restart builds one.
async fn booted(base: &Path, beneath: &Arc<Beneath>) -> DeviceDaemon {
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    DeviceDaemon::new_with_base_secrets_and_relay(
        base.to_path_buf(),
        endpoint,
        beneath.clone(),
        RelayChoice::None,
    )
    .await
    .expect("the daemon boots")
}

fn sessions_for(ctx: &AgentContext, user: &str) -> usize {
    ctx.sessions.read().unwrap().values().filter(|s| s.user_id == user).count()
}

/// **A person is whole after they unlock.** Boot loads them keyless — the state
/// a closed account boots into — and the unlock restores the roots, rekeys the
/// resident store, and starts the event log a boot without keys could not. Skipping
/// them at boot left no resident store for any unlock to rekey, so the right
/// passphrase opened a session over nothing until the daemon restarted.
#[tokio::test]
async fn a_user_loaded_keyless_at_boot_is_whole_after_unlock() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;

    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();
    let resident = ctx.users.get("alice").expect("alice is resident after the boot");
    assert!(resident.sealing_keys().is_none(), "keyless: her roots are in her sealed copy");
    assert_eq!(beneath.written(), Vec::<String>::new(), "a start or an unlock wrote beneath custody");

    let resp = dispatch::handle_request(
        &ctx,
        UserRequest::UnlockWithPin { user_id: "alice".into(), pin: kotton_wire::ipc::SecretText::new(PASSPHRASE), repair: false },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .unwrap();
    assert!(matches!(resp, UserResponse::UnlockOk { .. }), "the unlock opens: {resp:?}");
    assert!(
        ctx.users.get("alice").unwrap().sealing_keys().is_some(),
        "the resident store is rebuilt with her keys"
    );
    // The account's event log, which a boot without her keys could not start (its
    // `agent.db` would not open), is started by the same rekey.
    assert!(
        ctx.event_log_tasks.lock().unwrap().contains_key("alice"),
        "the event log starts at the unlock, not only at the next restart"
    );
}

/// **The `UnlockWithPin` arm opens a person from their sealed copy alone, and
/// writes no root anywhere.** The store beneath custody is not asked for her
/// roots: the copy is opened under the credential and its roots are held in
/// memory.
#[tokio::test]
async fn the_unlock_arm_opens_from_the_copy_alone_and_writes_no_root() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();

    let resp = dispatch::handle_request(
        &ctx,
        UserRequest::UnlockWithPin { user_id: "alice".into(), pin: kotton_wire::ipc::SecretText::new(PASSPHRASE), repair: false },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .unwrap();
    assert!(matches!(resp, UserResponse::UnlockOk { .. }), "the unlock opens from the copy: {resp:?}");
    assert!(ctx.runtime.custody().open_until("alice").is_some(), "her roots are held");
    assert_eq!(sessions_for(&ctx, "alice"), 1, "the session the credential opened is kept");
    assert_eq!(alices_roots(beneath.written()), Vec::<String>::new(), "a root was written beneath custody");
}

/// The labels among `written` that are alice's roots.
fn alices_roots(written: Vec<String>) -> Vec<String> {
    written.into_iter().filter(|label| Beneath::is_alices_root(label)).collect()
}

/// **The window's door opens the same way**: `front_door::unlock`.
#[tokio::test]
async fn the_windows_door_opens_from_the_copy_alone_and_writes_no_root() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();

    front_door::unlock(&ctx, "alice", PASSPHRASE).await.expect("the unlock opens from the copy");
    assert!(ctx.runtime.custody().open_until("alice").is_some(), "her roots are held");
    assert_eq!(sessions_for(&ctx, "alice"), 1, "the session the credential opened is kept");
    assert_eq!(alices_roots(beneath.written()), Vec::<String>::new(), "a root was written beneath custody");
}

/// **Both unlock doors say the way back to a person with no sealed copy here, and nothing
/// else.** Alice's copy is gone. With her passphrase on record the right one is answered that
/// sentence, with and without a repair, and a wrong one is counted; with none on record any
/// is answered it, and so is a name this device does not record. No session is kept.
#[tokio::test]
async fn a_person_with_no_sealed_copy_is_told_the_way_back_at_both_doors() {
    let words = |name: &str| {
        format!(
            "this device keeps no sealed copy of your keys, so it cannot open them. `kotton id recover {name}` \
             restores them from your recovery words, under a passphrase, and `kotton id join {name}` brings them \
             from another of your devices"
        )
    };
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    std::fs::remove_file(temp.path().join("users").join("alice").join("vault.json")).unwrap();
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();
    let at_the_verb = |name: &'static str, typed: &'static str, repair: bool| {
        let pin = kotton_wire::ipc::SecretText::new(typed);
        let asked = UserRequest::UnlockWithPin { user_id: name.into(), pin, repair };
        dispatch::handle_request(&ctx, asked, kotton_ipc::Caller::anonymous(), Arc::new(std::sync::Mutex::new(None)))
    };
    let wrong = at_the_verb("alice", "canyon-orbit-velvet-fish-orbit", false).await.unwrap();
    assert!(matches!(wrong, UserResponse::UnlockFailed { .. }), "a wrong passphrase is not counted: {wrong:?}");

    for on_record in [true, false] {
        if !on_record {
            assert!(kotton_session::lock_policy::forget_credential(temp.path(), "alice").unwrap(), "the premise");
        }
        for name in ["alice", "carol"] {
            if on_record && name == "carol" {
                continue;
            }
            for repair in [false, true] {
                match at_the_verb(name, PASSPHRASE, repair).await.unwrap() {
                    UserResponse::Error { message } => assert_eq!(message, words(name), "on record: {on_record}"),
                    other => panic!("{name}, on record: {on_record}: {other:?}"),
                }
            }
            let (_, said) = front_door::unlock(&ctx, name, PASSPHRASE).await.expect_err("the window's door refuses");
            assert_eq!(said, words(name), "the window's door, on record: {on_record}");
            assert_eq!(sessions_for(&ctx, name), 0, "a session was kept");
        }
    }
}

/// Why the one loaded person's database does not open, by the call `compositor.rs` makes.
async fn why_the_database_is_shut(ctx: &AgentContext) -> io::Error {
    match dispatch::user_db_for_compositor(&ctx.runtime, &ctx.users, &ctx.user_dbs, &ctx.base).await {
        Ok(_) => panic!("the user database opened; it was meant to be shut"),
        Err(e) => e,
    }
}

/// **After a boot the window asks for the person's passphrase**, and their database is said
/// to be locked and not to be unreadable: the reason is that no key of theirs is held.
#[tokio::test]
async fn after_a_boot_the_window_asks_for_the_passphrase() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();

    let asked_for = front_door::who_is_here(&ctx).expect("the device's list reads");
    assert_eq!(asked_for, Some(("alice".to_string(), String::new())), "she gave no name, and her id is not one");
    let e = why_the_database_is_shut(&ctx).await;
    assert!(kotton_record::open::Locked::in_error(&e).is_some(), "said as locked: {e}");
    assert!(e.to_string().contains("no key for 'alice'"), "and say why: {e}");
}

/// **A user database that is genuinely corrupt is not said to be locked.** Alice's unlock is
/// open, so her keys are held; the file is not a database.
#[tokio::test]
async fn a_corrupt_user_database_is_not_said_to_be_locked() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    std::fs::write(temp.path().join("users").join("alice").join("agent.db"), b"not a database at all, ever").unwrap();
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();
    kotton_identity::provisioning::unlock_with_pin(&*ctx.runtime, "alice", PASSPHRASE).await.expect("her keys are held");

    let e = why_the_database_is_shut(&ctx).await;
    assert!(
        kotton_record::open::Locked::in_error(&e).is_none(),
        "no credential opens it: {e}"
    );
}

/// **A repair with a credential that does not open the vault is refused as a
/// wrong passphrase, counted against the attempt budget, and writes nothing.**
/// The repair is an unlock — `UnlockWithPin` with `repair` set — so it answers
/// to the unlock's counted credential check before the vault is touched. A
/// repair that opened the vault first would be an uncounted oracle for the
/// passphrase, and a write reachable by anything that reaches the socket.
#[tokio::test]
async fn a_repair_without_the_owners_credential_is_refused_counted_and_writes_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();

    let resp = dispatch::handle_request(
        &ctx,
        UserRequest::UnlockWithPin {
            user_id: "alice".into(),
            pin: kotton_wire::ipc::SecretText::new("not-the-passphrase-at-all"),
            repair: true,
        },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .unwrap();
    assert!(
        matches!(resp, UserResponse::UnlockFailed { .. }),
        "a wrong credential is answered as one, and counted: {resp:?}"
    );
    assert_eq!(sessions_for(&ctx, "alice"), 0, "no session was opened");
    assert_eq!(beneath.written(), Vec::<String>::new(), "nothing was written without the credential");
}

/// **The repair reaches the account through the unlock arm, and opens it.**
/// After a restart the roots are in the vault and out of memory. `UnlockWithPin`
/// with `repair` and the right passphrase answers `UnlockOk` naming the labels it
/// restored from the copy, the store beneath custody holds none of them, and the
/// resident store is rebuilt with the restored key, exactly as a plain unlock
/// leaves it.
#[tokio::test]
async fn the_unlock_arm_repairs_from_the_copy_and_reports_what_it_restored() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();

    let resp = dispatch::handle_request(
        &ctx,
        UserRequest::UnlockWithPin { user_id: "alice".into(), pin: kotton_wire::ipc::SecretText::new(PASSPHRASE), repair: true },
        kotton_ipc::Caller::anonymous(),
        Arc::new(std::sync::Mutex::new(None)),
    )
    .await
    .unwrap();
    match &resp {
        UserResponse::UnlockOk { repaired, .. } => {
            let repaired = repaired.as_deref().expect("a repair names what it restored");
            assert_eq!(
                repaired.get(..3),
                Some(&[
                    kdf_labels::master_secret_keychain_key("alice"),
                    kdf_labels::identity_signing_key("alice"),
                    kdf_labels::operational_cek("alice"),
                ][..]),
                "the roots are restored from the copy, and named"
            );
            // And her device key, sealed beside them and held in memory alone, which the
            // restart lost with them.
            assert_eq!(repaired.len(), 4, "the device key is restored, and nothing else: {repaired:?}");
            for label in &repaired[..3] {
                assert_eq!(beneath.inner.get_secret(label).unwrap(), None, "{label} was written beneath custody");
            }
        }
        other => panic!("a repair with the owner's credential opens the account: {other:?}"),
    }
    assert!(
        ctx.users.get("alice").unwrap().sealing_keys().is_some(),
        "the resident store is rebuilt with her keys"
    );
}

/// **An unlock that opens no device key answers so.** With the copy secret her sealed copy
/// names gone from the device's store, the unlock opens her roots and answers `UnlockOk` with
/// the words that say her device key was not opened here, and what to do; an unlock that
/// opens it says nothing of it.
#[tokio::test]
async fn an_unlock_that_opens_no_device_key_answers_so() {
    let temp = tempfile::tempdir().unwrap();
    let beneath = Arc::new(Beneath::default());
    alice_created(temp.path(), &beneath).await;
    let daemon = booted(temp.path(), &beneath).await;
    let ctx = daemon.agent_context();
    let unlock = || {
        dispatch::handle_request(
            &ctx,
            UserRequest::UnlockWithPin { user_id: "alice".into(), pin: kotton_wire::ipc::SecretText::new(PASSPHRASE), repair: false },
            kotton_ipc::Caller::anonymous(),
            Arc::new(std::sync::Mutex::new(None)),
        )
    };

    match unlock().await.unwrap() {
        UserResponse::UnlockOk { device_key_not_opened, .. } => assert_eq!(device_key_not_opened, None, "it opened"),
        other => panic!("the unlock opens: {other:?}"),
    }

    let named = kotton_identity::provisioning::copy_secrets_of(temp.path(), "alice");
    let label = named.labels().first().expect("her copy seals a device key").clone();
    kotton_secret::DeviceStore::for_base_dir(temp.path()).delete_secret(&label).unwrap();
    assert!(ctx.runtime.custody().lock_identity("alice"));

    match unlock().await.unwrap() {
        UserResponse::UnlockOk { device_key_not_opened, .. } => assert_eq!(
            device_key_not_opened.as_deref(),
            Some(kotton_identity::provisioning::DEVICE_KEY_NOT_OPENED_HERE),
            "the answer carries the words"
        ),
        other => panic!("the roots open without the device key: {other:?}"),
    }
    assert!(ctx.runtime.custody().open_until("alice").is_some(), "her roots are held");
}
