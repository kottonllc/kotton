// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every install, removal and reload of a person's store happens under that person's lock.
//!
//! A create, a login by recovery key, a join's installs, the stand at a join's end and the
//! shutdown each run one at a time with the person's other doors, and a door that acts on a
//! person already here is given a lock only for a name the device holds. Each case that
//! overlaps two calls holds one at a named point (`custody_window::holds`) and reads that the
//! other is waiting on the person's lock and has not returned, so it is red by what it reads
//! and not by timing.
use super::custody_window::{self, holds, lock_on_request, Refused};
use super::*;
use kotton_wire::ipc::{SecretText, StandingState};
use tokio::task::JoinHandle;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

type Conn = Arc<std::sync::Mutex<Option<ConnSessionData>>>;

fn conn() -> Conn {
    Arc::new(std::sync::Mutex::new(None))
}

/// The daemon's base, which holds its door: on Unix a directory under `/tmp`, so the
/// socket's path fits.
fn a_base() -> tempfile::TempDir {
    #[cfg(unix)]
    let base = tempfile::tempdir_in("/tmp");
    #[cfg(windows)]
    let base = tempfile::TempDir::new();
    base.expect("the case's base is made")
}

/// `people` created at `base`, the process gone, and a daemon booted over the same store.
pub(super) async fn created_then_booted(base: &Path, people: &[&str]) -> DeviceDaemon {
    let secrets: Arc<dyn SecretsStore> = Arc::new(kotton_secret::MemorySecrets::default());
    let runtime = DeviceRuntime::new_with_secrets(base.to_path_buf(), RuntimeConfig::default(), secrets.clone())
        .await
        .unwrap();
    for person in people {
        runtime.create_user(person, PASSPHRASE).await.unwrap();
    }
    drop(runtime);
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    DeviceDaemon::new_with_base_secrets_and_relay(base.to_path_buf(), endpoint, secrets, RelayChoice::None)
        .await
        .expect("the daemon boots")
}

async fn send(ctx: &AgentContext, conn: &Conn, request: UserRequest) -> UserResponse {
    dispatch::handle_request(ctx, request, kotton_ipc::Caller::anonymous(), conn.clone()).await.unwrap()
}

pub(super) fn spawn_send(ctx: &AgentContext, conn: &Conn, request: UserRequest) -> JoinHandle<UserResponse> {
    let (ctx, conn) = (ctx.clone(), conn.clone());
    tokio::spawn(async move { send(&ctx, &conn, request).await })
}

fn unlock_request(user_id: &str) -> UserRequest {
    UserRequest::UnlockWithPin { user_id: user_id.into(), pin: SecretText::new(PASSPHRASE), repair: false }
}

/// `user_id` unlocked at `UnlockWithPin`, on a connection of its own, which it returns.
async fn unlocked(ctx: &AgentContext, user_id: &str) -> Conn {
    let conn = conn();
    match send(ctx, &conn, unlock_request(user_id)).await {
        UserResponse::UnlockOk { .. } => conn,
        other => panic!("{user_id} does not unlock: {other:?}"),
    }
}

/// A connection holding a session for `user_id`, as one a create or a join opened.
pub(super) fn a_session_for(ctx: &AgentContext, user_id: &str) -> Conn {
    let token = uuid::Uuid::new_v4().to_string();
    sessions::insert(&ctx.sessions, token.clone(), user_id.to_string());
    Arc::new(std::sync::Mutex::new(Some(ConnSessionData {
        token,
        scope: None,
        cek_available: false,
        origin: kotton_wire::ConnTrustOrigin::Local,
        principal: kotton_wire::ipc::Principal::LocalOperator,
        browser_key: None,
    })))
}

pub(super) fn removal(user_id: &str) -> UserRequest {
    UserRequest::LogoutUser { user_id: user_id.into() }
}

fn waits(ctx: &AgentContext, user_id: &str) -> usize {
    ctx.gates.holds.waits_on(user_id)
}

/// `hold` is reached by `task`, which has not returned.
async fn reached<T: std::fmt::Debug>(hold: &holds::Hold, task: &mut JoinHandle<T>) {
    tokio::select! {
        () = hold.reached() => {}
        returned = &mut *task => panic!("the call returned before it reached its hold: {returned:?}"),
    }
}

/// The call `spawn` starts waits on `user_id`'s lock, and has not returned.
async fn waits_and_has_not_returned<T: std::fmt::Debug>(
    ctx: &AgentContext,
    user_id: &str,
    what: &str,
    spawn: impl FnOnce() -> JoinHandle<T>,
) -> JoinHandle<T> {
    let n = waits(ctx, user_id) + 1;
    let mut task = spawn();
    tokio::select! {
        () = ctx.gates.holds.waited_on(user_id, n) => {}
        returned = &mut task => panic!("{what} returned while {user_id}'s other call was held: {returned:?}"),
    }
    assert!(!task.is_finished(), "{what} returned while {user_id}'s other call was held");
    task
}

/// The call `spawn` starts returns without waiting on `user_id`'s lock.
async fn returns_without_waiting<T>(ctx: &AgentContext, user_id: &str, what: &str, spawn: impl FnOnce() -> JoinHandle<T>) -> T {
    let n = waits(ctx, user_id) + 1;
    let task = spawn();
    tokio::select! {
        returned = task => returned.unwrap(),
        () = ctx.gates.holds.waited_on(user_id, n) => panic!("{what} waited on {user_id}'s lock"),
    }
}

fn keyed(ctx: &AgentContext, user_id: &str) -> bool {
    ctx.users.get(user_id).is_some_and(|s| s.sealing_keys().is_some())
}

/// A lock on request of `user_id`, by a task of its own, through the door's own call.
fn spawn_lock(ctx: &AgentContext, user_id: &str) -> JoinHandle<Result<bool, Refused>> {
    let (ctx, user_id) = (ctx.clone(), user_id.to_owned());
    tokio::spawn(async move { lock_on_request(ctx.residence(), &user_id, &custody_window::Asking::NoSession).await })
}

/// Custody holds nothing of `user_id`'s and no keyed store is resident for them: what a
/// close leaves, custody and the store agreeing.
fn closed(ctx: &AgentContext, user_id: &str) {
    assert!(!ctx.runtime.custody().is_unlocked_for(user_id), "custody holds nothing of {user_id}'s");
    assert!(!keyed(ctx, user_id), "a keyed store is resident for {user_id}, whose custody holds nothing");
}

/// **A create and a removal of one name run one at a time.** With a removal of alice held
/// before anything of hers is stopped, a create of her name waits on her lock and does not
/// return; released, both return, and the registry holds a store for the name exactly where
/// the device's list names it. Held again the other way: with a create of bob held between
/// its install and its stand, his removal waits and does not return; released, he is
/// removed, no store is resident for him and he stands on nothing.
#[tokio::test]
async fn a_create_and_a_removal_of_one_name_run_one_at_a_time() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let alices = unlocked(&ctx, "alice").await;

    let stopping = ctx.gates.holds.hold(holds::REMOVAL_STOPPING, "alice");
    let mut removing = spawn_send(&ctx, &alices, removal("alice"));
    reached(&stopping, &mut removing).await;
    let create = UserRequest::CreateUser { user_id: "alice".into(), passphrase: SecretText::new(PASSPHRASE) };
    let creating = waits_and_has_not_returned(&ctx, "alice", "the create", || spawn_send(&ctx, &conn(), create)).await;
    stopping.release();
    let removed = removing.await.unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "the removal: {removed:?}");
    let created = creating.await.unwrap();
    assert_eq!(
        ctx.users.get("alice").is_some(),
        custody_window::registered_exactly(&ctx.base, "alice"),
        "the registry and the device's list disagree on alice after the create: {created:?}"
    );

    let installed = ctx.gates.holds.hold(holds::CREATE_INSTALLED, "bob");
    let create = UserRequest::CreateUser { user_id: "bob".into(), passphrase: SecretText::new(PASSPHRASE) };
    let mut creating = spawn_send(&ctx, &conn(), create);
    reached(&installed, &mut creating).await;
    let bobs = a_session_for(&ctx, "bob");
    let removing = waits_and_has_not_returned(&ctx, "bob", "the removal", || spawn_send(&ctx, &bobs, removal("bob"))).await;
    installed.release();
    let created = creating.await.unwrap();
    assert!(matches!(created, UserResponse::UserCreated { .. }), "the create: {created:?}");
    let removed = removing.await.unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "the removal: {removed:?}");
    assert!(ctx.users.get("bob").is_none(), "a store is resident for bob after his removal returned");
    assert_eq!(ctx.runtime.standing_state("bob"), StandingState::NotStanding, "bob stands after his removal returned");
    assert!(!custody_window::registered_exactly(&ctx.base, "bob"), "the device's list names bob after his removal");
}

/// **A login by recovery key waits on the person's lock.** Alice is open and has a
/// recovery phrase. With a close of hers held inside its reload, a login by her phrase,
/// named and in its own run unnamed, waits on her lock and does not return, and while it
/// waits custody holds what the close left; released, both return,
/// and custody and the resident store agree. The login finds her closed, so it keeps no
/// key and installs nothing.
#[tokio::test]
async fn a_login_by_recovery_key_waits_on_the_persons_lock() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let alices = unlocked(&ctx, "alice").await;
    let phrase = match send(&ctx, &alices, UserRequest::AddRecoveryPhrase { user_id: "alice".into() }).await {
        UserResponse::RecoveryPhraseAdded { recovery_key, .. } => recovery_key.expose().to_owned(),
        other => panic!("the phrase: {other:?}"),
    };
    let master = kotton_common::crypto::kdf_labels::master_secret_keychain_key("alice");
    for named in [Some("alice".to_string()), None] {
        let run = if named.is_some() { "named" } else { "unnamed" };
        drop(unlocked(&ctx, "alice").await);
        let reload = ctx.gates.holds.hold(holds::CLOSE_RELOAD, "alice");
        let mut closing = spawn_lock(&ctx, "alice");
        reached(&reload, &mut closing).await;
        let held_before = ctx.runtime.secrets().get_secret(&master).unwrap();
        let login = UserRequest::LoginWithRecoveryKey {
            recovery_key: SecretText::new(&phrase),
            device_name: None,
            user_id: named.clone(),
        };
        let logging_in =
            waits_and_has_not_returned(&ctx, "alice", &format!("the {run} login"), || spawn_send(&ctx, &conn(), login)).await;
        assert!(!ctx.runtime.custody().is_unlocked_for("alice"), "{run}: a root was taken into custody while the close held her lock");
        assert_eq!(
            ctx.runtime.secrets().get_secret(&master).unwrap(),
            held_before,
            "{run}: a root was written while the close held her lock"
        );
        reload.release();
        assert_eq!(closing.await.unwrap(), Ok(true), "{run}: the close");
        let logged_in = logging_in.await.unwrap();
        assert!(
            !keyed(&ctx, "alice") || ctx.runtime.custody().is_unlocked_for("alice"),
            "{run}: a keyed store is resident while custody holds nothing of hers: {logged_in:?}"
        );
    }
}

/// A join of alice's onto this device made again, as a device that holds her already is
/// joined: her own key log delivered, no keys handed, no drives.
fn alice_joins_again(ctx: &AgentContext) -> kotton_peer::pairing::JoinedNode {
    let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[61; 32]));
    let issuer = kotton_wire::peer::PairedNode {
        id: "issuer".into(),
        device_did: kotton_crypto::DidKeyMethod::from_public_key(&key),
        public_key: *key.as_bytes(),
        paired_at: 0,
        addresses: vec![],
        relay_url: None,
        posture: Some("full".into()),
    };
    kotton_peer::pairing::JoinedNode {
        root_did: issuer.device_did.clone(),
        peer: issuer,
        data_keys: None,
        kel: kotton_identity::kel_store::load_chain(ctx.runtime.base_dir(), "alice").unwrap(),
        recovery_bundle: None,
        gateway: None,
        drives: Vec::new(),
    }
}

/// The joiner's end of a join, as the daemon drives it, with the host it hands every
/// ceremony, by a task of its own.
fn spawn_join(ctx: &AgentContext) -> JoinHandle<UserResponse> {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let joined = alice_joins_again(&ctx);
        kotton_device::users::pairing::finalize_joined_node(
            &ctx.runtime,
            &crate::residency::Installs::new(&ctx.users, &ctx.gates, &ctx.db, &ctx.base, custody_window::Asking::NoSession),
            &ctx.db,
            &ctx.sessions,
            "alice",
            None,
            None,
            joined,
        )
        .await
        .unwrap()
    })
}

/// **An enrolment's install and a lock run one at a time.** Alice is open and joins again,
/// driven through `finalize_joined_node` with the daemon's host. Its reload-and-install is
/// held inside the host's act; a lock on request of hers waits and does not return.
/// Released, both return, and custody and the resident store agree. Held again the other
/// way: with a lock on request held after it took her lock and before it took her end, the
/// join's reload-and-install waits and does not return; released, both return, and custody
/// and the resident store agree.
#[tokio::test]
async fn an_enrolments_install_and_a_lock_run_one_at_a_time() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    drop(unlocked(&ctx, "alice").await);

    let reload = ctx.gates.holds.hold(holds::JOIN_RELOAD, "alice");
    let mut joining = spawn_join(&ctx);
    reached(&reload, &mut joining).await;
    let locking = waits_and_has_not_returned(&ctx, "alice", "the lock on request", || spawn_lock(&ctx, "alice")).await;
    reload.release();
    let joined = joining.await.unwrap();
    assert!(matches!(joined, UserResponse::PairingComplete { .. }), "the join: {joined:?}");
    assert_eq!(locking.await.unwrap(), Ok(true), "the lock on request");
    closed(&ctx, "alice");

    drop(unlocked(&ctx, "alice").await);
    // Held before the close takes her end, not inside its reload: there custody holds
    // her open, so a join that reloaded her store before taking her lock would reload it
    // keyed, and install it keyed after the close. Inside the close's reload custody
    // already holds nothing, and that join would reload a cold store and be seen by no read.
    let taking = ctx.gates.holds.hold(holds::CLOSE_TAKING, "alice");
    let mut locking = spawn_lock(&ctx, "alice");
    reached(&taking, &mut locking).await;
    let joining = waits_and_has_not_returned(&ctx, "alice", "the join's install", || spawn_join(&ctx)).await;
    taking.release();
    assert_eq!(locking.await.unwrap(), Ok(true), "the lock on request");
    let joined = joining.await.unwrap();
    assert!(matches!(joined, UserResponse::PairingComplete { .. }), "the join: {joined:?}");
    closed(&ctx, "alice");
}

/// **A stand and a removal of one person run one at a time.** Alice is open and stands. With
/// her removal held before anything of hers is stopped, the stand a join's end makes waits
/// on her lock and does not return; released, the removal returns, the stand answers that
/// she stands on nothing, and the table holds no standing of hers.
#[tokio::test]
async fn a_stand_and_a_removal_of_one_person_run_one_at_a_time() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let alices = unlocked(&ctx, "alice").await;

    let stopping = ctx.gates.holds.hold(holds::REMOVAL_STOPPING, "alice");
    let mut removing = spawn_send(&ctx, &alices, removal("alice"));
    reached(&stopping, &mut removing).await;
    let standing = waits_and_has_not_returned(&ctx, "alice", "the stand at a join's end", || {
        let stands = ctx.stands.clone();
        tokio::spawn(async move { stands.stands_under_lock("alice").await })
    })
    .await;
    stopping.release();
    let removed = removing.await.unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "the removal: {removed:?}");
    assert!(!standing.await.unwrap(), "the stand answers that she stands");
    assert!(ctx.runtime.person_standing("alice").is_none(), "the table holds a standing of hers after her removal");
}

/// **A shutdown waits for an unlock and leaves no store.** With alice's unlock held, the
/// shutdown waits on her lock and does not return, and a lock on request asked meanwhile is
/// answered that the daemon is shutting down, with no wait; released, the registry holds no
/// store for anyone, the table holds no person, and an unlock asked after is refused with
/// nothing installed.
#[tokio::test]
async fn a_shutdown_waits_for_an_unlock_and_leaves_no_store() {
    let temp = a_base();
    let daemon = Arc::new(created_then_booted(temp.path(), &["alice", "bob"]).await);
    let ctx = daemon.agent_context();
    drop(unlocked(&ctx, "bob").await);

    let restore = ctx.gates.holds.hold(holds::RESTORE, "alice");
    let mut unlocking = spawn_send(&ctx, &conn(), unlock_request("alice"));
    reached(&restore, &mut unlocking).await;
    let shutting = waits_and_has_not_returned(&ctx, "alice", "the shutdown", || {
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move { daemon.shutdown().await })
    })
    .await;
    let asked = returns_without_waiting(&ctx, "alice", "a lock on request during the shutdown", || spawn_lock(&ctx, "alice")).await;
    assert_eq!(asked, Err(Refused::ShuttingDown), "a lock on request during the shutdown");
    restore.release();
    let unlocked_answer = unlocking.await.unwrap();
    assert!(matches!(unlocked_answer, UserResponse::UnlockOk { .. }), "the unlock that held its lock finishes: {unlocked_answer:?}");
    shutting.await.unwrap();
    assert!(ctx.users.ids().is_empty(), "a store is resident after the shutdown: {:?}", ctx.users.ids());
    assert!(ctx.runtime.reachability().people().is_empty(), "a person stands after the shutdown");

    let after = send(&ctx, &conn(), unlock_request("alice")).await;
    assert!(matches!(after, UserResponse::Error { .. }), "an unlock after the shutdown: {after:?}");
    assert!(ctx.users.get("alice").is_none(), "an unlock after the shutdown installed a store");
}

/// **A door makes no lock for a name the device does not hold.** Carol is a name the rule
/// accepts and the device's list does not hold. The unlock state answers for her what it
/// answers for alice, here and locked; a lock on request takes no lock for her and closes
/// nothing, and its door answers as for a locked person; after both no lock and no entry of
/// the runtime's read locks exists for her. A create of a name `core/device` refuses leaves
/// no entry for it.
#[tokio::test]
async fn a_door_makes_no_lock_for_a_name_the_device_does_not_hold() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let state = |user: &str| UserRequest::GetUnlockState { user_id: user.into() };
    let alices = send(&ctx, &conn(), state("alice")).await;
    let carols = send(&ctx, &conn(), state("carol")).await;
    assert!(matches!(carols, UserResponse::UnlockState { .. }), "the unlock state for carol: {carols:?}");
    assert_eq!(format!("{carols:?}"), format!("{alices:?}"), "carol's answer differs from a person here who is locked");
    assert_eq!(lock_on_request(ctx.residence(), "carol", &custody_window::Asking::NoSession).await, Err(Refused::NotHere), "a lock on request for carol");
    assert!(!ctx.gates.has_lock_for("carol"), "a lock was made for a name the device does not hold");
    let at_the_door = send(&ctx, &a_session_for(&ctx, "carol"), UserRequest::LockCustody { user_id: "carol".into() }).await;
    assert!(matches!(at_the_door, UserResponse::CustodyLocked), "the lock on request's door for carol: {at_the_door:?}");
    assert!(!ctx.gates.has_lock_for("carol"), "the lock on request's door made a lock for carol");
    assert!(!ctx.runtime.holds_a_read_lock_for("carol"), "an entry of the read locks was made for carol");

    let weak = UserRequest::CreateUser { user_id: "dave".into(), passphrase: SecretText::new("short") };
    let refused = send(&ctx, &conn(), weak).await;
    assert!(matches!(refused, UserResponse::WeakCredential { .. }), "the create: {refused:?}");
    assert!(!ctx.gates.has_lock_for("dave"), "a create refused inside core/device left a lock for its name");
}

/// **A call waiting behind a removal installs nothing and leaves no lock.** With alice's
/// removal held before anything of hers is stopped, her unlock waits on her lock; released,
/// the removal returns, the unlock is refused, no store is resident for her, the session the
/// unlock made is gone and no lock exists for her name. Then the clock's: bob is open and
/// his window has passed; a pass of the clock names him, and with his removal held, the
/// pass's close of him waits on his lock; released, the removal returns, the pass closes nothing of his, and no lock
/// exists for his name.
#[tokio::test]
async fn a_call_waiting_behind_a_removal_installs_nothing_and_leaves_no_lock() {
    let temp = a_base();
    let daemon = Arc::new(created_then_booted(temp.path(), &["alice", "bob"]).await);
    let ctx = daemon.agent_context();
    let alices = unlocked(&ctx, "alice").await;

    let stopping = ctx.gates.holds.hold(holds::REMOVAL_STOPPING, "alice");
    let mut removing = spawn_send(&ctx, &alices, removal("alice"));
    reached(&stopping, &mut removing).await;
    let unlocking = waits_and_has_not_returned(&ctx, "alice", "the unlock", || spawn_send(&ctx, &conn(), unlock_request("alice"))).await;
    stopping.release();
    let removed = removing.await.unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "the removal: {removed:?}");
    let unlocked_answer = unlocking.await.unwrap();
    assert!(matches!(unlocked_answer, UserResponse::Error { .. }), "the unlock behind the removal: {unlocked_answer:?}");
    assert!(ctx.users.get("alice").is_none(), "a store is resident for her");
    assert!(
        !ctx.sessions.read().unwrap().values().any(|s| s.user_id == "alice"),
        "the session the unlock made outlived it"
    );
    assert!(!ctx.gates.has_lock_for("alice"), "a lock exists for her name");

    let bobs = unlocked(&ctx, "bob").await;
    let now = kotton_common::time::now_secs();
    assert!(ctx.runtime.custody().set_open_until("bob", now - 1), "bob's window is set to have passed");
    let asked = ctx.gates.holds.hold(holds::PASS_ASKED, "");
    let mut passing = {
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move { daemon.close_expired_custody(now).await })
    };
    reached(&asked, &mut passing).await;
    let stopping = ctx.gates.holds.hold(holds::REMOVAL_STOPPING, "bob");
    let mut removing = spawn_send(&ctx, &bobs, removal("bob"));
    reached(&stopping, &mut removing).await;
    let n = waits(&ctx, "bob") + 1;
    asked.release();
    tokio::select! {
        () = ctx.gates.holds.waited_on("bob", n) => {}
        returned = &mut passing => panic!("the clock's pass returned while bob's removal was held: {returned:?}"),
    }
    assert!(!passing.is_finished(), "the clock's pass returned while bob's removal was held");
    stopping.release();
    let removed = removing.await.unwrap();
    assert!(matches!(removed, UserResponse::UserLoggedOut), "bob's removal: {removed:?}");
    let closed_by_the_pass = passing.await.unwrap();
    assert!(closed_by_the_pass.is_empty(), "the pass behind bob's removal closed something: {closed_by_the_pass:?}");
    assert!(ctx.users.get("bob").is_none(), "a store is resident for bob");
    assert!(!ctx.gates.has_lock_for("bob"), "a lock exists for bob's name after the clock's pass");
}

/// **A list that cannot be read skips no close and changes nothing else.** Alice is open,
/// and the device's list of people is made unreadable. Her removal is refused, saying the
/// list could not be read, and changes nothing: she is still open and on the list. A lock
/// on request for her closes her: custody holds nothing of hers and no keyed store is
/// resident for her. The list read again, she is on it.
#[tokio::test]
async fn a_list_that_cannot_be_read_skips_no_close_and_changes_nothing_else() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let alices = unlocked(&ctx, "alice").await;
    let list = ctx.base.join("system").join("users.json");
    let as_it_was = std::fs::read(&list).unwrap();
    std::fs::write(&list, b"{").unwrap();

    let refused = send(&ctx, &alices, removal("alice")).await;
    let UserResponse::Error { message } = &refused else { panic!("the removal over an unread list: {refused:?}") };
    assert!(message.contains("could not be read"), "the removal over an unread list: {message}");
    assert!(ctx.runtime.custody().is_unlocked_for("alice"), "a removal refused closed alice");
    assert!(keyed(&ctx, "alice"), "a removal refused took her store");

    assert_eq!(lock_on_request(ctx.residence(), "alice", &custody_window::Asking::NoSession).await, Ok(true), "a lock on request over an unread list");
    closed(&ctx, "alice");

    std::fs::write(&list, &as_it_was).unwrap();
    assert!(custody_window::registered_exactly(&ctx.base, "alice"), "the device's list lost alice");
}

/// **That nothing of a person is kept here is said only to that person's own session.**
/// Alice is created and unlocked, then locked on request, and her copy removed: the device
/// keeps nothing of hers. On her connection the unlock state says nothing is kept; on a
/// connection holding no session, and on bob's, it reads as locked, as for anyone who is.
/// While her copy stands, her own connection reads locked.
#[tokio::test]
async fn that_nothing_is_kept_is_said_only_to_the_persons_own_session() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice", "bob"]).await;
    let ctx = daemon.agent_context();
    let alices = unlocked(&ctx, "alice").await;
    let bobs = unlocked(&ctx, "bob").await;
    let locked = send(&ctx, &alices, UserRequest::LockCustody { user_id: "alice".into() }).await;
    assert!(matches!(locked, UserResponse::CustodyLocked), "the lock on request: {locked:?}");
    let custody = |answer: UserResponse| match answer {
        UserResponse::UnlockState { custody, .. } => custody,
        other => panic!("the unlock state: {other:?}"),
    };
    let state = || UserRequest::GetUnlockState { user_id: "alice".into() };
    assert_eq!(custody(send(&ctx, &alices, state()).await), kotton_wire::ipc::CustodyState::Locked, "her copy stands");

    std::fs::remove_file(temp.path().join("users").join("alice").join("vault.json")).expect("her copy is removed");
    assert_eq!(
        custody(send(&ctx, &alices, state()).await),
        kotton_wire::ipc::CustodyState::NothingKept,
        "her own session is not told that nothing of hers is kept"
    );
    for (who, conn) in [("no session", conn()), ("bob's session", bobs)] {
        assert_eq!(
            custody(send(&ctx, &conn, state()).await),
            kotton_wire::ipc::CustodyState::Locked,
            "{who} is told what this device keeps of alice"
        );
    }
}

/// **The files a person has open outside are looked at once more before their keys close, once a
/// close.** A read of the unlock state with nothing due asks for no look. A lock on request comes to
/// the look with custody holding her and her store keyed, and so does a close by time, once
/// each; neither comes to it again before it returns.
#[tokio::test]
async fn a_close_looks_once_more_while_the_keys_are_there_and_a_read_does_not() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), &["alice"]).await;
    let ctx = daemon.agent_context();
    for by_time in [false, true] {
        drop(unlocked(&ctx, "alice").await);
        let looking = ctx.gates.holds.hold(holds::CLOSE_LOOKING, "alice");
        let read = tokio::select! {
            read = custody_window::answered_after_close(ctx.residence(), "alice") => read,
            () = looking.reached() => panic!("a read with nothing due came to the look"),
        };
        assert!(read.is_ok_and(|(open_until, _)| open_until.is_some()), "she is open");

        let mut closing = if by_time {
            let now = kotton_common::time::now_secs();
            assert!(ctx.runtime.custody().set_open_until("alice", now - 1));
            let ctx = ctx.clone();
            tokio::spawn(async move { custody_window::answered_after_close(ctx.residence(), "alice").await.map(|(open, _)| open.is_none()) })
        } else {
            spawn_lock(&ctx, "alice")
        };
        reached(&looking, &mut closing).await;
        assert!(keyed(&ctx, "alice"), "by time: {by_time}: her store was closed before the look");
        if !by_time {
            assert!(ctx.runtime.custody().is_unlocked_for("alice"), "custody was closed before the look");
        }
        let again = ctx.gates.holds.hold(holds::CLOSE_LOOKING, "alice");
        looking.release();
        tokio::select! {
            closed = closing => assert_eq!(closed.unwrap(), Ok(true)),
            () = again.reached() => panic!("one close looked twice"),
        }
        closed(&ctx, "alice");
        tokio::select! {
            read = custody_window::answered_after_close(ctx.residence(), "alice") => {
                assert!(read.is_ok_and(|(open_until, _)| open_until.is_none()), "she is closed");
            }
            () = again.reached() => panic!("a read of somebody closed came to the look"),
        }
    }
}
