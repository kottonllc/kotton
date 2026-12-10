// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who stands on this device's doors, and when: at start, at each unlock door, at a change of
//! lock policy, at a lock on request, at the clock's close, at a removal and at a shutdown.
//!
//! A person stands under their own device key while their unlock is open, or with no end where
//! no sealed copy of theirs is kept here; the node's own key stands for nobody. Each case reads
//! the standing through `DeviceRuntime` and names no key.

use super::*;
use kotton_app::daemon::apps::OccupantHost as _;
use kotton_wire::ipc::{LockMode, StandingState};

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

type Conn = Arc<std::sync::Mutex<Option<ConnSessionData>>>;

/// A platform store that keeps everything ever written to it under a label `keeps` takes: a
/// delete of one is answered and changes nothing. So a person's device key, written to the
/// platform at their create before their sealed copy took it, is still there at the next start.
struct KeepsEverything(kotton_secret::MemorySecrets, fn(&str) -> bool);

impl SecretsStore for KeepsEverything {
    fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
        self.0.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
        self.0.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
        if (self.1)(key) {
            return Ok(());
        }
        self.0.delete_secret(key)
    }
}

/// `people` created at `base` over `secrets`, then the process gone; a daemon booted over the
/// same store, as a restart builds one. It is not served: a case starts what it needs.
async fn created_then_booted(base: &Path, secrets: Arc<dyn SecretsStore>, people: &[&str]) -> DeviceDaemon {
    let runtime = DeviceRuntime::new_with_secrets(base.to_path_buf(), RuntimeConfig::default(), secrets.clone())
        .await
        .unwrap();
    for person in people {
        runtime.create_user(person, PASSPHRASE).await.unwrap();
    }
    drop(runtime);
    booted(base, secrets).await
}

async fn booted(base: &Path, secrets: Arc<dyn SecretsStore>) -> DeviceDaemon {
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    DeviceDaemon::new_with_base_secrets_and_relay(base.to_path_buf(), endpoint, secrets, RelayChoice::None)
        .await
        .expect("the daemon boots")
}

/// The daemon's base, which holds its door. On Unix a directory under `/tmp` the case owns,
/// so the socket's path fits whatever the system's temporary directory is; on Windows the
/// door is a named pipe, and no socket joins the base.
fn a_base() -> tempfile::TempDir {
    #[cfg(unix)]
    let base = tempfile::tempdir_in("/tmp");
    #[cfg(windows)]
    let base = tempfile::TempDir::new();
    base.expect("the case's base is made")
}

fn memory() -> Arc<dyn SecretsStore> {
    Arc::new(kotton_secret::MemorySecrets::default())
}

async fn send(ctx: &AgentContext, conn: &Conn, request: UserRequest) -> UserResponse {
    dispatch::handle_request(ctx, request, kotton_ipc::Caller::anonymous(), conn.clone()).await.unwrap()
}

/// `user_id` unlocked at `UnlockWithPin`, on a connection of its own, which it returns.
async fn unlocked(ctx: &AgentContext, user_id: &str) -> Conn {
    let conn: Conn = Arc::new(std::sync::Mutex::new(None));
    let unlock = UserRequest::UnlockWithPin {
        user_id: user_id.into(),
        pin: kotton_wire::ipc::SecretText::new(PASSPHRASE),
        repair: false,
    };
    match send(ctx, &conn, unlock).await {
        UserResponse::UnlockOk { .. } => conn,
        other => panic!("{user_id} does not unlock: {other:?}"),
    }
}

/// The lock screen's door: `OccupantHost::unlock_with_pin`.
async fn unlocked_at_the_lock_screen(ctx: &AgentContext, user_id: &str) {
    let host = occupant_host::occupant_host(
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
    host.unlock_with_pin(user_id, PASSPHRASE).await.expect("the lock screen opens");
}

/// The time custody holds `user_id` open until, as their standing must read it.
fn open_until(ctx: &AgentContext, user_id: &str) -> i64 {
    ctx.runtime.custody().open_until(user_id).expect("custody holds them open")
}

fn standing_id(ctx: &AgentContext, user_id: &str) -> Option<u64> {
    ctx.runtime.person_standing(user_id).map(|s| s.id)
}

/// **Nobody with a sealed copy stands at start.** Alice was created here, and the platform's
/// store still holds every entry ever written for her, her device key's among them; at the
/// daemon's start she stands on nothing, since custody holds nothing of hers until she
/// unlocks, and she stands once she does. Bob, kept here with no sealed copy, as a device
/// that joined keeps a person, stands from the start with no end.
#[tokio::test]
async fn nobody_with_a_sealed_copy_stands_at_start() {
    let temp = a_base();
    let daemon = alice_and_a_joined_bob_started(temp.path(), |_| true).await;
    let ctx = daemon.agent_context();
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "alice stands at start");
    assert_eq!(ctx.runtime.standing_state("bob"), StandingState::NoEnd, "bob, with no sealed copy, does not stand at start");
    assert_eq!(ctx.runtime.reachability().people(), vec!["bob".to_string()], "who stands at start");
}

/// Alice and Bob created at `base` over a platform store that keeps every entry ever written
/// under a label `keeps` takes ([`KeepsEverything`]), Bob's sealed copy then removed, as a
/// device that joined him keeps none; the process gone, and a daemon started over the same
/// store, its residents stood.
async fn alice_and_a_joined_bob_started(base: &Path, keeps: fn(&str) -> bool) -> DeviceDaemon {
    let secrets: Arc<dyn SecretsStore> = Arc::new(KeepsEverything(kotton_secret::MemorySecrets::default(), keeps));
    let runtime = DeviceRuntime::new_with_secrets(base.to_path_buf(), RuntimeConfig::default(), secrets.clone())
        .await
        .unwrap();
    runtime.create_user("alice", PASSPHRASE).await.unwrap();
    runtime.create_user("bob", PASSPHRASE).await.unwrap();
    assert!(kotton_identity::provisioning::remove_sealed_copy(&runtime, "bob").unwrap(), "bob's copy, the premise");
    drop(runtime);
    let daemon = booted(base, secrets).await;
    daemon.stand_residents().await;
    daemon
}

/// **An unlock at either door arms and stands.** In one run at `UnlockWithPin` and in its own
/// run at the lock screen's door: after the unlock the person stands, and their standing's
/// time is the window custody holds them open for. A second unlock while they stand leaves
/// the standing's identity as it was, and its time the window's.
#[tokio::test]
async fn an_unlock_at_either_door_arms_and_stands() {
    for door in ["UnlockWithPin", "the lock screen"] {
        let temp = a_base();
        let daemon = created_then_booted(temp.path(), memory(), &["alice"]).await;
        let ctx = daemon.agent_context();
        assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "at {door}: the premise");
        let unlock = || async {
            match door {
                "UnlockWithPin" => drop(unlocked(&ctx, "alice").await),
                _ => unlocked_at_the_lock_screen(&ctx, "alice").await,
            }
        };
        unlock().await;
        assert_eq!(
            ctx.runtime.standing_state("alice"),
            StandingState::Until { until: open_until(&ctx, "alice") },
            "at {door}: she does not stand until her window's end"
        );
        let first = standing_id(&ctx, "alice").unwrap();
        unlock().await;
        assert_eq!(standing_id(&ctx, "alice"), Some(first), "at {door}: a second unlock gave her standing another identity");
        assert_eq!(ctx.runtime.standing_state("alice"), StandingState::Until { until: open_until(&ctx, "alice") }, "at {door}");
    }
}

/// **A policy given no credential narrows and never widens.** With alice open, a policy that
/// sets a longer window and carries no credential leaves custody's deadline and her
/// standing's time where they were; a shorter one moves both earlier, to one time; a policy
/// that seals under a credential arms her window from its own length.
#[tokio::test]
async fn a_policy_given_no_credential_narrows_and_never_widens() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), memory(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let conn = unlocked(&ctx, "alice").await;
    let policy = |minutes: u32, pin: Option<&str>| UserRequest::SetLockPolicy {
        user_id: "alice".into(),
        mode: if pin.is_some() { LockMode::Passphrase } else { LockMode::None },
        auto_lock_minutes: minutes,
        pin: pin.map(kotton_wire::ipc::SecretText::new),
    };
    let before = open_until(&ctx, "alice");

    let longer = u32::try_from((before - kotton_common::time::now_secs()) / 60 + 600).unwrap();
    assert!(matches!(send(&ctx, &conn, policy(longer, None)).await, UserResponse::LockPolicySet));
    assert_eq!(open_until(&ctx, "alice"), before, "a policy given no credential widened custody's window");
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::Until { until: before }, "it widened her standing");

    assert!(matches!(send(&ctx, &conn, policy(1, None)).await, UserResponse::LockPolicySet));
    let narrowed = open_until(&ctx, "alice");
    assert!(narrowed < before, "a shorter policy did not narrow custody's window");
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::Until { until: narrowed }, "her standing kept the wider time");

    assert!(matches!(send(&ctx, &conn, policy(longer, Some(PASSPHRASE))).await, UserResponse::LockPolicySet));
    let armed = open_until(&ctx, "alice");
    assert!(armed > narrowed, "a policy sealed under a credential did not arm");
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::Until { until: armed });
}

/// **A lock on request ends the standing.** Alice stands; `LockCustody`; when it returns she
/// stands on nothing, and a connection admitted under her standing before the lock is given no
/// handler. A second unlock while she stands
/// leaves a connection admitted before it served. A lock on request of a person with no
/// sealed copy here changes nothing of their standing.
#[tokio::test]
async fn a_lock_on_request_ends_the_standing() {
    let temp = a_base();
    let daemon = alice_and_a_joined_bob_started(temp.path(), |label| label.ends_with(":bob")).await;
    let ctx = daemon.agent_context();
    let conn = unlocked(&ctx, "alice").await;
    let held = ctx.runtime.person_standing("alice").expect("alice stands");
    let reach = Arc::clone(ctx.runtime.reachability());
    let door = (reach.doors())();

    unlocked(&ctx, "alice").await;
    assert!(reach.handler_for(&held.public, Some(held.id)).is_some(), "a second unlock let a connection admitted before go");
    assert!(Arc::ptr_eq(&door, &(reach.doors())()), "a second unlock built the kept door again");

    let locked = send(&ctx, &conn, UserRequest::LockCustody { user_id: "alice".into() }).await;
    assert!(matches!(locked, UserResponse::CustodyLocked), "the lock: {locked:?}");
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "she stands after the lock");
    assert!(reach.handler_for(&held.public, Some(held.id)).is_none(), "a connection held from before the lock is served");
    assert!(!Arc::ptr_eq(&door, &(reach.doors())()), "the kept door after the lock is the one that answered under her key");

    // Bob with no sealed copy here stands with no end, and a lock asks nothing of it.
    assert_eq!(ctx.runtime.standing_state("bob"), StandingState::NoEnd, "the premise");
    let bobs = standing_id(&ctx, "bob");
    let bob_conn: Conn = Arc::new(std::sync::Mutex::new(None));
    send(&ctx, &bob_conn, UserRequest::LockCustody { user_id: "bob".into() }).await;
    assert_eq!(ctx.runtime.standing_state("bob"), StandingState::NoEnd);
    assert_eq!(standing_id(&ctx, "bob"), bobs, "a lock on request moved a standing with no end");
}

/// **The clock ends the standing at the close.** Custody's deadline is set in the past and
/// the table is not told; a read meets it, and a pass runs. When the pass returns, before the
/// listener's timer could run, alice stands on nothing. In a second run, with no pass and no
/// read, her standing's time passes with the listener running, and its timer lets her go.
#[tokio::test]
async fn the_clock_ends_the_standing_at_the_close() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), memory(), &["alice"]).await;
    let ctx = daemon.agent_context();
    unlocked(&ctx, "alice").await;
    let now = kotton_common::time::now_secs();
    assert!(ctx.runtime.custody().set_open_until("alice", now - 1));
    assert!(matches!(ctx.runtime.standing_state("alice"), StandingState::Until { until } if until > now), "the table was told");
    assert!(ctx.runtime.device_public_key("alice").is_none(), "a read past the deadline answered her key");
    let closed = daemon.close_expired_custody(now).await;
    assert_eq!(closed, vec!["alice".to_string()], "the pass closed her");
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "she stands when the pass returns");

    let temp = a_base();
    let daemon = Arc::new(created_then_booted(temp.path(), memory(), &["alice"]).await);
    let ctx = daemon.agent_context();
    daemon.start_peer_listener_background(0).await.expect("the listener binds");
    unlocked(&ctx, "alice").await;
    assert!(ctx.runtime.custody().set_open_until("alice", kotton_common::time::now_secs() + 1));
    ctx.runtime.person_window_moved("alice");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while ctx.runtime.standing_state("alice") != StandingState::NotStanding {
        assert!(std::time::Instant::now() < deadline, "the listener's timer did not let her go");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// **A standing is first in a door with its rows.** Alice pairs a device here; at the moment
/// her stand seeds her standing, no door answers under her key unless her set already holds
/// that device's key, and once she stands it does.
#[tokio::test]
async fn a_standing_is_first_in_a_door_with_its_rows() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), memory(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let paired = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let paired = VerifyingKey::from_bytes(&paired.verifying_key().to_bytes()).unwrap();
    daemon.insert_paired_node("alice", paired, "127.0.0.1:9".parse().unwrap()).await.unwrap();
    assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "the premise");

    let seeding = ctx.gates.holds.hold(custody_window::holds::STAND_SEEDING, "alice");
    let opening = tokio::spawn({
        let ctx = daemon.agent_context();
        async move { drop(unlocked(&ctx, "alice").await) }
    });
    seeding.reached().await;
    let standing = ctx.runtime.person_standing("alice").expect("registered before its seed");
    let in_a_door = ctx.runtime.reachability().handler_for(&standing.public, Some(standing.id)).is_some();
    let seeded = ctx.runtime.set_for("alice").unwrap().read().unwrap().contains(&paired);
    seeding.release();
    opening.await.unwrap();
    assert!(!in_a_door || seeded, "a door answered under her key before her set held her rows");
    assert!(ctx.runtime.set_for("alice").unwrap().read().unwrap().contains(&paired), "her set holds her paired device");
}

/// **A removal and a shutdown let go first.** A removed person stands on nothing before
/// anything of theirs is stopped or removed, and the runtime keeps no read lock of theirs once
/// the removal returns; after a shutdown the table holds no person.
#[tokio::test]
async fn a_removal_and_a_shutdown_let_go_first() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), memory(), &["alice", "bob"]).await;
    let ctx = daemon.agent_context();
    let conn = unlocked(&ctx, "alice").await;
    unlocked(&ctx, "bob").await;
    assert!(ctx.runtime.holds_a_read_lock_for("alice"), "the premise");

    let stopping = ctx.gates.holds.hold(custody_window::holds::REMOVAL_STOPPING, "alice");
    let removing = tokio::spawn({
        let (ctx, conn) = (daemon.agent_context(), conn.clone());
        async move { send(&ctx, &conn, UserRequest::LogoutUser { user_id: "alice".into() }).await }
    });
    stopping.reached().await;
    let standing_while_removed = ctx.runtime.standing_state("alice");
    let resident_while_removed = ctx.users.get("alice").is_some();
    stopping.release();
    let removed = removing.await.unwrap();
    assert!(!matches!(removed, UserResponse::Error { .. }), "the removal: {removed:?}");
    assert!(resident_while_removed, "her stores were removed before the hold: the hold is not before them");
    assert_eq!(standing_while_removed, StandingState::NotStanding, "she stood while her stores were removed");
    assert!(!ctx.runtime.holds_a_read_lock_for("alice"), "a read lock of hers outlived her removal");

    assert_eq!(ctx.runtime.reachability().people(), vec!["bob".to_string()]);
    daemon.shutdown().await;
    assert!(ctx.runtime.reachability().people().is_empty(), "a person stands after the shutdown");
}

/// **Status says who is answered.** The daemon's unlock state carries the standing in each
/// state a person reaches here: locked and not answered; open and answered until the window's
/// end; open and not answered, read from the table and not from custody; kept with no sealed
/// copy and answered with no end.
#[tokio::test]
async fn status_says_who_is_answered() {
    let temp = a_base();
    let daemon = alice_and_a_joined_bob_started(temp.path(), |label| label.ends_with(":bob")).await;
    let ctx = daemon.agent_context();
    let state = |user: &'static str| {
        let ctx = daemon.agent_context();
        async move {
            let conn: Conn = Arc::new(std::sync::Mutex::new(None));
            match send(&ctx, &conn, UserRequest::GetUnlockState { user_id: user.into() }).await {
                UserResponse::UnlockState { standing, .. } => standing,
                other => panic!("the unlock state: {other:?}"),
            }
        }
    };
    assert_eq!(state("alice").await, Some(StandingState::NotStanding), "locked");
    unlocked(&ctx, "alice").await;
    assert_eq!(state("alice").await, Some(StandingState::Until { until: open_until(&ctx, "alice") }), "open");
    // She leaves the table while custody holds her open: what is answered is the table's.
    ctx.runtime.person_leaves("alice");
    assert!(ctx.runtime.custody().open_until("alice").is_some(), "the premise: custody holds her open");
    assert_eq!(state("alice").await, Some(StandingState::NotStanding), "open, and not answered");
    assert_eq!(state("bob").await, Some(StandingState::NoEnd), "no sealed copy");
}

/// **A handler serves one person.** Alice and Bob each pair one device's key; a request to
/// Alice's standing that names Bob is refused in the words a key with no row is answered,
/// before any row of Bob's is read, though his own standing answers it.
#[tokio::test]
async fn a_handler_refuses_a_request_that_names_another_person() {
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), memory(), &["alice", "bob"]).await;
    let ctx = daemon.agent_context();
    unlocked(&ctx, "alice").await;
    unlocked(&ctx, "bob").await;
    let device = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
    let device = VerifyingKey::from_bytes(&device.verifying_key().to_bytes()).unwrap();
    for person in ["alice", "bob"] {
        daemon.insert_paired_node(person, device, "127.0.0.1:9".parse().unwrap()).await.unwrap();
    }
    let from = kotton_peer::door::Peer::Key(kotton_crypto::did::DidKeyMethod::from_public_key(&device).to_string());
    let naming_bob = || PeerRequest::ListFiles { user_id: "bob".into(), prefix: String::new() };
    let shared = Arc::new(daemon.agent_context());
    let alices = standing::peer_context_for(&shared, "alice").expect("alice stands");
    let bobs = standing::peer_context_for(&shared, "bob").expect("bob stands");
    let no_row = "peer not authorized for this user";
    let at_bobs = serve_peer_request(&bobs, &ctx, &from, naming_bob()).await;
    assert!(!matches!(&at_bobs, UserResponse::Error { message } if message == no_row), "the premise, bob's own standing: {at_bobs:?}");
    let at_alices = serve_peer_request(&alices, &ctx, &from, naming_bob()).await;
    assert!(
        matches!(&at_alices, UserResponse::Error { message } if message == no_row),
        "alice's standing answered a request naming bob: {at_alices:?}"
    );
}

/// **A person whose key does not read reads, and does not pin.** Alice's unlock is open and
/// her device key no longer reads here: `pin list`, `status` and `drive list` answer, with this
/// device named by nothing, and `pin` is refused, since it writes under her key.
#[tokio::test]
async fn a_person_whose_key_does_not_read_reads_and_does_not_pin() {
    use kotton_wire::ipc::{PinScope, PinValue};
    let temp = a_base();
    let daemon = created_then_booted(temp.path(), memory(), &["alice"]).await;
    let ctx = daemon.agent_context();
    let conn = unlocked(&ctx, "alice").await;
    ctx.runtime.forget_device_key_of("alice").unwrap();
    assert!(ctx.runtime.device_public_key("alice").is_none(), "the premise: her key does not read");
    assert!(ctx.runtime.custody().open_until("alice").is_some(), "the premise: her unlock is open");

    let pins = send(&ctx, &conn, UserRequest::PinList { user_id: "alice".into() }).await;
    assert!(matches!(pins, UserResponse::Pins { .. }), "pin list: {pins:?}");
    let status = send(&ctx, &conn, UserRequest::Status { user_id: "alice".into() }).await;
    assert!(matches!(status, UserResponse::Status { .. }), "status: {status:?}");
    let drives = send(&ctx, &conn, UserRequest::DriveList { user_id: "alice".into() }).await;
    assert!(matches!(drives, UserResponse::Drives { .. }), "drive list: {drives:?}");
    let pin = send(
        &ctx,
        &conn,
        UserRequest::PinSet { user_id: "alice".into(), scope: PinScope::Default, value: Some(PinValue::OnDemand) },
    )
    .await;
    assert!(
        matches!(&pin, UserResponse::Error { message } if message == kotton_device::users::NO_DEVICE_KEY),
        "pin: {pin:?}"
    );
}

/// **A standing no handler can be built for is withdrawn.** A person whose key reads here and
/// whose name the daemon's peer verbs do not read as a person's is registered under their key,
/// and no handler can be built for them: the stand answers `false`, and they stand on nothing,
/// in no door and holding no reservation, rather than registered and served nothing.
#[tokio::test]
async fn a_standing_no_handler_is_built_for_is_withdrawn() {
    let temp = a_base();
    let secrets: Arc<dyn SecretsStore> =
        Arc::new(KeepsEverything(kotton_secret::MemorySecrets::default(), |label| label.ends_with(":Zed")));
    let runtime = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), RuntimeConfig::default(), secrets.clone())
        .await
        .unwrap();
    runtime.create_user("Zed", PASSPHRASE).await.unwrap();
    assert!(kotton_identity::provisioning::remove_sealed_copy(&runtime, "Zed").unwrap(), "the premise: no sealed copy");
    drop(runtime);
    let daemon = booted(temp.path(), secrets).await;
    let shared = Arc::new(daemon.agent_context());
    assert!(crate::device_users::UserId::parse("Zed").is_err(), "the premise: no handler can be built for Zed");
    assert!(shared.runtime.device_public_key("Zed").is_some(), "the premise: Zed's key reads here");

    assert!(!standing::stands(&shared, "Zed").await, "a standing with no handler was answered as standing");
    assert_eq!(shared.runtime.standing_state("Zed"), StandingState::NotStanding, "Zed is left registered and unserved");
    assert!(!shared.runtime.reachability().people().iter().any(|p| p == "Zed"), "Zed is in the table");
}
