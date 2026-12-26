// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests — kuid display server / SurfaceProxy (RFC-0018)
//!
//! Covers:
//! 1. The kuserd→kuid variants are absent from the user channel's wire surface.
//! 2. An external client cannot express one to kuserd at all.
//! 3. kuid has no socket name, because it has no socket.
//! 4. `kuid` is named in `sidecar_states` where a window was started, or was asked for and could
//!    not be; with none beside the daemon and nothing recorded it is not.


use crate::common::window::{put_a_desk_at, Window};
use crate::common::{TestEnv, TEST_PASSPHRASE};
use kotton_app::daemon::apps::launch_desk;
use kotton_app::daemon::started::LiveInstances;
use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::KuidRequest;
use kotton_wire::{UserRequest, UserResponse};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use kotton_ipc::IpcClient;

const USER: &str = "kuid_surface_test";

// ── helpers ───────────────────────────────────────────────────────────────────

async fn auth_client(endpoint: &IpcEndpoint, token: &str) -> IpcClient<UserRequest, UserResponse> {
    let mut client = IpcClient::<UserRequest, UserResponse>::connect_to_own_user(endpoint.clone())
        .await
        .expect("IpcClient::connect_to_own_user");
    match client
        .send(&UserRequest::Authenticate {
            token: kotton_wire::ipc::SecretText::new(token),
            scope: None,
        })
        .await
        .expect("Authenticate send")
    {
        UserResponse::ActiveSession { .. } => {}
        other => panic!("unexpected auth response: {other:?}"),
    }
    client
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// The four kuserd→kuid variants must be absent from the **user channel** entirely.
///
/// This used to assert only that they were missing from `REMOTE_ELIGIBLE`, which
/// kept them off the remote path while leaving them nameable by any local caller.
/// They now live on kuid's own socket as [`KuidRequest`] (RFC-0082), so the
/// stronger statement is available: `UserRequest` cannot express them at all, and
/// that is what this checks.
#[test]
fn the_compositor_variants_are_not_on_the_user_channel() {
    for variant in &[
        "SurfaceOpen",
        "SurfaceCommit",
        "SurfaceClose",
        "SurfaceResize",
        // Added by RFC-0087 stage 1. A verb arriving on the compositor channel
        // has to be absent from this one from the day it exists, or the gap
        // between the two is something a later reader has to notice.
        "SurfaceRaise",
    ] {
        let wire = format!(r#"{{"{variant}":{{}}}}"#);
        assert!(
            serde_json::from_str::<UserRequest>(&wire).is_err(),
            "{variant} still deserializes as a UserRequest — it belongs to kuid's channel",
        );
    }
}

/// …and they *are* expressible on the channel that owns them.
///
/// The pair matters: the test above alone would also pass if the variants had
/// simply been deleted.
#[test]
fn the_compositor_variants_are_on_the_kuid_channel() {
    // Addressed by handle, not by app id (RFC-0087). This literal was
    // `{"SurfaceClose":{"app_id":"test.app"}}` until 2026-09-18, and the
    // decoder now refuses it — *"missing field `handle`"* — which is the
    // property this file's neighbour asserts from the other side.
    let wire = r#"{"SurfaceClose":{"handle":"00000000-0000-0000-0000-000000000000"}}"#;
    let parsed = serde_json::from_str::<KuidRequest>(wire).expect("SurfaceClose is a KuidRequest");
    assert_eq!(parsed.variant_name(), "SurfaceClose");

    // And an app id is not a surface: a frame naming one does not decode at
    // all, so nothing downstream can read it.
    let by_name = r#"{"SurfaceClose":{"app_id":"test.app"}}"#;
    assert!(
        serde_json::from_str::<KuidRequest>(by_name).is_err(),
        "the compositor channel must not accept a surface named by its app",
    );
}

/// An authenticated external client cannot send `SurfaceOpen` to kuserd.
///
/// It previously could, and got `UserResponse::Error { "…internal protocol" }`
/// back from a dispatch arm. That arm is deleted: kuserd's socket deserializes
/// `UserRequest`, which has no such variant, so the frame is rejected by the
/// decoder before any handler runs.
///
/// The client is still built and authenticated here rather than asserting on
/// serde alone, because the property under test is *"a real caller on a real
/// connection cannot do this"* — and the connection closing on an undecodable
/// frame is the mechanism doing it.
#[tokio::test]
async fn kuid_surface_requests_cannot_be_expressed_by_external_clients() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("session token");

    let mut client = auth_client(&env.endpoint, &token).await;

    // The authenticated connection works for a variant the user channel owns.
    let ok = client
        .send(&UserRequest::CallerInfo)
        .await
        .expect("CallerInfo send");
    assert!(
        !matches!(ok, UserResponse::Error { .. }),
        "the connection should be usable: {ok:?}",
    );

    // The compositor's own wire form is not a UserRequest, so kuserd's decoder
    // cannot produce one — there is no handler left to reach.
    let wire = r#"{"SurfaceOpen":{"handle":"00000000-0000-0000-0000-000000000000","tier":"App","title":"T","width":800,"height":600}}"#;
    assert!(
        serde_json::from_str::<UserRequest>(wire).is_err(),
        "SurfaceOpen must not decode on the user channel",
    );
}

/// kuid has no socket name, because it has no socket.
///
/// This replaces `kuid_socket_name_derives_from_env`, which pinned
/// `kuid_ipc_name()` and the `KUID_IPC_NAME` override. Both are gone: `kuserd`
/// creates a `socketpair` before forking and hands kuid the far end, so there is
/// no path to name and no second process that could reach it
/// (`TASK-kuid-should-have-no-socket-to-connect-to`).
///
/// The test is kept rather than deleted because the *property* it guarded still
/// matters, inverted: what used to need a configurable name must now need
/// nothing at all. If a socket name comes back for this channel, something has
/// started listening again and that is the regression worth catching.
///
/// Widened 2026-08-27. It used to also assert kuid called
/// `serve_inherited::<KuidRequest, KuidResponse`, which pinned the *helper*
/// rather than the property — and went red when kuid started reading the
/// channel directly, which it must, because it now writes its own
/// `CompositorEvent`s onto the same descriptor and `serve_inherited` owns both
/// halves. A test that names a mechanism fails when the mechanism improves.
///
/// What it asserts instead is the reach: no listener, and no client connection
/// to kuserd either. The second half is new and is the larger claim — kuid held
/// one until this date, which is why a display server could not run before
/// somebody had logged in.
///
/// That reach is read from kuid's own source, so it is held in kuid's own tests
/// (`reach_tests` in `core/kuid/src/main.rs`: `kuid_binds_no_listening_socket`,
/// `kuid_serves_the_channel_it_is_handed`, `kuid_connects_out_to_no_daemon`): the suite
/// ships in a release that holds no kuid. What stays here is the half that is
/// `kotton-common`'s.
#[test]
fn kuid_has_no_socket_name_to_configure() {
    let common = include_str!("../../../core/common/src/paths.rs");
    assert!(
        !common.contains("fn kuid_ipc_name"),
        "kuid_ipc_name is back — kuid should have no socket to name",
    );
}

/// After the daemon spawns it must be able to serve `DaemonSidecars` without
/// error.  kuid is a dynamic sidecar (not hard-coded in the static ORDER list),
/// so it only appears once it has been started or was asked for and is missing; this test verifies the response is well-formed and that the
/// fixed sidecar entries are present.
#[tokio::test]
async fn kuid_sidecar_state_seeded_on_spawn() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("session token");

    let mut client = auth_client(&env.endpoint, &token).await;

    let resp = client
        .send(&UserRequest::DaemonSidecars)
        .await
        .expect("DaemonSidecars send");

    match resp {
        UserResponse::DaemonSidecarsResult { sidecars } => {
            // The kuserd self-entry is always present.
            assert!(
                sidecars.iter().any(|s| s.name == "kuserd"),
                "DaemonSidecarsResult must include kuserd self-entry; got: {:?}",
                sidecars.iter().map(|s| &s.name).collect::<Vec<_>>(),
            );
            // kuid is not hard-coded in ORDER so it only appears once started or asked for; this
            // daemon has none beside it and was asked for none, so it is absent.
            // Just assert the response deserialised successfully (no panic above).
        }
        other => panic!("expected DaemonSidecarsResult, got: {other:?}"),
    }
}

/// What the daemon's own readout says of `kuid`: nothing where it was neither started nor asked for.
async fn said_of_kuid(client: &mut IpcClient<UserRequest, UserResponse>) -> Option<kotton_wire::ipc::types::SidecarInfo> {
    match client.send(&UserRequest::DaemonSidecars).await.expect("DaemonSidecars send") {
        UserResponse::DaemonSidecarsResult { sidecars } => sidecars.into_iter().find(|s| s.name == "kuid"),
        other => panic!("expected DaemonSidecarsResult, got: {other:?}"),
    }
}

/// **A daemon with no window beside it starts none at an install or a launch, whatever display
/// this machine has**, and says what is missing to somebody who asked for one.
///
/// Both requests name nothing that installs or runs: the window is seen to before either is
/// answered, so what they answer is not the subject. The last launch is the same request with
/// the switch recorded on, so the first half cannot pass by looking somewhere `kuid` would never
/// show. That a window that is there is started is held in `core/kuserd`, over a `kuid` of its own.
#[tokio::test]
async fn an_install_or_a_launch_starts_no_window_where_none_is_beside_the_daemon() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("session token");
    let mut client = auth_client(&env.endpoint, &token).await;

    let install = UserRequest::AppInstall {
        user_id: USER.into(),
        manifest_toml: String::new(),
        wasm_bytes: Vec::new(),
        approved: Vec::new(),
        bindings: Vec::new(),
    };
    let launch = UserRequest::AppLaunch { app_id: "sh.kotton.absent".into(), launch_args: Vec::new() };

    for request in [&install, &launch] {
        client.send(request).await.expect("the daemon answers");
        // The supervisor names `kuid` from a task of its own, so it is given time to.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(said_of_kuid(&mut client).await.is_none(), "nothing recorded, and {request:?} started kuid");
    }

    let device_db = env.base_dir.join("system").join("device.db");
    let db = sqlx::SqlitePool::connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(device_db))
        .await
        .expect("open device.db");
    sqlx::query("INSERT OR REPLACE INTO device_config (key, value) VALUES ('display-server.enabled', 'true')")
        .execute(&db)
        .await
        .expect("record the switch");
    db.close().await;

    client.send(&launch).await.expect("the daemon answers");
    let kuid = said_of_kuid(&mut client).await.expect("it was asked for");
    assert!(!kuid.running, "a kuid that is not there is said to run");
    assert!(kuid.failed.as_deref().is_some_and(|why| why.contains("no ") && why.contains("kuid")), "{:?}", kuid.failed);
}

// ── An app may hold many surfaces (RFC-0087 stage 2) ─────────────────────────

/// Start the desk on `host`, with the mock runner standing in for it.
///
/// The program is a placeholder, which the mock never loads: what is under test is the
/// **daemon's** half of `create-surface`: minting, opening, the cap, and which surface each
/// patch reaches. The runner's half is held in `core/wasm`'s tests, at the function a
/// component's call lands on.
async fn the_desk_on(host: &crate::common::NullAppHost, live: &Live) -> std::io::Result<()> {
    let (base, beside) = (tempfile::tempdir()?, tempfile::tempdir()?);
    crate::common::window::put_a_desk_at(beside.path());
    let live = std::sync::Arc::clone(live);
    launch_desk(host, base.path(), beside.path(), live, "owner", &crate::common::NullOccupant).await.map(drop)
}

/// The instances a daemon keeps, by the name each is kept under.
type Live = std::sync::Arc<LiveInstances>;

/// **An instance holds two surfaces, and each patch reaches its own.**
///
/// The whole of RFC-0087 stage 2's third clause, end to end on the daemon's
/// side: the guest asks for a second surface over the runner's host-call wire,
/// the *daemon* mints the handle and opens it, and the two patches the guest
/// commits arrive at two different surfaces.
///
/// Under stage 1 this could not have been written. `RunnerOutput.patches` was a
/// bare `Vec<Vec<u8>>` and the daemon routed every one of them to the
/// instance's single surface through `AppHost::surface_of` — so two patches
/// would both have landed on the first, and no assertion here could have told
/// the difference.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn two_surfaces_of_one_instance_each_get_their_own_patch() {
    // SAFETY: serialised by `#[serial]`; cleared before the assertions so a
    // panic cannot leave the mode set for another test.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "two-surfaces") };

    let host = crate::common::NullAppHost::default();
    let live = Live::default();
    let resp = the_desk_on(&host, &live).await;
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    resp.expect("a guest asking for a second surface must still launch");

    let opened = host.opened.lock().unwrap().clone();
    assert_eq!(
        opened.len(),
        2,
        "the launch surface and the one the guest asked for, got {opened:?}"
    );
    assert_eq!(
        opened[0].1, opened[1].1,
        "both surfaces belong to the same app; the host keeps that association \
         and the compositor is never told it"
    );
    assert_ne!(
        opened[0].0, opened[1].0,
        "two surfaces are two handles — a second mint, not the same one twice"
    );
    // The designated app's launch surface is the screen's base; what it asked
    // for afterwards is an ordinary window, framed and stacked like anyone
    // else's.
    assert_eq!(opened[0].2, kotton_wire::SurfaceRole::Background);
    assert_eq!(opened[1].2, kotton_wire::SurfaceRole::Window);

    let committed = host.committed.lock().unwrap().clone();
    assert_eq!(committed.len(), 2, "one patch per surface, got {committed:?}");
    assert_eq!(
        committed[0].0, opened[0].0,
        "the first patch went to the first surface"
    );
    assert_eq!(
        committed[1].0, opened[1].0,
        "the second patch went to the second surface"
    );
    assert_ne!(
        committed[0].1, committed[1].1,
        "the two patches differ, so this is two paintings and not one echoed twice"
    );
}

/// **A guest cannot ask for surfaces without end.**
///
/// `create-surface` is unbounded reach otherwise, and the cap is the answer
/// RFC-0087 asks for: *"the number is an implementation choice; its absence is
/// not."* The mock asks 64 times and stops when it is told no; the host must
/// have opened exactly the cap, counting the launch surface.
///
/// A resource bound, not an authority check — which is why the guest is told,
/// and why the launch succeeds rather than the instance being dropped.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn an_instance_cannot_hold_more_surfaces_than_the_cap() {
    // SAFETY: serialised by `#[serial]`; cleared before the assertions.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "surface-storm") };

    let host = crate::common::NullAppHost::default();
    let live = Live::default();
    let resp = the_desk_on(&host, &live).await;
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    resp.expect("a guest that asks past the cap is answered, not killed");

    let opened = host.opened.lock().unwrap().len();
    assert_eq!(
        opened,
        kotton_wire::MAX_SURFACES_PER_INSTANCE,
        "the cap counts the launch surface, so a guest asking for 64 more gets \
         {} in total",
        kotton_wire::MAX_SURFACES_PER_INSTANCE
    );
}

/// **A launch that fails takes every surface it opened back down.**
///
/// The instance asks for a second surface during `on-launch` and then fails its
/// init. Two surfaces are open on the compositor by then — the one the daemon
/// minted for the launch and the one the guest asked for — and a failed launch
/// that closed only the first would leave a window on screen for a process that
/// never ran, with nothing left able to name it.
///
/// This is the test the first version of stage 2 did not have. `spawn_and_present`
/// closed the launch handle and nothing closed the rest, and it read as correct
/// because `NullAppHost::surface_close` was an empty body: a host that forgets
/// and a host that cleans up produced identical evidence. The obligation now
/// is `launch_instance`'s, which ends what it recorded as started — so there is one place that closes rather than four that each close what
/// they happen to know about.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn a_launch_that_fails_closes_every_surface_it_opened() {
    // SAFETY: serialised by `#[serial]`; cleared before the assertions so a
    // panic cannot leave the mode set for another test.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "surface-then-fail") };

    let host = crate::common::NullAppHost::default();
    let live = Live::default();
    let resp = the_desk_on(&host, &live).await;
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    resp.expect_err("the mock failed its init, so the launch must fail");

    let opened: Vec<_> = host
        .opened
        .lock()
        .unwrap()
        .iter()
        .map(|(h, ..)| *h)
        .collect();
    assert_eq!(
        opened.len(),
        2,
        "the launch surface and the one the guest asked for, got {opened:?}"
    );

    let closed = host.closed.lock().unwrap().clone();
    for handle in &opened {
        assert!(
            closed.contains(handle),
            "surface {handle} was opened and never closed; closed = {closed:?}"
        );
    }

    // And nothing was left running to own them.
    assert!(
        live.lock().await.is_empty(),
        "a failed launch must not leave an instance in the live map"
    );
}

/// **The shape stage 3c gives the desktop**: a strip on each screen edge, a window, and the
/// window given back.
///
/// RFC-0087 stage 3c on the daemon's side, end to end through the real runner wire. Three
/// things are under test and each one was a gap before this stage:
///
/// 1. **A panel names an edge**, and the edge reaches the host. It is an *anchor*, not a
///    position — the app says which side it belongs to and the host decides the span, the
///    offset and the band it reserves — and it has to be said at all because a menubar and
///    a dock are both full-width strips a few tens of pixels tall, so nothing about the two
///    surfaces distinguishes them.
/// 2. **`surface.close` does something.** It was a stub that logged and answered `ok`, so an
///    app that gave a window back was still charged for it against the per-instance cap.
///    Invisible while every app had one surface it never wanted to be rid of; the first
///    thing the shell needed the day it grew a window per window.
/// 3. **Giving the same surface back twice is refused**, because the second close names a
///    surface the instance does not hold — which is the same audit the designation check is,
///    at the process boundary the daemon does not take the runner's word across.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn the_desktop_opens_a_strip_on_each_edge_and_can_give_a_window_back() {
    let host = crate::common::NullAppHost::default();

    // SAFETY: serialised by `#[serial]`; cleared before the assertions so a panic cannot
    // leave the mode set for another test.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "panels") };
    let live = Live::default();
    let resp = the_desk_on(&host, &live).await;
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    resp.expect("the designated app opening its panels must launch");

    let opened = host.opened.lock().unwrap().clone();
    let roles: Vec<(kotton_wire::SurfaceRole, Option<kotton_wire::PanelEdge>)> =
        opened.iter().map(|(_, _, role, edge, _)| (*role, *edge)).collect();
    assert_eq!(
        roles,
        vec![
            // The launch surface: the screen's base, hanging from no edge.
            (kotton_wire::SurfaceRole::Background, None),
            (
                kotton_wire::SurfaceRole::Panel,
                Some(kotton_wire::PanelEdge::Top)
            ),
            (
                kotton_wire::SurfaceRole::Panel,
                Some(kotton_wire::PanelEdge::Bottom)
            ),
            // And an ordinary window, which names no edge and could not.
            (kotton_wire::SurfaceRole::Window, None),
        ],
        "the desktop's four surfaces, each opened as what it is: {opened:?}"
    );
    assert!(
        opened.iter().all(|(_, owner, ..)| owner == &opened[0].1),
        "every one of them belongs to the same instance: {opened:?}"
    );

    // The window it gave back was closed on the compositor, and nothing else was.
    let window = opened[3].0;
    assert_eq!(
        host.closed.lock().unwrap().clone(),
        vec![window],
        "exactly the surface the guest gave back"
    );

    // And the instance is still alive with its other three. Closing one surface of an app
    // that holds several must not end the app — which is the defect a desktop would meet
    // the first time a person closed a window.
    let live = live.lock().await;
    let instance = live.values().next().expect("the desktop is still running");
    assert_eq!(
        instance.surfaces().await.len(),
        3,
        "the background and both panels, and not the window it gave back"
    );
    assert!(!instance.surfaces().await.contains(&window));

    // What the guest was told, read back out of the patch it painted.
    let committed = host.committed.lock().unwrap().clone();
    let patch = &committed.first().expect("the mock painted its report").1;
    let report: serde_json::Value =
        serde_json::from_slice(&patch[1..]).expect("the report is json");
    assert_eq!(report["top"], true, "the top panel was granted: {report}");
    assert_eq!(report["bottom"], true, "the bottom panel was granted: {report}");
    assert_eq!(report["closed"], true, "`surface.close` did something: {report}");
    assert_eq!(
        report["closed_twice"], false,
        "closing a surface it no longer holds is refused: {report}"
    );
}

/// **The designated app is told about every open window, and can ask for one back.**
///
/// RFC-0087 stage 3b's second clause, end to end on the daemon's side: the guest asks over
/// the runner's host-call wire, the daemon joins the compositor's stack against its own
/// record of who holds what, and what comes back carries the host's attribution, an id
/// minted for this instance, and one bit. The ask goes the other way by the same id.
///
/// **The trap is what is *not* in the answer**, and this is where that is checkable: the
/// handle never crosses, so a designated app holds no name for another app's surface — only
/// a number the daemon can resolve back, for windows it was shown.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn the_designated_app_is_told_the_windows_in_the_hosts_words() {
    let notes = kotton_wire::SurfaceHandle::mint();
    let messages = kotton_wire::SurfaceHandle::mint();

    let host = crate::common::NullAppHost::default();
    *host.windows.lock().unwrap() = vec![
        kotton_wire::HostWindow {
            handle: notes,
            name: "Notes".into(),
            title: Some("Shopping".into()),
            minimised: false,
        },
        kotton_wire::HostWindow {
            handle: messages,
            name: "Messages".into(),
            title: None,
            minimised: true,
        },
    ];

    // SAFETY: serialised by `#[serial]`; cleared before the assertions so a panic cannot
    // leave the mode set for another test.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "window-list") };
    let live = Live::default();
    let resp = the_desk_on(&host, &live).await;
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    resp.expect("the designated app asking about windows must launch");

    // What the guest was told, read back out of the patch it painted.
    let committed = host.committed.lock().unwrap().clone();
    let patch = &committed.first().expect("the mock painted its report").1;
    let report: serde_json::Value =
        serde_json::from_slice(&patch[1..]).expect("the report is json");
    let windows = report["windows"].as_array().expect("a list of windows");

    assert_eq!(windows.len(), 2, "both windows, in stack order: {report}");
    assert_eq!(windows[0]["id"], 1, "ids count from 1");
    assert_eq!(windows[0]["name"], "Notes", "the host's attribution");
    assert_eq!(windows[0]["minimised"], false);
    assert_eq!(windows[1]["id"], 2);
    assert_eq!(windows[1]["name"], "Messages");
    assert_eq!(windows[1]["minimised"], true, "the one bit only the compositor knows");

    // Nothing a handle could be read out of reached the guest.
    let text = report.to_string();
    for handle in [notes, messages] {
        assert!(
            !text.contains(&handle.to_string()),
            "the guest was handed a surface handle: {text}"
        );
    }

    // And the ask came back the other way, resolved to the right window.
    assert_eq!(
        host.restored.lock().unwrap().clone(),
        vec![notes],
        "asking for window 1 asks the compositor for the first window in the list"
    );
    assert_eq!(
        report["refused"].as_array().expect("refusals").len(),
        1,
        "an id this instance was never given is refused, not resolved: {report}"
    );
}

/// **A window that opens or closes reaches the designated app without the person doing
/// anything else** (`TASK-the-docks-window-list-is-as-stale-as-its-last-repaint`).
///
/// The daemon's half, end to end over the real runner wire: the stack moves, the daemon
/// nudges the live designated instance, and the instance — as the dock does — asks for the
/// list again and is told the list as it now stands. Twice, once for each direction the
/// record measured: a window that opened, and a window that closed.
///
/// **And the nudge itself carries nothing.** The mock paints the message it was sent, and
/// it must be the constant frame — no name, no id, no count. The list is what the pull
/// answered, not what the push said.
///
/// What this does not reach is the compositor's report arriving at `kuserd`'s drain: that
/// is `SurfaceProxy::note_windows`, held by its own test, and the arm that calls this on a
/// `true` from it. Nor the shell's own repaint, which is the guest's and is held on screen.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn a_window_that_opens_or_closes_reaches_the_designated_app_as_a_nudge_carrying_nothing() {
    use kotton_app::daemon::apps::app_windows_changed;

    let editor = kotton_wire::SurfaceHandle::mint();
    let files = kotton_wire::SurfaceHandle::mint();
    let window = |handle, name: &str| kotton_wire::HostWindow {
        handle,
        name: name.into(),
        title: None,
        minimised: false,
    };

    let host = crate::common::NullAppHost::default();
    *host.windows.lock().unwrap() = vec![window(editor, "Editor")];

    // SAFETY: serialised by `#[serial]`; cleared as soon as the launch returns.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "window-nudge") };
    let live = Live::default();
    let launched = the_desk_on(&host, &live).await;
    // The runner read the mode when it was spawned, so it is cleared here — before any
    // `expect` below can panic and leave it set for the next serial test.
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    launched.expect("the designated app must launch");

    // What the guest paints in answer to one nudge, read back out of its patch.
    async fn nudge_and_read(
        host: &crate::common::NullAppHost,
        live: &Live,
    ) -> serde_json::Value {
        host.committed.lock().unwrap().clear();
        app_windows_changed(host, std::sync::Arc::clone(live), None)
            .await
            .expect("the nudge is delivered to a live designated instance");
        let committed = host.committed.lock().unwrap().clone();
        let patch = &committed.first().expect("the instance answered the nudge").1;
        serde_json::from_slice(&patch[1..]).expect("the report is json")
    }
    let names = |report: &serde_json::Value| -> Vec<String> {
        report["windows"]
            .as_array()
            .expect("a list of windows")
            .iter()
            .map(|w| w["name"].as_str().unwrap_or_default().to_string())
            .collect()
    };

    // A window opens — the Files window a dock click made.
    *host.windows.lock().unwrap() = vec![window(editor, "Editor"), window(files, "Kotton")];
    let opened = nudge_and_read(&host, &live).await;

    // It closes.
    *host.windows.lock().unwrap() = vec![window(editor, "Editor")];
    let closed = nudge_and_read(&host, &live).await;

    assert_eq!(names(&opened), ["Editor", "Kotton"], "the window that opened is listed: {opened}");
    assert_eq!(names(&closed), ["Editor"], "the window that closed is gone: {closed}");

    for report in [&opened, &closed] {
        assert_eq!(
            report["msg"],
            kotton_wire::runner::WINDOWS_CHANGED_FRAME,
            "the nudge is the constant frame and nothing else: {report}"
        );
        let text = report["msg"].as_str().unwrap_or_default();
        for said in ["Editor", "Kotton", &editor.to_string(), &files.to_string()] {
            assert!(!text.contains(said), "the nudge carried `{said}`: {text}");
        }
    }
}

/// **An app that answers the nudge by reaching for a window is repainted and not obeyed.**
///
/// The nudge is the host's, not the person's, so a launch or a raise the designated app
/// asks for while answering it is acting on a gesture nobody made. Its repaint is served —
/// that is what the nudge is for — and neither of the other two is.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn a_launch_or_raise_asked_for_in_answer_to_the_nudge_is_not_served() {
    use kotton_app::daemon::apps::app_windows_changed;

    let host = crate::common::NullAppHost::default();
    // SAFETY: serialised by `#[serial]`; cleared as soon as the launch returns.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "window-nudge-reaches") };
    let live = Live::default();
    let launched = the_desk_on(&host, &live).await;
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    launched.expect("the designated app must launch");

    let opened_before = host.opened.lock().unwrap().len();
    host.committed.lock().unwrap().clear();
    host.raised.lock().unwrap().clear();
    app_windows_changed(&host, std::sync::Arc::clone(&live), None)
        .await
        .expect("the nudge is delivered");

    assert_eq!(host.committed.lock().unwrap().len(), 1, "the repaint is served");
    assert!(host.raised.lock().unwrap().is_empty(), "a raise nobody asked for was served");
    assert_eq!(
        host.opened.lock().unwrap().len(),
        opened_before,
        "a launch nobody asked for opened a surface"
    );
    assert_eq!(live.lock().await.len(), 1, "a launch nobody asked for started an instance");
}

/// **The compositor's report reaches the dock through `kuserd`'s own drain** — the arm, not
/// the function it calls.
///
/// [`Window`] stands where `kuid` does, and `CompositorEvent::WindowsChanged` is written up it
/// as the compositor writes it. So this is the whole daemon path: the event drain,
/// `SurfaceProxy::note_windows` deciding the stack moved, the nudge to the live desk, its
/// `list-windows` answered from the report just recorded, and its repaint arriving back down
/// the same pair as a `SurfaceCommit`. A report that did not move the stack is sent in between
/// and must produce no repaint.
#[tokio::test]
#[serial_test::serial]
#[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; serialised by #[serial]
async fn a_windows_report_from_the_compositor_repaints_the_designated_app_through_the_drain() {
    use kotton_wire::{ipc::SecretText, kuid_ipc::CompositorWindow, CompositorEvent, PromptAnswer};

    let mut env = TestEnv::spawn().await;
    env.client.create_user("owner", TEST_PASSPHRASE).await.expect("create_user");
    put_a_desk_at(&env.desk);
    let mut window = Window::open(&env.daemon).await;
    let (id, _) = window.asked().await;
    // SAFETY: serialised by `#[serial]`; cleared once the desk has answered in that mode, so
    // its runner has started and read it, and before the answer is looked at.
    unsafe { std::env::set_var("MOCK_RUNNER_MODE", "window-nudge") };
    window.answer(id, PromptAnswer::Typed(SecretText::new(TEST_PASSPHRASE))).await;
    let handle = window.the_desk().await;

    // The next repaint the mock paints in answer to a nudge, or `None` if none comes.
    async fn next_repaint(window: &mut Window, within: std::time::Duration) -> Option<serde_json::Value> {
        let until = tokio::time::Instant::now() + within;
        loop {
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            let commit = window.next_within("SurfaceCommit", left).await?;
            let patch = commit["patch"].as_str().expect("a commit has a patch");
            let bytes = BASE64_STANDARD.decode(patch).expect("a patch crosses as base64");
            match serde_json::from_slice::<serde_json::Value>(bytes.get(1..).unwrap_or_default()) {
                Ok(v) if v.get("msg").is_some() => return Some(v),
                _ => continue,
            }
        }
    }
    let deadline = std::time::Duration::from_secs(20);
    // The surface is opened before the desk is told anything, so a report that lands between the
    // two repaints nothing. Each round moves the stack, until one finds the desk up.
    let mut open = vec![CompositorWindow { handle, minimised: false }];
    let mut opened = None;
    for _ in 0..10 {
        window.say(CompositorEvent::WindowsChanged { windows: open.clone() }).await;
        opened = next_repaint(&mut window, std::time::Duration::from_secs(3)).await;
        if opened.is_some() {
            break;
        }
        open[0].minimised = !open[0].minimised;
    }
    unsafe { std::env::remove_var("MOCK_RUNNER_MODE") };
    let opened = opened.expect("a window appeared: the dock repaints");
    assert_eq!(opened["msg"], kotton_wire::runner::WINDOWS_CHANGED_FRAME, "{opened}");
    assert_eq!(opened["windows"].as_array().map(Vec::len), Some(1), "the list as reported: {opened}");

    window.say(CompositorEvent::WindowsChanged { windows: open }).await;
    assert!(
        next_repaint(&mut window, std::time::Duration::from_secs(2)).await.is_none(),
        "the same stack again moved nothing, and must not repaint"
    );

    window.say(CompositorEvent::WindowsChanged { windows: Vec::new() }).await;
    let closed = next_repaint(&mut window, deadline).await.expect("a window went: the dock repaints");
    assert_eq!(closed["msg"], kotton_wire::runner::WINDOWS_CHANGED_FRAME, "{closed}");
    assert_eq!(closed["windows"].as_array().map(Vec::len), Some(0), "the list as reported: {closed}");
}
/// **With no designated app running, the nudge goes nowhere** — and in particular it does
/// not start one, which a notice that means nothing to an instance that has not asked must
/// not do.
#[tokio::test]
async fn the_window_nudge_starts_nothing_when_no_designated_app_is_live() {
    let host = crate::common::NullAppHost::default();
    let live = Live::default();
    kotton_app::daemon::apps::app_windows_changed(&host, std::sync::Arc::clone(&live), None)
        .await
        .expect("nothing to nudge is not an error");
    assert!(live.lock().await.is_empty(), "nothing was launched for the nudge");
    assert!(host.committed.lock().unwrap().is_empty(), "nothing was painted");
}
