// SPDX-License-Identifier: AGPL-3.0-or-later
//! End-to-end: a device joins a person's identity across two daemons. Drives the
//! RFC-0040 committed-SAS pairing ceremony (via the shared `enroll_streamed` helper)
//! between an issuer E and a joiner N, then holds what the join leaves: N adopts E's
//! `did:kel` identity from the delivered log, and E reaches N afterwards as one of the
//! person's own devices, at the address it holds for N or over the relay.
//!
//! Self-contained: two in-process daemons on loopback, direct QUIC, and a relay the
//! case spawns where it says so. The introduction a relay makes between two devices
//! is `introduction`'s.

use kotton_sys::secret::SecretsStore;
use kotton_wire::remote::RemoteBackend;
use kotton_secret::MemorySecrets;
use kotton_schemas::membership::Posture;
use kotton::SyncDirection;
use kuserd::DeviceDaemon;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::common::{
    connect_when_ready, enroll_streamed, init_crypto, reach_paired_device_in_process, unique_ipc,
    wait_for_daemon,
};


/// The ceremony recorded where `label` answers the protocol, so nothing here
/// has to say it. Replaces the `peer_add` that used to inject `op_port` right
/// after each enrolment
/// (`TASK-admitting-a-vault-records-the-wrong-port-for-it`).
async fn assert_recorded_at(
    user: &str,
    client: &mut kotton::KottonClient,
    label: &str,
    op_port: u16,
) {
    let nodes = client.list_nodes(user).await.expect("node list");
    let node = nodes
        .iter()
        .find(|n| n.id == label)
        .unwrap_or_else(|| panic!("{label} is not among {user}'s paired nodes"));
    let addr = *node
        .addresses
        .first()
        .unwrap_or_else(|| panic!("the ceremony recorded no address for {label}"));
    assert_eq!(
        addr.port(),
        op_port,
        "the ceremony recorded {addr} for {label}, not its peer listener on {op_port}"
    );
}


/// **A device joins across two nodes, and is reached afterwards as one of the
/// person's own.** N adopts E's `did:kel` identity from the log E delivered, and E,
/// given N's peer address, dials the row the join recorded for N and N answers it as
/// one of alice's devices.
#[tokio::test]
async fn a_device_joins_across_two_nodes_and_is_reached_as_one_of_the_persons_own() {
    init_crypto();

    // ── Issuer E ──────────────────────────────────────────────────────────────
    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    // ── Joiner N — runs an operational peer listener so E can reach it ────────
    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = Arc::new(
        DeviceDaemon::new_with_base_and_secrets(
            base_n.path().to_owned(),
            ipc_n.clone(),
            Arc::clone(&secrets_n),
        )
        .await
        .expect("daemon N"),
    );
    daemon_n
        .start_peer_listener_background(0)
        .await
        .expect("start N operational listener");
    let op_port_n = crate::common::peer_port(&daemon_n.runtime());
    let daemon_n =
        Arc::try_unwrap(daemon_n).unwrap_or_else(|_| panic!("sole arc owner for daemon_n"));

    // Kept as an `Arc`, so the test can dial from E in process.
    let daemon_e = Arc::new(daemon_e);
    let serving_e = Arc::clone(&daemon_e);
    let _task_e = tokio::spawn(async move { serving_e.run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    // ── 1. E creates the user (group root); did_e is E's did:kel AID. ─────────
    let (did_e, _fp) = client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    // ── 2. Enrollment ceremony: E enrolls, N joins (RFC-0040 streamed). ────────
    let (mut client_e, _client_n, node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;

    // ── RFC-0038 (8e): the joiner adopted E's did:kel identity. E delivered its
    //    KEL in the enrollment; N stored it and now agrees on the same user DID.
    //    Delivery is the only way N could have it: an AID is the digest of an
    //    inception event, so it is reconstructible from the chain and from nothing
    //    else — no secret either device holds computes it. ─────────────────────
    let kel_n = kotton_identity::kel_store::load_chain(base_n.path(), "alice")
        .expect("load N's stored KEL");
    assert!(!kel_n.is_empty(), "the joiner stored the delivered KEL");
    assert_eq!(
        kel_n[0].aid.to_string(),
        did_e,
        "the joined device adopts the issuer's did:kel AID as its user identity"
    );

    // ── 3. Provide N's operational address to E (loopback harness stand-in for
    //       presence/relay), keyed by the exact DID enrollment recorded. ───────
    let n_op_addr: SocketAddr = format!("127.0.0.1:{op_port_n}").parse().unwrap();
    client_e
        .peer_add(
            "alice",
            "device-n",
            &node_n.device_did.to_string(),
            &hex::encode(node_n.public_key),
            n_op_addr,
        )
        .await
        .expect("inject N operational address");

    // ── 4. E reaches N as one of alice's own devices. ─────────────────────────
    let reached = reach_paired_device_in_process(&daemon_e, "alice", &node_n.public_key)
        .await
        .expect("E reaches the device that joined");
    assert_eq!(reached.direct, Some(n_op_addr), "E reached N at the address it holds for N");
}

/// **A join stands across the issuer's restart and unlock.** The same two-node join,
/// with a daily credential set on E; then E is taken to the state a restart leaves it
/// in, unlocked with the daily credential, and reaches N as one of alice's own devices,
/// with N unchanged throughout.
#[tokio::test]
async fn a_join_stands_across_the_issuers_restart_and_unlock() {
    init_crypto();
    /// Five distinct wordlist words, above the RFC-0053 bar — `restarted_daemon`'s.
    const PASSPHRASE: &str = "abandon-ability-able-about-above";

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    // Kept as an `Arc` rather than moved into its task, so the test can reach it
    // to put it in the restarted state while it serves.
    let daemon_e = Arc::new(
        DeviceDaemon::new_with_base_and_secrets(
            base_e.path().to_owned(),
            ipc_e.clone(),
            Arc::clone(&secrets_e),
        )
        .await
        .expect("daemon E"),
    );

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = Arc::new(
        DeviceDaemon::new_with_base_and_secrets(
            base_n.path().to_owned(),
            ipc_n.clone(),
            Arc::clone(&secrets_n),
        )
        .await
        .expect("daemon N"),
    );
    daemon_n
        .start_peer_listener_background(0)
        .await
        .expect("start N operational listener");
    let op_port_n = crate::common::peer_port(&daemon_n.runtime());
    let daemon_n =
        Arc::try_unwrap(daemon_n).unwrap_or_else(|_| panic!("sole arc owner for daemon_n"));

    let serving_e = Arc::clone(&daemon_e);
    let _task_e = tokio::spawn(async move { serving_e.run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    client_e
        .create_user("alice", crate::common::TEST_PASSPHRASE)
        .await
        .expect("create_user E");
    // A daily credential, so the restarted state has something to be unlocked with.
    client_e
        .set_lock_policy("alice", kotton::LockMode::Passphrase, 0, Some(PASSPHRASE))
        .await
        .expect("set_lock_policy");
    let (mut client_e, _client_n, node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;
    let n_op_addr: SocketAddr = format!("127.0.0.1:{op_port_n}").parse().unwrap();
    client_e
        .peer_add(
            "alice",
            "device-n",
            &node_n.device_did.to_string(),
            &hex::encode(node_n.public_key),
            n_op_addr,
        )
        .await
        .expect("inject N operational address");

    // E is the node that restarted. N is untouched: still joined, still listening.
    crate::common::lock_as_a_restart_would(&daemon_e, "alice").await;

    assert_eq!(
        client_e.unlock_with_pin("alice", PASSPHRASE).await.expect("unlock"),
        kotton::PinUnlock::Unlocked
    );
    let reached = reach_paired_device_in_process(&daemon_e, "alice", &node_n.public_key)
        .await
        .expect("once unlocked, E reaches the device that joined");
    assert_eq!(reached.direct, Some(n_op_addr), "E reached N at the address it holds for N");
}

/// **A device joins with a relay, and is reached over it when its address is dead.**
/// Both daemons are told one relay. After the join, E's row for N holds only a dead
/// address, so E's dial falls through the ladder to the relay, which reaches N by the
/// operational DID the join recorded and N reserves under. N answers as one of alice's
/// own devices, naming the relay it reserves at. The companion to `introduction`,
/// which holds what a relayed circuit goes on to: the introduction that takes two
/// devices direct.
///
/// Each run spawns its own `kotton-relay` (`common::relay`); `just e2e_relay` runs
/// this with the other relay cases.
#[tokio::test]
async fn a_device_joins_with_a_relay_and_is_reached_over_it() {
    init_crypto();

    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    // Each daemon is told its relay. `KOTTON_RELAY_URL` is process-wide and read
    // at construction, so setting it around these two spoke to every daemon any
    // other test was building in the same window
    // (`TASK-a-process-global-relay-url-is-shared-by-tests-that-run-in-parallel`).
    // Named by its line, as a person adds a relay: each channel there is held to that key.
    let relay = kotton_device::config::db::RelayChoice::Line(
        format!("http://{relay_addr}"),
        crate::common::relay::key_in_its_line(&relay_addr).await,
    );

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_secrets_and_relay(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
        relay.clone(),
    )
    .await
    .expect("daemon E");

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = Arc::new(
        DeviceDaemon::new_with_base_secrets_and_relay(
            base_n.path().to_owned(),
            ipc_n.clone(),
            Arc::clone(&secrets_n),
            relay,
        )
        .await
        .expect("daemon N"),
    );

    // N starts its operational listener (holds a relay reservation so the
    // coordinator can reach it by DID through the relay).
    daemon_n
        .start_peer_listener_background(0)
        .await
        .expect("start N operational listener");
    let daemon_n =
        Arc::try_unwrap(daemon_n).unwrap_or_else(|_| panic!("sole arc owner for daemon_n"));

    // Kept as an `Arc`, so the test can dial from E in process.
    let daemon_e = Arc::new(daemon_e);
    let serving_e = Arc::clone(&daemon_e);
    let _task_e = tokio::spawn(async move { serving_e.run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;
    // Give N's reservation time to register on the relay.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    let (_did_e, _f) = client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    let (mut client_e, _client_n, node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;

    // The join recorded N's live address; a dead one in its place leaves E the relay.
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    client_e
        .peer_add("alice", "device-n", &node_n.device_did.to_string(), &hex::encode(node_n.public_key), dead)
        .await
        .expect("a dead address for N");
    let reached = reach_paired_device_in_process(&daemon_e, "alice", &node_n.public_key)
        .await
        .expect("E reaches the device that joined, over the relay");
    assert_eq!(
        reached.relay_url.as_deref(),
        Some(format!("http://{relay_addr}").as_str()),
        "N names the relay it reserves at"
    );
    assert_eq!(reached.direct, None, "E reached N directly, not over the relay");
}

/// The files probe as `just test` builds it: its manifest, asking `/Notebook`, and its program.
pub(crate) fn the_files_probe() -> (String, Vec<u8>) {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/files-probe/manifest.toml");
    let wasm = std::fs::read(env!("FILES_PROBE_WASM")).expect("the files probe is built, as `just test` builds it");
    (std::fs::read_to_string(manifest).expect("the probe's manifest"), wasm)
}

/// Launch the probe `app` with `args`, and answer what it said of each file it was told to read.
pub(crate) async fn read_by(client: &mut kotton::KottonClient, app: &str, args: &[(&str, &str)]) -> std::io::Result<Vec<serde_json::Value>> {
    let args = args.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect();
    let launched = client.app_launch(app, args).await?;
    let patch = launched.patches.first().expect("the probe commits its report as it launches");
    let report: serde_json::Value = serde_json::from_slice(&patch[1..]).expect("JSON after its format byte");
    Ok(report["reads"].as_array().expect("what it read").clone())
}

/// **A device a person added is theirs for apps as the first one is.** On the joined device, in
/// the real runner: an app that ships is given what it asks at its first opening, by one grant
/// recorded there, and reads their files; an app they approve at the terminal records what was
/// approved; a file they pick is handed to the app they open it with; and a grant taken back
/// is refused at the next opening. The grants are signed by their device key there: the device
/// holds no identity key, before or after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_on_a_joined_device_holds_what_its_person_grants_there() {
    use crate::common::cli::{said, Cli};
    const SHIPS: &str = "sh.kotton.test-files-probe";
    const APPROVED: &str = "com.example.approved-probe";
    init_crypto();
    let first = crate::common::TestEnv::spawn().await;
    let joined = crate::common::TestEnv::spawn_with_real_runner().await;
    let (manifest, wasm) = the_files_probe();
    let apps = tempfile::tempdir().unwrap();
    let ships = joined.desk.with_file_name("apps").join(SHIPS);
    let approved = apps.path().join("approved");
    for (dir, id) in [(&ships, SHIPS), (&approved, APPROVED)] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("manifest.toml"), manifest.replace(SHIPS, id)).unwrap();
        std::fs::write(dir.join("app.wasm"), &wasm).unwrap();
    }

    let mut client_e = connect_when_ready(&first.endpoint, "client_e").await;
    let client_n = connect_when_ready(&joined.endpoint, "client_n").await;
    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let (_client_e, mut client_n, _) = enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;
    let identity_key = |env: &crate::common::TestEnv| {
        let label = kotton_common::crypto::kdf_labels::identity_signing_key("alice");
        env.runtime.secrets().get_secret(&label).expect("custody answers")
    };
    assert!(identity_key(&first).is_some(), "the premise: the first device holds it, under this label");
    assert_eq!(identity_key(&joined), None, "the join handed the identity key");
    joined.a_storage_keeps_personal("alice").await;

    for (path, bytes) in [("/Notebook/today.txt", b"a note"), ("/Diary/secret.txt", b"a page")] {
        client_n.write_file("alice", path, bytes).await.expect("she keeps a file");
    }
    let bytes_of = |read: &serde_json::Value| read["bytes"].clone();

    // The app that ships, opened.
    let read = read_by(&mut client_n, SHIPS, &[("read", "today.txt")]).await.expect("it opens");
    assert_eq!(bytes_of(&read[0]), serde_json::json!(b"a note"), "{read:?}");
    let held = client_n.app_grants(SHIPS).await.expect("what it holds");
    let [given] = held.envelopes.as_slice() else { panic!("one opening is one grant: {:?}", held.envelopes) };

    // Taken back.
    client_n.grant_revoke("alice", &given.id).await.expect("she takes it back");
    let refused = read_by(&mut client_n, SHIPS, &[("read", "today.txt")]).await.expect_err("it opened with its grant taken back");
    assert!(refused.to_string().contains("kotton:app/files"), "it is refused its files, and not for another reason: {refused}");
    let held = client_n.app_grants(SHIPS).await.expect("what it holds");
    let [taken] = held.envelopes.as_slice() else { panic!("the refused opening gave it a grant: {:?}", held.envelopes) };
    assert!(taken.id == given.id && taken.revoked, "{taken:?}");

    // An app she approves at the terminal there.
    let cli = Cli::for_env(&joined);
    cli.seed_session("alice", client_n.session_token.as_deref().expect("the join binds a session"));
    let dir = approved.to_str().unwrap();
    let approve = cli.run(&["app", "--user", "alice", "sideload", dir, "--approve"]);
    assert!(approve.status.success(), "{}", said(&approve));
    let held = client_n.app_grants(APPROVED).await.expect("what it holds");
    assert_eq!((held.envelopes.len(), held.approved.as_ref().map(Vec::len)), (1, Some(1)), "{held:?}");

    // A file she picks, which its manifest asks nothing of.
    let picked = [("path", "/Diary/secret.txt"), ("read", "today.txt"), ("read", "secret.txt")];
    let read = read_by(&mut client_n, APPROVED, &picked).await.expect("it opens on the file");
    let has = |read: &[serde_json::Value], bytes: &[u8]| read.iter().any(|r| r["bytes"] == serde_json::json!(bytes));
    assert!(has(&read, b"a note"), "what she approved: {read:?}");
    assert!(has(&read, b"a page"), "the file she picked: {read:?}");
    let held = client_n.app_grants(APPROVED).await.expect("what it holds");
    assert_eq!(held.envelopes.len(), 2, "the approval and the file, while it is open: {held:?}");

    assert_eq!(identity_key(&joined), None, "a grant brought the identity key");
}

/// A device that completes the join is issued a **working session** — it
/// authenticated by completing the ceremony, so it needs no separate login (it
/// holds no mnemonic anyway). Verifies the runtime pivot's session-on-join: after
/// `node_join`, the joining client is bound to the user, and the joined device can
/// actually use its runtime (an authed VFS write/read round-trips). This is the
/// precondition for the "connect to a network" onboarding branch dropping straight
/// into the runtime. (TERMINAL-RUNTIME-PIVOT.)
#[tokio::test]
async fn joined_device_gets_a_working_session() {
    init_crypto();

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");

    let (_client_e, mut client_n, _node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;

    // The join bound a session: the joined client is authenticated as "alice" with
    // no separate login (it never saw a mnemonic).
    let active = client_n
        .get_active_session()
        .await
        .expect("get_active_session on joined node");
    assert_eq!(
        active,
        Some("alice".to_string()),
        "the joined device holds an authenticated session for alice"
    );

    // And the joined device can actually use its runtime: an authenticated VFS
    // write/read round-trips (proves the session + the reloaded runtime are live).
    let payload: &[u8] = b"hello from the joined device";
    client_n
        .write_file("alice", "from-join.txt", payload)
        .await
        .expect("authenticated write on the joined node");
    let data = client_n
        .read_file("alice", "from-join.txt")
        .await
        .expect("read back on the joined node");
    assert_eq!(data.as_slice(), payload);
}

/// Setting the rendezvous relay at runtime (`relay set` → `RendezvousSet`) applies
/// live on the running daemon — it persists the value AND drives
/// `DeviceRuntime::reconfigure_network` without error (the dial side reads the new
/// value immediately, and the reservation moves to the new relay). Smoke test for
/// the live-apply path: it runs and is non-destructive.
#[tokio::test]
async fn rendezvous_set_applies_live_without_error() {
    init_crypto();

    let base = tempfile::tempdir().expect("base");
    let ipc = unique_ipc();
    let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon = DeviceDaemon::new_with_base_and_secrets(
        base.path().to_owned(),
        ipc.clone(),
        Arc::clone(&secrets),
    )
    .await
    .expect("daemon");
    let _task = tokio::spawn(async move { std::sync::Arc::new(daemon).run().await });
    wait_for_daemon(&ipc, "daemon").await;

    let mut client = connect_when_ready(&ipc, "client").await;
    client.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user");

    // Set a relay at runtime — persists + live-reconfigures the network layer.
    client
        .node_rendezvous_set(Some("http://127.0.0.1:7700"))
        .await
        .expect("rendezvous_set applies live without error");
    let status = client.node_rendezvous_status().await.expect("status");
    assert_eq!(status.url.as_deref(), Some("http://127.0.0.1:7700"));

    // Clearing it applies live too.
    client
        .node_rendezvous_set(None)
        .await
        .expect("rendezvous clear applies live");
    let status = client.node_rendezvous_status().await.expect("status");
    assert_eq!(status.url, None);
}

/// Arc A end-to-end: a file written on one device syncs to a **joined** device of
/// the **same identity**, and the joined device can **decrypt and read** it. This
/// is "send a file to my phone": E enrolls N (Full), N joins (gets the operational
/// CEK + a usable runtime), E writes a file and syncs it to the person's drive, N
/// pulls it from there, and the bytes come back in the clear on N — proving the
/// synced object decrypts with the delivered CEK. A device does not sync from
/// another device: the drive is the one path between them.
#[tokio::test]
async fn file_written_on_one_device_syncs_to_a_joined_device() {
    init_crypto();

    // E = the device that writes the file. Neither device listens for the
    // other: N takes E's writes from the person's drive.
    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    // N = the joining device ("my phone").
    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    // E creates the identity; N joins it (Full → gets the CEK + a usable runtime).
    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    // E keeps the person's things on a drive, enrolled before N joins so the
    // join introduces N to it: N receives E's writes by way of the drive.
    let (client_e, _drive) = crate::drive_sync::a_drive_for(client_e, "device-e", "alice").await;

    let (mut client_e, mut client_n, node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;
    // N names itself by alice's device key, which N's join made: before the join
    // N holds no person, and so no key to name.
    let (did_n_dev, pubkey_n_hex) = client_n.get_node_identity().await.expect("N node identity");

    // `peer identity` on N and `peer list` on E name N by the same key
    // (`TASK-a-node-identity-is-two-keys-pretending-to-be-one`). Until
    // 2026-09-12 `GetNodeIdentity` answered with the DID of a key from
    // `identity.json` whose private half was never kept, beside the public
    // half of the key the ceremony actually authenticated; the two fields
    // named different keys, and this is the line M1's recovery card is made
    // of. The public key is asserted too, so the DID is shown to be *that*
    // key's and not merely a string the two sides agreed on.
    assert_eq!(
        node_n.device_did.to_string(),
        did_n_dev,
        "E records N by the DID N reports for itself"
    );
    assert_eq!(hex::encode(node_n.public_key), pubkey_n_hex);
    assert_eq!(
        *kotton_crypto::DidKeyMethod::to_public_key(
            &kotton_wire::did::Did::parse(&did_n_dev).expect("a did:key")
        )
        .expect("decodes")
        .as_bytes(),
        node_n.public_key,
        "the DID is the operational key's, not a label"
    );

    // N learned the drive at the join. It is never given E's address: a
    // device does not sync from another device.

    // E writes a top-level file and a nested one. The nested path is the pull
    // regression: `SealedListEntry` carries no `is_dir`, so unless the drive
    // that serves the pull walks the whole pool before answering, a puller sees
    // only the top level and the sync "succeeds" while silently missing
    // everything below it. Under blinding, nested is the general case, not the
    // edge.
    let files: Vec<(&str, Vec<u8>)> = vec![
        (
            "shared.txt",
            b"this file is on my laptop and should reach my phone".to_vec(),
        ),
        ("notes/2026/trip.md", b"nested two directories deep".to_vec()),
        // A large file exercises the whole RFC-0048 loop: the local write is
        // chunked (its 9 MiB would overflow the IPC frame cap otherwise), the
        // sealed pull ranges the object across, and the read on N is chunked
        // back. Before RFC-0048 the write alone closed the connection.
        ("big.bin", vec![0xABu8; 9 * 1024 * 1024]),
    ];
    for (path, body) in &files {
        client_e
            .write_file("alice", path, body)
            .await
            .unwrap_or_else(|e| panic!("write_file {path} on E: {e}"));
    }

    // …E sends them to the drive, and N takes them from there.
    client_e
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Push))
        .await
        .expect("E pushes to the drive");
    let result = client_n
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Pull))
        .await
        .expect("sync_mount Pull on N from the drive");
    // The drive holds E's files packed, so what N pulls is packs, not one object
    // per file: the count says something arrived, and the reads below say all of
    // it did, nested and large included.
    assert!(
        result.pulled >= 1,
        "expected E's packs pulled from the drive, got {}",
        result.pulled
    );

    // …and N reads them all back in the clear (decrypted with the delivered CEK),
    // the 9 MiB one included — proving the chunked write, the ranged sealed pull,
    // and the chunked read all reassemble correctly.
    for (path, body) in &files {
        let data = client_n
            .read_file("alice", path)
            .await
            .unwrap_or_else(|e| panic!("read_file {path} on N: {e}"));
        assert_eq!(
            &data, body,
            "{path} synced from E decrypts correctly on the joined device N"
        );
    }
}

/// Arc A for records: a record written on one device reaches a joined device of
/// the same identity — the record twin of the file-sync test above. E inserts a
/// record; `log_records` seals it into the history log; the pack push carries
/// that sealed segment to the drive and N takes it from there; and
/// `apply_record_segments` merges it into N's own
/// record store. Proves records ride the same sealed pack path as files
/// (RFC-0046 slice 4a), through the real daemon sync, with no `ApplyRecordChangeset`
/// plaintext push involved.
///
/// This is also the end-to-end proof of **data-capability delivery**: it passes
/// only because a `Full` enrollment now hands the joiner the whole `DataKeys`
/// pair (RFC-0036), not the CEK alone. Record segments seal under
/// `K_log = HKDF(master_secret)`, so a joiner holding only the CEK derives a
/// different `K_log` and cannot open the issuer's log — which is exactly why
/// this test was `#[ignore]`d before that landed. If `master_secret` ever stops
/// riding the enrollment payload, this test fails at the assertion.
#[tokio::test]
async fn a_record_written_on_one_device_syncs_to_a_joined_device() {
    init_crypto();

    // Neither daemon listens for the other: E pushes its record segment to
    // the drive, and N applies it on its pass from there.
    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    let (client_e, _drive) = crate::drive_sync::a_drive_for(client_e, "device-e", "alice").await;

    let (mut client_e, mut client_n, _node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;
    // N learned the drive at the join; neither device is given the other's
    // address. A record reaches N by way of the drive.

    // The schema must be registered on both — E to insert, N to build the table
    // from its own registry when it applies the segment.
    //
    // Under the suite's own key. It used to name the core `notes` with a
    // single field while that core schema has five; registration silently no-opped
    // and both devices used the core definition instead, so the two `schema_register`
    // calls below did nothing and the comment above was not true of them.
    let schema_json = crate::common::signed_title_schema_json("notes");
    let notes = crate::common::suite_schema("notes");
    client_e.schema_register("alice", &schema_json).await.expect("schema on E");
    client_n.schema_register("alice", &schema_json).await.expect("schema on N");

    // E writes a record.
    client_e
        .record_insert(
            "alice",
            &notes,
            serde_json::json!({ "title": "reaches my phone" }),
        )
        .await
        .expect("record_insert on E");

    // E's sync to the drive seals the record into its packs (`log_records`
    // runs on the syncing device) and sends them; N's sync takes them, and
    // `apply_record_segments` merges the delivered segment into N's store.
    client_e
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Push))
        .await
        .expect("E pushes to the drive");
    client_n
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Pull))
        .await
        .expect("N pulls from the drive");

    // N sees the record — carried as sealed segments in packs, no plaintext push.
    let recs = client_n
        .record_query("alice", &notes, vec![], None, None)
        .await
        .expect("record_query on N");
    assert_eq!(
        recs.len(),
        1,
        "the record written on E reached the joined device N via the sealed log, by way of the drive"
    );
    assert_eq!(recs[0]["title"], "reaches my phone");
}

/// **Two schemas' first writes of one id in one second both reach a joined device**
/// (kotton #467). The store holds a row by `(schema, id)`, so a note and a task may each
/// be filed under one id the person chose; written in one second, both are revision `1` at
/// the same `updated_at`. The log once named a version by `(id, updated_at, revision)`, so
/// the task, logged on the sync after the note's, was taken for the note's version and never
/// left E.
///
/// The second is held, not hoped for: both rows are written on E through E's own
/// `records.db`, opened in this process from E's runtime with a clock fixed on one second,
/// and the test asserts the two rows E holds share `(updated_at, revision)` before it looks
/// at N. Each is then carried by the daemons' real sync, the note on one push and the task
/// on the next, so the task's pass runs against a log that already carries the note.
#[tokio::test]
async fn two_schemas_first_writes_of_one_id_in_one_second_both_reach_a_joined_device() {
    use kotton_record::record_store::RecordStore as _;

    init_crypto();

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");
    // E's runtime, kept to open E's store in this process the way the daemon does.
    let runtime_e = daemon_e.runtime();

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    let (client_e, _drive) = crate::drive_sync::a_drive_for(client_e, "device-e", "alice").await;
    let (mut client_e, mut client_n, _node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;

    // Two of the suite's schemas, each one required `title`, registered on both devices.
    let names = ["notes", "tasks"];
    for name in names {
        let json = crate::common::signed_title_schema_json(name);
        client_e.schema_register("alice", &json).await.expect("schema on E");
        client_n.schema_register("alice", &json).await.expect("schema on N");
    }
    let [notes, tasks] = names.map(|name| {
        kotton_schemas::SchemaId::parse(crate::common::suite_schema(name)).expect("a suite schema")
    });

    // E's own store, its clock held on one second.
    let store_e = kotton_record::open::user_record_store(runtime_e.base_dir(), "alice", runtime_e.secrets())
        .expect("E's records.db")
        .with_clock(kotton_record::StoreClock::fixed(1_700_000_000_500));
    for name in names {
        let def: kotton_schemas::SchemaDefinition =
            serde_json::from_str(&crate::common::signed_title_schema_json(name)).expect("a definition");
        store_e.create_table(&def).await.expect("the table on E");
    }

    store_e
        .insert(&notes, serde_json::json!({ "id": "shared", "title": "a note" }))
        .await
        .expect("the note on E");
    client_e
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Push))
        .await
        .expect("E pushes the note");
    store_e
        .insert(&tasks, serde_json::json!({ "id": "shared", "title": "a task" }))
        .await
        .expect("the task on E");
    client_e
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Push))
        .await
        .expect("E pushes the task");

    // E also holds rows of its own (the device's keeps-whole claim), so only the two
    // rows under the shared id are looked at.
    let held: Vec<_> = store_e
        .export_changeset(0)
        .await
        .expect("E's rows")
        .into_iter()
        .filter(|row| row.id == "shared")
        .collect();
    assert_eq!(held.len(), 2, "E holds the note and the task: {held:?}");
    assert_eq!(
        (held[0].updated_at, held[0].revision),
        (held[1].updated_at, held[1].revision),
        "the two rows were not at one version, so the case was not held"
    );
    assert_eq!(held[0].revision, 1, "each is its row's first write");

    client_n
        .sync_mount("alice", "local", "vault", Some(SyncDirection::Pull))
        .await
        .expect("N pulls from the drive");

    for (schema, title) in [(&notes, "a note"), (&tasks, "a task")] {
        let recs = client_n
            .record_query("alice", &schema.to_string(), vec![], None, None)
            .await
            .expect("record_query on N");
        assert_eq!(recs.len(), 1, "{schema}'s row did not reach N: {recs:?}");
        assert_eq!(recs[0]["id"], "shared");
        assert_eq!(recs[0]["title"], title);
    }
}

/// Recursively collect every regular file under `dir`.
fn walk_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// **The point of RFC-0041.** A `BlindStorage` receives replicated objects and
/// cannot read them — because it is handed sealed bytes, not because it politely
/// declines to decrypt.
///
/// This is the criterion the old sync path could never have met. It read through
/// the encrypting store (`get` decrypts) and wrote the result to the peer, so a
/// node with no CEK persisted the user's data in the clear — blind in posture and
/// not in fact. Here the marker is written on E, replicated to B, and then hunted
/// for across every byte B wrote to disk.
#[tokio::test]
async fn a_blind_storage_receives_ciphertext_it_cannot_read() {
    init_crypto();

    // B = the blind storage node. It listens, because replication is always initiated
    // by the side holding the data keys (RFC-0041) — B never dials.
    let base_b = tempfile::tempdir().expect("base_b");
    let ipc_b = unique_ipc();
    let secrets_b: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_b = Arc::new(
        DeviceDaemon::new_with_base_and_secrets(
            base_b.path().to_owned(),
            ipc_b.clone(),
            Arc::clone(&secrets_b),
        )
        .await
        .expect("daemon B"),
    );
    daemon_b
        .start_peer_listener_background(0)
        .await
        .expect("start B operational listener");
    let op_port_b = crate::common::peer_port(&daemon_b.runtime());
    let daemon_b =
        Arc::try_unwrap(daemon_b).unwrap_or_else(|_| panic!("sole arc owner for daemon_b"));

    // E = the trusted device that holds the identity and the data.
    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    let _task_b = tokio::spawn(async move { std::sync::Arc::new(daemon_b).run().await });
    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    wait_for_daemon(&ipc_b, "daemon B").await;
    wait_for_daemon(&ipc_e, "daemon E").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_b = connect_when_ready(&ipc_b, "client_b").await;

    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    // E enrols B provider-blind: no CEK, no master_secret.
    let (mut client_e, mut client_b, node_b) = enroll_streamed(
        client_e,
        client_b,
        "alice",
        "blind-vps",
        Posture::BlindStorage,
    )
    .await;
    assert_eq!(node_b.id, "blind-vps");
    // Who B is comes from the ceremony, not from asking B
    // (`TASK-a-node-identity-is-two-keys-pretending-to-be-one`).
    let did_b_dev = node_b.device_did.to_string();

    // E needs B's operational address to push, and the ceremony is where it
    // learns it. Until 2026-09-12 this was a `peer_add` that injected the
    // address the ceremony should have carried — the harness knowing what
    // `docs/use/run-a-vault.md` does not say
    // (`TASK-the-harness-may-not-know-what-the-runbook-does-not-say`). It is
    // now a check that the ceremony carried it.
    assert_recorded_at("alice", &mut client_e, "blind-vps", op_port_b).await;

    // A marker long and distinctive enough that finding it in ciphertext by
    // chance is not a thing that happens.
    let marker: &[u8] = b"PLAINTEXT-MARKER-a-blind-storage-must-never-see-this-string";
    client_e
        .write_file("alice", "secret-notes.txt", marker)
        .await
        .expect("write_file on E");

    // E pushes to B.
    client_e
        .remote_add(
            "alice",
            "blind-vps",
            RemoteBackend::Kotton {
                peer_did: did_b_dev.clone(),
                label: "blind-vps".to_string(),
            },
        )
        .await
        .expect("remote_add B on E");
    let result = client_e
        .sync_mount("alice", "local", "blind-vps", Some(SyncDirection::Push))
        .await
        .expect("sync_mount Push to the blind storage node");
    assert!(
        result.pushed >= 1,
        "expected at least 1 object pushed to the blind storage node, got {}",
        result.pushed
    );

    // ── The criterion ────────────────────────────────────────────────────────
    // Sweep every byte B wrote and prove the plaintext is not among them.
    let mut files = Vec::new();
    walk_files(base_b.path(), &mut files);
    assert!(
        !files.is_empty(),
        "the blind storage node wrote nothing — the push cannot have landed"
    );

    let mut sealed_bytes_seen = 0usize;
    for file in &files {
        let Ok(bytes) = std::fs::read(file) else {
            continue;
        };
        assert!(
            !bytes
                .windows(marker.len())
                .any(|w| w == marker),
            "plaintext marker found on the blind storage node at {}",
            file.display()
        );
        sealed_bytes_seen += bytes.len();
    }
    assert!(
        sealed_bytes_seen >= marker.len(),
        "the blind storage node holds less data than the object it was sent"
    );

    // It also cannot serve the plaintext: with no CEK there is no key domain to
    // open the envelope with, so a read either fails or yields non-plaintext.
    if let Ok(data) = client_b.read_file("alice", "secret-notes.txt").await {
        assert_ne!(
            data.as_slice(),
            marker,
            "the blind storage node returned the plaintext it must not be able to produce"
        );
    }
}

/// End-to-end BlindStorage enrollment (RFC-0036): the issuer enrolls a node
/// `--blind`, and the joiner installs **no** key material — no operational CEK and
/// no master secret. This is the provider-blind path: enrolling an
/// untrusted host hands it nothing it could decrypt with. Closes the Article I/II
/// gap end-to-end (companion to the runtime/daemon unit tests).
#[tokio::test]
async fn blind_enroll_delivers_the_chain_but_no_key_material_e2e() {
    init_crypto();

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");

    // blind = true → provider-blind enrollment. The joiner announces its own name.
    let (_client_e, _client_n, node) = enroll_streamed(
        client_e,
        client_n,
        "alice",
        "blind-vps",
        Posture::BlindStorage,
    )
    .await;
    assert_eq!(node.id, "blind-vps");

    // The blind joiner installed NOTHING it could decrypt or sign with.
    use kotton_common::crypto::kdf_labels;
    assert!(
        secrets_n
            .get_secret(&kdf_labels::operational_cek("alice"))
            .unwrap()
            .is_none(),
        "blind node holds no operational CEK"
    );

    // ── …and it DOES hold the chain (RFC-0081 criterion 1) ───────────────────
    //
    // Asserted in the same test as the negative half deliberately. The risk of
    // delivering a KEL to a blind storage node is precisely that it smuggles key
    // material across with it; splitting these into two tests would let one half
    // drift while the other kept passing. "Delivers the chain and nothing else"
    // is a single claim and is checked as one.
    let kel_n = kotton_identity::kel_store::load_chain(base_n.path(), "alice")
        .expect("blind node's KEL is readable");
    assert!(
        !kel_n.is_empty(),
        "a blind storage node must receive the user's key event log: without a chain to \
         verify against, it can never admit a device that proves control of the \
         user's root, and a user who loses every device is stranded from data the \
         node is still holding (RFC-0081)"
    );
    assert_eq!(
        kel_n[0].kind,
        kotton_wire::kel::EventKind::Inception,
        "the delivered chain must start at the inception the node will verify \
         later admissions against"
    );

    // The chain is public key state, never key material. Replaying it must yield
    // a *public* key and must not have installed anything decryptable — the two
    // assertions above and the three below are the whole of the blind posture.
    let resolved = kotton_crypto::kel_verify::resolve_current_key(
        &kel_n,
        &kotton_crypto::kel_verify::LocalArbiter,
        false,
    )
    .expect("the delivered chain must replay");
    assert_eq!(
        resolved.as_bytes().len(),
        32,
        "a replayed chain yields a 32-byte public key and nothing else"
    );
}

/// RFC-0038 fleet re-establishment: after a mnemonic rotation, re-enrolling a
/// device delivers the multi-event KEL (inception + rotation) and the joiner
/// resolves the ROTATED key — a recovered identity brings its fleet back under the
/// new key, with the `did:kel` AID unchanged.
#[tokio::test]
async fn a_reenrolled_device_resolves_the_rotated_key() {
    init_crypto();

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let _task_n = tokio::spawn(async move { std::sync::Arc::new(daemon_n).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    // E creates alice, then rotates her identity key via the mnemonic (recovery).
    let (did_e, _fp) = client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    let recovery_e = client_e
        .add_recovery_phrase("alice")
        .await
        .expect("add_recovery_phrase");
    let rotated_key_hex = client_e
        .rotate_identity("alice", &recovery_e, Some(crate::common::TEST_PASSPHRASE))
        .await
        .expect("rotate identity");

    // E enrolls N under the now-rotated identity.
    let (_client_e, _client_n, _node_n) =
        enroll_streamed(client_e, client_n, "alice", "device-n", Posture::Full).await;

    // N stored the whole KEL and adopts the same AID; it replays to the ROTATED
    // key — not the retired inception key.
    //
    // Three events, not two: creation mints no phrase, so setting recovery up is
    // its own establishment event between the inception and the rotation. That the
    // count moved is the point of the assertion — a delivered chain is delivered
    // entire, and a joiner that dropped the middle event would resolve a key the
    // rotation had already retired.
    let kel_n =
        kotton_identity::kel_store::load_chain(base_n.path(), "alice").expect("load N's KEL");
    assert_eq!(
        kel_n.len(),
        3,
        "delivered KEL carries inception + add-recovery + rotation"
    );
    assert_eq!(kel_n[0].aid.to_string(), did_e, "N adopts the issuer AID");
    let current =
        kotton_identity::kel_store::resolve_current_key_for(base_n.path(), "alice", false)
            .unwrap()
            .unwrap();
    assert_eq!(
        hex::encode(current.as_bytes()),
        rotated_key_hex,
        "the re-enrolled device resolves the rotated key, not the retired one"
    );
}

/// **M1's demonstration, verbatim:** *a blind node holds everything a user owns;
/// the user loses every device and recovers the whole of it from the recovery
/// phrase.*
///
/// The milestone insists on demonstrated rather than asserted, and the two halves
/// of this already had tests that did not meet in the middle:
/// `a_blind_storage_receives_ciphertext_it_cannot_read` proves the node holds
/// sealed bytes, and `mnemonic_recovers_db_key_via_recovery_bundle` proves the
/// phrase unseals the key — but that one reads `records.db` from the *same disk*,
/// so no test had ever lost the device.
///
/// Here the device's base directory is destroyed. What comes back has to come
/// back from the blind node, and the only thing carried across the gap is the
/// phrase.
///
/// # This is M1's gate
///
/// It was `#[ignore]`d from 2026-08-23 to 2026-09-04 because it failed, and it was
/// written down rather than deleted so that "are we done with M1" had a mechanical
/// answer. What it measured, in order, and what closed each:
///
/// - `login_with_recovery_key` on a cold device used to fail outright once the AID
///   stopped deriving from the phrase: nothing local to verify against. It now
///   claims the name **locked**, and says so.
/// - The pull then failed: `Device public key not in paired allowlist`. The
///   recovered device has a new key; the blind node's allowlist held only the key
///   of the device that no longer exists. `RFC-0081`: the node admits a device on
///   **proof of control of the root** — a recovery rotation chaining from the tip
///   it holds — and a device with only the phrase first proves a recovery
///   authority to fetch the chain and the sealed copy it needs to build one.
///
/// The step between login and the pull is `recover`, per the ruling on
/// `IDEA-what-a-phrase-login-should-rotate`: login stays non-destructive; recovery
/// is the verb that rotates.
#[tokio::test]
async fn a_user_who_loses_every_device_recovers_everything_from_the_phrase() {
    init_crypto();

    const NOTE: &[u8] = b"the whole of what alice owns";

    // B = the blind node. Outlives every device the user has.
    let base_b = tempfile::tempdir().expect("base_b");
    let ipc_b = unique_ipc();
    let secrets_b: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_b = Arc::new(
        DeviceDaemon::new_with_base_and_secrets(
            base_b.path().to_owned(),
            ipc_b.clone(),
            Arc::clone(&secrets_b),
        )
        .await
        .expect("daemon B"),
    );
    daemon_b
        .start_peer_listener_background(0)
        .await
        .expect("start B operational listener");
    let op_port_b = crate::common::peer_port(&daemon_b.runtime());
    let daemon_b =
        Arc::try_unwrap(daemon_b).unwrap_or_else(|_| panic!("sole arc owner for daemon_b"));
    let _task_b = tokio::spawn(async move { std::sync::Arc::new(daemon_b).run().await });
    wait_for_daemon(&ipc_b, "daemon B").await;

    let schema_json = crate::common::signed_title_schema_json("notes");
    let notes = crate::common::suite_schema("notes");

    // ---- The user's only device, and everything they own --------------------
    let recovery_phrase;
    let did_b_dev;
    let pubkey_b_hex;
    {
        let base_e = tempfile::tempdir().expect("base_e");
        let ipc_e = unique_ipc();
        let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let daemon_e = DeviceDaemon::new_with_base_and_secrets(
            base_e.path().to_owned(),
            ipc_e.clone(),
            Arc::clone(&secrets_e),
        )
        .await
        .expect("daemon E");
        let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
        wait_for_daemon(&ipc_e, "daemon E").await;

        let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
        let client_b = connect_when_ready(&ipc_b, "client_b").await;

        let (_did, _fp) = client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
        let phrase = client_e
            .add_recovery_phrase("alice")
            .await
            .expect("add_recovery_phrase");
        recovery_phrase = phrase;

        let (mut client_e, _client_b, node_b) = enroll_streamed(
            client_e,
            client_b,
            "alice",
            "blind-vps",
            Posture::BlindStorage,
        )
        .await;
        assert_eq!(node_b.id, "blind-vps");
        did_b_dev = node_b.device_did.to_string();
        pubkey_b_hex = hex::encode(node_b.public_key);

        assert_recorded_at("alice", &mut client_e, "blind-vps", op_port_b).await;

        // A file and a record — both halves of what a user owns.
        client_e
            .write_file("alice", "notes.txt", NOTE)
            .await
            .expect("write_file on E");
        client_e
            .schema_register("alice", &schema_json)
            .await
            .expect("schema on E");
        client_e
            .record_insert(
                "alice",
                &notes,
                serde_json::json!({ "title": "survives the loss" }),
            )
            .await
            .expect("record_insert on E");

        client_e
            .remote_add(
                "alice",
                "blind-vps",
                RemoteBackend::Kotton {
                    peer_did: did_b_dev.clone(),
                    label: "blind-vps".to_string(),
                },
            )
            .await
            .expect("remote_add B on E");
        let pushed = client_e
            .sync_mount("alice", "local", "blind-vps", Some(SyncDirection::Push))
            .await
            .expect("push everything to the blind node");
        assert!(
            pushed.pushed >= 1,
            "the blind node must actually hold something to recover from"
        );

        // ---- Lose every device ----------------------------------------------
        // `base_e` drops here: the disk, the keychain, the identity, the records
        // database. Nothing of E survives this block but the phrase.
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // ---- A brand-new device, holding only the phrase ------------------------
    let base_c = tempfile::tempdir().expect("base_c");
    let ipc_c = unique_ipc();
    let secrets_c: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_c = DeviceDaemon::new_with_base_and_secrets(
        base_c.path().to_owned(),
        ipc_c.clone(),
        Arc::clone(&secrets_c),
    )
    .await
    .expect("daemon C");
    let _task_c = tokio::spawn(async move { std::sync::Arc::new(daemon_c).run().await });
    wait_for_daemon(&ipc_c, "daemon C").await;

    let mut client_c = connect_when_ready(&ipc_c, "client_c").await;
    client_c
        .login_with_recovery_key(&recovery_phrase, Some("alice".to_string()), None)
        .await
        .expect("the phrase alone claims the identity on a cold device");

    let b_op_addr: SocketAddr = format!("127.0.0.1:{op_port_b}").parse().unwrap();
    // B's line, as the recovery card prints it: `Recover` adds B as the node
    // `vault`, and records it as the person's drive once the phrase proves.
    let b_line = kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, &b_op_addr.to_string(), hex::decode(&pubkey_b_hex).expect("B's key is hex").try_into().expect("B's key is 32 bytes")).unwrap()
    .to_text();
    // The phrase proves the identity against the chain the blind node kept, opens
    // the sealed copy of the data roots it kept beside it, and rotates the identity
    // onto this device — which is what the blind node then admits it on.
    let recovered_did = client_c
        .recover("alice", &recovery_phrase, crate::common::TEST_PASSPHRASE, &b_line)
        .await
        .expect("recover from the phrase and the blind node alone")
        .did;
    assert!(
        recovered_did.starts_with("did:kel:"),
        "recovery restores the identity, not a name: {recovered_did}"
    );
    // The recovery ended the claim's session; the passphrase it sealed under opens one.
    assert_eq!(
        client_c.unlock_with_pin("alice", crate::common::TEST_PASSPHRASE).await.expect("unlock"),
        kotton::PinUnlock::Unlocked
    );
    client_c
        .schema_register("alice", &schema_json)
        .await
        .expect("schema on C");
    client_c
        .remote_add(
            "alice",
            "blind-vps",
            RemoteBackend::Kotton {
                peer_did: did_b_dev.clone(),
                label: "vault".to_string(),
            },
        )
        .await
        .expect("remote_add B on C");
    client_c
        .sync_mount("alice", "local", "blind-vps", Some(SyncDirection::Pull))
        .await
        .expect("pull the whole of it back from the blind node");

    // ---- The criterion ------------------------------------------------------
    assert_eq!(
        client_c
            .read_file("alice", "notes.txt")
            .await
            .expect("the file must come back")
            .as_slice(),
        NOTE,
        "the file the user owned must be readable on the recovered device"
    );

    let recs = client_c
        .record_query("alice", &notes, vec![], None, None)
        .await
        .expect("record_query on C");
    assert_eq!(
        recs.len(),
        1,
        "the record must come back too — the whole of it, not just the files"
    );
    assert_eq!(recs[0]["title"], "survives the loss");
}

/// RFC-0081's first open item: a phrase set up *after* a blind node was enrolled
/// never reached it, so that node could serve the chain but not the copy, and a
/// recovery through it stopped one step short. Now the device that seals the
/// copy hands it to every blind node it is paired with (`RecoveryStore`), and
/// the node keeps bytes it cannot open — the same bytes enrolment would have
/// carried.
#[tokio::test]
async fn a_phrase_set_up_after_a_blind_node_was_enrolled_reaches_it() {
    init_crypto();

    let base_b = tempfile::tempdir().expect("base_b");
    let ipc_b = unique_ipc();
    let secrets_b: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_b = Arc::new(
        DeviceDaemon::new_with_base_and_secrets(
            base_b.path().to_owned(),
            ipc_b.clone(),
            Arc::clone(&secrets_b),
        )
        .await
        .expect("daemon B"),
    );
    daemon_b
        .start_peer_listener_background(0)
        .await
        .expect("start B operational listener");
    let op_port_b = crate::common::peer_port(&daemon_b.runtime());
    let daemon_b =
        Arc::try_unwrap(daemon_b).unwrap_or_else(|_| panic!("sole arc owner for daemon_b"));
    let _task_b = tokio::spawn(async move { std::sync::Arc::new(daemon_b).run().await });
    wait_for_daemon(&ipc_b, "daemon B").await;

    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");
    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    wait_for_daemon(&ipc_e, "daemon E").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_b = connect_when_ready(&ipc_b, "client_b").await;
    client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");
    // Enrolled blind *before* any phrase exists: nothing to carry.
    let (mut client_e, _client_b, node_b) = enroll_streamed(
        client_e,
        client_b,
        "alice",
        "blind-vps",
        Posture::BlindStorage,
    )
    .await;
    assert_eq!(node_b.id, "blind-vps");
    let copy_at_b = base_b.path().join("users").join("alice").join("recovery.json");
    assert!(!copy_at_b.exists(), "no phrase yet, so no copy travelled at enrolment");

    assert_recorded_at("alice", &mut client_e, "blind-vps", op_port_b).await;

    // Now the phrase. Sealing the copy is what delivers it.
    let _phrase = client_e
        .add_recovery_phrase("alice")
        .await
        .expect("add_recovery_phrase");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !copy_at_b.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(copy_at_b.exists(), "the blind node keeps the copy the phrase sealed");
    let at_b = std::fs::read_to_string(&copy_at_b).unwrap();
    let at_e = std::fs::read_to_string(base_e.path().join("users").join("alice").join("recovery.json")).unwrap();
    assert_eq!(at_b, at_e, "verbatim: the node keeps what it cannot open, unchanged");

    // **And it can be served.** This test watched the file appear and stopped
    // there until 2026-09-12, which is one assertion short of the thing the
    // situation is for: setting up a phrase appends the key event that commits
    // the new authority, and a node that has the copy and not that event refuses
    // the only device that will ever ask for it
    // (`TASK-a-node-keeps-a-recovery-copy-it-will-refuse-to-serve`). The copy and
    // the events that authorize it now travel together, and this is the cheap
    // check that they still do.
    let chain_at_b = kotton_identity::kel_store::load_chain(base_b.path(), "alice")
        .expect("the blind node's copy of alice's chain");
    let chain_at_e = kotton_identity::kel_store::load_chain(base_e.path(), "alice")
        .expect("alice's own chain");
    assert_eq!(
        chain_at_b.len(),
        chain_at_e.len(),
        "the node's chain stops short of the event that committed the phrase, so the copy \
         beside it can never be asked for"
    );
    assert!(
        chain_at_b
            .last()
            .is_some_and(|tip| !tip.recovery_set.is_empty()),
        "the node holds no recovery authority for alice, so a phrase-only device is a stranger"
    );
}
