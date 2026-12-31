// SPDX-License-Identifier: AGPL-3.0-or-later
//! Two devices of one person, and one drive: a drive accepts a connection only
//! from a key in the set it admits, and pairing introduces a device's key to
//! that set.
//!
//! A drive is a tenancy on a vault. It holds no data keys, so it cannot read
//! the person's member list; the enrolment admits the device that ran it, and
//! every other device of the person's is introduced to it by the device that
//! admitted that one — a `TenantDevice` request, signed under the identity —
//! and withdrawn the same way at `device revoke` (`kvaultd::devices`,
//! `kotton_device::users::drive_devices`).
//!
//! Real daemons throughout: an in-process `kvaultd::Vault`, and two device
//! daemons paired through the streamed ceremony. Nothing is mocked.

use crate::common::{connect_when_ready, enroll_streamed_as, init_crypto};
use crate::vault::{enrol_vault_from, recover_from, refused_at_the_handshake, spawn_device, spawn_vault, tenants_at_the_door, try_ask_the_vault_as, RunningDevice, RunningVault, VaultIdentity};
use kotton::SyncDirection;
use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_schemas::membership::Posture;
use kotton_wire::ipc::{DriveKeeper, DrivePlace, TenantDeviceAct, TenantDeviceChange, UserRequest, UserResponse, VaultPeerRequest};
use kotton_wire::remote::RemoteBackend;

const USER: &str = "alice";

/// How many of `user`'s devices the vault pairs, as `kvaultd tenants` prints it.
async fn devices_at(vault: &RunningVault, user: &str) -> u32 {
    tenants_at_the_door(&vault.ipc)
        .await
        .into_iter()
        .find(|t| t.user_id == user)
        .map(|t| t.devices)
        .unwrap_or(0)
}

/// What the vault answers `device`, dialling it under its own key, for `alice`'s capacity.
async fn capacity_as(device: &RunningDevice, vault: &VaultIdentity) -> Result<UserResponse, String> {
    let request = serde_json::to_vec(&VaultPeerRequest::VaultCapacity { user_id: USER.into() }).unwrap();
    crate::vault::try_ask_the_vault_for(&device.daemon.runtime(), USER, vault, request).await
}

/// Whether the vault answered as to a device it admits for `alice`.
fn admitted(answer: &Result<UserResponse, String>) -> bool {
    matches!(answer, Ok(UserResponse::VaultCapacityResult { .. }))
}

/// The person's first device A, with their identity and a drive it enrolled.
async fn a_person_with_a_drive(vault: &RunningVault) -> (RunningDevice, kotton::KottonClient, VaultIdentity) {
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, drive) = enrol_vault_from(client_a, "device-a", vault, USER, "vault").await;
    (a, client_a, drive)
}

/// **The device that admits a new device introduces it to the person's drive,
/// and `device revoke` withdraws it.** A enrols the drive, then admits B; the
/// vault then pairs both of alice's devices, B reaches the drive under its own
/// key, and a file A pushes there is pulled by B from there. A revokes B, and
/// the drive pairs one device again and refuses B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_its_admitter_introduces_reaches_the_persons_drive_until_revoked() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (_a, client_a, drive) = a_person_with_a_drive(&vault).await;
    assert_eq!(devices_at(&vault, USER).await, 1, "the enrolment pairs the device that ran it");

    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    assert!(!admitted(&capacity_as(&b, &drive).await), "B is a stranger at the drive before it joins");

    let (mut client_a, mut client_b, node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    assert_eq!(devices_at(&vault, USER).await, 2, "the drive pairs both of alice's devices");
    assert!(admitted(&capacity_as(&b, &drive).await), "B reaches the drive under its own key");

    // B learned the drive at the join, and pulls what A kept there.
    for client in [&mut client_a, &mut client_b] {
        let _ = client
            .remote_add(
                USER,
                "vault",
                RemoteBackend::Kotton { peer_did: drive.did.clone(), label: "vault".into() },
            )
            .await;
    }
    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    let pushed = client_a.sync_mount(USER, "local", "vault", Some(SyncDirection::Push)).await.expect("A pushes to the drive");
    assert!(pushed.pushed >= 1, "{pushed:?}");
    client_b.sync_mount(USER, "local", "vault", Some(SyncDirection::Pull)).await.expect("B pulls from the drive");
    assert_eq!(client_b.read_file(USER, "from-a.txt").await.expect("read on B"), b"written on A");

    client_a.node_revoke(USER, &node_b.id).await.expect("A revokes B");
    assert_eq!(devices_at(&vault, USER).await, 1, "the drive pairs one device again");
    assert!(!admitted(&capacity_as(&b, &drive).await), "the drive refuses the revoked device");
}

/// Point `device`'s row for `drive` at `addresses` (JSON, as the row keeps
/// them), and return what it held: `"[]"` is a drive asleep to this device,
/// which reaches it at no address and through no relay.
async fn reach_the_drive_at(device: &RunningDevice, drive: &VaultIdentity, addresses: &str) -> String {
    let db = device.daemon.machine_db();
    let key = hex::decode(&drive.pubkey_hex).unwrap();
    let held: String = sqlx::query_scalar("SELECT addresses FROM paired_nodes WHERE user_id = ? AND public_key = ?")
        .bind(USER)
        .bind(&key)
        .fetch_one(db.as_ref())
        .await
        .expect("the device has a row for its drive");
    sqlx::query("UPDATE paired_nodes SET addresses = ? WHERE user_id = ? AND public_key = ?")
        .bind(addresses)
        .bind(USER)
        .bind(&key)
        .execute(db.as_ref())
        .await
        .expect("the row's addresses are written");
    held
}

/// The withdrawals `device` still owes its person's drives.
async fn owed_by(device: &RunningDevice) -> Vec<kotton_device::users::drive_devices::Owed> {
    kotton_device::users::drive_devices::owed(device.daemon.machine_db().as_ref(), USER).await.expect("the queue reads")
}

/// A enrols the drive and admits B, which the drive then pairs: A, B, and B's row's id on A.
async fn a_drive_that_pairs_two_devices(vault: &RunningVault) -> (RunningDevice, kotton::KottonClient, RunningDevice, VaultIdentity, String) {
    let (a, client_a, drive) = a_person_with_a_drive(vault).await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (client_a, _client_b, node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    assert_eq!(devices_at(vault, USER).await, 2, "the drive pairs both of alice's devices");
    assert!(admitted(&capacity_as(&b, &drive).await), "B reaches the drive under its own key");
    (a, client_a, b, drive, node_b.id)
}

/// Wait until `n` requests to be told wait at `vault`: the channels devices hold to it.
async fn channels_held(vault: &RunningVault, n: usize) {
    let settled = async {
        while vault.vault.requests_waiting() != n {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), settled)
        .await
        .unwrap_or_else(|_| panic!("{} channels are held to the host, not {n}", vault.vault.requests_waiting()));
}

/// **A change on one unlocked device shows on another in seconds, by the channel it holds.** A and
/// B each hold one channel to the host, and `status` names it. With B's set off, by `device hold
/// off`, A's change is not shown on B; with it on again, one A makes then is, well inside the 60
/// seconds of the pickup and the 300 of the pass, B asking for nothing. B locks: its channel closes,
/// and none is opened while it is locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_on_one_device_shows_on_another_in_seconds_by_the_channel_it_holds() {
    use std::time::{Duration, Instant};
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (_a, client_a, _drive) = a_person_with_a_drive(&vault).await;
    channels_held(&vault, 1).await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    channels_held(&vault, 2).await;
    assert_eq!(client_b.status(USER).await.expect("status on B").held, ["vault"]);

    // Each device's own first passes are over before anything is timed.
    a_pass_has_ended(&mut client_a).await;
    a_pass_has_ended(&mut client_b).await;
    client_b.device_hold(USER, false, Some("vault")).await.expect("B's is set off");
    channels_held(&vault, 1).await;
    assert!(client_b.status(USER).await.expect("status on B").held.is_empty());
    client_a.write_file(USER, "untold.txt", b"written on A").await.expect("write on A");
    a_pass_has_ended(&mut client_a).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(client_b.read_file(USER, "untold.txt").await.is_err(), "the premise: B passes for another reason");

    client_b.device_hold(USER, true, None).await.expect("B's is set on");
    channels_held(&vault, 2).await;
    client_a.write_file(USER, "told.txt", b"written on A").await.expect("write on A");
    a_pass_has_ended(&mut client_a).await;
    let carried = Instant::now();
    while client_b.read_file(USER, "told.txt").await.ok().as_deref() != Some(b"written on A") {
        assert!(carried.elapsed() < Duration::from_secs(20), "A's change does not show on B");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("A's change shows on B {:?} after A carried it", carried.elapsed());
    channels_held(&vault, 2).await;

    client_b.lock_custody(USER).await.expect("B locks");
    channels_held(&vault, 1).await;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(vault.vault.requests_waiting() <= 1, "a channel was opened while B is locked");
    }
}

/// The kinds of objects a carry lands at the host while nothing new can be read yet.
enum Lands {
    /// What the host holds already, sent again.
    Held,
    /// Content packs that no index a device can read names yet.
    New,
}

/// A sends the host objects one after another for eight seconds, as a long carry lands them, and
/// then makes a change: it shows on B within five seconds of A carrying it.
async fn the_last_change_shows_after(lands: Lands) {
    use std::time::{Duration, Instant};
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, _b, mut client_b, drive) = two_devices_and_a_drive(&vault).await;
    a_pass_has_ended(&mut client_a).await;
    a_pass_has_ended(&mut client_b).await;
    client_a.device_hold(USER, false, None).await.expect("A holds none");
    channels_held(&vault, 1).await;

    let tree = personal_tree(&a, &drive.pubkey_hex).await;
    let (held, domain_id) = (sealed_in(&vault, &tree).await, domain_at(&vault, &tree));
    let superblocks: Vec<_> = held.into_iter().filter(|(key, _)| key.starts_with("_superblock/")).collect();
    let (began, mut landed) = (Instant::now(), 0usize);
    while began.elapsed() < Duration::from_secs(8) {
        let (path, blob) = match lands {
            Lands::Held => superblocks[landed % superblocks.len()].clone(),
            Lands::New => (format!("_pack/c-{landed:032x}"), landed.to_le_bytes().repeat(64)),
        };
        let write = VaultPeerRequest::WriteSealed {
            user_id: USER.into(),
            mount: tree.clone(),
            path,
            offset: 0,
            total_size: blob.len() as u64,
            content_hash: blake3::hash(&blob).to_hex().to_string(),
            blob,
            domain_id: domain_id.clone(),
        };
        let answer = as_device(&a, &drive, &write).await;
        assert!(matches!(answer, UserResponse::Ok), "{answer:?}");
        landed += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(landed > 10, "the premise: many objects land, not {landed}");

    client_a.write_file(USER, "last.txt", b"written on A").await.expect("write on A");
    a_pass_has_ended(&mut client_a).await;
    let carried = Instant::now();
    while client_b.read_file(USER, "last.txt").await.ok().as_deref() != Some(b"written on A") {
        assert!(carried.elapsed() < Duration::from_secs(5), "A's change does not show on B after {landed} landings");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("after {landed} landings A's change shows on B {:?} after A carried it", carried.elapsed());
}

/// **However many objects land, the last change shows on another device in seconds**, where each is
/// one the host holds already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_after_many_landings_shows_on_another_device_in_seconds() {
    the_last_change_shows_after(Lands::Held).await;
}

/// **The end of a long carry of new content shows on another device in seconds.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_long_carry_of_new_content_shows_on_another_device_in_seconds() {
    the_last_change_shows_after(Lands::New).await;
}

/// Ask for a pass and wait for it to end, its telling of owed withdrawals
/// included. How it ended is not asked: a pass that finds the drive asleep
/// ends Failed, having followed nothing, and still told what it owed first.
async fn a_pass_has_ended(client: &mut kotton::KottonClient) {
    let (job, _) = client.sync_drives(USER).await.expect("the pass is asked for");
    if let Err(e) = client.sync_await(USER, job, 120).await {
        assert!(!e.to_string().contains("timed out"), "the pass did not end: {e}");
    }
}

/// **A drive that missed a device's withdrawal is told again by the next pass**
/// (kottonllc/kotton#977). The drive is asleep to A when A revokes B: the
/// revoke says so, the drive still pairs B, and the withdrawal is owed to it.
/// The drive wakes, and the next sync pass A runs tells it again before it
/// syncs anything: the drive takes it, pairs one device again and refuses B,
/// and nothing is owed any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_that_missed_the_withdrawal_is_told_again_by_the_next_pass() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, b, drive, node_b) = a_drive_that_pairs_two_devices(&vault).await;

    let awake = reach_the_drive_at(&a, &drive, "[]").await;
    let said = client_a.node_revoke(USER, &node_b).await.expect_err("a revoke the drive did not take was success");
    assert!(said.to_string().contains("told again at every sync pass"), "{said}");
    assert_eq!(devices_at(&vault, USER).await, 2, "the drive asleep at the revoke still pairs B");
    let owed = owed_by(&a).await;
    assert_eq!(owed.len(), 1, "one withdrawal owed, to the one drive: {owed:?}");
    assert_eq!(hex::encode(owed[0].vault_key), drive.pubkey_hex, "{owed:?}");

    reach_the_drive_at(&a, &drive, &awake).await;
    a_pass_has_ended(&mut client_a).await;
    assert_eq!(devices_at(&vault, USER).await, 1, "the next pass did not tell the drive the withdrawal");
    assert!(!admitted(&capacity_as(&b, &drive).await), "the drive still admits the revoked device");
    assert_eq!(owed_by(&a).await, Vec::new(), "a withdrawal the drive took is still owed");
}

/// **A drive awake at the revoke takes the withdrawal and is owed nothing**
/// (kottonllc/kotton#977). A revokes B while the drive is awake, and the drive
/// takes it there: nothing is owed, and a pass that finds the drive asleep
/// afterwards still owes it nothing. That no pass asks a drive that took it is
/// `kotton_device`'s `a_withdrawal_the_drive_took_is_not_told_again`, which
/// counts what each drive is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_awake_at_the_revoke_takes_the_withdrawal_and_is_owed_nothing() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, b, drive, node_b) = a_drive_that_pairs_two_devices(&vault).await;

    client_a.node_revoke(USER, &node_b).await.expect("A revokes B, and the drive takes it");
    assert_eq!(devices_at(&vault, USER).await, 1, "the drive pairs one device again");
    assert!(!admitted(&capacity_as(&b, &drive).await), "the drive refuses the revoked device");
    assert_eq!(owed_by(&a).await, Vec::new(), "a withdrawal the drive took is owed to it");

    reach_the_drive_at(&a, &drive, "[]").await;
    a_pass_has_ended(&mut client_a).await;
    assert_eq!(owed_by(&a).await, Vec::new(), "a pass owes the drive a withdrawal it took");
}

/// **A key nobody introduced is still refused**, and an introduction signed by
/// anything but the identity introduces nobody. C is a device that never
/// joined alice; A — a device the drive admits — sends the drive an admit for
/// C's key signed under A's own device key rather than the identity's, and the
/// drive refuses it and keeps refusing C.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_not_introduced_under_the_identity_is_refused_at_the_drive() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, _client_a, drive) = a_person_with_a_drive(&vault).await;
    // C's key: a device's key no join of alice's ever announced.
    let c = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let c_key_hex = hex::encode(c.verifying_key().to_bytes());
    let c_did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&c.verifying_key().to_bytes()).unwrap().to_string();
    let capacity = serde_json::to_vec(&VaultPeerRequest::VaultCapacity { user_id: USER.into() }).unwrap();
    let no_offer = kotton_net::transport::CircuitOffer::default();
    let c_asks = || crate::vault::try_ask_the_vault_with(&c, &no_offer, &drive, capacity.clone());

    let refused = c_asks().await;
    assert!(!admitted(&refused), "a key nobody introduced was admitted: {refused:?}");
    // Refused at the handshake, before any rule of the vault's is read: C's
    // key is on no allowlist and offers no key events, so the exchange ends at
    // the handshake, which `refused_at_the_handshake` reports by the error's
    // type, and no answer of the vault's is read. The vault's refusal to keep
    // for a key (`NotPairedAs`) is held where a request reaches the rule
    // (`vault.rs`, bob asking for alice's numbers).
    match &refused {
        Err(_) => assert!(
            refused_at_the_handshake(&refused),
            "a key nobody introduced was refused otherwise than at the handshake: {refused:?}"
        ),
        Ok(answer) => panic!("the vault answered a key nobody introduced: {answer:?}"),
    }

    let change = TenantDeviceChange {
        act: TenantDeviceAct::Admit,
        device_did: c_did,
        public_key: hex::decode(&c_key_hex).unwrap().try_into().unwrap(),
        said_at_ms: 1,
    };
    let signature = a.daemon.runtime().sign_as_device_of(USER, &change.signed_bytes(USER)).expect("A's key of the person's reads").to_vec();
    let request = serde_json::to_vec(&VaultPeerRequest::TenantDevice { user_id: USER.into(), change, signature }).unwrap();
    let answer = try_ask_the_vault_as(&a, &drive, request).await.expect("A reaches the drive");
    match answer {
        UserResponse::Error { message } => assert!(message.contains("not signed under the tenant's identity"), "{message}"),
        other => panic!("an admit not signed under the identity was taken: {other:?}"),
    }
    assert_eq!(devices_at(&vault, USER).await, 1, "nobody was added");
    assert!(!admitted(&c_asks().await), "C is still refused");
}


/// The person's first device A, set up to recover from: their identity, a
/// recovery phrase, then a drive A enrolled — which is handed the sealed copy
/// the phrase opens — and a file A pushed to it. Returns A, the phrase and the drive.
async fn a_person_who_can_recover(vault: &RunningVault) -> (RunningDevice, String, VaultIdentity) {
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let phrase = client_a.add_recovery_phrase(USER).await.expect("add_recovery_phrase on A");
    let (mut client_a, drive) = enrol_vault_from(client_a, "device-a", vault, USER, "vault").await;
    client_a.write_file(USER, "kept.txt", b"kept on the drive").await.expect("write on A");
    let pushed = client_a.sync_mount(USER, "local", "vault", Some(SyncDirection::Push)).await.expect("A pushes to the drive");
    assert!(pushed.pushed >= 1, "{pushed:?}");
    (a, phrase, drive)
}

/// What a drive record says of the vaults, without the row each is reached
/// through: the vault's key and the tenancy, and the node's label and
/// posture. The drives in them, `personal` among them, are each vault's
/// listing's, read at a pass (kotton #124), and are not among these.
fn said_of(drives: &[kotton_peer::daemon::drives::Drive]) -> Vec<(String, String, String, Option<String>)> {
    drives
        .iter()
        .filter(|d| d.is_tenancy_tree())
        .map(|d| (hex::encode(d.vault_key), d.tenancy.clone(), d.node.id.clone(), d.node.posture.clone()))
        .collect()
}

/// **A recovered device sees its vault as a drive.** A enrols the drive and is
/// lost; a cold device given only the phrase and the vault's line recovers, as
/// `kotton id recover` does, and its record names the vault's key and the
/// person's tenancy. Then it acts on it as on a drive: the recovered device
/// holds the identity, so when it admits a new device B it introduces B to the
/// drive, and B reaches the drive under its own key — which it could not when
/// the recovered device's vault was a row with no posture and no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_device_sees_its_vault_as_a_drive_and_introduces_the_next_device_to_it() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (phrase, drive) = {
        let (_a, phrase, drive) = a_person_who_can_recover(&vault).await;
        (phrase, drive)
    };

    let (r, mut client_r) = recover_from(&phrase, USER, &drive).await;
    assert_eq!(client_r.read_file(USER, "kept.txt").await.expect("read on R"), b"kept on the drive");
    let drives = r.daemon.drives(USER).await.expect("R's drives");
    assert_eq!(
        said_of(&drives),
        [(drive.pubkey_hex.clone(), USER.to_string(), "vault".to_string(), Some("blind-storage".to_string()))],
        "the recovered device does not record its vault as a drive"
    );

    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    assert!(!admitted(&capacity_as(&b, &drive).await), "B is a stranger at the drive before it joins");
    let (_client_r, _client_b, _node_b) =
        enroll_streamed_as(client_r, client_b, USER, "device-r", "device-b", Posture::Full).await;
    assert!(admitted(&capacity_as(&b, &drive).await), "the recovered device did not introduce B to its drive");
}

/// The `did:key` of `device`'s device key for the person: what names it to their other devices.
fn did_of(device: &RunningDevice) -> String {
    device.daemon.runtime().device_did_of(USER).expect("the person's device key reads")
}

/// The person's devices `device list` shows on `client`'s device, the vault aside, by DID, each
/// with its name.
async fn devices_listed(client: &mut kotton::KottonClient) -> std::collections::BTreeMap<String, String> {
    let rows = client.list_nodes(USER).await.expect("device list").rows;
    let devices = rows.into_iter().filter(|n| n.posture.as_deref() != Some(Posture::BlindStorage.as_str()));
    devices.map(|n| (n.device_did.to_string(), n.id)).collect()
}

/// The devices of the person's in `device`'s membership set, the vault aside, by DID, one item
/// for each entry.
async fn devices_in_the_set_on(device: &RunningDevice) -> Vec<String> {
    use kotton_peer::membership::Membership as _;
    let members = device.daemon.users().get(USER).expect("the person's store").list_members().await.expect("the set");
    let devices = members.into_iter().filter(|m| m.is_own_device() && m.posture == Some(Posture::Full));
    let mut dids: Vec<String> = devices.map(|m| m.did).collect();
    dids.sort();
    dids
}

/// **A recovered computer lists the device the identity was made on.** A person with one device
/// and a drive recovers on a second computer with the words and the drive's line. After its sync
/// `device list` there names the first device, by the name it gives itself, and not the computer
/// it runs on; and `device revoke` takes the first device's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_computer_lists_a_persons_only_other_device_and_revokes_it() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, phrase, drive) = a_person_who_can_recover(&vault).await;
    let named = connect_when_ready(&a.ipc, "client A").await.device_name(None).await.expect("A's name");

    let (c, mut client_c) = recover_from(&phrase, USER, &drive).await;
    synced(&mut client_c, "C").await;
    assert_eq!(devices_listed(&mut client_c).await, [(did_of(&a), named.clone())].into());
    let mut both = vec![did_of(&a), did_of(&c)];
    both.sort();
    assert_eq!(devices_in_the_set_on(&c).await, both, "the set names each device once");

    client_c.revoke_node(USER, &named).await.expect("revoke the first device by its name");
    assert!(devices_listed(&mut client_c).await.is_empty(), "the first device is still listed");
    synced(&mut client_c, "C").await;
    assert!(devices_listed(&mut client_c).await.is_empty(), "a sync listed the first device again");
}

/// **It lists both of two, once the first has synced since the second joined.** The first wrote
/// both entries: its own when the identity was made on it, and the second's when it admitted it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_computer_lists_both_of_a_persons_other_devices() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, phrase, drive) = a_person_who_can_recover(&vault).await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await.expect("unlock A");
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, _client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    synced(&mut client_a, "A").await;

    let (_c, mut client_c) = recover_from(&phrase, USER, &drive).await;
    synced(&mut client_c, "C").await;
    let listed: Vec<String> = devices_listed(&mut client_c).await.into_keys().collect();
    let mut both = vec![did_of(&a), did_of(&b)];
    both.sort();
    assert_eq!(listed, both);

    client_c.revoke_node(USER, "device-b").await.expect("revoke the second by its name");
    assert_eq!(devices_listed(&mut client_c).await.into_keys().collect::<Vec<_>>(), [did_of(&a)]);
}

/// **A removal holds whichever writer's entry the remover has taken in.** B wrote an entry of A at
/// its join and has not synced since. C recovers and removes A, then B syncs: A is in the set on
/// neither, and C does not list it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_holds_when_a_device_that_has_not_synced_since_its_join_syncs() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, phrase, drive) = a_person_who_can_recover(&vault).await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await.expect("unlock A");
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    synced(&mut client_a, "A").await;

    let (c, mut client_c) = recover_from(&phrase, USER, &drive).await;
    synced(&mut client_c, "C").await;
    client_c.revoke_node(USER, &did_of(&a)).await.expect("C removes A");
    synced(&mut client_c, "C").await;
    synced(&mut client_b, "B").await;
    for _ in 0..2 {
        synced(&mut client_c, "C").await;
        synced(&mut client_b, "B").await;
    }
    let mut left = vec![did_of(&b), did_of(&c)];
    left.sort();
    assert_eq!(devices_in_the_set_on(&c).await, left);
    assert_eq!(devices_in_the_set_on(&b).await, left);
    assert_eq!(devices_listed(&mut client_c).await.into_keys().collect::<Vec<_>>(), [did_of(&b)]);
}

/// **A device is in the set once and never among its own others.** A wrote its own entry and B's,
/// under the name B announced; once both have synced, each lists the other and not itself, and
/// the set holds one entry for each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_never_lists_itself_and_is_in_the_set_once() {
    use kotton_peer::membership::Membership as _;
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, b, mut client_b, _drive) = two_devices_and_a_drive(&vault).await;
    let mut both = vec![did_of(&a), did_of(&b)];
    both.sort();
    assert_eq!(devices_in_the_set_on(&a).await, both, "A wrote its own entry and B's");
    for _ in 0..2 {
        synced(&mut client_a, "A").await;
        synced(&mut client_b, "B").await;
    }
    for (device, client, other) in [(&a, &mut client_a, &b), (&b, &mut client_b, &a)] {
        assert_eq!(devices_in_the_set_on(device).await, both);
        let store = device.daemon.users().get(USER).expect("the person's store");
        let second = store.read_member(&did_of(&b)).await.expect("the set").expect("B's entry");
        assert_eq!(second.label.as_deref(), Some("device-b"));
        assert_eq!(devices_listed(client).await.into_keys().collect::<Vec<_>>(), [did_of(other)]);
    }
}

/// **A removed device stays removed across an unlock.** A removes B and B takes the removal in.
/// B locks and unlocks, then restarts and unlocks: its entry is in the set on neither device, a
/// sync of both after, and A has no row for it. It is so whether or not A had taken in B's first
/// pass when it removed B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_stays_removed_across_an_unlock() {
    init_crypto();
    for a_took_in_bs_pass in [false, true] {
        let vault = spawn_vault("vault").await;
        let (a, mut client_a, b, mut client_b, _drive) = two_devices_and_a_drive(&vault).await;
        synced(&mut client_a, "A").await;
        synced(&mut client_b, "B").await;
        if a_took_in_bs_pass {
            synced(&mut client_a, "A").await;
        }
        let (a_did, b_did) = (did_of(&a), did_of(&b));
        let db = a.daemon.machine_db();
        let rows = kotton_peer::daemon::db::list_paired_nodes(&db, USER).await.expect("A's rows");
        let row = rows.into_iter().find(|n| n.device_did.to_string() == b_did).expect("A's row for B");

        client_a.revoke_node(USER, &b_did).await.expect("A removes B");
        synced(&mut client_a, "A").await;
        // The drive is told of B again, so that B's passes run and what it holds travels.
        kotton_device::users::drive_devices::introduce(&a.daemon.runtime(), &db, USER, &row).await;
        synced(&mut client_b, "B").await;
        assert_eq!(devices_in_the_set_on(&b).await, std::slice::from_ref(&a_did), "B took the removal in");

        client_b.lock_custody(USER).await.expect("lock B");
        client_b.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await.expect("unlock B");
        assert_eq!(devices_in_the_set_on(&b).await, std::slice::from_ref(&a_did), "after an unlock");

        drop(client_b);
        let b = b.restarts("device B, restarted").await;
        let mut client_b = connect_when_ready(&b.ipc, "client B, restarted").await;
        client_b.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await.expect("unlock B");
        synced(&mut client_b, "B").await;
        synced(&mut client_a, "A").await;
        assert_eq!(devices_in_the_set_on(&b).await, std::slice::from_ref(&a_did), "after a restart");
        assert_eq!(devices_in_the_set_on(&a).await, std::slice::from_ref(&a_did));
        assert!(devices_listed(&mut client_a).await.is_empty());
    }
}

/// **A recovery on a device that holds the person leaves it named once.** The recovery gives the
/// device another key; it is in the set under that one alone, and does not list itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_recovered_in_place_is_in_the_set_once() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, phrase, drive) = a_person_who_can_recover(&vault).await;
    let before = did_of(&a);
    assert_eq!(devices_in_the_set_on(&a).await, std::slice::from_ref(&before));
    let mut client = connect_when_ready(&a.ipc, "client A").await;
    client.recover(USER, &phrase, crate::common::TEST_PASSPHRASE, &drive.line()).await.expect("recover on A");
    client.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await.expect("unlock A");
    assert_ne!(did_of(&a), before, "the recovery gave the device another key");
    assert_eq!(devices_in_the_set_on(&a).await, [did_of(&a)]);
    assert!(devices_listed(&mut client).await.is_empty());
}

/// **Enrolment and recovery record the same drive.** The record the device
/// that enrolled the vault keeps, and the record the device that recovered
/// from it keeps, are one: the vault's key, the person's tenancy, reached
/// through the node labelled as the person named it, whose row says
/// `blind-storage`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolment_and_recovery_record_the_same_drive() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (enrolled, phrase, drive) = {
        let (a, phrase, drive) = a_person_who_can_recover(&vault).await;
        (said_of(&a.daemon.drives(USER).await.expect("A's drives")), phrase, drive)
    };
    assert_eq!(enrolled.len(), 1, "enrolment recorded {enrolled:?}");
    assert_eq!(enrolled[0].0, drive.pubkey_hex, "enrolment recorded another key than the vault's");

    let (r, _client_r) = recover_from(&phrase, USER, &drive).await;
    let recovered = said_of(&r.daemon.drives(USER).await.expect("R's drives"));
    assert_eq!(recovered, enrolled, "recovery recorded a drive other than the one enrolment recorded");
}

/// **A device that joins learns its person's drives at the join.** A enrols
/// a drive, then admits B. With nothing more — no `peer add`, and no sync pass
/// before — B records the drive A records (the vault's key, the person's
/// tenancy, the node it is reached through, `blind-storage`), the drive admits
/// B, and B's first `sync` takes what A wrote from it. The join carried the
/// drive both ways: to B, and B to the drive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_joins_learns_the_persons_drives_at_the_join() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, b, mut client_b, drive) = two_devices_and_a_drive(&vault).await;
    told_of_nothing([&mut client_a, &mut client_b]).await;

    let enrolled = said_of(&a.daemon.drives(USER).await.expect("A's drives"));
    let joined = said_of(&b.daemon.drives(USER).await.expect("B's drives"));
    assert_eq!(
        joined,
        [(drive.pubkey_hex.clone(), USER.to_string(), "vault".to_string(), Some("blind-storage".to_string()))],
        "the joined device does not record the drive"
    );
    assert_eq!(joined, enrolled, "the joined device records another drive than the admitting one");
    assert!(admitted(&capacity_as(&b, &drive).await), "the drive does not admit the joined device");

    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    let pushed = synced(&mut client_a, "A").await;
    assert!(pushed.files >= 1, "A sent nothing to the drive: {pushed:?}");
    let first = synced(&mut client_b, "B").await;
    assert!(first.files >= 1, "B's first sync took nothing from the drive: {first:?}");
    assert_eq!(client_b.read_file(USER, "from-a.txt").await.expect("read on B"), b"written on A");
}

/// **A device learns a vault enrolled after it joined from the drive it
/// already syncs.** A enrols a first vault and admits B, which is introduced
/// to it; then A enrols a second vault, which is in the person's membership
/// set as A wrote it at that enrolment. B is told of the first drive, as a
/// drive, and syncs it: the pass pulls the person's things from the first
/// drive, the set among them, and reprojects it, so B's record then names
/// both vaults — each vault's key and the person's tenancy — as A's does. The
/// second is a place for the person's drives, not a second copy of the first
/// (kotton #124): neither device's tree is synced there. B never reached A:
/// what it knows of the second vault came by way of the first drive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_enrolled_after_a_device_joined_reaches_that_device_by_way_of_a_drive() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let second = spawn_vault("second vault").await;
    let (a, client_a, _drive) = a_person_with_a_drive(&vault).await;

    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    let (mut client_a, _second_drive) = enrol_vault_from(client_a, "device-a", &second, USER, "vault-2").await;
    told_of_nothing([&mut client_a, &mut client_b]).await;
    let enrolled = said_of(&a.daemon.drives(USER).await.expect("A's drives"));
    assert_eq!(enrolled.len(), 2, "A records both drives: {enrolled:?}");
    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    synced(&mut client_a, "A").await;

    // B learned the first drive at the join; the second vault, enrolled
    // after, it learns from the first.
    let outcome = synced(&mut client_b, "B").await;
    assert!(outcome.files >= 1, "B pulled nothing from the drive: {outcome:?}");
    assert_eq!(trees_at(&second), [kotton_wire::ipc::TENANCY_TREE.to_string()], "the vault enrolled second keeps a drive");
    assert!(
        sealed_in(&second, kotton_wire::ipc::TENANCY_TREE).await.is_empty(),
        "the vault enrolled second keeps a copy of the device's tree"
    );

    // The drive itself — the vault's key and the tenancy — not the label: the
    // second drive's node is the membership set's, named by its DID on B.
    let drive_of = |said: Vec<(String, String, String, Option<String>)>| -> Vec<(String, String)> {
        let mut d: Vec<(String, String)> = said.into_iter().map(|(key, tenancy, _, _)| (key, tenancy)).collect();
        d.sort();
        d
    };
    let joined = said_of(&b.daemon.drives(USER).await.expect("B's drives"));
    assert_eq!(drive_of(joined), drive_of(enrolled), "B does not record the drives A does");
}

/// Hold no channel on `each` device, so the passes in a case are the ones it asks for: for a case
/// that says what one pass took, or that a storage's bytes are what they were.
pub(crate) async fn told_of_nothing(each: [&mut kotton::KottonClient; 2]) {
    for client in each {
        client.device_hold(USER, false, None).await.expect("device hold off");
    }
}

/// `sync`, as the shell's bare verb runs it: this device's drives, now, and
/// the pass's outcome. Panics with `who` when it does not finish.
async fn synced(client: &mut kotton::KottonClient, who: &str) -> kotton_wire::ipc::SyncOutcome {
    let (job, drives) = client.sync_drives(USER).await.unwrap_or_else(|e| panic!("{who}'s sync: {e}"));
    assert!(drives >= 1, "{who} syncs no drive");
    client.sync_await(USER, job, 120).await.unwrap_or_else(|e| panic!("{who}'s sync pass: {e}"))
}

/// Two of alice's devices, A and B, and one drive both reach: A enrolled it and
/// admitted B, and the join carried the drive both ways — B to the drive, the
/// drive to B. Neither device listens for the other: no peer listener runs on
/// either.
async fn two_devices_and_a_drive(
    vault: &RunningVault,
) -> (RunningDevice, kotton::KottonClient, RunningDevice, kotton::KottonClient, VaultIdentity) {
    let (a, client_a, drive) = a_person_with_a_drive(vault).await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (client_a, client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    (a, client_a, b, client_b, drive)
}

/// Run `device add` on A and `device join` on B, confirming the six digits on
/// both, to each side's terminal frame. Returns what each side ended on:
/// `Ok(())` for `PairingComplete`, `Err(reason)` for `PairFailed`.
async fn a_join_to_its_end(
    client_a: &kotton::KottonClient,
    client_b: &kotton::KottonClient,
) -> (Result<(), String>, Result<(), String>) {
    crate::common::pair_local_only();
    let mut issuer = client_a
        .device_add_stream(USER, Some("device-a"), 30, 0, Posture::Full)
        .await
        .expect("device add");
    let mut code = None;
    while code.is_none() {
        match issuer.recv().await.expect("the add ended before its code") {
            UserResponse::PairAdvertising { code: c, .. } => code = Some(c.expose().to_string()),
            other => panic!("the add began with {other:?}"),
        }
    }
    let mut joiner = client_b
        .device_join_stream(USER, &code.unwrap(), Some("device-b"), Some(crate::common::TEST_PASSPHRASE))
        .await
        .expect("device join");
    async fn to_the_end(
        client: &kotton::KottonClient,
        frames: &mut tokio::sync::mpsc::Receiver<UserResponse>,
    ) -> Result<(), String> {
        while let Some(frame) = frames.recv().await {
            match frame {
                UserResponse::PairShowCode { token, .. } => {
                    client.pair_confirm_code(USER, token.expose(), true).await.expect("confirm the digits");
                }
                UserResponse::PairingComplete { .. } => return Ok(()),
                UserResponse::PairFailed { reason } => return Err(reason),
                _ => {}
            }
        }
        panic!("the ceremony ended without a terminal frame")
    }
    tokio::join!(to_the_end(client_a, &mut issuer), to_the_end(client_b, &mut joiner))
}

/// **A join the joiner refuses after the payload leaves the issuer nothing:
/// no row for the device, and no admission at the drive.** B already pairs the
/// drive's DID under another key, so the drive A hands it at the join is one B
/// cannot record, and B refuses the join after it was handed the payload
/// (`check_handed_rows`). A, which holds the identity, hears the refusal as the
/// join's last frame: it says so, records no row for B, and tells the drive
/// nothing — the drive still pairs one of alice's devices and refuses B. Nobody
/// has anything to revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_the_joiner_refuses_leaves_no_row_on_the_issuer_and_no_admission_at_the_drive() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (_a, mut client_a, drive) = a_person_with_a_drive(&vault).await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let rows_before = client_a.list_nodes(USER).await.expect("A's rows");
    // As an earlier build could have stored it: no writer of this build puts
    // a DID beside a key it does not name (kottonllc/kotton#597, 27A).
    let other = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
    kotton_peer::daemon::db::seed_paired_node_as_stored(&b.daemon.machine_db(), "old", USER, &drive.did, &other, "[\"127.0.0.1:9\"]", 0, None)
        .await
        .expect("B pairs the drive's DID under another key");

    let (issuer, joiner) = a_join_to_its_end(&client_a, &client_b).await;
    let joiner = joiner.expect_err("B completed a join it cannot record");
    assert!(joiner.starts_with("This device was not joined"), "{joiner}");
    assert!(joiner.contains("keeps nothing of it either"), "{joiner}");
    let issuer = issuer.expect_err("A completed a join B refused");
    assert!(issuer.starts_with("The other device refused the join."), "{issuer}");
    assert!(issuer.contains("nothing to revoke") && issuer.contains("This device was not joined"), "{issuer}");

    let rows = client_a.list_nodes(USER).await.expect("A's rows");
    assert_eq!(
        rows.iter().map(|n| n.public_key).collect::<Vec<_>>(),
        rows_before.iter().map(|n| n.public_key).collect::<Vec<_>>(),
        "A keeps a row for the device that refused the join: {rows:?}"
    );
    assert!(b.daemon.runtime().device_public_key(USER).is_none(), "B kept the key its refused join announced");
    assert_eq!(devices_at(&vault, USER).await, 1, "the drive was told of the device that refused the join");
    assert!(!admitted(&capacity_as(&b, &drive).await), "the drive admits the device that refused the join");
    assert!(b.daemon.drives(USER).await.expect("B's drives").is_empty(), "B recorded the drive it refused");
}

/// **A write on one device reaches the other only by way of the drive.** A
/// writes and runs `sync`; B runs `sync` and reads it. Nothing else moved it:
/// neither device listens, B's only route to A's writes is the drive, and the
/// drive holds them only as packs it cannot open. Then the other way: what B
/// writes reaches A the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_on_one_device_reaches_the_other_only_by_way_of_the_drive() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, b, mut client_b, _drive) = two_devices_and_a_drive(&vault).await;
    told_of_nothing([&mut client_a, &mut client_b]).await;
    // Neither device listens: there is no address at which one could reach the
    // other, so the drive is the only way between them.
    assert!(a.daemon.runtime().peer_listen_addr().is_none(), "A runs a peer listener");
    assert!(b.daemon.runtime().peer_listen_addr().is_none(), "B runs a peer listener");

    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    assert!(client_b.read_file(USER, "from-a.txt").await.is_err(), "B holds A's write before any sync");
    let pushed = synced(&mut client_a, "A").await;
    assert!(pushed.files >= 1, "A sent nothing to the drive: {pushed:?}");
    crate::vault::the_pool_holds_only_packs(&vault, USER);
    synced(&mut client_b, "B").await;
    assert_eq!(client_b.read_file(USER, "from-a.txt").await.expect("read on B"), b"written on A");

    client_b.write_file(USER, "from-b.txt", b"written on B").await.expect("write on B");
    synced(&mut client_b, "B").await;
    synced(&mut client_a, "A").await;
    assert_eq!(client_a.read_file(USER, "from-b.txt").await.expect("read on A"), b"written on B");
}

/// **A device is refused as a sync target.** B pairs A — the device that
/// admitted it — but a rule for it, an ad-hoc sync with it, and a peer remote
/// to it are each refused by name: a device syncs to its drives and never to
/// another device. And `sync` on B names the drive and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_refused_as_a_sync_target() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (_a, mut client_a, _b, mut client_b, _drive) = two_devices_and_a_drive(&vault).await;
    let (a_did, _) = client_a.get_node_identity().await.expect("A's identity");
    let a_node = client_b
        .list_nodes(USER)
        .await
        .expect("B's nodes")
        .into_iter()
        .find(|n| n.device_did.to_string() == a_did)
        .expect("B pairs A")
        .id;

    let rule = client_b.configure_sync(USER, &a_node, None, true).await.expect_err("a rule for A was kept");
    assert!(rule.to_string().contains("a device is not one"), "{rule}");
    let adhoc = client_b
        .sync_mount(USER, "local", &a_node, Some(SyncDirection::Pull))
        .await
        .expect_err("B synced with A");
    assert!(adhoc.to_string().contains("a device is not a sync target"), "{adhoc}");
    let remote = client_b
        .remote_add(USER, "a", RemoteBackend::Kotton { peer_did: a_did.clone(), label: "a".into() })
        .await
        .expect_err("B opened A as a remote");
    assert!(remote.to_string().contains("a device is not a sync target"), "{remote}");
    assert!(client_b.list_sync_rules(USER).await.expect("B's rules").is_empty());

    let kept = client_b.configure_sync(USER, "vault", Some(SyncDirection::Pull), true).await.expect("a rule for the drive");
    assert_eq!(kept.drive, "vault");
    let (_job, drives) = client_b.sync_drives(USER).await.expect("B's sync");
    assert_eq!(drives, 1, "B's sync names its one drive and nothing else");
}

/// What a test whose subject is a second device of the person's receiving a
/// first one's things uses, now that devices reach each other's writes only by
/// way of a drive: a vault, enrolled as the person's drive by `client` — the
/// device holding the identity, which announces itself as `device_name` —
/// *before* the second device joins, so the join carries the drive both ways:
/// the drive learns the joining device, and the joining device learns the drive.
pub(crate) struct ADrive {
    pub(crate) _vault: RunningVault,
}

/// Enrol a fresh vault as `user`'s drive, labelled `vault`, from `client`.
pub(crate) async fn a_drive_for(client: kotton::KottonClient, device_name: &str, user: &str) -> (kotton::KottonClient, ADrive) {
    let vault = spawn_vault("vault").await;
    let (client, _) = enrol_vault_from(client, device_name, &vault, user, "vault").await;
    (client, ADrive { _vault: vault })
}

/// **A drive serving another key domain's packs**: what the key-domain gate is
/// for, now that a device syncs only with a drive.
///
/// What runs. Two people both named `user` — the one behind `owner`, and the
/// one behind `other` — each enrol a vault as their own drive, the way a
/// person enrols one. The owner keeps three files on theirs. The other keeps a
/// file on theirs too, so their vault records the other's key domain for the
/// mount (a vault records it on a mount's first sealed write). Then the
/// other's vault is made to serve the owner's pool whole, as it rests on the
/// owner's vault: its packs, and the key domain recorded for them — a
/// landlord's mistake or malice, which a vault that cannot open what it holds
/// cannot itself notice. A pull by the other then meets objects the vault says
/// are in the owner's key domain, which the other's device refuses at the
/// boundary (`KottonPeerObjectStorage::get_sealed`).
///
/// Returns both clients, the owner's three files, the two key domains (the
/// owner's, then the other's), and both vaults, which stay up while held.
pub(crate) async fn a_drive_serving_another_domains_packs(
    owner: kotton::KottonClient,
    other: kotton::KottonClient,
    user: &str,
) -> (
    kotton::KottonClient,
    kotton::KottonClient,
    Vec<(String, Vec<u8>)>,
    (String, String),
    (RunningVault, RunningVault),
) {
    let owners_vault = spawn_vault("the owner's vault").await;
    let others_vault = spawn_vault("the other's vault").await;
    let (mut owner, _) = enrol_vault_from(owner, "owners-device", &owners_vault, user, "vault").await;
    let files: Vec<(String, Vec<u8>)> = (1u8..=3).map(|i| (format!("obj{i}.bin"), vec![i; 64])).collect();
    for (name, body) in &files {
        owner.write_file(user, name, body).await.expect("the owner's write");
    }
    owner
        .sync_mount(user, "local", "vault", Some(SyncDirection::Push))
        .await
        .expect("the owner keeps their files on their drive");
    let (mut other, _) = enrol_vault_from(other, "others-device", &others_vault, user, "vault").await;
    other.write_file(user, "mine.txt", b"the other's own").await.expect("the other's write");
    other
        .sync_mount(user, "local", "vault", Some(SyncDirection::Push))
        .await
        .expect("the other keeps a file on their drive");

    let label = kotton_common::crypto::kdf_labels::sealed_mount_domain(user, "local");
    let domain_of = |vault: &RunningVault| {
        vault
            .vault
            .runtime()
            .secrets()
            .get_secret(&label)
            .expect("the vault's secrets read")
            .expect("the vault recorded the mount's key domain at its first sealed write")
    };
    let (owners_domain, others_domain) = (domain_of(&owners_vault), domain_of(&others_vault));
    assert_ne!(owners_domain, others_domain, "two people's key domains are one");

    // The owner's pool, whole, served as the other's.
    let pool = |vault: &RunningVault| vault.base_path.join("users").join(user).join("data");
    let (from, to) = (pool(&owners_vault), pool(&others_vault));
    std::fs::remove_dir_all(&to).expect("the other's pool cleared");
    copy_tree(&from, &to);
    others_vault
        .vault
        .runtime()
        .secrets()
        .set_secret(&label, &owners_domain)
        .expect("the owner's key domain recorded for the other's mount");
    (owner, other, files, (owners_domain, others_domain), (owners_vault, others_vault))
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("the pool's directory");
    for entry in std::fs::read_dir(from).expect("the owner's pool").flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("a pool file copied");
        }
    }
}

/// The sealed objects a vault keeps for `USER` in `tree`, by key, with their bytes.
pub(crate) async fn sealed_in(vault: &RunningVault, tree: &str) -> Vec<(String, Vec<u8>)> {
    use kotton_device::users::residency::Residency as _;
    let pool = vault.vault.pools().get(USER).expect("the vault keeps a pool for the person");
    let mut out = Vec::new();
    for (key, _, _) in pool.list_sealed(tree, None).await.expect("the tree lists") {
        let blob = pool.read_sealed(tree, &key).await.expect("the object reads");
        out.push((key, blob));
    }
    out.sort();
    out
}

/// The drives a vault keeps for `USER`, by tree.
pub(crate) fn trees_at(vault: &RunningVault) -> Vec<String> {
    use kotton_device::users::residency::Residency as _;
    let pool = vault.vault.pools().get(USER).expect("the vault keeps a pool for the person");
    let mut trees: Vec<String> = pool.shelf_mounts().into_iter().map(|(tree, _)| tree).collect();
    trees.sort();
    trees
}

/// The key domain a vault pinned for `USER`'s `tree` at its first sealed write.
fn domain_at(vault: &RunningVault, tree: &str) -> String {
    vault
        .vault
        .runtime()
        .secrets()
        .get_secret(&kotton_common::crypto::kdf_labels::sealed_mount_domain(USER, tree))
        .expect("the vault's secrets read")
        .expect("the tree pinned the person's key domain at its first write")
}

/// The one tree `device` records `personal` under, at the vault `vault_key`.
pub(crate) async fn personal_tree(device: &RunningDevice, vault_key: &str) -> String {
    let at: Vec<(String, String)> = where_recorded(device, kotton_wire::ipc::FIRST_DRIVE_NAME).await;
    assert_eq!(at.len(), 1, "personal is not recorded at one vault: {at:?}");
    assert_eq!(at[0].0, vault_key, "personal is recorded at another vault: {at:?}");
    at[0].1.clone()
}

/// Where the device records the drive `name`: each vault's key and the tree.
pub(crate) async fn where_recorded(device: &RunningDevice, name: &str) -> Vec<(String, String)> {
    where_recorded_by(&device.daemon, name).await
}

/// [`where_recorded`], of the daemon itself.
async fn where_recorded_by(daemon: &kuserd::DeviceDaemon, name: &str) -> Vec<(String, String)> {
    daemon
        .drives(USER)
        .await
        .expect("the drive record")
        .into_iter()
        .filter(|d| d.name == name)
        .map(|d| (hex::encode(d.vault_key), d.tree))
        .collect()
}

/// **Several drives for one person on one vault, and a drive moved between
/// two vaults, with every device following it** (kotton #56).
///
/// One fixture: alice's devices A and B, and two vaults she enrolled from A
/// before B joined, so B reaches both. The vault enrolled first keeps her
/// first drive, `personal`, the tree her devices sync; the second is a place
/// for drives and keeps no copy of it (kotton #124). A makes a second drive,
/// `photos`, on the first vault, and objects sealed under her key are kept in
/// it: the vault then keeps two drives for her, each a sealed tree with its
/// own contents. B follows
/// the new drive at its next sync without being told, and lists it. A moves
/// `photos` to the second vault: the very sealed bytes are there under a tree
/// of their own, nothing of the drive is left at the first, and B's next sync
/// follows it there. `drive list` names `personal` once, at the vault it
/// lives on, and the second vault's own tree is never written; a move of
/// `personal` is `personal_moves_like_any_drive_and_every_device_follows`'s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_keeps_several_drives_and_a_moved_drive_is_followed_by_every_device() {
    use kotton_wire::ipc::TENANCY_TREE;
    init_crypto();
    let first = spawn_vault("vault").await;
    let second = spawn_vault("second vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, first_id) = enrol_vault_from(client_a, "device-a", &first, USER, "vault").await;
    let (client_a, second_id) = enrol_vault_from(client_a, "device-a", &second, USER, "vault-2").await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    told_of_nothing([&mut client_a, &mut client_b]).await;

    // `personal`, made at the vault enrolled first: what A's tree syncs with.
    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    synced(&mut client_a, "A").await;
    let personal = personal_tree(&a, &first_id.pubkey_hex).await;
    let domain = domain_at(&first, &personal);

    // A second drive on the first vault.
    let made = client_a.drive_create(USER, "photos", Some(DrivePlace::On("vault".into()))).await.expect("drive create");
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!((made[0].name.as_str(), made[0].storage_key()), ("photos", Some(first_id.pubkey_hex.as_str())));
    let at_first = where_recorded(&a, "photos").await;
    assert_eq!(at_first.len(), 1, "{at_first:?}");
    let tree = at_first[0].1.clone();
    assert_ne!(tree, TENANCY_TREE);
    assert_ne!(tree, personal);
    let refused = client_a.drive_create(USER, "photos", Some(DrivePlace::On("vault-2".into()))).await.expect_err("a second drive called photos");
    assert!(refused.to_string().contains("already"), "{refused}");

    // Kept in it: two objects sealed under alice's key, as a device writes them.
    let objects: Vec<(String, Vec<u8>)> = vec![("p/one".into(), vec![1; 300]), ("p/two".into(), vec![2; 500])];
    for (key, body) in &objects {
        let request = serde_json::to_vec(&UserRequest::WriteSealed {
            user_id: USER.into(),
            mount: tree.clone(),
            path: key.clone(),
            blob: body.clone(),
            domain_id: domain.clone(),
            offset: 0,
            total_size: body.len() as u64,
            content_hash: blake3::hash(body).to_hex().to_string(),
        })
        .unwrap();
        let answer = try_ask_the_vault_as(&a, &first_id, request).await.expect("A reaches the vault");
        assert!(matches!(answer, UserResponse::Ok), "{answer:?}");
    }

    // Two drives on one vault, each a tree of its own, beside the tenancy's.
    assert_eq!(trees_at(&first), {
        let mut t = vec![TENANCY_TREE.to_string(), personal.clone(), tree.clone()];
        t.sort();
        t
    });
    assert_eq!(sealed_in(&first, &tree).await, objects, "the second drive holds what was kept in it");
    let first_drive = sealed_in(&first, &personal).await;
    assert!(!first_drive.is_empty(), "personal holds A's sync");
    assert!(
        first_drive.iter().all(|(key, _)| !objects.iter().any(|(k, _)| k == key)),
        "an object of the second drive is in the first"
    );

    // B follows the new drive at its next sync, told by nobody.
    assert!(where_recorded(&b, "photos").await.is_empty(), "B knew of photos before any pass");
    synced(&mut client_b, "B").await;
    assert_eq!(where_recorded(&b, "photos").await, at_first, "B's sync did not follow the new drive");
    let listed = client_b.drive_list(USER).await.expect("drive list on B");
    let at_a_storage = listed.iter().filter(|d| d.kept_by != DriveKeeper::ThisDevice);
    let mut said: Vec<(String, String)> = at_a_storage.map(|d| (d.name.clone(), d.storage_key().unwrap_or_default().to_string())).collect();
    said.sort();
    // `personal` once, where it lives: the second vault is a place for
    // drives, and keeps none.
    let mut want = vec![
        ("personal".to_string(), first_id.pubkey_hex.clone()),
        ("photos".to_string(), first_id.pubkey_hex.clone()),
    ];
    want.sort();
    assert_eq!(said, want, "B's drive list");
    let photos = listed.iter().find(|d| d.name == "photos").unwrap();
    assert!(photos.size.unwrap_or(0) >= 800, "the drive's size is what it holds: {photos:?}");
    // No device keeps a made drive yet — a device keeps no tree of one until
    // drive paths (kotton #58) — so neither says any device keeps it whole.
    assert!(photos.pinned_whole.is_empty(), "a device is said to keep a made drive: {photos:?}");
    assert!(made[0].pinned_whole.is_empty(), "the creating device is said to keep a drive it keeps no tree of");

    // The move: the sealed bytes to the second vault, under the same key.
    let first_drive = sealed_in(&first, &personal).await;
    let moved = client_a.drive_move(USER, "photos", "vault-2", None).await.expect("drive move");
    assert_eq!(moved.keys_refused, 0, "{moved:?}");
    let moved = moved.drives;
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert_eq!(moved[0].storage_key(), Some(second_id.pubkey_hex.as_str()));
    let now = where_recorded(&a, "photos").await;
    assert_eq!(now.len(), 1, "{now:?}");
    assert_eq!(now[0].0, second_id.pubkey_hex);
    let new_tree = now[0].1.clone();
    assert_ne!(new_tree, tree, "the second vault holds the drive under the id the first held");
    assert_eq!(sealed_in(&second, &new_tree).await, objects, "the second vault holds the very sealed bytes");
    assert_eq!(trees_at(&first), {
        let mut t = vec![TENANCY_TREE.to_string(), personal.clone()];
        t.sort();
        t
    }, "the first vault still keeps the moved drive");
    assert!(sealed_in(&first, &personal).await == first_drive, "the move touched personal at the vault it left");

    // B follows it there at its next sync.
    synced(&mut client_b, "B").await;
    assert_eq!(where_recorded(&b, "photos").await, now, "B's sync did not follow the moved drive");
    let shown = client_b.drive_show(USER, "photos").await.expect("drive show on B");
    assert_eq!(shown.iter().filter_map(|d| d.storage_key()).collect::<Vec<_>>(), [second_id.pubkey_hex.as_str()]);

    // Neither device's tree was synced with the second vault: it received
    // only the drive moved to it.
    assert_eq!(trees_at(&second), {
        let mut t = vec![TENANCY_TREE.to_string(), new_tree.clone()];
        t.sort();
        t
    }, "the second vault keeps more than the drive moved to it");
    assert!(sealed_in(&second, TENANCY_TREE).await.is_empty(), "the second vault keeps a copy of the device's tree");
}

/// **`personal` moves like any drive, and every device follows it** (RFC
/// 0002; kotton #124, done-when 4).
///
/// Alice enrols vault A, then vault B, from her device A, and her device B
/// joins and reaches both. Her devices' trees sync with `personal`, made at A;
/// B receives no copy of either device's tree. Then `drive move personal --to
/// vault-2` carries it as a made drive is carried: the very sealed bytes A held
/// are at B, under a tree of B's own whose name is sealed with the first
/// drive's id, and A's tree for it is retired. Every device's tree syncs with
/// it there at its next pass — a write on either reaches the other by way of
/// B, both devices record `personal` at B alone — and A receives nothing more.
/// A move back carries it the same way. No wall-clock sleep: each step waits
/// on the pass or the answer it reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn personal_moves_like_any_drive_and_every_device_follows() {
    use kotton_wire::ipc::{FIRST_DRIVE_ID, FIRST_DRIVE_NAME, TENANCY_TREE};
    init_crypto();
    let vault_a = spawn_vault("vault A").await;
    let vault_b = spawn_vault("vault B").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, a_id) = enrol_vault_from(client_a, "device-a", &vault_a, USER, "vault").await;
    let (client_a, b_id) = enrol_vault_from(client_a, "device-a", &vault_b, USER, "vault-2").await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    told_of_nothing([&mut client_a, &mut client_b]).await;

    // Before any move: the trees sync with personal at A, and B, the vault
    // enrolled second, receives no copy of either.
    client_a.write_file(USER, "before.txt", b"written before the move").await.expect("write on A");
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;
    assert_eq!(client_b.read_file(USER, "before.txt").await.expect("read on B"), b"written before the move");
    let at_a = personal_tree(&a, &a_id.pubkey_hex).await;
    assert_eq!(personal_tree(&b, &a_id.pubkey_hex).await, at_a, "B syncs with another personal than A's");
    assert!(!sealed_in(&vault_a, &at_a).await.is_empty(), "personal at A holds nothing of A's sync");
    assert_eq!(trees_at(&vault_b), [TENANCY_TREE.to_string()], "the vault enrolled second received a drive");
    assert!(sealed_in(&vault_b, TENANCY_TREE).await.is_empty(), "the vault enrolled second received a copy of the device's tree");
    let personal_at = |listed: &[kotton_wire::ipc::DriveDescriptor]| -> Vec<String> {
        listed.iter().filter(|d| d.name == FIRST_DRIVE_NAME).filter_map(|d| d.storage_key().map(str::to_string)).collect()
    };
    let listed = client_b.drive_list(USER).await.expect("drive list on B");
    assert_eq!(personal_at(&listed), [a_id.pubkey_hex.as_str()], "B's drive list names personal once, at A: {listed:?}");

    // The move.
    let held_at_a = sealed_in(&vault_a, &at_a).await;
    let moved = client_a.drive_move(USER, FIRST_DRIVE_NAME, "vault-2", None).await.expect("drive move personal");
    assert_eq!(moved.keys_refused, 0, "{moved:?}");
    assert_eq!(moved.drives.len(), 1, "{moved:?}");
    assert_eq!(moved.drives[0].name, FIRST_DRIVE_NAME);
    assert_eq!(moved.drives[0].storage_key(), Some(b_id.pubkey_hex.as_str()));
    assert_eq!(moved.drives[0].id.as_deref(), Some(FIRST_DRIVE_ID), "the copy is not read as personal");
    let at_b = personal_tree(&a, &b_id.pubkey_hex).await;
    assert_eq!(sealed_in(&vault_b, &at_b).await, held_at_a, "B does not hold the very sealed bytes A held");
    assert!(!trees_at(&vault_a).contains(&at_a), "A still keeps the tree personal moved away from");
    let refused = client_a.drive_move(USER, FIRST_DRIVE_NAME, "vault-2", None).await.expect_err("moved where it lives");
    assert!(refused.to_string().contains("already"), "{refused}");

    // Every device's tree now syncs with it at B, and A receives nothing more.
    client_a.write_file(USER, "after-a.txt", b"written on A after").await.expect("write on A");
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;
    assert_eq!(client_b.read_file(USER, "after-a.txt").await.expect("read on B"), b"written on A after");
    client_b.write_file(USER, "after-b.txt", b"written on B after").await.expect("write on B");
    synced(&mut client_b, "B").await;
    synced(&mut client_a, "A").await;
    assert_eq!(client_a.read_file(USER, "after-b.txt").await.expect("read on A"), b"written on B after");
    assert_eq!(trees_at(&vault_a), [TENANCY_TREE.to_string()], "A received a drive after the move");
    assert!(sealed_in(&vault_a, TENANCY_TREE).await.is_empty(), "A's own tree received the device's tree");
    assert!(sealed_in(&vault_b, &at_b).await.len() > held_at_a.len(), "the passes after the move did not write at B");
    for (who, device, client) in [("A", &a, &mut client_a), ("B", &b, &mut client_b)] {
        assert_eq!(personal_tree(device, &b_id.pubkey_hex).await, at_b, "{who} does not follow personal to B");
        let listed = client.drive_list(USER).await.unwrap_or_else(|e| panic!("drive list on {who}: {e}"));
        assert_eq!(personal_at(&listed), [b_id.pubkey_hex.as_str()], "{who}'s drive list: {listed:?}");
        let status = client.status(USER).await.unwrap_or_else(|e| panic!("{who}'s status: {e}"));
        let held = status.drives.iter().find(|d| d.name == FIRST_DRIVE_NAME).expect("personal in status");
        assert_eq!(held.vaults, ["vault-2"], "{who}'s status says personal is kept elsewhere: {status:?}");
    }

    // A move back carries it the same way: a tree of its own at A, retired at B.
    let back = client_b.drive_move(USER, FIRST_DRIVE_NAME, "vault", None).await.expect("drive move personal back");
    assert_eq!(back.drives[0].storage_key(), Some(a_id.pubkey_hex.as_str()));
    assert_eq!(back.drives[0].id.as_deref(), Some(FIRST_DRIVE_ID));
    assert!(!trees_at(&vault_b).contains(&at_b), "B still keeps the tree personal moved away from");
    client_b.write_file(USER, "back.txt", b"written after the move back").await.expect("write on B");
    synced(&mut client_b, "B").await;
    synced(&mut client_a, "A").await;
    assert_eq!(client_a.read_file(USER, "back.txt").await.expect("read on A"), b"written after the move back");
    let again = personal_tree(&a, &a_id.pubkey_hex).await;
    assert_ne!(again, at_a, "the move back reused the tree A had for it");
    assert_eq!(personal_tree(&b, &a_id.pubkey_hex).await, again, "B does not follow personal back to A");
}

/// **A pass that did not read every vault's listing does not say it
/// followed** (*a drive is where things live*: every device follows a move at
/// its next pass, and a pass that could not follow says so).
///
/// Alice's devices A and B sync with `personal` at vault A. A moves it to vault
/// B, and then vault B stops: it answers no device. B's next pass reads vault
/// A's listing, which no longer names `personal`, and cannot read vault B's, so
/// B records no copy of it and has not learned where it lives: its pass syncs
/// nothing and ends Failed, saying it did not follow because a vault did not
/// answer, and naming no vault. A, whose record names the copy at the vault
/// that stopped, syncs no copy at a vault whose listing it did not read and
/// says the same. Neither pass ends Complete with nothing synced. No sleep:
/// each step waits on the pass it reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_could_not_read_where_personal_moved_is_not_complete() {
    use kotton_wire::ipc::FIRST_DRIVE_NAME;
    const NOT_FOLLOWED: &str =
        "the pass did not follow where 'personal' lives: a vault did not answer, so nothing was synced with it; `drive list` shows where each drive is kept";
    init_crypto();
    let vault_a = spawn_vault("vault A").await;
    let vault_b = spawn_vault("vault B").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, a_id) = enrol_vault_from(client_a, "device-a", &vault_a, USER, "vault").await;
    let (client_a, b_id) = enrol_vault_from(client_a, "device-a", &vault_b, USER, "vault-2").await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;

    // Both devices sync with personal at vault A.
    client_a.write_file(USER, "before.txt", b"written before the move").await.expect("write on A");
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;
    let at_a = personal_tree(&b, &a_id.pubkey_hex).await;
    assert_eq!(personal_tree(&a, &a_id.pubkey_hex).await, at_a, "B syncs with another personal than A's");

    // A moves it to vault B, and vault B stops answering.
    let moved = client_a.drive_move(USER, FIRST_DRIVE_NAME, "vault-2", None).await.expect("drive move personal");
    assert_eq!(moved.drives[0].storage_key(), Some(b_id.pubkey_hex.as_str()), "{moved:?}");
    vault_b.stop().await;

    // B read vault A's listing, which no longer names personal, and could not
    // read vault B's: its pass was for personal, and ends Failed.
    let not_followed = |who: &str, said: std::io::Error| {
        let said = said.to_string();
        assert_eq!(said, NOT_FOLLOWED, "{who}'s pass did not say it did not follow");
        for named in [&a_id.pubkey_hex, &b_id.pubkey_hex] {
            assert!(!said.contains(named.as_str()), "{who}'s pass names a vault: {said}");
        }
        assert!(!said.contains("vault-2") && !said.contains("127.0.0.1"), "{who}'s pass names a vault: {said}");
    };
    let (job, drives) = client_b.sync_drives(USER).await.expect("B's sync");
    assert_eq!(drives, 1, "B's pass is not for personal");
    let said = client_b.sync_await(USER, job, 120).await.expect_err("B's pass says it followed personal");
    not_followed("B", said);

    // A records personal at vault B, whose listing it could not read: it syncs
    // no copy there, and says the same.
    let (job, drives) = client_a.sync_drives(USER).await.expect("A's sync");
    assert_eq!(drives, 1, "A's pass is not for personal");
    let said = client_a.sync_await(USER, job, 120).await.expect_err("A's pass says it followed personal");
    not_followed("A", said);
    drop(vault_a);
}

/// **A pass whose drive record does not read is not Complete** (*a drive is
/// where things live*: a pass that could not follow says so).
///
/// Alice's device syncs with `personal` at her vault. Then a row of her drive
/// record stops reading: its vault's key is not a key. Her next pass reads no
/// vault's listing, so it has not learned where `personal` lives: it is for
/// `personal`, syncs nothing, and ends Failed saying the record does not read,
/// naming no vault. It does not end Complete with nothing synced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_whose_drive_record_does_not_read_is_not_complete() {
    const DOES_NOT_READ: &str = "the pass did not follow where 'personal' lives: this device's record of alice's drives does not read, so no vault's listing was read and nothing was synced; this device's log says what did not read";
    init_crypto();
    let vault = spawn_vault("vault").await;
    let (a, mut client_a, at) = a_person_with_a_drive(&vault).await;
    client_a.write_file(USER, "before.txt", b"written while the record reads").await.expect("write on A");
    synced(&mut client_a, "A").await;

    // A row of alice's record whose vault's key is three bytes, not a key.
    let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", a.machine_db_path().display())).await.expect("A's database");
    sqlx::query(
        "INSERT INTO drives (user_id, vault_key, tenancy, tree, name, node_id, recorded_at) VALUES (?, ?, ?, 'local', 'personal', 'vault', 0)",
    )
    .bind(USER)
    .bind(vec![1u8, 2, 3])
    .bind(USER)
    .execute(&db)
    .await
    .expect("a row that does not read");
    db.close().await;
    assert!(a.daemon.drives(USER).await.is_err(), "A's drive record still reads");

    let (job, drives) = client_a.sync_drives(USER).await.expect("A's sync");
    assert_eq!(drives, 1, "A's pass is not for personal");
    let said = client_a.sync_await(USER, job, 120).await.expect_err("A's pass says it followed personal").to_string();
    assert_eq!(said, DOES_NOT_READ, "A's pass did not say it did not follow");
    assert!(!said.contains(at.pubkey_hex.as_str()), "A's pass names a vault: {said}");
}

/// **A fresh install's first enrolment makes `personal`, and a vault enrolled
/// after it receives nothing** (RFC 0002; kotton #124, done-when 1, 3 and 5).
///
/// Alice's one device enrols a vault and runs no other verb: the vault then
/// keeps one drive for her, `personal`, sealed with the first drive's id,
/// which her `drive list` names there. Her first pass carries her tree to it
/// and her whole-keeper claim with it, so `status` names this device as
/// keeping it whole and tells of no drive kept whole by none. She enrols a
/// second vault: it keeps nothing of hers, before or after a pass. Then `pin
/// personal on-demand` leaves no device keeping it whole, and the answer to
/// that `pin` says so first, as `status` does; `pin personal whole` takes it
/// back. Measured red on `main` (ea767c9), where the enrolment made no drive
/// and every pass synced the tenancy's own tree at every vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_install_makes_personal_at_its_first_vault_and_a_later_vault_receives_nothing() {
    use kotton_wire::ipc::{PinNotice, PinScope, PinValue, FIRST_DRIVE_ID, FIRST_DRIVE_NAME, TENANCY_TREE};
    init_crypto();
    let first = spawn_vault("vault").await;
    let second = spawn_vault("second vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (mut client_a, first_id) = enrol_vault_from(client_a, "device-a", &first, USER, "vault").await;

    // Made at the enrolment, before any pass.
    let made: Vec<String> = trees_at(&first).into_iter().filter(|t| t != TENANCY_TREE).collect();
    assert_eq!(made.len(), 1, "the first enrolment made no drive, or more than one: {made:?}");
    let listed = client_a.drive_list(USER).await.expect("drive list");
    let personal: Vec<_> = listed.iter().filter(|d| d.name == FIRST_DRIVE_NAME).collect();
    assert_eq!(personal.len(), 1, "{listed:?}");
    assert_eq!((personal[0].storage_key(), personal[0].id.as_deref()), (Some(first_id.pubkey_hex.as_str()), Some(FIRST_DRIVE_ID)));
    assert_eq!(personal_tree(&a, &first_id.pubkey_hex).await, made[0]);

    // The first pass carries the tree, and the claim with it.
    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    synced(&mut client_a, "A").await;
    assert!(!sealed_in(&first, &made[0]).await.is_empty(), "the pass did not reach personal");
    assert!(sealed_in(&first, TENANCY_TREE).await.is_empty(), "the pass synced the tenancy's own tree");
    let unkept = |notices: &[PinNotice]| notices.iter().position(|n| matches!(n, PinNotice::NoWholeDevice { drive } if drive == FIRST_DRIVE_NAME));
    let status = client_a.status(USER).await.expect("status");
    let held = status.drives.iter().find(|d| d.name == FIRST_DRIVE_NAME).expect("personal in status");
    assert_eq!(held.pinned_whole, ["this device"], "the enrolling device does not keep personal whole: {status:?}");
    assert_eq!(unkept(&status.notices), None, "{:?}", status.notices);

    // A vault enrolled after it holds nothing.
    let (mut client_a, _second_id) = enrol_vault_from(client_a, "device-a", &second, USER, "vault-2").await;
    assert_eq!(trees_at(&second), [TENANCY_TREE.to_string()], "the second enrolment made a drive");
    synced(&mut client_a, "A").await;
    assert_eq!(trees_at(&second), [TENANCY_TREE.to_string()], "a pass made a drive at the second vault");
    assert!(sealed_in(&second, TENANCY_TREE).await.is_empty(), "a pass synced the device's tree to the second vault");
    let listed = client_a.drive_list(USER).await.expect("drive list");
    let stored = |d: &&kotton_wire::ipc::DriveDescriptor| d.kept_by != DriveKeeper::ThisDevice;
    assert!(listed.iter().filter(stored).all(|d| d.storage() == Some("vault")), "a drive is said to be at the second vault: {listed:?}");

    // The pin that leaves no device keeping it whole says so, first.
    let personal_scope = PinScope::Drive { drive: FIRST_DRIVE_NAME.into() };
    let answer = client_a.pin_set(USER, personal_scope.clone(), Some(PinValue::OnDemand)).await.expect("pin personal on-demand");
    assert_eq!(unkept(&answer.notices), Some(0), "the pin's answer does not lead with it: {:?}", answer.notices);
    let status = client_a.status(USER).await.expect("status");
    assert_eq!(unkept(&status.notices), Some(0), "status does not lead with it: {:?}", status.notices);
    let answer = client_a.pin_set(USER, personal_scope, Some(PinValue::Whole)).await.expect("pin personal whole");
    assert_eq!(unkept(&answer.notices), None, "{:?}", answer.notices);
}

/// **Two makings of `personal` at once on one device make one** (kotton
/// #124). Alice's device records a vault that cannot answer it — a key no
/// vault holds, at a vault's address — so her first enrolment cannot tell
/// whether `personal` is kept there, makes none, and `status` says it is not
/// found and how to make it. With that vault revoked, two makings of it run at
/// once, as two enrolments finishing together would: the second waits on the
/// first, reads its listing, and makes nothing, so the vault keeps one tree
/// sealed `first`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_makings_of_personal_at_once_on_one_device_make_one() {
    use kotton_device::users::drive_verbs::{make_first, MadeFirst};
    use kotton_wire::ipc::{PinNotice, FIRST_DRIVE_ID, FIRST_DRIVE_NAME, TENANCY_TREE};
    init_crypto();
    let first = spawn_vault("vault").await;
    let elsewhere = spawn_vault("elsewhere").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");

    // A vault of hers that does not answer: a key no vault holds, so the
    // handshake at that address fails at once.
    let ghost = ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
    let ghost_did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&ghost).unwrap().to_string();
    let at = elsewhere.vault.runtime().peer_listen_addr().expect("the vault listens");
    a.daemon
        .insert_paired_node(USER, kotton_crypto::ed25519::VerifyingKey::from_bytes(&ghost).unwrap(), at)
        .await
        .expect("the unanswering vault");
    kotton_peer::daemon::drives::record(&a.daemon.machine_db(), USER, &ghost).await.expect("recorded as a vault");

    let (mut client_a, first_id) = enrol_vault_from(client_a, "device-a", &first, USER, "vault").await;
    assert_eq!(trees_at(&first), [TENANCY_TREE.to_string()], "a drive was made though a vault did not answer");
    let status = client_a.status(USER).await.expect("status");
    let not_found = status.notices.first().expect("status says nothing of personal");
    assert_eq!(not_found, &PinNotice::NotFound { drive: FIRST_DRIVE_NAME.into() }, "{:?}", status.notices);
    assert!(not_found.said().contains("add or enrol that vault first"), "{}", not_found.said());

    client_a.revoke_node(USER, &ghost_did).await.expect("revoke the unanswering vault");
    let (runtime, db) = (a.daemon.runtime(), a.daemon.machine_db());
    let store = a.daemon.users().get(USER).expect("alice is resident");
    let key: [u8; 32] = hex::decode(&first_id.pubkey_hex).unwrap().try_into().unwrap();
    let (one, two) = tokio::join!(
        make_first(&runtime, &store, &db, USER, &key, None),
        make_first(&runtime, &store, &db, USER, &key, None)
    );
    let mut said = [one.expect("the first making"), two.expect("the second making")];
    said.sort_by_key(|m| matches!(m, MadeFirst::Kept));
    assert_eq!(said, [MadeFirst::Made, MadeFirst::Kept], "two makings at once did not make exactly one");
    let made: Vec<String> = trees_at(&first).into_iter().filter(|t| t != TENANCY_TREE).collect();
    assert_eq!(made.len(), 1, "the vault keeps more than one personal: {made:?}");
    let listed = client_a.drive_list(USER).await.expect("drive list");
    let personal: Vec<_> = listed.iter().filter(|d| d.name == FIRST_DRIVE_NAME).collect();
    assert_eq!(personal.len(), 1, "{listed:?}");
    assert_eq!(personal[0].id.as_deref(), Some(FIRST_DRIVE_ID));
    let status = client_a.status(USER).await.expect("status");
    assert!(
        !status.notices.iter().any(|n| matches!(n, PinNotice::NotFound { .. } | PinNotice::Twice { .. })),
        "{:?}",
        status.notices
    );
}

/// **Every device finds the same `personal`, however it came to the person**
/// (RFC 0002; kotton #124, done-when 2). Alice's device A enrols two vaults;
/// B joins A, C joins A after it, and R recovers from the vault holding
/// `personal` with the phrase alone. Each records the vaults as it came to
/// them — handed them at its join, or naming one by the recovery line — and
/// none has been told where `personal` is. After one pass each, all four
/// record `personal` at the vault A enrolled first, under the one tree that
/// vault lists sealed as it, found from the listing alone; and a write on A
/// reaches R by way of it. A device that joined cannot admit another today
/// (an admit needs the identity's key), so a join through a joiner is held at
/// the record, with every order and label a handout can carry
/// (`kotton_peer::daemon::drives`' `every_device_finds_personal_from_the_listings_alone`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_device_finds_the_same_personal_whether_it_joined_or_recovered() {
    init_crypto();
    let first = spawn_vault("vault").await;
    let second = spawn_vault("second vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let phrase = client_a.add_recovery_phrase(USER).await.expect("add_recovery_phrase on A");
    let (client_a, first_id) = enrol_vault_from(client_a, "device-a", &first, USER, "vault").await;
    let (client_a, _second_id) = enrol_vault_from(client_a, "device-a", &second, USER, "vault-2").await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (client_a, mut client_b, _) = enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    let c = spawn_device("device C").await;
    let client_c = connect_when_ready(&c.ipc, "client C").await;
    let (mut client_a, mut client_c, _) = enroll_streamed_as(client_a, client_c, USER, "device-a", "device-c", Posture::Full).await;

    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    synced(&mut client_a, "A").await;
    let want = personal_tree(&a, &first_id.pubkey_hex).await;
    synced(&mut client_b, "B").await;
    synced(&mut client_c, "C").await;
    let (r, mut client_r) = recover_from(&phrase, USER, &first_id).await;
    synced(&mut client_r, "R").await;
    for (who, device) in [("B, which joined A", &b), ("C, which joined A after B", &c), ("R, which recovered", &r)] {
        assert_eq!(personal_tree(device, &first_id.pubkey_hex).await, want, "{who} found another personal than A's");
    }
    assert_eq!(client_r.read_file(USER, "from-a.txt").await.expect("read on R"), b"written on A");
}

/// **A move admits every key the vault it leaves lists, and carries none that
/// is not canonical** (kotton #274). A move takes the source vault's listing
/// as the keys it reads there and writes at the other vault, so the listing is
/// what the vault it leaves controls. Here that vault lists `x\y` in the
/// drive's tree: a file `x%5Cy`, which the store's encoding writes and a
/// filesystem listing decodes to a key holding a `\`, not a storage key. The
/// listing is the vault's own, through the store's sealed view at its root:
/// the prefix is admitted (kotton #275) and a leaf's key is passed through as
/// the store spelled it.
///
/// The move refuses the key where the listing enters it, before any read or
/// write: every canonical object is carried and the copy is named finished,
/// the other vault holds those and nothing beside its tree, and the answer
/// counts the refused key. Before the admission, the device asked the vault
/// it leaves to read a key that is not canonical, and the whole move was
/// refused there.
///
/// The tree also holds `..%2Fx`, once listed as `../x`, with a file beside
/// the tree at `x` that a read of `../x` would find, and `a%zz`. The store's
/// encoding writes neither, so a filesystem listing names neither (kotton
/// #349): the move is never handed them, and nothing is read beside the tree.
/// A bucket's or a peer's listing can still name `../x`; carrying such a
/// listing end to end wants a fixture that serves it directly.
///
/// The vault the drive leaves then retires it: its retire walks the same
/// listing (`kvaultd::tenancy::clear_shelf`) and admits it as the move does
/// (kotton #310), so it refuses `x\y` rather than asking its store to delete
/// it, deletes the rest, and removes the tree's directory whole, the refused
/// file and the unlisted ones with it. The move answers the drive moved, with
/// `keys_refused` 1; the drive is at the other vault alone, and the `x`
/// beside the tree it left is untouched. Before the vault admitted its
/// listing, its retire failed and the drive was left at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_refuses_a_listed_key_that_is_not_canonical_and_says_so() {
    use kotton_device::users::residency::Residency as _;
    init_crypto();
    let first = spawn_vault("vault").await;
    let second = spawn_vault("second vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, first_id) = enrol_vault_from(client_a, "device-a", &first, USER, "vault").await;
    let (mut client_a, second_id) = enrol_vault_from(client_a, "device-a", &second, USER, "vault-2").await;
    // A's first write pins the person's key domain at the vault, in personal.
    client_a.write_file(USER, "from-a.txt", b"written on A").await.expect("write on A");
    synced(&mut client_a, "A").await;
    let domain = domain_at(&first, &personal_tree(&a, &first_id.pubkey_hex).await);

    client_a.drive_create(USER, "photos", Some(DrivePlace::On("vault".into()))).await.expect("drive create");
    let tree = where_recorded(&a, "photos").await[0].1.clone();
    let objects: Vec<(String, Vec<u8>)> = vec![("p/one".into(), vec![1; 300])];
    for (key, body) in &objects {
        let request = serde_json::to_vec(&UserRequest::WriteSealed {
            user_id: USER.into(),
            mount: tree.clone(),
            path: key.clone(),
            blob: body.clone(),
            domain_id: domain.clone(),
            offset: 0,
            total_size: body.len() as u64,
            content_hash: blake3::hash(body).to_hex().to_string(),
        })
        .unwrap();
        let answer = try_ask_the_vault_as(&a, &first_id, request).await.expect("A reaches the vault");
        assert!(matches!(answer, UserResponse::Ok), "{answer:?}");
    }

    // The vault the drive leaves lists `x\y` in its tree, and not the names
    // its store never writes.
    let tree_dir = |vault: &RunningVault, tree: &str| {
        let pool = vault.vault.pools().get(USER).expect("the vault keeps a pool for the person");
        pool.shelf_mounts().into_iter().find(|(t, _)| t == tree).expect("the tree rests on a directory").1
    };
    let source_dir = tree_dir(&first, &tree);
    for name in ["x%5Cy", "..%2Fx", "a%zz"] {
        std::fs::write(source_dir.join(name), b"served").expect("plant a served key");
    }
    std::fs::write(source_dir.parent().unwrap().join("x"), b"beside the served tree").expect("the bytes ../x reads");
    let pool = first.vault.pools().get(USER).expect("the vault keeps a pool for the person");
    let listed: Vec<String> = pool.list_sealed(&tree, None).await.expect("the tree lists").into_iter().map(|(k, _, _)| k).collect();
    assert!(listed.iter().any(|k| k == "x\\y"), "the source vault lists `x\\y` as the move will read it: {listed:?}");
    assert!(
        !listed.iter().any(|k| k == "../x" || k.starts_with("a%")),
        "the source vault lists a name its store never writes: {listed:?}"
    );

    let moved = client_a.drive_move(USER, "photos", "vault-2", None).await.expect("drive moved");
    assert_eq!(moved.keys_refused, 1, "the refusal is not in the move's answer: {moved:?}");
    assert_eq!(moved.drives.len(), 1, "{moved:?}");
    assert_eq!(moved.drives[0].storage_key(), Some(second_id.pubkey_hex.as_str()));
    assert!(!trees_at(&first).contains(&tree), "the vault the drive left still keeps its tree");
    assert!(!source_dir.exists(), "the vault the drive left kept the tree's directory, or the file it refused");
    assert_eq!(
        std::fs::read(source_dir.parent().unwrap().join("x")).expect("the file beside the tree"),
        b"beside the served tree",
        "the retire reached outside the tree it retired"
    );
    let at = where_recorded(&a, "photos").await;
    assert_eq!(at.len(), 1, "the drive is recorded at more than the vault it moved to: {at:?}");
    let new_tree = at.iter().find(|(vault, _)| *vault == second_id.pubkey_hex).expect("the drive is recorded at the second vault").1.clone();
    assert_ne!(new_tree, tree);
    let dest_dir = tree_dir(&second, &new_tree);
    assert!(!dest_dir.parent().unwrap().join("x").exists(), "`../x` was written beside the other vault's tree");
    assert_eq!(sealed_in(&second, &new_tree).await, objects, "the other vault holds the canonical objects and nothing else");
}

/// Alice's devices A and B, and two vaults A enrolled before B joined, so
/// both reach both: `personal` at the first, synced by both devices. Neither
/// holds a channel, so the passes after this are the ones a case asks for.
async fn two_devices_and_two_vaults() -> (
    RunningVault,
    VaultIdentity,
    RunningVault,
    VaultIdentity,
    RunningDevice,
    kotton::KottonClient,
    RunningDevice,
    kotton::KottonClient,
) {
    init_crypto();
    let first = spawn_vault("vault").await;
    let second = spawn_vault("second vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, first_id) = enrol_vault_from(client_a, "device-a", &first, USER, "vault").await;
    let (client_a, second_id) = enrol_vault_from(client_a, "device-a", &second, USER, "vault-2").await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    told_of_nothing([&mut client_a, &mut client_b]).await;
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;
    (first, first_id, second, second_id, a, client_a, b, client_b)
}

/// What the vault answers `device`, dialling it under its own key, to `request`.
async fn as_device(device: &RunningDevice, vault: &VaultIdentity, request: &VaultPeerRequest) -> UserResponse {
    try_ask_the_vault_as(device, vault, serde_json::to_vec(request).unwrap()).await.expect("the device reaches the vault")
}

/// The lease the vault gave, or a panic naming what it answered instead.
fn the_lease(answer: UserResponse) -> kotton_wire::ipc::DriveLease {
    match answer {
        UserResponse::DriveHold { lease, .. } => lease,
        other => panic!("the vault gave no lease: {other:?}"),
    }
}

/// **A pass that writes into a drive while another device moves it is
/// refused, and its write lands in the moved copy** (kotton #143,
/// done-when (a)). Device A holds `personal` at the vault it lives on, as its
/// move does from before it lists the drive to the retire; B writes a file
/// and syncs. B's pass is refused with a sentence saying the drive is being
/// moved, and the vault takes none of it: what A's move listed is all the
/// drive holds. The file is still on B. A moves `personal`; B's next pass
/// follows it and sends the file there, and A reads it from there: refused,
/// then in the moved copy, never lost. No wall-clock sleep: the hold is taken
/// and let go by the requests a move sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_into_a_drive_another_device_is_moving_is_refused_and_its_write_reaches_the_moved_copy() {
    use kotton_wire::ipc::{Holding, MadeDrive, FIRST_DRIVE_NAME};
    let (first, first_id, _second, second_id, a, mut client_a, b, mut client_b) = two_devices_and_two_vaults().await;
    let at_first = personal_tree(&a, &first_id.pubkey_hex).await;
    let personal = MadeDrive::from_tree(&at_first).expect("personal is a made drive");
    let hold = VaultPeerRequest::TenantDriveHold { user_id: USER.into(), holding: Holding::Drive(personal), lease: None };
    let lease = the_lease(as_device(&a, &first_id, &hold).await);
    let held = sealed_in(&first, &at_first).await;

    client_b.write_file(USER, "during.txt", b"written on B during the move").await.expect("write on B");
    let (job, _) = client_b.sync_drives(USER).await.expect("B's sync");
    let refused = client_b.sync_await(USER, job, 120).await.expect_err("B's pass wrote into a drive A holds");
    assert!(refused.to_string().contains("is moving this drive"), "{refused}");
    assert_eq!(sealed_in(&first, &at_first).await, held, "the vault took a write into a drive another device holds");
    assert_eq!(client_b.read_file(USER, "during.txt").await.expect("read on B"), b"written on B during the move");

    let let_go = VaultPeerRequest::TenantDriveLetGo { user_id: USER.into(), holding: Holding::Drive(personal), lease };
    assert!(matches!(as_device(&a, &first_id, &let_go).await, UserResponse::Ok));
    let moved = client_a.drive_move(USER, FIRST_DRIVE_NAME, "vault-2", None).await.expect("drive move personal");
    assert_eq!(moved.drives[0].storage_key(), Some(second_id.pubkey_hex.as_str()));
    synced(&mut client_b, "B").await;
    synced(&mut client_a, "A").await;
    assert_eq!(client_a.read_file(USER, "during.txt").await.expect("read on A"), b"written on B during the move");
    assert_eq!(personal_tree(&b, &second_id.pubkey_hex).await, personal_tree(&a, &second_id.pubkey_hex).await);
}

/// **Two devices moving one drive at once end with one finished copy**
/// (kotton #143, done-when (b)). While A holds `photos` where it lives, B's
/// move of it is refused, naming the drive as being moved. Then B's move is
/// paused once it has listed every vault and planned to carry `photos` from
/// the first vault (`TestHooks::pause_next_move_after_listing`), and A's
/// whole move to the second vault runs meanwhile. Let go, B's move goes to
/// hold the source it planned on, which A's move retired: the vault refuses
/// the take, and B is refused with a sentence. The vaults list exactly one
/// finished copy of the drive's id, holding every object, and the first vault
/// keeps none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_moving_one_drive_at_once_end_with_one_finished_copy() {
    use kotton_wire::ipc::{Holding, MadeDrive};
    let (first, first_id, second, _second_id, a, mut client_a, b, mut client_b) = two_devices_and_two_vaults().await;
    client_a.drive_create(USER, "photos", Some(DrivePlace::On("vault".into()))).await.expect("drive create");
    let tree = where_recorded(&a, "photos").await[0].1.clone();
    let domain = domain_at(&first, &personal_tree(&a, &first_id.pubkey_hex).await);
    let objects: Vec<(String, Vec<u8>)> = vec![("p/one".into(), vec![1; 300]), ("p/two".into(), vec![2; 500])];
    for (key, body) in &objects {
        let write = VaultPeerRequest::WriteSealed {
            user_id: USER.into(),
            mount: tree.clone(),
            path: key.clone(),
            blob: body.clone(),
            domain_id: domain.clone(),
            offset: 0,
            total_size: body.len() as u64,
            content_hash: blake3::hash(body).to_hex().to_string(),
        };
        assert!(matches!(as_device(&a, &first_id, &write).await, UserResponse::Ok));
    }
    synced(&mut client_b, "B").await;

    let photos = MadeDrive::from_tree(&tree).expect("photos is a made drive");
    let hold = VaultPeerRequest::TenantDriveHold { user_id: USER.into(), holding: Holding::Drive(photos), lease: None };
    let lease = the_lease(as_device(&a, &first_id, &hold).await);
    let refused = client_b.drive_move(USER, "photos", "vault-2", None).await.expect_err("B moved a drive A holds");
    assert!(refused.to_string().contains("'photos' is being moved by"), "{refused}");
    let let_go = VaultPeerRequest::TenantDriveLetGo { user_id: USER.into(), holding: Holding::Drive(photos), lease };
    assert!(matches!(as_device(&a, &first_id, &let_go).await, UserResponse::Ok));

    let (reached, release) = b.daemon.runtime().test_hooks.pause_next_move_after_listing();
    let moving_b = tokio::spawn(async move {
        let by_b = client_b.drive_move(USER, "photos", "vault-2", None).await;
        (client_b, by_b)
    });
    reached.await.expect("B's move reached its pause after listing");
    let by_a = client_a.drive_move(USER, "photos", "vault-2", None).await.expect("A's move, while B's waited");
    assert_eq!(by_a.drives.len(), 1, "{by_a:?}");
    release.send(()).expect("B's move is waiting");
    let (_client_b, by_b) = moving_b.await.expect("B's move ran to its end");
    let refused = by_b.expect_err("B moved a drive A moved while B's move waited");
    assert!(refused.to_string().contains("'photos' could not be held on 'vault'"), "{refused}");
    let shown = client_a.drive_show(USER, "photos").await.expect("drive show");
    let finished: Vec<_> = shown.iter().filter(|d| !d.unfinished).collect();
    assert_eq!(finished.len(), 1, "two moves at once left {} finished copies: {shown:?}", finished.len());
    assert!(!trees_at(&first).contains(&tree), "the vault the drive left still keeps it");
    let now = where_recorded(&a, "photos").await;
    assert_eq!(now.len(), 1, "{now:?}");
    assert_eq!(sealed_in(&second, &now[0].1).await, objects, "the one copy does not hold the drive");
}

/// **Two devices creating one name at once end with one drive and one
/// refusal** (kotton #143, done-when (c)), on one vault and on two. While A
/// holds the person's making of a drive at the vault with the lowest key,
/// B's create is refused, naming a drive as being made. Then A and B each
/// create `music` at once: one makes it and the other is refused, and the
/// person has one drive called `music`; again with each aiming at a
/// different vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_creating_one_name_at_once_end_with_one_drive_and_one_refusal() {
    use kotton_wire::ipc::Holding;
    let (_first, first_id, _second, second_id, a, mut client_a, _b, mut client_b) = two_devices_and_two_vaults().await;
    let lowest = if first_id.pubkey_hex < second_id.pubkey_hex { &first_id } else { &second_id };
    let hold = VaultPeerRequest::TenantDriveHold { user_id: USER.into(), holding: Holding::Making, lease: None };
    let lease = the_lease(as_device(&a, lowest, &hold).await);
    let refused = client_b.drive_create(USER, "held", Some(DrivePlace::On("vault".into()))).await.expect_err("B made a drive while A holds the making");
    assert!(refused.to_string().contains("a drive is being made by"), "{refused}");
    let let_go = VaultPeerRequest::TenantDriveLetGo { user_id: USER.into(), holding: Holding::Making, lease };
    assert!(matches!(as_device(&a, lowest, &let_go).await, UserResponse::Ok));

    for (name, on_a, on_b) in [("music", "vault", "vault"), ("films", "vault", "vault-2")] {
        let (by_a, by_b) = tokio::join!(client_a.drive_create(USER, name, Some(DrivePlace::On(on_a.into()))), client_b.drive_create(USER, name, Some(DrivePlace::On(on_b.into()))));
        assert_eq!(
            usize::from(by_a.is_ok()) + usize::from(by_b.is_ok()),
            1,
            "two creates of '{name}' at once did not make exactly one: {by_a:?} {by_b:?}"
        );
        let listed = client_a.drive_list(USER).await.expect("drive list");
        assert_eq!(listed.iter().filter(|d| d.name == name).count(), 1, "{listed:?}");
    }
}

/// **(a) with B keeping `personal` on demand, in less room than the file**
/// (kotton #143). An on-demand device short of room lets go of content once a
/// pass has sent it, so a pass refused mid-move must not let go of what it did
/// not send. B is set on demand and given a budget of 100 kB for both vaults'
/// drives (the mount's `--budget`), so every pass of B's that reaches its
/// keep step evicts down to it; then it writes a 600 kB file while A holds
/// `personal` where it lives. B's pass is refused at its push, and the vault
/// holds none of it. B still reads the whole file, and the vault never had
/// it, so that read is from what B kept over its budget. A moves `personal`;
/// B's next pass, under the same budget, sends the file to the moved copy
/// before it evicts anything, and A reads it from there, byte for byte. A
/// pass's push comes before its keep step, and the keep step lets go only of
/// content the drive lists (`kotton_store::runtime::user::sync::keep_whole`),
/// which is what this holds end to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_on_demand_device_keeps_what_a_refused_pass_did_not_send_and_it_reaches_the_moved_copy() {
    use kotton_wire::ipc::{Holding, MadeDrive, PinScope, PinValue, FIRST_DRIVE_NAME};
    let (first, first_id, _second, second_id, a, mut client_a, _b, mut client_b) = two_devices_and_two_vaults().await;
    client_b
        .pin_set(USER, PinScope::Drive { drive: FIRST_DRIVE_NAME.into() }, Some(PinValue::OnDemand))
        .await
        .expect("pin personal on-demand on B");
    for vault in ["vault", "vault-2"] {
        client_b.mount(USER, vault, "/", "/", Some(100_000), vec![]).await.expect("B's budget for the drive");
    }
    synced(&mut client_b, "B").await;
    let at_first = personal_tree(&a, &first_id.pubkey_hex).await;
    let personal = MadeDrive::from_tree(&at_first).expect("personal is a made drive");
    let hold = VaultPeerRequest::TenantDriveHold { user_id: USER.into(), holding: Holding::Drive(personal), lease: None };
    let lease = the_lease(as_device(&a, &first_id, &hold).await);
    let held = sealed_in(&first, &at_first).await;

    let body: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
    client_b.write_file(USER, "big-during.bin", &body).await.expect("write on B");
    let (job, _) = client_b.sync_drives(USER).await.expect("B's sync");
    let refused = client_b.sync_await(USER, job, 120).await.expect_err("B's pass wrote into a drive A holds");
    assert!(refused.to_string().contains("is moving this drive"), "{refused}");
    assert_eq!(sealed_in(&first, &at_first).await, held, "the vault took a write into a drive another device holds");
    assert_eq!(client_b.read_file(USER, "big-during.bin").await.expect("read on B"), body, "B let go of what it had not sent");

    let let_go = VaultPeerRequest::TenantDriveLetGo { user_id: USER.into(), holding: Holding::Drive(personal), lease };
    assert!(matches!(as_device(&a, &first_id, &let_go).await, UserResponse::Ok));
    let moved = client_a.drive_move(USER, FIRST_DRIVE_NAME, "vault-2", None).await.expect("drive move personal");
    assert_eq!(moved.drives[0].storage_key(), Some(second_id.pubkey_hex.as_str()));
    synced(&mut client_b, "B").await;
    synced(&mut client_a, "A").await;
    assert_eq!(client_a.read_file(USER, "big-during.bin").await.expect("read on A"), body);
}

/// Every file under `at`, by its name and its bytes.
fn files_under(at: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let (mut files, mut pending) = (Vec::new(), vec![at.to_path_buf()]);
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(held) = std::fs::read(&path) {
                files.push((entry.file_name().to_string_lossy().into_owned(), held));
            }
        }
    }
    files
}

/// **Nothing of a device's own drive leaves the device** (RFC 0002; kotton #1199). A makes a
/// drive of its own before it enrols a storage, and writes in it before and after; A and B
/// sync, and C joins after and syncs. The storage keeps the trees it kept and no object of the
/// drive's, B and C hold none either, and a file written beside it in the person's tree
/// reaches all three, so the passes are shown to carry.
///
/// Each lists the drive it made itself as alice's identity came to it, and no other device's.
/// A renames the drive once the three are in step: A lists it, and no other device does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_of_a_devices_own_drive_reaches_the_storage_or_another_device() {
    init_crypto();
    let vault = spawn_vault("vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let theirs = |device: &RunningDevice| device.daemon.runtime().base_dir().join("users").join(USER);
    let desk = {
        let made = client_a.drive_create(USER, "Desk", Some(DrivePlace::Here)).await.expect("a drive of A's own");
        assert_eq!((made.len(), &made[0].kept_by), (1, &DriveKeeper::ThisDevice));
        let desk = made[0].id.clone().expect("its id");
        let store = a.daemon.users().get(USER).expect("alice is resident");
        store.own_drive(&desk).expect("open").write_file("/own-before.txt", b"before the enrol").await.expect("write");
        desk
    };

    let (client_a, first) = enrol_vault_from(client_a, "device-a", &vault, USER, "vault").await;
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    let tree = personal_tree(&a, &first.pubkey_hex).await;
    let trees = trees_at(&vault);
    {
        let store = a.daemon.users().get(USER).expect("alice is resident");
        let own = store.own_drive(&desk).expect("still open");
        // Packed, as its upkeep leaves it, and loose beside that.
        store.maintain_own_drives(0).await;
        own.write_file("/own-after.txt", b"after the enrol").await.expect("write");
    }
    client_a.write_file(USER, "shared.txt", b"in the person's tree").await.expect("write on A");
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;
    let c = spawn_device("device C").await;
    let client_c = connect_when_ready(&c.ipc, "client C").await;
    let (mut client_a, mut client_c, _node_c) =
        enroll_streamed_as(client_a, client_c, USER, "device-a", "device-c", Posture::Full).await;
    synced(&mut client_c, "C").await;
    synced(&mut client_a, "A").await;

    let kept = files_under(&theirs(&a).join("drives"));
    assert!(kept.iter().any(|(name, _)| name.starts_with("c-")) && kept.len() > 3, "the drive is not both packed and loose: {}", kept.len());
    assert_eq!(trees_at(&vault), trees, "the storage was given a tree");
    assert!(!sealed_in(&vault, &tree).await.is_empty(), "the storage's tree holds nothing to look through");
    for (who, at) in [("the storage", vault.base_path.clone()), ("B", theirs(&b)), ("C", theirs(&c))] {
        let held = files_under(&at);
        assert!(!held.is_empty(), "{who} holds nothing to look through");
        for (name, bytes) in &held {
            assert!(!kept.iter().any(|(_, own)| own == bytes), "{who} holds {name}, a file of A's own drive");
        }
    }
    client_a.drive_rename(USER, "Desk", "Study").await.expect("the rename");
    let own_of = |listed: &[kotton_wire::ipc::DriveDescriptor]| -> Vec<String> {
        listed.iter().filter(|d| d.kept_by == DriveKeeper::ThisDevice).map(|d| d.name.clone()).collect()
    };
    let listed = client_a.drive_list(USER).await.expect("drive list on A");
    assert_eq!(own_of(&listed), [STARTING_NAME, "Study"]);
    assert!(listed.iter().any(|d| d.name == kotton_wire::ipc::FIRST_DRIVE_NAME && d.storage_key() == Some(first.pubkey_hex.as_str())), "{listed:?}");
    for (who, device, client) in [("B", &b, &mut client_b), ("C", &c, &mut client_c)] {
        let listed = client.drive_list(USER).await.expect("drive list");
        let mut names: Vec<_> = listed.iter().map(|d| d.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, [STARTING_NAME, kotton_wire::ipc::FIRST_DRIVE_NAME], "{who}: {listed:?}");
        assert_eq!(client.read_file(USER, "shared.txt").await.expect("the shared file"), b"in the person's tree");
        for name in ["own-before.txt", "own-after.txt"] {
            assert!(client.read_file(USER, name).await.is_err(), "{who} reads {name}");
        }
        let store = device.daemon.users().get(USER).expect("alice is resident");
        let own = store.own_drives().expect("read");
        assert!(own.len() == 1 && own[0].id != desk, "{who} is told of A's own drive");
    }
    let store = a.daemon.users().get(USER).expect("alice is resident");
    let own = store.own_drive(&desk).expect("open");
    assert_eq!(own.read_file("/own-before.txt").await.expect("read"), b"before the enrol");
    assert_eq!(own.read_file("/own-after.txt").await.expect("read"), b"after the enrol");
}

/// **The drive a device makes as an identity comes to it is in nothing a storage or another device
/// holds**: a file kept in A's, before its person enrols a storage and before B joins, is on neither
/// after both sync, and B lists the drive it made itself beside `personal` and not A's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_devices_own_drive_is_in_nothing_a_storage_or_another_device_holds() {
    const KEPT: &[u8] = b"kept on the first device alone";
    init_crypto();
    let vault = spawn_vault("vault").await;
    let a = spawn_device("device A").await;
    let mut client_a = connect_when_ready(&a.ipc, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let its_own = |device: &RunningDevice| {
        let store = device.daemon.users().get(USER).expect("alice is resident");
        let mut own = store.own_drives().expect("read");
        assert_eq!((own.len(), own[0].name.as_str()), (1, STARTING_NAME));
        (store, own.remove(0).id)
    };
    let (on_a, made_by_a) = its_own(&a);
    on_a.own_drive(&made_by_a).expect("open").write_file("/Documents/only-here.txt", KEPT).await.expect("write");

    let (client_a, _first) = enrol_vault_from(client_a, "device-a", &vault, USER, "vault").await;
    let trees = trees_at(&vault);
    let b = spawn_device("device B").await;
    let client_b = connect_when_ready(&b.ipc, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;

    let mut listed: Vec<_> =
        client_b.drive_list(USER).await.expect("drive list on B").iter().map(|d| (d.name.clone(), d.id.clone().unwrap_or_default())).collect();
    listed.sort();
    let (on_b, made_by_b) = its_own(&b);
    assert_ne!(made_by_a, made_by_b);
    let mut want = vec![(STARTING_NAME.to_string(), made_by_b.clone()), ("personal".to_string(), kotton_wire::ipc::FIRST_DRIVE_ID.to_string())];
    want.sort();
    assert_eq!(listed, want);
    assert!(on_b.own_drive(&made_by_b).expect("open").list_children("/").await.expect("it lists").is_empty(), "the join made a folder");
    assert!(client_b.read_file(USER, "/Documents/only-here.txt").await.is_err());

    let theirs = |device: &RunningDevice| device.daemon.runtime().base_dir().join("users").join(USER);
    let kept = files_under(&theirs(&a).join("drives"));
    assert!(!kept.is_empty(), "A's own drive holds nothing to look for");
    assert_eq!(trees_at(&vault), trees, "the storage was given a tree");
    for (who, at) in [("the storage", vault.base_path.clone()), ("B", theirs(&b))] {
        let held = files_under(&at);
        assert!(!held.is_empty(), "{who} holds nothing to look through");
        for (name, bytes) in &held {
            assert!(!kept.iter().any(|(_, own)| own == bytes), "{who} holds {name}, a file of A's own drive");
        }
    }
    assert_eq!(on_a.own_drive(&made_by_a).expect("open").read_file("/Documents/only-here.txt").await.expect("read"), KEPT);
}

/// **What an app writes in a device's own drive is on no other device and in nothing a storage
/// lists**, through the real runner: A and B each keep a storage and give one app every drive.
/// On A the app has a directory for `personal`, one for the drive A made for its person and one for
/// the drive they made there, and writes a file through the last. After both sync, B's app has the
/// first, once it is added there, and one for the drive B made, reads the shared file through the
/// first and the other through neither, and the storage keeps the trees it kept and nothing of that drive's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_app_writes_in_a_devices_own_drive_is_on_no_other_device() {
    use crate::common::{InstallApprovingAll as _, TestEnv};
    use serde_json::{json, Value};
    init_crypto();
    let (manifest, wasm) = crate::joined_device::the_files_probe();
    let folder = "[capabilities]\n\"files.read\" = [\"/Notebook\"]\n";
    assert!(manifest.contains(folder), "{manifest}");
    let every = "[[capabilities]]\nid = \"all\"\ntype = \"vfs-tree\"\ndrives = \"all\"\n\
                 access = [\"read\", \"write\"]\ndefault = \"/\"\n";
    let manifest = manifest.replace(folder, every);
    async fn report(client: &mut kotton::KottonClient, app: &str, args: &[(&str, &str)]) -> Value {
        let args = args.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect();
        let launched = client.app_launch(app, args).await.expect("the probe launches");
        let patch = launched.patches.first().expect("the probe commits its report as it launches");
        serde_json::from_slice(&patch[1..]).expect("JSON after its format byte")
    }

    let vault = spawn_vault("vault").await;
    let (a, b) = (TestEnv::spawn_with_real_runner().await, TestEnv::spawn_with_real_runner().await);
    let mut client_a = connect_when_ready(&a.endpoint, "client A").await;
    client_a.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user on A");
    let (client_a, first) = enrol_vault_from(client_a, "device-a", &vault, USER, "vault").await;
    let client_b = connect_when_ready(&b.endpoint, "client B").await;
    let (mut client_a, mut client_b, _node_b) =
        enroll_streamed_as(client_a, client_b, USER, "device-a", "device-b", Posture::Full).await;
    client_a.drive_create(USER, "Desk", Some(DrivePlace::Here)).await.expect("a drive of A's own");
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;
    let on_demand = Some(kotton_wire::ipc::PinValue::OnDemand);
    client_b.pin_set(USER, kotton_wire::ipc::PinScope::parse("personal").unwrap(), on_demand).await.expect("B adds the drive");
    let trees = trees_at(&vault);

    let (app, _, _) = client_a.app_install_approving_all(USER, manifest.clone(), wasm.clone()).await.expect("on A");
    client_b.app_install_approving_all(USER, manifest, wasm).await.expect("on B");
    let on_a = report(&mut client_a, &app, &[("in", "Desk"), ("replace", "only-here.txt"), ("read", "only-here.txt")]).await;
    let names = |report: &Value| -> Vec<Value> {
        report["drives"].as_array().unwrap().iter().map(|d| d["name"].clone()).collect()
    };
    assert_eq!(names(&on_a), ["personal", STARTING_NAME, "Desk"], "{on_a}");
    let desk = &on_a["drives"][2];
    assert_eq!((&desk["kept-by"], &desk["copies"]), (&json!("this-device"), &json!(1)), "{on_a}");
    assert!(on_a["acts"][0].get("error").is_none(), "{on_a}");
    let bytes = |report: &Value| -> Vec<Value> { report["reads"].as_array().unwrap().iter().map(|r| r["bytes"].clone()).collect() };
    assert_eq!(bytes(&on_a), [Value::Null, Value::Null, json!(b"replaced")], "it is in the drive it was written through alone: {on_a}");
    client_a.write_file(USER, "shared.txt", b"in the person's tree").await.expect("write on A");
    synced(&mut client_a, "A").await;
    synced(&mut client_b, "B").await;

    let on_b = report(&mut client_b, &app, &[("read", "shared.txt"), ("read", "only-here.txt"), ("list", "")]).await;
    assert_eq!(names(&on_b), ["personal", STARTING_NAME], "{on_b}");
    assert_eq!(bytes(&on_b), [json!(b"in the person's tree"), Value::Null, Value::Null, Value::Null], "{on_b}");
    let listed = on_b["lists"][0]["entries"].as_array().unwrap_or_else(|| panic!("{on_b}"));
    assert!(listed.contains(&json!("shared.txt")) && !listed.contains(&json!("only-here.txt")), "{on_b}");

    let kept = files_under(&a.base_dir.join("users").join(USER).join("drives"));
    assert!(!kept.is_empty(), "A's own drive holds nothing to look for");
    assert_eq!(trees_at(&vault), trees, "the storage was given a tree");
    let at = where_recorded_by(&a.daemon, kotton_wire::ipc::FIRST_DRIVE_NAME).await;
    assert_eq!(at.len(), 1, "{at:?}");
    assert_eq!(at[0].0, first.pubkey_hex);
    assert!(!sealed_in(&vault, &at[0].1).await.is_empty(), "the storage's tree holds nothing to look through");
    for (who, at) in [("the storage", vault.base_path.clone()), ("B", b.base_dir.join("users").join(USER))] {
        let held = files_under(&at);
        assert!(!held.is_empty(), "{who} holds nothing to look through");
        for (name, bytes) in &held {
            assert!(!kept.iter().any(|(_, own)| own == bytes), "{who} holds {name}, a file of A's own drive");
        }
    }
}
