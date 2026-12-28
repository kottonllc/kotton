// SPDX-License-Identifier: AGPL-3.0-or-later
//! The drive a device makes for a person as their identity comes to it, through the daemon's own
//! dispatch: what it holds, when none is made, and what is said where none could be.

use std::sync::Mutex as StdMutex;

use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_wire::ipc::{FirstDrive, SecretText};

use super::*;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

async fn booted(base: &Path, secrets: Arc<dyn SecretsStore + Send + Sync>) -> DeviceDaemon {
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
    #[cfg(windows)]
    let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
    DeviceDaemon::new_with_base_secrets_and_relay(base.to_path_buf(), endpoint, secrets, RelayChoice::None)
        .await
        .expect("the daemon boots")
}

async fn send(ctx: &AgentContext, request: UserRequest) -> UserResponse {
    dispatch::handle_request(ctx, request, kotton_ipc::Caller::anonymous(), Arc::new(StdMutex::new(None))).await.unwrap()
}

/// Make alice through the door every client uses, and return what was said of her drive.
async fn made(ctx: &AgentContext) -> Option<FirstDrive> {
    match send(ctx, UserRequest::CreateUser { user_id: "alice".into(), passphrase: SecretText::new(PASSPHRASE) }).await {
        UserResponse::UserCreated { first_drive, .. } => first_drive,
        other => panic!("{other:?}"),
    }
}

async fn unlocked(ctx: &AgentContext) {
    let unlock = UserRequest::UnlockWithPin { user_id: "alice".into(), pin: SecretText::new(PASSPHRASE), repair: false };
    let answered = send(ctx, unlock).await;
    assert!(matches!(answered, UserResponse::UnlockOk { .. }), "{answered:?}");
}

/// The name of each drive of alice's own here, with what is at its root.
async fn own(ctx: &AgentContext) -> Vec<(String, Vec<String>)> {
    let store = ctx.users.get("alice").expect("alice is resident");
    let mut held = Vec::new();
    for drive in store.own_drives().expect("her own drives are open") {
        let mut inside: Vec<_> =
            store.own_drive(&drive.id).unwrap().list_children("/").await.unwrap().into_iter().map(|child| child.name).collect();
        inside.sort();
        held.push((drive.name, inside));
    }
    held
}

/// **A new identity's first folders are in the drive its device just made**, which is said in the
/// answer, and nothing is at the root of the tree in `data`.
#[tokio::test]
async fn a_new_identitys_documents_and_photos_are_in_its_own_drive_and_not_in_data() {
    let temp = tempfile::tempdir().unwrap();
    let daemon = booted(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
    let ctx = daemon.agent_context();
    assert_eq!(made(&ctx).await, Some(FirstDrive::Made { name: STARTING_NAME.into() }));
    assert_eq!(own(&ctx).await, [(STARTING_NAME.into(), vec!["Documents".into(), "Photos".into()])]);
    assert!(ctx.users.get("alice").unwrap().list_children("/").await.unwrap().is_empty(), "something was made in `data`");
}

/// **A folder the person deleted stays deleted**, over a lock and an unlock, and over a daemon
/// started again.
#[tokio::test]
async fn a_folder_the_person_deleted_is_not_made_again() {
    let temp = tempfile::tempdir().unwrap();
    let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
    let left = [(STARTING_NAME.to_owned(), vec!["Photos".to_owned()])];
    let daemon = booted(temp.path(), Arc::clone(&secrets)).await;
    let ctx = daemon.agent_context();
    made(&ctx).await;
    {
        let store = ctx.users.get("alice").unwrap();
        let id = store.own_drives().unwrap().remove(0).id;
        store.own_drive(&id).unwrap().delete_dir("Documents").await.expect("she deletes it");
    }
    assert!(daemon.lock_custody("alice").await);
    unlocked(&ctx).await;
    assert_eq!(own(&ctx).await, left);
    drop((ctx, daemon));

    let daemon = booted(temp.path(), secrets).await;
    let ctx = daemon.agent_context();
    unlocked(&ctx).await;
    assert_eq!(own(&ctx).await, left);
}

/// **An unlock makes no drive**: a person whose device holds none of its own has none after it.
#[tokio::test]
async fn an_unlock_makes_no_drive() {
    let temp = tempfile::tempdir().unwrap();
    let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
    let config = kotton_device::config::RuntimeConfig::default();
    let runtime = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), config, Arc::clone(&secrets)).await.unwrap();
    runtime.create_user("alice", PASSPHRASE).await.unwrap();
    drop(runtime);

    let daemon = booted(temp.path(), secrets).await;
    let ctx = daemon.agent_context();
    for _again in 0..2 {
        unlocked(&ctx).await;
        assert_eq!(own(&ctx).await, []);
        assert!(daemon.lock_custody("alice").await);
    }
}

/// Shelves that rest every mount somewhere other than the path they are handed.
struct Elsewhere;

impl kotton_sys::store::Shelves for Elsewhere {
    fn open(&self, _: &str, _: &str, _: &Path) -> Arc<dyn kotton_sys::store::SyncableStore> {
        Arc::new(kotton_store::MemoryObjectStorage::new())
    }
    fn backing(&self, user_id: &str, mount: &str, _: &Path) -> kotton_sys::store::Backing {
        kotton_sys::store::Backing::new(format!("bucket:{user_id}/{mount}"))
    }
}

/// **A drive that cannot be made unwinds nothing**: the identity is made and resident, the answer
/// says why there is no drive, and no folder is made in `data` in its place.
#[tokio::test]
async fn a_drive_that_cannot_be_made_leaves_the_identity_and_says_so() {
    let (temp, beside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let daemon = booted(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
    let mut ctx = daemon.agent_context();
    let config = kotton_device::config::RuntimeConfig::default();
    let secrets = Arc::new(kotton_secret::MemorySecrets::new());
    let runtime = DeviceRuntime::new_with_secrets(beside.path().to_path_buf(), config, secrets).await.unwrap();
    ctx.runtime = Arc::new(runtime.on_shelves_for_a_case(Arc::new(Elsewhere)));
    ctx.base = beside.path().to_path_buf();

    let Some(FirstDrive::NotMade { why }) = made(&ctx).await else { panic!("a drive was made on shelves that rest elsewhere") };
    assert!(why.contains("kept on this device"), "{why}");
    let store = ctx.users.get("alice").expect("the identity is here");
    assert!(store.sealing_keys().is_some());
    assert!(store.list_children("/").await.unwrap().is_empty(), "a folder was made in `data`");
}
