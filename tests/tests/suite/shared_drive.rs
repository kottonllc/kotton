// SPDX-License-Identifier: AGPL-3.0-or-later
//! **A drive a host keeps waits on each of its person's devices until it is added there**
//! (kottonllc/kotton#1291), on real daemons: `kvaultd::Vault` as the host, A, which made the drive
//! there, and B, which joined after. Until B's person says how B holds the drive, by `pin personal
//! whole` or `pin personal on-demand`, B keeps its index and none of its files, gives it to no app,
//! and passes changes both ways.
//!
//! No channel is held to the host here, so a device passes when it is asked to and each case says
//! after which pass a thing is so.

use crate::common::{connect_when_ready, enroll_streamed_as, init_crypto, InstallApprovingAll as _, TestEnv, TEST_PASSPHRASE};
use crate::pins::{noise, synced};
use crate::vault::{enrol_vault_from, spawn_vault, RunningVault};
use kotton::KottonClient;
use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_schemas::membership::Posture;
use kotton_wire::ipc::{PinScope, PinValue, FIRST_DRIVE_NAME};
use std::collections::BTreeSet;

const USER: &str = "alice";
const PHOTO: &str = "/photos/a.jpg";
const NOTE: &str = "/notes/b.md";

/// The host, and alice's two devices with a client of hers on each.
struct TwoDevices {
    _host: RunningVault,
    a: TestEnv,
    on_a: KottonClient,
    b: TestEnv,
    on_b: KottonClient,
}

/// A keeps a photo and a note, each sent in a pass of its own, so that no pack holds both nor
/// anything of the daemon's own. B, joined before, has had a pass since.
async fn a_drive_b_has_not_added() -> TwoDevices {
    init_crypto();
    let host = spawn_vault("vault").await;
    let (a, b) = (TestEnv::spawn_with_real_runner().await, TestEnv::spawn_with_real_runner().await);
    let mut on_a = connect_when_ready(&a.endpoint, "client A").await;
    on_a.create_user(USER, TEST_PASSPHRASE).await.expect("create_user on A");
    let (on_a, _) = enrol_vault_from(on_a, "device-a", &host, USER, "vault").await;
    let on_b = connect_when_ready(&b.endpoint, "client B").await;
    let (on_a, on_b, _) = enroll_streamed_as(on_a, on_b, USER, "device-a", "device-b", Posture::Full).await;
    let mut two = TwoDevices { _host: host, a, on_a, b, on_b };
    for client in [&mut two.on_a, &mut two.on_b] {
        client.device_hold(USER, false, None).await.expect("device hold off");
    }
    two.pass_on_both().await;
    for (path, bytes) in [(PHOTO, noise(64 * 1024, 1)), (NOTE, b"a note".to_vec())] {
        two.on_a.write_file(USER, path, &bytes).await.expect("write on A");
        synced(&mut two.on_a, "A").await;
    }
    synced(&mut two.on_b, "B").await;
    two
}

impl TwoDevices {
    async fn pass_on_both(&mut self) {
        synced(&mut self.on_a, "A").await;
        synced(&mut self.on_b, "B").await;
    }

    /// `pin personal <value>` on B: the answer.
    async fn b_adds(&mut self, value: PinValue) {
        self.on_b.pin_set(USER, PinScope::parse(FIRST_DRIVE_NAME).unwrap(), Some(value)).await.expect("pin personal on B");
    }

    /// Which of the photo and the note B holds.
    async fn b_holds(&self) -> [bool; 2] {
        [is_held(&self.b, PHOTO).await, is_held(&self.b, NOTE).await]
    }

    /// The devices A reads to keep the drive whole.
    async fn whole_as_a_reads(&mut self) -> Vec<String> {
        let drives = self.on_a.drive_list(USER).await.expect("A's drive list");
        drives.iter().find(|d| d.name == FIRST_DRIVE_NAME).expect("personal").pinned_whole.clone()
    }
}

async fn is_held(at: &TestEnv, path: &str) -> bool {
    at.daemon.kept_here(USER, path).await.expect("what is held")
}

/// The names of the content packs in the device's own directory.
fn content_packs(at: &TestEnv) -> BTreeSet<String> {
    let mut left = vec![at.base_dir.join("users").join(USER)];
    let mut packs = BTreeSet::new();
    while let Some(dir) = left.pop() {
        for entry in std::fs::read_dir(&dir).expect("a directory of the device's").flatten() {
            let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
            if path.is_dir() {
                left.push(path);
            } else if dir.ends_with("_pack") && kotton_store::packed::is_content_pack(&format!("_pack/{name}")) {
                packs.insert(name);
            }
        }
    }
    packs
}

/// What this device says it keeps of the drive as a whole.
async fn says_it_keeps(client: &mut KottonClient) -> Option<PinValue> {
    let status = client.status(USER).await.expect("status");
    status.drives.iter().find(|d| d.name == FIRST_DRIVE_NAME).expect("the drive is listed").keeps
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_holds_the_index_and_no_file_until_the_drive_is_added() {
    let mut two = a_drive_b_has_not_added().await;
    assert_eq!(two.b_holds().await, [false, false]);
    let (sent, here) = (content_packs(&two.a), content_packs(&two.b));
    assert!(sent.len() >= here.len() + 2, "B holds a pack of the person's files: {here:?} of {sent:?}");
    for (folder, name) in [("/photos", "a.jpg"), ("/notes", "b.md")] {
        let named = two.on_b.list_files(USER, folder).await.expect("B lists a folder");
        assert!(format!("{named:?}").contains(name), "B's index does not name {folder}/{name}: {named:?}");
    }
    // A folder's setting and this device's default are no answer for the drive.
    for scope in ["default", "personal:/photos"] {
        two.on_b.pin_set(USER, PinScope::parse(scope).unwrap(), Some(PinValue::Whole)).await.expect("a setting on B");
    }
    synced(&mut two.on_b, "B").await;
    assert_eq!(two.b_holds().await, [false, false], "a setting that adds no drive brought its files");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_holds_every_drive_is_given_none_of_a_drive_not_added() {
    let mut two = a_drive_b_has_not_added().await;
    let (manifest, wasm) = crate::joined_device::the_files_probe();
    let folder = "[capabilities]\n\"files.read\" = [\"/Notebook\"]\n";
    assert!(manifest.contains(folder), "{manifest}");
    let every = "[[capabilities]]\nid = \"all\"\ntype = \"vfs-tree\"\ndrives = \"all\"\naccess = [\"read\", \"write\"]\ndefault = \"/\"\n";
    let manifest = manifest.replace(folder, every);
    let (app, _, _) = two.on_b.app_install_approving_all(USER, manifest, wasm).await.expect("install on B");
    fn said(patches: &[Vec<u8>]) -> (Vec<String>, String) {
        let patch = patches.first().expect("the probe commits a report");
        let report: serde_json::Value = serde_json::from_slice(&patch[1..]).expect("JSON after its format byte");
        let names = report["drives"].as_array().expect("its drives").iter().map(|d| d["name"].as_str().unwrap_or_default().to_owned());
        (names.collect(), report["reads"].to_string())
    }
    let bytes = serde_json::json!(b"a note").to_string();

    let launched = two.on_b.app_launch(&app, vec![("read".into(), "notes/b.md".into())]).await.expect("the probe launches");
    let (drives, reads) = said(&launched.patches);
    assert_eq!(drives, [STARTING_NAME]);
    assert!(!reads.contains(&bytes), "{reads}");
    assert_eq!(two.b_holds().await, [false, false]);

    two.b_adds(PinValue::OnDemand).await;
    let (drives, reads) = said(&two.on_b.app_message(&app, "ask-again".into()).await.expect("it answers"));
    assert_eq!(drives, [FIRST_DRIVE_NAME, STARTING_NAME]);
    assert!(reads.contains(&bytes), "{reads}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn added_to_keep_all_it_holds_every_file_after_one_pass() {
    let mut two = a_drive_b_has_not_added().await;
    two.b_adds(PinValue::Whole).await;
    synced(&mut two.on_b, "B").await;
    assert_eq!(two.b_holds().await, [true, true]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn added_to_open_when_needed_it_holds_a_file_once_it_is_opened() {
    let mut two = a_drive_b_has_not_added().await;
    two.b_adds(PinValue::OnDemand).await;
    synced(&mut two.on_b, "B").await;
    assert_eq!(two.b_holds().await, [false, false]);
    assert_eq!(two.on_b.read_file(USER, NOTE).await.expect("B opens the note"), b"a note");
    synced(&mut two.on_b, "B").await;
    assert_eq!(two.b_holds().await, [false, true]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_passes_both_ways_while_the_drive_is_not_added() {
    let mut two = a_drive_b_has_not_added().await;
    two.on_b.write_file(USER, "/from-b.md", b"typed on B").await.expect("write on B");
    synced(&mut two.on_b, "B").await;
    synced(&mut two.on_a, "A").await;
    assert!(is_held(&two.a, "/from-b.md").await, "A, which keeps the drive whole, does not hold what B wrote");
    assert_eq!(two.on_a.read_file(USER, "/from-b.md").await.expect("read on A"), b"typed on B");
    assert!(!is_held(&two.b, "/from-b.md").await, "B kept a file its host holds");

    two.on_a.write_file(USER, "/from-b.md", b"and changed on A").await.expect("write on A");
    two.pass_on_both().await;
    assert_eq!(two.on_b.read_file(USER, "/from-b.md").await.expect("read on B"), b"and changed on A");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_read_at_a_terminal_from_a_drive_not_added_is_not_kept() {
    let mut two = a_drive_b_has_not_added().await;
    assert_eq!(two.on_b.read_file(USER, NOTE).await.expect("B reads the note"), b"a note");
    assert_eq!(two.b_holds().await, [false, true], "the premise: the read brought the note alone");
    synced(&mut two.on_b, "B").await;
    assert_eq!(two.b_holds().await, [false, false]);
    assert_eq!(two.on_b.read_file(USER, NOTE).await.expect("B reads it again"), b"a note");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_says_it_keeps_a_drive_whole_only_where_it_is_added_and_kept_whole() {
    let mut two = a_drive_b_has_not_added().await;
    two.on_b.pin_set(USER, PinScope::Default, Some(PinValue::Whole)).await.expect("pin default whole on B");
    synced(&mut two.on_b, "B").await;
    synced(&mut two.on_a, "A").await;
    assert_eq!((says_it_keeps(&mut two.on_b).await, two.whole_as_a_reads().await.len()), (None, 1));
    for (value, whole) in [(PinValue::OnDemand, 1), (PinValue::Whole, 2)] {
        two.b_adds(value).await;
        synced(&mut two.on_b, "B").await;
        synced(&mut two.on_a, "A").await;
        assert_eq!((says_it_keeps(&mut two.on_b).await, two.whole_as_a_reads().await.len()), (Some(value), whole));
    }
}

/// **The device that makes a drive has it added before any pass can run with it.** Its database takes
/// the host's listing of the drive only where the drive is added, and does not mark the drive made:
/// the drive is listed there, added and not marked, and a pass with it lets go of nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_with_a_drive_listed_and_not_yet_marked_made_lets_go_of_nothing() {
    init_crypto();
    let host = spawn_vault("vault").await;
    let a = TestEnv::spawn().await;
    let mut on_a = connect_when_ready(&a.endpoint, "client A").await;
    on_a.create_user(USER, TEST_PASSPHRASE).await.expect("create_user on A");
    let db = a.daemon.machine_db();
    let stops = "CREATE TRIGGER listed_where_added BEFORE INSERT ON drives \
                 WHEN NEW.drive_id = 'first' AND NOT EXISTS (SELECT 1 FROM added_drives WHERE user_id = NEW.user_id AND drive_id = 'first') \
                 BEGIN SELECT RAISE(ABORT, 'listed before it was added'); END; \
                 CREATE TRIGGER not_marked BEFORE UPDATE OF synced ON drives BEGIN SELECT RAISE(ABORT, 'not marked'); END;";
    sqlx::raw_sql(stops).execute(db.as_ref()).await.expect("the maker stops before its mark");
    let (mut on_a, _) = enrol_vault_from(on_a, "device-a", &host, USER, "vault").await;
    let firsts = kotton_peer::daemon::drives::firsts(&db, USER).await.expect("the drives listed");
    assert_eq!(firsts.len(), 1, "the listing is recorded, with the drive added by then");
    let marked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM drives WHERE synced = 1").fetch_one(db.as_ref()).await.unwrap();
    assert_eq!(marked, 0, "the premise: the drive is not marked made");

    on_a.write_file(USER, PHOTO, &noise(64 * 1024, 1)).await.expect("write on A");
    for _ in 0..2 {
        synced(&mut on_a, "A").await;
        assert!(is_held(&a, PHOTO).await, "the maker let go of a file");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_device_that_made_the_drive_has_it_added() {
    let mut two = a_drive_b_has_not_added().await;
    assert_eq!(says_it_keeps(&mut two.on_a).await, Some(PinValue::Whole));
    assert_eq!(two.whole_as_a_reads().await, ["this device"]);
    assert!(is_held(&two.a, PHOTO).await && is_held(&two.a, NOTE).await);
}
