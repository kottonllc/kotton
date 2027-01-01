// SPDX-License-Identifier: AGPL-3.0-or-later
//! **A drive a host keeps waits on each of its person's devices until it is added there**
//! (kottonllc/kotton#1291), on real daemons: `kvaultd::Vault` as the host, A, which made the drive
//! there, and B, which joined after. Until B's person says how B holds the drive, by `pin personal
//! whole` or `pin personal on-demand`, B keeps its index and none of its files, gives it to no app,
//! and passes changes both ways.
//!
//! At B's window the same is said on Kotton's own cards (kottonllc/kotton#1300): the card that adds the
//! drive, and the card of an added one, which ejects it. The test plays the window.
//!
//! No channel is held to the host here but where a case says so, so a device passes when it is asked
//! to and each case says after which pass a thing is so. The host is held away by its being stopped.

use crate::common::{connect_when_ready, enroll_streamed_as, init_crypto, InstallApprovingAll as _, TestEnv, TEST_PASSPHRASE};
use crate::common::window::Window;
use crate::guest_files::drive_card::{answers, installed, is_told, opened, strikes, told};
use crate::guest_files::reported;
use crate::pins::{noise, synced};
use crate::vault::{enrol_vault_from, spawn_vault, RunningVault, VaultOff};
use kotton::KottonClient;
use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_schemas::membership::Posture;
use kotton_wire::ipc::{DrivePlace, PinScope, PinValue, FIRST_DRIVE_NAME};
use kotton_wire::{DriveCardAnswer, DriveHolds, SurfaceHandle};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;

const USER: &str = "alice";
const PHOTO: &str = "/photos/a.jpg";
const NOTE: &str = "/notes/b.md";

/// The host, and alice's two devices with a client of hers on each.
struct TwoDevices {
    /// Its host, where it is not away.
    host: Option<RunningVault>,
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
    let mut two = TwoDevices { host: Some(host), a, on_a, b, on_b };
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

/// The id of the app at B's window that holds every drive, and asks to add the one that waits.
const ASKER: &str = "sh.kotton.test-asker";
/// Long enough to say that the window was told nothing.
const A_WHILE: Duration = Duration::from_secs(1);

/// Alice at B's window, with an app open that holds every drive and asks to add `personal` when a key
/// is struck.
struct AtBsWindow {
    two: TwoDevices,
    window: Window,
    asker: SurfaceHandle,
    /// What that app reported as it was launched.
    launched: Value,
    /// The app that is opened to say what an app is given, once it is installed.
    looker: Option<String>,
}

/// The Add card of `personal`, as the window reads it.
fn add_card(keeps_unsent: bool) -> Value {
    json!({ "Add": { "name": FIRST_DRIVE_NAME, "kept_by": "vault", "keeps_unsent": keeps_unsent, "after_recovery": false } })
}

/// The card of `personal` once it is added, as the window reads it, on a device told to hold no
/// channel.
fn shared_card(holds: &str, copies: u32, unsent: bool) -> Value {
    json!({ "Shared": {
        "name": FIRST_DRIVE_NAME, "kept_by": "vault", "on_now": false, "hold_off": true, "holds": holds, "copies": copies, "can_eject": true, "unsent": unsent,
    } })
}

impl AtBsWindow {
    async fn sits_down() -> Self {
        let mut two = a_drive_b_has_not_added().await;
        two.b.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks B");
        let mut window = Window::open(&two.b.daemon).await;
        let app = installed(&mut two.b, ASKER, true).await;
        let (asker, launched) = opened(&mut two.b, &mut window, &app, &[("available", ""), ("add", FIRST_DRIVE_NAME)]).await;
        Self { two, window, asker, launched, looker: None }
    }

    /// The host stops, and answers nobody until [`Self::host_is_back`].
    async fn host_goes_away(&mut self) -> VaultOff {
        self.two.host.take().expect("the host runs").goes_off().await
    }

    async fn host_is_back(&mut self, off: VaultOff) {
        self.two.host = Some(off.starts("the host, back").await);
    }

    /// B's daemon stops and starts, she unlocks, and the app that asks to add is open at a new
    /// window.
    async fn b_restarts(&mut self) {
        self.two.b.restarts().await;
        self.two.on_b = connect_when_ready(&self.two.b.endpoint, "client B, again").await;
        for client in [&mut self.two.b.client, &mut self.two.on_b] {
            client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("she unlocks B again");
        }
        self.window = Window::open(&self.two.b.daemon).await;
        let args = [("available", ""), ("add", FIRST_DRIVE_NAME)];
        (self.asker, self.launched) = opened(&mut self.two.b, &mut self.window, ASKER, &args).await;
    }

    /// A pass on B with the host away: it is asked for and does not go well.
    async fn b_passes_with_nobody(&mut self) {
        let passed = async {
            let (job, _) = self.two.on_b.sync_drives(USER).await?;
            self.two.on_b.sync_await(USER, job, 120).await
        };
        assert!(passed.await.is_err(), "a pass went well with the host away");
    }

    /// Raise the card that adds `personal`: its id. It is `card`.
    async fn asks_to_add(&mut self, card: Value) -> Value {
        strikes(&self.window, self.asker, "Enter").await;
        self.raised(self.asker, card).await
    }

    /// The id of the card that is raised for `app`, which is `card`.
    async fn raised(&mut self, app: SurfaceHandle, card: Value) -> Value {
        let raised = self.window.next("DriveCardRaise").await;
        assert_eq!(raised, json!({ "id": raised["id"], "handle": app, "card": card }));
        raised["id"].clone()
    }

    /// Add `personal` on its card, and wait for the apps to be told.
    async fn adds(&mut self, holds: DriveHolds) {
        let id = self.asks_to_add(add_card(false)).await;
        self.does(&id, DriveCardAnswer::Add(holds)).await;
    }

    /// Answer the card `id`, which the apps are told of.
    async fn does(&mut self, id: &Value, answer: DriveCardAnswer) {
        let before = told(&self.window, self.asker);
        answers(&self.window, id, answer).await;
        is_told(&self.window, self.asker, before + 1).await;
    }

    /// Open an app called `app` that asks for the settings of `personal` when a key is struck.
    async fn settings(&mut self, app: &str) -> SurfaceHandle {
        let app = installed(&mut self.two.b, app, true).await;
        let (settings, report) = opened(&mut self.two.b, &mut self.window, &app, &[("in", FIRST_DRIVE_NAME), ("settings", "")]).await;
        assert!(names(&report).contains(&FIRST_DRIVE_NAME.to_owned()), "{report}");
        settings
    }

    /// Eject `personal` on its card, which is `card`.
    async fn ejects(&mut self, settings: SurfaceHandle, card: Value) {
        strikes(&self.window, settings, "Enter").await;
        let id = self.raised(settings, card).await;
        self.does(&id, DriveCardAnswer::Eject).await;
    }

    /// The drives an app that holds every drive is given on B now, and those that wait, by name.
    async fn an_app_is_given(&mut self) -> (Vec<String>, Vec<String>) {
        if self.looker.is_none() {
            self.looker = Some(installed(&mut self.two.b, "sh.kotton.test-looker", true).await);
        }
        let app = self.looker.clone().unwrap();
        let (surface, report) = opened(&mut self.two.b, &mut self.window, &app, &[("available", "")]).await;
        self.window.say(kotton_wire::CompositorEvent::SurfaceClosed { handle: surface }).await;
        let waits = report["available"].as_array().expect("what waits").iter().map(|drive| drive["name"].as_str().unwrap().to_owned());
        (names(&report), waits.collect())
    }
}

/// The drives a probe's report names.
fn names(report: &Value) -> Vec<String> {
    report["drives"].as_array().expect("its drives").iter().map(|drive| drive["name"].as_str().unwrap_or_default().to_owned()).collect()
}

/// `personal` waits, and an app is given the drive of B's own alone.
fn it_waits() -> (Vec<String>, Vec<String>) {
    (vec![STARTING_NAME.into()], vec![FIRST_DRIVE_NAME.into()])
}

/// `personal` is added: an app is given it, and nothing waits.
fn it_is_added() -> (Vec<String>, Vec<String>) {
    (vec![FIRST_DRIVE_NAME.into(), STARTING_NAME.into()], vec![])
}

/// **An app that holds every drive is told which wait**, by name and by who keeps each, **and one
/// that holds one directory is told of none**.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_holds_every_drive_is_told_which_wait_and_one_that_holds_one_is_told_of_none() {
    let mut b = AtBsWindow::sits_down().await;
    let waits = json!([{ "name": FIRST_DRIVE_NAME, "kept-by": "host", "keeper": "vault" }]);
    assert_eq!((names(&b.launched), &b.launched["available"]), (vec![STARTING_NAME.to_owned()], &waits));
    let folder = installed(&mut b.two.b, "sh.kotton.test-folder", false).await;
    let (_, report) = opened(&mut b.two.b, &mut b.window, &folder, &[("available", "")]).await;
    assert_eq!(report["available"], json!([]));
}

/// **An ask to add with no press shows nothing**, and neither does one for a drive that does not wait.
/// The press that follows shows the card, so the window had been told of none before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_to_add_with_no_press_shows_nothing() {
    let mut b = AtBsWindow::sits_down().await;
    let refused = |report: &Value| report["asked"][0].as_str().is_some_and(|words| words.starts_with("permission denied: "));
    assert!(refused(&b.launched), "{}", b.launched);
    let other = installed(&mut b.two.b, "sh.kotton.test-other", true).await;
    let (other, _) = opened(&mut b.two.b, &mut b.window, &other, &[("add", "no such drive")]).await;
    strikes(&b.window, other, "Enter").await;
    reported(&mut b.window, &json!(other)).await;
    assert!(b.window.next_within("DriveCardRaise", A_WHILE).await.is_none());
    b.asks_to_add(add_card(false)).await;
}

/// **Closing either card changes nothing**, and nor does an answer that is another card's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_either_card_changes_nothing() {
    let mut b = AtBsWindow::sits_down().await;
    let id = b.asks_to_add(add_card(false)).await;
    answers(&b.window, &id, DriveCardAnswer::Closed).await;
    let id = b.asks_to_add(add_card(false)).await;
    answers(&b.window, &id, DriveCardAnswer::Eject).await;
    assert_eq!(b.window.next("DriveCardWithdraw").await, json!({ "id": id }));
    assert_eq!(b.an_app_is_given().await, it_waits());
    assert_eq!(told(&b.window, b.asker), 0, "an app was told of a change");

    b.two.b_adds(PinValue::OnDemand).await;
    synced(&mut b.two.on_b, "B").await;
    let settings = b.settings("sh.kotton.test-settings").await;
    for answer in [DriveCardAnswer::Closed, DriveCardAnswer::Add(DriveHolds::All)] {
        strikes(&b.window, settings, "Enter").await;
        let id = b.raised(settings, shared_card("WhenNeeded", 2, false)).await;
        answers(&b.window, &id, answer).await;
    }
    assert_eq!(b.an_app_is_given().await, it_is_added());
    synced(&mut b.two.on_b, "B").await;
    assert_eq!(b.two.b_holds().await, [false, false], "it keeps what is opened, as was answered");
}

/// **Added on the card, the drive is an app's before any of its files is here**, with its host away;
/// after one pass all of them are here where all are kept, and none where each is opened when needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn added_on_the_card_the_drive_is_listed_before_its_files_arrive() {
    for (holds, held) in [(DriveHolds::All, [true, true]), (DriveHolds::WhenNeeded, [false, false])] {
        let mut b = AtBsWindow::sits_down().await;
        let off = b.host_goes_away().await;
        b.adds(holds).await;
        assert_eq!(b.an_app_is_given().await, it_is_added());
        assert_eq!(b.two.b_holds().await, [false, false]);
        b.host_is_back(off).await;
        synced(&mut b.two.on_b, "B").await;
        assert_eq!(b.two.b_holds().await, held, "{holds:?}");
    }
}

/// **Ejected, the drive leaves the apps at once, and one pass sends what its host lacked and lets go of
/// all of it.** The card had said that something was not sent, and says nothing of it once it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ejected_it_leaves_at_once_and_one_pass_sends_and_lets_go() {
    let mut b = AtBsWindow::sits_down().await;
    b.adds(DriveHolds::All).await;
    synced(&mut b.two.on_b, "B").await;
    assert_eq!(b.two.b_holds().await, [true, true], "the premise: B holds all of it");
    let settings = b.settings("sh.kotton.test-settings").await;
    strikes(&b.window, settings, "Enter").await;
    let id = b.raised(settings, shared_card("All", 3, false)).await;
    answers(&b.window, &id, DriveCardAnswer::Closed).await;

    b.two.on_b.write_file(USER, "/from-b.md", b"typed on B").await.expect("write on B");
    b.ejects(settings, shared_card("All", 3, true)).await;
    assert_eq!(b.an_app_is_given().await, it_waits());
    synced(&mut b.two.on_b, "B").await;
    assert_eq!(b.two.b_holds().await, [false, false]);
    assert!(!is_held(&b.two.b, "/from-b.md").await, "B kept a file its host holds");
    b.asks_to_add(add_card(false)).await;
    synced(&mut b.two.on_a, "A").await;
    assert_eq!(b.two.on_a.read_file(USER, "/from-b.md").await.expect("read on A"), b"typed on B");
}

/// **Ejected with its host away, nothing its host lacks is let go of**, and the card that would add it
/// again says this computer keeps something of it. The next pass with the host back sends that and
/// lets go. Added again, everything is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ejected_with_the_host_away_nothing_unsent_is_let_go_and_the_next_pass_finishes() {
    let mut b = AtBsWindow::sits_down().await;
    b.adds(DriveHolds::All).await;
    synced(&mut b.two.on_b, "B").await;
    let settings = b.settings("sh.kotton.test-settings").await;
    let off = b.host_goes_away().await;
    b.two.on_b.write_file(USER, "/from-b.md", b"typed on B").await.expect("write on B");
    b.ejects(settings, shared_card("All", 3, true)).await;
    assert_eq!(b.an_app_is_given().await, it_waits());
    b.b_passes_with_nobody().await;
    let kept = b.two.on_b.read_file(USER, "/from-b.md").await.expect("read on B, with nobody to ask for it");
    assert_eq!(kept, b"typed on B");
    let id = b.asks_to_add(add_card(true)).await;
    answers(&b.window, &id, DriveCardAnswer::Closed).await;

    b.host_is_back(off).await;
    synced(&mut b.two.on_b, "B").await;
    assert_eq!(b.two.b_holds().await, [false, false]);
    assert!(!is_held(&b.two.b, "/from-b.md").await, "B kept a file its host holds");

    b.adds(DriveHolds::All).await;
    synced(&mut b.two.on_b, "B").await;
    assert_eq!(b.two.b_holds().await, [true, true]);
    assert_eq!(b.two.on_b.read_file(USER, "/from-b.md").await.expect("read on B"), b"typed on B");
}

/// **What B still keeps of an ejected drive is said after a restart too.** The host is away from
/// before the changes until after the card has said it, so nothing but B's own record can. Then the
/// host is back, and after one pass every change made before the eject is there, and nothing more
/// is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_eject_left_unsent_is_said_after_a_restart_and_one_pass_sends_it() {
    let mut b = AtBsWindow::sits_down().await;
    b.adds(DriveHolds::All).await;
    synced(&mut b.two.on_b, "B").await;
    let settings = b.settings("sh.kotton.test-settings").await;
    let off = b.host_goes_away().await;
    b.two.on_b.write_file(USER, "/from-b.md", b"typed on B").await.expect("write on B");
    b.two.on_b.write_file(USER, NOTE, b"changed on B").await.expect("a change on B");
    b.two.on_b.delete_file(USER, PHOTO).await.expect("a delete on B");
    b.ejects(settings, shared_card("All", 3, true)).await;

    b.b_restarts().await;
    let store = b.two.b.users.get(USER).expect("she is in");
    let counted = store.get_remote(kotton_common::LOCAL_MOUNT).expect("her tree").changes().expect("it counts").is_any_unsent();
    assert_eq!(counted, None, "the premise: nothing in memory outlasted the daemon");
    let id = b.asks_to_add(add_card(true)).await;
    answers(&b.window, &id, DriveCardAnswer::Closed).await;
    assert_eq!(b.an_app_is_given().await, it_waits());

    b.host_is_back(off).await;
    synced(&mut b.two.on_b, "B").await;
    synced(&mut b.two.on_a, "A").await;
    for (path, bytes) in [("/from-b.md", &b"typed on B"[..]), (NOTE, b"changed on B")] {
        assert_eq!(b.two.on_a.read_file(USER, path).await.expect("read on A"), bytes, "{path}");
    }
    b.two.on_a.read_file(USER, PHOTO).await.expect_err("what B deleted is still there for A");
    b.asks_to_add(add_card(false)).await;
}

/// **An eject whose settings are not removed is an eject**: the apps are told, and a pass is asked
/// for, which nobody else asks for here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_eject_whose_pins_do_not_clear_still_tells_the_apps_and_passes() {
    let mut b = AtBsWindow::sits_down().await;
    b.adds(DriveHolds::All).await;
    synced(&mut b.two.on_b, "B").await;
    assert_eq!(b.two.b_holds().await, [true, true], "the premise: B holds all of it");
    let settings = b.settings("sh.kotton.test-settings").await;
    let db = b.two.b.daemon.machine_db();
    let stays = "CREATE TRIGGER stays BEFORE DELETE ON pin_settings BEGIN SELECT RAISE(ABORT, 'it stays'); END;";
    sqlx::raw_sql(stays).execute(db.as_ref()).await.expect("no setting is removed");
    b.ejects(settings, shared_card("All", 3, false)).await;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pin_settings WHERE scope = 'drive'").fetch_one(db.as_ref()).await.unwrap();
    assert_eq!(left, 1, "the premise: its setting was not removed");
    assert_eq!(b.an_app_is_given().await, it_waits());
    let lets_go = async {
        while b.two.b_holds().await != [false, false] {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), lets_go).await.expect("a pass lets go of it");
}

/// **A drive's card says whether no channel is held to its host because the person set that off**,
/// or because the host is not reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drives_card_says_holding_is_off_apart_from_a_host_not_reached() {
    let mut b = AtBsWindow::sits_down().await;
    b.adds(DriveHolds::All).await;
    synced(&mut b.two.on_b, "B").await;
    let settings = b.settings("sh.kotton.test-settings").await;
    let _off = b.host_goes_away().await;
    for hold in [false, true, false] {
        b.two.on_b.device_hold(USER, hold, None).await.expect("device hold");
        strikes(&b.window, settings, "Enter").await;
        let mut card = shared_card("All", 3, false);
        card["Shared"]["hold_off"] = json!(!hold);
        let id = b.raised(settings, card).await;
        answers(&b.window, &id, DriveCardAnswer::Closed).await;
    }
}

/// **With nobody to answer, a recovery's last question is not asked**: what is said is how to
/// answer it, and the drive waits as it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_nobody_to_answer_a_recovery_says_how_to_add_the_drive() {
    use kotton_shell::{out::Out, recover::ask_how_held, Asking};
    let mut two = a_drive_b_has_not_added().await;
    let mut said = Vec::new();
    ask_how_held(&mut two.on_b, USER, &mut Asking::Nobody, &mut said).await.expect("it is not asked");
    let [Out::Note(line)] = &said[..] else { panic!("{said:?}") };
    let how = "'personal' waits to be added on this device: `kotton pin personal whole` adds it and keeps all of it here.";
    assert_eq!(line, how);
    assert_eq!(says_it_keeps(&mut two.on_b).await, None);
}

/// **A drive learned on a pass nobody asked for is told to the app that holds every drive.** B's
/// record of what its host keeps is as it was before B heard of the drive; a change A sends has the
/// channel B holds open pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_learned_on_a_pass_is_told_to_the_app_that_holds_every_drive() {
    let mut b = AtBsWindow::sits_down().await;
    let unheard = sqlx::query("DELETE FROM drives WHERE drive_id = 'first'").execute(b.two.b.daemon.machine_db().as_ref()).await;
    assert_eq!(unheard.expect("B's record").rows_affected(), 1);
    assert_eq!(b.an_app_is_given().await, (vec![STARTING_NAME.into()], vec![]), "the premise: B has not heard of it");
    assert_eq!(told(&b.window, b.asker), 0);
    b.two.on_b.device_hold(USER, true, None).await.expect("B holds a channel");
    b.two.on_a.write_file(USER, "/from-a.md", b"typed on A").await.expect("write on A");
    synced(&mut b.two.on_a, "A").await;
    is_told(&b.window, b.asker, 1).await;
    assert_eq!(b.an_app_is_given().await, it_waits());
}

/// Whether the first drive is added for alice on `at`, in its own rows.
async fn is_added(at: &TestEnv) -> bool {
    let rows = sqlx::query_scalar("SELECT COUNT(*) FROM added_drives WHERE user_id = ? AND drive_id = 'first'");
    let rows: i64 = rows.bind(USER).fetch_one(at.daemon.machine_db().as_ref()).await.expect("the rows");
    rows == 1
}

/// **A make its host refuses leaves the drive not added; one whose host went before it answered leaves
/// it added**, since the host may have made it. The host's own database refuses the first, and takes
/// the second for longer than the host stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_make_its_host_refuses_is_not_added_and_one_it_did_not_answer_is() {
    init_crypto();
    let host = spawn_vault("vault").await;
    let hosts = kotton_device::db::open_machine_db(kvaultd::instance::machine_db(&host.base_path)).await.expect("the host's database");
    let refuses = "CREATE TRIGGER refuses BEFORE INSERT ON tenant_drives BEGIN SELECT RAISE(ABORT, 'no room'); END;";
    sqlx::raw_sql(refuses).execute(&hosts).await.expect("the host refuses every make");
    let a = TestEnv::spawn().await;
    let mut on_a = connect_when_ready(&a.endpoint, "client A").await;
    on_a.create_user(USER, TEST_PASSPHRASE).await.expect("create_user on A");
    let (mut on_a, _) = enrol_vault_from(on_a, "device-a", &host, USER, "vault").await;
    let on = || Some(DrivePlace::On("vault".into()));
    let refused = on_a.drive_create(USER, FIRST_DRIVE_NAME, on()).await.expect_err("the host refuses it").to_string();
    assert!(refused.contains("refused"), "{refused}");
    assert!(!is_added(&a).await, "a refused make left the drive added");

    let takes_long = "DROP TRIGGER refuses; CREATE TRIGGER takes_long BEFORE INSERT ON tenant_drives BEGIN \
        SELECT max(n) FROM (WITH RECURSIVE count(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM count WHERE n < 100000000) SELECT n FROM count); END;";
    sqlx::raw_sql(takes_long).execute(&hosts).await.expect("the host takes long");
    let making = tokio::spawn(async move { on_a.drive_create(USER, FIRST_DRIVE_NAME, on()).await });
    let asked = async {
        while !is_added(&a).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), asked).await.expect("it is added before the host is asked");
    host.stop().await;
    making.await.expect("the make's task").expect_err("the host went before it answered");
    assert!(is_added(&a).await, "a make the host did not answer took the drive back");
}
