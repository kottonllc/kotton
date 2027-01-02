// SPDX-License-Identifier: AGPL-3.0-or-later
//! Another host for a drive, from Kotton's window: the test plays the window, an app raises the
//! drive's own card, and the person presses Change host on it.
//!
//! What is done when is proved by holding a thing away: a move held where it has listed every host
//! and copied nothing, and the host the drive leaves held where it is asked to let go.

use super::*;
use crate::cli_identity::{alice_and_her_vault_on, answered_by, joins_from_on, IN_FORCE};
use crate::common::window::Window;
use crate::common::{TestEnv, TEST_PASSPHRASE};
use crate::guest_files::drive_card::{answers, installed, opened, strikes};
use crate::vault::{an_invite_called, spawn_vault_at};
use kotton_peer::daemon::drives;
use kotton_wire::address::AddressList;
use kotton_wire::line::InviteCode;
use kotton_wire::ipc::{OperatedService, PinScope, PinValue, SecretText, SyncDirection, FIRST_DRIVE_ID};
use kotton_wire::{DriveCardAnswer, PromptAnswer, SurfaceHandle};
use serde_json::{json, Value};
use std::net::{SocketAddr, TcpListener, UdpSocket};

/// A person at the window of one computer, an app open there that raises the card of their drive.
struct Sits {
    window: Window,
    app: SurfaceHandle,
}

impl Sits {
    async fn at(machine: &mut Machine) -> Self {
        Self::with(machine, "sh.kotton.test-settings").await
    }

    /// [`Self::at`], by an app called `app`, which is not installed there yet.
    async fn with(machine: &mut Machine, app: &str) -> Self {
        Self::on_the_drive(machine, app, FIRST_DRIVE_NAME).await
    }

    /// [`Self::with`], the drive being shown there as `name`.
    async fn on_the_drive(machine: &mut Machine, app: &str, name: &str) -> Self {
        let mut window = Window::open(&machine.env.daemon).await;
        let app = installed(&mut machine.env, app, true).await;
        let (app, _) = opened(&mut machine.env, &mut window, &app, &[("in", name), ("settings", "")]).await;
        Self { window, app }
    }

    /// Ask for the card of the drive: its id, and what it says.
    async fn raises(&mut self) -> (Value, Value) {
        strikes(&self.window, self.app, "Enter").await;
        let raised = self.window.next("DriveCardRaise").await;
        assert!(raised["card"]["Shared"].is_object(), "{raised}");
        (raised["id"].clone(), raised["card"]["Shared"].clone())
    }

    /// Press Change host on the card of the drive.
    async fn presses(&mut self) {
        let (id, _) = self.raises().await;
        answers(&self.window, &id, DriveCardAnswer::ChangeHost).await;
    }

    /// What is asked next, passing over what only says that work is under way.
    async fn asked(&mut self) -> (u64, Value) {
        loop {
            let (id, asked) = self.window.asked().await;
            if asked.get("Working").is_none() {
                return (id, asked);
            }
        }
    }

    async fn says(&mut self, asked: Value, answer: PromptAnswer) {
        let (id, now) = self.asked().await;
        assert_eq!(now, asked);
        self.window.answer(id, answer).await;
    }

    /// Press Change host, and give `line` where it asks for the other host, `kept_by` being the one
    /// the drive is on.
    async fn gives(&mut self, kept_by: Option<&str>, line: &str) {
        self.presses().await;
        self.says(asks(kept_by, Value::Null), PromptAnswer::HostGiven(SecretText::new(line))).await;
    }

    /// Say yes to `host` being where `line` says it is.
    async fn says_yes_to(&mut self, host: &str, line: &str) {
        let (_, at) = InstanceLine::vault(line).unwrap();
        self.says(json!({ "HostAt": { "host": host, "address": at.to_string() } }), PromptAnswer::Yes).await;
    }

    /// Give the host's `invite`, and answer whether its digits are those the host `printed`.
    async fn takes(&mut self, invite: &str, printed: tokio::sync::watch::Receiver<Option<u32>>, answer: PromptAnswer) {
        self.gives(Some("vault"), invite).await;
        self.compares(printed, answer).await;
    }

    /// Answer whether the digits are those the host `printed`.
    async fn compares(&mut self, mut printed: tokio::sync::watch::Receiver<Option<u32>>, answer: PromptAnswer) {
        let (id, asked) = self.asked().await;
        let at_the_host = printed.wait_for(Option::is_some).await.expect("the host prints them").unwrap();
        assert_eq!(asked, json!({ "HostDigits": { "digits": format!("{at_the_host:06}") } }));
        self.window.answer(id, answer).await;
    }

    /// The drive is on `host` now, and the line of it that the window can save.
    async fn is_done(&mut self, host: &str, moved: bool) -> String {
        let (id, asked) = self.asked().await;
        let line = asked["HostChanged"]["line"].as_str().unwrap_or_else(|| panic!("no line to save: {asked}")).to_owned();
        assert_eq!(asked, json!({ "HostChanged": { "kept_by": host, "line": line, "moved": moved } }));
        self.window.answer(id, PromptAnswer::Seen).await;
        line
    }

    /// Say that `host`, which did not answer, is gone, and answer the card that says what this
    /// computer `holds`, and that the words made earlier still work.
    async fn says_gone(&mut self, host: &str, holds: &str, answer: PromptAnswer) {
        self.says_gone_told(host, holds, "StillWork", answer).await;
    }

    /// [`Self::says_gone`], the card saying `words` of the words made earlier.
    async fn says_gone_told(&mut self, host: &str, holds: &str, words: &str, answer: PromptAnswer) {
        self.stops("OldHostSilent", Some(host), PromptAnswer::Gone).await;
        self.says(json!({ "HostGone": { "host": host, "holds": holds, "words": words } }), answer).await;
    }

    async fn stops(&mut self, why: &str, host: Option<&str>, answer: PromptAnswer) {
        self.says(json!({ "HostChangeStopped": { "why": why, "host": host } }), answer).await;
    }
}

fn asks(kept_by: Option<&str>, refused: Value) -> Value {
    json!({ "ChangeHost": { "kept_by": kept_by, "refused": refused } })
}

/// Alice's computer with its window and the host her drive is on.
async fn at_her_window() -> (Machine, Sits, RunningVault) {
    let (mut hers, old) = alice_and_her_vault_on(TestEnv::spawn_with_real_runner().await, true).await;
    let sits = Sits::at(&mut hers).await;
    (hers, sits, old)
}

/// A second computer that joined hers, able to run an app, with the drive added there.
async fn joins(hers: &Machine) -> Machine {
    let mut joined = joins_from_on(hers, TestEnv::spawn_with_real_runner().await).await;
    let token = std::fs::read_to_string(session_file(&joined.env.base_dir, USER)).expect("the computer's session");
    joined.env.client.authenticate(token.trim()).await.expect("present the session");
    a_pass(&joined);
    let drive = PinScope::parse(FIRST_DRIVE_NAME).unwrap();
    joined.env.client.pin_set(USER, drive, Some(PinValue::Whole)).await.expect("the drive is added");
    joined
}

/// The trees of the drives `host` keeps for her.
fn drives_at(host: &RunningVault) -> Vec<String> {
    trees_at(host).into_iter().filter(|tree| tree != kotton_common::LOCAL_MOUNT).collect()
}

/// Every drive `host` keeps for her, object for object.
async fn whole(host: &RunningVault) -> Vec<(String, Vec<(String, Vec<u8>)>)> {
    let mut drives = Vec::new();
    for tree in drives_at(host) {
        drives.push((tree.clone(), sealed_in(host, &tree).await));
    }
    assert!(drives.iter().any(|(_, objects)| !objects.is_empty()), "it holds nothing of hers");
    drives
}

/// The line of `host`, as it shows it.
fn line_of(host: &RunningVault) -> String {
    line_at(host.vault.line().key, ([127, 0, 0, 1], crate::common::peer_port(host.vault.runtime())).into())
}

fn line_at(key: [u8; 32], at: SocketAddr) -> String {
    InstanceLine::new(OperatedService::Vault, &at.to_string(), key).unwrap().to_text()
}

async fn rows(machine: &Machine) -> String {
    format!("{:?}", on(machine).await.list_nodes(USER).await.unwrap().rows)
}

/// A place a host could be.
fn listener() -> UdpSocket {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn heard_nothing(listener: &UdpSocket) {
    let heard = listener.recv_from(&mut [0; 2048]);
    assert!(heard.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock), "the listener heard {heard:?}");
}

/// The computer is opened again after it was locked, and its window with it.
async fn opens_again(machine: &mut Machine) -> Sits {
    opens_again_by(machine, "sh.kotton.test-again").await
}

/// [`opens_again`], by an app called `app`, which is not installed there yet.
async fn opens_again_by(machine: &mut Machine, app: &str) -> Sits {
    is_unlocked_again(machine).await;
    Sits::with(machine, app).await
}

async fn is_unlocked_again(machine: &mut Machine) {
    let unlocked = machine.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await;
    assert!(matches!(unlocked, Ok(kotton::PinUnlock::Unlocked)), "it does not open: {unlocked:?}");
    machine.cli.seed_session(USER, machine.env.client.session_token.as_deref().expect("the unlock opened a session"));
}

/// **A person moves her drive to another host from its card, and the words she made earlier bring
/// everything back from it.** The digits she compares are the host's own. The old host lets go at
/// the end. With her computer gone and the old host stopped, a clean machine recovers with the
/// words and a file of the line that the window was given to save.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_at_a_window_moves_her_drive_to_another_host_and_the_words_made_earlier_recover() {
    let (hers, mut sits, old) = at_her_window().await;
    let words = hers.adds_words();
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;

    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    let line = sits.is_done("harbor", true).await;
    assert_eq!(line, line_of(&new));
    assert!(drives_at(&old).is_empty(), "the old host keeps {:?}", drives_at(&old));
    for secret in [invite.as_str(), FIRST_DRIVE_ID] {
        assert!(!sits.window.every_frame().iter().any(|frame| frame.contains(secret)), "the window was told {secret}");
    }

    drop((sits, hers));
    old.stop().await;
    a_clean_machine_recovers("after a change at the window", &words, line.as_bytes()).await;
}

/// **The old host does not let go until the new one can let the person back in with the words made
/// earlier.** The new one was away when they were made. While it cannot store what they open, the
/// change stops and says so, and the old host keeps everything. Once it can, it answers the words
/// before one object is copied. The old one still keeps everything when it is asked to let go, and
/// where it does not, a clean machine recovers from the new one alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_host_serves_until_the_new_one_serves_the_copy_back() {
    let (hers, mut sits, old) = at_her_window().await;
    let (new, _) = a_host_enrolled_later(&hers).await;
    let away = new.goes_off().await;
    let words = hers.adds_words();
    let new = away.starts("the new host").await;
    assert!(!copies_at(&new).exists(), "the premise: the new host was handed no copy");
    a_pass(&hers);
    let (kept, line) = (whole(&old).await, line_of(&new));

    std::fs::create_dir(copies_at(&new)).expect("stand in the way of the copy");
    sits.gives(Some("vault"), &line).await;
    sits.says_yes_to("new-host", &line).await;
    let (id, asked) = sits.asked().await;
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "CopyNotKept", "host": "new-host" } }));
    assert!(whole(&old).await == kept && drives_at(&new).is_empty(), "a change that stopped moved something");

    std::fs::remove_dir(copies_at(&new)).unwrap();
    let (listed, copies) = hers.env.runtime.test_hooks.pause_next_move_after_listing();
    let (retires, lets_go) = old.vault.pause_next_retire();
    sits.window.answer(id, PromptAnswer::Again).await;
    listed.await.expect("the move has listed every host");
    assert_eq!(answered_by(&new, &[&words]), [IN_FORCE], "the new host does not answer the words yet");
    assert!(drives_at(&old) == [kept[0].0.clone()] && drives_at(&new).is_empty(), "something was copied before the new host answers the words");
    let kept = whole(&old).await;

    copies.send(()).expect("the move waits");
    retires.await.expect("the move comes to its end");
    assert!(whole(&old).await == kept, "the old host let go of something");
    drop(lets_go);
    sits.stops("BothHold", Some("vault"), PromptAnswer::Seen).await;
    a_clean_machine_recovers("from the new host alone", &words, line.as_bytes()).await;
    assert!(whole(&old).await == kept, "the old host let go of something");
}

/// **Digits that differ add nothing.** Until the person answers the old host keeps everything and
/// this computer's rows are as they were, and a no leaves them so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn digits_answered_no_leave_no_row() {
    let (hers, mut sits, old) = at_her_window().await;
    let (before, kept) = (rows(&hers).await, whole(&old).await);
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, vault_side, printed) = an_invite_called(&new, USER, "harbor").await;
    sits.takes(&invite, printed, PromptAnswer::No).await;
    sits.stops("DigitsDiffer", None, PromptAnswer::Seen).await;
    vault_side.abort();
    assert_eq!(rows(&hers).await, before);
    assert!(whole(&old).await == kept, "the old host's trees changed");
}

/// Alice at her window, a second computer that joined hers, and the change of her host to one
/// called `harbor` held where the move has listed every host and copied nothing. Sending lets it go
/// on.
struct Changing {
    hers: Machine,
    sits: Sits,
    joined: Machine,
    old: RunningVault,
    new: RunningVault,
    copies: tokio::sync::oneshot::Sender<()>,
    _relay: crate::common::relay::Relay,
}

/// [`Changing`], `joined` being locked from before the new host was taken where it `is_off`.
async fn a_change_with_a_second_computer(is_off: bool) -> Changing {
    let (hers, mut sits, old) = at_her_window().await;
    let joined = joins(&hers).await;
    if is_off {
        joined.env.lock_as_a_restart_would(USER).await;
    }
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    let (listed, copies) = hers.env.runtime.test_hooks.pause_next_move_after_listing();
    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    listed.await.expect("the move has listed every host");
    Changing { hers, sits, joined, old, new, copies, _relay }
}

/// **A second computer that synchronized during the change follows with the file, and is asked
/// nothing but the address.** It passes with the old host while the move is held before its
/// copying, and its card is up since then. Given the line the first window saved, it moves
/// nothing and syncs with the new host, and again with the old one stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_computer_that_passed_between_chooses_the_file_and_follows() {
    let Changing { hers, mut sits, mut joined, old, new: _new, copies, _relay } = a_change_with_a_second_computer(false).await;
    a_pass(&joined);
    let mut follows = Sits::at(&mut joined).await;
    follows.presses().await;
    let (id, asked) = follows.asked().await;
    assert!(asked["ChangeHost"]["refused"].is_null(), "{asked}");
    copies.send(()).expect("the move waits");
    let line = sits.is_done("harbor", true).await;

    follows.window.answer(id, PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    follows.says_yes_to("harbor", &line).await;
    assert_eq!(follows.is_done("harbor", false).await, line);
    an_edit_passes_each_way("with both hosts up", &hers, &joined).await;
    old.stop().await;
    an_edit_passes_each_way("with the old host gone", &hers, &joined).await;
}

/// **A second computer whose drive its host let go of keeps the card, and follows from it with
/// nothing unsent lost.** It knows the new host and not where that is. The first computer's change is
/// over before she writes there, so the old host, which it asks next, has no drive to send the edit
/// to. Its card says that no host here is known to keep the drive, that something is unsent, and
/// offers no eject. The old host's own file is no way on, and the card asks again. Given the new
/// host's, it moves nothing, and the edit is on the first computer after one pass of each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_computer_whose_host_let_go_keeps_the_card_and_passes_its_edit_on() {
    let Changing { hers, mut sits, mut joined, old, new, copies, _relay } = a_change_with_a_second_computer(false).await;
    a_pass(&joined);
    copies.send(()).expect("the move waits");
    let line = sits.is_done("harbor", true).await;
    assert!(drives_at(&old).is_empty(), "the premise: the old host let go");

    let edit = b"written here and sent nowhere yet";
    on(&joined).await.write_file(USER, "unsent.txt", edit).await.expect("write");
    let passed = joined.cli.run(&["sync", "--user", USER]);
    let db = joined.env.daemon.machine_db();
    assert!(drives::firsts(&db, USER).await.unwrap().is_empty(), "the premise: no host it reaches keeps the drive.\n{}", said(&passed));

    let mut follows = Sits::at(&mut joined).await;
    let (id, says) = follows.raises().await;
    let card = json!({
        "name": FIRST_DRIVE_NAME, "kept_by": null, "on_now": false, "hold_off": false, "holds": "All", "copies": 2, "can_eject": false, "unsent": true,
    });
    assert_eq!(says, card);
    answers(&follows.window, &id, DriveCardAnswer::ChangeHost).await;

    let lets_go = line_of(&old);
    follows.says(asks(None, Value::Null), PromptAnswer::HostGiven(SecretText::new(lets_go.clone()))).await;
    follows.says_yes_to("vault", &lets_go).await;
    follows.stops("NotChanged", None, PromptAnswer::Again).await;
    follows.says(asks(None, Value::Null), PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    follows.says_yes_to("harbor", &line).await;
    assert_eq!(follows.is_done("harbor", false).await, line);
    old.stop().await;
    assert_eq!(is_at(&joined).await.0, new.vault.line().key);
    a_pass(&hers);
    assert_eq!(on(&hers).await.read_file(USER, "unsent.txt").await.expect("the edit came"), edit);
    an_edit_passes_each_way("from the new host", &hers, &joined).await;
}

/// **What a pass kept back from the old host stays said, and the new host is sent it.** The second
/// computer only receives from the old host and has no room there, so its pass while the change is
/// held finds the edit, which that host does not hold, and notes that it kept it back. The note
/// outlasts the old host's letting go. Given the new host's file, one pass sends the edit, and the
/// card says that nothing is unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_a_pass_kept_back_goes_to_the_new_host_once_the_old_one_let_go() {
    use kotton_device::users::pins::kept_back;
    let Changing { hers, mut sits, mut joined, old, new, copies, _relay } = a_change_with_a_second_computer(false).await;
    a_pass(&joined);
    let (client, drive) = (&mut joined.env.client, PinScope::parse(FIRST_DRIVE_NAME).unwrap());
    client.pin_set(USER, drive, Some(PinValue::OnDemand)).await.expect("no file is kept whole");
    client.mount(USER, "vault", "/", "/", Some(1), vec![]).await.expect("no room for the old host's drive");
    client.configure_sync(USER, "vault", Some(SyncDirection::Pull), false).await.expect("it only receives");
    let edit = b"kept back from the old host";
    client.write_file(USER, "kept-back.txt", edit).await.expect("write");
    let store = joined.env.users.get(USER).expect("she is in");
    store.get_remote(kotton_common::LOCAL_MOUNT).unwrap().pack_loose().await.unwrap().expect("a store with keys packs");
    a_pass(&joined);
    let db = joined.env.daemon.machine_db();
    let noted = kept_back(&db, USER, FIRST_DRIVE_ID).await.unwrap();
    assert!(noted.not_at_host > 0, "the premise: the pass kept the edit back: {noted:?}");

    copies.send(()).expect("the move waits");
    let line = sits.is_done("harbor", true).await;
    let passed = joined.cli.run(&["sync", "--user", USER]);
    assert!(drives::firsts(&db, USER).await.unwrap().is_empty(), "the premise: no host it reaches keeps the drive.\n{}", said(&passed));
    assert_eq!(kept_back(&db, USER, FIRST_DRIVE_ID).await.unwrap(), noted);

    let mut follows = Sits::at(&mut joined).await;
    let (id, says) = follows.raises().await;
    assert!(says["kept_by"].is_null() && says["unsent"] == true, "{says}");
    answers(&follows.window, &id, DriveCardAnswer::ChangeHost).await;
    follows.says(asks(None, Value::Null), PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    follows.says_yes_to("harbor", &line).await;
    assert_eq!(follows.is_done("harbor", false).await, line);
    old.stop().await;
    assert_eq!(is_at(&joined).await.0, new.vault.line().key);
    let (_, says) = follows.raises().await;
    assert!(says["kept_by"] == "harbor" && says["unsent"] == false, "{says}");
    assert!(kept_back(&db, USER, FIRST_DRIVE_ID).await.unwrap().is_none());
    a_pass(&hers);
    assert_eq!(on(&hers).await.read_file(USER, "kept-back.txt").await.expect("the edit came"), edit);
}

/// **A second computer does not say it follows while it would still synchronize with the old
/// host.** It passed during the change and was off at its end, and the old host is off when it is
/// opened. It is told which host did not answer. Once that host is on, Again moves nothing, and it
/// syncs with the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_computer_that_cannot_ask_the_old_host_is_told_so_and_then_follows() {
    let Changing { hers, mut sits, mut joined, old, new: _new, copies, _relay } = a_change_with_a_second_computer(false).await;
    a_pass(&joined);
    joined.env.lock_as_a_restart_would(USER).await;
    copies.send(()).expect("the move waits");
    let line = sits.is_done("harbor", true).await;
    let off = old.goes_off().await;

    let mut follows = opens_again(&mut joined).await;
    follows.presses().await;
    let (id, asked) = follows.asked().await;
    let was_on = asked["ChangeHost"]["kept_by"].as_str().expect("it has a name for it").to_owned();
    follows.window.answer(id, PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    follows.says_yes_to("harbor", &line).await;
    let (id, asked) = follows.asked().await;
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "OldHostSilent", "host": was_on } }));
    let _old = off.starts("the old host").await;
    follows.window.answer(id, PromptAnswer::Again).await;
    assert_eq!(follows.is_done("harbor", false).await, line);
    an_edit_passes_each_way("once the old host was asked", &hers, &joined).await;
}

/// **A second computer that was off during the change is told that it does not have the host, and
/// nothing is dialled for it.** Its rows are as they were. Added again from the first computer,
/// which holds the host, it syncs there. The old host is off by then, so the second computer still
/// has its card of the drive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_computer_that_did_not_pass_is_told_to_be_added_again() {
    let Changing { hers, mut sits, mut joined, old, new, copies, _relay } = a_change_with_a_second_computer(true).await;
    copies.send(()).expect("the move waits");
    sits.is_done("harbor", true).await;
    let off = old.goes_off().await;

    let mut late = opens_again(&mut joined).await;
    let (before, there) = (rows(&joined).await, listener());
    late.presses().await;
    let (id, _) = late.asked().await;
    let line = line_at(new.vault.line().key, there.local_addr().unwrap());
    late.window.answer(id, PromptAnswer::HostGiven(SecretText::new(line))).await;
    late.stops("NotHeld", None, PromptAnswer::Seen).await;
    heard_nothing(&there);
    assert_eq!(rows(&joined).await, before);

    let (have, again) = (on(&hers).await, on(&joined).await);
    let full = kotton_schemas::membership::Posture::Full;
    drop(crate::common::enroll_streamed_as(have, again, USER, "device-a", "device-b", full).await);
    let _old = off.starts("the old host").await;
    an_edit_passes_each_way("added again", &hers, &joined).await;
}

/// **A host whose folder moved is followed from the window.** A line of it with another address is
/// dialled only after a yes: a no reaches nobody there. With a yes to where it is, nothing is
/// moved, and the second computer follows with the line the first one's window saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_whose_folder_moved_is_followed_from_the_window() {
    let (hers, mut sits, host) = at_her_window().await;
    let mut joined = joins(&hers).await;
    let mut follows = Sits::at(&mut joined).await;
    let (moved, _nothing_else_is_there) = host.goes_off().await.moves();
    let moved = moved.starts("the host in its new folder").await;

    let (there, line) = (listener(), line_of(&moved));
    let elsewhere = line_at(moved.vault.line().key, there.local_addr().unwrap());
    sits.gives(Some("vault"), &elsewhere).await;
    let shown = json!({ "HostAt": { "host": "vault", "address": there.local_addr().unwrap().to_string() } });
    sits.says(shown, PromptAnswer::No).await;
    heard_nothing(&there);
    sits.says(asks(Some("vault"), Value::Null), PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    sits.says_yes_to("vault", &line).await;
    let saved = sits.is_done("vault", false).await;
    assert_eq!(saved, line);

    follows.presses().await;
    let (id, asked) = follows.asked().await;
    let called = asked["ChangeHost"]["kept_by"].as_str().expect("it has a name for it").to_owned();
    follows.window.answer(id, PromptAnswer::HostGiven(SecretText::new(saved.clone()))).await;
    follows.says_yes_to(&called, &saved).await;
    follows.is_done(&called, false).await;
    an_edit_passes_each_way("after the host's folder moved", &hers, &joined).await;
}

/// **A computer without the identity's key says which one changes the host**, and the invite it was
/// given is unused: the first computer takes the host with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_without_the_identity_is_told_which_computer_changes_host() {
    let (hers, mut sits, _old) = at_her_window().await;
    let mut joined = joins(&hers).await;
    let mut asks = Sits::at(&mut joined).await;
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    let before = rows(&joined).await;
    asks.presses().await;
    let (id, _) = asks.asked().await;
    asks.window.answer(id, PromptAnswer::HostGiven(SecretText::new(invite.clone()))).await;
    asks.stops("RunItElsewhere", None, PromptAnswer::Seen).await;
    assert_eq!(rows(&joined).await, before);

    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    sits.is_done("harbor", true).await;
}

/// **A computer whose key was replaced by a recovery made elsewhere is told to run it there, and
/// dials nothing.** Alice recovered on her second computer and added the first again from it, which
/// is how the first one's log heard of it. At its window, and at a terminal there, an invite is
/// refused before the relay it meets at is dialled. The computer she recovered on takes a host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_whose_key_was_replaced_is_told_to_run_it_elsewhere_and_dials_nothing() {
    let (mut hers, _old) = alice_and_her_vault_on(TestEnv::spawn_with_real_runner().await, true).await;
    let words = hers.adds_words();
    let mut newest = joins(&hers).await;
    let recovered = newest.recovers_with(&words);
    assert!(recovered.ok, "{recovered}");
    newest.env.client = on(&newest).await;
    let full = kotton_schemas::membership::Posture::Full;
    let (_, again, _) = crate::common::enroll_streamed_as(on(&newest).await, on(&hers).await, USER, "device-b", "device-a", full).await;
    hers.cli.seed_session(USER, again.session_token.as_deref().expect("the join issued a session"));
    hers.env.client = again;
    let key = |machine: &Machine| {
        let runtime = machine.env.daemon.runtime();
        let held = kotton_identity::identity_signing_key_for(USER, runtime.secrets()).expect("the premise: it holds a key");
        let named = kotton_identity::kel_store::resolve_current_key_for(&machine.env.base_dir, USER, false).unwrap().unwrap();
        (held.verifying_key().to_bytes(), *named.as_bytes())
    };
    let ((old_key, named), (held, newest_named)) = (key(&hers), key(&newest));
    assert!(old_key != named && named == held && held == newest_named, "the premise: the first computer's log names the second's key");

    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    // The same invite, met where whoever dials is held: a relay is dialled over TCP, and a
    // connection waits to be accepted from the moment it is made.
    let there = TcpListener::bind("127.0.0.1:0").unwrap();
    there.set_nonblocking(true).unwrap();
    let not_dialled = || {
        let came = there.accept();
        assert!(came.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock), "the relay was dialled: {came:?}");
    };
    let met_here = match InviteCode::parse(&invite).unwrap() {
        InviteCode::Vault { key, words, relay_key, .. } => {
            let relay_addresses = AddressList::of_relay_url(&format!("http://{}", there.local_addr().unwrap())).unwrap();
            InviteCode::Vault { key, words, relay_key, relay_addresses }.to_text()
        }
        _ => panic!("no invite of a host"),
    };
    let mut sits = Sits::at(&mut hers).await;
    let before = rows(&hers).await;
    sits.presses().await;
    let (id, _) = sits.asked().await;
    sits.window.answer(id, PromptAnswer::HostGiven(SecretText::new(met_here.clone()))).await;
    let (id, asked) = sits.asked().await;
    not_dialled();
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "RunItElsewhere", "host": null } }));
    sits.window.answer(id, PromptAnswer::Seen).await;

    let refused = hers.cli.run(&["drive", "--user", USER, "enrol", &met_here]);
    not_dialled();
    let told = said(&refused).split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!refused.status.success(), "{told}");
    assert!(told.contains("Run this on the computer where your identity was made or last recovered"), "{told}");
    assert_eq!(rows(&hers).await, before);

    let mut sits = Sits::with(&mut newest, "sh.kotton.test-again").await;
    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    sits.is_done("harbor", true).await;
}

/// **A change that was cut off is finished by the next press, which asks nothing.** The host the
/// drive leaves does not retire its copy once the other's is named: the window says that both hold
/// it, and which still does. The daemon is then started again. The next press is not asked for a
/// host: it finishes the move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_cut_off_is_finished_by_the_next_press() {
    let (mut hers, mut sits, old) = at_her_window().await;
    let (new, _) = a_host_enrolled_later(&hers).await;
    let line = line_of(&new);
    let (retires, lets_go) = old.vault.pause_next_retire();
    sits.gives(Some("vault"), &line).await;
    sits.says_yes_to("new-host", &line).await;
    retires.await.expect("the move comes to its end");
    let kept = whole(&old).await;
    drop(lets_go);
    sits.stops("BothHold", Some("vault"), PromptAnswer::Seen).await;
    drop(sits);

    hers.env.restarts().await;
    let old = old.goes_off().await.starts("the old host, which retires again").await;
    assert!(whole(&old).await == kept, "the old host let go of something");
    let mut sits = opens_again(&mut hers).await;
    sits.presses().await;
    assert_eq!(sits.is_done("new-host", true).await, line);
    assert!(drives_at(&old).is_empty(), "the old host keeps {:?}", drives_at(&old));
}

/// **The same where it was cut off once the host was taken, before its copying.** The next press
/// asks for the host, which this computer has now, so that its line is enough: no invite is used
/// again and no digits are asked. The drive was on the old host alone until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_cut_off_after_the_host_was_taken_goes_on_with_its_line() {
    let (mut hers, mut sits, old) = at_her_window().await;
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    let (listed, _copies) = hers.env.runtime.test_hooks.pause_next_move_after_listing();
    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    listed.await.expect("the move has listed every host");
    drop(sits);
    hers.env.restarts().await;
    assert!(!whole(&old).await.is_empty() && drives_at(&new).is_empty(), "something was copied");

    let mut sits = opens_again(&mut hers).await;
    let line = line_of(&new);
    sits.gives(Some("vault"), &line).await;
    sits.says_yes_to("harbor", &line).await;
    assert_eq!(sits.is_done("harbor", true).await, line);
    assert!(drives_at(&old).is_empty(), "the old host keeps {:?}", drives_at(&old));
}

/// **After a change that was cut off mid-copy, another host can be given, and every step is run for
/// it.** The daemon stops while the first host has an unfinished copy. That host is off at the next
/// press, which says so, and then the person gives another's invite. The record of the first change
/// does not stand for the second: before its copying the old host is given a pass, so a second
/// computer that passes with it then has the new host, and follows there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_host_given_after_a_change_cut_off_mid_copy_has_every_step_run_for_it() {
    let (mut hers, mut sits, old) = at_her_window().await;
    let joined = joins(&hers).await;
    let (first, _) = a_host_enrolled_later(&hers).await;
    let words = hers.adds_words();

    let (listed, copies) = hers.env.runtime.test_hooks.pause_next_move_after_listing();
    let (gives_up, goes_on) = first.vault.pause_next_retire();
    sits.gives(Some("vault"), &line_of(&first)).await;
    sits.says_yes_to("new-host", &line_of(&first)).await;
    listed.await.expect("the move has listed every host");
    // The copy stops after its tree was made there, and the tree is there when the daemon stops.
    std::fs::remove_file(copies_at(&first)).expect("the first host was handed the copy");
    std::fs::create_dir(copies_at(&first)).expect("stand in the way of the copy");
    copies.send(()).expect("the move waits");
    gives_up.await.expect("the move has begun there");
    drop(sits);
    hers.env.restarts().await;
    drop(goes_on);
    let begun = kotton_peer::daemon::drives::move_begun(&hers.env.daemon.machine_db(), USER).await.unwrap();
    assert!(begun.is_some_and(|begun| begun.to.0 == first.vault.line().key), "the premise: it is on the record");
    std::fs::remove_dir(copies_at(&first)).unwrap();
    let off = first.goes_off().await;
    // The stopped daemon let go of no lease, and a lease at a host ends with the host.
    let old = old.goes_off().await.starts("the old host").await;

    let mut sits = opens_again(&mut hers).await;
    sits.presses().await;
    let (id, asked) = sits.asked().await;
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "NoAnswer", "host": "new-host" } }));
    let _first = off.starts("the first host").await;
    sits.window.answer(id, PromptAnswer::Again).await;

    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, mut printed) = an_invite_called(&new, USER, "harbor").await;
    let (listed, copies) = hers.env.runtime.test_hooks.pause_next_move_after_listing();
    sits.says(asks(Some("vault"), Value::Null), PromptAnswer::HostGiven(SecretText::new(invite))).await;
    let (id, asked) = sits.asked().await;
    let at_the_host = printed.wait_for(Option::is_some).await.expect("the host prints them").unwrap();
    assert_eq!(asked, json!({ "HostDigits": { "digits": format!("{at_the_host:06}") } }));
    sits.window.answer(id, PromptAnswer::Yes).await;
    listed.await.expect("the move has listed every host");
    a_pass(&joined);
    let held = on(&joined).await.list_nodes(USER).await.unwrap().rows;
    assert!(held.iter().any(|row| row.public_key == new.vault.line().key), "the second computer was not told of it: {held:?}");
    copies.send(()).expect("the move waits");
    let line = sits.is_done("harbor", true).await;
    assert!(drives_at(&old).is_empty(), "the old host keeps {:?}", drives_at(&old));

    let file = hers.writes_host_file(None);
    reaches(&joined, &file);
    an_edit_passes_each_way("at the second host given", &hers, &joined).await;
    drop((sits, hers, joined));
    a_clean_machine_recovers("from the second host given", &words, line.as_bytes()).await;
}

/// Whether `machine` has `host` among its person's.
async fn has(machine: &Machine, host: [u8; 32]) -> bool {
    on(machine).await.list_nodes(USER).await.unwrap().rows.iter().any(|row| row.public_key == host)
}

/// **A host that is gone is replaced from the computer that holds her things.** The new host is
/// enrolled while the old one is off. Until it keeps what gets her back in, the old one is not let
/// go of: her rows are as they were. Then the drive is made at the new host and holds what her
/// computer holds, and a clean machine recovers there with the words she made before. The old host
/// answers again: nothing of its copy is merged, and it is told to drop nothing. Her second
/// computer, which was off, does not have the new host. Added again, it is given the line, says for
/// itself that the old one is gone, and synchronizes with the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_is_gone_is_replaced_from_the_computer_that_holds_her_things() {
    let (mut hers, sits, old) = at_her_window().await;
    let words = hers.adds_words();
    let mut joined = joins(&hers).await;
    a_pass(&hers);
    drop(sits);
    hers.env.lock_as_a_restart_would(USER).await;
    on(&joined).await.write_file(USER, "only there.txt", b"from the second").await.expect("write");
    a_pass(&joined);
    joined.env.lock_as_a_restart_would(USER).await;
    let (old_key, kept) = (old.vault.line().key, whole(&old).await);
    let off = old.goes_off().await;

    let mut sits = opens_again(&mut hers).await;
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    sits.stops("OldHostSilent", Some("vault"), PromptAnswer::Gone).await;
    let (id, asked) = sits.asked().await;
    assert_eq!(asked, json!({ "HostGone": { "host": "vault", "holds": "All", "words": "StillWork" } }));
    std::fs::remove_file(copies_at(&new)).expect("the new host was handed the copy as it was taken");
    std::fs::create_dir(copies_at(&new)).expect("stand in the way of the copy");
    let before = rows(&hers).await;
    sits.window.answer(id, PromptAnswer::Yes).await;
    let (id, asked) = sits.asked().await;
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "CopyNotKept", "host": "harbor" } }));
    assert_eq!(rows(&hers).await, before, "a host was let go of before the other kept what gets her back in");
    assert!(has(&hers, old_key).await && drives_at(&new).is_empty(), "something was done before the new host kept it");

    std::fs::remove_dir(copies_at(&new)).unwrap();
    sits.window.answer(id, PromptAnswer::Again).await;
    sits.says_gone("vault", "All", PromptAnswer::Yes).await;
    let line = sits.is_done("harbor", true).await;
    assert_eq!(line, line_of(&new));
    assert!(!has(&hers, old_key).await, "the host that is gone is still hers");
    whole(&new).await;

    let old = off.starts("the host that was gone").await;
    a_pass(&hers);
    assert!(on(&hers).await.read_file(USER, "only there.txt").await.is_err(), "what the host that was gone keeps was merged");
    assert!(whole(&old).await == kept, "the host that was gone let go of something, or was given something");
    old.stop().await;

    let mut late = opens_again(&mut joined).await;
    let there = listener();
    late.presses().await;
    let (id, _) = late.asked().await;
    let elsewhere = line_at(new.vault.line().key, there.local_addr().unwrap());
    late.window.answer(id, PromptAnswer::HostGiven(SecretText::new(elsewhere))).await;
    late.stops("NotHeld", None, PromptAnswer::Seen).await;
    heard_nothing(&there);
    let (have, again) = (on(&hers).await, on(&joined).await);
    let full = kotton_schemas::membership::Posture::Full;
    drop(crate::common::enroll_streamed_as(have, again, USER, "device-a", "device-b", full).await);
    late.presses().await;
    let (id, asked) = late.asked().await;
    let was_on = asked["ChangeHost"]["kept_by"].as_str().expect("it has a name for it").to_owned();
    late.window.answer(id, PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    late.says_yes_to("harbor", &line).await;
    late.stops("OldHostSilent", Some(&was_on), PromptAnswer::Gone).await;
    assert_eq!(late.is_done("harbor", false).await, line);
    an_edit_passes_each_way("at the host that replaced it", &hers, &joined).await;
    // Last: it rotates her identity, which each of her computers takes at its next pass.
    a_clean_machine_recovers("from the host that replaced it", &words, line.as_bytes()).await;
}

/// **A replace that was cut off once the old host was let go of is finished by the next press, and
/// says where the drive is until then.** A move was cut off mid-copy before the old host went, so
/// that the new one is asked to drop the unfinished copy, and is held there: by then it answers the
/// words, and the old host is no longer hers. It does not drop it. She is told that the drive is not
/// there yet. The daemon starts again: the card is raised of a drive that no host keeps, and the
/// press asks nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replace_cut_off_after_the_old_host_was_let_go_of_is_finished_by_the_next_press() {
    let (mut hers, mut sits, old) = at_her_window().await;
    let (new, _) = a_host_enrolled_later(&hers).await;
    let words = hers.adds_words();
    let (listed, copies) = hers.env.runtime.test_hooks.pause_next_move_after_listing();
    let (gives_up, goes_on) = new.vault.pause_next_retire();
    sits.gives(Some("vault"), &line_of(&new)).await;
    sits.says_yes_to("new-host", &line_of(&new)).await;
    listed.await.expect("the move has listed every host");
    std::fs::remove_file(copies_at(&new)).expect("the new host was handed the copy");
    std::fs::create_dir(copies_at(&new)).expect("stand in the way of the copy");
    copies.send(()).expect("the move waits");
    gives_up.await.expect("the move has begun there");
    drop(sits);
    hers.env.restarts().await;
    drop(goes_on);
    std::fs::remove_dir(copies_at(&new)).unwrap();
    // The stopped daemon let go of no lease, and a lease at a host ends with the host.
    let new = new.goes_off().await.starts("the new host").await;
    let (left, old_key) = (drives_at(&new), old.vault.line().key);
    assert_eq!(left.len(), 1, "the premise: an unfinished copy is there");
    old.stop().await;

    let mut sits = opens_again(&mut hers).await;
    let (drops, dropped) = new.vault.pause_next_retire();
    sits.presses().await;
    sits.says_gone("vault", "All", PromptAnswer::Yes).await;
    drops.await.expect("the new host is asked to drop the unfinished copy");
    assert!(!has(&hers, old_key).await, "the old host is still hers");
    assert_eq!(answered_by(&new, &[&words]), [IN_FORCE], "the old host was let go of before the new one answers the words");
    assert_eq!(drives_at(&new), left);
    drop(dropped);
    sits.stops("NotThereYet", Some("new-host"), PromptAnswer::Seen).await;
    drop(sits);

    hers.env.restarts().await;
    let new = new.goes_off().await.starts("the new host, which drops it").await;
    let mut sits = opens_again_by(&mut hers, "sh.kotton.test-third").await;
    strikes(&sits.window, sits.app, "Enter").await;
    let raised = sits.window.next("DriveCardRaise").await;
    let card = &raised["card"]["Shared"];
    assert!(card.is_object() && card["kept_by"].is_null() && card["can_eject"] == false, "{raised}");
    answers(&sits.window, &raised["id"], DriveCardAnswer::ChangeHost).await;
    let line = sits.is_done("new-host", true).await;
    assert!(drives_at(&new).len() == 1 && drives_at(&new) != left, "the new host keeps {:?}", drives_at(&new));
    drop((sits, hers));
    a_clean_machine_recovers("after a replace that was cut off", &words, line.as_bytes()).await;
}

/// Her drive is called `name`, as `machine` last read it from the host it is on, which is off.
async fn is_called(machine: &Machine, name: &str) {
    let db = machine.env.daemon.machine_db();
    let on = drives::first(&db, USER).await.unwrap().expect("a host keeps it");
    let listed = drives::Listed { tree: on.tree, name: on.name, id: FIRST_DRIVE_ID.into(), called: Some(name.into()) };
    drives::reconcile(&db, USER, &on.vault_key, &[listed]).await.unwrap();
}

/// Where `machine` reads that her drive is, and what it is called there.
async fn is_at(machine: &Machine) -> ([u8; 32], Option<String>) {
    a_pass(machine);
    let on = drives::first(&machine.env.daemon.machine_db(), USER).await.unwrap().expect("a host keeps it");
    (on.vault_key, on.called)
}

/// Alice's drive, called Family, whose host is gone and let go of, and the host that was to replace
/// it, which went off before it kept the drive. Its window has the card that says so up, and the
/// press before it was Again.
async fn a_replace_whose_new_host_went_off() -> (Machine, Sits, crate::vault::VaultOff, Words, u64) {
    let (hers, mut sits, old) = at_her_window().await;
    let (first, _) = a_host_enrolled_later(&hers).await;
    let (words, old_key) = (hers.adds_words(), old.vault.line().key);
    old.stop().await;
    let (revokes, lets_go) = hers.env.runtime.test_hooks.pause_next_revoke();
    sits.gives(Some("vault"), &line_of(&first)).await;
    // The app asked for its card by the name it had.
    is_called(&hers, "Family").await;
    sits.says_yes_to("new-host", &line_of(&first)).await;
    sits.says_gone("vault", "All", PromptAnswer::Yes).await;
    revokes.await.expect("the old host is being let go of");
    let off = first.goes_off().await;
    lets_go.send(()).expect("the revoke waits");
    sits.stops("NotThereYet", Some("new-host"), PromptAnswer::Again).await;
    assert!(!has(&hers, old_key).await, "the premise: the old host is let go of");
    let (id, asked) = sits.asked().await;
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "NotThereYet", "host": "new-host" } }));
    (hers, sits, off, words, id)
}

/// **After a replace that did not finish, another host can be given, and the drive keeps its
/// name.** The first new host answers again by then and has no drive. As the second is taken by its
/// invite the drive is made there, under the name its person gave it. The words made earlier
/// recover from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_host_given_after_a_replace_that_did_not_finish_keeps_the_drive_by_its_name() {
    let (hers, mut sits, off, words, id) = a_replace_whose_new_host_went_off().await;
    let first = off.starts("the first new host").await;
    sits.window.answer(id, PromptAnswer::Again).await;
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    sits.says(asks(None, Value::Null), PromptAnswer::HostGiven(SecretText::new(invite))).await;
    sits.compares(printed, PromptAnswer::Yes).await;
    let line = sits.is_done("harbor", true).await;
    assert!(drives_at(&first).is_empty(), "the first new host keeps {:?}", drives_at(&first));
    assert_eq!(is_at(&hers).await, (new.vault.line().key, Some("Family".to_owned())));
    drop((sits, hers));
    a_clean_machine_recovers("from the second host given", &words, line.as_bytes()).await;
}

/// **The host that was to replace another can be gone too, and a cut before it is let go of loses
/// nothing.** She gives a second host and says that the first is gone. The daemon stops as it is
/// about to be let go of: the drive keeps its card, and the next press goes on. This time the
/// second host loses what it was handed before the first is let go of. It is handed it again before
/// the drive is made there, so the words made earlier recover from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_host_that_is_gone_too_is_replaced_and_a_cut_in_between_is_finished() {
    let (mut hers, mut sits, _off, words, id) = a_replace_whose_new_host_went_off().await;
    sits.window.answer(id, PromptAnswer::Again).await;
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    sits.says(asks(None, Value::Null), PromptAnswer::HostGiven(SecretText::new(invite))).await;
    sits.compares(printed, PromptAnswer::Yes).await;
    let (revokes, _lets_go) = hers.env.runtime.test_hooks.pause_next_revoke();
    sits.says_gone("new-host", "All", PromptAnswer::Yes).await;
    revokes.await.expect("the first new host is being let go of");
    drop(sits);
    hers.env.restarts().await;
    assert!(drives_at(&new).is_empty(), "the drive was made before the first new host was let go of");

    is_unlocked_again(&mut hers).await;
    let mut sits = Sits::on_the_drive(&mut hers, "sh.kotton.test-again", "Family").await;
    sits.presses().await;
    sits.stops("NotThereYet", Some("new-host"), PromptAnswer::Again).await;
    let line = line_of(&new);
    sits.says(asks(None, Value::Null), PromptAnswer::HostGiven(SecretText::new(line.clone()))).await;
    sits.says_yes_to("harbor", &line).await;
    let (revokes, lets_go) = hers.env.runtime.test_hooks.pause_next_revoke();
    sits.says_gone("new-host", "All", PromptAnswer::Yes).await;
    revokes.await.expect("the first new host is being let go of");
    assert_eq!(answered_by(&new, &[&words]), [IN_FORCE], "the first was let go of before the second answers the words");
    std::fs::remove_file(copies_at(&new)).expect("the second host was handed the copy");
    lets_go.send(()).expect("the revoke waits");
    assert_eq!(sits.is_done("harbor", true).await, line);
    assert_eq!(is_at(&hers).await, (new.vault.line().key, Some("Family".to_owned())));
    drop((sits, hers));
    a_clean_machine_recovers("from the second host given", &words, line.as_bytes()).await;
}

/// **A replace that could not let go of the old host leaves nothing on the record.** Her computer
/// does not take the host's row away: she is told that it failed, the host is hers still, and were
/// it removed later no replace would go on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replace_that_could_not_let_go_of_the_old_host_is_not_on_the_record() {
    let (hers, mut sits, old) = at_her_window().await;
    let (new, _) = a_host_enrolled_later(&hers).await;
    let old_key = old.vault.line().key;
    old.stop().await;
    let db = hers.env.daemon.machine_db();
    let keeps = "CREATE TRIGGER keeps BEFORE DELETE ON paired_nodes BEGIN SELECT RAISE(ABORT, 'a test keeps it'); END";
    sqlx::query(keeps).execute(db.as_ref()).await.unwrap();
    let (revokes, lets_go) = hers.env.runtime.test_hooks.pause_next_revoke();
    sits.gives(Some("vault"), &line_of(&new)).await;
    sits.says_yes_to("new-host", &line_of(&new)).await;
    sits.says_gone_told("vault", "All", "NoneMade", PromptAnswer::Yes).await;
    revokes.await.expect("the old host is being let go of");
    let on_the_record = || sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM drive_replaced").fetch_one(db.as_ref());
    assert_eq!(on_the_record().await.unwrap(), 1, "the premise: it is on the record before");
    lets_go.send(()).expect("the revoke waits");
    sits.stops("Failed", None, PromptAnswer::Seen).await;
    assert!(has(&hers, old_key).await && drives_at(&new).is_empty());
    assert_eq!(on_the_record().await.unwrap(), 0);
}

/// **A computer with no copy for the words made earlier says so before she says yes.** A no lets go
/// of nothing. After a yes the new host keeps the drive, and holds no copy for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_this_computer_holds_no_copy_for_are_said_to_be_lost_before_a_host_is_replaced() {
    let (hers, mut sits, old) = at_her_window().await;
    hers.adds_words();
    std::fs::remove_file(kotton_identity::provisioning::recovery_bundle_path(&hers.env.base_dir, USER)).expect("it had a copy");
    let old_key = old.vault.line().key;
    old.stop().await;
    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    sits.says_gone_told("vault", "All", "AllLost", PromptAnswer::No).await;
    assert!(has(&hers, old_key).await && drives_at(&new).is_empty(), "a no let go of something");

    let line = line_of(&new);
    sits.gives(Some("vault"), &line).await;
    sits.says_yes_to("harbor", &line).await;
    sits.says_gone_told("vault", "All", "AllLost", PromptAnswer::Yes).await;
    sits.is_done("harbor", true).await;
    assert!(!has(&hers, old_key).await && !copies_at(&new).exists());
    whole(&new).await;
}

/// **A computer that holds only the files it opened says so before she says yes**, and keeps what
/// she chose for it after. A file her second computer wrote was never opened here: it was on the old
/// host, and is lost with it. What is here is on the new host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_that_holds_what_it_opened_says_so_before_a_host_is_replaced() {
    let (mut hers, mut sits, old) = at_her_window().await;
    let words = hers.adds_words();
    let drive = PinScope::parse(FIRST_DRIVE_NAME).unwrap();
    hers.env.client.pin_set(USER, drive.clone(), Some(PinValue::OnDemand)).await.expect("it is set");
    let joined = joins(&hers).await;
    on(&joined).await.write_file(USER, "never opened.txt", b"from the second").await.expect("write");
    a_pass(&joined);
    a_pass(&hers);
    joined.env.lock_as_a_restart_would(USER).await;
    old.stop().await;

    let (_relay, relay) = crate::common::relay::spawn().await;
    let new = spawn_vault_at(&relay, "harbor").await;
    let (invite, _confirms, printed) = an_invite_called(&new, USER, "harbor").await;
    sits.takes(&invite, printed, PromptAnswer::Yes).await;
    sits.says_gone("vault", "WhenNeeded", PromptAnswer::Yes).await;
    let line = sits.is_done("harbor", true).await;
    a_pass(&hers);
    assert!(on(&hers).await.read_file(USER, "never opened.txt").await.is_err(), "the premise: it was not here");
    let set = kotton_device::users::pins::settings(&hers.env.daemon.machine_db(), USER).await.unwrap();
    assert!(set.iter().any(|set| set.scope == drive && set.value == PinValue::OnDemand), "her choice was changed: {set:?}");
    drop((sits, hers));
    a_clean_machine_recovers("from a computer that held what it opened", &words, line.as_bytes()).await;
}

/// **A host that kept its copy after a move, and then does not answer, can be said to be gone.** The
/// drive is on the new host by then, so nothing is told of what this computer holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_kept_its_copy_and_then_went_is_let_go_of() {
    let (hers, mut sits, old) = at_her_window().await;
    let (new, _) = a_host_enrolled_later(&hers).await;
    let old_key = old.vault.line().key;
    let (retires, lets_go) = old.vault.pause_next_retire();
    sits.gives(Some("vault"), &line_of(&new)).await;
    sits.says_yes_to("new-host", &line_of(&new)).await;
    retires.await.expect("the move comes to its end");
    drop(lets_go);
    let (id, asked) = sits.asked().await;
    assert_eq!(asked, json!({ "HostChangeStopped": { "why": "BothHold", "host": "vault" } }));
    old.stop().await;
    sits.window.answer(id, PromptAnswer::Again).await;
    sits.stops("OldHostSilent", Some("vault"), PromptAnswer::Gone).await;
    sits.is_done("new-host", true).await;
    assert!(!has(&hers, old_key).await);
    sits.presses().await;
    let (_, asked) = sits.asked().await;
    assert_eq!(asked, asks(Some("new-host"), Value::Null), "a change is still on the record");
}
