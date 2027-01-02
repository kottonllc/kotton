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
use kotton_wire::address::AddressList;
use kotton_wire::line::InviteCode;
use kotton_wire::ipc::{OperatedService, PinScope, PinValue, SecretText, FIRST_DRIVE_ID};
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
        let mut window = Window::open(&machine.env.daemon).await;
        let app = installed(&mut machine.env, app, true).await;
        let (app, _) = opened(&mut machine.env, &mut window, &app, &[("in", FIRST_DRIVE_NAME), ("settings", "")]).await;
        Self { window, app }
    }

    /// Press Change host on the card of the drive.
    async fn presses(&mut self) {
        strikes(&self.window, self.app, "Enter").await;
        let raised = self.window.next("DriveCardRaise").await;
        assert!(raised["card"]["Shared"].is_object(), "{raised}");
        answers(&self.window, &raised["id"], DriveCardAnswer::ChangeHost).await;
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
    async fn takes(&mut self, invite: &str, mut printed: tokio::sync::watch::Receiver<Option<u32>>, answer: PromptAnswer) {
        self.gives(Some("vault"), invite).await;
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
    let unlocked = machine.env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await;
    assert!(matches!(unlocked, Ok(kotton::PinUnlock::Unlocked)), "it does not open: {unlocked:?}");
    machine.cli.seed_session(USER, machine.env.client.session_token.as_deref().expect("the unlock opened a session"));
    Sits::with(machine, "sh.kotton.test-again").await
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
/// copying, and its card is up since then: once the old host has let go, a computer that passes
/// with it has the drive from no host, and no card of it is raised. Given the line the first window
/// saved, it moves nothing and syncs with the new host, and again with the old one stopped.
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
