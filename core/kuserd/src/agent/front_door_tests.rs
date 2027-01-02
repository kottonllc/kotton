// SPDX-License-Identifier: AGPL-3.0-or-later
//! The front door's log: what the daemon says of a person it meets, and what it never does.
//!
//! Each case runs on one thread, so the daemon's own tasks log to the case's subscriber. What
//! is asked and answered, and the desk that follows, is held by the suite's `front_door`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::ipc::SecretText;
use kotton_wire::kuid_ipc::MAX_KUID_FRAME_LEN;
use kotton_wire::{CompositorEvent, FromCompositor, KuidResponse, PromptAnswer};
use tokio::io::{AsyncReadExt as _, DuplexStream};

use super::{front_door, DeviceDaemon, RelayChoice};
use crate::device_users;

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// Every line logged on this thread while it is the default subscriber, each with its fields.
#[derive(Clone, Default)]
pub(super) struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, said: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(said);
        Ok(said.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    pub(super) fn read(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// Read this thread's log until the guard is dropped.
    ///
    /// Two subscribers are made and one is read. While one alone is alive in the process,
    /// `tracing` asks only the thread that first reaches a line whether anybody reads it and
    /// keeps that answer, so another case's thread, which has none, would silence it here.
    pub(super) fn subscribe(&self) -> (tracing::subscriber::DefaultGuard, tracing::Dispatch) {
        let everything = || {
            let log = self.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || log.clone())
                .finish();
            tracing::Dispatch::new(subscriber)
        };
        (tracing::dispatcher::set_default(&everything()), everything())
    }
}

/// The compositor's end of the pair.
pub(super) struct Window {
    read: DuplexStream,
    write: DuplexStream,
    /// How many questions it answers, before any other, that it cannot raise.
    cannot_raise: usize,
}

impl Window {
    /// A daemon over `base` with no desk beside it, its front door open to this window.
    async fn on(base: &std::path::Path) -> (Arc<DeviceDaemon>, Self) {
        Self::on_with(base, Arc::new(kotton_secret::MemorySecrets::new())).await
    }

    /// [`Self::on`], over `secrets` as the store beneath custody.
    async fn on_with(base: &std::path::Path, secrets: Arc<kotton_secret::MemorySecrets>) -> (Arc<DeviceDaemon>, Self) {
        #[cfg(unix)]
        let door = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
        #[cfg(windows)]
        let door = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
        let daemon =
            DeviceDaemon::new_with_base_secrets_and_relay(base.to_owned(), door, secrets, RelayChoice::None).await.unwrap();
        let daemon = Arc::new(daemon.with_desk(base.join("no-desk-here")));
        daemon.start_compositor_events();
        daemon.start_front_door();
        let window = Self::attached_to(&daemon).await;
        (daemon, window)
    }

    pub(super) async fn attached_to(daemon: &DeviceDaemon) -> Self {
        let (read, daemon_write) = tokio::io::duplex(1 << 16);
        let (daemon_read, write) = tokio::io::duplex(1 << 16);
        daemon.desk().attach(daemon_write, daemon_read).await;
        Self { read, write, cannot_raise: 0 }
    }

    /// [`Self::asked`], passing over what says that something is being done.
    #[cfg(all(unix, not(target_os = "macos")))]
    pub(super) async fn asked_past_the_work(&mut self) -> (u64, serde_json::Value) {
        loop {
            let (id, asked) = self.asked().await;
            if asked.get("Working").is_none() {
                return (id, asked);
            }
        }
    }

    /// The next question asked, read as JSON: the daemon's request type has one reader.
    pub(super) async fn asked(&mut self) -> (u64, serde_json::Value) {
        let next = async {
            loop {
                let mut len = [0u8; 4];
                self.read.read_exact(&mut len).await.unwrap();
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                self.read.read_exact(&mut body).await.unwrap();
                let mut frame: serde_json::Value = serde_json::from_slice(&body).unwrap();
                if self.cannot_raise > 0 && frame.get("PromptRaise").is_some() {
                    self.cannot_raise -= 1;
                    let message = "no layer to raise it on".to_owned();
                    self.write(&FromCompositor::Response(KuidResponse::Error { message })).await;
                    continue;
                }
                self.write(&FromCompositor::Response(KuidResponse::SurfaceOk)).await;
                if let Some(raised) = frame.get_mut("PromptRaise") {
                    return (raised["id"].as_u64().unwrap(), raised["prompt"].take());
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(60), next).await.expect("the daemon asks")
    }

    async fn write(&mut self, frame: &FromCompositor) {
        kotton_ipc::write_frame_within(&mut self.write, frame, MAX_KUID_FRAME_LEN).await.unwrap();
    }

    pub(super) async fn answer(&mut self, id: u64, answer: PromptAnswer) {
        self.write(&FromCompositor::Event(CompositorEvent::PromptAnswered { id, answer: Some(answer) })).await;
    }

    /// Answer the welcome, a refused passphrase first, and return the offer's id.
    async fn welcomed(&mut self) -> u64 {
        for passphrase in ["hunter2", PASSPHRASE] {
            let (id, asked) = self.asked().await;
            assert!(asked.get("Welcome").is_some(), "{asked}");
            let passphrase = SecretText::new(passphrase);
            self.answer(id, PromptAnswer::NewIdentity { name: "Ana".into(), passphrase }).await;
        }
        let (id, asked) = self.asked().await;
        assert_eq!(asked, "RecoveryOffer");
        id
    }
}

/// **No line of the log, at any level, holds a passphrase typed at the window or a recovery
/// word it showed.** One passphrase is refused and one is accepted, and the words are made,
/// shown and seen. The log is read whole, and it does hold what the daemon says of the desk
/// that is not there.
#[tokio::test]
async fn no_line_of_the_log_holds_a_passphrase_or_a_recovery_word_list() {
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();
    let _logging = log.subscribe();
    let (_daemon, mut window) = Window::on(dir.path()).await;

    let offer = window.welcomed().await;
    window.answer(offer, PromptAnswer::Now).await;
    let (id, asked) = window.asked().await;
    let words = asked["RecoveryWords"]["words"].as_str().expect("the words").to_owned();
    window.answer(id, PromptAnswer::Seen).await;
    assert_eq!(window.asked().await.1, "NoDesk");

    let said = log.read();
    assert!(said.contains("there is no desk beside this daemon"), "the log was not read: {said}");
    let first_three: Vec<_> = words.split_whitespace().take(3).collect();
    for secret in ["hunter2", PASSPHRASE, &words, &first_three.join(" ")] {
        assert!(!said.contains(secret), "a line of the log holds a secret");
    }
}

/// **No line of the log holds a word or a passphrase typed to get an identity back**, right or
/// wrong: words with one that is none, words that fit, and a passphrase refused and one
/// accepted, for a host nothing answers as. The log says that nobody was got back.
#[tokio::test]
async fn no_line_of_the_log_holds_what_was_typed_to_get_an_identity_back() {
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();
    let _logging = log.subscribe();
    let (_daemon, mut window) = Window::on(dir.path()).await;
    let fit = format!("{}art", "abandon ".repeat(23));
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    let line = kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9", key).unwrap();
    for (question, answer) in [
        ("Welcome", PromptAnswer::AnotherWay),
        ("RecoverWords", PromptAnswer::Words(SecretText::new(fit.replacen("abandon", "zebrra", 1)))),
        ("RecoverWords", PromptAnswer::Words(SecretText::new(fit.as_str()))),
        ("HostWhere", PromptAnswer::Elsewhere),
        ("HostLine", PromptAnswer::Line(line.to_text())),
        ("NewPassphrase", PromptAnswer::Typed(SecretText::new("hunter2"))),
        ("NewPassphrase", PromptAnswer::Typed(SecretText::new(PASSPHRASE))),
    ] {
        let (id, asked) = window.asked().await;
        assert!(asked.get(question).is_some() || asked == question, "{question} was not asked: {asked}");
        window.answer(id, answer).await;
    }
    assert!(window.asked().await.1.get("Working").is_some());
    assert_eq!(window.asked().await.1, serde_json::json!({ "RecoverStopped": { "why": "NotReached" } }));

    let said = log.read();
    assert!(said.contains("the window's recovery got nobody back"), "the log was not read: {said}");
    for secret in ["zebrra", "abandon", "hunter2", PASSPHRASE] {
        assert!(!said.contains(secret), "a line of the log holds {secret}");
    }
}

/// **A person who comes by another door while the words are asked for is asked for in their
/// place**, as at the welcome.
#[tokio::test]
async fn a_person_who_comes_by_another_door_takes_the_question_of_the_words_down() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, mut window) = Window::on(dir.path()).await;
    let (id, _) = window.asked().await;
    window.answer(id, PromptAnswer::AnotherWay).await;
    assert!(window.asked().await.1.get("RecoverWords").is_some());
    let ctx = daemon.agent_context();
    front_door::welcome(&ctx, "Ana", SecretText::new(PASSPHRASE)).await.map(drop).map_err(|(_, why)| why).unwrap();
    assert_eq!(window.asked().await.1, unlock_ana(serde_json::Value::Null));
}

/// **Words the window declined to ask for do not cross again**: the question put up after is
/// empty. They come back only where the person is asked to put them right.
#[tokio::test]
async fn words_whose_question_is_declined_are_not_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, mut window) = Window::on(dir.path()).await;
    let (id, _) = window.asked().await;
    window.answer(id, PromptAnswer::AnotherWay).await;
    let (id, _) = window.asked().await;
    window.answer(id, PromptAnswer::Words(SecretText::new("abandon zebrra"))).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked["RecoverWords"]["words"], "abandon zebrra", "{asked}");
    window.write(&FromCompositor::Event(CompositorEvent::PromptAnswered { id, answer: None })).await;
    let empty = serde_json::json!({ "RecoverWords": { "words": "", "refused": null } });
    assert_eq!(window.asked().await.1, empty);
}

/// **A count of things is given only by a sync that was the one to bring them.** One that ended
/// with another running for the person, or that failed or is not done, leaves them still coming.
#[test]
fn a_count_of_things_is_given_only_by_the_sync_that_brought_them() {
    use kotton_sync::engine::AwaitResult;
    let ended = |pulled| {
        let outcome = kotton_wire::ipc::SyncOutcome { files: 0, pulled, bytes: 0, conflicts_resolved: 0, duration_ms: 0 };
        AwaitResult::Complete(outcome)
    };
    let came = |ended, another| super::get_it_back::what_came("ana", ended, another);
    assert_eq!((came(ended(3), false), came(ended(0), false)), (Some(3), Some(0)));
    assert_eq!((came(ended(0), true), came(AwaitResult::Timeout, false)), (None, None));
    assert_eq!(came(AwaitResult::Failed("no host answered".to_owned()), false), None);
}

/// **Words that could not be made are one line in the log, and the desk is started all the
/// same.** Her key log is gone while the offer stands, so none can be made for her; the daemon
/// goes on to the desk, which is not there here and is said to be missing.
#[tokio::test]
async fn words_that_cannot_be_made_are_one_line_and_the_desk_is_started_all_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();
    let _logging = log.subscribe();
    let (daemon, mut window) = Window::on(dir.path()).await;

    let offer = window.welcomed().await;
    let ana = daemon.users().ids().remove(0);
    std::fs::remove_file(dir.path().join("users").join(ana).join("identity").join("kel.json")).expect("she has a key log");
    window.answer(offer, PromptAnswer::Now).await;
    assert_eq!(window.asked().await.1, "NoDesk", "the words were not shown, and the desk was tried");

    let said = log.read();
    assert_eq!(said.matches("no recovery words were made").count(), 1, "{said}");
    assert!(!said.contains(PASSPHRASE));
}

/// **A daemon started again on a device that holds somebody asks for their passphrase, by the
/// name they gave.** The right one lets them in, and the offer of words is not made again.
#[tokio::test]
async fn a_daemon_started_again_asks_the_person_it_holds_for_their_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(kotton_secret::MemorySecrets::new());
    let (daemon, mut window) = Window::on_with(dir.path(), Arc::clone(&secrets)).await;
    let offer = window.welcomed().await;
    window.answer(offer, PromptAnswer::Later).await;
    assert_eq!(window.asked().await.1, "NoDesk");
    drop((daemon, window));

    let (_daemon, mut window) = Window::on_with(dir.path(), secrets).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, serde_json::json!({ "Unlock": { "name": "Ana", "refused": null } }));
    window.answer(id, PromptAnswer::Typed(SecretText::new(PASSPHRASE))).await;
    assert_eq!(window.asked().await.1, "NoDesk");
}

/// Let Ana in at a window with no desk beside the daemon, and return her id.
async fn ana_in(daemon: &DeviceDaemon, window: &mut Window) -> String {
    let offer = window.welcomed().await;
    window.answer(offer, PromptAnswer::Later).await;
    assert_eq!(window.asked().await.1, "NoDesk");
    daemon.users().ids().remove(0)
}

/// **An identity made at the window starts with two folders in the drive its device made for it, and
/// one that is deleted stays deleted** when a daemon started again on the device lets the person in.
#[tokio::test]
async fn an_identity_made_at_the_window_has_two_folders_once() {
    fn own_drive(store: &kotton_store::runtime::user::UserStore) -> kotton_store::runtime::user::files::PersonTree<'_> {
        let own = store.own_drives().expect("they are open");
        assert_eq!(own.len(), 1, "one drive of this device's own");
        store.own_drive(&own[0].id).expect("it is open")
    }
    async fn at_the_root(daemon: &DeviceDaemon, ana: &str) -> Vec<(String, bool)> {
        let store = daemon.users().get(ana).expect("she is resident");
        assert!(store.list_children("/").await.unwrap().is_empty(), "something is in `data`");
        let mut listed: Vec<_> =
            own_drive(&store).list_children("/").await.unwrap().into_iter().map(|child| (child.name, child.is_dir)).collect();
        listed.sort();
        listed
    }
    let folder = |name: &str| (name.to_owned(), true);
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(kotton_secret::MemorySecrets::new());
    let (daemon, mut window) = Window::on_with(dir.path(), Arc::clone(&secrets)).await;
    let ana = ana_in(&daemon, &mut window).await;
    assert_eq!(at_the_root(&daemon, &ana).await, [folder("Documents"), folder("Photos")]);
    own_drive(&daemon.users().get(&ana).unwrap()).delete_dir("Documents").await.expect("she deletes it");
    drop((daemon, window));

    let (daemon, mut window) = Window::on_with(dir.path(), secrets).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, unlock_ana(serde_json::Value::Null));
    window.answer(id, PromptAnswer::Typed(SecretText::new(PASSPHRASE))).await;
    assert_eq!(window.asked().await.1, "NoDesk");
    assert_eq!(at_the_root(&daemon, &ana).await, [folder("Photos")]);
}

fn unlock_ana(refused: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "Unlock": { "name": "Ana", "refused": refused } })
}

/// **A person who is locked, or whose session ends, is asked for their passphrase again**, by
/// the window that let them in, and nothing the desk could ask is answered until they give it.
/// A person locked and unlocked elsewhere before the window looks has been locked all the same.
#[tokio::test]
async fn a_person_who_is_in_no_longer_is_asked_for_their_passphrase_again() {
    use kotton_app::daemon::apps::OccupantHost as _;
    let dir = tempfile::tempdir().unwrap();
    let (daemon, mut window) = Window::on(dir.path()).await;
    let ana = ana_in(&daemon, &mut window).await;
    assert!(daemon.occupant_host().person_is_in(&ana));

    assert!(daemon.lock_custody(&ana).await);
    assert!(!daemon.occupant_host().person_is_in(&ana), "a locked person's desk is answered");
    front_door::unlock(&daemon.agent_context(), &ana, PASSPHRASE).await.expect("another door unlocks her");
    let (id, asked) = window.asked().await;
    assert_eq!(asked, unlock_ana(serde_json::Value::Null));
    window.answer(id, PromptAnswer::Typed(SecretText::new(PASSPHRASE))).await;
    assert_eq!(window.asked().await.1, "NoDesk", "she is in again");

    daemon.agent_context().sessions.write().unwrap().clear();
    assert!(!daemon.occupant_host().person_is_in(&ana), "a desk is answered with no session");
    assert_eq!(window.asked().await.1, unlock_ana(serde_json::Value::Null));
}

/// **A person locked while a question of theirs is up is asked to unlock in its place**, and
/// the question is asked again once they are in.
#[tokio::test]
async fn a_person_locked_at_the_offer_of_words_is_asked_to_unlock_in_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, mut window) = Window::on(dir.path()).await;
    window.welcomed().await;
    let ana = daemon.users().ids().remove(0);
    assert!(daemon.lock_custody(&ana).await);
    let (id, asked) = window.asked().await;
    assert_eq!(asked, unlock_ana(serde_json::Value::Null));
    window.answer(id, PromptAnswer::Typed(SecretText::new(PASSPHRASE))).await;
    assert_eq!(window.asked().await.1, "RecoveryOffer", "the offer has not been answered");
}

/// **A person who is being taken off the device is asked for nothing.** Her removal is held for
/// longer than the front door's look, once she is let go and, in its own run, once everything of
/// hers is deleted: the door waits on her lock and asks nothing. Released, nobody is welcomed.
#[tokio::test]
async fn a_person_who_is_being_taken_off_the_device_is_asked_for_nothing() {
    use super::custody_window::holds;
    use super::store_lock_tests::{a_session_for, removal, spawn_send};
    for point in [holds::REMOVAL_LET_GO, holds::REMOVAL_LISTED_STILL] {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, mut window) = Window::on(dir.path()).await;
        let ana = ana_in(&daemon, &mut window).await;
        let ctx = daemon.agent_context();
        let waits = ctx.gates.holds.waits_on(&ana);
        let hold = ctx.gates.holds.hold(point, &ana);
        let removing = spawn_send(&ctx, &a_session_for(&ctx, &ana), removal(&ana));
        hold.reached().await;
        assert!(front_door::who_is_here(&ctx).unwrap().is_some(), "{point}: the premise, the list names her still");

        // One reading of the pipe across the hold, so no frame is read in part.
        let mut asked = std::pin::pin!(window.asked());
        let early = tokio::time::timeout(super::streamed::LIVENESS_TICK * 3, &mut asked).await;
        assert!(early.is_err(), "{point}: something was asked: {}", early.unwrap().1);
        assert_eq!(ctx.gates.holds.waits_on(&ana), waits + 1, "{point}: the front door waits on her lock");

        hold.release();
        let removed = removing.await.unwrap();
        assert!(matches!(removed, kotton_wire::ipc::UserResponse::UserLoggedOut), "{point}: {removed:?}");
        assert_eq!(asked.await.1, serde_json::json!({ "Welcome": { "refused": null } }), "{point}");
        assert!(!ctx.gates.has_lock_for(&ana), "{point}: an entry is left for a name the device does not hold");
    }
}

/// **A window that could not raise a question is asked it again while it stays attached.** The
/// log says the compositor could not, and not that it went.
#[tokio::test]
async fn a_window_that_could_not_ask_is_asked_again_while_it_is_attached() {
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();
    let _logging = log.subscribe();
    let (_daemon, mut window) = Window::on(dir.path()).await;
    window.cannot_raise = 1;
    assert!(window.asked().await.1.get("Welcome").is_some());
    assert_eq!(window.cannot_raise, 0, "the first was refused");
    let said = log.read();
    assert!(said.contains("no layer to raise it on"), "{said}");
    assert!(!said.contains("the window went"), "{said}");
}

/// **A device whose list of people cannot be read asks nothing until it can**, and then asks
/// the same window. The log names the list.
#[tokio::test]
async fn a_list_of_people_that_cannot_be_read_is_read_again_for_the_same_window() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("device").join("users.json");
    std::fs::create_dir_all(list.parent().unwrap()).unwrap();
    std::fs::write(&list, "not a list").unwrap();
    let log = Log::default();
    let _logging = log.subscribe();
    let (_daemon, mut window) = Window::on(dir.path()).await;
    let unread = "who is on this device cannot be read";
    while !log.read().contains(unread) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    std::fs::remove_file(&list).unwrap();
    assert!(window.asked().await.1.get("Welcome").is_some());
    assert!(!log.read().contains("the window went"), "{}", log.read());
}

/// **Of several people the window asks for the first who was made, and for one this daemon has
/// loaded before any it has not.**
#[tokio::test]
async fn of_several_people_the_window_asks_for_one_who_is_loaded_and_then_for_the_first_made() {
    let made = |base: &std::path::Path, id: &str, name: &str| {
        device_users::register(base, id, &format!("did:key:{id}"), Some(name)).unwrap();
        // The list keeps when each was made, and the next is made later.
        std::thread::sleep(Duration::from_millis(5));
    };
    let dir = tempfile::tempdir().unwrap();
    made(dir.path(), "zoe", "Zoe");
    made(dir.path(), "bo", "Bo");
    let (_daemon, mut window) = Window::on(dir.path()).await;
    assert_eq!(window.asked().await.1["Unlock"]["name"], "Zoe", "neither is loaded, and she was made first");

    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(kotton_secret::MemorySecrets::new());
    made(dir.path(), "zoe", "Zoe");
    use kotton_device::users::DeviceUsers as _;
    let runtime = kotton_device::DeviceRuntime::new_with_secrets(
        dir.path().to_owned(),
        kotton_device::config::RuntimeConfig::default(),
        secrets.clone(),
    )
    .await
    .unwrap();
    runtime.create_user("bo", PASSPHRASE).await.unwrap();
    drop(runtime);
    made(dir.path(), "bo", "Bo");
    let (daemon, mut window) = Window::on_with(dir.path(), secrets).await;
    assert_eq!(daemon.users().ids(), ["bo"]);
    assert_eq!(window.asked().await.1["Unlock"]["name"], "Bo", "he is loaded, and she is not");
}

/// **An identity the daemon could not make is said to have failed, and is made at the next
/// answer.** What is in its way is a file where the people's directories go.
#[tokio::test]
async fn an_identity_that_could_not_be_made_is_said_to_have_failed() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, mut window) = Window::on(dir.path()).await;
    let people = dir.path().join("users");
    let _ = std::fs::remove_dir_all(&people);
    std::fs::write(&people, "").unwrap();
    let ana = || PromptAnswer::NewIdentity { name: "Ana".into(), passphrase: SecretText::new(PASSPHRASE) };
    let (id, _) = window.asked().await;
    window.answer(id, ana()).await;
    let (id, asked) = window.asked().await;
    assert_eq!(asked, serde_json::json!({ "Welcome": { "refused": "Failed" } }));
    std::fs::remove_file(&people).unwrap();
    window.answer(id, ana()).await;
    assert_eq!(window.asked().await.1, "RecoveryOffer");
}

/// **A person who has tried too often is told how long to wait, and one with nothing to check
/// a passphrase against is told it failed.**
#[tokio::test]
async fn an_unlock_that_must_wait_and_one_that_failed_are_each_said() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, mut window) = Window::on(dir.path()).await;
    let ana = ana_in(&daemon, &mut window).await;
    assert!(daemon.lock_custody(&ana).await);
    let mut refused = serde_json::Value::Null;
    for _ in 0..=kotton_common::crypto::pin::MAX_ATTEMPTS {
        let (id, asked) = window.asked().await;
        refused = asked["Unlock"]["refused"].clone();
        if refused.get("Wait").is_some() {
            std::fs::remove_file(dir.path().join("device").join("users").join(&ana).join("auth.json")).unwrap();
        }
        window.answer(id, PromptAnswer::Typed(SecretText::new("not her passphrase"))).await;
    }
    assert!(refused["Wait"]["seconds"].as_u64().is_some_and(|s| s > 0), "{refused}");
    assert_eq!(window.asked().await.1, unlock_ana("Failed".into()));
}
