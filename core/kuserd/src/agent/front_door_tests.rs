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

use super::{DeviceDaemon, RelayChoice};

const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// Every line logged on this thread while it is the default subscriber, each with its fields.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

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
    fn read(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// Read this thread's log until the guard is dropped.
    ///
    /// Two subscribers are made and one is read. While one alone is alive in the process,
    /// `tracing` asks only the thread that first reaches a line whether anybody reads it and
    /// keeps that answer, so another case's thread, which has none, would silence it here.
    fn subscribe(&self) -> (tracing::subscriber::DefaultGuard, tracing::Dispatch) {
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
struct Window {
    read: DuplexStream,
    write: DuplexStream,
}

impl Window {
    /// A daemon over `base` with no desk beside it, its front door open to this window.
    async fn on(base: &std::path::Path) -> (Arc<DeviceDaemon>, Self) {
        Self::on_with(base, Arc::new(kotton_secret::MemorySecrets::new())).await
    }

    /// [`Self::on`], over `secrets` as the platform store.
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
        let (read, daemon_write) = tokio::io::duplex(1 << 16);
        let (daemon_read, write) = tokio::io::duplex(1 << 16);
        daemon.desk().attach(daemon_write, daemon_read).await;
        (daemon, Self { read, write })
    }

    /// The next question asked, read as JSON: the daemon's request type has one reader.
    async fn asked(&mut self) -> (u64, serde_json::Value) {
        let next = async {
            loop {
                let mut len = [0u8; 4];
                self.read.read_exact(&mut len).await.unwrap();
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                self.read.read_exact(&mut body).await.unwrap();
                self.write(&FromCompositor::Response(KuidResponse::SurfaceOk)).await;
                let mut frame: serde_json::Value = serde_json::from_slice(&body).unwrap();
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

    async fn answer(&mut self, id: u64, answer: PromptAnswer) {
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

/// **Words that could not be made are one line in the log, and the desk is started all the
/// same.** Her session ends while the offer stands, so none can be made for her; the daemon
/// goes on to the desk, which is not there here and is said to be missing.
#[tokio::test]
async fn words_that_cannot_be_made_are_one_line_and_the_desk_is_started_all_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let log = Log::default();
    let _logging = log.subscribe();
    let (daemon, mut window) = Window::on(dir.path()).await;

    let offer = window.welcomed().await;
    daemon.agent_context().sessions.write().unwrap().clear();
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
