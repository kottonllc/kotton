// SPDX-License-Identifier: AGPL-3.0-or-later
//! Kotton's window, played by a test: the far end of the pair the daemon spawns `kuid` on.
//!
//! It reads each frame as a JSON value and never as `KuidRequest`: a second acceptor of that
//! type is what `channel-check` forbids. What it writes is typed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kotton_wire::kuid_ipc::MAX_KUID_FRAME_LEN;
use kotton_wire::{CompositorEvent, FromCompositor, KuidResponse, PromptAnswer, SurfaceHandle};
use tokio::io::{AsyncReadExt as _, DuplexStream};

/// How long the daemon has to say the next thing a test waits for.
const WITHIN: Duration = Duration::from_secs(60);

/// A window attached to a daemon. Dropped, it goes as a `kuid` that ended does.
pub struct Window {
    write: Arc<tokio::sync::Mutex<DuplexStream>>,
    seen: tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
    every_frame: Arc<Mutex<Vec<String>>>,
    reading: tokio::task::JoinHandle<()>,
}

impl Window {
    /// Open a window on `daemon`. Every request is answered `SurfaceOk`.
    pub async fn open(daemon: &kuserd::DeviceDaemon) -> Self {
        Self::open_not_knowing(daemon, None).await
    }

    /// [`Self::open`], for a window that cannot read a request of kind `unknown`, or
    /// a question of that kind, and says so.
    pub async fn open_not_knowing(daemon: &kuserd::DeviceDaemon, unknown: Option<&'static str>) -> Self {
        let (mut from_daemon, daemon_write) = tokio::io::duplex(1 << 20);
        let (daemon_read, to_daemon) = tokio::io::duplex(1 << 20);
        let write = Arc::new(tokio::sync::Mutex::new(to_daemon));
        let every_frame = Arc::new(Mutex::new(Vec::new()));
        let (seen_tx, seen) = tokio::sync::mpsc::unbounded_channel();
        let reading = tokio::spawn({
            let (write, every_frame) = (Arc::clone(&write), Arc::clone(&every_frame));
            async move {
                let mut len = [0u8; 4];
                while from_daemon.read_exact(&mut len).await.is_ok() {
                    let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                    if from_daemon.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    // Before the answer, so that what the daemon does after it finds this kept.
                    every_frame.lock().unwrap().push(String::from_utf8_lossy(&body).into_owned());
                    let frame: serde_json::Value = serde_json::from_slice(&body).expect("a frame is JSON");
                    let reply = match unknown.filter(|unknown| frame.get(unknown).is_some() || frame["PromptRaise"]["prompt"] == *unknown) {
                        Some(_) => KuidResponse::Error { message: "unknown variant".into() },
                        None => KuidResponse::SurfaceOk,
                    };
                    if send(&mut *write.lock().await, &FromCompositor::Response(reply)).await.is_err() {
                        return;
                    }
                    let _ = seen_tx.send(frame);
                }
            }
        });
        daemon.desk().attach(daemon_write, daemon_read).await;
        Self { write, seen, every_frame, reading }
    }

    /// The next request of kind `name`, passing over every other.
    pub async fn next(&mut self, name: &str) -> serde_json::Value {
        self.next_within(name, WITHIN).await.unwrap_or_else(|| {
            panic!("the daemon sent no {name}; it sent {:?}", self.every_frame.lock().unwrap())
        })
    }

    /// [`Self::next`], or `None` once `within` has passed without one.
    pub async fn next_within(&mut self, name: &str, within: Duration) -> Option<serde_json::Value> {
        tokio::time::timeout(within, async {
            loop {
                let mut frame = self.seen.recv().await?;
                if let Some(body) = frame.get_mut(name) {
                    return Some(body.take());
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// The next question the daemon asks, and the id to answer it by.
    pub async fn asked(&mut self) -> (u64, serde_json::Value) {
        let mut raised = self.next("PromptRaise").await;
        (raised["id"].as_u64().expect("a prompt has an id"), raised["prompt"].take())
    }

    /// Whether the daemon asks nothing for `within`.
    pub async fn asks_nothing(&mut self, within: Duration) -> bool {
        self.next_within("PromptRaise", within).await.is_none()
    }

    pub async fn answer(&self, id: u64, answer: PromptAnswer) {
        self.say(CompositorEvent::PromptAnswered { id, answer: Some(answer) }).await;
    }

    /// Say something no request asked for.
    pub async fn say(&self, event: CompositorEvent) {
        send(&mut *self.write.lock().await, &FromCompositor::Event(event)).await.expect("the daemon reads");
    }

    /// The desk's first surface, once the daemon has opened it.
    pub async fn the_desk(&mut self) -> SurfaceHandle {
        let opened = self.next("SurfaceOpen").await;
        assert_eq!(opened["role"], serde_json::to_value(kotton_wire::SurfaceRole::Background).unwrap(), "{opened}");
        serde_json::from_value(opened["handle"].clone()).expect("a handle")
    }

    /// Every frame the daemon has sent, as it was written.
    pub fn every_frame(&self) -> Vec<String> {
        self.every_frame.lock().unwrap().clone()
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.reading.abort();
    }
}

async fn send(to: &mut DuplexStream, frame: &FromCompositor) -> std::io::Result<()> {
    kotton_ipc::write_frame_within(to, frame, MAX_KUID_FRAME_LEN).await
}

/// The desk's manifest and a placeholder for its program, put at `dir`. The mock runner
/// loads no component, so what runs is the mock, launched as the desk.
pub fn put_a_desk_at(dir: &std::path::Path) {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shell-manifest/manifest.toml");
    std::fs::create_dir_all(dir).expect("the desk's directory");
    std::fs::copy(manifest, dir.join("manifest.toml")).expect("the desk's manifest");
    std::fs::write(dir.join("app.wasm"), b"not a component").expect("the desk's program");
}
