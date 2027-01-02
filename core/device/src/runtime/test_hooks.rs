// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pauses a test sets on a runtime it holds, to put two devices' verbs in an
//! order it chooses (kotton #143). Under the `test-support` feature only,
//! which the integration suite turns on and no daemon's build does: without
//! it there is no field, no type and no call for them. Nothing reaches them over any wire;
//! only in-process code holding the [`DeviceRuntime`](super::DeviceRuntime)
//! does, which is a test's.

use tokio::sync::oneshot;

/// A pause a verb takes, once, when a test has set it.
struct Pause {
    reached: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

/// The pauses a test has set on this runtime.
#[derive(Default)]
pub struct TestHooks {
    move_listed: std::sync::Mutex<Option<Pause>>,
    revoke_told: std::sync::Mutex<Option<Pause>>,
}

impl TestHooks {
    /// Pause this device's next `drive move` once it has listed every vault
    /// and before it holds anything. The first receiver fires when the move
    /// is there; sending on the second lets it go on.
    pub fn pause_next_move_after_listing(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        pause_at(&self.move_listed)
    }

    /// Pause this device's next revoke of a host or a device where its drives are told and its row
    /// stands here still, as [`Self::pause_next_move_after_listing`] does a move.
    pub fn pause_next_revoke(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        pause_at(&self.revoke_told)
    }

    /// Where a move pauses, when a test set it to.
    pub(crate) async fn move_listed(&self) {
        waits_at(&self.move_listed).await;
    }

    /// Where a revoke pauses, when a test set it to.
    pub(crate) async fn revoke_told(&self) {
        waits_at(&self.revoke_told).await;
    }
}

fn pause_at(place: &std::sync::Mutex<Option<Pause>>) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (reached, at) = oneshot::channel();
    let (go, release) = oneshot::channel();
    *place.lock().unwrap() = Some(Pause { reached, release });
    (at, go)
}

async fn waits_at(place: &std::sync::Mutex<Option<Pause>>) {
    let pause = place.lock().unwrap().take();
    if let Some(Pause { reached, release }) = pause {
        let _ = reached.send(());
        let _ = release.await;
    }
}
