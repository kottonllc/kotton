// SPDX-License-Identifier: AGPL-3.0-or-later
//! Surfaces, asked of the daemon.
//!
//! The daemon names every surface and counts what each instance holds, so the runner
//! mints no handle. These calls wait for their answer; a commit and a raise are effects
//! on a surface the app already holds, and ride back with the op's result instead.

use std::sync::Arc;

use kotton_wire::runner::{RunnerHostCall, RunnerHostReply, RunnerSurfaceVerb};
use kotton_wire::{PanelEdge, SurfaceHandle, SurfaceRole, WindowView};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::host_channel::{unrelated_reply, RunnerChannel};

/// The daemon's side of `surface` and `layer-surface`. The daemon holds each handle to
/// the surfaces this instance has.
#[async_trait::async_trait]
pub trait SurfacePort: Send + Sync {
    /// One more surface. `edge` is the screen edge a panel hangs from, and `None` for
    /// every other role.
    async fn create(
        &self,
        role: SurfaceRole,
        edge: Option<PanelEdge>,
        width: u32,
        height: u32,
    ) -> Result<SurfaceHandle, String>;
    /// Give a surface back, so it is no longer drawn or counted.
    async fn close(&self, surface: SurfaceHandle) -> Result<(), String>;
    /// Ask for a size. `Ok` says the ask arrived, not that anything moved.
    async fn resize(&self, surface: SurfaceHandle, width: u32, height: u32) -> Result<(), String>;
    /// Say what a surface is about.
    async fn set_title(&self, surface: SurfaceHandle, title: String) -> Result<(), String>;
    /// Every open window, by numbers minted for this instance.
    async fn windows(&self) -> Result<Vec<WindowView>, String>;
    /// Ask that a window this instance was shown be brought back.
    async fn raise_window(&self, window: u64) -> Result<(), String>;
}

/// The surface calls over the runner's wire: `RunnerHostCall::Surface`.
pub struct StdioSurfacePort<R, W> {
    channel: Arc<RunnerChannel<R, W>>,
}

impl<R, W> StdioSurfacePort<R, W> {
    pub fn new(channel: Arc<RunnerChannel<R, W>>) -> Self {
        Self { channel }
    }
}

impl<R, W> StdioSurfacePort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn ask(&self, verb: RunnerSurfaceVerb) -> Result<RunnerHostReply, String> {
        match self
            .channel
            .round_trip(RunnerHostCall::Surface { verb })
            .await?
        {
            RunnerHostReply::SurfaceFailed { message } => Err(message),
            reply => Ok(reply),
        }
    }
}

#[async_trait::async_trait]
impl<R, W> SurfacePort for StdioSurfacePort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn create(
        &self,
        role: SurfaceRole,
        edge: Option<PanelEdge>,
        width: u32,
        height: u32,
    ) -> Result<SurfaceHandle, String> {
        match self
            .ask(RunnerSurfaceVerb::Create {
                role,
                edge,
                width,
                height,
            })
            .await?
        {
            RunnerHostReply::SurfaceCreated { handle } => Ok(handle),
            other => Err(unrelated_reply("surface.create", &other)),
        }
    }

    async fn close(&self, surface: SurfaceHandle) -> Result<(), String> {
        match self.ask(RunnerSurfaceVerb::Close { surface }).await? {
            RunnerHostReply::SurfaceReleased => Ok(()),
            other => Err(unrelated_reply("surface.close", &other)),
        }
    }

    async fn resize(&self, surface: SurfaceHandle, width: u32, height: u32) -> Result<(), String> {
        match self
            .ask(RunnerSurfaceVerb::Resize {
                surface,
                width,
                height,
            })
            .await?
        {
            RunnerHostReply::SurfaceResized => Ok(()),
            other => Err(unrelated_reply("surface.request-size", &other)),
        }
    }

    async fn set_title(&self, surface: SurfaceHandle, title: String) -> Result<(), String> {
        match self
            .ask(RunnerSurfaceVerb::SetTitle { surface, title })
            .await?
        {
            RunnerHostReply::SurfaceTitled => Ok(()),
            other => Err(unrelated_reply("surface.set-title", &other)),
        }
    }

    async fn windows(&self) -> Result<Vec<WindowView>, String> {
        match self.ask(RunnerSurfaceVerb::ListWindows).await? {
            RunnerHostReply::SurfaceWindows { windows } => Ok(windows),
            other => Err(unrelated_reply("layer-surface.list-windows", &other)),
        }
    }

    async fn raise_window(&self, window: u64) -> Result<(), String> {
        match self.ask(RunnerSurfaceVerb::RaiseWindow { window }).await? {
            RunnerHostReply::SurfaceRaised => Ok(()),
            other => Err(unrelated_reply("layer-surface.raise-window", &other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_channel::test_daemon::{answering, names_only, person, PERSON};

    /// A reply this port did not ask for is named, and nothing it holds is said. A
    /// surface handle is among what is not said: an app holds a surface as a resource
    /// and never reads its value.
    #[tokio::test]
    async fn a_reply_of_another_kind_is_named_and_not_shown() {
        let held = SurfaceHandle::mint();
        let err = StdioSurfacePort::new(answering(person()))
            .close(held)
            .await
            .unwrap_err();
        names_only(&err, "surface.close", "AuthIdentityRead", &[PERSON]);

        let minted = SurfaceHandle::mint();
        let value = serde_json::to_string(&minted).unwrap();
        let port = StdioSurfacePort::new(answering(RunnerHostReply::SurfaceCreated {
            handle: minted,
        }));
        let err = port.set_title(held, "Notes".into()).await.unwrap_err();
        names_only(
            &err,
            "surface.set-title",
            "SurfaceCreated",
            &[value.trim_matches('"'), &minted.to_string()],
        );
    }
}
