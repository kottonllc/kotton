// SPDX-License-Identifier: AGPL-3.0-or-later
//! The devices and browsers paired to the person's account, asked of the daemon, which
//! keeps the list.

use std::sync::Arc;

use kotton_wire::runner::{
    RunnerAdmittedBrowser, RunnerDeviceVerb, RunnerHostCall, RunnerHostReply, RunnerPairedDevice,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::host_channel::{unrelated_reply, RunnerChannel};

/// The desk's readout of who may act as the person. It reads, and has no verb that
/// admits or removes: a person is asked for those on the compositor's prompt layer.
#[async_trait::async_trait]
pub trait DevicePort: Send + Sync {
    /// Every device paired to this account.
    async fn list_devices(&self) -> Result<Vec<RunnerPairedDevice>, String>;
    /// Every browser admitted for this person.
    async fn list_browsers(&self) -> Result<Vec<RunnerAdmittedBrowser>, String>;
}

/// The two readouts over the runner's wire: `RunnerHostCall::Devices`.
pub struct StdioDevicePort<R, W> {
    channel: Arc<RunnerChannel<R, W>>,
}

impl<R, W> StdioDevicePort<R, W> {
    pub fn new(channel: Arc<RunnerChannel<R, W>>) -> Self {
        Self { channel }
    }
}

#[async_trait::async_trait]
impl<R, W> DevicePort for StdioDevicePort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn list_devices(&self) -> Result<Vec<RunnerPairedDevice>, String> {
        let verb = RunnerDeviceVerb::ListDevices;
        match self
            .channel
            .round_trip(RunnerHostCall::Devices { verb })
            .await?
        {
            RunnerHostReply::Devices { devices } => Ok(devices),
            RunnerHostReply::DeviceFailed { message } => Err(message),
            other => Err(unrelated_reply("devices.list-devices", &other)),
        }
    }

    async fn list_browsers(&self) -> Result<Vec<RunnerAdmittedBrowser>, String> {
        let verb = RunnerDeviceVerb::ListBrowsers;
        match self
            .channel
            .round_trip(RunnerHostCall::Devices { verb })
            .await?
        {
            RunnerHostReply::Browsers { browsers } => Ok(browsers),
            RunnerHostReply::DeviceFailed { message } => Err(message),
            other => Err(unrelated_reply("devices.list-browsers", &other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_channel::test_daemon::{answering, names_only, person, surface_failed, PERSON, SAID};

    /// A reply this port did not ask for is named, and nothing it holds is said.
    #[tokio::test]
    async fn a_reply_of_another_kind_is_named_and_not_shown() {
        let err = StdioDevicePort::new(answering(person()))
            .list_devices()
            .await
            .unwrap_err();
        names_only(&err, "devices.list-devices", "AuthIdentityRead", &[PERSON]);
        let err = StdioDevicePort::new(answering(surface_failed()))
            .list_browsers()
            .await
            .unwrap_err();
        names_only(&err, "devices.list-browsers", "SurfaceFailed", &[SAID]);
    }
}
