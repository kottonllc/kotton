// SPDX-License-Identifier: AGPL-3.0-or-later
//! The network this device is on, asked of the daemon, which keeps the relay, the vaults
//! and this device's name.

use std::sync::Arc;

use kotton_wire::runner::{
    RunnerHostCall, RunnerHostReply, RunnerNetworkVerb, RunnerOperatedRelay, RunnerRelay,
    RunnerThisDevice, RunnerVault,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::host_channel::{unrelated_reply, RunnerChannel};

/// The desk's readout of its network. Every verb reads, and there is none that joins,
/// leaves or runs a host.
#[async_trait::async_trait]
pub trait NetworkPort: Send + Sync {
    /// The relay this device is paired with, `None` when there is none.
    async fn paired_relay(&self) -> Result<Option<RunnerRelay>, String>;
    /// Every vault this device has enrolled.
    async fn enrolled_vaults(&self) -> Result<Vec<RunnerVault>, String>;
    /// This device's own name and local reachability.
    async fn this_device(&self) -> Result<RunnerThisDevice, String>;
    /// Every relay this person runs.
    async fn operated_relays(&self) -> Result<Vec<RunnerOperatedRelay>, String>;
}

/// The four readouts over the runner's wire: `RunnerHostCall::Network`.
pub struct StdioNetworkPort<R, W> {
    channel: Arc<RunnerChannel<R, W>>,
}

impl<R, W> StdioNetworkPort<R, W> {
    pub fn new(channel: Arc<RunnerChannel<R, W>>) -> Self {
        Self { channel }
    }
}

impl<R, W> StdioNetworkPort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn ask(&self, verb: RunnerNetworkVerb) -> Result<RunnerHostReply, String> {
        match self
            .channel
            .round_trip(RunnerHostCall::Network { verb })
            .await?
        {
            RunnerHostReply::NetworkFailed { message } => Err(message),
            reply => Ok(reply),
        }
    }
}

#[async_trait::async_trait]
impl<R, W> NetworkPort for StdioNetworkPort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn paired_relay(&self) -> Result<Option<RunnerRelay>, String> {
        match self.ask(RunnerNetworkVerb::PairedRelay).await? {
            RunnerHostReply::NetworkRelay { relay } => Ok(relay),
            other => Err(unrelated_reply("network.paired-relay", &other)),
        }
    }

    async fn enrolled_vaults(&self) -> Result<Vec<RunnerVault>, String> {
        match self.ask(RunnerNetworkVerb::EnrolledVaults).await? {
            RunnerHostReply::NetworkVaults { vaults } => Ok(vaults),
            other => Err(unrelated_reply("network.enrolled-vaults", &other)),
        }
    }

    async fn this_device(&self) -> Result<RunnerThisDevice, String> {
        match self.ask(RunnerNetworkVerb::ThisDevice).await? {
            RunnerHostReply::NetworkDevice { device } => Ok(device),
            other => Err(unrelated_reply("network.this-device", &other)),
        }
    }

    async fn operated_relays(&self) -> Result<Vec<RunnerOperatedRelay>, String> {
        match self.ask(RunnerNetworkVerb::OperatedRelays).await? {
            RunnerHostReply::NetworkOperatedRelays { relays } => Ok(relays),
            other => Err(unrelated_reply("network.operated-relays", &other)),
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
        let err = StdioNetworkPort::new(answering(person()))
            .paired_relay()
            .await
            .unwrap_err();
        names_only(&err, "network.paired-relay", "AuthIdentityRead", &[PERSON]);
        let err = StdioNetworkPort::new(answering(surface_failed()))
            .this_device()
            .await
            .unwrap_err();
        names_only(&err, "network.this-device", "SurfaceFailed", &[SAID]);
    }
}
