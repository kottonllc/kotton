// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who this device belongs to, by name, asked of the daemon.
//!
//! The wire's `RunnerHostCall::Auth` has verbs that make an identity, unlock one and
//! suggest a credential. No world of the contract has a function for any of them, so this
//! port has none and the runner raises only the two below: what a person types to unlock
//! does not pass through this process.

use std::sync::Arc;

use kotton_wire::runner::{
    RunnerAuthError, RunnerAuthVerb, RunnerHostCall, RunnerHostReply, RunnerIdentity,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::host_channel::{unrelated_reply, RunnerChannel};
use crate::sandbox::IdentityError;

/// The desk's readout of the identity this device holds, and what it is called.
#[async_trait::async_trait]
pub trait IdentityPort: Send + Sync {
    /// Which identity this device holds.
    async fn read_identity(&self) -> Result<RunnerIdentity, IdentityError>;
    /// Change what this device calls the person. Empty clears it.
    async fn set_display_name(&self, name: String) -> Result<(), IdentityError>;
}

/// The two verbs over the runner's wire: `RunnerHostCall::Auth`.
pub struct StdioIdentityPort<R, W> {
    channel: Arc<RunnerChannel<R, W>>,
}

impl<R, W> StdioIdentityPort<R, W> {
    pub fn new(channel: Arc<RunnerChannel<R, W>>) -> Self {
        Self { channel }
    }
}

impl<R, W> StdioIdentityPort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn ask(&self, verb: RunnerAuthVerb) -> Result<RunnerHostReply, IdentityError> {
        let asked = self.channel.round_trip(RunnerHostCall::Auth { verb }).await;
        match asked.map_err(IdentityError::DaemonError)? {
            RunnerHostReply::AuthFailed { error } => Err(from_wire(error)),
            reply => Ok(reply),
        }
    }
}

#[async_trait::async_trait]
impl<R, W> IdentityPort for StdioIdentityPort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn read_identity(&self) -> Result<RunnerIdentity, IdentityError> {
        match self.ask(RunnerAuthVerb::ReadIdentity).await? {
            RunnerHostReply::AuthIdentityRead { identity } => Ok(identity),
            other => Err(IdentityError::DaemonError(unrelated_reply(
                "identity.read-identity",
                &other,
            ))),
        }
    }

    async fn set_display_name(&self, name: String) -> Result<(), IdentityError> {
        match self.ask(RunnerAuthVerb::SetDisplayName { name }).await? {
            RunnerHostReply::AuthDisplayNameSet => Ok(()),
            other => Err(IdentityError::DaemonError(unrelated_reply(
                "identity.set-display-name",
                &other,
            ))),
        }
    }
}

/// The daemon's failure in the contract's words. The contract has two cases, and the
/// wire's failures of an unlock answer neither of these calls.
fn from_wire(error: RunnerAuthError) -> IdentityError {
    let words = match error {
        RunnerAuthError::SeveralIdentities => return IdentityError::SeveralIdentities,
        RunnerAuthError::Daemon { message } => message,
        RunnerAuthError::NoIdentity => "This device holds no identity.".to_string(),
        RunnerAuthError::WrongPassphrase
        | RunnerAuthError::WrongPin
        | RunnerAuthError::WeakCredential { .. } => {
            "the daemon answered with the failure of an unlock, which this call is not".to_string()
        }
    };
    IdentityError::DaemonError(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_channel::test_daemon::{
        answering, line, names_only, created, session, writing, CREATED, TOKEN,
    };
    use kotton_wire::runner::RunnerOp;

    fn words(error: IdentityError) -> String {
        match error {
            IdentityError::DaemonError(words) => words,
            IdentityError::SeveralIdentities => panic!("answered as several identities"),
        }
    }

    /// A rename is one `SetDisplayName`, acknowledged with nothing in it.
    #[tokio::test]
    async fn a_rename_is_asked_once_and_acknowledged() {
        let (channel, asked) = writing(line(RunnerOp::HostReply {
            reply: RunnerHostReply::AuthDisplayNameSet,
        }));
        StdioIdentityPort::new(channel)
            .set_display_name("Ada".into())
            .await
            .unwrap();
        let verb = RunnerAuthVerb::SetDisplayName { name: "Ada".into() };
        assert_eq!(*asked.lock().unwrap(), vec![RunnerHostCall::Auth { verb }]);
    }

    #[tokio::test]
    async fn the_two_failures_the_contract_has_arrive_as_themselves() {
        let failed =
            |error| StdioIdentityPort::new(answering(RunnerHostReply::AuthFailed { error }));
        let several = failed(RunnerAuthError::SeveralIdentities)
            .read_identity()
            .await;
        assert!(matches!(several, Err(IdentityError::SeveralIdentities)));
        let none = failed(RunnerAuthError::NoIdentity)
            .read_identity()
            .await
            .unwrap_err();
        assert_eq!(words(none), "This device holds no identity.");
        let locked = failed(RunnerAuthError::Daemon {
            message: "locked".into(),
        });
        assert_eq!(
            words(locked.set_display_name("Ada".into()).await.unwrap_err()),
            "locked"
        );
    }

    /// A reply this port did not ask for is named, and nothing it holds is said.
    #[tokio::test]
    async fn a_reply_of_another_kind_is_named_and_not_shown() {
        let err = StdioIdentityPort::new(answering(session()))
            .set_display_name("Ada".into())
            .await;
        names_only(
            &words(err.unwrap_err()),
            "identity.set-display-name",
            "AuthSession",
            &[TOKEN],
        );
        let err = StdioIdentityPort::new(answering(created()))
            .read_identity()
            .await;
        names_only(
            &words(err.unwrap_err()),
            "identity.read-identity",
            "AuthIdentity",
            &[CREATED],
        );
    }
}
