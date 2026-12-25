// SPDX-License-Identifier: AGPL-3.0-or-later
//! The person's own files, asked of the daemon.
//!
//! Their files rest sealed in the store, under keys the daemon holds, so the runner can
//! neither open a file nor seal one, and it is given no path to where they rest.

use std::sync::Arc;

use kotton_wire::runner::{
    RunnerDirEntry, RunnerFileVerb, RunnerHostCall, RunnerHostReply, RunnerPathKind,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::host_channel::{unrelated_reply, RunnerChannel};

/// The person's own tree.
///
/// Every `path` is absolute in that tree (`/notes/a.md`). The sandbox made it, from an
/// app's name and the handle the app holds; it names a file and is not the authority for
/// it. The daemon holds the path to its own record of the grant before it asks the store.
#[async_trait::async_trait]
pub trait FilePort: Send + Sync {
    /// A file's whole contents.
    async fn read(&self, path: String) -> Result<Vec<u8>, String>;
    /// Create or overwrite a file.
    async fn write(&self, path: String, data: Vec<u8>) -> Result<(), String>;
    /// Delete a file. `Err("not found")` when there was none.
    async fn delete(&self, path: String) -> Result<(), String>;
    /// Make an empty folder. `Err("already exists")` when anything is there.
    async fn create_dir(&self, path: String) -> Result<(), String>;
    /// A directory's immediate children.
    async fn list(&self, path: String) -> Result<Vec<RunnerDirEntry>, String>;
    /// Whether `path` names a file, a directory, or nothing.
    async fn kind(&self, path: String) -> Result<Option<RunnerPathKind>, String>;
}

/// The files calls over the runner's wire: `RunnerHostCall::Files`.
pub struct StdioFilePort<R, W> {
    channel: Arc<RunnerChannel<R, W>>,
}

impl<R, W> StdioFilePort<R, W> {
    pub fn new(channel: Arc<RunnerChannel<R, W>>) -> Self {
        Self { channel }
    }
}

impl<R, W> StdioFilePort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn ask(&self, verb: RunnerFileVerb) -> Result<RunnerHostReply, String> {
        match self
            .channel
            .round_trip(RunnerHostCall::Files { verb })
            .await?
        {
            RunnerHostReply::FileFailed { message } => Err(message),
            reply => Ok(reply),
        }
    }

    async fn done(&self, call: &str, verb: RunnerFileVerb) -> Result<(), String> {
        match self.ask(verb).await? {
            RunnerHostReply::FileDone => Ok(()),
            other => Err(unrelated_reply(call, &other)),
        }
    }
}

#[async_trait::async_trait]
impl<R, W> FilePort for StdioFilePort<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn read(&self, path: String) -> Result<Vec<u8>, String> {
        match self.ask(RunnerFileVerb::Read { path }).await? {
            RunnerHostReply::FileContent { data } => Ok(data),
            other => Err(unrelated_reply("files.read", &other)),
        }
    }

    async fn write(&self, path: String, data: Vec<u8>) -> Result<(), String> {
        self.done("files.write", RunnerFileVerb::Write { path, data })
            .await
    }

    async fn delete(&self, path: String) -> Result<(), String> {
        self.done("files.delete-file", RunnerFileVerb::Delete { path })
            .await
    }

    async fn create_dir(&self, path: String) -> Result<(), String> {
        self.done("files.create-dir", RunnerFileVerb::CreateDir { path })
            .await
    }

    async fn list(&self, path: String) -> Result<Vec<RunnerDirEntry>, String> {
        match self.ask(RunnerFileVerb::List { path }).await? {
            RunnerHostReply::FileEntries { entries } => Ok(entries),
            other => Err(unrelated_reply("files.list-entries", &other)),
        }
    }

    async fn kind(&self, path: String) -> Result<Option<RunnerPathKind>, String> {
        match self.ask(RunnerFileVerb::Kind { path }).await? {
            RunnerHostReply::FileKind { kind } => Ok(kind),
            other => Err(unrelated_reply("files.kind", &other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_channel::test_daemon::{answering, names_only, opened, session, OPENED, TOKEN};

    /// A reply this port did not ask for is named, and nothing it holds is said.
    #[tokio::test]
    async fn a_reply_of_another_kind_is_named_and_not_shown() {
        let err = StdioFilePort::new(answering(opened()))
            .read("/notes/today.md".into())
            .await
            .unwrap_err();
        names_only(&err, "files.read", "MessageOpened", &[OPENED]);
        let err = StdioFilePort::new(answering(session()))
            .kind("/notes".into())
            .await
            .unwrap_err();
        names_only(&err, "files.kind", "AuthSession", &[TOKEN]);
    }
}
