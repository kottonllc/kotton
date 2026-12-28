// SPDX-License-Identifier: AGPL-3.0-or-later
//! The person's own files, asked of the daemon.
//!
//! Their files rest sealed in the store, under keys the daemon holds, so the runner can
//! neither open a file nor seal one, and it is given no path to where they rest.

use std::sync::Arc;

use kotton_wire::runner::{
    RunnerDeletedEntry, RunnerDirEntry, RunnerFileVerb, RunnerHostCall, RunnerHostReply,
    RunnerOutsideFile, RunnerPathKind, RunnerPutBackAsk, RunnerTransfer,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::host_channel::{unrelated_reply, RunnerChannel};

/// Some of a directory's children, in the order of the bytes of their names.
pub struct Page {
    pub entries: Vec<RunnerDirEntry>,
    /// Whether others come after the last of these.
    pub more: bool,
}

/// Some of the files deleted and still kept, newest first.
pub struct DeletedPage {
    pub entries: Vec<RunnerDeletedEntry>,
    /// Whether others come after the last of these.
    pub more: bool,
}

/// The person's own tree.
///
/// Every `path` is absolute in that tree (`/notes/a.md`). The sandbox made it, from an
/// app's name and the handle the app holds; it names a file and is not the authority for
/// it. The daemon holds the path to its own record of the grant before it asks the store.
#[async_trait::async_trait]
pub trait FilePort: Send + Sync {
    /// At most `length` bytes of a file from `offset`, and none at or past its end.
    async fn read(&self, path: String, offset: u64, length: u32) -> Result<Vec<u8>, String>;
    /// Create or overwrite a file.
    async fn write(&self, path: String, data: Vec<u8>) -> Result<(), String>;
    /// [`Self::write`], keeping the file it replaces as [`Self::delete`] keeps one.
    async fn replace(&self, path: String, data: Vec<u8>) -> Result<(), String>;
    /// Delete a file, which is kept. `Err("not found")` when there was none.
    async fn delete(&self, path: String) -> Result<(), String>;
    /// Delete a folder and what is in it. `Err("not found")` when there was none.
    async fn delete_dir(&self, path: String) -> Result<(), String>;
    /// Make an empty folder. `Err("already exists")` when anything is there.
    async fn create_dir(&self, path: String) -> Result<(), String>;
    /// At most `limit` of a directory's immediate children, those after the name `after`.
    async fn list(&self, path: String, after: Option<String>, limit: u32) -> Result<Page, String>;
    /// Whether `path` names a file, a directory, or nothing.
    async fn kind(&self, path: String) -> Result<Option<RunnerPathKind>, String>;
    /// At most `limit` of the files deleted and still kept, those after the id `after`.
    /// `Err("not found")` when that one is no longer kept.
    async fn list_deleted(&self, after: Option<String>, limit: u32) -> Result<DeletedPage, String>;
    /// Put deleted files back, each at its place or under another name in its folder, and
    /// answer the ids of those left: the place is taken, or the file is no longer kept.
    async fn put_back(&self, asks: Vec<RunnerPutBackAsk>) -> Result<Vec<String>, String>;
    /// Let go of deleted files for good. An id no longer kept is passed over.
    async fn delete_now(&self, ids: Vec<String>) -> Result<(), String>;
    /// How this app's transfer stands, or `None` where it has asked for none. `told` is whether the
    /// app is given the answer.
    async fn transfer_status(&self, told: bool) -> Result<Option<RunnerTransfer>, String>;
    /// Say that the person is done with a file open outside. `Err("not open outside")` when it is not.
    async fn close_outside(&self, path: String) -> Result<(), String>;
    /// The files this app asked to open outside, in the order it asked.
    async fn outside_status(&self) -> Result<Vec<RunnerOutsideFile>, String>;
    /// Whether an open of this app's was cut short before it started, answered `true` once.
    async fn outside_cut_short(&self) -> Result<bool, String>;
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
    async fn read(&self, path: String, offset: u64, length: u32) -> Result<Vec<u8>, String> {
        let verb = RunnerFileVerb::Read {
            path,
            offset,
            length,
        };
        match self.ask(verb).await? {
            RunnerHostReply::FileContent { data } => Ok(data),
            other => Err(unrelated_reply("files.read", &other)),
        }
    }

    async fn write(&self, path: String, data: Vec<u8>) -> Result<(), String> {
        self.done("files.write", RunnerFileVerb::Write { path, data })
            .await
    }

    async fn replace(&self, path: String, data: Vec<u8>) -> Result<(), String> {
        self.done("files.replace-file", RunnerFileVerb::Replace { path, data })
            .await
    }

    async fn delete(&self, path: String) -> Result<(), String> {
        self.done("files.delete-file", RunnerFileVerb::Delete { path })
            .await
    }

    async fn delete_dir(&self, path: String) -> Result<(), String> {
        self.done("files.delete-dir", RunnerFileVerb::DeleteDir { path })
            .await
    }

    async fn create_dir(&self, path: String) -> Result<(), String> {
        self.done("files.create-dir", RunnerFileVerb::CreateDir { path })
            .await
    }

    async fn list(&self, path: String, after: Option<String>, limit: u32) -> Result<Page, String> {
        match self
            .ask(RunnerFileVerb::List { path, after, limit })
            .await?
        {
            RunnerHostReply::FileEntries { entries, more } => Ok(Page { entries, more }),
            other => Err(unrelated_reply("files.list-entries", &other)),
        }
    }

    async fn kind(&self, path: String) -> Result<Option<RunnerPathKind>, String> {
        match self.ask(RunnerFileVerb::Kind { path }).await? {
            RunnerHostReply::FileKind { kind } => Ok(kind),
            other => Err(unrelated_reply("files.kind", &other)),
        }
    }

    async fn list_deleted(&self, after: Option<String>, limit: u32) -> Result<DeletedPage, String> {
        match self
            .ask(RunnerFileVerb::ListDeleted { after, limit })
            .await?
        {
            RunnerHostReply::FileDeleted { entries, more } => Ok(DeletedPage { entries, more }),
            other => Err(unrelated_reply("files.list-deleted", &other)),
        }
    }

    async fn put_back(&self, asks: Vec<RunnerPutBackAsk>) -> Result<Vec<String>, String> {
        match self.ask(RunnerFileVerb::PutBack { asks }).await? {
            RunnerHostReply::FilesLeft { ids } => Ok(ids),
            other => Err(unrelated_reply("files.put-back", &other)),
        }
    }

    async fn delete_now(&self, ids: Vec<String>) -> Result<(), String> {
        self.done("files.delete-now", RunnerFileVerb::DeleteNow { ids })
            .await
    }

    async fn transfer_status(&self, told: bool) -> Result<Option<RunnerTransfer>, String> {
        match self.ask(RunnerFileVerb::TransferStatus { told }).await? {
            RunnerHostReply::FileTransfer { transfer } => Ok(transfer),
            other => Err(unrelated_reply("files.transfer-status", &other)),
        }
    }

    async fn close_outside(&self, path: String) -> Result<(), String> {
        self.done("files.close-outside", RunnerFileVerb::CloseOutside { path })
            .await
    }

    async fn outside_status(&self) -> Result<Vec<RunnerOutsideFile>, String> {
        match self.ask(RunnerFileVerb::OutsideStatus).await? {
            RunnerHostReply::FilesOutside { files } => Ok(files),
            other => Err(unrelated_reply("files.outside-status", &other)),
        }
    }

    async fn outside_cut_short(&self) -> Result<bool, String> {
        match self.ask(RunnerFileVerb::OutsideCutShort).await? {
            RunnerHostReply::FilesOutsideCutShort { cut_short } => Ok(cut_short),
            other => Err(unrelated_reply("files.outside-cut-short", &other)),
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
        let err = StdioFilePort::new(answering(person()))
            .read("/notes/today.md".into(), 0, 1)
            .await
            .unwrap_err();
        names_only(&err, "files.read", "AuthIdentityRead", &[PERSON]);
        let err = StdioFilePort::new(answering(surface_failed()))
            .kind("/notes".into())
            .await
            .unwrap_err();
        names_only(&err, "files.kind", "SurfaceFailed", &[SAID]);
    }
}
