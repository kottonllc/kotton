// SPDX-License-Identifier: AGPL-3.0-or-later
//! The person's own files, asked of the daemon.
//!
//! Their files rest sealed in the store, under keys the daemon holds, so the runner can
//! neither open a file nor seal one, and it is given no path to where they rest.

use std::sync::Arc;

use kotton_wire::runner::{
    RunnerAvailableDrive, RunnerDeletedEntry, RunnerDirEntry, RunnerDrive, RunnerDriveFacts, RunnerFileVerb,
    RunnerHostCall, RunnerHostReply, RunnerInstanceVerb, RunnerOutsideFile, RunnerPathKind,
    RunnerPutBackAsk, RunnerTransfer,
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

/// The person's drives, as far as this instance reaches them.
///
/// A `drive` is the number [`Self::drives`] told it by. Every `path` is absolute in that
/// drive's tree (`/notes/a.md`). The sandbox made it, from an app's name and the handle the app
/// holds; the two name a file and are not the authority for it. The daemon holds both to its own
/// record of the grant before it asks the store.
#[async_trait::async_trait]
pub trait FilePort: Send + Sync {
    /// The drives this instance reaches now and what of each, in the order each came to the device.
    async fn drives(&self) -> Result<Vec<RunnerDrive>, String>;
    /// The person's drives that wait to be added on this device.
    async fn available(&self) -> Result<Vec<RunnerAvailableDrive>, String>;
    /// What a drive is, asked for one that is held whole.
    async fn facts(&self, drive: u32) -> Result<RunnerDriveFacts, String>;
    /// At most `length` bytes of a file from `offset`, and none at or past its end.
    async fn read(&self, drive: u32, path: String, offset: u64, length: u32) -> Result<Vec<u8>, String>;
    /// Create or overwrite a file.
    async fn write(&self, drive: u32, path: String, data: Vec<u8>) -> Result<(), String>;
    /// [`Self::write`], keeping the file it replaces as [`Self::delete`] keeps one.
    async fn replace(&self, drive: u32, path: String, data: Vec<u8>) -> Result<(), String>;
    /// Delete a file, which is kept. `Err("not found")` when there was none.
    async fn delete(&self, drive: u32, path: String) -> Result<(), String>;
    /// Delete a folder and what is in it. `Err("not found")` when there was none.
    async fn delete_dir(&self, drive: u32, path: String) -> Result<(), String>;
    /// Make an empty folder. `Err("already exists")` when anything is there.
    async fn create_dir(&self, drive: u32, path: String) -> Result<(), String>;
    /// Call the file or folder at `path` `name`, in the folder it is in. `Err("not found")` when
    /// nothing is there, and `Err("already exists")` when anything has the name.
    async fn rename(&self, drive: u32, path: String, name: String) -> Result<(), String>;
    /// At most `limit` of a directory's immediate children, those after the name `after`.
    async fn list(&self, drive: u32, path: String, after: Option<String>, limit: u32) -> Result<Page, String>;
    /// Whether `path` names a file, a directory, or nothing.
    async fn kind(&self, drive: u32, path: String) -> Result<Option<RunnerPathKind>, String>;
    /// At most `limit` of the files deleted and still kept, those after the id `after`.
    /// `Err("not found")` when that one is no longer kept.
    async fn list_deleted(&self, drive: u32, after: Option<String>, limit: u32) -> Result<DeletedPage, String>;
    /// Put deleted files back, each at its place or under another name in its folder, and
    /// answer the ids of those left: the place is taken, or the file is no longer kept.
    async fn put_back(&self, drive: u32, asks: Vec<RunnerPutBackAsk>) -> Result<Vec<String>, String>;
    /// Let go of deleted files for good. An id no longer kept is passed over.
    async fn delete_now(&self, drive: u32, ids: Vec<String>) -> Result<(), String>;
    /// How this app's transfer stands, or `None` where it has asked for none. `told` is whether the
    /// app is given the answer.
    async fn transfer_status(&self, told: bool) -> Result<Option<RunnerTransfer>, String>;
    /// Stop this app's transfer between drives. `Err("not running")` where there is none to stop.
    async fn stop_transfer(&self) -> Result<(), String>;
    /// Say that the person is done with a file open outside. `Err("not open outside")` when it is not.
    async fn close_outside(&self, drive: u32, path: String) -> Result<(), String>;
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
    async fn call(&self, call: RunnerHostCall) -> Result<RunnerHostReply, String> {
        match self.channel.round_trip(call).await? {
            RunnerHostReply::FileFailed { message } => Err(message),
            reply => Ok(reply),
        }
    }

    async fn ask(&self, drive: u32, verb: RunnerFileVerb) -> Result<RunnerHostReply, String> {
        self.call(RunnerHostCall::Files { verb, drive }).await
    }

    async fn ask_of_the_instance(&self, verb: RunnerInstanceVerb) -> Result<RunnerHostReply, String> {
        self.call(RunnerHostCall::Instance { verb }).await
    }

    async fn done(&self, call: &str, drive: u32, verb: RunnerFileVerb) -> Result<(), String> {
        match self.ask(drive, verb).await? {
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
    async fn drives(&self) -> Result<Vec<RunnerDrive>, String> {
        match self.ask_of_the_instance(RunnerInstanceVerb::Drives).await? {
            RunnerHostReply::FileDrives { drives } => Ok(drives),
            other => Err(unrelated_reply("files.preopens", &other)),
        }
    }

    async fn available(&self) -> Result<Vec<RunnerAvailableDrive>, String> {
        match self.ask_of_the_instance(RunnerInstanceVerb::AvailableDrives).await? {
            RunnerHostReply::FileAvailable { drives } => Ok(drives),
            other => Err(unrelated_reply("files.available-drives", &other)),
        }
    }

    async fn facts(&self, drive: u32) -> Result<RunnerDriveFacts, String> {
        match self.ask(drive, RunnerFileVerb::Drive).await? {
            RunnerHostReply::FileDrive { facts } => Ok(facts),
            other => Err(unrelated_reply("files.drive", &other)),
        }
    }

    async fn read(&self, drive: u32, path: String, offset: u64, length: u32) -> Result<Vec<u8>, String> {
        let verb = RunnerFileVerb::Read {
            path,
            offset,
            length,
        };
        match self.ask(drive, verb).await? {
            RunnerHostReply::FileContent { data } => Ok(data),
            other => Err(unrelated_reply("files.read", &other)),
        }
    }

    async fn write(&self, drive: u32, path: String, data: Vec<u8>) -> Result<(), String> {
        self.done("files.write", drive, RunnerFileVerb::Write { path, data })
            .await
    }

    async fn replace(&self, drive: u32, path: String, data: Vec<u8>) -> Result<(), String> {
        self.done("files.replace-file", drive, RunnerFileVerb::Replace { path, data })
            .await
    }

    async fn delete(&self, drive: u32, path: String) -> Result<(), String> {
        self.done("files.delete-file", drive, RunnerFileVerb::Delete { path })
            .await
    }

    async fn delete_dir(&self, drive: u32, path: String) -> Result<(), String> {
        self.done("files.delete-dir", drive, RunnerFileVerb::DeleteDir { path })
            .await
    }

    async fn create_dir(&self, drive: u32, path: String) -> Result<(), String> {
        self.done("files.create-dir", drive, RunnerFileVerb::CreateDir { path })
            .await
    }

    async fn rename(&self, drive: u32, path: String, name: String) -> Result<(), String> {
        self.done("files.rename", drive, RunnerFileVerb::Rename { path, name })
            .await
    }

    async fn list(&self, drive: u32, path: String, after: Option<String>, limit: u32) -> Result<Page, String> {
        match self
            .ask(drive, RunnerFileVerb::List { path, after, limit })
            .await?
        {
            RunnerHostReply::FileEntries { entries, more } => Ok(Page { entries, more }),
            other => Err(unrelated_reply("files.list-entries", &other)),
        }
    }

    async fn kind(&self, drive: u32, path: String) -> Result<Option<RunnerPathKind>, String> {
        match self.ask(drive, RunnerFileVerb::Kind { path }).await? {
            RunnerHostReply::FileKind { kind } => Ok(kind),
            other => Err(unrelated_reply("files.kind", &other)),
        }
    }

    async fn list_deleted(&self, drive: u32, after: Option<String>, limit: u32) -> Result<DeletedPage, String> {
        match self
            .ask(drive, RunnerFileVerb::ListDeleted { after, limit })
            .await?
        {
            RunnerHostReply::FileDeleted { entries, more } => Ok(DeletedPage { entries, more }),
            other => Err(unrelated_reply("files.list-deleted", &other)),
        }
    }

    async fn put_back(&self, drive: u32, asks: Vec<RunnerPutBackAsk>) -> Result<Vec<String>, String> {
        match self.ask(drive, RunnerFileVerb::PutBack { asks }).await? {
            RunnerHostReply::FilesLeft { ids } => Ok(ids),
            other => Err(unrelated_reply("files.put-back", &other)),
        }
    }

    async fn delete_now(&self, drive: u32, ids: Vec<String>) -> Result<(), String> {
        self.done("files.delete-now", drive, RunnerFileVerb::DeleteNow { ids })
            .await
    }

    async fn transfer_status(&self, told: bool) -> Result<Option<RunnerTransfer>, String> {
        match self.ask_of_the_instance(RunnerInstanceVerb::TransferStatus { told }).await? {
            RunnerHostReply::FileTransfer { transfer } => Ok(transfer),
            other => Err(unrelated_reply("files.transfer-status", &other)),
        }
    }

    async fn stop_transfer(&self) -> Result<(), String> {
        match self.ask_of_the_instance(RunnerInstanceVerb::StopTransfer).await? {
            RunnerHostReply::FileDone => Ok(()),
            other => Err(unrelated_reply("files.stop-transfer", &other)),
        }
    }

    async fn close_outside(&self, drive: u32, path: String) -> Result<(), String> {
        self.done("files.close-outside", drive, RunnerFileVerb::CloseOutside { path })
            .await
    }

    async fn outside_status(&self) -> Result<Vec<RunnerOutsideFile>, String> {
        match self.ask_of_the_instance(RunnerInstanceVerb::OutsideStatus).await? {
            RunnerHostReply::FilesOutside { files } => Ok(files),
            other => Err(unrelated_reply("files.outside-status", &other)),
        }
    }

    async fn outside_cut_short(&self) -> Result<bool, String> {
        match self.ask_of_the_instance(RunnerInstanceVerb::OutsideCutShort).await? {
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
            .read(0, "/notes/today.md".into(), 0, 1)
            .await
            .unwrap_err();
        names_only(&err, "files.read", "AuthIdentityRead", &[PERSON]);
        let err = StdioFilePort::new(answering(surface_failed()))
            .kind(0, "/notes".into())
            .await
            .unwrap_err();
        names_only(&err, "files.kind", "SurfaceFailed", &[SAID]);
    }
}
