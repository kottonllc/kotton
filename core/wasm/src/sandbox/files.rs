// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton:app/files`: directories the host handed over.

use std::sync::Arc;

use kotton_schemas::{is_one_name, to_object_key};
use kotton_wire::runner::{
    is_opened_outside, LeftOutReason as Why, RunnerAvailableDrive, RunnerDriveCardAsk, RunnerKeeperKind, RunnerOutsideAsk, RunnerOutsideFile, RunnerOutsideState,
    RunnerPathKind, RunnerPutBackAsk, RunnerTransferAsk, RunnerTransferState,
    TransferDirection as Direction, OPEN_ELSEWHERE, OUTSIDE_OPEN_MAX, PATHS_TOO_LONG,
};
use wasmtime::component::Resource;

use super::kotton::app::files::{
    AvailableDrive, DeletedEntry, DirEntry, DriveFacts, Host, HostDirectory, KeeperKind, LeftOut, LeftOutReason, OutsideFile, OutsideState,
    PutBackAsk, Transfer, TransferDirection, TransferOutcome, TransferState,
};
use super::AppState;
use crate::file_port::FilePort;
use crate::limits::{
    over_ids, over_listing, over_names, over_path, over_read, Queue, COPIES, LISTING_MAX, PATH_MAX,
    READ_MAX,
};

/// A directory an app holds in one drive, made from a grant the daemon checked.
///
/// The handle is the authority. An app's name for a file is resolved beneath the
/// handle's root, so a handle on `/notes` cannot name anything beside it.
///
/// No function hands the root to the app, and no error says it: the path a person chose
/// is a name two apps could join on. An app is told the label.
pub struct DirHandle {
    port: Arc<dyn FilePort>,
    /// The daemon's number for the drive, which means nothing outside this instance. No function
    /// hands it to the app: a handle is the only name an app has for a drive.
    drive: u32,
    /// Where the handle is rooted, absolute in the drive's tree: `/notes`, or `/`.
    root: String,
    /// The one name this handle resolves, when what was granted is a file. The root is
    /// then the file's folder, which holds other files the grant does not cover.
    only: Option<String>,
    label: String,
    readable: bool,
    writable: bool,
}

/// A file an app asked to have copied: its path in its drive's tree, and the app's name for it.
struct Copy {
    path: String,
    name: String,
}

/// What an app asked for in one call.
enum Asked {
    /// Copies of these files of the drive, saved out.
    Out(u32, Vec<Copy>),
    /// Files brought into this folder, absolute in the drive's tree.
    Into(u32, String),
    /// This file or folder of the drive, copied into the folder `folder` of the drive `into`, and
    /// removed from its own where it `removes`.
    Across { drive: u32, thing: Copy, into: u32, folder: String, removes: bool },
}

/// What an app has asked to have copied, out to the computer, in from it or from drive to drive.
#[derive(Default)]
pub(super) struct Copies {
    /// Whether the app is answering an input it may ask in. The daemon holds the same, of the
    /// input it sent.
    pub(super) may_be_asked_for: bool,
    /// The ask of this call, which goes with its answer.
    asked: Option<Asked>,
    /// The files the last ask that went named, so that one left out is told by the app's name for it.
    sent: Vec<Copy>,
}

impl Copies {
    pub(super) fn forget_the_ask(&mut self) {
        self.asked = None;
    }

    pub(super) fn take_the_ask(&mut self) -> Option<RunnerTransferAsk> {
        let asked = self.asked.take()?;
        self.sent.clear();
        Some(match asked {
            Asked::Out(drive, files) => {
                self.sent = files;
                let paths = self.sent.iter().map(|copy| copy.path.clone()).collect();
                RunnerTransferAsk::SavingOut { drive, paths }
            }
            Asked::Into(drive, folder) => RunnerTransferAsk::BringingIn { drive, folder },
            Asked::Across { drive, thing, into, folder, removes } => {
                let path = thing.path.clone();
                self.sent = vec![thing];
                RunnerTransferAsk::Across { drive, path, into, folder, removes }
            }
        })
    }

    /// What the app called the file at `path`. One it did not ask for has the file's own name, which
    /// says nothing of the folder the handle is on.
    fn name_of(&self, path: &str) -> String {
        match self.sent.iter().find(|copy| copy.path == path) {
            Some(copy) => copy.name.clone(),
            None => path.rsplit('/').next().unwrap_or_default().to_string(),
        }
    }
}

/// A file an app asked to have opened in another program.
struct Opened {
    /// What was granted that the app asked through ([`DirHandle::granted`]), which tells of it.
    through: String,
    drive: u32,
    path: String,
    /// The app's name for it.
    name: String,
}

/// What an app has asked to have opened in another program of the computer's.
#[derive(Default)]
pub(super) struct Outside {
    /// The ask of this call, which goes with its answer.
    asked: Option<Opened>,
    /// The files asked for by an ask that went, so that each is told through the handle it was asked
    /// through and by the app's name for it. One the daemon no longer tells of is let go at the next
    /// ask.
    sent: Vec<Opened>,
}

impl Opened {
    /// Whether `file` is this one: one path in two drives is two files.
    fn is(&self, file: &RunnerOutsideFile) -> bool {
        (self.drive, &self.path) == (file.drive, &file.path)
    }
}

impl Outside {
    pub(super) fn forget_the_ask(&mut self) {
        self.asked = None;
    }

    pub(super) fn take_the_ask(&mut self) -> Option<RunnerOutsideAsk> {
        let asked = self.asked.take()?;
        let ask = RunnerOutsideAsk { drive: asked.drive, path: asked.path.clone() };
        self.sent.retain(|earlier| (earlier.drive, &earlier.path) != (ask.drive, &ask.path));
        self.sent.push(asked);
        Some(ask)
    }
}

/// The card about a drive an app has asked Kotton to show.
#[derive(Default)]
pub(super) struct DriveCards {
    /// Whether the app is answering an input it may ask in, as [`Copies::may_be_asked_for`] says of a
    /// copy, by a rule of its own. The daemon holds the same.
    pub(super) may_be_asked_for: bool,
    /// The ask of this call, which goes with its answer.
    pub(super) asked: Option<RunnerDriveCardAsk>,
}

/// `path` as the store reads it: absolute, with `\` a separator and `..` resolved. The
/// store's own rule, so that the name resolved here is the name the store resolves.
fn in_tree(path: &str) -> String {
    format!("/{}", to_object_key(path))
}

impl DirHandle {
    /// The path that was granted. With the drive it is what makes two handles one directory: an app that asks for
    /// its handles again is given others on the same grants.
    fn granted(&self) -> String {
        match &self.only {
            Some(only) => in_tree(&format!("{}/{only}", self.root)),
            None => self.root.clone(),
        }
    }

    /// The path in the drive's tree that `name` is, through this handle.
    ///
    /// `..` is resolved in the name before the root is put before it, so a name that
    /// climbs is a name beneath the root and no other. A name over [`PATH_MAX`] is refused
    /// as the app wrote it, so that how long the root is makes no difference it could see.
    fn resolve(&self, name: &str) -> Result<String, String> {
        if name.len() > PATH_MAX {
            return Err(over_path());
        }
        let name = in_tree(name);
        if let Some(only) = &self.only {
            if name[1..] != *only {
                return Err(format!(
                    "permission denied: '{}' is one file, and this names another",
                    self.label
                ));
            }
        }
        Ok(match (self.root.as_str(), name.as_str()) {
            ("/", _) => name,
            (root, "/") => root.to_string(),
            (root, _) => format!("{root}{name}"),
        })
    }

    /// [`Self::resolve`], for a read.
    fn to_read(&self, name: &str) -> Result<String, String> {
        if !self.readable {
            return Err(format!(
                "permission denied: '{}' is not readable",
                self.label
            ));
        }
        self.resolve(name)
    }

    /// [`Self::resolve`], for a write, a delete or a new folder.
    fn to_write(&self, name: &str) -> Result<String, String> {
        if !self.writable {
            return Err(format!("permission denied: '{}' is read-only", self.label));
        }
        self.resolve(name)
    }

    /// Whether what was granted is the whole of the drive.
    fn is_whole(&self) -> bool {
        self.root == "/" && self.only.is_none()
    }

    /// Refuse unless this handle writes the whole of its drive.
    fn to_ask_for_settings(&self) -> Result<(), String> {
        if self.is_whole() && self.writable {
            return Ok(());
        }
        Err(format!("permission denied: '{}' is not the whole of its drive, to write", self.label))
    }

    /// Refuse unless this handle reads the whole of its drive. What was deleted from a folder
    /// is no longer in it, so a handle on the folder does not reach it.
    fn to_list_deleted(&self) -> Result<(), String> {
        if self.is_whole() && self.readable {
            return Ok(());
        }
        Err(format!(
            "permission denied: '{}' is not the whole of its drive, to read",
            self.label
        ))
    }

    /// Refuse unless this handle reads and writes the whole of its drive, and `files` are no
    /// more than one call may name.
    fn to_change_deleted(&self, files: usize) -> Result<(), String> {
        if self.to_list_deleted().is_err() || !self.writable {
            return Err(format!(
                "permission denied: '{}' is not the whole of its drive, to read and to write",
                self.label
            ));
        }
        if files > LISTING_MAX as usize {
            return Err(over_ids());
        }
        Ok(())
    }
}

/// What the contract says an error past a bound starts with.
const OVER: &str = "over the limit: ";

/// The bytes of a refusal past a bound that an app is told. Each names one bound, in fewer.
const OVER_WORDS_MAX: usize = 256;

/// What the app is told when the daemon could not do `verb` on `name`.
///
/// `promised` is what the contract says the verb answers, and passes as it came. So does a
/// refusal past a bound, the daemon's or the host's own, up to [`OVER_WORDS_MAX`]. Any other
/// words are the store's and can hold the path the handle does not tell, so they go to the
/// log and the app is told which of its own names failed.
fn failed(verb: &str, name: &str, promised: &[&str], words: String) -> String {
    let over = words.starts_with(OVER) && words.len() <= OVER_WORDS_MAX;
    if over || promised.contains(&words.as_str()) {
        return words;
    }
    tracing::warn!(%verb, %words, "a files call failed");
    format!("files.{verb} '{name}': the host could not do this")
}

impl AppState {
    /// One handle for each drive and each path in it that this app was granted.
    ///
    /// The daemon is asked at each call, so a drive made since the app started is among them where
    /// a grant reaches it. It answers what the grants that hold now give and names each drive by a
    /// number of this instance's.
    async fn granted_vfs_roots(&mut self) -> Vec<DirHandle> {
        let Some(port) = &self.ports.files else {
            return Vec::new();
        };
        let drives = port.drives().await.unwrap_or_else(|words| {
            tracing::warn!(app_id = %self.app_id, %words, "the drives of an app were not answered");
            Vec::new()
        });
        let granted = drives.into_iter().flat_map(|drive| drive.granted.into_iter().map(move |held| (drive.number, held)));

        let mut handles = Vec::new();
        for (drive, held) in granted {
            let path = in_tree(&held.path);
            // A grant names a path and not whether it is a folder or a file, so the store
            // is asked. The answer shapes the handle and widens nothing: with no answer it
            // is a directory rooted at the path that was granted.
            let is_file = matches!(
                port.kind(drive, path.clone()).await,
                Ok(Some(RunnerPathKind::File))
            );
            let (root, only) = match path.rsplit_once('/') {
                Some((folder, file)) if is_file => {
                    let folder = if folder.is_empty() { "/" } else { folder };
                    (folder.to_string(), Some(file.to_string()))
                }
                _ => (path.clone(), None),
            };
            handles.push(DirHandle {
                port: Arc::clone(port),
                drive,
                label: only.clone().unwrap_or_else(|| self.label_for(&path)),
                root,
                only,
                readable: held.readable,
                writable: held.writable,
            });
        }
        // An app opened on a file is about that file, so its handle comes first. The rest stay in
        // the order of their drives.
        handles.sort_by_key(|h| h.only.is_none());
        handles
    }

    /// What the directory at `path` is called: the label its shape has in the manifest,
    /// or the shape's id. A directory the person put somewhere else matches no shape's
    /// default, and is not called by the path they chose.
    fn label_for(&self, path: &str) -> String {
        self.shapes
            .iter()
            .find(|shape| in_tree(&shape.default_target) == path)
            .map(|shape| shape.label.clone().unwrap_or_else(|| shape.id.clone()))
            .unwrap_or_else(|| "Your files".to_string())
    }

    /// Refuse an ask for `what` that is not in answer to the person.
    fn answers_the_person(&self, what: &str) -> Result<(), String> {
        if self.copies.may_be_asked_for {
            return Ok(());
        }
        Err(format!(
            "permission denied: {what} is asked for in answer to a click, a pointer release or a \
             key in this app's window, and at no other time"
        ))
    }

    /// Refuse an ask for a transfer that is not in answer to the person, or is a second in one call.
    fn may_ask_for_a_transfer(&self) -> Result<(), String> {
        self.answers_the_person("a copy")?;
        match self.copies.asked {
            Some(_) => Err("this call has asked for a transfer already".into()),
            None => Ok(()),
        }
    }

    /// Queue `asked`, which goes with the answer to the input the app is answering.
    ///
    /// The daemon starts none beside one that runs. It is asked here so that the app is told, and
    /// of one that was cut short this tells it nothing.
    async fn queue(&mut self, port: Arc<dyn FilePort>, verb: &str, asked: Asked) -> Result<(), String> {
        match port.transfer_status(false).await {
            Ok(Some(transfer)) if !transfer.is_over() => {
                return Err("a transfer of this app's is not over".into());
            }
            Ok(_) => {}
            Err(e) => return Err(failed(verb, "", &[], e)),
        }
        self.copies.asked = Some(asked);
        Ok(())
    }

    /// Queue an ask to copy what `name` is through `this` into `folder` through `to`, and to remove it
    /// where it `removes`.
    async fn queue_across(
        &mut self,
        verb: &str,
        this: &Resource<DirHandle>,
        name: String,
        to: &Resource<DirHandle>,
        folder: &str,
        removes: bool,
    ) -> Result<(), String> {
        let (from, to) = (self.directory(this)?, self.directory(to)?);
        self.may_ask_for_a_transfer()?;
        if from.drive == to.drive {
            return Err("both of these are in one drive".into());
        }
        let path = from.to_read(&name)?;
        if removes {
            from.to_write(&name)?;
            // As for `delete-dir`: what was granted is a folder, and not a folder in it.
            if from.only.is_none() && path == from.root {
                return Err(format!("permission denied: '{}' is itself what was granted", from.label));
            }
        }
        let folder = to.to_write(folder)?;
        if to.only.is_some() {
            return Err(format!("permission denied: '{}' is a file", to.label));
        }
        let (port, drive, into) = (Arc::clone(&from.port), from.drive, to.drive);
        self.queue(port, verb, Asked::Across { drive, thing: Copy { path, name }, into, folder, removes }).await
    }

    /// Queue `ask`, which goes with the answer to the input the app is answering. Whether the daemon
    /// takes it, and what became of a card, the app is not told.
    fn queue_drive_card(&mut self, ask: RunnerDriveCardAsk) -> Result<(), String> {
        if !self.drive_cards.may_be_asked_for {
            return Err("permission denied: a card about a drive is asked for in answer to a click, a pointer release, \
                        or Enter or Space in this app's window, and at no other time"
                .into());
        }
        if self.drive_cards.asked.is_some() {
            return Err("this call has asked for a card already".into());
        }
        self.drive_cards.asked = Some(ask);
        Ok(())
    }

    fn directory(&self, this: &Resource<DirHandle>) -> Result<&DirHandle, String> {
        self.table.get(this).map_err(|e| e.to_string())
    }
}

impl From<RunnerKeeperKind> for KeeperKind {
    fn from(kind: RunnerKeeperKind) -> Self {
        match kind {
            RunnerKeeperKind::ThisDevice => Self::ThisDevice,
            RunnerKeeperKind::OwnComputer => Self::OwnComputer,
            RunnerKeeperKind::Host => Self::Host,
        }
    }
}

impl Host for AppState {
    async fn preopens(&mut self) -> wasmtime::Result<Vec<Resource<DirHandle>>> {
        let handles = self.granted_vfs_roots().await;
        Ok(self.hand_over(handles)?)
    }

    async fn ask_new_drive(&mut self) -> Result<(), String> {
        self.queue_drive_card(RunnerDriveCardAsk::NewDrive)
    }

    async fn available_drives(&mut self) -> Vec<AvailableDrive> {
        let Some(port) = self.ports.files.as_ref() else { return Vec::new() };
        let drives = port.available().await.unwrap_or_else(|words| {
            tracing::warn!(app_id = %self.app_id, %words, "which drives wait to be added was not answered");
            Vec::new()
        });
        let told = |drive: RunnerAvailableDrive| AvailableDrive {
            drive: drive.number,
            name: drive.name,
            kept_by: drive.kept_by.into(),
            keeper: drive.keeper,
        };
        drives.into_iter().map(told).collect()
    }

    async fn ask_add_drive(&mut self, drive: u32) -> Result<(), String> {
        self.queue_drive_card(RunnerDriveCardAsk::Add { drive })
    }

    async fn transfer_status(&mut self) -> Option<Transfer> {
        let port = self.ports.files.as_ref()?;
        let transfer = match port.transfer_status(true).await {
            Ok(transfer) => transfer?,
            Err(words) => {
                tracing::warn!(%words, "a transfer's status was not answered");
                return None;
            }
        };
        let state = match transfer.state {
            RunnerTransferState::Choosing => TransferState::Choosing,
            RunnerTransferState::Running { files } => TransferState::Running(files),
            RunnerTransferState::Over { outcome } => TransferState::Over(TransferOutcome {
                picked: outcome.picked,
                copied: outcome.copied,
                kept_both: outcome.kept_both,
                left_out: outcome
                    .left_out
                    .into_iter()
                    .map(|file| LeftOut {
                        name: self.copies.name_of(&file.path),
                        why: match file.why {
                            Why::TooLarge => LeftOutReason::TooLarge,
                            Why::NotAFile => LeftOutReason::NotAFile,
                            Why::NotReadable => LeftOutReason::NotReadable,
                            Why::NameNotUsable => LeftOutReason::NameNotUsable,
                            Why::NotWritten => LeftOutReason::NotWritten,
                            Why::NotReached => LeftOutReason::NotReached,
                        },
                    })
                    .collect(),
                left_out_count: outcome.left_out_count,
                cut_short: outcome.cut_short,
                refused: outcome.refused,
                removed: outcome.removed,
                kept_as: outcome.kept_as,
            }),
        };
        let direction = match transfer.direction {
            Direction::BringingIn => TransferDirection::BringingIn,
            Direction::SavingOut => TransferDirection::SavingOut,
            Direction::CopyingAcross => TransferDirection::CopyingAcross,
            Direction::MovingAcross => TransferDirection::MovingAcross,
        };
        Some(Transfer { direction, state })
    }

    async fn stop_transfer(&mut self) -> Result<(), String> {
        const NONE_RUNS: &str = "no transfer between drives is running";
        let Some(port) = &self.ports.files else { return Err(NONE_RUNS.into()) };
        port.stop_transfer().await.map_err(|e| match e.as_str() {
            "not running" => NONE_RUNS.into(),
            _ => failed("stop-transfer", "", &[], e),
        })
    }
}

impl HostDirectory for AppState {
    async fn label(&mut self, this: Resource<DirHandle>) -> String {
        self.directory(&this)
            .map(|h| h.label.clone())
            .unwrap_or_default()
    }

    async fn writable(&mut self, this: Resource<DirHandle>) -> bool {
        self.directory(&this).is_ok_and(|h| h.writable)
    }

    async fn drive(&mut self, this: Resource<DirHandle>) -> Option<DriveFacts> {
        let handle = self.directory(&this).ok()?;
        if !handle.is_whole() {
            return None;
        }
        let facts = match handle.port.facts(handle.drive).await {
            Ok(facts) => facts,
            Err(words) => {
                tracing::warn!(app_id = %self.app_id, %words, "what a drive is was not answered");
                return None;
            }
        };
        Some(DriveFacts {
            name: facts.name,
            kept_by: facts.kept_by.into(),
            keeper: facts.keeper,
            copies: facts.copies,
        })
    }

    async fn ask_drive_settings(&mut self, this: Resource<DirHandle>) -> Result<(), String> {
        let handle = self.directory(&this)?;
        handle.to_ask_for_settings()?;
        let drive = handle.drive;
        self.queue_drive_card(RunnerDriveCardAsk::Settings { drive })
    }

    async fn read(
        &mut self,
        this: Resource<DirHandle>,
        path: String,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, String> {
        let handle = self.directory(&this)?;
        let at = handle.to_read(&path)?;
        if length as usize > READ_MAX {
            return Err(over_read());
        }
        handle
            .port
            .read(handle.drive, at, offset, length)
            .await
            .map_err(|e| failed("read", &path, &["not found"], e))
    }

    async fn write(
        &mut self,
        this: Resource<DirHandle>,
        path: String,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&path)?;
        handle
            .port
            .write(handle.drive, at, data)
            .await
            .map_err(|e| failed("write", &path, &[], e))
    }

    async fn replace_file(
        &mut self,
        this: Resource<DirHandle>,
        path: String,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&path)?;
        handle
            .port
            .replace(handle.drive, at, data)
            .await
            .map_err(|e| failed("replace-file", &path, &[], e))
    }

    async fn delete_file(&mut self, this: Resource<DirHandle>, path: String) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&path)?;
        handle
            .port
            .delete(handle.drive, at)
            .await
            .map_err(|e| failed("delete-file", &path, &["not found"], e))
    }

    async fn delete_dir(&mut self, this: Resource<DirHandle>, path: String) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&path)?;
        // What was granted is a file, or is the folder itself, and neither is a folder in it.
        if handle.only.is_some() || at == handle.root {
            return Err(format!(
                "permission denied: '{}' is not a folder inside what was granted",
                handle.label
            ));
        }
        handle
            .port
            .delete_dir(handle.drive, at)
            .await
            .map_err(|e| failed("delete-dir", &path, &["not found"], e))
    }

    async fn create_dir(&mut self, this: Resource<DirHandle>, path: String) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&path)?;
        handle
            .port
            .create_dir(handle.drive, at)
            .await
            .map_err(|e| failed("create-dir", &path, &["already exists"], e))
    }

    async fn rename(&mut self, this: Resource<DirHandle>, path: String, name: String) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&path)?;
        // What was granted is the person's to rename, as it is theirs to delete.
        if handle.only.is_some() || at == handle.root {
            return Err(format!("permission denied: '{}' is itself what was granted", handle.label));
        }
        // Measured beneath the handle, as a path the app passes is.
        let beside = to_object_key(&path);
        let folder = beside.rfind('/').map_or(0, |slash| slash + 1);
        if !is_one_name(&name) {
            return Err("permission denied: a file or a folder is called one name in the folder it is in".into());
        }
        if folder + name.len() > PATH_MAX {
            return Err(PATHS_TOO_LONG.into());
        }
        handle
            .port
            .rename(handle.drive, at, name)
            .await
            .map_err(|e| failed("rename", &path, &["not found", "already exists", OPEN_ELSEWHERE, PATHS_TOO_LONG], e))
    }

    async fn list_entries(
        &mut self,
        this: Resource<DirHandle>,
        path: String,
        after: Option<String>,
        limit: u32,
    ) -> Result<Vec<DirEntry>, String> {
        let handle = self.directory(&this)?;
        // A handle on one file has nothing beneath it to list, whatever is at that name.
        if handle.only.is_some() {
            return Err(format!("permission denied: '{}' is a file", handle.label));
        }
        let at = handle.to_read(&path)?;
        if limit == 0 || limit > LISTING_MAX {
            return Err(over_listing());
        }
        // The store names a child by itself. The app gets a name it can pass back, here as
        // `after` and to the other verbs as a path.
        let mut beneath = to_object_key(&path);
        if !beneath.is_empty() {
            beneath.push('/');
        }
        let mut after = match after {
            None => None,
            // The child's own name is what the daemon is sent and measures, so it is what is
            // measured here.
            Some(name) => match name.strip_prefix(&beneath) {
                None => return Err("'after' is not a name in this folder".into()),
                Some(child) if child.len() > PATH_MAX => return Err(over_path()),
                Some(child) => Some(child.to_string()),
            },
        };
        // The daemon ends a page where its frame would be too long, and the app is promised
        // that a short list is the last. So its list is made of as many pages as it takes.
        let mut entries: Vec<DirEntry> = Vec::new();
        let mut names = 0;
        loop {
            let left = limit - entries.len() as u32;
            let page = handle
                .port
                .list(handle.drive, at.clone(), after, left)
                .await
                .map_err(|e| failed("list-entries", &path, &[], e))?;
            after = page.entries.last().map(|child| child.name.clone());
            for child in page.entries.into_iter().take(left as usize) {
                let name = format!("{beneath}{}", child.name);
                names += name.len();
                if names > READ_MAX {
                    return Err(over_names());
                }
                entries.push(DirEntry {
                    name,
                    is_dir: child.is_dir,
                    size: child.size,
                    modified: child.modified,
                });
            }
            if !page.more || after.is_none() || entries.len() == limit as usize {
                return Ok(entries);
            }
        }
    }

    async fn list_deleted(
        &mut self,
        this: Resource<DirHandle>,
        after: Option<String>,
        limit: u32,
    ) -> Result<Vec<DeletedEntry>, String> {
        let handle = self.directory(&this)?;
        handle.to_list_deleted()?;
        if limit == 0 || limit > LISTING_MAX {
            return Err(over_listing());
        }
        let mut after = after;
        // As many pages as it takes, as for `list_entries`.
        let mut entries: Vec<DeletedEntry> = Vec::new();
        let mut names = 0;
        loop {
            let left = limit - entries.len() as u32;
            let page = handle
                .port
                .list_deleted(handle.drive, after, left)
                .await
                .map_err(|e| failed("list-deleted", "", &["not found"], e))?;
            after = page.entries.last().map(|file| file.id.clone());
            for file in page.entries.into_iter().take(left as usize) {
                names += file.name.len();
                if names > READ_MAX {
                    return Err(over_names());
                }
                entries.push(DeletedEntry {
                    id: file.id,
                    name: file.name,
                    size: file.size,
                    deleted: file.deleted,
                    expires: file.expires,
                });
            }
            if !page.more || after.is_none() || entries.len() == limit as usize {
                return Ok(entries);
            }
        }
    }

    async fn put_back(
        &mut self,
        this: Resource<DirHandle>,
        asks: Vec<PutBackAsk>,
    ) -> Result<Vec<String>, String> {
        let handle = self.directory(&this)?;
        handle.to_change_deleted(asks.len())?;
        for name in asks.iter().filter_map(|ask| ask.other_name.as_ref()) {
            if name.len() > PATH_MAX {
                return Err(over_path());
            }
            if !is_one_name(name) {
                return Err("'other-name' is not one name in a folder".into());
            }
        }
        let asks = asks
            .into_iter()
            .map(|ask| RunnerPutBackAsk { id: ask.id, other_name: ask.other_name })
            .collect();
        handle
            .port
            .put_back(handle.drive, asks)
            .await
            .map_err(|e| failed("put-back", "", &[], e))
    }

    async fn delete_now(
        &mut self,
        this: Resource<DirHandle>,
        ids: Vec<String>,
    ) -> Result<(), String> {
        let handle = self.directory(&this)?;
        handle.to_change_deleted(ids.len())?;
        handle
            .port
            .delete_now(handle.drive, ids)
            .await
            .map_err(|e| failed("delete-now", "", &[], e))
    }

    async fn import_into(
        &mut self,
        this: Resource<DirHandle>,
        folder: String,
    ) -> Result<(), String> {
        let handle = self.directory(&this)?;
        self.may_ask_for_a_transfer()?;
        let into = handle.to_write(&folder)?;
        if handle.only.is_some() {
            return Err(format!("permission denied: '{}' is a file", handle.label));
        }
        let (port, drive) = (Arc::clone(&handle.port), handle.drive);
        self.queue(port, "import-into", Asked::Into(drive, into)).await
    }

    async fn open_outside(&mut self, this: Resource<DirHandle>, name: String) -> Result<(), String> {
        let handle = self.directory(&this)?;
        self.answers_the_person("a file opened in another program")?;
        if self.outside.asked.is_some() {
            return Err("this call has asked for a file to be opened already".into());
        }
        let path = handle.to_write(&name)?;
        if !is_opened_outside(&path) {
            return Err("Kotton does not open this kind of file in another program".into());
        }
        // The daemon holds each of these. It is asked here so that the app is told.
        let files = handle.port.outside_status().await.map_err(|e| failed("open-outside", &name, &[], e))?;
        let open = || files.iter().filter(|file| file.is_open());
        let asked = Opened { through: handle.granted(), drive: handle.drive, path, name };
        if open().any(|file| asked.is(file)) {
            return Err("this file is open outside already".into());
        }
        if open().count() >= OUTSIDE_OPEN_MAX {
            return Err(format!("over the limit: an app may have {OUTSIDE_OPEN_MAX} files open outside at once"));
        }
        self.outside.sent.retain(|earlier| files.iter().any(|file| earlier.is(file)));
        self.outside.asked = Some(asked);
        Ok(())
    }

    async fn close_outside(&mut self, this: Resource<DirHandle>, name: String) -> Result<(), String> {
        let handle = self.directory(&this)?;
        let at = handle.to_write(&name)?;
        handle
            .port
            .close_outside(handle.drive, at)
            .await
            .map_err(|e| failed("close-outside", &name, &["not open outside"], e))
    }

    async fn outside_status(&mut self, this: Resource<DirHandle>) -> Vec<OutsideFile> {
        let Ok(handle) = self.directory(&this) else {
            return Vec::new();
        };
        let files = handle.port.outside_status().await.unwrap_or_else(|words| {
            tracing::warn!(%words, "the files open outside were not answered");
            Vec::new()
        });
        let (drive, through) = (handle.drive, handle.granted());
        // The daemon tells of every file the app asked for, and this handle of its own.
        let told = |file: RunnerOutsideFile| {
            let asked = self.outside.sent.iter().find(|asked| asked.is(&file) && asked.drive == drive && asked.through == through)?;
            Some(OutsideFile {
                path: asked.name.clone(),
                state: match file.state {
                    RunnerOutsideState::Asking => OutsideState::Asking,
                    RunnerOutsideState::NotOpened => OutsideState::NotOpened,
                    RunnerOutsideState::Open => OutsideState::Open,
                    RunnerOutsideState::Saving => OutsideState::Saving,
                    RunnerOutsideState::Closed => OutsideState::Closed,
                    RunnerOutsideState::NotRemoved => OutsideState::NotRemoved,
                },
                saves: file.saves,
                kept_before: file.kept_before,
                beside: file.beside,
                trouble: file.trouble,
            })
        };
        files.into_iter().filter_map(told).collect()
    }

    async fn outside_cut_short(&mut self, this: Resource<DirHandle>) -> bool {
        let Ok(handle) = self.directory(&this) else {
            return false;
        };
        handle.port.outside_cut_short().await.unwrap_or_else(|words| {
            tracing::warn!(%words, "whether a file open outside was cut short was not answered");
            false
        })
    }

    async fn export_copy(
        &mut self,
        this: Resource<DirHandle>,
        paths: Vec<String>,
    ) -> Result<(), String> {
        let handle = self.directory(&this)?;
        self.may_ask_for_a_transfer()?;
        if paths.is_empty() {
            return Err("no file was named".into());
        }
        let mut asked = Queue::new(COPIES);
        for name in paths {
            let path = handle.to_read(&name)?;
            let bytes = path.len();
            asked.push(Copy { path, name }, bytes)?;
        }
        let (port, drive) = (Arc::clone(&handle.port), handle.drive);
        self.queue(port, "export-copy", Asked::Out(drive, asked.take())).await
    }

    async fn copy_to(
        &mut self,
        this: Resource<DirHandle>,
        path: String,
        to: Resource<DirHandle>,
        folder: String,
    ) -> Result<(), String> {
        self.queue_across("copy-to", &this, path, &to, &folder, false).await
    }

    async fn move_to(
        &mut self,
        this: Resource<DirHandle>,
        path: String,
        to: Resource<DirHandle>,
        folder: String,
    ) -> Result<(), String> {
        self.queue_across("move-to", &this, path, &to, &folder, true).await
    }

    async fn drop(&mut self, this: Resource<DirHandle>) -> wasmtime::Result<()> {
        self.table.delete(this)?;
        Ok(())
    }
}

#[cfg(test)]
impl DirHandle {
    /// A handle on the folder `root` of `drive`, to read and to write.
    pub(super) fn on(port: Arc<dyn FilePort>, drive: u32, root: &str) -> Self {
        Self { port, drive, root: root.into(), only: None, label: "Your files".into(), readable: true, writable: true }
    }

    pub(super) fn drive_and_root(&self) -> (u32, &str) {
        (self.drive, &self.root)
    }

    /// Where the handle is rooted and the one name it resolves, which only the host knows.
    pub(super) fn rooted(&self) -> (&str, Option<&str>) {
        (&self.root, self.only.as_deref())
    }
}
