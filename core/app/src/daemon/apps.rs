// SPDX-License-Identifier: AGPL-3.0-or-later
//! App lifecycle IPC handlers — M18b.
//!
//! These handlers cover installing, uninstalling, listing, and launching
//! WASM apps. State lives in the `app_registry` SQLite table (migration
//! `0006_v0_6_app_registry.sql`) and in `.wasm` files on disk under
//! `{base}/apps/{app_id}/app.wasm`.

use super::db::{app_registry_db as ardb, handler_registry_db as hrdb, role_db};
use super::grant_check::{self, Grants, Held};
use super::runner_child::{Lifetime, RunnerChild, RunnerStdin, RunnerStdout};
use super::started::{LiveInstances, OpenApps, Started};
use super::transfers::{self, drive_card, Asks, NotShown, Picked};
use chrono::Utc;
use hex;
use kotton_diag::service::{Event, EventBus, EventCategory, EventLevel, EventScope};
use kotton_grant::daemon::db::grant_db;
use kotton_schemas::{
    AppKind, AppManifest, ApprovedCapabilities, CapabilityGrant, CapabilityKind, CapabilitySet, CapabilityTarget, GrantDrive,
    NamedDrive,
};
use kotton_wire::did::Did;
use kotton_wire::ipc::{unasked, UserResponse};
use kotton_wire::note::quoted_cut;
use kotton_wire::runner::{
    FRAME_HEAD, RootsUnread, RunnerAdmittedBrowser, RunnerAuthError, RunnerAuthVerb, RunnerAvailableDrive, RunnerDeletedEntry, RunnerDeviceVerb,
    RunnerDirEntry, RunnerDrive, RunnerDriveFacts, RunnerFileVerb, RunnerGrantedPath, RunnerHostCall, RunnerHostReply,
    RunnerIdentity, RunnerInstanceVerb, RunnerKeeperKind, RunnerNetworkVerb, RunnerPairedDevice, RunnerPathKind, RunnerPutBackAsk, RunnerRelay, RunnerRoot, RunnerRoots, RunnerSurfaceVerb, RunnerThisDevice, RunnerVault,
};
use kotton_wire::{GrantEnvelope, GrantLifetime};
use kotton_wire::{RunnerInput, RunnerMessage, RunnerOp, RunnerOutput};
use kotton_wire::{ComputerPick, CopiesAsked, DriveCard, DriveHolds, DriveKeeper, DriveNameRefusal, OutsideAnswer, SurfaceHandle, SurfaceRole, MAX_SURFACES_PER_INSTANCE};
use sqlx::SqlitePool;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::fs;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use uuid::Uuid;

// ── What this domain needs from its host ──────────────────────────────────────

/// The whole of what app lifecycle asks of the node it runs on.
///
/// Enumerated rather than assumed: an event bus, the compositor's verbs, a signature of a
/// person's grant, the runner, and what one person's store answers.
///
/// **The compositor is named by its verbs, not by its client.** These handlers
/// used to take `&Arc<SurfaceProxy>` — `kuserd`'s IPC client for the `kuid`
/// display server — which tied app lifecycle to a transport it has no opinion
/// about. Opening, committing and closing a surface is what apps do; *how* the
/// bytes reach a compositor is the daemon's business, including its failure
/// model (RFC-0018: a missing `kuid` is best-effort, not an error).
#[async_trait::async_trait]
pub trait AppHost: Send + Sync {
    /// Where app lifecycle events are published.
    fn events(&self) -> &Arc<EventBus>;

    /// `envelope`, a grant `user_id` makes to an app here, signed under their device key on this
    /// device ([`kotton_crypto::app_grant`]). The host reads the key and signs: this domain asks
    /// for a signature and is handed no key, and no store it could read one from.
    ///
    /// An error where their key does not read now: they are not unlocked here.
    fn sign_app_grant(&self, user_id: &str, envelope: GrantEnvelope) -> io::Result<GrantEnvelope>;

    /// The public half of the key [`Self::sign_app_grant`] signs under, where it reads now. It
    /// checks the person's grants to apps ([`grant_check`]), and goes to no runner and no app.
    fn device_public_key(&self, user_id: &str) -> Option<[u8; 32]>;

    /// Open a surface the daemon has just minted. Best-effort: a node with no
    /// compositor is a headless node, not a broken one.
    ///
    /// `app_id` is here and **not on the compositor wire** (RFC-0087). The host
    /// needs it to record who holds the handle, so that a keystroke coming back
    /// the other way can be routed to an instance; the compositor never learns
    /// it, and cannot, because what it is told is a handle, a tier and a title.
    /// That is the whole difference between "the host knows whose surface this
    /// is" and "the display server decides whose surface this is".
    ///
    /// `spec` is one named argument rather than five positional ones — see
    /// [`kotton_wire::SurfaceSpec`], which says why. The two facts about *who* stay
    /// separate from it, and from each other: `handle` is what the compositor is told,
    /// `app_id` is what only this side keeps.
    async fn surface_open(
        &self,
        handle: SurfaceHandle,
        app_id: &str,
        spec: kotton_wire::SurfaceSpec,
    );

    /// Push a rendered patch to a surface.
    async fn surface_commit(&self, handle: SurfaceHandle, patch: Vec<u8>);

    /// Close a surface.
    async fn surface_close(&self, handle: SurfaceHandle);

    /// Forward a guest's ask for a new size on a surface it holds.
    ///
    /// Forwarded, not decided, exactly as [`Self::surface_raise`] is: the compositor owns
    /// geometry and clamps, centres or ignores the number as it sees fit. The size is a
    /// request here for the same reason it is one at `surface_open` — an app that could
    /// name a rect would be an app placing itself.
    ///
    /// Ownership *is* checked before this is called, unlike `surface_raise`: the caller
    /// resolves the handle against the asking instance's own surface list, which is the
    /// same audit [`Self::surface_close`]'s call site performs.
    async fn surface_resize(&self, handle: SurfaceHandle, width: u32, height: u32);

    /// Record what the holder of `handle` calls this window, and pass it on to the
    /// compositor to draw.
    ///
    /// **Recorded as well as forwarded**, which is what separates this from
    /// [`Self::surface_resize`]: the window list this daemon answers
    /// ([`Self::surface_windows`]) carries the title beside the name, and it is assembled
    /// from this side's own record rather than from anything `kuid` sends back. The
    /// compositor draws the title because it draws the frame; it is not asked to remember
    /// it on the daemon's behalf.
    ///
    /// `title` arrives already cut to [`kotton_wire::MAX_TITLE_CHARS`] — the caller does
    /// it, at the same place it resolves the handle against the asking instance's own
    /// surfaces.
    async fn surface_set_title(&self, handle: SurfaceHandle, title: String);

    /// Forward a guest's request that one of its surfaces be raised.
    ///
    /// Forwarded, not decided: the compositor holds the stacking order and
    /// answers this how it likes. The daemon does not check ownership either —
    /// the handle came out of a guest's own resource table, so it is one the
    /// guest holds by construction.
    async fn surface_raise(&self, handle: SurfaceHandle);

    /// Every open `Window` surface, in the host's words (RFC-0087 stage 3b).
    ///
    /// The host's view and nobody else's: the compositor reports which windows are in the
    /// stack and which are minimised, the daemon says what each is called from the record
    /// it wrote when it opened them, and neither is asked to vouch for the other's half.
    /// Front-most last.
    ///
    /// Answered by the host rather than assembled here because the join needs the private
    /// `handle -> app` map, which is the daemon's and never crosses a wire.
    async fn surface_windows(&self) -> Vec<kotton_wire::HostWindow>;

    /// Forward the desk's ask that a window be brought back to the person —
    /// restored if they minimised it, and raised.
    ///
    /// Distinct from [`Self::surface_raise`], which is a guest asking about a surface it
    /// holds and deliberately cannot un-minimise. This one is about a window the asker does
    /// not hold, and it is the only way back from minimise there is.
    async fn surface_restore(&self, handle: SurfaceHandle);

    /// Show the person the computer's own dialog over the window `handle` is, and wait for what
    /// they pick, as long as they take. An error where no dialog was shown, which is every host
    /// with no compositor. Dropping the future moves nothing: an answer nobody waits for is
    /// dropped.
    ///
    /// `saving` is what the dialog says a [`ComputerPick::SaveInto`] is of. What is picked is of the
    /// computer, and goes to no app.
    async fn surface_pick(&self, handle: SurfaceHandle, pick: ComputerPick, saving: Option<CopiesAsked>) -> Result<Picked, NotShown> {
        let _ = (handle, pick, saving);
        Err(NotShown::NoWindow)
    }

    /// Ask the person, over the window `handle` is, whether the file at `file` in their tree may be
    /// opened in another program. It waits as long as they take, and answers the card they chose Open on,
    /// for [`Self::surface_start_outside`], or why there is none: [`OutsideAnswer::Declined`], or
    /// [`OutsideAnswer::NotShown`], as from every host with no compositor. Dropping the future moves
    /// nothing: the card stays, and an answer nobody waits for is dropped.
    async fn surface_ask_outside(&self, handle: SurfaceHandle, file: &str) -> Result<u64, OutsideAnswer> {
        let _ = (handle, file);
        Err(OutsideAnswer::NotShown)
    }

    /// Have the computer open `copy`, which was written since the person chose Open on `card`. Whether it
    /// has a program for it, or `None` where it was not asked: the compositor that showed the card is
    /// gone.
    ///
    /// `copy` is a place on the computer: it goes to the compositor, to no app and to no log.
    async fn surface_start_outside(&self, card: u64, copy: String) -> Option<bool> {
        let _ = (card, copy);
        None
    }

    /// Show `card`, about a drive, over the window `handle` is. `None` where none was shown, as from
    /// every host with no compositor. Dropping what is answered moves nothing: an answer nobody waits
    /// for is dropped.
    async fn surface_raise_drive_card(&self, handle: SurfaceHandle, card: DriveCard) -> Option<drive_card::Up> {
        let _ = (handle, card);
        None
    }

    /// Have the card `id` say `card` from now.
    async fn surface_drive_card_now(&self, id: u64, card: DriveCard) {
        let _ = (id, card);
    }

    /// Take the card `id` down.
    async fn surface_withdraw_drive_card(&self, id: u64) {
        let _ = id;
    }

    /// Make a drive of this device's own for this person, called what they typed. A refusal is for
    /// Kotton's card, and the log says why one [`DriveNameRefusal::Failed`].
    async fn make_drive(&self, user_id: &str, name: &str) -> Result<(), DriveNameRefusal> {
        let _ = (user_id, name);
        Err(DriveNameRefusal::Failed)
    }

    /// Who can keep a new drive of this person's, as Kotton's card lists them. Empty from a host that
    /// offers no choice, whose card is answered with a name alone.
    async fn keepers(&self, user_id: &str) -> Vec<DriveKeeper> {
        let _ = user_id;
        Vec::new()
    }

    /// What this person typed as the name of a drive for the host on this computer to keep, as it
    /// is called, or why it cannot be. Nothing is made.
    async fn check_drive_name(&self, user_id: &str, name: &str) -> Result<String, DriveNameRefusal> {
        let _ = (user_id, name);
        Err(DriveNameRefusal::Failed)
    }

    /// Have the host on this computer keep a new drive of this person's, called `name`
    /// ([`Self::check_drive_name`]). It is begun and not waited for: Kotton's own cards say how it
    /// goes.
    async fn keep_at_this_computer(&self, user_id: &str, name: &str) {
        let _ = (user_id, name);
    }

    /// Call this person's `drive`, the id of one of this device's own, what they typed, as
    /// [`Self::make_drive`] makes one. What it is called now.
    async fn rename_drive(&self, user_id: &str, drive: &str, name: &str) -> Result<String, DriveNameRefusal> {
        let _ = (user_id, drive, name);
        Err(DriveNameRefusal::Failed)
    }

    /// The size of the files in `drive`, the id of one of this device's own, Trash included. `None`
    /// where it could not be measured, and the log says why. For Kotton's card, and for no app.
    async fn drive_space(&self, user_id: &str, drive: &str) -> Option<u64> {
        let _ = (user_id, drive);
        None
    }

    /// The person's drives that a host keeps and that they have not added on this device. Nothing is
    /// dialled for it. None from a host with no record of any.
    async fn waiting_drives(&self, user_id: &str) -> Vec<WaitingDrive> {
        let _ = user_id;
        Vec::new()
    }

    /// Kotton's card of `drive`, the id of one a host keeps and this person has added here, or `None`
    /// where what it says cannot be read now. Nothing is dialled for it.
    async fn shared_drive_card(&self, user_id: &str, drive: &str) -> Option<DriveCard> {
        let _ = (user_id, drive);
        None
    }

    /// Add `drive`, the id of one of [`Self::waiting_drives`], for this person on this device, held
    /// so. Whether it is added: the log says why not. A pass is asked for and not waited for.
    async fn add_drive(&self, user_id: &str, drive: &str, holds: DriveHolds) -> bool {
        let _ = (user_id, drive, holds);
        false
    }

    /// Have `drive`, by its id, no longer added for this person on this device, where a host elsewhere
    /// keeps it. Whether it was done: the log says why not. No file is let go here: a pass is asked
    /// for and not waited for, and lets go of what the host has shown it holds.
    async fn eject_drive(&self, user_id: &str, drive: &str) -> bool {
        let _ = (user_id, drive);
        false
    }

    /// Have another host keep `drive`, by its id, for this person. Which host, and what comes of
    /// it, is asked and said on cards of the daemon's own, past this answer and past the app.
    async fn change_host(&self, user_id: &str, drive: &str) {
        let _ = (user_id, drive);
    }

    /// The binary that runs an app — the sandbox, as a process.
    ///
    /// Stated once by the host: the daemon finds it beside its own executable at
    /// start, and this is the only place the answer comes from.
    fn runner(&self) -> &Path;

    /// The folder of the apps that ship with Kotton, each in one named by its id
    /// ([`shipped`]). Beside the daemon's own executable, for the reason [`Self::runner`] is.
    fn shipped_apps(&self) -> &Path;

    /// This person's roots, as the occupant may read them (RFC-0071 R11–R16).
    ///
    /// **On the host because this domain may not reach the object store.**
    /// `core/app` does not depend on `kotton-store` on purpose, and roots
    /// are the store's — so the daemon that holds a user's store answers, and
    /// this file asks. `base` and `own_aid` are passed in rather than looked
    /// up: the AID is identity's (RFC-0038) and this file already replays the
    /// chain for grant verification, while a store that derived an identity
    /// would be a second identity authority.
    ///
    /// **`Err` says why, and an empty `Ok` is a person with no roots.** A host
    /// with no store to read — a headless node, a test double — answers
    /// [`RootsUnread::StoreNotLoaded`], and every other way the index cannot be
    /// read has its own arm, because the surface at the far end draws *could
    /// not read* and *nothing there* as opposite facts
    /// (`TASK-a-roots-failure-is-drawn-as-no-roots`). The host logs the error
    /// where it finds it; only the cause travels.
    fn user_roots(
        &self,
        base: &Path,
        user_id: &str,
        own_aid: &str,
    ) -> Result<Vec<RunnerRoot>, RootsUnread>;

    /// Whether this person's store is loaded **with keys** — unlocked, in the
    /// sense that matters to a launch: a store loaded without a CEK refuses
    /// every plaintext read, so a desk drawn over it shows a person their
    /// files gone (`TASK-a-roots-failure-is-drawn-as-no-roots`, clause a).
    ///
    /// Asked by [`app_launch`] before it believes a caller's `Some(user_id)`.
    /// What makes the question necessary is that the claim is a name any
    /// caller can pass, threaded from the exchange that opened a session
    /// rather than from the store it opened; the two doors that mint a session
    /// now rekey the resident store as part of the exchange, so this is the
    /// one case that survives them — a rekey that failed — and the seat RFC is
    /// what would delete the question by making the claim a keyed handle.
    fn keys_loaded(&self, user_id: &str) -> bool;

    /// One drive of this person's, by its id, as the sealed store keeps it (RFC-0070) —
    /// what every `files` handle a guest holds on that drive is answered from
    /// (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`).
    ///
    /// **On the host for the reason [`Self::user_roots`] is**: `core/app` may
    /// not reach the object store, and the store's keys are only in the daemon
    /// that unlocked it. `None` is a person whose store is not open on this
    /// device, or a host with no store at all — a guest asking then is told its
    /// files are not open here, never handed a directory to write around them. So
    /// is an id that is no drive's of theirs here.
    ///
    /// [`kotton_schemas::FIRST_DRIVE_ID`] is always the tree in `data`, whatever else carries
    /// that id.
    fn personal_tree(&self, user_id: &str, drive: &str) -> Option<Arc<dyn PersonalTree>>;

    /// What a drive of this person's is, by its id: its name, who keeps it and how many places hold
    /// all of it. `None` where that cannot be said now. Nothing is dialled for it.
    async fn drive_facts(&self, user_id: &str, drive: &str) -> Option<RunnerDriveFacts> {
        let _ = (user_id, drive);
        None
    }

    /// The person's drives on this device that a grant can name, by the names they know them
    /// by: the tree in `data` ([`first_drive`]) where a storage keeps it, then the drives of this
    /// device's own in the order they were made. The first is offered to an app that asks for one.
    /// It may be empty: a person no storage keeps that tree for, whose device keeps none of its own.
    /// Each has a tree here ([`Self::personal_tree`]). A host with no record of either answers the
    /// tree in `data`.
    async fn drives(&self, user_id: &str) -> Vec<NamedDrive> {
        let _ = user_id;
        vec![first_drive()]
    }
}

/// A drive of a person's that a host keeps and that is not added on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingDrive {
    pub id: String,
    pub name: String,
    pub kept_by: RunnerKeeperKind,
    /// As [`RunnerDriveFacts::keeper`].
    pub keeper: Option<String>,
    /// This device still keeps something of it that its host has not shown it holds. For Kotton's
    /// card, and for no app.
    pub keeps_unsent: bool,
    /// The person recovered their identity here from it and has not answered for it since. For
    /// Kotton's card, and for no app.
    pub after_recovery: bool,
}

/// The first drive, the tree in `data`, as a grant names it and as the person knows it.
pub fn first_drive() -> NamedDrive {
    NamedDrive { id: kotton_schemas::FIRST_DRIVE_ID.to_owned(), name: kotton_wire::ipc::FIRST_DRIVE_NAME.to_owned() }
}

/// The drive offered to an app that asks for one: the first of the person's, and the tree in `data`
/// where they have none, which a grant then reaches once a storage keeps it.
fn offered(drives: &[NamedDrive]) -> GrantDrive {
    drives.first().map_or_else(GrantDrive::first, |drive| GrantDrive::One(drive.id.clone()))
}

/// A person's own tree, as the sealed store answers it — the daemon's half of
/// the runner's `FilePort`.
///
/// The verbs of `resource directory` in `interface files`, and `kind` that the
/// sandbox asks to shape a handle — and nothing wider: no mount, no
/// store name, no sealed blob. Every `path` is
/// absolute in the person's tree and was checked against the asking instance's
/// grant before it got here ([`service_files_call`]). A write is sealed,
/// blinded and packable exactly as a `kotton fs write` of the same path is,
/// because it is the same store call.
///
/// **The tree is the person's files and nothing else.** An implementation
/// answers from a namespace that holds no record of the host's own — in
/// `kuserd`, the store's `PERSON_TREE_ROOT`, beside which the membership set
/// and the read marks are kept — so that a grant on `/` is a grant on every
/// file of the person's and on no record of the daemon's. That is what lets
/// [`service_files_call`] check the grant and nothing more.
#[async_trait::async_trait]
pub trait PersonalTree: Send + Sync {
    /// At most `length` bytes of a file from `offset`: fewer only at its end, and none
    /// at or past it.
    async fn read(&self, path: &str, offset: u64, length: u32) -> Result<Vec<u8>, String>;
    /// Create or overwrite a file.
    async fn write(&self, path: &str, data: &[u8]) -> Result<(), String>;
    /// Create a file only where nothing is: `false`, with nothing written, where something is.
    async fn write_new(&self, path: &str, data: &[u8]) -> Result<bool, String> {
        let _ = (path, data);
        Err("this store does not write only where nothing is".to_string())
    }
    /// [`Self::write_new`] a piece at a time, or `None` from a store that takes a file only whole.
    async fn begin_write(&self, path: &str) -> Result<Option<Box<dyn FileSink>>, String> {
        let _ = path;
        Ok(None)
    }
    /// The id of the content of the file at `path`, which [`FileSink::commit_over`] is told to
    /// expect, or `None` where no file is.
    async fn content_id(&self, path: &str) -> Result<Option<String>, String> {
        let _ = path;
        Err("this store names no content".to_string())
    }
    /// Pack what was written whole and is not packed yet, which a listing opens file by file and
    /// refuses past a number of ([`FILES_BETWEEN_PACKS`]). Nothing from a store that does not pack.
    async fn pack(&self) -> Result<(), String> {
        Ok(())
    }
    /// [`Self::write`], keeping the file it replaces as [`Self::delete`] keeps one.
    async fn replace(&self, path: &str, data: &[u8]) -> Result<(), String>;
    /// Delete a file, which is kept; `Err("not found")` when there was none.
    async fn delete(&self, path: &str) -> Result<(), String>;
    /// Delete a folder and what is in it, in one step, each file kept; `Err("not found")`
    /// when there was none.
    async fn delete_dir(&self, path: &str) -> Result<(), String>;
    /// Make an empty folder; `Err("already exists")` when anything is there.
    async fn create_dir(&self, path: &str) -> Result<(), String>;
    /// Call the file or folder at `path` `name`, one name, in the folder it is in, in one step;
    /// `Err("not found")` when nothing is there, `Err("already exists")` when anything has the name,
    /// and [`PATHS_TOO_LONG`](kotton_wire::runner::PATHS_TOO_LONG) when a path, its own or one
    /// beneath it, would be over `longest` bytes.
    async fn rename(&self, path: &str, name: &str, longest: usize) -> Result<(), String>;
    /// At most `limit` of a directory's immediate children, in the order of the bytes of
    /// their names: those after the name `after`, or from the first.
    async fn list(&self, path: &str, after: Option<&str>, limit: usize) -> Result<Vec<RunnerDirEntry>, String>;
    /// Whether `path` names a file, a directory, or nothing.
    async fn kind(&self, path: &str) -> Result<Option<RunnerPathKind>, String>;
    /// The size of the file at `path` and the second it was written, which a write to it changes
    /// and nothing else does. `None` where the host cannot say.
    async fn stamp(&self, path: &str) -> Result<Option<(u64, Option<u64>)>, String> {
        let _ = path;
        Ok(None)
    }
    /// Every file deleted from the tree and still kept, newest first.
    async fn deleted(&self) -> Result<Vec<RunnerDeletedEntry>, String>;
    /// Put deleted files back, each at its place, or under its other name, one name, in the
    /// folder it was deleted from. The ids of those left, whose place is taken or that are no
    /// longer kept.
    async fn put_back(&self, asks: &[RunnerPutBackAsk]) -> Result<Vec<String>, String>;
    /// Let go of deleted files for good. An id that is no longer kept is passed over.
    async fn delete_now(&self, ids: &[String]) -> Result<(), String>;
}

/// A file being written through [`PersonalTree::begin_write`]. Nothing is at its path until it is
/// committed, and dropped before that it leaves nothing there.
#[async_trait::async_trait]
pub trait FileSink: Send {
    /// The next bytes of the file.
    async fn push(&mut self, bytes: &[u8]) -> Result<(), String>;
    /// Put the whole file at its path where nothing is: `false`, with nothing put there, where
    /// something is.
    async fn commit(&mut self) -> Result<bool, String>;
    /// Put the whole file at its path only over the content `expect` names
    /// ([`PersonalTree::content_id`]), and answer the id of what is there after: `None`, with
    /// nothing put there, where other content is there, or none, or a conflict is held. With
    /// `keep_replaced`, what it replaces is kept as [`PersonalTree::delete`] keeps one. The bytes
    /// already there are not written again and nothing is kept.
    async fn commit_over(&mut self, expect: &str, keep_replaced: bool) -> Result<Option<String>, String> {
        let _ = (expect, keep_replaced);
        Err("this store does not write over one content alone".to_string())
    }
}

/// How many files a transfer writes whole between two packing passes: half of what a listing of the
/// store in `kuserd` opens, so that the folder they go to is listed all the while.
pub const FILES_BETWEEN_PACKS: usize = 2048;
/// [`FILES_BETWEEN_PACKS`], of their bytes.
pub const BYTES_BETWEEN_PACKS: u64 = 256 * 1024 * 1024;

/// What the desk may ask, as the daemon's side of its channel (DEC-0045).
///
/// **A separate trait from [`AppHost`] on purpose.** `AppHost` is handed to
/// every app handler in this file; putting a person's name and devices on it would
/// make "who may read them" a question about which call site remembered to check,
/// across a dozen of them. This one is handed only where an occupant's host
/// call is being serviced. [`app_input_event`] and friends are lent it for whichever
/// app they reach, and the daemon answers a desk call from it only for the instance
/// it started as the desk ([`drain_until_result`]).
///
/// Every read is of `person`, whom the desk was started for
/// ([`LongLivedInstance::launched_for`]). A desk's call names nobody, and nobody is
/// guessed for it.
///
/// Errors are [`RunnerAuthError`] rather than `io::Error` because the guest
/// branches on them. Classification is the daemon's job — it is the only side that
/// knows — and this is where it happens.
#[async_trait::async_trait]
pub trait OccupantHost: Send + Sync {
    /// Whether `person` is in: unlocked, with a session that is live. Asked before every
    /// call a desk makes, and a desk whose person is not in is answered nothing.
    fn person_is_in(&self, person: &str) -> bool;

    /// Change what this device calls the person. Empty clears it.
    async fn set_display_name(&self, person: &str, name: &str) -> Result<(), RunnerAuthError>;

    /// Who the person is on this device.
    async fn read_identity(&self, person: &str) -> Result<RunnerIdentity, RunnerAuthError>;

    /// Every device paired to this account.
    ///
    /// On this trait rather than `AppHost` because a device roster is the shape
    /// of the account — who may act as you — and "who can read that" should be
    /// answered by which host was handed over, not by which call site
    /// remembered to check.
    async fn list_devices(&self, person: &str) -> Result<Vec<RunnerPairedDevice>, String>;

    /// Every browser admitted for this person, oldest first.
    ///
    /// On this trait for the reason `list_devices` is: a browser is paired
    /// *like a device* (DEC-0053), so it is part of who may act as you, and
    /// who may read that is answered by which host was handed over.
    async fn list_browsers(&self, person: &str) -> Result<Vec<RunnerAdmittedBrowser>, String>;

    /// The relay this device is paired with, if one is named (`interface network`).
    ///
    /// On this trait for the same reason `list_devices` is, and with one more:
    /// the address it reports is a `device_config` key in kdeviced's file, and
    /// *who may read it* should be answered by which host was handed over. The
    /// three verbs below are reads and can express nothing else — see
    /// [`RunnerNetworkVerb`](kotton_wire::runner::RunnerNetworkVerb).
    async fn paired_relay(&self, person: &str) -> Result<Option<RunnerRelay>, String>;

    /// Every vault this device has enrolled (`DEC-0068`).
    async fn enrolled_vaults(&self, person: &str) -> Result<Vec<RunnerVault>, String>;

    /// This device's own name and local reachability.
    async fn this_device(&self) -> Result<RunnerThisDevice, String>;

    /// Every relay this person runs, as each card reads it — its key, its
    /// address, and who this desktop told to stand there. A read of the
    /// person's own sealed credentials and record; nothing is dialled.
    async fn operated_relays(&self, person: &str) -> Result<Vec<kotton_wire::runner::RunnerOperatedRelay>, String>;

}

/// Answer one host call that is the **occupant's** to make, or refuse it.
///
/// The surface and files calls are any app's and are answered where the instance is
/// ([`drain_until_result`]). Every other call on this wire is the occupant's: who the person
/// is, their devices and their network. `occupant` is `None` for an instance the daemon did
/// not start as the desk. One of those calls from it is a frame its guest's world cannot
/// produce, so it returns `Err`, which drops the instance, rather than a reply that lets it
/// continue. With it is the person the instance was launched for, whom every answer is about.
async fn service_host_call(
    call: RunnerHostCall,
    occupant: Option<(&dyn OccupantHost, &str)>,
) -> io::Result<RunnerHostReply> {
    let Some((host, person)) = occupant else {
        return Err(io::Error::other(
            "a guest that is not the occupant raised an occupant call; its linker has no \
             such interface, so the runner emitted a frame it could not have been asked for",
        ));
    };
    let verb = match call {
        RunnerHostCall::Auth { verb } => verb,
        RunnerHostCall::Network { verb } => {
            let reply = match verb {
                RunnerNetworkVerb::PairedRelay => match host.paired_relay(person).await {
                    Ok(relay) => RunnerHostReply::NetworkRelay { relay },
                    Err(message) => RunnerHostReply::NetworkFailed { message },
                },
                RunnerNetworkVerb::OperatedRelays => match host.operated_relays(person).await {
                    Ok(relays) => RunnerHostReply::NetworkOperatedRelays { relays },
                    Err(message) => RunnerHostReply::NetworkFailed { message },
                },
                RunnerNetworkVerb::EnrolledVaults => match host.enrolled_vaults(person).await {
                    Ok(vaults) => RunnerHostReply::NetworkVaults { vaults },
                    Err(message) => RunnerHostReply::NetworkFailed { message },
                },
                RunnerNetworkVerb::ThisDevice => match host.this_device().await {
                    Ok(device) => RunnerHostReply::NetworkDevice { device },
                    Err(message) => RunnerHostReply::NetworkFailed { message },
                },
            };
            return Ok(reply);
        }
        RunnerHostCall::Devices { verb } => {
            let reply = match verb {
                RunnerDeviceVerb::ListDevices => match host.list_devices(person).await {
                    Ok(devices) => RunnerHostReply::Devices { devices },
                    Err(message) => RunnerHostReply::DeviceFailed { message },
                },
                RunnerDeviceVerb::ListBrowsers => match host.list_browsers(person).await {
                    Ok(browsers) => RunnerHostReply::Browsers { browsers },
                    Err(message) => RunnerHostReply::DeviceFailed { message },
                },
            };
            return Ok(reply);
        }
        other @ (RunnerHostCall::Surface { .. } | RunnerHostCall::Files { .. } | RunnerHostCall::Instance { .. }) => {
            return Err(io::Error::other(format!(
                "a call answered where its instance is reached the occupant's host: {}",
                unasked(&other)
            )))
        }
    };
    let reply = match verb {
        RunnerAuthVerb::ReadIdentity => match host.read_identity(person).await {
            Ok(identity) => RunnerHostReply::AuthIdentityRead { identity },
            Err(error) => RunnerHostReply::AuthFailed { error },
        },
        RunnerAuthVerb::SetDisplayName { name } => match host.set_display_name(person, &name).await {
            Ok(()) => RunnerHostReply::AuthDisplayNameSet,
            Err(error) => RunnerHostReply::AuthFailed { error },
        },
    };
    Ok(reply)
}

/// What a running instance may do in its person's drives, as the daemon recorded
/// it at spawn: whose drives, and the `files` grants the instance holds.
///
/// **The daemon's own record of the grant, not the runner's word.** A `files`
/// frame names a drive by a number and an absolute path the sandbox resolved
/// under a handle — but the frame comes from the process that runs
/// untrusted code, so every frame is held to this, the drive and the path.
///
/// **The number is this instance's and no one else's.** The instance is told a drive's number when it
/// asks for its drives ([`Self::drives`]), and the drive's id goes nowhere from here. A number
/// it was never told names nothing.
pub(crate) struct PersonalReach {
    /// Whose drives.
    user_id: String,
    /// The `files` grants this instance holds, each checked whole ([`grant_check`]).
    held: Held,
    /// The ids of the drives it was told of, each at the number it was told it by. It only grows.
    told: std::sync::Mutex<Vec<String>>,
}

/// `path` as the store resolves it, which is what a grant is asked about.
pub(crate) fn in_the_tree(path: &str) -> String {
    format!("/{}", kotton_schemas::to_object_key(path))
}

impl PersonalReach {
    /// The reach an instance started for `user_id` with `held` has, or `None` for one
    /// started for nobody.
    pub(crate) fn of(user_id: Option<&str>, held: Held) -> Option<Self> {
        Some(Self { user_id: user_id?.to_owned(), held: held.of_files(), told: Default::default() })
    }

    /// The same grants, for a transfer that outlasts the call it was asked in. It names no drive.
    pub(crate) fn for_a_transfer(&self) -> Self {
        Self { user_id: self.user_id.clone(), held: self.held.clone(), told: Default::default() }
    }

    /// `grants` in the drives of `user_id`, where the first drive has been told as 0.
    #[cfg(test)]
    pub(crate) fn granting(user_id: &str, grants: Vec<CapabilityGrant>) -> Self {
        let reach = Self::of(Some(user_id), grants.into()).unwrap();
        assert_eq!(reach.number_of(kotton_schemas::FIRST_DRIVE_ID), 0);
        reach
    }

    /// `grants` in the drives of `user_id`, each until the second `until`.
    #[cfg(test)]
    pub(crate) fn until(user_id: &str, grants: Vec<CapabilityGrant>, until: i64) -> Self {
        Self::of(Some(user_id), Held::until(grants, until)).unwrap()
    }

    /// Whose drives.
    pub(crate) fn person(&self) -> &str {
        &self.user_id
    }

    /// What this instance names `drive` by.
    pub(crate) fn number_of(&self, drive: &str) -> u32 {
        let mut told = self.told.lock().unwrap();
        let at = told.iter().position(|id| id == drive).unwrap_or_else(|| {
            told.push(drive.to_owned());
            told.len() - 1
        });
        u32::try_from(at).unwrap_or(u32::MAX)
    }

    /// The id of the drive this instance was told of as `number`.
    pub(crate) fn drive(&self, number: u32) -> Option<String> {
        self.told.lock().unwrap().get(usize::try_from(number).ok()?).cloned()
    }

    /// Those of `drives` that a grant of this instance's reaches now, and what of each.
    pub(crate) fn drives(&self, drives: &[NamedDrive]) -> Vec<RunnerDrive> {
        let reached = |drive: &NamedDrive| {
            let mut granted: Vec<RunnerGrantedPath> = Vec::new();
            for path in self.paths_in(&drive.id) {
                if granted.iter().any(|held| held.path == path) {
                    continue;
                }
                let held = |kind| self.allows(&kind, &drive.id, &path);
                let (readable, writable) = (held(CapabilityKind::Read), held(CapabilityKind::Write));
                if readable || writable {
                    granted.push(RunnerGrantedPath { path, readable, writable });
                }
            }
            (!granted.is_empty()).then(|| RunnerDrive { number: self.number_of(&drive.id), granted })
        };
        drives.iter().filter_map(reached).collect()
    }

    /// The paths granted in `drive`, each as the store resolves it.
    fn paths_in(&self, drive: &str) -> Vec<String> {
        let asked = GrantDrive::One(drive.to_owned());
        let path_of = |grant: &CapabilityGrant| match &grant.target {
            CapabilityTarget::Vfs { drive, path } if drive.covers(&asked) => Some(in_the_tree(path)),
            _ => None,
        };
        self.held.at(grant_check::now()).filter_map(path_of).collect()
    }

    pub(crate) fn allows(&self, kind: &CapabilityKind, drive: &str, path: &str) -> bool {
        let target = CapabilityTarget::Vfs { drive: GrantDrive::One(drive.to_owned()), path: path.to_string() };
        self.held.allows(kind, &target, grant_check::now())
    }

    /// Whether a grant writes every drive of the person's, one made after it among them. A grant on
    /// each drive there is now does not.
    pub(crate) fn writes_every_drive(&self) -> bool {
        let every = CapabilityTarget::Vfs { drive: GrantDrive::All, path: "/".to_owned() };
        self.held.allows(&CapabilityKind::Write, &every, grant_check::now())
    }

    /// `waiting`, by this instance's numbers, where a grant writes every drive, and otherwise none.
    fn waiting(&self, waiting: Vec<WaitingDrive>) -> Vec<RunnerAvailableDrive> {
        if !self.writes_every_drive() {
            return Vec::new();
        }
        let told = |drive: WaitingDrive| RunnerAvailableDrive {
            number: self.number_of(&drive.id),
            name: drive.name,
            kept_by: drive.kept_by,
            keeper: drive.keeper,
        };
        waiting.into_iter().map(told).collect()
    }

    /// Whether a grant reaches something in `drive`.
    fn reaches(&self, drive: &str) -> bool {
        !self.paths_in(drive).is_empty()
    }

    /// Whether `path`, as the store will resolve it, is one of the paths granted in `drive`, and not
    /// one inside it.
    pub(crate) fn is_granted_itself(&self, drive: &str, path: &str) -> bool {
        self.paths_in(drive).iter().any(|granted| granted == path)
    }

    /// The most bytes a path in `drive` on a frame of this instance's may be: [`MAX_FILE_PATH`], the
    /// app's, beneath the longest path it was granted there. The root is not the app's to count,
    /// so a path is refused at one length whatever folder the person chose.
    pub(crate) fn longest_path(&self, drive: &str) -> usize {
        let beneath = |root: &String| if root == "/" { root.len() } else { root.len() + "/".len() };
        self.paths_in(drive).iter().map(beneath).max().unwrap_or(0) + MAX_FILE_PATH
    }
}

/// As many of `entries` as one listing may carry, and whether any are left: `limit` of them,
/// and no more than keep the frame that carries them within [`MAX_FILE_READ`]. `reply` is what
/// carries them.
fn listing<T: serde::Serialize>(
    mut entries: Vec<T>,
    limit: usize,
    reply: impl Fn(Vec<T>, bool) -> RunnerHostReply,
) -> io::Result<RunnerHostReply> {
    let encoded = |e: serde_json::Error| io::Error::other(format!("serialize a listing: {e}"));
    let found = entries.len();
    let empty = RunnerMessage { op: RunnerOp::HostReply { reply: reply(vec![], false) } };
    // Its newline, and a comma before every entry but the first.
    let mut bytes = serde_json::to_vec(&empty).map_err(encoded)?.len() + 1;
    let mut fit = 0;
    for entry in entries.iter().take(limit) {
        bytes += serde_json::to_vec(entry).map_err(encoded)?.len() + usize::from(fit > 0);
        if bytes > MAX_FILE_READ {
            break;
        }
        fit += 1;
    }
    if fit == 0 && found > 0 {
        return Ok(RunnerHostReply::FileFailed {
            message: format!("over the limit: one name here is longer than the {MAX_FILE_READ} bytes a listing may be"),
        });
    }
    entries.truncate(fit);
    Ok(reply(entries, fit < found))
}

/// What answers a `files` call that the grant allows.
#[async_trait::async_trait]
pub(crate) trait FilesOf: Sync {
    /// The tree of `drive`, an id ([`AppHost::personal_tree`]).
    fn tree(&self, person: &str, drive: &str) -> Option<Arc<dyn PersonalTree>>;
    /// What `drive` is ([`AppHost::drive_facts`]).
    async fn facts(&self, person: &str, drive: &str) -> Option<RunnerDriveFacts>;
    /// Say that the person is done with a file. Whether this app has it open outside
    /// ([`Started::done_outside`]).
    fn done_outside(&self, drive: &str, path: &str) -> bool;
    /// Whether the person has the file at `path`, or one beneath it, open outside through any app
    /// ([`Started::holds_outside`]).
    fn holds_outside(&self, drive: &str, path: &str) -> bool;
}

/// The drives as `host` has them, for the app `started` is a start of.
pub(crate) struct FilesAt<'a> {
    pub(crate) host: &'a dyn AppHost,
    pub(crate) started: &'a Started,
}

#[async_trait::async_trait]
impl FilesOf for FilesAt<'_> {
    fn tree(&self, person: &str, drive: &str) -> Option<Arc<dyn PersonalTree>> {
        self.host.personal_tree(person, drive)
    }
    async fn facts(&self, person: &str, drive: &str) -> Option<RunnerDriveFacts> {
        self.host.drive_facts(person, drive).await
    }
    fn done_outside(&self, drive: &str, path: &str) -> bool {
        self.started.done_outside(drive, path)
    }
    fn holds_outside(&self, drive: &str, path: &str) -> bool {
        self.started.holds_outside(drive, path)
    }
}

/// Answer one `files` verb for a running instance, from a drive of its person's in the sealed
/// store (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`).
///
/// **Serviced where the instance is**, like the surface verbs: whose tree and
/// which grant are facts about the instance ([`PersonalReach`]), not about the
/// frame.
///
/// Two ways to be stopped, and only one of them is an answer:
///
/// - **A path the grant does not cover** is answered, as `permission denied`.
///   The sandbox's handles cannot produce one, so it means either a runner
///   that escaped, or a grant that lapsed between the sandbox minting a handle
///   and this call — and the second is an ordinary refusal a guest can be
///   told.
/// - **A `files` frame from an instance launched for nobody** is not answered;
///   it returns `Err`, which drops the instance. The runner builds no file
///   port without a person's tree, so a frame from one is a runner emitting a
///   call it could not have been asked for — a bug in the confinement
///   boundary, which fails loudly rather than being serviced.
///
/// `number` is what the frame names the drive by. One this instance was not told is
/// answered `permission denied`, as a path outside the grant is.
///
/// `files` is where a person's drives are found ([`FilesOf`]), so that a test can hand one in
/// without a host.
pub(crate) async fn service_files_call(
    verb: RunnerFileVerb,
    number: u32,
    reach: Option<&PersonalReach>,
    files: &dyn FilesOf,
) -> io::Result<RunnerHostReply> {
    let Some(reach) = reach else {
        return Err(io::Error::other(
            "an instance launched for nobody raised a files call; its runner holds no file \
             port, so it emitted a frame it could not have been asked for",
        ));
    };
    let refused = |message: String| Ok(RunnerHostReply::FileFailed { message });
    let Some(drive) = reach.drive(number) else {
        tracing::warn!(number, "a files call named a drive this instance was not told of; refused");
        return refused("permission denied: this app was not given that drive".to_string());
    };
    let (path, kinds): (&str, &[CapabilityKind]) = match &verb {
        RunnerFileVerb::Read { path, .. } | RunnerFileVerb::List { path, .. } => (path, &[CapabilityKind::Read]),
        RunnerFileVerb::Write { path, .. }
        | RunnerFileVerb::Replace { path, .. }
        | RunnerFileVerb::Delete { path }
        | RunnerFileVerb::DeleteDir { path }
        | RunnerFileVerb::CreateDir { path }
        | RunnerFileVerb::Rename { path, .. }
        | RunnerFileVerb::CloseOutside { path } => (path, &[CapabilityKind::Write]),
        // Asked once per grant target to shape a handle, and a target granted
        // write alone is still a handle.
        RunnerFileVerb::Kind { path } => (path, &[CapabilityKind::Read, CapabilityKind::Write]),
        // Of the whole of a drive and nothing less, so a grant on a folder says nothing of it.
        RunnerFileVerb::Drive => ("/", &[CapabilityKind::Read, CapabilityKind::Write]),
        // What was deleted is in no folder, so a grant on one does not reach it.
        RunnerFileVerb::ListDeleted { .. } => ("/", &[CapabilityKind::Read]),
        RunnerFileVerb::PutBack { .. } | RunnerFileVerb::DeleteNow { .. } => {
            ("/", &[CapabilityKind::Read, CapabilityKind::Write])
        }
    };
    fn other_names(asks: &[RunnerPutBackAsk]) -> impl Iterator<Item = &String> {
        asks.iter().filter_map(|ask| ask.other_name.as_ref())
    }
    // The sandbox host refuses each of these to the app first. The runner is where the app's
    // code runs, so what it sent is measured here whatever it says of itself, and before
    // anything is made of it.
    let over = match &verb {
        RunnerFileVerb::Read { length, .. } if *length as usize > MAX_FILE_READ => {
            Some(format!("one read may ask for {MAX_FILE_READ} bytes"))
        }
        RunnerFileVerb::List { limit, .. } | RunnerFileVerb::ListDeleted { limit, .. } if !(1..=MAX_FILE_LISTING).contains(&(*limit as usize)) => {
            Some(format!("one listing may ask for 1 to {MAX_FILE_LISTING} entries"))
        }
        RunnerFileVerb::List { after: Some(name), .. } if name.len() > MAX_FILE_PATH => {
            Some(format!("a path may be {MAX_FILE_PATH} bytes"))
        }
        RunnerFileVerb::PutBack { asks: files } if files.len() > MAX_FILE_LISTING => {
            Some(format!("one call may name {MAX_FILE_LISTING} deleted files"))
        }
        RunnerFileVerb::DeleteNow { ids: files } if files.len() > MAX_FILE_LISTING => {
            Some(format!("one call may name {MAX_FILE_LISTING} deleted files"))
        }
        RunnerFileVerb::PutBack { asks } if other_names(asks).any(|name| name.len() > MAX_FILE_PATH) => {
            Some(format!("a path may be {MAX_FILE_PATH} bytes"))
        }
        _ if path.len() > reach.longest_path(&drive) => Some(format!("a path may be {MAX_FILE_PATH} bytes")),
        _ => None,
    };
    if let Some(over) = over {
        return refused(format!("over the limit: {over}"));
    }
    // **The path checked is the path the store will resolve.** The store
    // canonicalises with `to_object_key`, which reads `\` as a separator
    // before it resolves `..`; the grant predicate normalises on `/` alone. So
    // the frame's string is canonicalised here by the store's own rule, and it
    // is that canonical string the grant is asked about and the store is
    // handed — `/documents/..\..\photos` is checked as `/photos`, which is
    // what it would have read.
    //
    // **No `.kotton` refusal, and no refusal of `/network` either.** The tree
    // is rooted in the store at `PERSON_TREE_ROOT` and the daemon's own
    // records lie outside it, so there is no path this could be handed that
    // reaches them; a check on a name would be a guard made necessary only by
    // the records being reachable, and they are not
    // (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`,
    // the assessor's forged member).
    let path = in_the_tree(path);
    let allowed = |kind| reach.allows(kind, &drive, &path);
    let covered = match &verb {
        RunnerFileVerb::Kind { .. } | RunnerFileVerb::Drive => kinds.iter().any(allowed),
        _ => kinds.iter().all(allowed),
    };
    if !covered {
        tracing::warn!(
            %path,
            "a files call named a path this instance's grant does not cover; refused"
        );
        return refused(format!("permission denied: {path} is outside this app's grant"));
    }
    // What was granted is the person's to delete and to rename, and not what is in it.
    if matches!(verb, RunnerFileVerb::DeleteDir { .. } | RunnerFileVerb::Rename { .. }) && reach.is_granted_itself(&drive, &path) {
        return refused(format!("permission denied: {path} is itself what this app was granted"));
    }
    if let RunnerFileVerb::Rename { name, .. } = &verb {
        let folder = path.rfind('/').map_or(0, |slash| slash + 1);
        if !kotton_schemas::is_one_name(name) {
            return refused("permission denied: a file or a folder is called one name in the folder it is in".to_string());
        }
        // Its own path here, before the tree is asked, and each beneath it by the tree.
        if folder + name.len() > reach.longest_path(&drive) {
            return refused(kotton_wire::runner::PATHS_TOO_LONG.to_string());
        }
        // What another program saves comes back to the path it was opened at.
        if files.holds_outside(&drive, &path) {
            return refused(kotton_wire::runner::OPEN_ELSEWHERE.to_string());
        }
    }
    if verb == RunnerFileVerb::Drive {
        return Ok(match files.facts(&reach.user_id, &drive).await {
            // The app's process is given neither count of what a pass kept back.
            Some(facts) => RunnerHostReply::FileDrive { facts: RunnerDriveFacts { kept_back: Default::default(), ..facts } },
            None => RunnerHostReply::FileFailed { message: "what this drive is cannot be said now".to_string() },
        });
    }
    let Some(tree) = files.tree(&reach.user_id, &drive) else {
        return refused("this person's files are not open on this device".to_string());
    };
    let done = |answer| match answer {
        Ok(()) => RunnerHostReply::FileDone,
        Err(message) => RunnerHostReply::FileFailed { message },
    };
    Ok(match verb {
        RunnerFileVerb::Read { offset, length, .. } => match tree.read(&path, offset, length).await {
            Ok(data) => RunnerHostReply::FileContent { data },
            Err(message) => RunnerHostReply::FileFailed { message },
        },
        RunnerFileVerb::Write { data, .. } => done(tree.write(&path, &data).await),
        RunnerFileVerb::Replace { data, .. } => done(tree.replace(&path, &data).await),
        RunnerFileVerb::Delete { .. } => done(tree.delete(&path).await),
        RunnerFileVerb::DeleteDir { .. } => done(tree.delete_dir(&path).await),
        RunnerFileVerb::CreateDir { .. } => done(tree.create_dir(&path).await),
        RunnerFileVerb::Rename { name, .. } => done(tree.rename(&path, &name, reach.longest_path(&drive)).await),
        // One more than is asked for, which says whether the page is the last.
        RunnerFileVerb::List { after, limit, .. } => match tree.list(&path, after.as_deref(), limit as usize + 1).await {
            Ok(entries) => {
                listing(entries, limit as usize, |entries, more| RunnerHostReply::FileEntries { entries, more })?
            }
            Err(message) => RunnerHostReply::FileFailed { message },
        },
        RunnerFileVerb::Kind { .. } => match tree.kind(&path).await {
            Ok(kind) => RunnerHostReply::FileKind { kind },
            Err(message) => RunnerHostReply::FileFailed { message },
        },
        RunnerFileVerb::ListDeleted { after, limit } => {
            let mut entries = match tree.deleted().await {
                Ok(entries) => entries,
                Err(message) => return refused(message),
            };
            if let Some(after) = after {
                let Some(at) = entries.iter().position(|file| file.id == after) else {
                    return refused("not found".to_string());
                };
                entries.drain(..=at);
            }
            listing(entries, limit as usize, |entries, more| RunnerHostReply::FileDeleted { entries, more })?
        }
        RunnerFileVerb::PutBack { asks } if !other_names(&asks).all(|name| kotton_schemas::is_one_name(name)) => {
            return refused("another name is one name in a folder".to_string())
        }
        RunnerFileVerb::PutBack { asks } => match tree.put_back(&asks).await {
            Ok(ids) => RunnerHostReply::FilesLeft { ids },
            Err(message) => RunnerHostReply::FileFailed { message },
        },
        RunnerFileVerb::DeleteNow { ids } => done(tree.delete_now(&ids).await),
        // Closed after this is answered: the last save may be long in coming back, and every app would wait.
        RunnerFileVerb::CloseOutside { .. } if files.done_outside(&drive, &path) => RunnerHostReply::FileDone,
        RunnerFileVerb::CloseOutside { .. } => return refused("not open outside".to_string()),
        RunnerFileVerb::Drive => unreachable!("answered above"),
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build the path where an app's compiled WASM is stored.
fn wasm_path_for(base: &Path, app_id: &str) -> PathBuf {
    base.join("apps").join(app_id).join("app.wasm")
}

/// Build the path where an app's manifest TOML is stored.
fn manifest_path_for(base: &Path, app_id: &str) -> PathBuf {
    base.join("apps").join(app_id).join("manifest.toml")
}

/// The folder of the app that ships with Kotton as `app_id`, where one does: `<app_id>/`
/// beside the daemon, in `apps`, holding `manifest.toml` and `app.wasm`. Nothing else is asked
/// whether it ships, and an id that is no app's names no folder.
async fn shipped(apps: &Path, app_id: &str) -> Option<PathBuf> {
    let id = kotton_schemas::AppId::new(app_id).ok()?;
    let dir = apps.join(id.as_str());
    fs::metadata(&dir).await.is_ok_and(|m| m.is_dir()).then_some(dir)
}

/// Refuse to install over an app that ships with Kotton: what opens under its id is the one
/// beside the daemon.
async fn refuse_over_a_shipped_app(apps: &Path, app_id: &str) -> io::Result<()> {
    match shipped(apps, app_id).await {
        Some(_) => Err(io::Error::other(format!(
            "install refused: {app_id} ships with Kotton, and nothing is installed under its id"
        ))),
        None => Ok(()),
    }
}

/// The manifest of the app that ships as `app_id` in `dir`, as written and as read. Refused
/// where it names another app: its grants are under the id it is opened by.
async fn shipped_manifest(dir: &Path, app_id: &str) -> io::Result<(String, AppManifest)> {
    let path = dir.join("manifest.toml");
    let toml = fs::read_to_string(&path)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let manifest = AppManifest::from_toml(&toml)
        .map_err(|e| io::Error::other(format!("parse manifest for {app_id}: {e}")))?;
    if manifest.app_id() != app_id {
        return Err(io::Error::other(format!(
            "{} is the manifest of {}, and not of {app_id}",
            path.display(),
            manifest.app_id()
        )));
    }
    Ok((toml, manifest))
}

/// What runs as an app: one the person installed, or one that ships with Kotton.
struct AppBody {
    /// Empty for an installed bundle, which has nothing to run.
    wasm_path: String,
    /// The folder it ships in, or `None` for one the person installed.
    ships_in: Option<PathBuf>,
    /// Whether it is installed under an id that ships with Kotton too.
    over_a_shipped_one: bool,
}

impl AppBody {
    /// What opens as `app_id` for the person `user_db` is of. **Every start of an app takes its
    /// body from here**: a launch, whatever asked for it, and a message.
    ///
    /// The desk opens what ships with Kotton, and nothing else (`for_the_desk`). An id that is
    /// installed and ships too opens neither, whoever asks: the person chooses, by uninstalling
    /// the installed one, which takes the grants that were given to it.
    async fn to_open(user_db: &Arc<SqlitePool>, apps: &Path, app_id: &str, for_the_desk: bool) -> io::Result<Self> {
        let body = Self::of(user_db, apps, app_id).await?;
        if body.over_a_shipped_one {
            let refused = installed_and_ships(app_id);
            tracing::warn!(%app_id, "{refused}");
            return Err(refused);
        }
        if for_the_desk && body.ships_in.is_none() {
            return Err(io::Error::other(format!(
                "{app_id} does not ship with Kotton, and the desk opens only an app that does"
            )));
        }
        Ok(body)
    }

    /// Whose the grants recorded under `app_id` are: the installed app's where one is, and
    /// otherwise the one's that ships. To run it, [`Self::to_open`].
    async fn of(user_db: &Arc<SqlitePool>, apps: &Path, app_id: &str) -> io::Result<Self> {
        let ships_in = shipped(apps, app_id).await;
        match (ardb::get_wasm_path(user_db, app_id).await?, ships_in) {
            (Some(wasm_path), ships) => {
                Ok(Self { wasm_path, ships_in: None, over_a_shipped_one: ships.is_some() })
            }
            (None, Some(dir)) => Ok(Self {
                wasm_path: dir.join("app.wasm").to_string_lossy().into_owned(),
                ships_in: Some(dir),
                over_a_shipped_one: false,
            }),
            (None, None) => Err(io::Error::other(format!("app not found: {app_id}"))),
        }
    }

    /// Its manifest, as written and as read, from beside the body that runs.
    async fn manifest(&self, base: &Path, app_id: &str) -> io::Result<(String, AppManifest)> {
        if let Some(dir) = &self.ships_in {
            return shipped_manifest(dir, app_id).await;
        }
        let toml = fs::read_to_string(manifest_path_for(base, app_id)).await?;
        let manifest = AppManifest::from_toml(&toml)
            .map_err(|e| io::Error::other(format!("parse manifest for {app_id}: {e}")))?;
        Ok((toml, manifest))
    }

    /// What the person approved for it: the approval its install recorded, or, for one that
    /// ships and so has no install, the grants of theirs that stand for its id.
    /// What does not read is an error, and the app does not open.
    async fn approved(&self, user_db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Vec<CapabilityGrant>> {
        match self.ships_in {
            Some(_) => standing_grants(user_db, app_id).await,
            None => approved_for(user_db, app_id).await,
        }
    }
}

/// Why an id that is installed and ships with Kotton too opens nothing, and what to do.
fn installed_and_ships(app_id: &str) -> io::Error {
    io::Error::other(format!(
        "{app_id} is installed and also ships with Kotton, so neither opens: uninstall the \
         installed one with `kotton app rm {app_id}` to use the one that ships"
    ))
}

/// What the envelopes issued to `app_id` grant: each that names it and is not revoked. Each
/// envelope is checked whole when the app is started ([`grant_check`]).
async fn standing_grants(user_db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Vec<CapabilityGrant>> {
    let (envelopes, taken_back) = envelopes_of(user_db, app_id).await?;
    let stands = |e: &GrantEnvelope| e.app_id.as_deref() == Some(app_id) && !taken_back.contains(&e.id);
    Ok(envelopes.into_iter().filter(stands).flat_map(|e| e.grants).collect())
}

/// The envelopes stored for `app_id`, and the ids of those the person took back. Neither is
/// taken for empty where it does not read: with no envelopes the app would be held to its
/// approval alone, and what was taken back since is said only by these two.
async fn envelopes_of(user_db: &SqlitePool, app_id: &str) -> io::Result<(Vec<GrantEnvelope>, std::collections::HashSet<String>)> {
    let envelopes = grant_db::get_envelopes_for_app(user_db, app_id).await?;
    let mut taken_back = std::collections::HashSet::new();
    for envelope in &envelopes {
        let was = grant_db::is_revoked(user_db, &envelope.id).await.map_err(|e| {
            io::Error::other(format!("the record of what you took back from {app_id} could not be read: {e}"))
        })?;
        if was {
            taken_back.insert(envelope.id.clone());
        }
    }
    Ok((envelopes, taken_back))
}

/// The ids of those of `envelopes` that are good for a number of openings. A record of how long
/// one lasts that does not read is an error, and is not taken for one that lasts.
async fn counted_of(user_db: &SqlitePool, app_id: &str, envelopes: &[GrantEnvelope]) -> io::Result<Vec<String>> {
    let mut counted = Vec::new();
    for envelope in envelopes {
        let kind = grant_db::lifetime_kind(user_db, &envelope.id).await.map_err(|e| {
            io::Error::other(format!("the record of how long what you gave {app_id} lasts could not be read: {e}"))
        })?;
        if kind.as_deref() == Some("uses") {
            counted.push(envelope.id.clone());
        }
    }
    Ok(counted)
}

/// The path of the database an earlier build named for an app. Nothing here writes one.
fn app_data_path_for(base: &Path, app_id: &str) -> PathBuf {
    base.join("app_data").join(format!("{app_id}.db"))
}

/// Remove an app's database and the files SQLite keeps beside it. One that is not there is
/// removed already.
async fn remove_app_data(base: &Path, app_id: &str) -> io::Result<()> {
    let db = app_data_path_for(base, app_id);
    for beside in ["", "-wal", "-shm", "-journal"] {
        let mut file = db.clone().into_os_string();
        file.push(beside);
        match fs::remove_file(&file).await {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(io::Error::other(format!("could not remove the data of {app_id}: {e}")));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether the app installed under `app_id` is signed by `publisher`: its manifest, as it is
/// on disk, names that key and carries that key's signature over itself and the body beside
/// it. A file that is missing or does not read is not signed by anyone.
async fn installed_is_signed_by(base: &Path, app_id: &str, publisher: &str) -> bool {
    let Ok(manifest_toml) = fs::read_to_string(manifest_path_for(base, app_id)).await else {
        return false;
    };
    let Ok(code) = fs::read(wasm_path_for(base, app_id)).await else {
        return false;
    };
    let Ok(manifest) = AppManifest::from_toml(&manifest_toml) else {
        return false;
    };
    match (&manifest.publisher_did, &manifest.publisher_signature) {
        (Some(did), Some(signature)) => {
            did == publisher && crate::app_signature::verify(did, signature, &manifest_toml, &code).is_ok()
        }
        _ => false,
    }
}

/// Current UTC timestamp as an ISO 8601 / RFC 3339 string.
fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

/// A persistent `kotton-runner` process used by `AppKind::LongLived` apps.
///
/// The process is started with `--long-lived`; initialization is sent as a
/// newline-terminated JSON line, then subsequent messages use `RunnerMessage`.
pub struct LongLivedInstance {
    /// Written by [`Self::write`] alone, so that every frame is one [`runner_frame`] capped.
    stdin: tokio::io::BufWriter<RunnerStdin>,
    pub stdout: BufReader<RunnerStdout>,
    child: RunnerChild,
    /// Whom this was started for, the surfaces it holds, and whether it is over. Kept apart from
    /// the instance, so that ending it waits on nothing the instance is doing.
    pub(crate) started: Arc<Started>,
    /// The app this instance is running, for `SurfaceOpen`'s private
    /// `handle -> app` record on `kuserd`'s side of the compositor wire.
    pub app_id: String,
    /// The name the host draws in the frame — `manifest.app.name`, as the
    /// install prompt showed it. Held rather than re-derived so that a surface
    /// created from an input handler is framed with the same words as the one
    /// created at launch, and so that an input path with no manifest in scope
    /// does not have to invent one.
    pub title: String,
    /// Whether the daemon started this instance as the desk (`input.occupant`), which
    /// [`launch_desk`] alone does.
    ///
    /// **Not the authority — the audit.** The authority is that an undesignated
    /// guest has no `layer-surface` import and therefore cannot ask for a
    /// `Background` or a `Panel` at all. This field is what lets the daemon
    /// notice a runner emitting a frame its world cannot make, which is a bug in
    /// the confinement boundary and must fail loudly rather than be serviced —
    /// the rule `RunnerHostCall::Auth` already states.
    pub designated: bool,
    /// Whether this instance was launched for a person, so that its `files` calls
    /// have a tree to be answered from (`RunnerInput::for_a_person`).
    pub for_a_person: bool,
    /// Whose drives this instance's `files` calls are answered from, and the
    /// grants they are checked against — `None` for an instance launched for
    /// nobody. See [`PersonalReach`].
    pub(crate) personal: Option<PersonalReach>,
    /// The windows this instance has been **shown**, in the order it was shown them
    /// (RFC-0087 stage 3b).
    ///
    /// The designated app's names for other apps' windows: the id it is given is the
    /// position in this list plus one, and `raise-window` resolves an id back through it.
    /// So the id is scoped to this instance by construction — it means nothing to anybody
    /// else, it names nothing about the app or the person, and it dies when the instance
    /// does. A `HashMap<u64, SurfaceHandle>` would say the same thing with a second field
    /// for the counter; the vector *is* the counter.
    ///
    /// **Append-only, and never re-keyed.** A window that closes keeps its slot rather than
    /// freeing it, because a reused id would come back pointing at a different window —
    /// which is stage 3a's ordinal defect one level up, and the version of it that would
    /// send a person's click to somebody else's window. It grows by one per window this
    /// instance is ever shown; nothing in the tree opens windows in a loop, and the bound
    /// is a note in the RFC rather than a cap, because a cap here would mean a designated
    /// app that stops being able to name new windows while the person keeps opening them.
    pub windows_shown: Vec<kotton_wire::SurfaceHandle>,
}

/// **The parts of a running instance the surface verbs read — and the whole of them.**
///
/// [`service_surface_call`] answers five verbs and touches five fields. It does not touch
/// the child process, its pipes, the mount it was launched with, or anything else a
/// [`LongLivedInstance`] carries — so taking the whole instance was taking a **running
/// process** as an argument to a function about a list of handles.
///
/// That is why `surface.close`'s ownership audit was never tested: the audit is four lines
/// over `surfaces`, and reaching it meant spawning a runner. Borrowing the five fields
/// instead is what lets the audit be stated against a `Vec` and a recording host, in this
/// crate's own tests, with no process anywhere — see
/// `host_call_tests::a_surface_verb_is_refused_on_a_handle_the_instance_does_not_hold`.
///
/// A borrow rather than an owned copy, because `Create` and `Close` **change** the list and
/// the cap is counted on it: a copy would be a second answer to *how many does this one
/// hold*, which is the one thing [`Started`] says must not exist.
pub(crate) struct InstanceSurfaces<'a> {
    /// Every surface this instance holds — appended to by `Create`, removed from by
    /// `Close`, and what every ownership audit here resolves against.
    pub(crate) surfaces: &'a mut Vec<kotton_wire::SurfaceHandle>,
    /// The windows this instance has been shown, which is what an id from `RaiseWindow`
    /// resolves through.
    pub(crate) windows_shown: &'a mut Vec<kotton_wire::SurfaceHandle>,
    /// Who is asking — for the private `handle -> app` record a new surface makes, and for
    /// the log. Never told to the compositor (RFC-0087).
    pub(crate) app_id: &'a str,
    /// The name the host draws in a new surface's frame: `manifest.app.name`, as the
    /// install prompt showed it.
    pub(crate) title: &'a str,
    /// Whether this instance is the desk — the *audit*, not the authority. See
    /// [`LongLivedInstance::designated`].
    pub(crate) designated: bool,
}

impl LongLivedInstance {
    /// This instance, as the surface verbs see it.
    ///
    /// One function, so that *which fields a surface verb may read* is a list in one place
    /// rather than whatever the dispatch happens to reach for.
    ///
    /// `held` is [`Started::held`], which is refused once this is over.
    pub(crate) fn surface_view<'a>(&'a mut self, held: &'a mut Vec<SurfaceHandle>) -> InstanceSurfaces<'a> {
        InstanceSurfaces {
            surfaces: held,
            windows_shown: &mut self.windows_shown,
            app_id: &self.app_id,
            title: &self.title,
            designated: self.designated,
        }
    }

    /// Every surface it holds, launch surface first. None once it is over.
    ///
    /// The wait borrows nothing of the instance, whose process handle no two threads share on
    /// Windows.
    pub fn surfaces(&self) -> impl Future<Output = Vec<SurfaceHandle>> + Send + use<> {
        let started = Arc::clone(&self.started);
        async move { started.held().await.map(|held| held.clone()).unwrap_or_default() }
    }

    /// The user this instance was launched for, or `None` for one launched for
    /// nobody.
    ///
    /// The instance is the one place that answer survives the launch, so a
    /// caller that must act for the instance's person after it ends — the
    /// `while_open` sweep when its last surface closes — reads it here rather
    /// than guessing from who is loaded.
    pub fn launched_for(&self) -> Option<&str> {
        self.started.person()
    }
}

/// Hard wall-clock budget for a single `kotton-runner` invocation. A guest that
/// loops forever (or hangs) is killed rather than pinning a core and blocking the
/// key-holding daemon indefinitely (audit H7). Generous so legitimate handlers
/// are never cut off; overridable via `KOTTON_RUNNER_DEADLINE_MS` (ops tuning +
/// tests).
fn runner_deadline() -> Duration {
    std::env::var("KOTTON_RUNNER_DEADLINE_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_secs(30))
}
/// Cap on one frame this process writes to a runner's stdin, its newline included: the
/// input it starts with, an op, or the answer to a call.
///
/// It is no larger than `DAEMON_FRAME_MAX` in `core/wasm/src/limits.rs`, the most a
/// runner reads as one frame, so a frame written is a frame read.
const MAX_RUNNER_STDIN: usize = 16 * 1024 * 1024;
/// Cap on the bytes of a file one read asks for, and on the frame that answers a listing.
pub(crate) const MAX_FILE_READ: usize = 4 * 1024 * 1024;
/// Cap on the entries one listing asks for.
pub(crate) const MAX_FILE_LISTING: usize = 1024;
/// Cap on the bytes of a path an app passes ([`PersonalReach::longest_path`]).
pub const MAX_FILE_PATH: usize = 4096;
/// Cap on the bytes kept of a runner's stderr: all a one-op runner writes, and all
/// a long-lived one writes over its life. The runner passes on at most a quarter
/// of this from its app (`APP_STDERR_MAX`), which leaves room for its own lines.
const MAX_RUNNER_STDERR: u64 = 1024 * 1024;
/// Cap on one logged line of a long-lived runner's stderr. A longer line is logged
/// in pieces of this size. A backtrace's lines are well under it.
const MAX_RUNNER_STDERR_LINE: u64 = 8 * 1024;

/// Read one frame, a line with its newline, from a runner's stdout: `Err` with the cap where it
/// is longer than a frame of its kind may be. The end of the stream is an empty frame.
///
/// Its kind is read from its first bytes ([`RunnerOutput::frame_max_of`]), and no more is read
/// than one byte past the cap of that kind. So what an app costs this process is bounded by
/// what it was given. The runner writes each frame within the same caps, so only a process
/// that is not keeping to them is refused here.
async fn read_frame(stdout: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Result<Vec<u8>, usize>> {
    let mut line = Vec::new();
    stdout.take(FRAME_HEAD as u64).read_until(b'\n', &mut line).await?;
    let most = RunnerOutput::frame_max_of(&line);
    if line.len() == FRAME_HEAD && line.last() != Some(&b'\n') {
        stdout.take((most + 1 - FRAME_HEAD) as u64).read_until(b'\n', &mut line).await?;
    }
    Ok(if line.len() <= most { Ok(line) } else { Err(most) })
}

/// What is said of a runner that wrote a frame over the `most` bytes one of its kind may be.
fn over_stdout(most: usize) -> io::Error {
    io::Error::other(format!("over the limit: kotton-runner wrote a frame of more than {most} bytes and was ended"))
}

/// One frame for a runner's stdin, its newline included, or `None` where it would be over
/// [`MAX_RUNNER_STDIN`].
fn runner_frame(value: &impl serde::Serialize) -> io::Result<Option<Vec<u8>>> {
    let mut line = serde_json::to_vec(value).map_err(|e| io::Error::other(format!("serialize a frame for the runner: {e}")))?;
    line.push(b'\n');
    Ok((line.len() <= MAX_RUNNER_STDIN).then_some(line))
}

/// What is said of `what` where its frame is over [`MAX_RUNNER_STDIN`].
fn over_stdin(what: &str) -> String {
    format!("over the limit: {what} is larger than the {MAX_RUNNER_STDIN} bytes one frame to the runner may be")
}

/// [`runner_frame`] for the input a runner starts with.
fn input_frame(input: &RunnerInput) -> io::Result<Vec<u8>> {
    runner_frame(input)?.ok_or_else(|| io::Error::other(over_stdin("what this app starts with")))
}

/// [`runner_frame`] for an op. It is made before the instance is taken from where it is kept, so an
/// op that cannot be sent leaves the instance as it was.
fn op_frame(op: RunnerOp) -> io::Result<Vec<u8>> {
    let name = op.name();
    runner_frame(&RunnerMessage { op })?.ok_or_else(|| io::Error::other(over_stdin(&format!("this {name} op"))))
}

/// Hand each line of a long-lived runner's stderr to `log`, up to
/// [`MAX_RUNNER_STDERR_LINE`] a line and [`MAX_RUNNER_STDERR`] in all.
///
/// Past the total it says so once and reads on to the end, keeping nothing, because
/// a runner whose stderr nobody reads stops when the pipe is full.
async fn drain_stderr(stderr: impl AsyncRead + Unpin, mut log: impl FnMut(&str)) {
    let mut stderr = BufReader::new(stderr);
    let mut left = MAX_RUNNER_STDERR;
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut stderr).take(MAX_RUNNER_STDERR_LINE).read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(read) if read as u64 > left => break,
            Ok(read) => left -= read as u64,
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end();
        if !text.is_empty() {
            log(text);
        }
    }
    log(&format!(
        "[over the limit: this runner wrote more than {MAX_RUNNER_STDERR} bytes to its standard error, and the rest is dropped]"
    ));
    let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
}

/// The operating-system confinement a `kotton-runner` is spawned under.
///
/// `DEC-0074` rules that a process running a stranger's code is a guest and is
/// confined like one, and
/// `TASK-the-wasm-runner-is-confined-only-by-wasmtime` is why this process is
/// the more exposed of the two callers: `kinferd` parses a file the person
/// chose to install, and this executes code a third party wrote, on every
/// launch of every app.
///
/// **The two sandboxes are different mechanisms, not one mechanism twice.**
/// WASM confines by construction — a guest cannot name a syscall because the
/// linker never provided one. This confines by interception — the runner is
/// native code asking the kernel, and the kernel refuses. They compose, and
/// before this the runner had only the first, so the whole confinement of a
/// guest app rested on one implementation having no escapes.
///
/// # What is granted, and what each line costs
///
/// - the runner's own program, or the `execve` is the first thing denied.
///   **Not on Windows**, where nothing is granted on it: the daemon opens the
///   image as it creates the process, and the runner loads only the system's
///   libraries after. A grant there is an entry written on the file, which a
///   daemon run by an ordinary person cannot write on an installed program;
/// - the component, read-only — the guest's code, which the runner maps;
/// - **nothing to write**, and no folder any other app is given: the runner keeps no file of
///   an app's, so an app's profile names what it runs and nothing else;
/// - **not** the person's own tree. It was granted here, whole and writable,
///   until 2026-09-24, because the runner answered `files` calls with
///   `tokio::fs` against it — which wrote a guest's bytes into the sealed
///   store's backing directory in the clear
///   (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`).
///   The runner now asks the daemon for every file, over the pipe it already
///   holds, and the daemon answers from the store after checking the path
///   against the instance's grant ([`service_files_call`]). So there is
///   nothing here for it to reach, and the grant is gone rather than narrowed:
///   an escaped runner reaches the person's files only through that check;
/// - for the occupant, each root tree it is handed — read, or write where the
///   host handed it writable, which today is nowhere — because a root other
///   than the personal one keeps its tree beside the mount rather than inside
///   it (the comment at the loop below).
///
/// No socket but a private pair — on Linux `socket(2)`, the calls that use a
/// socket, and `io_uring` are refused (`kotton_proc::Profile::nothing`) — and
/// no way for this function to ask for one:
/// `Article VIII` says no app reaches the network directly, and
/// `kotton_proc::Profile` cannot express it.
///
/// **What a profile does not narrow.** On every system the runner's environment is the
/// daemon's less the two names that say who the person is
/// ([`NAMES_THE_PERSON`](super::runner_child::NAMES_THE_PERSON)), and its working
/// directory is the daemon's. The launch adds nothing to either.
///
/// # Why this is public
///
/// So a test can prove the confinement by running **this** function, not a copy
/// of it: a profile exercised only by a re-implementation of itself proves the
/// re-implementation. No case in this repository's suite calls it from outside the
/// crate today (kottonllc/kotton#24).
pub async fn runner_profile(
    runner: &Path,
    input: &RunnerInput,
) -> io::Result<kotton_proc::Profile> {
    let profile = kotton_proc::Profile::nothing("kotton-runner");
    let profile = if cfg!(windows) { profile } else { profile.executing(runner) };
    let mut profile = profile.reading(&input.wasm_path);

    // The person's own tree is deliberately not granted: see the list above.

    // Each root the occupant is handed, because `roots.tree` turns a
    // `RunnerRoot` into a directory handle on its `tree_path` and a root other
    // than the personal one keeps its tree at `roots/<id>` beside the mount
    // rather than inside it. **The reach is `RunnerRoot::writable`, the same
    // field the sandbox's handle reads**, so the kernel and the handle cannot
    // disagree: `Write` where the host handed a root writable, `Read` where it
    // did not. It hands none writable until the owner answers question 1 on
    // `TASK-a-member-writes-in-a-roots-tree` (RFC-0087, RFC-0069 and R12 say
    // designation alone reaches no data). *Personal* arrives with no tree — its
    // door is the `files` grant — and the core root not at all (`runner_roots`
    // in `kuserd`), so this cannot grant the mount twice or the index once.
    //
    // **This widens no guest's reach.** `input.roots` is `Some` for the
    // occupant alone — `launch_desk` sets it, and no other launch does — which
    // is the same fact that keeps `kotton:app/roots` out of every other linker,
    // so an ordinary app's profile names no root tree at all.
    //
    // A tree that is not on disk is left out rather than created or refused:
    // the store makes these directories and this function does not own them,
    // and a missing one already reads as an empty listing, which is what the
    // guest saw before a sandbox existed.
    for root in input.roots.as_ref().and_then(RunnerRoots::read).into_iter().flatten() {
        if root.tree_path.is_empty() {
            continue;
        }
        if fs::metadata(&root.tree_path).await.is_ok_and(|m| m.is_dir()) {
            profile = if root.writable {
                profile.writing(&root.tree_path)
            } else {
                profile.reading(&root.tree_path)
            };
        }
    }

    Ok(profile)
}

/// Confine `cmd` to what a runner carrying `input` may reach, or refuse.
///
/// Where `core/proc` has a provider there is no third answer: a kernel that
/// will not enforce the profile, a grant that names nothing, or a refused rule
/// is a refused launch, and the error says why.
///
/// **Not compiled on Windows.** The sandbox there comes with the creation of
/// the process, which a command cannot carry, so [`RunnerChild`] starts the
/// runner with the same [`runner_profile`] through
/// `kotton_proc::spawn_confined`. A runner starts inside the operating system's
/// sandbox there or not at all: any error is a failed launch.
///
/// **Where `core/proc` has none, the answer depends on the operating system**
/// ([`on_unsupported`]). A Linux build on an architecture with no filter
/// (anything but x86-64 and aarch64) refuses. macOS has no provider, and the
/// runner is spawned there with wasmtime as its only layer and a warning in the
/// daemon's log. That is a concession, and whether it stands is undecided. It
/// is not `kinferd`'s: `supervise_kinferd` refuses to start an inference engine
/// it cannot confine on every platform. Nor is it a setting: `Unsupported` is
/// only ever built by the provider for a platform with no sandbox.
///
/// Public for the reason [`runner_profile`] is: the test spawns a process
/// through this call rather than through a second copy of it.
#[cfg(not(windows))]
pub async fn confine_runner(
    cmd: &mut tokio::process::Command,
    runner: &Path,
    input: &RunnerInput,
) -> io::Result<()> {
    let profile = runner_profile(runner, input).await?;
    match kotton_proc::confine(cmd, &profile) {
        Ok(()) => Ok(()),
        Err(e @ kotton_proc::SandboxError::Unsupported { os, .. }) => on_unsupported(os, &e),
        Err(e) => Err(io::Error::other(e.to_string())),
    }
}

/// What [`confine_runner`] does when `core/proc` has no sandbox for `os`.
///
/// Refuse on Linux and on Windows, where a runner starts confined or not at
/// all. Elsewhere, which is macOS, spawn with wasmtime as the only layer and
/// say so. Nothing on Windows calls this; it answers for Windows so that the
/// systems that run with a warning are listed in one place, and that one is not
/// among them. Keyed on the error's `os` rather than on a `cfg`, so that each
/// answer is something a test on any one machine can call.
#[cfg(any(not(windows), test))]
fn on_unsupported(os: &str, refusal: &kotton_proc::SandboxError) -> io::Result<()> {
    if matches!(os, "linux" | "windows") {
        return Err(io::Error::other(refusal.to_string()));
    }
    tracing::warn!(
        "kotton-runner is not confined by the operating system on {os}: core/proc has \
         no sandbox for this platform, so this app runs with wasmtime as its only layer"
    );
    Ok(())
}

/// Spawn the runner at `runner`, write `input` to its stdin, and read the JSON
/// output.
///
/// `runner` is the host's answer to [`AppHost::runner`]; nothing here consults
/// the environment.
///
/// The invocation is bounded by [`RUNNER_DEADLINE`] and the child is killed on
/// timeout; stdout is read as the one frame it is ([`read_frame`]) and stderr is
/// capped ([`MAX_RUNNER_STDERR`]).
/// Together these stop a malicious or buggy guest from DoS-ing the daemon by
/// spinning, hanging, or emitting an unbounded response (audit H7).
async fn spawn_runner(runner: &Path, input: RunnerInput) -> io::Result<RunnerOutput> {
    let input_json = input_frame(&input)?;

    // If the daemon task is dropped (e.g. connection closed), the child is killed and reaped.
    let mut child = RunnerChild::start(runner, &input, Lifetime::OneOp).await?;
    let (stdin, stdout, mut stderr) = child.take_pipes().expect("its pipes are taken once");

    // Write input JSON to stdin, then close to signal EOF.
    {
        let mut writer = tokio::io::BufWriter::new(stdin);
        writer.write_all(&input_json).await?;
        writer.flush().await?;
    }

    // Read stdout/stderr concurrently (avoids a pipe-buffer deadlock), each
    // capped, then reap the child — all under a single wall-clock deadline.
    // What follows the one frame on stdout is read and dropped.
    let mut stdout = BufReader::new(stdout);
    let mut stderr_bytes = Vec::new();
    let run = async {
        let mut err_reader = (&mut stderr).take(MAX_RUNNER_STDERR);
        let answer = async {
            let frame = read_frame(&mut stdout).await?.map_err(over_stdout)?;
            tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await?;
            Ok::<_, io::Error>(frame)
        };
        let (answer, _) = tokio::try_join!(answer, err_reader.read_to_end(&mut stderr_bytes))?;
        Ok((answer, child.wait().await?))
    };

    let deadline = runner_deadline();
    let ran: io::Result<_> = match tokio::time::timeout(deadline, run).await {
        Ok(ran) => ran,
        Err(_) => Err(io::Error::other(format!(
            "kotton-runner exceeded its {}ms time budget and was killed",
            deadline.as_millis()
        ))),
    };
    let (stdout_bytes, status) = match ran {
        Ok(ran) => ran,
        Err(e) => {
            // Over its time or its frame — kill and reap so no runaway process lingers.
            let _ = child.kill().await;
            return Err(e);
        }
    };

    let stderr_str = String::from_utf8_lossy(&stderr_bytes);
    if !stderr_str.trim().is_empty() {
        tracing::warn!(runner = %runner.display(), stderr = %stderr_str.trim(), "runner stderr");
    }
    if !status.success() {
        // Try to surface a structured error from stdout.
        if let Ok(err_out) = serde_json::from_slice::<RunnerOutput>(&stdout_bytes) {
            return Ok(err_out);
        }
        let stdout_str = String::from_utf8_lossy(&stdout_bytes);
        return Err(io::Error::other(format!(
            "kotton-runner exited with status {} | stdout: {} | stderr: {}",
            status,
            stdout_str.trim(),
            stderr_str.trim()
        )));
    }

    serde_json::from_slice(&stdout_bytes).map_err(|e| {
        let stdout_str = String::from_utf8_lossy(&stdout_bytes);
        io::Error::other(format!(
            "deserialize runner output: {e} | raw: {}",
            stdout_str.trim()
        ))
    })
}

/// What the user approved for `app_id`, as grants for the runner.
///
/// An app with no recorded approval gets **nothing** — not its manifest. That is
/// the whole change: before 2026-08-30 the sandbox read `manifest.toml` back off
/// disk and treated the declaration as the grant, so an app approved for nothing
/// ran with everything it asked for.
///
/// Failing closed here is deliberate and it has a cost: an app installed before
/// the approval column existed reaches none of the user's data until it is
/// installed again. That is the correct direction for a security fix — the
/// failure is visible and recoverable, where the other direction is silent and
/// is the bug.
///
/// One that is recorded and does not read is an error, so the person is told.
async fn approved_for(user_db: &Arc<SqlitePool>, app_id: &str) -> io::Result<Vec<CapabilityGrant>> {
    Ok(match ardb::get_approved(user_db, app_id).await? {
        Some(set) => set.grants_slice().to_vec(),
        None => {
            tracing::warn!(
                %app_id,
                "no recorded approval — launching with no capabilities. Reinstall the app to \
                 approve what it asks for."
            );
            Vec::new()
        }
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Report what an installed app asked for, and what it holds.
///
/// The read-only view of the consent decision. Reads the manifest from the app
/// store for `requested`, the registry for `approved`, and the grant tables for
/// the envelopes — three sources because they are three different facts, and
/// collapsing them is what let "the manifest" pass for "the grant" for as long
/// as it did.
///
/// Absent approval is reported as `None`, not as an empty list. An install that
/// predates the consent gate and an install where the user declined everything
/// both grant nothing, but only the first is a reason to ask again.
///
/// Of an app that ships with Kotton, what it holds is the grants that stand for its id, and one
/// that was never given any is reported as never approved.
pub async fn app_grants(
    user_db: &Arc<SqlitePool>,
    base: &Path,
    shipped_apps: &Path,
    drives: Vec<NamedDrive>,
    app_id: String,
) -> io::Result<UserResponse> {
    let body = AppBody::of(user_db, shipped_apps, &app_id).await?;
    let (_, manifest) = body
        .manifest(base, &app_id)
        .await
        .map_err(|e| io::Error::other(format!("manifest of '{app_id}': {e}")))?;

    let requested = manifest.requested(&offered(&drives));
    let requested_display = requested.iter().map(|g| g.display_string()).collect();

    let approved: Option<Vec<CapabilityGrant>> = if body.ships_in.is_some() {
        match grant_db::get_envelopes_for_app(user_db, &app_id).await?.is_empty() {
            true => None,
            false => Some(standing_grants(user_db, &app_id).await?),
        }
    } else {
        ardb::get_approved(user_db, &app_id).await?.map(|s| s.grants_slice().to_vec())
    };
    let approved_display: Vec<String> = approved
        .as_ref()
        .map(|g| g.iter().map(|x| x.display_string()).collect())
        .unwrap_or_default();
    let approved_bound = match &approved {
        Some(grants) => ardb::get_bindings(user_db, &app_id)
            .await?
            .and_then(|record| bound_from_record(&manifest.vfs_shapes(), grants, &record)),
        None => None,
    };

    let (stored, taken_back) = envelopes_of(user_db, &app_id).await?;
    let envelopes = stored
        .into_iter()
        .map(|env| kotton_wire::ipc::AppGrantEnvelope {
            revoked: taken_back.contains(&env.id),
            grants_display: env.grants.iter().map(|g| g.display_string()).collect(),
            issuer_did: env.issuer_did.to_string(),
            expires_at: env.expires_at,
            id: env.id,
        })
        .collect();

    Ok(UserResponse::AppGrants {
        app_id,
        name: manifest.app.name.clone(),
        requested,
        requested_display,
        approved,
        approved_display,
        approved_bound,
        drives,
        envelopes,
    })
}

/// For each of `grants`, whether it is a file grant from a shape the person bound: one the
/// `record` of their bindings names with a path other than the shape's default, compared
/// normalised. A bind in the record is the person's whatever path it names, another shape's
/// default among them; one equal to its own shape's default leaves the app's path.
///
/// Each file grant is attributed to the shape it was built from, as
/// [`ApprovedCapabilities::from_bindings`] builds them: one target per shape, in declaration
/// order, one grant per kind the shape carries, each grant taking the first such slot its
/// kind, drive and path fill. `None` when a file grant answers to no slot, since nothing then
/// says whose its path is.
fn bound_from_record(
    shapes: &[kotton_schemas::CapabilityShape],
    grants: &[CapabilityGrant],
    record: &[(String, String)],
) -> Option<Vec<bool>> {
    let norm = kotton_schemas::normalize_vfs_path;
    // (kind, drive, target, bound, taken), in the order `from_bindings` builds the grants.
    let mut slots: Vec<(CapabilityKind, GrantDrive, String, bool, bool)> = Vec::new();
    for shape in shapes {
        let given = record.iter().find(|(id, _)| id == &shape.id).and_then(|(_, at)| GrantDrive::read_spelled(at));
        let Some((drive, path)) = given else {
            continue;
        };
        let bound = norm(path) != norm(&shape.default_target);
        for kind in &shape.access {
            slots.push((kind.clone(), drive.clone(), norm(path), bound, false));
        }
    }
    grants
        .iter()
        .map(|grant| {
            let CapabilityTarget::Vfs { drive, path } = &grant.target else {
                return Some(false);
            };
            let path = norm(path);
            let slot = slots
                .iter_mut()
                .find(|(kind, of, target, _, taken)| !*taken && *kind == grant.kind && of == drive && *target == path)?;
            slot.4 = true;
            Some(slot.3)
        })
        .collect()
}

/// Report what an app package is asking for. Mints nothing, writes nothing.
///
/// The first half of the two-phase install ([`IDEA-install-consent-gate`],
/// Option B). A client calls this, shows a human what came back, and sends the
/// approved subset to [`app_install`]. Nothing reaches the app store here, so a
/// preview the user declines leaves no trace on disk.
///
/// The publisher signature is *checked* rather than enforced: a preview whose
/// signature fails still returns, with `publisher_verified: false`, because
/// refusing to describe a package is a worse answer than describing it
/// accurately. [`app_install`] still refuses to install it.
///
/// [`IDEA-install-consent-gate`]: https://kotton.sh/records/IDEA-install-consent-gate
pub fn app_install_preview(manifest_toml: &str, wasm_bytes: &[u8], drives: Vec<NamedDrive>) -> io::Result<UserResponse> {
    let manifest = AppManifest::from_toml(manifest_toml)
        .map_err(|e| io::Error::other(format!("manifest parse error: {e}")))?;

    let wasm_hash = hex::encode(blake3::hash(wasm_bytes).as_bytes());
    let publisher_verified = match (&manifest.publisher_did, &manifest.publisher_signature) {
        // Over the manifest and the code together (`crate::app_signature`): a signed manifest
        // with no canonical form is not shown as signed.
        (Some(did), Some(sig)) => {
            crate::app_signature::verify(did, sig, manifest_toml, wasm_bytes).is_ok()
        }
        _ => false,
    };

    let requested = manifest.requested(&offered(&drives));
    let requested_display = requested.iter().map(|g| g.display_string()).collect();

    Ok(UserResponse::AppInstallPreview {
        shapes: manifest.vfs_shapes(),
        app_id: manifest.app_id().to_owned(),
        name: manifest.app.name.clone(),
        version: manifest.app.version.clone(),
        wasm_hash,
        requested,
        requested_display,
        drives,
        publisher_verified,
    })
}

/// What `approved` and `bindings` approve of what `manifest_toml` asks.
///
/// Bindings are resolved against the daemon's own reading of the manifest. The client named
/// shapes and paths; the grants are built here, so a capability the app never declared has no
/// way in: there is no shape to name. An approval made without binding records none, and is
/// held to what the manifest requested where it is signed ([`refuse_a_wider_approval`]).
/// `drives` are the person's, and no grant is made for one that is neither one of them nor the one
/// they were offered ([`offered`]).
pub fn approval_of(
    manifest_toml: &str,
    approved: Vec<CapabilityGrant>,
    bindings: &[(String, String)],
    drives: &[NamedDrive],
) -> io::Result<ApprovedCapabilities> {
    let theirs = |grant: &CapabilityGrant| match &grant.target {
        CapabilityTarget::Vfs { drive: named @ GrantDrive::One(id), .. } => {
            drives.iter().any(|drive| drive.id == *id) || *named == offered(drives)
        }
        _ => true,
    };
    if !approved.iter().all(theirs) {
        return Err(io::Error::other("a permission to files names a drive that is not one of yours"));
    }
    if bindings.is_empty() {
        return Ok(ApprovedCapabilities::approved_by_user(approved));
    }
    let manifest = AppManifest::from_toml(manifest_toml)
        .map_err(|e| io::Error::other(format!("manifest parse error: {e}")))?;
    let non_vfs: Vec<_> =
        approved.into_iter().filter(|g| !matches!(g.target, CapabilityTarget::Vfs { .. })).collect();
    ApprovedCapabilities::from_bindings(&manifest.vfs_shapes(), bindings, drives, non_vfs).map_err(io::Error::other)
}

/// Refuse an approval of anything `manifest` does not ask: the approval channel may narrow
/// what the manifest asked for, and may never widen it.
///
/// A file grant is judged against the shapes the manifest declared and not the paths, because a
/// person is invited to move where one points; everything else is judged exactly. See
/// `is_admissible_for` for what that gives up and what it keeps.
///
/// What a first opening gives is held to the same, and `given_by` is which of the two the refusal
/// names: at an opening nothing was approved and nothing was being installed.
fn refuse_a_wider_approval(
    manifest: &AppManifest,
    approved: &ApprovedCapabilities,
    given_by: GivenBy,
) -> io::Result<()> {
    let requested: Vec<_> = manifest.capabilities.iter().cloned().collect();
    if approved.is_admissible_for(&requested, &manifest.vfs_shapes()) {
        return Ok(());
    }
    let app_id = manifest.app_id();
    Err(io::Error::other(match given_by {
        GivenBy::Approval => format!(
            "install refused: {app_id} was approved for a capability it never declared — \
             the daemon signs only shapes the manifest asked for, however they are bound"
        ),
        GivenBy::Opening => format!(
            "opening refused: the manifest of {app_id} asks for more than the shapes it declares, \
             and the daemon signs nothing beyond them"
        ),
    }))
}

/// What gives an app its grants.
#[derive(Clone, Copy)]
enum GivenBy {
    /// The person's approval, at an install or of an app that ships.
    Approval,
    /// The first opening of an app that ships.
    Opening,
}

/// The folder of the app that ships as `app_id`, to say what it asks and to give it that.
/// Refused where the id is installed too, since neither opens then ([`AppBody::to_open`]).
async fn shipped_to_give(user_db: &Arc<SqlitePool>, apps: &Path, app_id: &str) -> io::Result<PathBuf> {
    let dir = shipped(apps, app_id)
        .await
        .ok_or_else(|| io::Error::other(format!("no app ships with Kotton as {app_id}")))?;
    if ardb::get_wasm_hash(user_db, app_id).await?.is_some() {
        return Err(installed_and_ships(app_id));
    }
    Ok(dir)
}

/// Report what the app that ships with Kotton as `app_id` asks for: [`app_install_preview`], of
/// the files beside the daemon. It is said to be signed by no one, whatever its manifest names:
/// it is trusted as far as the executable it is beside.
pub async fn app_shipped_preview(
    user_db: &Arc<SqlitePool>,
    shipped_apps: &Path,
    drives: Vec<NamedDrive>,
    app_id: &str,
) -> io::Result<UserResponse> {
    let dir = shipped_to_give(user_db, shipped_apps, app_id).await?;
    let (manifest_toml, _) = shipped_manifest(&dir, app_id).await?;
    let mut preview = app_install_preview(&manifest_toml, &fs::read(dir.join("app.wasm")).await?, drives)?;
    if let UserResponse::AppInstallPreview { publisher_verified, .. } = &mut preview {
        *publisher_verified = false;
    }
    Ok(preview)
}

/// Give the app that ships with Kotton as `app_id` what the person approved of what its manifest
/// asks: one signed envelope for its id, in place of any before it. Nothing is installed.
///
/// The envelope is the whole of the record, so where the person's device key does not read to sign it
/// this is refused and what the app held stands.
#[allow(clippy::too_many_arguments)]
pub async fn app_shipped_approve(
    open: &OpenApps<'_>,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    shipped_apps: &Path,
    user_id: &str,
    app_id: String,
    approved: Vec<CapabilityGrant>,
    bindings: Vec<(String, String)>,
) -> io::Result<UserResponse> {
    let _installing = INSTALLING.lock().await;
    let dir = shipped_to_give(user_db, shipped_apps, &app_id).await?;
    let (manifest_toml, manifest) = shipped_manifest(&dir, &app_id).await?;
    let approved = approval_of(&manifest_toml, approved, &bindings, &open.host.drives(user_id).await)?;
    let given = give_shipped(open.host, user_db, base, user_id, &manifest, &approved, GivenBy::Approval);
    open.taking_back(&app_id, given).await?;
    Ok(UserResponse::AppInstalled {
        app_id,
        name: manifest.app.name.clone(),
        capabilities: approved.grants().iter().map(|g| g.display_string()).collect(),
        bound: approved
            .bindings()
            .and_then(|record| bound_from_record(&manifest.vfs_shapes(), approved.grants(), record)),
    })
}

/// Sign `approved` for the app that ships with Kotton as `manifest`, and record it: **the one way
/// such an app is given anything**, by the person's approval or at its first opening. Held to
/// what the manifest asks, and refused with nothing recorded where the person's key is not at
/// hand. The caller holds [`INSTALLING`].
async fn give_shipped(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    user_id: &str,
    manifest: &AppManifest,
    approved: &ApprovedCapabilities,
    given_by: GivenBy,
) -> io::Result<()> {
    let app_id = manifest.app_id();
    refuse_a_wider_approval(manifest, approved, given_by)?;
    let grants = approved.grants().to_vec();
    let envelope = build_signed_envelope(host, base, user_id, app_id, grants, GrantLifetime::UntilRevoked)
        .ok_or_else(|| io::Error::other(format!("{app_id} was given nothing: your key is not here to sign the grant")))?;
    ardb::give_shipped(user_db, app_id, &envelope).await?;
    tracing::info!(%app_id, "an app that ships with Kotton was given grants");
    Ok(())
}

/// Give the app that ships with Kotton as `manifest` all that it asks, without a question, where
/// the person was never given anything for its id. Where they were, by an opening or by their own
/// approval, this gives nothing: what they took back stays taken back. Called only for an opening
/// the person asks for ([`AskedBy::is_the_person`]).
async fn give_at_first_opening(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    user_id: &str,
    manifest: &AppManifest,
) -> io::Result<()> {
    let _installing = INSTALLING.lock().await;
    if ardb::shipped_was_given(user_db, manifest.app_id()).await? {
        return Ok(());
    }
    let asked = ApprovedCapabilities::approved_by_user(manifest.requested(&offered(&host.drives(user_id).await)));
    give_shipped(host, user_db, base, user_id, manifest, &asked, GivenBy::Opening).await
}

/// Held by a giving to an app that ships, an install, the registering of a bundle and an
/// uninstall from the first read of what is recorded to the last write, so what one read of an id
/// is still so when it writes. One for every id: each is rare.
static INSTALLING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Install a WASM app from manifest TOML + compiled bytes.
///
/// 1. Parse `manifest_toml` → `AppManifest`
/// 2. Compute BLAKE3 hash of `wasm_bytes`
/// 3. Verify the publisher's signature over the manifest and the code if `[publisher]` is
///    present (`crate::app_signature`), refusing a signed manifest with no canonical form;
///    warn if absent
/// 4. Refuse an id that ships with Kotton; if the id is installed, refuse unless the installed app and this one are signed by the
///    same publisher
/// 5. Build a `GrantEnvelope` over **`approved`** — never over what the manifest
///    declared — and have the person's device key sign it, refusing the install where
///    it does not read; an install for no one is signed by no one
/// 6. Remove the grants and the approval recorded for the id, then write
///    `{base}/apps/{app_id}/app.wasm` and `manifest.toml` beside it
/// 7. Insert row in `app_registry`, with the approval
/// 8. Register each `handler_for` NSID in `handler_registry`
/// 9. Persist the envelope in `app_grant_envelopes`
///
/// `user_db` is the installing user's agent database (RFC-0063 stage 3b):
/// registry rows, handler rows, and the grant envelopes all live there.
///
/// # Consent
///
/// `approved` is what gets signed, and it is a parameter rather than something
/// read off the manifest. Until 2026-08-30 the signing read `manifest.capabilities`
/// directly, so the user's identity key signed whatever the app asked for with
/// no approval step — security-audit finding **H2**, and after H1 that included
/// `media.camera`. See [`IDEA-install-consent-gate`] for why the fix is
/// structural rather than a prompt: a prompt in one client is bypassed by any
/// other caller, while a parameter has to be filled in by all of them.
///
/// The daemon still refuses to widen: `approved` must be a subset of what the
/// manifest requested, so the approval channel can only narrow.
///
/// [`IDEA-install-consent-gate`]: https://kotton.sh/records/IDEA-install-consent-gate
#[allow(clippy::too_many_arguments)]
pub async fn app_install(
    open: &OpenApps<'_>,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    shipped_apps: &Path,
    user_id: &str,
    manifest_toml: String,
    wasm_bytes: Vec<u8>,
    event_bus: Option<&Arc<EventBus>>,
    approved: ApprovedCapabilities,
) -> io::Result<UserResponse> {
    let manifest = AppManifest::from_toml(&manifest_toml)
        .map_err(|e| io::Error::other(format!("manifest parse error: {e}")))?;

    let app_id = manifest.app_id().to_owned();
    let name = manifest.app.name.clone();
    let version = manifest.app.version.clone();

    // Refused before anything is written, so a caller cannot use a rejected install to leave a
    // half-installed app behind.
    refuse_over_a_shipped_app(shipped_apps, &app_id).await?;
    refuse_a_wider_approval(&manifest, &approved, GivenBy::Approval)?;

    // Compute BLAKE3 hash of the WASM binary — this is the content-addressed identity.
    let wasm_hash = hex::encode(blake3::hash(&wasm_bytes).as_bytes());

    // Verify or warn about the publisher's signature, over the manifest and the code
    // together. A signed manifest that does not canonicalise is refused as signed, naming
    // the key, rather than installed as unsigned: its `[publisher]` says it is that key's.
    match (&manifest.publisher_did, &manifest.publisher_signature) {
        (Some(did), Some(sig_b64)) => {
            crate::app_signature::verify(did, sig_b64, &manifest_toml, &wasm_bytes)
                .map_err(|e| io::Error::other(format!("publisher signature invalid: {e}")))?;
            tracing::info!(%app_id, %did, "publisher signature verified");
        }
        (None, None) => {
            tracing::warn!(
                %app_id,
                "installing unsigned binary — no [publisher] section in manifest"
            );
        }
        _ => {
            return Err(io::Error::other(
                "manifest [publisher] section must have both `did` and `signature`",
            ));
        }
    }

    let _installing = INSTALLING.lock().await;
    // Over an installed id this is an update, and only the publisher that signed the
    // installed app may make one. The new manifest's signature is checked above, so what is
    // left is that the installed one is signed by the same key.
    if ardb::get_wasm_hash(user_db, &app_id).await?.is_some() {
        let same_publisher = match &manifest.publisher_did {
            Some(did) => installed_is_signed_by(base, &app_id, did).await,
            None => false,
        };
        if !same_publisher {
            return Err(io::Error::other(format!(
                "install refused: {app_id} is already installed, and an update is signed by the \
                 publisher that signed the installed app — uninstall it first with \
                 `app rm {app_id}`, which removes its data too"
            )));
        }
    }

    // Signed before anything is written, so an install whose grant nothing signs installs
    // nothing. Over the *approved* capabilities and not `manifest.capabilities`: the manifest
    // says what the app wants, and only `approved` says what anyone agreed to.
    // Self-issued: the user granting capabilities to an app on their own device,
    // the case `GrantEnvelope::expires_at` documents `None` for; revocation is
    // the control, enforced on every access. When the consent prompt lets a
    // person choose *once* or *while open*, that choice replaces this default and
    // flows through `set_lifetime` below (TASK-a-grant-cannot-be-once-or-while-open).
    // An install for no one, a system's, has no one to sign for it.
    let install_lifetime = GrantLifetime::UntilRevoked;
    let envelope = match user_id {
        "" => None,
        _ => {
            let grants = approved.grants().to_vec();
            let signed = build_signed_envelope(open.host, base, user_id, &app_id, grants, install_lifetime);
            Some(signed.ok_or_else(|| {
                io::Error::other(format!("{app_id} was not installed: your key is not here to sign the grant"))
            })?)
        }
    };

    // An app reaches what a person approved for it. The grants and the approval recorded under
    // this id go before anything is written, so an update that stops before its own approval is
    // recorded leaves an app that reaches nothing.
    open.taking_back(&app_id, ardb::clear_reach(user_db, &app_id)).await?;

    // Create per-app directory and write files
    let wasm_path = wasm_path_for(base, &app_id);
    let manifest_path = manifest_path_for(base, &app_id);
    if let Some(parent) = wasm_path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await?;
        }
    }
    fs::write(&wasm_path, &wasm_bytes).await?;
    // The manifest before the row: the approval and the bindings the row records are read
    // against the manifest beside it, so they are recorded once it is there.
    fs::write(&manifest_path, manifest_toml.as_bytes()).await?;

    // What the app **holds**, as each grant spells itself — the approved set, not what it asked
    // for. `manifest.toml` is written to disk beside the binary and remains the record of the
    // request. A list of apps says a drive by its name when it answers ([`app_list`]).
    let caps: Vec<String> = approved.grants().iter().map(|g| g.display_string()).collect();
    let caps_json = serde_json::to_string(&caps)
        .map_err(|e| io::Error::other(format!("capability serialization: {e}")))?;

    // The decision itself, structured, for the sandbox to read back at launch.
    // Separate from the signed envelope on purpose: the envelope is the
    // *attestation* and only exists where a person's device signed it, while
    // this is the *decision*, which exists either way. Bundled apps have the
    // second and not the first, and conflating them is what left the runtime
    // reading `manifest.toml` (TASK-the-approval-is-signed-but-not-enforced).
    let approved_json = serde_json::to_string(approved.grants())
        .map_err(|e| io::Error::other(format!("approved serialization: {e}")))?;
    // Which paths the person chose, kept with the decision: the bindings they gave, when
    // the file grants were built from them, and no record otherwise.
    let bindings_json = approved
        .bindings()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| io::Error::other(format!("bindings serialization: {e}")))?;

    let installed_at = now_rfc3339();
    let recorded = ardb::insert_app(
        user_db,
        &app_id,
        &name,
        &version,
        &caps_json,
        wasm_path.to_str().unwrap_or_default(),
        &installed_at,
        &wasm_hash,
        &approved_json,
        bindings_json.as_deref(),
    );
    // One started since the grants went holds the body it started with, and ends too.
    open.taking_back(&app_id, recorded).await?;

    // Register handler_for entries in the handler registry
    for nsid in &manifest.app.handler_for {
        let existing = hrdb::count_for_nsid(user_db, &nsid.to_string()).await?;
        let is_default: i32 = if existing == 0 { 1 } else { 0 };
        hrdb::upsert_handler(user_db, &app_id, &nsid.to_string(), is_default).await?;
    }

    if let Some(envelope) = envelope {
        if let Err(e) = grant_db::store_envelope(user_db.as_ref(), &app_id, &envelope).await {
            tracing::warn!(%app_id, "failed to store grant envelope: {e}");
        }
        // Record the counted lifetime (Uses / WhileOpen); a no-op for the two a
        // clock or the revocation list already enforces. This is the seam the
        // consent prompt hangs *once* and *while open* from — the choice a
        // person makes flows in as `lifetime`
        // (TASK-a-grant-cannot-be-once-or-while-open).
        if let Err(e) =
            grant_db::set_lifetime(user_db, &app_id, &envelope.id, install_lifetime).await
        {
            tracing::warn!(%app_id, "failed to record grant lifetime: {e}");
        }
    }

    tracing::info!(%app_id, %version, "app installed");
    if let Some(bus) = event_bus {
        let wasm_size = wasm_bytes.len();
        let _ = bus.publish(Event::with_payload(
            EventCategory::WASM,
            EventLevel::Info,
            format!("App installed: {app_id}"),
            serde_json::json!({ "app_id": app_id, "version": version, "wasm_bytes": wasm_size }),
        )
        .in_scope(EventScope::User(user_id.to_string())));
    }
    let bound = approved
        .bindings()
        .and_then(|record| bound_from_record(&manifest.vfs_shapes(), approved.grants(), record));
    Ok(UserResponse::AppInstalled {
        app_id,
        name,
        capabilities: approved.grants().iter().map(|g| g.display_string()).collect(),
        bound,
    })
}

/// Re-hash the on-disk WASM binary for `app_id` and compare against the stored hash.
///
/// Returns `(stored_hash, computed_hash, matches)`.
pub async fn app_verify(
    user_db: &Arc<SqlitePool>,
    base: &Path,
    app_id: &str,
) -> io::Result<UserResponse> {
    let stored_hash = ardb::get_wasm_hash(user_db, app_id)
        .await?
        .ok_or_else(|| io::Error::other(format!("app '{app_id}' not found")))?;

    let wasm_path = wasm_path_for(base, app_id);
    let wasm_bytes = fs::read(&wasm_path).await.map_err(|e| {
        io::Error::other(format!(
            "could not read wasm for '{app_id}' at {}: {e}",
            wasm_path.display()
        ))
    })?;

    let computed_hash = hex::encode(blake3::hash(&wasm_bytes).as_bytes());
    let matches = stored_hash == computed_hash;

    Ok(UserResponse::AppVerifyResult {
        app_id: app_id.to_owned(),
        stored_hash,
        computed_hash,
        matches,
    })
}

/// The user's root DID: the `did:kel` AID from the local KEL (RFC-0038 8c). Every
/// identity `create_user` mints has an inception, and a join takes the log it is of;
/// `None` if the KEL is absent.
fn user_root_did(base: &Path, user_id: &str) -> Option<Did> {
    kotton_identity::kel_store::load_chain(base, user_id)
        .ok()
        .and_then(|chain| chain.into_iter().next())
        .and_then(|inception| Did::parse(&inception.aid.to_string()).ok())
}

/// What the occupant is handed as its roots: **always `Some`**, and it says
/// which of two things is true.
///
/// `kotton:app/roots` is `world occupant`'s, and the runner links the interface
/// exactly when this is `Some` (`RunnerInput::roots`). So for a launch into
/// that world the question is never *whether* the interface exists — the world
/// answered that — only what the list holds. `None` for an occupant is not "no
/// roots"; it is a component that fails to instantiate, which the drawn file
/// browser's first boot showed on 2026-09-21
/// (`TASK-the-lock-screen-fails-to-instantiate-because-the-shell-imports-roots`).
///
/// **This was `Some(from_store.unwrap_or_default())` until 2026-09-24**, and
/// that line is where every failure below it — nobody signed in, no chain, a
/// store not loaded or loaded without keys, an index that would not open —
/// became an empty list, so the file browser drew all of them as a person with
/// no places. The owner saw *"all of my roots disappeared"* over a store that
/// held no key (`TASK-a-roots-failure-is-drawn-as-no-roots`). Now the
/// occupant is handed [`RunnerRoots::Unread`] with the cause, and an empty
/// [`RunnerRoots::Read`] means exactly that the index opened and holds none.
///
/// A guest that is not the occupant is not this function's business: it gets
/// `None` and no interface, at the sites that decide occupancy.
fn roots_for_the_occupant(from_store: Result<Vec<RunnerRoot>, RootsUnread>) -> Option<RunnerRoots> {
    Some(match from_store {
        Ok(roots) => RunnerRoots::Read(roots),
        Err(why) => RunnerRoots::Unread(why),
    })
}

/// This person's roots, for the guest that may read them (RFC-0071 R11–R16).
///
/// The AID is replayed from the local KEL here — the same chain
/// [`own_kel_keys`] reads just below — and handed to the host, which reads the
/// store. `Err` where there is no user, or no chain to name them by: a root
/// index written under the wrong member is worse than none, because R16 makes
/// it the thing every later device learns the set from. Both are logged here,
/// where they happen; until 2026-09-24 neither was, and neither could be told
/// from a person with no roots.
fn user_roots(
    host: &dyn AppHost,
    base: &Path,
    user_id: Option<&str>,
) -> Result<Vec<RunnerRoot>, RootsUnread> {
    let Some(uid) = user_id else {
        tracing::info!("roots: this launch is for nobody, so there is no index to read");
        return Err(RootsUnread::Nobody);
    };
    let Some(own_aid) = user_root_did(base, uid) else {
        tracing::warn!(
            user = %uid,
            "roots: no KEL chain names this person, so their index cannot be opened \
             under the right member (RFC-0038 8c)"
        );
        return Err(RootsUnread::NoIdentity);
    };
    host.user_roots(base, uid, &own_aid.to_string())
}

/// The sentence an app is launched with when the launch was for a person whose keys are not
/// loaded.
///
/// One sentence, one full stop, in the person's words: what is true and what
/// to do. The operator-facing reason is in the daemon's log beside it.
pub const KEYS_NOT_LOADED_NOTICE: &str =
    "Your files are locked on this device \u{2014} unlock to open them.";

/// **A launch for a person whose keys are not loaded is a launch for nobody**, and the app
/// is told so in [`NOTICE_ARG`].
///
/// `Some(user_id)` is a caller's claim that the person is in. The claim is threaded from
/// the exchange that opened a session, not read from the store it opened, so it can be true
/// of the session and false of the store: a store opened with no key refuses every read.
/// Demoting the launch is what makes every downstream fact agree, so no app is granted a
/// file capability over a store that answers none.
///
/// Returns the person the launch is now for, and whether it was demoted.
fn a_person_whose_keys_are_loaded(
    host: &dyn AppHost,
    user_id: Option<String>,
) -> (Option<String>, bool) {
    match user_id {
        Some(uid) if !host.keys_loaded(&uid) => {
            tracing::warn!(user = %uid, "launch: this person's store holds no keys, so the app is launched for nobody");
            (None, true)
        }
        other => (other, false),
    }
}

/// Resolve the own-identity `did:kel` issuer keys for grant verification
/// (RFC-0038 8c): the user's AID → its current authoritative key, replayed from the
/// local KEL. Other issuers' KELs (contacts/orgs) arrive via identity-core sync
/// (8e); until then a `did:kel` issuer we don't hold fails closed.
fn own_kel_keys(base: &Path, user_id: Option<&str>) -> Vec<(String, [u8; 32])> {
    let Some(uid) = user_id else {
        return Vec::new();
    };
    let aid = match kotton_identity::kel_store::load_chain(base, uid) {
        Ok(chain) => match chain.first() {
            Some(inception) => inception.aid.to_string(),
            None => return Vec::new(),
        },
        Err(_) => return Vec::new(),
    };
    match kotton_identity::kel_store::resolve_current_key_for(base, uid, false) {
        Ok(Some(key)) => vec![(aid, *key.as_bytes())],
        _ => Vec::new(),
    }
}

/// The person's identifier and their device key here, to check their grants to apps by
/// ([`Grants::own_device_key`]). `None` for nobody, and where their key does not
/// read now or no log names them.
fn own_device_key(host: &dyn AppHost, base: &Path, user_id: Option<&str>) -> Option<(String, [u8; 32])> {
    let uid = user_id?;
    Some((user_root_did(base, uid)?.to_string(), host.device_public_key(uid)?))
}

/// What `app_id` holds for `user_id` now, and what its world has of it. `revoked_ids` are those of
/// `envelopes` that were taken back or are spent.
async fn what_it_holds(
    host: &dyn AppHost,
    user_db: &SqlitePool,
    base: &Path,
    user_id: Option<&str>,
    app_id: &str,
    approved: Vec<CapabilityGrant>,
    (envelopes, revoked_ids): (Vec<GrantEnvelope>, std::collections::HashSet<String>),
) -> (Held, kotton_wire::runner::RunnerGiven) {
    let grants = Grants {
        envelopes,
        approved: CapabilitySet::new(approved),
        revoked_ids,
        trusted_issuers: grant_db::list_trusted_issuers(user_db).await.unwrap_or_default().into_iter().collect(),
        kel_keys: own_kel_keys(base, user_id).into_iter().collect(),
        own_device_key: own_device_key(host, base, user_id),
    };
    let held = grants.held(app_id, grant_check::now());
    let given = grants.given(&held);
    (held, given)
}

/// Build a self-issued `GrantEnvelope` for `app_id`, and have the host sign it.
///
/// Resolves the DID (`user_root_did`), and has the person's device key on this device sign the
/// envelope with the given `lifetime` ([`AppHost::sign_app_grant`]).
///
/// The lifetime is a parameter rather than a literal because an install
/// envelope is signed once and **never re-issued**. A TTL on a grant nothing
/// renews is not a security control, it is a fuse: when it burns, [`grant_check`]
/// counts it for nothing and every capability the app declared stops
/// working, with an error indistinguishable to the app from one it never held.
///
/// The fourth call site is [`hand_over_picked_file`], which is not an install:
/// it mints one envelope per open, `WhileOpen`, from the person's own act of
/// picking a file. That one *is* re-issued — every open mints a fresh one — and
/// it is why the lifetime being a parameter earns its keep rather than merely
/// being tidy.
///
/// Returns `None` if nothing signs it: the person is not unlocked here.
pub fn build_signed_envelope(
    host: &dyn AppHost,
    base: &Path,
    user_id: &str,
    app_id: &str,
    grants: Vec<CapabilityGrant>,
    lifetime: GrantLifetime,
) -> Option<GrantEnvelope> {
    // The user's root DID is their did:kel AID.
    let user_did = user_root_did(base, user_id)?;

    // App's DID is the user's DID (self-issued grant) — which is exactly why the
    // app has to be named separately. Issuer and subject are both the user here,
    // so without `app_id` every app grant a user issues is byte-identical in its
    // signed body and distinguishable only by an unsigned column
    // (`DEC-0052`, Article IV).
    let subject_did = user_did.clone();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let expires_at = lifetime.expires_at(now_secs);

    let envelope = GrantEnvelope {
        id: Uuid::new_v4().to_string(),
        issuer_did: user_did,
        subject_did,
        node_did: None,
        grants,
        issued_at: now_secs,
        expires_at,
        // The parameter this function used to take and discard as `_app_id`.
        app_id: Some(app_id.to_string()),
        issuer_signature: String::new(),
        log_event: None,
    };
    host.sign_app_grant(user_id, envelope)
        .inspect_err(|e| tracing::warn!(%app_id, "a grant was not signed: {e}"))
        .ok()
}

// ── The powerbox: the file the person picked ─────────────────────────────────

/// The launch argument that names the file the person opened.
///
/// One constant because every place that handles the key has to mean the same
/// one: the strip in [`guest_launch_args`], the mint in
/// [`hand_over_picked_file`] and the rewrite it does on its way out, and the
/// drops in [`prepare_launch`] where a launch has nothing to hand a file to.
const PICKED_FILE_ARG: &str = "path";
/// The launch argument carrying the one sentence a pre-auth screen shows
/// about why it is the screen being shown ([`KEYS_NOT_LOADED_NOTICE`]).
/// Host-authored, like `mode`.
pub const NOTICE_ARG: &str = "notice";

/// Mint the launching app a **while-open grant on the one file the person
/// picked**, and rewrite the launch argument into the app's own words.
///
/// This is the desktop's file-picker rule — macOS calls the mechanism the
/// powerbox — and it is the one place a confined app is handed a path it never
/// declared. The person choosing a file in the system's own surface *is* the
/// consent, so there is no prompt: a second dialog asking whether they meant
/// the file they just clicked teaches people to click through dialogs.
///
/// # What it grants, and what it cannot
///
/// Read and write on **that path and nothing beside it**. A
/// [`CapabilityTarget::Vfs`](kotton_schemas::CapabilityTarget::Vfs) grant
/// matches a path exactly or as a parent of it, so a grant naming a regular
/// file covers exactly that file: its neighbour is a different path and its
/// prefix-siblings (`trip-notes.md.bak`) fail the `/`-terminated descendant
/// test. Nothing here widens a target.
///
/// [`GrantLifetime::WhileOpen`], so the capability is bound to this instance
/// and is exhausted when the instance ends
/// (`TASK-a-grant-cannot-be-once-or-while-open`, [`app_closed`]). A later
/// launch inherits nothing.
///
/// # Only a file that is already there
///
/// The mint refuses anything that is not a regular file inside this user's own
/// VFS: a directory (a tree grant is what a manifest declares and the person
/// places, not something a launch invents) and a path that resolves to
/// nothing. The argument is then **dropped**, because an
/// app told to open a path it holds no grant on would either fail confusingly
/// or — worse — resolve the same string inside its *own* root and write there.
///
/// # The rewrite, and why the guest never sees the path
///
/// The person's path is in the *occupant's* frame of reference. What the
/// launched app gets back is the file's own name, which is what it must show
/// the person anyway and all it needs to address the handle the sandbox mints
/// for it (`DirHandle`, `granted_vfs_roots` in `kotton-wasm`). RFC-0021's rule
/// that an app never learns the path the person chose survives the hand-off
/// intact: the pen principle again — the confined thing named what it wanted,
/// the host wrote what actually happened.
///
/// # One file per launch
///
/// The hand-off answers for one `path`: the first in the list. Every `path`
/// after it is dropped before anything is asked of the tree, so the list that
/// leaves this function holds at most one `path`, and that one is the file's
/// name with a grant behind it. Dropped rather than refused, as
/// [`guest_launch_args`] drops a key it will not take: the launch is the
/// person's, and a list that asked wrongly does not cost them their editor.
///
/// # Which drive
///
/// The tree in `data`, always, and nothing is handed over where it is not among the person's drives
/// ([`AppHost::drives`]). No launch argument names another: a `drive` in the list is a key this
/// function does not know, as any other is.
///
/// Returns the VFS path that was handed over, for the log; `None` when nothing
/// was minted.
async fn hand_over_picked_file(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    user_id: &str,
    app_id: &str,
    launch_args: &mut Vec<(String, String)>,
) -> Option<String> {
    // Every `path` but the first goes before the first is looked at: the rest
    // of this function rewrites or drops one pair, and a second left standing
    // would reach the app as the person's own path.
    let mut first = true;
    launch_args.retain(|(k, _)| k != PICKED_FILE_ARG || std::mem::take(&mut first));
    let index = launch_args.iter().position(|(k, _)| k == PICKED_FILE_ARG)?;
    let asked = launch_args[index].1.clone();

    // Everything below either mints and rewrites, or drops the argument. A
    // `path` that survives without a grant behind it is the failure this
    // function exists to prevent, so the drop is the default.
    let drop_it = |args: &mut Vec<(String, String)>| {
        args.remove(index);
    };

    let vfs_path = kotton_schemas::normalize_vfs_path(&asked);
    // No `.kotton` refusal: the person's tree is rooted in the store and no
    // path in it names anything of the daemon's (`PERSON_TREE_ROOT`), so the
    // tree's own answer below is the whole test of what the path names.
    if vfs_path == "/" {
        tracing::warn!(%app_id, "apps.launch: refusing to hand over `{asked}`");
        drop_it(launch_args);
        return None;
    }
    let Some(name) = vfs_path.rsplit('/').next().map(str::to_owned) else {
        drop_it(launch_args);
        return None;
    };

    if !host.drives(user_id).await.iter().any(|drive| drive.id == kotton_schemas::FIRST_DRIVE_ID) {
        tracing::warn!(
            %app_id,
            "apps.launch: no storage keeps this person's shared drive, the one a file is handed over from, so nothing was handed over"
        );
        drop_it(launch_args);
        return None;
    }

    // Asked of this person's own tree — the sealed store, which is where the
    // file is and the same place the sandbox asks when it shapes the handle
    // (`granted_vfs_roots` in `kotton-wasm`), so the two cannot disagree about
    // what the path names. `normalize_vfs_path` has already popped every `..`,
    // and it pops nothing at the root. It asked the disk under `data/` until
    // 2026-09-24, which could only see a file that rested there in the clear
    // (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`).
    let is_a_file = match host.personal_tree(user_id, kotton_schemas::FIRST_DRIVE_ID) {
        Some(tree) => matches!(tree.kind(&vfs_path).await, Ok(Some(RunnerPathKind::File))),
        None => false,
    };
    if !is_a_file {
        tracing::warn!(
            %app_id,
            "apps.launch: `{vfs_path}` is not a file of this person's, so nothing was handed over"
        );
        drop_it(launch_args);
        return None;
    }

    let grants = vec![
        CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), vfs_path.clone()),
        CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), vfs_path.clone()),
    ];
    let Some(envelope) = build_signed_envelope(
        host,
        base,
        user_id,
        app_id,
        grants,
        GrantLifetime::WhileOpen,
    ) else {
        tracing::warn!(%app_id, "apps.launch: could not sign the hand-off grant; nothing handed over");
        drop_it(launch_args);
        return None;
    };
    if let Err(e) = grant_db::store_envelope(user_db.as_ref(), app_id, &envelope).await {
        tracing::warn!(%app_id, "apps.launch: could not store the hand-off grant: {e}");
        drop_it(launch_args);
        return None;
    }
    if let Err(e) =
        grant_db::set_lifetime(user_db, app_id, &envelope.id, GrantLifetime::WhileOpen).await
    {
        // A while-open grant with no lifetime row would never be exhausted —
        // it would outlive the instance it was minted for, which is the one
        // promise this grant makes. Take it back rather than issue it wrong.
        tracing::warn!(%app_id, "apps.launch: could not bind the hand-off grant to this instance: {e}");
        let _ = grant_db::delete_envelope(user_db, &envelope.id).await;
        drop_it(launch_args);
        return None;
    }

    launch_args[index].1 = name;
    tracing::info!(%app_id, envelope = %envelope.id, "apps.launch: handed over one file, while open");
    Some(vfs_path)
}

// ── What another app holds, by shape ─────────────────────────────────────────

/// Replace any grant envelope for `app_id` that predates the signed `app_id`
/// binding with one minted from `approved` (`DEC-0052`, Article IV).
///
/// A no-op once every stored envelope names its app, which is the steady state
/// after one launch. Best-effort: a failure here leaves the app with no usable
/// envelope, which denies rather than grants.
async fn rebind_legacy_envelopes(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    user_id: &str,
    app_id: &str,
    approved: &[CapabilityGrant],
) {
    let stored = match grant_db::get_envelopes_for_app(user_db, app_id).await {
        Ok(v) => v,
        Err(_) => return,
    };
    if stored.is_empty() || stored.iter().all(|e| e.app_id.is_some()) {
        return;
    }
    tracing::info!(
        %app_id,
        count = stored.iter().filter(|e| e.app_id.is_none()).count(),
        "re-minting grant envelopes that name no app, from the recorded approval"
    );

    // Drop the unbound ones. Their capabilities are re-derived from consent
    // below; keeping them would leave rows `check_grant` can only refuse.
    for env in stored.iter().filter(|e| e.app_id.is_none()) {
        if let Err(e) = grant_db::delete_envelope(user_db, &env.id).await {
            tracing::warn!(%app_id, envelope = %env.id, "could not drop an unbound envelope: {e}");
            return;
        }
    }

    if approved.is_empty() {
        return;
    }
    if let Some(envelope) = build_signed_envelope(
        host,
        base,
        user_id,
        app_id,
        approved.to_vec(),
        GrantLifetime::UntilRevoked,
    ) {
        if let Err(e) = grant_db::store_envelope(user_db.as_ref(), app_id, &envelope).await {
            tracing::warn!(%app_id, "could not store the re-minted envelope: {e}");
        }
    }
}

/// Revoke the grant `envelope_id` names. The app it was given to, where it is open for the person,
/// has ended and its windows are closed when this answers ([`OpenApps::taking_back`]).
pub async fn grant_revoke(open: &OpenApps<'_>, user_db: &SqlitePool, envelope_id: &str) -> io::Result<UserResponse> {
    let revoke = grant_db::revoke_envelope(user_db, envelope_id);
    match grant_db::app_of_envelope(user_db, envelope_id).await? {
        Some(app_id) => open.taking_back(&app_id, revoke).await?,
        None => revoke.await?,
    }
    Ok(UserResponse::GrantRevoked)
}

/// Uninstall a WASM app.
///
/// Removes the app's data, then its `app_registry` row with everything else recorded under its id
/// in one transaction ([`ardb::delete_app`]), then its WASM file and manifest. If the data or
/// what is recorded cannot be removed the app is still installed, and the uninstall can be asked
/// for again. So an uninstall that takes the row leaves the app no grant under the id. That one
/// which ships under it was given its own stays recorded, so its next opening is no first one.
pub async fn app_uninstall(
    open: &OpenApps<'_>,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    app_id: String,
) -> io::Result<UserResponse> {
    let _installing = INSTALLING.lock().await;
    if ardb::get_wasm_hash(user_db, &app_id).await?.is_none() {
        return Ok(UserResponse::AppNotFound { app_id });
    }
    // Only an app id names a data file.
    if kotton_schemas::AppId::new(app_id.as_str()).is_ok() {
        remove_app_data(base, &app_id).await?;
    }
    open.taking_back(&app_id, ardb::delete_app(user_db, &app_id)).await?;

    // Remove files (best-effort — don't fail if already gone)
    let _ = fs::remove_file(wasm_path_for(base, &app_id)).await;
    let _ = fs::remove_file(manifest_path_for(base, &app_id)).await;
    let _ = fs::remove_dir(base.join("apps").join(&app_id)).await;

    tracing::info!(%app_id, "app uninstalled");
    Ok(UserResponse::AppUninstalled)
}

/// List all installed WASM apps, each with what it holds and the drives by the names in `drives`:
/// the person's own, as [`AppHost::drives`] answers them now.
pub async fn app_list(
    user_db: &Arc<SqlitePool>,
    drives: &[NamedDrive],
    live_ids: &std::collections::HashSet<String>,
) -> io::Result<UserResponse> {
    let mut apps = ardb::list_apps(user_db, drives).await?;
    for app in &mut apps {
        app.running = live_ids.contains(&app.app_id);
    }
    Ok(UserResponse::AppList { apps })
}
/// Launch a WASM app.
///
/// Loads the WASM module from disk, rebuilds the sandbox with all host
/// bindings wired, and calls the `on_launch` export. An `app_id` that is open for the person
/// already has its window raised, and nothing is started ([`launch_instance`]).
#[allow(clippy::too_many_arguments)]
pub async fn app_launch(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    live_instances: Arc<LiveInstances>,
    app_id: String,
    launch_args: Vec<(String, String)>,
    user_id: Option<String>,
) -> io::Result<UserResponse> {
    launch_app(host, user_db, base, live_instances, app_id, launch_args, user_id, AskedBy::Terminal).await
}

/// What asked for an app to be opened.
#[derive(Clone, Copy)]
enum AskedBy<'a> {
    /// The person, at their terminal.
    Terminal,
    /// An app that is running, by the start it was running in.
    App(&'a Started),
    /// The instance the daemon started as the desk, by its start.
    Desk(&'a Started),
}

impl<'a> AskedBy<'a> {
    fn started(self) -> Option<&'a Started> {
        match self {
            Self::Terminal => None,
            Self::App(started) | Self::Desk(started) => Some(started),
        }
    }

    /// Whether the ask is the person's own, at the desk or at their terminal, and not an app's.
    fn is_the_person(self) -> bool {
        match self {
            Self::Terminal | Self::Desk(_) => true,
            Self::App(_) => false,
        }
    }
}

/// [`app_launch`], for whatever asked for it.
#[allow(clippy::too_many_arguments)]
async fn launch_app(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    live_instances: Arc<LiveInstances>,
    app_id: String,
    launch_args: Vec<(String, String)>,
    user_id: Option<String>,
    asked_by: AskedBy<'_>,
) -> io::Result<UserResponse> {
    // Two asks at once are one window: the second finds the first's, which is open by then.
    let opening = Arc::clone(&live_instances.opening).lock_owned().await;
    let person = user_id.as_deref().filter(|person| host.keys_loaded(person));
    refuse_for_an_asker_whose_person_is_out(asked_by.started(), person)?;
    // Before anything is raised or ended for it: an id nothing opens as ends nothing.
    let for_the_desk = matches!(asked_by, AskedBy::Desk(_));
    let body = AppBody::to_open(user_db, host.shipped_apps(), &app_id, for_the_desk).await?;
    if let Some(window) = live_instances.window_of(&app_id, person).await {
        // An app that asks for itself cannot bring back the window its person put away.
        if asked_by.started().is_some_and(|by| by.app_id() == app_id) {
            host.surface_raise(window).await;
        } else {
            host.surface_restore(window).await;
        }
        tracing::info!(%app_id, "already open: its window was raised, and nothing was started");
        // A running instance holds the files it was started with, so this one was not handed over.
        if launch_args.iter().any(|(key, _)| key == PICKED_FILE_ARG) {
            return Err(io::Error::other(format!(
                "{app_id} is already open and its window was raised, but it was not given the file: \
                 close it, and open the file again"
            )));
        }
        return Ok(UserResponse::AppLaunched { app_id, patches: vec![] });
    }
    // Not awaited here: `launch_instance` awaits it after the prior instance is
    // gone, and nothing in it runs before then.
    let prepared =
        prepare_launch(host, user_db, base, &live_instances, app_id.clone(), body, launch_args, user_id, asked_by);
    launch_instance(host, Arc::clone(&live_instances), app_id, prepared, None, asked_by.started(), Some(opening))
        .await
        .map(|(response, _)| response)
}

/// What an app or the desk asks for ends with the person it was itself started for: once that
/// person is out it is refused, and not started for nobody.
fn refuse_for_an_asker_whose_person_is_out(asked_by: Option<&Started>, person: Option<&str>) -> io::Result<()> {
    match asked_by {
        Some(by) if by.is_over() || (by.person().is_some() && person.is_none()) => {
            Err(io::Error::other("what asked for this launch has ended with the person it was started for, or with a grant of it taken back"))
        }
        _ => Ok(()),
    }
}

/// **Every launch's one path**: end the instance of `app_id` that is live, then
/// prepare the new one, then start it.
///
/// [`app_launch`] and [`launch_desk`] both come through here, and nothing else
/// reaches [`spawn_and_present`]. So a client's `AppLaunch`, the daemon starting
/// the desk, and another app's `apps.launch` all end a running instance the
/// same way:
/// its `on-terminate` is called and every surface it held is closed, through
/// [`teardown_live_instance`]. `live_instances` holds one instance per app id,
/// so a launch that stored its instance without this would drop the old one
/// from the map unended: no `on-terminate`, and windows left open with nothing
/// behind them.
///
/// **An app that is open for the person does not reach this**: [`launch_app`] raises its window
/// and starts nothing. What is ended here is the desk before a new one, an instance started
/// for somebody else, and one with no window on screen.
///
/// **The teardown is first, and the order is the point.** `prepare` is a
/// future, so nothing it does has happened until it is awaited below:
///
/// - `on-terminate` is the app's moment to write what it holds (the export's
///   own doc says so), and the new instance reads the same app data when it
///   starts. Ending the old one after the new one had read would hand the new
///   one what the old one had not yet written.
/// - [`prepare_launch`] mints the grant on a file the person picked, a
///   `while_open` grant, and consumes one use of each `Uses` grant. Those
///   belong to the new instance, so the old one is gone before they exist, and
///   whatever ends with the old instance cannot take the new one's with it.
///
/// The cost is that a launch which then
/// fails leaves nothing of `app_id` running, and between the two instances
/// there is a moment with neither on screen.
async fn launch_instance(
    host: &dyn AppHost,
    live_instances: Arc<LiveInstances>,
    app_id: String,
    prepare: impl Future<Output = io::Result<PreparedLaunch>>,
    occupant: Option<&dyn OccupantHost>,
    asked_by: Option<&Started>,
    // Let go once this launch's window is open, so that the next ask for the app finds it.
    opening: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> io::Result<(UserResponse, Option<Arc<Started>>)> {
    if teardown_live_instance(host, &live_instances, &app_id).await {
        tracing::info!(%app_id, "ended the live instance before launching it again");
    }
    match prepare.await? {
        PreparedLaunch::Answered(response) => Ok((response, None)),
        PreparedLaunch::Run {
            title,
            kind,
            input,
            held,
            user_id,
            launch_args,
            as_of,
            transfers,
        } => {
            // What asked for it may have ended with its person since, and so does what it asked.
            refuse_for_an_asker_whose_person_is_out(asked_by, user_id.as_deref())?;
            // After `prepare`, which decides whether this is for a person or for nobody.
            let started = live_instances.start(host, &app_id, user_id.as_deref(), as_of)?;
            if let Some(db) = &transfers {
                started.recall_transfer(db).await;
                started.recall_outside(db).await;
            }
            let presented = spawn_and_present(
                host,
                &live_instances,
                &started,
                title,
                kind,
                *input,
                held,
                user_id,
                occupant,
                launch_args,
                opening,
            )
            .await;
            if presented.is_err() {
                // **The one place a failed launch's surfaces are closed**: the launch surface
                // and each the app asked for while it answered. Its instance, where one was
                // kept, leaves the map with them.
                started.end(host).await;
                drop(live_instances.lock().await);
            }
            presented.map(|response| (response, Some(started)))
        }
    }
}

/// What a launch decided before it spawned anything: [`prepare_launch`]'s
/// answer for [`app_launch`], and [`prepare_desk`]'s for [`launch_desk`].
///
/// It names no app: [`launch_instance`] holds the one `app_id`, the one its
/// teardown ended and its spawn starts.
///
/// Split from the spawn so that what the runner is handed can be read without
/// running one. The runner is spawned confined (`RunnerChild`), and a test
/// double that is a shell script cannot start there — its interpreter is
/// outside the profile, as it should be — so the one test that read the init
/// frame back off a script's stdin reads this instead. Same value, one step
/// earlier: nothing between here and the pipe changes it.
enum PreparedLaunch {
    /// Answered without a runner — a bundle-only app, whose window the host
    /// opens from the launch event.
    Answered(UserResponse),
    /// The runner to spawn, and everything [`spawn_and_present`] needs for it.
    Run {
        title: String,
        kind: AppKind,
        // Boxed because it is most of the variant's size, and the other
        // variant is a small answer.
        input: Box<RunnerInput>,
        /// What the app holds, which its calls are checked against and its runner is not sent.
        held: Held,
        user_id: Option<String>,
        launch_args: Vec<(String, String)>,
        /// [`LiveInstances::taken_back`], as it was before what is `held` was read.
        as_of: u64,
        /// The database that records a transfer of the app's under way, for an app that has a
        /// person's files.
        transfers: Option<Arc<SqlitePool>>,
    },
}

/// Everything [`app_launch`] does before the spawn of `body`: mint the picked
/// file's grant, give an app that ships what it asks where this is the first opening the
/// person asks for, consume `Uses` grants, and build the [`RunnerInput`].
#[allow(clippy::too_many_arguments)]
async fn prepare_launch(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    live: &Arc<LiveInstances>,
    app_id: String,
    body: AppBody,
    launch_args: Vec<(String, String)>,
    user_id: Option<String>,
    asked_by: AskedBy<'_>,
) -> io::Result<PreparedLaunch> {
    // Who this launch is for, as the host can vouch for it — before anything is
    // computed from the answer.
    let (user_id, keys_not_loaded) = a_person_whose_keys_are_loaded(host, user_id);

    // Nothing of this app is running ([`launch_instance`]), so a `while_open` grant still
    // here is of an instance that has ended, however it ended.
    app_closed(&OpenApps { host, live, person: user_id.as_deref() }, user_db, &app_id).await;
    let as_of = live.taken_back(&app_id, user_id.as_deref());

    // Bundle-only apps (kind = "ui") have an empty wasm_path.  For these
    // the daemon has no WASM to run — it just emits the launch event so the
    // host can open the window reactively.
    //
    // **No `path` is announced.** The hand-off below mints a grant bound to a
    // running instance and names the file against the handle the sandbox makes
    // of it; a bundle has neither, so there is nothing to hand over and no
    // instance whose end would end the grant. A `path` left in the event would
    // be the person's path with no grant behind it, which is what the no-identity
    // branch below drops for the same reason.
    if body.wasm_path.is_empty() {
        let mut launch_args = launch_args;
        launch_args.retain(|(k, _)| k != PICKED_FILE_ARG);
        let _ = host.events().publish(
            Event::with_payload(
                EventCategory::WASM,
                EventLevel::Info,
                format!("App launched: {app_id}"),
                serde_json::json!({ "app_id": &app_id, "launch_args": launch_args }),
            )
            .in_scope(EventScope::of(user_id.as_deref())),
        );
        return Ok(PreparedLaunch::Answered(UserResponse::AppLaunched {
            app_id,
            patches: vec![],
        }));
    }

    // Read the manifest TOML from disk, from beside the body that is about to run: the
    // runner is told what this binary declares.
    let (manifest_toml, manifest) = body.manifest(base, &app_id).await?;

    // What it holds is read before anything is given to it or minted for it, so an app that does
    // not open is handed nothing.
    let (held, _) = envelopes_of(user_db, &app_id).await?;
    counted_of(user_db, &app_id, &held).await?;

    // An app that ships is given what it asks at the first opening its person asks for. One that
    // another app asks for gives nothing and is not recorded as the first: the app opens with what
    // it holds. An installed app is given nothing here: what it holds is what its person approved.
    if let (Some(_), Some(uid), true) = (&body.ships_in, user_id.as_deref(), asked_by.is_the_person()) {
        give_at_first_opening(host, user_db, base, uid, &manifest).await?;
    }

    // What the user approved at install. Not `manifest.capabilities` — that is
    // what the app asked for, and reading the request as the grant is the defect
    // TASK-the-approval-is-signed-but-not-enforced was filed for. A row with no
    // recorded approval yields nothing, which is the safe direction: the app
    // launches and can reach none of the user's data until it is approved.
    let approved = body.approved(user_db, &app_id).await?;

    // Grants issued before `app_id` entered the signed body name no app, and
    // `check_grant` refuses them (`DEC-0052`, Article IV). Re-mint them here so
    // an existing install does not silently lose every capability it was granted.
    //
    // **From the approval, not from the old envelope.** The unsigned
    // `app_grant_envelopes.app_id` column is the thing being taken out of the
    // trust path; re-signing it would launder it into the signature and keep
    // exactly the property this change removes. `approved` above is the record of
    // what the person actually agreed to, which is what a grant is supposed to
    // say — so the unbound envelopes are dropped and one is minted afresh from
    // consent. An app with no recorded approval gets nothing, which is the safe
    // direction and the same one `approved_for` already takes.
    if let Some(uid) = user_id.as_deref() {
        rebind_legacy_envelopes(host, user_db, base, uid, &app_id, &approved).await;
    }

    // **The file the person picked**, if this launch carries one. Before the
    // envelopes are read below, because the grant this mints has to be in the
    // set the instance is started with — the sandbox mints its handles from
    // that set once, at instantiation.
    //
    // A `path` only reaches here from the occupant or from an operator at the
    // terminal; [`guest_launch_args`] is where every other caller's is dropped.
    // `launch_args` is shadowed here rather than lower down so there is one
    // mutable list and not two.
    let mut launch_args = launch_args;
    if let Some(uid) = user_id.as_deref() {
        hand_over_picked_file(
            host,
            user_db,
            base,
            uid,
            &app_id,
            &mut launch_args,
        )
        .await;
    } else {
        // No identity, no VFS, nothing to hand over — and a `path` left in the
        // list would be a name with no grant behind it.
        launch_args.retain(|(k, _)| k != PICKED_FILE_ARG);
    }

    // Load grant enforcement snapshots from the daemon DB.
    let (envelopes, taken_back) = envelopes_of(user_db, &app_id).await?;
    let counted = counted_of(user_db, &app_id, &envelopes).await?;
    let revoked_ids = {
        let mut set = taken_back;
        // A launch is an **activation**: consume one use of every `Uses` grant
        // now, atomically, and deny any already spent. `consume_use` revokes the
        // envelope as it takes the last use, so the *next* launch finds it in the
        // revocation check above — the "allow once" the consent standard asks for
        // (TASK-a-grant-cannot-be-once-or-while-open). `while_open` grants are not
        // consumed here; they end at teardown.
        for id in counted {
            if !grant_db::consume_use(user_db, &id).await.unwrap_or(false) {
                set.insert(id);
            }
        }
        set
    };
    let (held, given) = what_it_holds(host, user_db, base, user_id.as_deref(), &app_id, approved, (envelopes, revoked_ids)).await;

    // **No app is told who the person is**: neither their name nor their identifier is a
    // launch argument. Where the launch was for a person whose keys are not loaded, the app
    // is told that. Absent-only: this key is host-authored and `guest_launch_args` drops a
    // guest's.
    if keys_not_loaded && !launch_args.iter().any(|(k, _)| k == NOTICE_ARG) {
        launch_args.push((NOTICE_ARG.to_owned(), KEYS_NOT_LOADED_NOTICE.to_owned()));
    }

    let input = RunnerInput {
        manifest_toml,
        wasm_path: body.wasm_path,
        given,
        for_a_person: user_id.is_some(),
        // `kotton:app/roots`, and the calls that say who the person is, are in the desk's
        // world and in no other ([`launch_desk`]).
        roots: None,
        occupant: false,
        op: RunnerOp::Launch {
            launch_args: launch_args.clone(),
            // **The daemon mints, and the guest is never asked** (RFC-0087).
            // One handle per launched instance, so a second launch of the same
            // app draws somewhere else — which under `app_id` keying was
            // impossible, because the key was the app's name and two launches
            // were the same string.
            surface: SurfaceHandle::mint(),
        },
    };

    Ok(PreparedLaunch::Run {
        title: manifest.app.name.clone(),
        kind: manifest.kind,
        input: Box::new(input),
        held,
        transfers: user_id.is_some().then(|| Arc::clone(user_db)),
        user_id,
        launch_args,
        as_of,
    })
}

/// What the desk's instance is called where an installed app's is called by its id.
///
/// It is no app id, which has a dot in it, so an app a person installs or a bundle they register
/// is never kept under it, whatever id it declares, and no verb that takes an app id names the desk.
pub const DESK: &str = "desk";

/// Start the desk for `user_id`: the program at `body`, in the desk's own world.
///
/// `body` is the directory beside the daemon that holds `app.wasm` and `manifest.toml`. It is
/// the desk because the daemon read it from there, and nothing a person installs, designates
/// or declares makes another program one. It is read at every start and copied nowhere, so
/// what runs is what was installed with the daemon.
///
/// It is granted nothing, whatever its manifest asks for: what the desk may do beyond an app,
/// and that it may open one, is in its being the desk and not in a grant. The person's store must be open with its keys. One
/// that is not starts nothing.
pub async fn launch_desk(
    host: &dyn AppHost,
    base: &Path,
    body: &Path,
    live_instances: Arc<LiveInstances>,
    user_id: &str,
    occupant: &dyn OccupantHost,
) -> io::Result<Arc<Started>> {
    let prepared = prepare_desk(host, base, body, &live_instances, user_id);
    let (_, started) = launch_instance(host, Arc::clone(&live_instances), DESK.to_owned(), prepared, Some(occupant), None, None).await?;
    started.ok_or_else(|| io::Error::other("the desk was launched and nothing was started"))
}

/// Everything [`launch_desk`] does before the spawn.
async fn prepare_desk(
    host: &dyn AppHost,
    base: &Path,
    body: &Path,
    live: &LiveInstances,
    user_id: &str,
) -> io::Result<PreparedLaunch> {
    if !host.keys_loaded(user_id) {
        return Err(io::Error::other("the desk starts for a person whose store is open, and this one's holds no keys"));
    }
    let as_of = live.taken_back(DESK, Some(user_id));
    let read = |name: &str, e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", body.join(name).display()));
    let manifest_toml = fs::read_to_string(body.join("manifest.toml"))
        .await
        .map_err(|e| read("manifest.toml", e))?;
    let manifest = AppManifest::from_toml(&manifest_toml)
        .map_err(|e| io::Error::other(format!("parse the desk's manifest: {e}")))?;
    if manifest.kind != AppKind::LongLived {
        return Err(io::Error::other("the desk's manifest does not say `kind = \"long-lived\"`, and a desk stays up"));
    }
    let wasm_path = body.join("app.wasm");
    fs::metadata(&wasm_path).await.map_err(|e| read("app.wasm", e))?;

    let input = RunnerInput {
        manifest_toml,
        wasm_path: wasm_path.to_string_lossy().into_owned(),
        given: Default::default(),
        for_a_person: true,
        // `Some`, always: the interface is the world's promise, and a store that cannot
        // list the roots says why in it.
        roots: roots_for_the_occupant(user_roots(host, base, Some(user_id))),
        occupant: true,
        op: RunnerOp::Launch {
            // It asks who the person is (`identity.read-identity`); it is not told here.
            launch_args: vec![],
            surface: SurfaceHandle::mint(),
        },
    };
    Ok(PreparedLaunch::Run {
        title: manifest.app.name.clone(),
        kind: manifest.kind,
        input: Box::new(input),
        held: Held::default(),
        user_id: Some(user_id.to_owned()),
        launch_args: vec![],
        as_of,
        transfers: None,
    })
}

/// Spawn a runner for `input`, then open and paint its surface.
///
/// Shared by [`app_launch`] and [`launch_desk`], and reached only through
/// [`launch_instance`], which has ended any instance of `app_id` that was live before this
/// stores the new one. The two differ entirely in how they *resolve* what to run — a user's
/// app registry versus the directory beside the daemon — and not at all in what happens once
/// a `RunnerInput` exists.
#[allow(clippy::too_many_arguments)]
async fn spawn_and_present(
    host: &dyn AppHost,
    live_instances: &LiveInstances,
    started: &Arc<Started>,
    // The name the host shows in the window frame: `manifest.app.name`.
    //
    // Passed rather than re-parsed from `input.manifest_toml`, and passed rather than
    // defaulted to `app_id`, because the frame is the one attribution a guest cannot write
    // and it should therefore read as a person would say it — "Editor", not
    // "sh.kotton.editor". Its provenance matters as much as its wording: the manifest is
    // what the install prompt showed and the person approved.
    title: String,
    kind: AppKind,
    input: RunnerInput,
    held: Held,
    user_id: Option<String>,
    occupant: Option<&dyn OccupantHost>,
    launch_args: Vec<(String, String)>,
    opening: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> io::Result<UserResponse> {
    let app_id = started.app_id().to_owned();
    // ── The surface this instance draws on ────────────────────────────────────
    //
    // **The daemon minted it, once, for this instance** (RFC-0087) — in the
    // resolver that built `input`, beside the `RunnerOp::Launch` it belongs to.
    // Read back off the op here rather than passed a second time, so there is
    // one copy and nothing to disagree with: the frame that starts the runner
    // and the `SurfaceOpen` that tells `kuid` about it name the same value
    // because it is the same value. `spawn_long_lived_runner` reads it from the
    // same place for the same reason.
    //
    // The guest is not asked and cannot choose. `on-launch` receives what was
    // minted, as a resource, and the only thing it can do with it is hold it.
    let handle = match &input.op {
        RunnerOp::Launch { surface, .. } => *surface,
        other => {
            return Err(io::Error::other(format!(
                "spawn_and_present: expected a launch op, got {}",
                serde_json::to_string(other).unwrap_or_else(|_| "?".into())
            )))
        }
    };

    // What it opens as, from what the launch already decided: `input.occupant` is the same
    // value that decides the world, so the desk is what the daemon started as one and not a
    // constant compiled into the display server.
    //
    // **`Background`, not a fourth "system" role.** The desk's launch
    // surface *is* the screen's base — the document `kuid` paints first, below
    // every composited layer — which is precisely what `Background` means. Stage
    // 1 called this `SurfaceTier::System` because stage 1 had no roles yet; the
    // behaviour is unchanged and only the word is.
    let role = if input.occupant {
        SurfaceRole::Background
    } else {
        SurfaceRole::Window
    };

    // **Opened before the runner starts, not after it answers.**
    //
    // It was after, and that was right while the only thing a launch produced
    // was patches. It stopped being right when a guest could ask for a *second*
    // surface during `on-launch`: that ask is serviced inside the init exchange,
    // so the surface the guest asked for was opened on the compositor before the
    // one it was launched with — a window arriving before the screen it sits on.
    //
    // The handle has been known since the resolver minted it, so there was never
    // anything to wait for. A launch which then fails has every surface it opened
    // closed by [`launch_instance`], which holds the one list of them.
    // No edge: a launch surface is either the screen's base or an ordinary window, and
    // neither hangs from a side. A `Panel` is only ever asked for, never launched into.
    started.open(
        host,
        handle,
        kotton_wire::SurfaceSpec {
            role,
            edge: None,
            title: title.clone(),
            width: 1200,
            height: 800,
        },
    )
    .await?;
    drop(opening);

    // Long-lived apps keep a persistent runner process alive so subsequent
    // input events and messages can be delivered to the same instance.  The
    // launch op is the init frame, so its `Launched` patches come back directly.
    let runner_out = if kind == AppKind::LongLived {
        let spawned = spawn_long_lived_runner(
            host,
            started,
            &title,
            input,
            PersonalReach::of(user_id.as_deref(), held),
            occupant,
        )
        .await
        .inspect_err(|e| {
            let _ = host.events().publish(
                Event::with_payload(
                    EventCategory::WASM,
                    EventLevel::Error,
                    format!("App launch error: {app_id}"),
                    serde_json::json!({ "app_id": &app_id, "error": e.to_string() }),
                )
                .in_scope(EventScope::of(user_id.as_deref())),
            );
        });
        let (instance, init_output) = spawned?;
        // `launch_instance` ended whatever of `app_id` was live when this launch
        // began. Two launches of one app in flight at once can still meet here,
        // the later storing over the earlier: the map is keyed by app id, not by
        // instance.
        let mut live = live_instances.lock().await;
        // Read under the lock: an instance that is over by then is not kept, and one that is over
        // after is taken out by the next to lock the map.
        if started.is_over() {
            return Err(started.why_over());
        }
        live.insert(app_id.clone(), instance);
        drop(live);
        init_output
    } else {
        started.unless_over(spawn_runner(host.runner(), input)).await.inspect_err(|e| {
            let _ = host.events().publish(
                Event::with_payload(
                    EventCategory::WASM,
                    EventLevel::Error,
                    format!("App launch error: {app_id}"),
                    serde_json::json!({ "app_id": &app_id, "error": e.to_string() }),
                )
                .in_scope(EventScope::of(user_id.as_deref())),
            );
        })?
    };

    match runner_out {
        // `launches` from a guest's own `on-launch` are intentionally ignored
        // here: relaunching at startup risks a self-relaunch loop while surfaces
        // are still keyed by app_id (no instance id yet). Guest-initiated launch
        // is driven from interactive handlers (input/message) instead.
        RunnerOutput::Launched {
            patches, raises, ..
        } => {
            let _ = host.events().publish(
                Event::with_payload(
                    EventCategory::WASM,
                    EventLevel::Info,
                    format!("App launched: {app_id}"),
                    serde_json::json!({ "app_id": &app_id, "launch_args": launch_args }),
                )
                .in_scope(EventScope::of(user_id.as_deref())),
            );
            tracing::info!(%app_id, surface = %handle, patch_count = patches.len(), "app launched");
            // **Each patch goes to the surface it names**, not to "the
            // instance's surface". At launch there is one and they are the same
            // value; writing it this way is what makes a second surface an
            // addition rather than a rewrite (RFC-0087, stage 2).
            for p in &patches {
                host.surface_commit(p.surface, p.patch.clone()).await;
            }
            for raised in raises {
                host.surface_raise(raised).await;
            }
            Ok(UserResponse::AppLaunched {
                app_id,
                patches: bare_patches(&patches),
            })
        }
        RunnerOutput::Error { message } => {
            let _ = host.events().publish(
                Event::with_payload(
                    EventCategory::WASM,
                    EventLevel::Error,
                    format!("App launch error: {app_id}"),
                    serde_json::json!({ "app_id": &app_id, "error": quoted_cut(&message) }),
                )
                .in_scope(EventScope::of(user_id.as_deref())),
            );
            Err(runner_failed("runner", &message))
        }
        _ => {
            Err(io::Error::other("unexpected runner output for launch op"))
        }
    }
}

/// End the live instance of `app_id`: kill its process and close every surface
/// it held. `true` if there was one.
///
/// **The one teardown, so a relaunch cannot diverge from an abandonment.** Every
/// launch ends the instance it replaces here ([`launch_instance`]).
///
/// Its own surfaces, not "the app's": a relaunch mints a new handle, and closing
/// by app id would have been ambiguous the moment an app could hold two — which
/// it now can (RFC-0087), so this closes every one the instance held rather than
/// the first. A surface left open for a process that is gone is a window nothing
/// can draw in and nothing can close.
///
/// The map lock is released before the teardown is awaited, so a caller that
/// relaunches on the same id does not hold it across a process kill.
pub async fn teardown_live_instance(
    host: &dyn AppHost,
    live_instances: &LiveInstances,
    app_id: &str,
) -> bool {
    let prior = live_instances.lock().await.remove(app_id);
    let Some(mut instance) = prior else {
        return false;
    };
    terminate_long_lived_instance(&mut instance).await;
    instance.started.end(host).await;
    true
}

/// The launch arguments a *guest-requested* launch may carry.
///
/// **The confined thing names what it wants; the host writes what actually
/// happens** (`CLAUDE.md`, the pen principle). A guest asking for another app
/// to be opened may say what to open it *on* — a `path`, a file in the
/// person's own tree, which the launched app is handed as the file's name —
/// and may not say anything about who that app is running as or what the host has to
/// say to it. Those keys are the host's.
///
/// No app is told who the person is in its launch, so a `did` or a `display_name` from a
/// guest would tell another app it is somebody else, in words that read as the host's. And
/// [`app_launch`] writes `notice` only when it is *absent*, which is right for the operator
/// typing `kotton app launch` and wrong for a confined caller. This is the one place a
/// guest's words enter that list, so it is the one place that has to refuse them.
///
/// Dropped rather than rejected: the launch is the person's, the extra key is
/// the caller's, and refusing the whole launch would let a guest deny a person
/// their own editor by asking wrongly.
///
/// # `path` is the desk's word, and nobody else's
///
/// Since `TASK-a-file-the-person-opens-is-handed-to-the-app-that-opens-it`, a
/// `path` that survives this function is not a hint — it is a **grant**:
/// [`hand_over_picked_file`] mints the launched app a while-open capability on
/// that one file. So the key is taken only from the desk, whose surface is where the
/// person picked the file. From any other guest it is dropped here.
///
/// **Stripped here rather than refused at the mint**, and the choice matters
/// enough to state. Both would stop a confined app minting itself a
/// capability. Stripping is the one that also stops the *other* thing a
/// surviving `path` does: telling another app to open a named file. A mint
/// that refused would still hand the launched app the string, so a confined
/// caller could aim someone else's editor at a file it cannot itself reach and
/// watch what came back on screen — a channel with no grant behind it. It is
/// also the rule that leaves nothing for the mint to re-decide: wherever a
/// `path` reaches [`app_launch`], it was the person's, so the mint has one
/// condition instead of two that can drift apart. And it matches what this
/// function already does with every other key it refuses — drop, so a bad ask
/// cannot deny the person their launch.
fn guest_launch_args(
    name: Option<String>,
    asked: Vec<(String, String)>,
    from_the_desk: bool,
) -> Vec<(String, String)> {
    /// Keys that speak for the host. Never taken from a guest.
    const HOST_AUTHORED: [&str; 7] =
        ["name", "mode", "users", "names", "did", "display_name", NOTICE_ARG];

    let mut args: Vec<(String, String)> = Vec::new();
    if let Some(n) = name {
        args.push(("name".to_owned(), n));
    }
    for (k, v) in asked {
        if HOST_AUTHORED.contains(&k.as_str()) {
            tracing::warn!(key = %k, "apps.launch: dropping a host-authored launch argument");
            continue;
        }
        if k == PICKED_FILE_ARG && !from_the_desk {
            tracing::warn!(
                "apps.launch: dropping the file named by a guest that is not the desk; \
                 only the surface the person picks a file in may hand one over"
            );
            continue;
        }
        args.push((k, v));
    }
    args
}

/// Perform the app launches a guest requested via `apps::launch` during a
/// host→guest call. Called *after* the originating call returns and after the
/// caller has released the `live_instances` lock — [`app_launch`] re-acquires it.
///
/// This is the kuserd half of the guest-launch boundary (compositor/04 Phase 1):
/// a launched app is a *separate* confined guest with *its own* grants, not the
/// caller's. That the caller may ask, by a grant or by being the desk, was already
/// enforced in the runner sandbox before these reached us.
///
/// A target that is open for the person is raised and not started again ([`launch_app`]), the
/// caller itself among them.
///
/// `asked_by` is the caller, by the start it was running in; whether it is the desk is read off
/// its own instance. Once that start is over nothing it asked for is launched. The desk's ask
/// opens only an app that ships ([`AppBody::to_open`]), and only the desk's launch may carry the file the person picked ([`guest_launch_args`]), because only
/// its surface is the one the person picked it in. What it launches is an app like any
/// other, and never a desk.
#[allow(clippy::too_many_arguments)]
async fn process_pending_launches(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    live_instances: &Arc<LiveInstances>,
    launches: Vec<kotton_wire::runner::LaunchRequest>,
    user_id: Option<String>,
    asked_by: AskedBy<'_>,
) {
    let from_the_desk = matches!(asked_by, AskedBy::Desk(_));
    for launch in launches {
        let app_nsid = launch.app_nsid;
        let launch_args = guest_launch_args(launch.name, launch.args, from_the_desk);
        tracing::info!(%app_nsid, "apps.launch: launching separate confined guest");
        if let Err(e) = launch_app(
            host,
            user_db,
            base,
            Arc::clone(live_instances),
            app_nsid.clone(),
            launch_args,
            user_id.clone(),
            asked_by,
        )
        .await
        {
            tracing::warn!(%app_nsid, error = %e, "apps.launch failed");
        }
    }
}

/// Deliver one string to an app's `on-message` export, unchanged.
///
/// For a client's `AppMessage`. What the daemon itself has to say to the desk goes through
/// [`app_windows_changed`].
///
/// If the app manifest declares `kind = "long-lived"`, the runner subprocess
/// is kept alive between calls via `live_instances`, and spawned by the first
/// message if it is not running.  Otherwise a fresh subprocess is spawned for
/// each message (one-shot model), whose patch list is always empty.
#[allow(clippy::too_many_arguments)]
pub async fn app_message(
    host: &dyn AppHost,
    user_db: &Arc<SqlitePool>,
    base: &Path,
    live_instances: Arc<LiveInstances>,
    app_id: String,
    msg: String,
    user_id: Option<String>,
) -> io::Result<UserResponse> {
    let body = AppBody::to_open(user_db, host.shipped_apps(), &app_id, false).await?;
    let (manifest_toml, manifest) = body.manifest(base, &app_id).await?;
    // As a launch does: a message that starts the app starts it with no `while_open` grant.
    let starts = !live_instances.lock().await.contains_key(&app_id);
    if starts {
        app_closed(&OpenApps { host, live: &live_instances, person: user_id.as_deref() }, user_db, &app_id).await;
    }
    let as_of = live_instances.taken_back(&app_id, user_id.as_deref());
    let approved = body.approved(user_db, &app_id).await?;
    let wasm_path = body.wasm_path;
    let (envelopes, revoked_ids) = envelopes_of(user_db, &app_id).await?;
    if starts {
        // Read, so that the app stays shut where one does not read. Which are good for a number
        // of openings is not used: a message counts as none.
        counted_of(user_db, &app_id, &envelopes).await?;
    }
    let (held, given) = what_it_holds(host, user_db, base, user_id.as_deref(), &app_id, approved, (envelopes, revoked_ids)).await;

    // ── Long-lived mode ───────────────────────────────────────────────────────
    if manifest.kind == AppKind::LongLived {
        // The name the host draws in the frame of every surface this instance
        // opens — `manifest.app.name`, as the install prompt showed it and the
        // person approved it. Read once here and carried on the instance, so an
        // input handler that asks for a second window does not have to find a
        // manifest to name it with.
        let title = manifest.app.name.clone();
        let mut instances = live_instances.lock().await;

        // Spawn a new long-lived runner if one isn't already running for this app.
        // The init op delivers this same message, so its patches are returned
        // directly and we skip the redundant second send below.
        if !instances.contains_key(&app_id) {
            let init_input = RunnerInput {
                manifest_toml: manifest_toml.clone(),
                wasm_path: wasm_path.clone(),
                given,
                for_a_person: user_id.is_some(),
                roots: None,
                occupant: false,
                op: RunnerOp::Message { msg: msg.clone() },
            };
            let started = live_instances.start(host, &app_id, user_id.as_deref(), as_of)?;
            if user_id.is_some() {
                started.recall_transfer(user_db).await;
                started.recall_outside(user_db).await;
            }
            // This path opens no launch surface of its own, but the guest can still ask for one
            // while its init frame is serviced, and a start that failed closes those.
            let spawned = spawn_long_lived_runner(
                host,
                &started,
                &title,
                init_input,
                PersonalReach::of(user_id.as_deref(), held),
                None,
            )
            .await;
            if spawned.is_err() {
                started.end(host).await;
            }
            let (instance, init_output) = spawned?;
            instances.insert(app_id.clone(), instance);
            if let RunnerOutput::MessageHandled {
                patches,
                launches,
                raises,
            } = init_output
            {
                for p in &patches {
                    host.surface_commit(p.surface, p.patch.clone()).await;
                }
                for raised in raises {
                    host.surface_raise(raised).await;
                }
                drop(instances);
                if !launches.is_empty() {
                    process_pending_launches(
                        host,
                        user_db,
                        base,
                        &live_instances,
                        launches,
                        user_id,
                        AskedBy::App(&started),
                    )
                    .await;
                }
                return Ok(UserResponse::AppMessageDelivered {
                    patches: bare_patches(&patches),
                });
            }
            return Ok(UserResponse::AppMessageDelivered { patches: vec![] });
        }

        let op = op_frame(RunnerOp::Message { msg: msg.clone() })?;
        // Take ownership of the instance.  On any I/O error it is dropped
        // without being re-inserted, so the next call triggers a fresh spawn
        // (crash recovery).  On success we re-insert after reading the response.
        let mut instance = instances.remove(&app_id).unwrap();
        let started = Arc::clone(&instance.started);

        let runner_out = exchange(
            &mut instance,
            op,
            host,
            None,
        )
        .await?;

        return match runner_out {
            RunnerOutput::MessageHandled {
                patches,
                launches,
                raises,
            } => {
                instances.insert(app_id.clone(), instance);
                for p in &patches {
                    host.surface_commit(p.surface, p.patch.clone()).await;
                }
                for raised in raises {
                    host.surface_raise(raised).await;
                }
                drop(instances);
                if !launches.is_empty() {
                    process_pending_launches(
                        host,
                        user_db,
                        base,
                        &live_instances,
                        launches,
                        user_id,
                        AskedBy::App(&started),
                    )
                    .await;
                }
                Ok(UserResponse::AppMessageDelivered {
                    patches: bare_patches(&patches),
                })
            }
            RunnerOutput::Error { message } => {
                // Not re-inserted; next call will respawn.
                Err(runner_failed("runner", &message))
            }
            _ => Err(io::Error::other("unexpected runner output for message op")),
        };
    }

    // ── One-shot mode (default) ───────────────────────────────────────────────
    let input = RunnerInput {
        manifest_toml,
        wasm_path,
        given,
        for_a_person: user_id.is_some(),
        roots: None,
        occupant: false,
        op: RunnerOp::Message { msg: msg.clone() },
    };

    let started = live_instances.start(host, &app_id, user_id.as_deref(), as_of)?;
    let runner_out = started.unless_over(spawn_runner(host.runner(), input)).await.inspect_err(|e| {
        let _ = host.events().publish(
            Event::with_payload(
                EventCategory::WASM,
                EventLevel::Error,
                format!("App message error: {app_id}"),
                serde_json::json!({ "app_id": &app_id, "error": e.to_string() }),
            )
            .in_scope(EventScope::of(user_id.as_deref())),
        );
    })?;

    match runner_out {
        RunnerOutput::MessageHandled {
            patches,
            launches,
            raises,
        } => {
            let msg_len = msg.len();
            let patch_count = patches.len();
            let _ = host.events().publish(Event::with_payload(
                EventCategory::WASM,
                EventLevel::Debug,
                format!("App message: {app_id}"),
                serde_json::json!({ "app_id": &app_id, "msg_len": msg_len, "patch_count": patch_count }),
            )
            .in_scope(EventScope::of(user_id.as_deref())));
            // **`surface_of` is gone, and the answer to the question it stood
            // in for is that this list is empty** (RFC-0087, stage 2).
            //
            // Stage 1 left a reverse lookup here — *which surface does this app
            // have open?* — because a one-shot app has no live instance to read
            // a handle off and its patches had to reach something. Asked
            // properly, the answer is that a one-shot message op cannot produce
            // a patch at all: `on-launch` is the only thing that hands a guest a
            // `surface` resource, a one-shot spawn runs `on-message` in a fresh
            // process with an empty resource table, and `commit` is a method on
            // a resource. So the loop below is over a list that is empty by
            // construction, and it routes by handle like every other one rather
            // than guessing on the app's behalf.
            for p in &patches {
                host.surface_commit(p.surface, p.patch.clone()).await;
            }
            if !patches.is_empty() {
                tracing::debug!(
                    %app_id,
                    patch_count,
                    "a one-shot message painted; the patches name their own surfaces"
                );
            }
            for raised in raises {
                host.surface_raise(raised).await;
            }
            if !launches.is_empty() {
                process_pending_launches(
                    host,
                    user_db,
                    base,
                    &live_instances,
                    launches,
                    user_id,
                    AskedBy::App(&started),
                )
                .await;
            }
            Ok(UserResponse::AppMessageDelivered {
                patches: bare_patches(&patches),
            })
        }
        RunnerOutput::Error { message } => {
            let _ = host.events().publish(
                Event::with_payload(
                    EventCategory::WASM,
                    EventLevel::Error,
                    format!("App message error: {app_id}"),
                    serde_json::json!({ "app_id": &app_id, "error": quoted_cut(&message) }),
                )
                .in_scope(EventScope::of(user_id.as_deref())),
            );
            Err(runner_failed("runner", &message))
        }
        _ => Err(io::Error::other("unexpected runner output for message op")),
    }
}

/// Deliver a user input event (keyboard / pointer) to a running app.
///
/// Input is only meaningful for an app that already has a live runner process
/// (long-lived apps launched via [`app_launch`]).  If no live instance exists
/// for `app_id` the event is dropped silently — there is no persistent state to
/// route it to.  Any element patches the app produces in its `on-input` handler
/// are committed back to the compositor.
///
/// A transfer, a file to open outside or a card about a drive that the app asked for in answer is taken here and handed
/// back, for the caller to run ([`Asks::run`]) on a task of its own: the person takes as long as they
/// take to answer.
#[allow(clippy::too_many_arguments)]
pub async fn app_input_event(
    host: &dyn AppHost,
    // `None` where no one person's database is open here. Input delivery does not read
    // it — only a launch the guest *raises* does.
    user_db: Option<&Arc<SqlitePool>>,
    base: &Path,
    live_instances: Arc<LiveInstances>,
    app_id: String,
    // Which of the app's surfaces the event happened on. The compositor knows
    // — it hit-tested a window — and the daemon has used this handle to find
    // `app_id` since stage 1. It is passed on rather than dropped here, because
    // *which window was clicked* is not a question the guest can answer for
    // itself (`TASK-on-input-does-not-say-which-surface`). A handle this
    // instance does not hold is dropped by the runner, which is the side that
    // knows what the guest was given.
    surface: kotton_wire::SurfaceHandle,
    event: kotton_wire::ipc::types::InputEventPayload,
    user_id: Option<String>,
    // The calls the desk's world alone has. Lent for whichever app the event reaches, and
    // answered only for the instance the daemon started as the desk
    // ([`drain_until_result`]).
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<(UserResponse, Asks)> {
    let mut instances = live_instances.lock().await;

    // No running instance → nothing to deliver input to.
    if !instances.contains_key(&app_id) {
        return Ok((UserResponse::AppMessageDelivered { patches: vec![] }, Asks::default()));
    }

    let (may_ask, may_ask_for_a_card) = (event.may_ask_for_a_transfer(), event.may_ask_for_a_drive_card());
    let op = op_frame(RunnerOp::Input { surface, event })?;
    // Take ownership; on any I/O error the instance is dropped (not re-inserted)
    // so a future launch respawns it.
    let mut instance = instances.remove(&app_id).unwrap();
    let from_the_desk = instance.designated;
    let started = Arc::clone(&instance.started);

    let runner_out = exchange(
        &mut instance,
        op,
        host,
        occupant,
    )
    .await?;

    match runner_out {
        RunnerOutput::InputHandled {
            patches,
            launches,
            raises,
            transfer,
            outside,
            drive_card,
        } => {
            let reach = instance.personal.as_ref();
            let transfer = match transfer {
                Some(ask) => transfers::accept(host, &started, reach, user_db, surface, may_ask, ask)?,
                None => None,
            };
            let outside = match outside {
                Some(ask) => transfers::outside::accept(host, &started, reach, user_db, surface, may_ask, ask)?,
                None => None,
            };
            let drive_card = drive_card.and_then(|ask| drive_card::accept(host, &started, reach, surface, may_ask_for_a_card, ask));
            instances.insert(app_id.clone(), instance);
            for p in &patches {
                host.surface_commit(p.surface, p.patch.clone()).await;
            }
            for raised in raises {
                host.surface_raise(raised).await;
            }
            // Release the lock before any guest-initiated launch (app_launch
            // re-acquires it). This is the primary desktop path: a dock/launcher
            // click is an input event whose handler calls `apps::launch`.
            drop(instances);
            if !launches.is_empty() {
                match user_db {
                    Some(db) => {
                        process_pending_launches(
                            host,
                            db,
                            base,
                            &live_instances,
                            launches,
                            user_id,
                            if from_the_desk { AskedBy::Desk(&started) } else { AskedBy::App(&started) },
                        )
                        .await;
                    }
                    // There is no registry to resolve the request against, so this is
                    // not a case to serve quietly.
                    None => tracing::warn!(
                        %app_id,
                        count = launches.len(),
                        "launch requested where no one person's apps are open; ignored"
                    ),
                }
            }
            Ok((UserResponse::AppMessageDelivered { patches: bare_patches(&patches) }, Asks { transfer, outside, drive_card }))
        }
        RunnerOutput::Error { message } => Err(runner_failed("runner", &message)),
        _ => Err(io::Error::other("unexpected runner output for input op")),
    }
}

/// Tell the desk its window list is out of date
/// (`TASK-the-docks-window-list-is-as-stale-as-its-last-repaint`).
///
/// **What is sent is [`kotton_wire::runner::WINDOWS_CHANGED_FRAME`], a constant.** No
/// window, no id, no count: the frame is the same bytes whatever changed, so the one
/// thing it can tell its recipient is *now*. The list is still `list-windows`, answered
/// at the moment it is asked from what the compositor last reported — the pull RFC-0087
/// stage 3b chose, with a moment to pull at.
///
/// *Now* is the one thing the frame carries, and delivered to anybody but the desk it would
/// be the one thing a guest should not have — when some other app's window opened or closed,
/// as a clock it could read. That is why the recipient is chosen and not merely allowed, by
/// [`nudged`]: the instance the daemon started as the desk, and no app, whatever its id.
///
/// **Only a live instance is told.** Nothing is started for it: a desk that is not running
/// has nothing on screen for a word from the daemon to change.
///
/// A launch or a raise the desk asks for while answering is **dropped with a line**, not
/// served. The person did nothing; the host did, and a program that answers the host by
/// opening a window, or by bringing one to the front, is acting on a gesture nobody made.
/// Its patches are served — repainting is what it is told for.
pub async fn app_windows_changed(
    host: &dyn AppHost,
    live_instances: Arc<LiveInstances>,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<()> {
    let mut instances = live_instances.lock().await;
    let app_id = match nudged(instances.iter().map(|(id, i)| (id.as_str(), i.designated))) {
        Ok(Some(id)) => id.to_owned(),
        Ok(None) => return Ok(()),
        Err(claimants) => {
            tracing::error!(
                claimants,
                "more than one live instance is marked as the desk; what the daemon has to say goes to none of them"
            );
            return Ok(());
        }
    };
    say(host, &mut instances, &app_id, kotton_wire::runner::WINDOWS_CHANGED_FRAME, occupant).await
}

/// Tell the app `started` is a start of that what it asked for changed, where it is still running.
///
/// **What is sent is `frame`, a constant**: [`kotton_wire::runner::TRANSFER_CHANGED_FRAME`] or
/// [`kotton_wire::runner::OUTSIDE_CHANGED_FRAME`], for the reason [`app_windows_changed`] sends one: it
/// says *now*, to the app that asked, and how the ask stands is answered when the app asks.
pub(crate) async fn tell(
    host: &dyn AppHost,
    live_instances: &LiveInstances,
    started: &Arc<Started>,
    frame: &'static str,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<()> {
    let mut instances = live_instances.lock().await;
    let asked = instances.get(started.app_id()).is_some_and(|instance| Arc::ptr_eq(&instance.started, started));
    if !asked {
        return Ok(());
    }
    say(host, &mut instances, started.app_id(), frame, occupant).await
}

/// What came to a drive of a person's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveChange {
    /// It was made or removed.
    Is,
    /// It is called or kept otherwise: its name, its keeper or how many places hold all of it.
    Facts,
    /// It waits to be added, or no longer does, or it is called or kept otherwise while it waits.
    Waits,
}

/// A person's drives by id, with what each is, and those that wait to be added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drives {
    here: Vec<(String, Option<RunnerDriveFacts>)>,
    waiting: Vec<WaitingDrive>,
}

/// The drives of `person` as they are now, to be compared after an act that may change one
/// ([`tell_drives_changed`]). What a pass kept back is left out: no app is told it, so none is told
/// that it changed.
pub async fn drives_now(host: &dyn AppHost, person: &str) -> Drives {
    let mut here = Vec::new();
    for drive in host.drives(person).await {
        let facts = host.drive_facts(person, &drive.id).await;
        here.push((drive.id, facts.map(|facts| RunnerDriveFacts { kept_back: Default::default(), ..facts })));
    }
    let as_told = |drive| WaitingDrive { keeps_unsent: false, after_recovery: false, ..drive };
    Drives { here, waiting: host.waiting_drives(person).await.into_iter().map(as_told).collect() }
}

/// What came to each drive that is not as it was.
fn changes(before: &Drives, after: &Drives) -> Vec<(String, DriveChange)> {
    let facts_in = |drives: &Drives, id: &str| drives.here.iter().find(|(drive, _)| drive == id).map(|(_, facts)| facts.clone());
    let gone = before.here.iter().filter(|(id, _)| facts_in(after, id).is_none()).map(|(id, _)| (id.clone(), DriveChange::Is));
    let changed = after.here.iter().filter_map(|(id, facts)| match facts_in(before, id) {
        None => Some((id.clone(), DriveChange::Is)),
        Some(were) => (were != *facts).then(|| (id.clone(), DriveChange::Facts)),
    });
    let mut all: Vec<_> = gone.chain(changed).collect();
    // One that is told as made or removed is told once.
    for (one, other) in [(before, after), (after, before)] {
        for drive in one.waiting.iter().filter(|drive| !other.waiting.contains(drive)) {
            if !all.iter().any(|(id, _)| *id == drive.id) {
                all.push((drive.id.clone(), DriveChange::Waits));
            }
        }
    }
    all
}

/// Tell the running apps of `person`'s what of their drives is not as it was `before`
/// ([`drives_now`]).
pub async fn tell_drives_changed(host: &dyn AppHost, live_instances: &LiveInstances, person: &str, before: &Drives, occupant: Option<&dyn OccupantHost>) {
    for (drive, change) in changes(before, &drives_now(host, person).await) {
        app_drives_changed(host, live_instances, person, &drive, change, occupant).await;
    }
}

/// Tell each running app of `person`'s that holds `drive`, an id, that its drives changed.
///
/// **What is sent is [`kotton_wire::runner::DRIVES_CHANGED_FRAME`], a constant**, for the reason
/// [`app_windows_changed`] sends one: it says *now*, and not which drive. So it is said to an app
/// that can then learn something by asking, and to no other. A drive made or removed is a handle
/// more or less to any app with a grant that reaches it. What a drive is, is told by a handle on
/// the whole of it, so an app that holds a folder there is told of no change to that. Which drives
/// wait is told to an app that writes every drive, and so is a change to that.
///
/// An app that fails is ended, as at any word, and the others are told.
async fn app_drives_changed(
    host: &dyn AppHost,
    live_instances: &LiveInstances,
    person: &str,
    drive: &str,
    change: DriveChange,
    occupant: Option<&dyn OccupantHost>,
) {
    let mut instances = live_instances.lock().await;
    let is_told = |instance: &LongLivedInstance| {
        let whole = |reach: &PersonalReach| [CapabilityKind::Read, CapabilityKind::Write].iter().any(|kind| reach.allows(kind, drive, "/"));
        instance.personal.as_ref().filter(|reach| reach.person() == person).is_some_and(|reach| match change {
            DriveChange::Is => reach.reaches(drive),
            DriveChange::Facts => whole(reach),
            DriveChange::Waits => reach.writes_every_drive(),
        })
    };
    let told: Vec<String> = instances.iter().filter(|(_, instance)| is_told(instance)).map(|(app_id, _)| app_id.clone()).collect();
    for app_id in told {
        if let Err(e) = say(host, &mut instances, &app_id, kotton_wire::runner::DRIVES_CHANGED_FRAME, occupant).await {
            tracing::warn!(%app_id, error = %e, "an app was not told that its drives changed");
        }
    }
}

/// Deliver `word`, the daemon's own, to the running `app_id`, and serve the patches it answers
/// with and nothing else.
async fn say(
    host: &dyn AppHost,
    instances: &mut std::collections::HashMap<String, LongLivedInstance>,
    app_id: &str,
    word: &str,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<()> {
    let op = op_frame(RunnerOp::Message { msg: word.to_owned() })?;
    // Take ownership, as every exchange does: on an I/O error the instance is not
    // put back, so the next launch respawns it.
    let mut instance = instances.remove(app_id).ok_or_else(|| io::Error::other("it is not running"))?;
    let runner_out = exchange(
        &mut instance,
        op,
        host,
        occupant,
    )
    .await?;
    match runner_out {
        RunnerOutput::MessageHandled {
            patches,
            launches,
            raises,
        } => {
            instances.insert(app_id.to_owned(), instance);
            for p in &patches {
                host.surface_commit(p.surface, p.patch.clone()).await;
            }
            if !launches.is_empty() || !raises.is_empty() {
                tracing::warn!(
                    %app_id,
                    launches = launches.len(),
                    raises = raises.len(),
                    "a launch or raise asked for in answer to the daemon; nobody made the gesture, ignored"
                );
            }
            Ok(())
        }
        RunnerOutput::Error { message } => Err(runner_failed("runner", &message)),
        _ => Err(io::Error::other("unexpected runner output for a word from the daemon")),
    }
}

/// Which live instance the daemon's own words are addressed to: the desk, or nobody — and
/// `Err` with the count when more than one is marked as it.
///
/// A free function over `(app_id, designated)` so the addressing can be read and tested
/// without a running process — the same reason [`needs_the_designation`] is one.
///
/// **Two claimants is a bug elsewhere, and it is refused rather than resolved.** It cannot
/// happen today — the desk is one entry of the map, under [`DESK`]. Picking one of two would hide that bug, and fanning out to both would turn it
/// into a clock handed to a second app. Nudging neither keeps the failure a stale dock and
/// a line in the log saying why.
fn nudged<'a>(instances: impl Iterator<Item = (&'a str, bool)>) -> Result<Option<&'a str>, usize> {
    let claimants: Vec<&str> = instances
        .filter(|(_, designated)| *designated)
        .map(|(id, _)| id)
        .collect();
    match claimants.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => Err(many.len()),
    }
}

/// Forward a compositor patch-rejection to the running WASM guest via
/// `on-surface-error`.  Fire-and-forget from the compositor's perspective;
/// this function returns `UserResponse::SurfaceOk` in all non-fatal cases.
pub async fn app_surface_error(
    live_instances: Arc<LiveInstances>,
    app_id: String,
    reason: String,
) -> io::Result<UserResponse> {
    let mut instances = live_instances.lock().await;

    // No running instance → nothing to notify.
    if !instances.contains_key(&app_id) {
        return Ok(UserResponse::SurfaceOk);
    }

    let op = op_frame(RunnerOp::SurfaceError { reason })?;
    let mut instance = instances.remove(&app_id).unwrap();
    let started = Arc::clone(&instance.started);
    let answered = started.unless_over(async {
        instance.write(&op).await?;
        instance.next_frame().await
    });

    match answered.await? {
        RunnerOutput::SurfaceErrorHandled => {
            instances.insert(app_id, instance);
            Ok(UserResponse::SurfaceOk)
        }
        RunnerOutput::Error { message } => Err(runner_failed("runner", &message)),
        _ => Err(io::Error::other(
            "unexpected runner output for surface_error op",
        )),
    }
}

/// Spawn a `kotton-runner --long-lived` process and send the initial frame.
///
/// The first line sent is the full `RunnerInput` JSON; subsequent calls send
/// `RunnerMessage` frames. Responses are read one line at a time.
///
/// Returns the live instance together with the parsed [`RunnerOutput`] of the
/// initial op so callers can collect launch/message patches.
///
/// `started` holds every surface it was opened and asks for, and is the caller's to end where
/// this fails.
async fn spawn_long_lived_runner(
    host: &dyn AppHost,
    started: &Arc<Started>,
    // `manifest.app.name` — what the host draws in the frame of every surface
    // this instance opens, at launch and afterwards.
    title: &str,
    init_input: RunnerInput,
    // What its file calls are checked against, or `None` for one started for nobody.
    personal: Option<PersonalReach>,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<(LongLivedInstance, RunnerOutput)> {
    if !matches!(init_input.op, RunnerOp::Launch { .. }) {
        // A long-lived instance spawned by a *message* rather than a launch
        // (`app_message`, when nothing is running yet) counts a surface that is
        // never opened on `kuid`, as one that was launched counts its own.
        // Closing one nobody opened is a no-op on both sides of the wire.
        started.hold_unshown().await?;
    }

    let runner = host.runner();
    // A runner that cannot be confined is a failed spawn, exactly as one whose binary is not
    // there is.
    let mut child = RunnerChild::start(runner, &init_input, Lifetime::UntilClosed).await?;
    let (stdin, stdout, stderr) = child.take_pipes().expect("its pipes are taken once");

    // Drain the runner's stderr asynchronously, logging each line. It ends where the runner
    // does, which is how the daemon knows of an end nothing was being asked at.
    let ends = Arc::clone(started);
    tokio::spawn(async move {
        drain_stderr(stderr, |line| {
            tracing::warn!(runner = "kotton-runner", stderr = %line, "runner stderr");
        })
        .await;
        ends.note_gone();
    });

    let mut instance = LongLivedInstance {
        stdin: tokio::io::BufWriter::new(stdin),
        stdout: BufReader::new(stdout),
        child,
        started: Arc::clone(started),
        app_id: started.app_id().to_owned(),
        title: title.to_string(),
        // Whether the daemon started this as the desk. Not a second source:
        // `input.occupant` is the same value the runner was told,
        // so the daemon and the guest's world cannot disagree about it.
        designated: init_input.occupant,
        // Not a second source either: it is the same value the runner was told,
        // so *does this screen have the person's files* is answered from what
        // the guest actually holds rather than from a guess about who it is.
        for_a_person: init_input.for_a_person,
        personal,
        windows_shown: Vec::new(),
    };

    let init_output = init_long_lived_runner(&mut instance, init_input, host, occupant).await?;
    Ok((instance, init_output))
}

/// Send the init frame and read its answer, servicing anything the guest asks
/// for along the way.
async fn init_long_lived_runner(
    instance: &mut LongLivedInstance,
    init_input: RunnerInput,
    host: &dyn AppHost,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<RunnerOutput> {
    // Send the initialization frame.
    let frame = input_frame(&init_input)?;
    let started = Arc::clone(&instance.started);
    started.unless_over(instance.write(&frame)).await?;

    // Read the response to the init op. `on-launch` may itself raise a host
    // call, as a desk asking who the person is does, and a single read here would
    // desync the stream.
    //
    // A runner that exits without writing anything (e.g. MOCK_RUNNER_MODE=exit)
    // surfaces as EOF, so the caller never stores a dead instance.
    let init_output = drain_until_result(instance, host, occupant).await?;
    if let RunnerOutput::Error { message } = &init_output {
        return Err(runner_failed("runner init", message));
    }

    Ok(init_output)
}

/// An app runner's `Error`, as this daemon says it: `word`, the daemon's own,
/// then the runner's words. The runner runs an app's code, so its words are
/// another party's, printed as data and to a bounded length ([`quoted_cut`]).
fn runner_failed(word: &str, message: &str) -> io::Error {
    io::Error::other(format!("{word}: {}", quoted_cut(message)))
}

impl LongLivedInstance {
    /// Write one frame, which [`runner_frame`] made, to the runner.
    async fn write(&mut self, frame: &[u8]) -> io::Result<()> {
        self.stdin.write_all(frame).await?;
        self.stdin.flush().await
    }

    /// The next frame the runner writes.
    ///
    /// A frame over the cap of its kind ([`read_frame`]) ends the instance: the rest of it is still
    /// in the pipe and nothing after it can be told apart, so the runner is killed
    /// here and every caller drops the instance on `Err`.
    async fn next_frame(&mut self) -> io::Result<RunnerOutput> {
        let line = match read_frame(&mut self.stdout).await? {
            Ok(line) => line,
            Err(most) => {
                if let Err(e) = self.child.kill().await {
                    tracing::warn!(app_id = %self.app_id, "a runner over its frame limit was not killed: {e}");
                }
                return Err(over_stdout(most));
            }
        };
        if line.is_empty() {
            return Err(io::Error::other("runner exited (EOF)"));
        }
        serde_json::from_slice(&line).map_err(|e| io::Error::other(format!("deserialize runner output: {e}")))
    }
}

/// Read frames from a running instance until a terminal result, servicing any
/// host call raised along the way.
///
/// **Why the read is a loop now.** It was a single `read_line` at four call
/// sites, each of which treated anything but its own terminal frame as
/// "unexpected runner output". That was true while an app could only answer,
/// and stopped being true when the occupant gained a verb that needs a value
/// back mid-op: `create-identity` is called from `on-input` and returns a
/// recovery phrase, so it cannot be queued as an effect and drained afterwards
/// the way `surface::commit` is (DEC-0045).
///
/// A host call that cannot be serviced returns `Err`, which drops the instance
/// rather than re-inserting it — the stream is in an unknown state after a
/// frame nobody could answer, and a dropped instance respawns clean on the
/// next call.
///
/// Once the instance is over ([`Started::end`]) this is an error too, at once unless a call of its
/// is being answered, and then as soon as that has been. The answer is not sent.
async fn drain_until_result(
    instance: &mut LongLivedInstance,
    host: &dyn AppHost,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<RunnerOutput> {
    let started = Arc::clone(&instance.started);
    loop {
        let frame = started.unless_over(instance.next_frame()).await?;
        let RunnerOutput::HostCall { call } = frame else {
            return Ok(frame);
        };
        // **Serviced here rather than in `service_host_call`, because this is
        // where the instance is.** A surface belongs to an instance: the cap is
        // per-instance, the new handle is recorded on the instance, and the
        // designation that says whether a `Background` frame is legitimate is
        // the instance's. `service_host_call` is handed verbs and no instance,
        // by design — every other frame it answers is about the *user*.
        let failed = failure_of(&call);
        // Whom the desk's calls are answered about, for the instance the daemon started as
        // the desk and for no other.
        let person = instance.launched_for().map(str::to_owned);
        let desk = occupant.zip(person.as_deref()).filter(|_| instance.designated);
        let reply = match call {
            // The one check of every call a desk makes, whichever port it comes by.
            _ if desk.is_some_and(|(host, person)| !host.person_is_in(person)) => {
                failed(PERSON_NOT_IN.to_string())
            }
            RunnerHostCall::Surface { verb } => {
                let mut held = started.held().await?;
                let reply = service_surface_call(verb, &mut instance.surface_view(&mut held), host).await?;
                started.note_closed(&held);
                // A desk is what stands behind the windows, so one that shows nothing has ended.
                if instance.designated && held.is_empty() {
                    return Err(io::Error::other("the desk gave back its last surface"));
                }
                reply
            }
            RunnerHostCall::Instance { verb } => {
                let Some(reach) = &instance.personal else {
                    return Err(io::Error::other(
                        "an instance launched for nobody asked what it holds of a person's files; its runner holds no \
                         file port, so it emitted a frame it could not have been asked for",
                    ));
                };
                match verb {
                    RunnerInstanceVerb::Drives => {
                        RunnerHostReply::FileDrives { drives: reach.drives(&host.drives(reach.person()).await) }
                    }
                    RunnerInstanceVerb::AvailableDrives => {
                        RunnerHostReply::FileAvailable { drives: reach.waiting(host.waiting_drives(reach.person()).await) }
                    }
                    // From memory, and holding nothing a transfer that is reading holds.
                    RunnerInstanceVerb::TransferStatus { told } => {
                        RunnerHostReply::FileTransfer { transfer: started.transfer_status(told).await }
                    }
                    RunnerInstanceVerb::StopTransfer => match started.stop_transfer() {
                        true => RunnerHostReply::FileDone,
                        false => RunnerHostReply::FileFailed { message: "not running".to_string() },
                    },
                    RunnerInstanceVerb::OutsideStatus => RunnerHostReply::FilesOutside { files: started.outside_status(reach) },
                    RunnerInstanceVerb::OutsideCutShort => {
                        RunnerHostReply::FilesOutsideCutShort { cut_short: started.outside_cut_short().await }
                    }
                }
            }
            // The person's files: whose they are and what the grant covers are
            // the instance's, so they are answered here for the reason the
            // surface verbs are.
            RunnerHostCall::Files { verb, drive } => {
                let _answering = started.answering().await?;
                service_files_call(verb, drive, instance.personal.as_ref(), &FilesAt { host, started: &started }).await?
            }
            call => service_host_call(call, desk).await?,
        };
        let what = reply.name();
        let reply = match runner_frame(&RunnerMessage { op: RunnerOp::HostReply { reply } })? {
            Some(reply) => reply,
            None => {
                tracing::warn!(app_id = %instance.app_id, reply = what, "a reply over the frame limit was not sent");
                op_frame(RunnerOp::HostReply { reply: failed(over_stdin("the answer to this call")) })?
            }
        };
        started.unless_over(instance.write(&reply)).await?;
    }
}

/// What a desk is told of any call it makes while the person it was started for is not in.
const PERSON_NOT_IN: &str = "unlock first: the person this desk was started for is not in";

/// How `call` is answered when it fails: the reply its port in the runner reads as an error,
/// with the words the app is told.
fn failure_of(call: &RunnerHostCall) -> fn(String) -> RunnerHostReply {
    use RunnerHostReply as Reply;
    match call {
        RunnerHostCall::Auth { .. } => |message| Reply::AuthFailed { error: RunnerAuthError::Daemon { message } },
        RunnerHostCall::Devices { .. } => |message| Reply::DeviceFailed { message },
        RunnerHostCall::Surface { .. } => |message| Reply::SurfaceFailed { message },
        RunnerHostCall::Network { .. } => |message| Reply::NetworkFailed { message },
        RunnerHostCall::Files { .. } | RunnerHostCall::Instance { .. } => |message| Reply::FileFailed { message },
    }
}

/// Answer one surface verb for a running instance (RFC-0087).
///
/// Three verbs: open another surface, list the windows there are, ask for one
/// of them back. They are serviced together because they are the three things
/// that need *this instance* — the cap counts its surfaces, the new handle is
/// recorded on it, the window ids are its own, and the designation that says
/// which of them are legitimate is its.
///
/// **The daemon mints**, as it does at launch, and for the same reason: the
/// handle is what `kuid` draws by and what `kuserd` keys its private
/// `handle -> app` map on, so a value a confined process chose would be a
/// surface the host never agreed to open. The same rule is why a window list
/// carries an id and not a handle.
///
/// Three things can stop a call here and only the last is about authority:
///
/// - **The cap.** [`MAX_SURFACES_PER_INSTANCE`] is unbounded reach otherwise —
///   a guest in a loop making the host open documents until the machine stops.
///   It is answered to the guest, because a resource bound is something an app
///   can sensibly be told.
/// - **An id naming no window this instance was shown.** Also answered to the
///   guest: it is an ordinary mistake, and the list it should have asked for is
///   one call away. Nothing is revealed by the refusal, because there was
///   nothing behind the id.
/// - **A verb the instance's world cannot make.** That is not answered to the
///   guest; it returns `Err`, which drops the instance. An undesignated guest
///   has no `layer-surface` import, so a `Background` frame — or a window list
///   ask — from one means the runner emitted a call it could not have been
///   asked for: a bug in the confinement boundary, which must fail loudly
///   rather than be serviced.
async fn service_surface_call(
    verb: RunnerSurfaceVerb,
    instance: &mut InstanceSurfaces<'_>,
    host: &dyn AppHost,
) -> io::Result<RunnerHostReply> {
    // **The audit, at the process boundary the linker is inside of.** Every verb below the
    // first is reachable only through `layer-surface`, which is added to a runner's linker
    // only for the desk — so an undesignated instance emitting one is
    // a runner making a call its world cannot make. That is a bug in the confinement
    // boundary and it fails loudly rather than being serviced, exactly as `RunnerHostCall::
    // Auth` does. See the note on `LongLivedInstance::designated` for why this is not the
    // second guard it looks like: the absence is enforced *inside* the runner process, and
    // this is the daemon declining to take that process's word for it.
    if needs_the_designation(&verb) && !instance.designated {
        return Err(io::Error::other(format!(
            "an undesignated guest emitted {verb:?}; its linker has no layer-surface \
             interface, so the runner emitted a frame it could not have been asked for"
        )));
    }

    match verb {
        RunnerSurfaceVerb::Create {
            role,
            edge,
            width,
            height,
        } => service_surface_create(role, edge, width, height, instance, host).await,
        RunnerSurfaceVerb::Close { surface } => {
            // **Resolved against this instance's own list**, which is the whole of the
            // confinement: a handle is not something a guest can write — it holds a
            // `resource` and the runner turns that into the handle it was minted — but the
            // runner is a separate process, and the daemon declining to close a surface the
            // instance does not hold is the same audit the designation check is.
            if !instance.surfaces.contains(&surface) {
                return Ok(RunnerHostReply::SurfaceFailed {
                    message: "surface.close: this instance does not hold that surface".into(),
                });
            }
            instance.surfaces.retain(|h| *h != surface);
            host.surface_close(surface).await;
            tracing::info!(
                app_id = %instance.app_id,
                surface = %surface,
                held = instance.surfaces.len(),
                "app gave a surface back"
            );
            Ok(RunnerHostReply::SurfaceReleased)
        }
        RunnerSurfaceVerb::Resize {
            surface,
            width,
            height,
        } => {
            // **Resolved against this instance's own list**, the same audit `Close` above
            // performs and for the same reason: the guest holds a `resource` and cannot
            // write a handle, but the runner is a separate process, and the daemon
            // declining to resize a surface the instance does not hold is where that stops
            // mattering. Without it a runner bug would be a guest resizing somebody else's
            // dock.
            if !instance.surfaces.contains(&surface) {
                return Ok(RunnerHostReply::SurfaceFailed {
                    message: "surface.request-size: this instance does not hold that surface"
                        .into(),
                });
            }
            host.surface_resize(surface, width, height).await;
            Ok(RunnerHostReply::SurfaceResized)
        }
        RunnerSurfaceVerb::SetTitle { surface, title } => {
            // **Resolved against this instance's own list**, the same audit `Close` and
            // `Resize` perform and for the same reason. Without it a runner bug would be a
            // guest writing words into somebody else's title bar, which is the one thing a
            // title must never be able to do.
            if !instance.surfaces.contains(&surface) {
                return Ok(RunnerHostReply::SurfaceFailed {
                    message: "surface.set-title: this instance does not hold that surface".into(),
                });
            }
            host.surface_set_title(surface, bounded_title(&title)).await;
            Ok(RunnerHostReply::SurfaceTitled)
        }
        RunnerSurfaceVerb::ListWindows => Ok(list_windows_for(instance, host).await),
        RunnerSurfaceVerb::RaiseWindow { window } => {
            // Resolved against **this instance's** list, so an id it was never given names
            // nothing. That is the whole of the confinement on this verb: there is no
            // handle on this wire for a guest to guess at, and no window outside the list
            // it was shown that an id can reach.
            let Some(handle) = window_handle(instance.windows_shown, window) else {
                return Ok(RunnerHostReply::SurfaceFailed {
                    message: format!("no window {window} — this app was never shown one"),
                });
            };
            host.surface_restore(handle).await;
            Ok(RunnerHostReply::SurfaceRaised)
        }
    }
}

/// The window list, with an id minted for this instance for each window in it.
///
/// **Ids are handed out here and remembered on the instance**, because an id the daemon
/// forgot is an id `raise-window` cannot resolve. A window this instance has seen before
/// keeps the id it had, so a dock does not renumber itself every time it repaints.
async fn list_windows_for(
    instance: &mut InstanceSurfaces<'_>,
    host: &dyn AppHost,
) -> RunnerHostReply {
    let windows = host.surface_windows().await;
    RunnerHostReply::SurfaceWindows {
        windows: window_views(instance.windows_shown, windows),
    }
}

/// A guest's title, cut to what the host will hold.
///
/// **Here rather than at the compositor**, because this is the first process on the path
/// that a confined one is not: a bound enforced where the string is drawn would be a bound
/// `kuserd` had already stored an unbounded copy of, and `kuserd`'s copy is the one every
/// window list is built from.
///
/// Cut on a `char` boundary and counted in characters, so the bound means the same in every
/// script and what comes out is still a string. Nothing is appended: an ellipsis would be
/// the host writing a character the guest did not, into a field whose whole rule is that
/// the guest supplies the characters — and the bar already truncates visually, in CSS, at
/// whatever width the window actually is.
fn bounded_title(title: &str) -> String {
    title.chars().take(kotton_wire::MAX_TITLE_CHARS).collect()
}

/// Whether a verb is one only the **desk's** world can make.
///
/// The list of what `layer-surface` carries, which is the interface the host adds to a
/// runner's linker only for the desk. A free function so the rule can
/// be read, and tested, without a running instance — and so that adding a verb to that
/// interface without adding it here is a visible omission rather than a silent one.
fn needs_the_designation(verb: &RunnerSurfaceVerb) -> bool {
    match verb {
        // `create-surface` is in every app's world; the *role* is what is not. `Window` is
        // the only member of the enum `world app` carries.
        RunnerSurfaceVerb::Create { role, .. } => role.is_system(),
        // Giving a surface back is `surface.close`, which is in every app's world — the
        // designation decides what may be *created*, not what may be released. Asking
        // again for a size is `surface.request-size`, on the same interface and for the
        // same reason: an app that may hold a surface may say how big it would like it.
        // Saying what a surface is about is `surface.set-title`, the same again — the
        // designation is about which *layers* may exist, and a title is about a surface
        // its holder already has.
        RunnerSurfaceVerb::Close { .. }
        | RunnerSurfaceVerb::Resize { .. }
        | RunnerSurfaceVerb::SetTitle { .. } => false,
        RunnerSurfaceVerb::ListWindows | RunnerSurfaceVerb::RaiseWindow { .. } => true,
    }
}

/// Translate the host's window list into the asking instance's own view of it.
///
/// **The trap this unit exists to avoid, in one function.** What goes out is an id minted
/// for this instance, the host's attribution, the holder's own title for the window, and
/// one bit. What does not go out is the handle — which is minted per machine, is what every
/// surface wire is addressed by, and would tell one app how many surfaces every other app
/// has opened.
///
/// `shown` is the instance's own list, appended to here and never re-keyed: a window keeps
/// the id it was first given, so a dock does not renumber itself between repaints, and an
/// id is never handed to a second window — which is stage 3a's ordinal defect one level up,
/// and the version of it that would send a person's click to somebody else's window.
fn window_views(
    shown: &mut Vec<SurfaceHandle>,
    windows: Vec<kotton_wire::HostWindow>,
) -> Vec<kotton_wire::WindowView> {
    windows
        .into_iter()
        .map(|w| {
            let id = match shown.iter().position(|h| *h == w.handle) {
                Some(i) => i as u64 + 1,
                None => {
                    shown.push(w.handle);
                    shown.len() as u64
                }
            };
            kotton_wire::WindowView {
                id,
                name: w.name,
                title: w.title,
                minimised: w.minimised,
            }
        })
        .collect()
}

/// Which window an instance's id names, or `None` for one it was never given.
///
/// Ids count from 1 so that `0` — the value a guest gets from an uninitialised variable, and
/// the one stage 3a's assessment found `ordinal` answering on a failed lookup — names
/// nothing rather than the first window.
fn window_handle(shown: &[SurfaceHandle], window: u64) -> Option<SurfaceHandle> {
    window
        .checked_sub(1)
        .and_then(|i| shown.get(i as usize))
        .copied()
}

/// Mint, open and record one more surface for a running instance.
async fn service_surface_create(
    role: kotton_wire::SurfaceRole,
    edge: Option<kotton_wire::PanelEdge>,
    width: u32,
    height: u32,
    instance: &mut InstanceSurfaces<'_>,
    host: &dyn AppHost,
) -> io::Result<RunnerHostReply> {
    if instance.surfaces.len() >= MAX_SURFACES_PER_INSTANCE {
        return Ok(RunnerHostReply::SurfaceFailed {
            message: format!(
                "this app already holds {MAX_SURFACES_PER_INSTANCE} surfaces, which is the \
                 most one instance may hold"
            ),
        });
    }

    let handle = SurfaceHandle::mint();
    host.surface_open(
        handle,
        instance.app_id,
        kotton_wire::SurfaceSpec {
            role,
            edge,
            title: instance.title.to_string(),
            width,
            height,
        },
    )
    .await;
    instance.surfaces.push(handle);
    tracing::info!(
        app_id = %instance.app_id,
        surface = %handle,
        ?role,
        ?edge,
        held = instance.surfaces.len(),
        "app created an additional surface"
    );
    Ok(RunnerHostReply::SurfaceCreated { handle })
}

/// Drop the handles and keep the bytes, for the client-facing wire.
///
/// [`UserResponse::AppLaunched`] and [`UserResponse::AppMessageDelivered`]
/// answer a *client* asking what a call drew — the CLI, or any other caller of
/// `AppLaunch` or `AppMessage` — and a client has one view. Which surface a
/// patch was for is the compositor's routing question, answered above by
/// sending each patch to its own handle, and nothing on this wire reads it.
/// Stated here rather than widening a second wire that nobody asked to widen.
fn bare_patches(patches: &[kotton_wire::runner::SurfacePatch]) -> Vec<Vec<u8>> {
    patches.iter().map(|p| p.patch.clone()).collect()
}

/// Send one op, as [`op_frame`] made it, and read the result it produces.
async fn exchange(
    instance: &mut LongLivedInstance,
    op: Vec<u8>,
    host: &dyn AppHost,
    occupant: Option<&dyn OccupantHost>,
) -> io::Result<RunnerOutput> {
    let started = Arc::clone(&instance.started);
    started.unless_over(instance.write(&op)).await?;
    drain_until_result(instance, host, occupant).await
}

/// Exhaust an app's `while_open` grants because no instance of it is running.
///
/// A `while_open` grant is bound to the running process, so when the process is gone the grant
/// is too, and a later start does not inherit it (TASK-a-grant-cannot-be-once-or-while-open).
/// Called where the app's last window closes, and at every start of the app before its grants
/// are read. The start is what holds it for an instance that ended with its person locked,
/// when their database cannot be opened. Idempotent and best-effort: an app with no such grant
/// has nothing to revoke. One that has is taken back as any grant is ([`OpenApps::taking_back`]).
pub async fn app_closed(open: &OpenApps<'_>, user_db: &SqlitePool, app_id: &str) {
    let ended = async {
        if grant_db::holds_while_open(user_db, app_id).await? {
            // Each is revoked by itself, so one that fails leaves others taken back.
            open.taking_back(app_id, async { Ok(grant_db::exhaust_while_open_for_app(user_db, app_id).await) }).await??;
        }
        Ok::<_, io::Error>(())
    };
    if let Err(e) = ended.await {
        tracing::warn!(%app_id, "failed to exhaust while-open grants on close: {e}");
    }
}

/// Send a `Terminate` op to a long-lived runner and wait for it to exit.
///
/// Best-effort: if the runner is already dead or the send fails, we still
/// drop the instance so the process is cleaned up via its `child` field.
pub async fn terminate_long_lived_instance(instance: &mut LongLivedInstance) {
    let Ok(op) = op_frame(RunnerOp::Terminate) else {
        return;
    };
    let _ = instance.write(&op).await;

    // Read one response line (the `on-terminate` result). We give it a short
    // window; if the runner hangs it will be killed when `child` is dropped.
    let timeout = tokio::time::Duration::from_secs(2);
    let _ = tokio::time::timeout(timeout, instance.next_frame()).await;
    // Its process ends as the caller drops it, so no later ask finds it open.
    instance.started.note_gone();
}

/// Register a pre-built web bundle as an installed app (no WASM).
///
/// This is the handler for `AppRegisterBundle`. The bundle directory must
/// exist on disk — the daemon stores the path, not the files.
///
/// Over an installed id it is refused, unless what is installed is a bundle of the same kind
/// (dev or production), which it replaces: the grants stored for the id go first. An id that
/// ships with Kotton is refused, as an install of one is, and so is an id that is no app id.
#[allow(clippy::too_many_arguments)]
pub async fn app_register_bundle(
    open: &OpenApps<'_>,
    user_db: &Arc<SqlitePool>,
    shipped_apps: &Path,
    app_id: String,
    name: String,
    version: String,
    capabilities_json: String,
    bundle_path: String,
    dev: bool,
) -> io::Result<UserResponse> {
    kotton_schemas::AppId::new(app_id.as_str())
        .map_err(|e| io::Error::other(format!("bundle refused: a bundle is registered under an app id: {e}")))?;

    // Validate that bundle_path exists and is a directory.
    let path = std::path::Path::new(&bundle_path);
    if !path.is_dir() {
        return Err(io::Error::other(format!(
            "bundle_path does not exist or is not a directory: {bundle_path}"
        )));
    }

    refuse_over_a_shipped_app(shipped_apps, &app_id).await?;
    let kind = if dev { "dev" } else { "production" };
    let _installing = INSTALLING.lock().await;
    if let Some(installed) = ardb::get_app(user_db, &app_id).await? {
        if installed.bundle_path.is_none() || installed.dev != dev {
            return Err(io::Error::other(format!(
                "bundle refused: {app_id} is already installed, and not as a {kind} bundle — \
                 uninstall it first with `app rm {app_id}`, which removes its data too"
            )));
        }
    }
    open.taking_back(&app_id, ardb::clear_reach(user_db, &app_id)).await?;

    let installed_at = now_rfc3339();
    ardb::insert_bundle_app(
        user_db,
        &app_id,
        &name,
        &version,
        &capabilities_json,
        &bundle_path,
        &installed_at,
        dev,
    )
    .await?;

    tracing::info!(%app_id, %version, %kind, "bundle app registered");
    Ok(UserResponse::AppBundleRegistered { app_id })
}

/// Return the bundle path for an installed app.
///
/// Used by the Tauri host at startup to resolve bundle locations from the
/// registry instead of reading env vars.
pub async fn app_get_bundle_path(
    user_db: &Arc<SqlitePool>,
    app_id: String,
) -> io::Result<UserResponse> {
    let bundle_path = ardb::get_bundle_path(user_db, &app_id).await?;
    Ok(UserResponse::AppBundlePath {
        app_id,
        bundle_path,
    })
}

// ── Role registry ─────────────────────────────────────────────────────────────

/// Required capability strings for each named system role.
/// The target app must declare all of these in its manifest.
fn role_required_caps(role: &str) -> &'static [&'static str] {
    match role {
        "dock" => &["events.subscribe"],
        _ => &[],
    }
}

pub async fn app_get_role(user_db: &Arc<SqlitePool>, role: String) -> io::Result<UserResponse> {
    match role_db::get_role(user_db, &role).await? {
        Some(app_id) => Ok(UserResponse::AppRole { role, app_id }),
        None => Ok(UserResponse::AppNotFound { app_id: role }),
    }
}

pub async fn app_set_role(
    user_db: &Arc<SqlitePool>,
    role: String,
    app_id: String,
) -> io::Result<UserResponse> {
    // Verify the target app is installed and fetch its capabilities.
    let app = ardb::get_app(user_db, &app_id)
        .await?
        .ok_or_else(|| io::Error::other(format!("app not found: {app_id}")))?;
    let caps = app.capabilities;

    // Validate capability contract for the role.
    let required = role_required_caps(&role);
    for req in required {
        if !caps.iter().any(|c| c == req) {
            return Ok(UserResponse::Error {
                message: format!(
                    "app '{app_id}' does not satisfy role '{role}': missing capability '{req}'"
                ),
            });
        }
    }

    role_db::set_role(user_db, &role, &app_id).await?;
    Ok(UserResponse::AppRoleSet { role, app_id })
}

#[cfg(test)]
mod host_call_tests {
    use super::roots_for_the_occupant;

    /// **The occupant is never handed `None` for its roots.** The interface is
    /// the world's promise; the list is what varies. A store with nothing (or
    /// no store, before an identity exists) is an empty `Some`, and a store's
    /// answer passes through untouched. Pinned because the first shell that
    /// imported `kotton:app/roots` failed to instantiate on every locked boot
    /// while the pre-identity launch sent `None`.
    #[test]
    fn the_occupant_is_handed_an_empty_root_set_and_never_none() {
        assert_eq!(
            roots_for_the_occupant(Ok(Vec::new())),
            Some(RunnerRoots::Read(Vec::new())),
            "an empty list is a person with no roots, and it is still Some"
        );
        let one = vec![kotton_wire::runner::RunnerRoot {
            id: "r1".into(),
            name: "This PC".into(),
            members: Vec::new(),
            targets: Vec::new(),
            residency: kotton_wire::runner::RunnerResidency::Full,
            kept: kotton_wire::runner::RunnerKeeping::ThisDeviceOnly,
            tree_path: String::new(),
            granted: true,
            writable: false,
        }];
        assert_eq!(
            roots_for_the_occupant(Ok(one.clone())),
            Some(RunnerRoots::Read(one))
        );
        // **A failure is never an empty list.** This is the line the owner's
        // "all of my roots disappeared" came through.
        for why in [
            RootsUnread::Nobody,
            RootsUnread::NoIdentity,
            RootsUnread::StoreNotLoaded,
            RootsUnread::Locked,
            RootsUnread::IndexUnopenable,
        ] {
            assert_eq!(
                roots_for_the_occupant(Err(why)),
                Some(RunnerRoots::Unread(why)),
                "{why:?} was handed to the occupant as something other than unread"
            );
        }
    }

    /// **The two failures that logged nothing and read as no roots**
    /// (`TASK-a-roots-failure-is-drawn-as-no-roots`): a launch for nobody,
    /// and a person no KEL chain names. Each is its own cause, and each cause
    /// is one sentence with one full stop.
    #[test]
    fn a_launch_for_nobody_and_a_person_with_no_chain_each_say_why_the_roots_are_unread() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let host = RootsHost;

        let nobody = user_roots(&host, tmp.path(), None);
        assert_eq!(nobody, Err(RootsUnread::Nobody));
        assert_eq!(
            RootsUnread::Nobody.words(),
            "No one is signed in, so there are no locations to list."
        );

        // A named person with no KEL under `base`: nothing names them.
        let unnamed = user_roots(&host, tmp.path(), Some("owner"));
        assert_eq!(unnamed, Err(RootsUnread::NoIdentity));
        assert_eq!(
            RootsUnread::NoIdentity.words(),
            "Kotton couldn't load your identity, so it can't list your locations."
        );

        for why in [
            RootsUnread::Nobody,
            RootsUnread::NoIdentity,
            RootsUnread::StoreNotLoaded,
            RootsUnread::Locked,
            RootsUnread::IndexUnopenable,
        ] {
            let words = why.words();
            assert_eq!(words.matches('.').count(), 1, "{why:?}: {words}");
            assert!(words.ends_with('.'), "{why:?}: {words}");
        }
    }

    /// A host that would answer roots if it were ever asked. The two tests
    /// above stop before the host, which is the point.
    struct RootsHost;

    #[async_trait::async_trait]
    impl AppHost for RootsHost {
        fn events(&self) -> &Arc<EventBus> {
            unreachable!("not exercised by these tests")
        }
        fn sign_app_grant(&self, _: &str, _: GrantEnvelope) -> io::Result<GrantEnvelope> {
            unreachable!("not exercised by these tests")
        }
        fn device_public_key(&self, _: &str) -> Option<[u8; 32]> {
            unreachable!("not exercised by these tests")
        }
        fn runner(&self) -> &Path {
            unreachable!("not exercised by these tests")
        }
        fn shipped_apps(&self) -> &Path {
            unreachable!("not exercised by these tests")
        }
        fn user_roots(&self, _: &Path, _: &str, _: &str) -> Result<Vec<RunnerRoot>, RootsUnread> {
            unreachable!("the launch stops before the host is asked")
        }
        fn keys_loaded(&self, _: &str) -> bool {
            true
        }
        /// No store behind this double, so no person's tree either.
        fn personal_tree(&self, _: &str, _: &str) -> Option<Arc<dyn PersonalTree>> {
            None
        }
        async fn surface_open(&self, _: SurfaceHandle, _: &str, _: kotton_wire::SurfaceSpec) {}
        async fn surface_commit(&self, _: SurfaceHandle, _: Vec<u8>) {}
        async fn surface_close(&self, _: SurfaceHandle) {}
        async fn surface_resize(&self, _: SurfaceHandle, _: u32, _: u32) {}
        async fn surface_set_title(&self, _: SurfaceHandle, _: String) {}
        async fn surface_raise(&self, _: SurfaceHandle) {}
        async fn surface_windows(&self) -> Vec<kotton_wire::HostWindow> {
            Vec::new()
        }
        async fn surface_restore(&self, _: SurfaceHandle) {}
    }

    use super::*;

    /// An occupant host that records what it was asked and answers predictably.
    ///
    /// The point of the tests below is the **routing**, not the daemon's
    /// messaging — which is `kotton_msg`'s, tested there, and reached by the
    /// real implementation through the same `msg_host` the IPC arms use. What
    /// is new here, and therefore what is tested here, is that each verb lands
    /// on its own method and that each answer becomes the right reply.
    pub(super) struct Spy {
        pub(super) person_is_in: bool,
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl Spy {
        pub(super) fn new() -> Self {
            Self {
                person_is_in: true,
                asked: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn note(&self, what: &str) {
            self.asked.lock().unwrap().push(what.to_string());
        }
        pub(super) fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl OccupantHost for Spy {
        fn person_is_in(&self, _: &str) -> bool {
            self.person_is_in
        }
        async fn set_display_name(&self, _: &str, _n: &str) -> Result<(), RunnerAuthError> {
            unreachable!("not exercised by these tests")
        }
        async fn read_identity(&self, _: &str) -> Result<RunnerIdentity, RunnerAuthError> {
            unreachable!("not exercised by these tests")
        }
        async fn list_devices(&self, _: &str) -> Result<Vec<RunnerPairedDevice>, String> {
            unreachable!("not exercised by these tests")
        }
        async fn list_browsers(&self, _: &str) -> Result<Vec<RunnerAdmittedBrowser>, String> {
            self.note("list-browsers");
            Ok(vec![RunnerAdmittedBrowser {
                name: "Austin's phone".into(),
                admitted_at: 1_790_337_600,
                last_visit: None,
            }])
        }

        async fn paired_relay(&self, _: &str) -> Result<Option<RunnerRelay>, String> {
            self.note("paired-relay");
            Ok(Some(RunnerRelay {
                name: "droplet.austin.dev:7700".into(),
                reachable: true,
                relays_for: 2,
            }))
        }
        async fn enrolled_vaults(&self, _: &str) -> Result<Vec<RunnerVault>, String> {
            self.note("enrolled-vaults");
            Ok(vec![RunnerVault {
                label: Some("Vault \u{00b7} droplet".into()),
                through: Some("droplet.austin.dev:7700".into()),
                holds: "everything".into(),
                // The two numbers a device has not been told. See
                // `TASK-a-device-never-records-what-its-vault-said-about-capacity`.
                held_bytes: None,
                bought_bytes: None,
                answering: true,
                yours: true,
                vault_name: Some("droplet".into()),
                relay_name: Some("droplet".into()),
                stands_at: Some("http://droplet.austin.dev:7700".into()),
                told_at: Some(1_790_000_000),
            }])
        }
        async fn operated_relays(&self, _: &str) -> Result<Vec<kotton_wire::runner::RunnerOperatedRelay>, String> {
            self.note("operated-relays");
            Ok(vec![kotton_wire::runner::RunnerOperatedRelay {
                name: "droplet".into(),
                key: Some("ab".repeat(32)),
                address: "http://droplet.austin.dev:7700".into(),
                standing: vec!["droplet".into()],
                here: false,
                no_key: None,
            }])
        }

        async fn this_device(&self) -> Result<RunnerThisDevice, String> {
            self.note("this-device");
            Ok(RunnerThisDevice {
                name: "Austin's PC".into(),
                local_reach: true,
            })
        }

    }

    /// **The Devices screen's browser list reaches the occupant host and nothing
    /// else** (`TASK-the-devices-screen-does-not-list-admitted-browsers`).
    ///
    /// The frame is answered by the host the designated shell is handed, the
    /// list as a name and two dates, and the same frame from an instance handed
    /// no occupant host is not serviced at all: an ordinary app cannot read the
    /// list, whatever frame it writes.
    #[tokio::test]
    async fn the_browser_list_reaches_the_occupant_host_and_nothing_else() {
        let spy = Spy::new();
        let ask = |verb| service_host_call(RunnerHostCall::Devices { verb }, Some((&spy, "ana")));

        match ask(RunnerDeviceVerb::ListBrowsers).await.unwrap() {
            RunnerHostReply::Browsers { browsers } => {
                assert_eq!(browsers.len(), 1);
                assert_eq!(browsers[0].name, "Austin's phone");
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(spy.asked(), vec!["list-browsers"]);

        let verb = RunnerDeviceVerb::ListBrowsers;
        let err = service_host_call(RunnerHostCall::Devices { verb }, None).await;
        assert!(err.is_err(), "a browser frame from a non-occupant was serviced: {err:?}");
    }

    /// **The occupant reads its relay, its vaults and this device, each on its
    /// own verb.**
    ///
    /// Three verbs and not one record, because the three fail apart: a relay
    /// that will not answer says nothing about whether a vault is enrolled.
    /// This is the door itself — the same function every occupant frame is
    /// serviced through — so what it proves is that the readout is reachable
    /// from `world occupant` and that each answer becomes its own reply.
    #[tokio::test]
    async fn the_occupant_reads_its_relay_its_vaults_and_this_device() {
        let spy = Spy::new();
        let ask = |verb| service_host_call(RunnerHostCall::Network { verb }, Some((&spy, "ana")));

        match ask(RunnerNetworkVerb::PairedRelay).await.expect("serviced") {
            RunnerHostReply::NetworkRelay { relay } => {
                let relay = relay.expect("a relay is paired");
                assert_eq!(relay.name, "droplet.austin.dev:7700");
                assert!(relay.reachable);
                assert_eq!(relay.relays_for, 2);
            }
            other => panic!("paired-relay: {other:?}"),
        }
        match ask(RunnerNetworkVerb::EnrolledVaults)
            .await
            .expect("serviced")
        {
            RunnerHostReply::NetworkVaults { vaults } => {
                assert_eq!(vaults.len(), 1);
                assert_eq!(
                    vaults[0].through.as_deref(),
                    Some("droplet.austin.dev:7700")
                );
                assert_eq!(vaults[0].holds, "everything");
                assert!(vaults[0].answering);
                // Not zero. A capacity nobody has asked for is unknown, and the
                // wire says so rather than reporting a number it never read.
                assert_eq!(vaults[0].held_bytes, None);
                assert_eq!(vaults[0].bought_bytes, None);
            }
            other => panic!("enrolled-vaults: {other:?}"),
        }
        match ask(RunnerNetworkVerb::ThisDevice).await.expect("serviced") {
            RunnerHostReply::NetworkDevice { device } => {
                assert_eq!(device.name, "Austin's PC");
                assert!(device.local_reach);
            }
            other => panic!("this-device: {other:?}"),
        }
        assert_eq!(
            spy.asked(),
            vec!["paired-relay", "enrolled-vaults", "this-device"]
        );
    }

    /// **A guest that is not the occupant cannot reach the readout.**
    ///
    /// The enforcement is possession of the world — an ordinary app's linker
    /// has no `kotton:app/network` in it, so it does not instantiate — and this
    /// is the second half of that: a frame arriving from a runner that was not
    /// spawned as the occupant is a bug in the confinement boundary, so it
    /// drops the instance rather than being serviced. Held to the same rule as
    /// a contacts frame, and for the same reason.
    #[tokio::test]
    async fn a_network_frame_from_a_non_occupant_drops_the_instance() {
        for verb in [
            RunnerNetworkVerb::PairedRelay,
            RunnerNetworkVerb::EnrolledVaults,
            RunnerNetworkVerb::ThisDevice,
        ] {
            let err = service_host_call(RunnerHostCall::Network { verb: verb.clone() }, None)
                .await
                .expect_err("a non-occupant network frame must not be serviced");
            assert!(
                err.to_string().contains("not the occupant"),
                "{verb:?}: {err}"
            );
        }
    }

    /// A guest may say what to open, and may not say who the app is.
    ///
    /// The keys `app_launch` fills in from the session — `mode`, `users`,
    /// `did`, `display_name`, and the window `name` the caller passes
    /// separately — are dropped from what a confined guest asked for. It fills
    /// them in only when absent, so a guest that could name one would be
    /// writing a fact about the *person's* session: `mode=welcome` puts first
    /// run in front of someone who already has an identity, and `did=` tells
    /// the launched app it is running as somebody else.
    #[test]
    fn a_guest_cannot_author_the_launch_arguments_the_host_owns() {
        let args = super::guest_launch_args(
            Some("Editor".to_owned()),
            vec![
                ("path".to_owned(), "notes/trip.md".to_owned()),
                ("mode".to_owned(), "welcome".to_owned()),
                ("did".to_owned(), "did:key:zSomeoneElse".to_owned()),
                ("display_name".to_owned(), "someone-else".to_owned()),
                ("users".to_owned(), "a,b".to_owned()),
                ("names".to_owned(), "Someone\u{1f}Else".to_owned()),
                ("name".to_owned(), "Not the editor".to_owned()),
            ],
            true,
        );

        assert_eq!(
            args,
            vec![
                ("name".to_owned(), "Editor".to_owned()),
                ("path".to_owned(), "notes/trip.md".to_owned()),
            ],
            "a host-authored key survived a guest-requested launch: {args:?}"
        );
    }

    /// And the ordinary case still carries what it is for.
    #[test]
    fn a_guest_launch_carries_the_path_it_asked_for() {
        let args = super::guest_launch_args(
            None,
            vec![("path".to_owned(), "trip-2026.md".to_owned())],
            true,
        );
        assert_eq!(args, vec![("path".to_owned(), "trip-2026.md".to_owned())]);
    }

    /// **The powerbox rule: a path is the occupant's word, and nobody else's.**
    ///
    /// A `path` that survives `guest_launch_args` becomes a grant —
    /// `hand_over_picked_file` mints the launched app a while-open capability
    /// on that file — so an ordinary confined app asking for one would be
    /// minting itself a capability on a file it never declared and the person
    /// never picked. It is stripped here rather than refused at the mint,
    /// because stripping also stops the launched app being *told* a path it
    /// holds no grant on. The rest of the launch survives: refusing it outright
    /// would let a guest deny a person their own editor by asking wrongly.
    #[test]
    fn a_path_from_a_guest_that_is_not_the_occupant_is_stripped() {
        let args = super::guest_launch_args(
            Some("Editor".to_owned()),
            vec![
                ("path".to_owned(), "photos/receipts.md".to_owned()),
                ("theme".to_owned(), "light".to_owned()),
            ],
            false,
        );
        assert_eq!(
            args,
            vec![
                ("name".to_owned(), "Editor".to_owned()),
                ("theme".to_owned(), "light".to_owned()),
            ],
            "a non-occupant guest handed another app a file: {args:?}"
        );
    }

    /// **The window list is the host's view, and the id is this instance's name for it.**
    ///
    /// RFC-0087 stage 3b's trap, as an assertion: nothing a guest supplied is in the list,
    /// and the handle — the value every surface wire is addressed by — does not leave the
    /// daemon. A designated app learns three things about a window and no fourth.
    #[test]
    fn a_window_list_carries_the_hosts_words_and_never_a_handle() {
        let a = SurfaceHandle::mint();
        let b = SurfaceHandle::mint();
        let mut shown = Vec::new();

        let views = window_views(
            &mut shown,
            vec![
                kotton_wire::HostWindow {
                    handle: a,
                    name: "Notes".into(),
                    title: Some("Shopping".into()),
                    minimised: false,
                },
                kotton_wire::HostWindow {
                    handle: b,
                    name: "Messages".into(),
                    title: None,
                    minimised: true,
                },
            ],
        );

        assert_eq!(views.len(), 2);
        assert_eq!(views[0].id, 1, "ids count from 1, so 0 names nothing");
        assert_eq!(views[0].name, "Notes");
        // The holder's own title travels beside the host's name, and neither stands in for
        // the other: a window that has said nothing carries `None` rather than its name.
        assert_eq!(views[0].title.as_deref(), Some("Shopping"));
        assert_eq!(views[1].name, "Messages");
        assert_eq!(views[1].title, None);
        assert!(!views[0].minimised);
        assert_eq!(views[1].id, 2);
        assert!(views[1].minimised);

        // Nothing in what crosses to the guest spells a handle.
        let json = serde_json::to_string(&views).unwrap();
        for handle in [a, b] {
            assert!(
                !json.contains(&handle.to_string()),
                "a window list that carries a handle hands one app a name for another \
                 app's surface: {json}"
            );
        }
    }

    /// An id is stable across asks and is never handed to a second window.
    ///
    /// Both halves matter, and the second is the sharp one: a list that renumbered from the
    /// current stack would give a closed window's id to whatever took its place, and the
    /// next `raise-window` would bring back somebody else's window. That is stage 3a's
    /// ordinal defect — *a freed slot given to the next push* — one level up.
    #[test]
    fn an_id_is_stable_across_asks_and_is_never_reused() {
        let a = SurfaceHandle::mint();
        let b = SurfaceHandle::mint();
        let c = SurfaceHandle::mint();
        let win = |h: SurfaceHandle, name: &str| kotton_wire::HostWindow {
            handle: h,
            name: name.into(),
            title: None,
            minimised: false,
        };
        let mut shown = Vec::new();

        let first = window_views(&mut shown, vec![win(a, "a"), win(b, "b")]);
        assert_eq!(first.iter().map(|w| w.id).collect::<Vec<_>>(), vec![1, 2]);

        // `a` closes and `c` opens. `b` keeps the id it had; `c` gets a new one.
        let second = window_views(&mut shown, vec![win(b, "b"), win(c, "c")]);
        assert_eq!(second[0].id, 2, "b keeps the id it was given");
        assert_eq!(second[1].id, 3, "c is a new window and gets a new id");
        assert_eq!(
            window_handle(&shown, 1),
            Some(a),
            "the id of the window that closed still names it, and nothing else"
        );
    }

    /// An id this instance was never given names nothing.
    ///
    /// The whole of the confinement on `raise-window`: there is no handle on that wire to
    /// guess at, and an id is resolved against the asking instance's own list — so there is
    /// no window outside the list it was shown that an id can reach.
    #[test]
    fn an_id_the_instance_was_never_given_names_nothing() {
        let a = SurfaceHandle::mint();
        let shown = vec![a];

        assert_eq!(window_handle(&shown, 1), Some(a));
        assert_eq!(window_handle(&shown, 0), None, "0 is not the first window");
        assert_eq!(window_handle(&shown, 2), None);
        assert_eq!(window_handle(&shown, u64::MAX), None);
        assert_eq!(window_handle(&[], 1), None);
    }

    /// The window-list nudge goes to the designated instance and to nobody else
    /// (`TASK-the-docks-window-list-is-as-stale-as-its-last-repaint`).
    ///
    /// The frame is empty, so *when* is all it says — and when some other app's window
    /// opened is a clock an ordinary guest must not be handed. An undesignated instance
    /// is never addressed, however many are live; with no designated one, nobody is; with
    /// two, nobody is either, and the count comes back to be logged.
    #[test]
    fn the_window_nudge_is_addressed_to_the_designated_instance_alone() {
        use super::nudged;
        assert_eq!(
            nudged([("app.editor", false), ("sh.kotton.shell", true), ("app.notes", false)].into_iter()),
            Ok(Some("sh.kotton.shell"))
        );
        assert_eq!(
            nudged([("app.editor", false), ("app.notes", false)].into_iter()),
            Ok(None),
            "no designated instance, no nudge — not the first live one"
        );
        assert_eq!(nudged(std::iter::empty()), Ok(None));
        // Never more than one, whatever the map holds: a bug elsewhere that marked two
        // instances designated is refused and counted, not resolved by picking one.
        assert_eq!(nudged([("b.second", true), ("a.first", true)].into_iter()), Err(2));
    }

    /// Every verb `layer-surface` carries needs the designation, and the one `world app`
    /// carries does not.
    ///
    /// The audit arm's rule, read as a list. A verb added to that interface without being
    /// added here would be serviced for any app whose runner emitted it — which is the one
    /// thing this arm exists to stop.
    #[test]
    fn only_the_designated_worlds_verbs_need_the_designation() {
        assert!(!needs_the_designation(&RunnerSurfaceVerb::Create {
            role: kotton_wire::SurfaceRole::Window,
            edge: None,
            width: 1,
            height: 1,
        }));
        for role in [
            kotton_wire::SurfaceRole::Background,
            kotton_wire::SurfaceRole::Panel,
        ] {
            assert!(needs_the_designation(&RunnerSurfaceVerb::Create {
                role,
                edge: None,
                width: 1,
                height: 1,
            }));
        }
        assert!(needs_the_designation(&RunnerSurfaceVerb::ListWindows));
        assert!(needs_the_designation(&RunnerSurfaceVerb::RaiseWindow {
            window: 1
        }));
        // Giving a surface back and asking again for a size are both `surface`'s, which
        // every app's world carries: the designation decides what may be *created*, not
        // what may be said about a surface an app already holds.
        assert!(!needs_the_designation(&RunnerSurfaceVerb::Close {
            surface: SurfaceHandle::mint()
        }));
        assert!(!needs_the_designation(&RunnerSurfaceVerb::Resize {
            surface: SurfaceHandle::mint(),
            width: 1,
            height: 1,
        }));
    }

    /// A host that records the surface calls it is handed, and refuses everything else.
    ///
    /// Everything the surface verbs do not touch is `unreachable!`, which is this module's
    /// own idiom (see [`Spy`]): a double that answered a question the code under test never
    /// asks is a double that can make the test pass for the wrong reason.
    #[derive(Default)]
    struct SurfaceSpy {
        opened: std::sync::Mutex<Vec<kotton_wire::SurfaceHandle>>,
        closed: std::sync::Mutex<Vec<kotton_wire::SurfaceHandle>>,
        resized: std::sync::Mutex<Vec<(kotton_wire::SurfaceHandle, u32, u32)>>,
        titled: std::sync::Mutex<Vec<(kotton_wire::SurfaceHandle, String)>>,
    }

    impl SurfaceSpy {
        fn closed(&self) -> Vec<kotton_wire::SurfaceHandle> {
            self.closed.lock().unwrap().clone()
        }
        fn resized(&self) -> Vec<(kotton_wire::SurfaceHandle, u32, u32)> {
            self.resized.lock().unwrap().clone()
        }
        fn titled(&self) -> Vec<(kotton_wire::SurfaceHandle, String)> {
            self.titled.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl AppHost for SurfaceSpy {
        fn events(&self) -> &Arc<EventBus> {
            unreachable!("not exercised by these tests")
        }
        fn sign_app_grant(&self, _: &str, _: GrantEnvelope) -> io::Result<GrantEnvelope> {
            unreachable!("not exercised by these tests")
        }
        fn device_public_key(&self, _: &str) -> Option<[u8; 32]> {
            unreachable!("not exercised by these tests")
        }
        fn runner(&self) -> &Path {
            unreachable!("not exercised by these tests")
        }
        fn shipped_apps(&self) -> &Path {
            unreachable!("not exercised by these tests")
        }
        /// No store behind this double, so no roots — which is a fact about
        /// this host and not an empty set (RFC-0071 R11).
        fn user_roots(&self, _: &Path, _: &str, _: &str) -> Result<Vec<RunnerRoot>, RootsUnread> {
            Err(RootsUnread::StoreNotLoaded)
        }
        /// This double stands for a host whose person is in with keys; the
        /// launch tests here are about grants, bodies and surfaces.
        fn keys_loaded(&self, _: &str) -> bool {
            true
        }
        /// No store behind this double, so no person's tree either.
        fn personal_tree(&self, _: &str, _: &str) -> Option<Arc<dyn PersonalTree>> {
            None
        }
        async fn surface_open(
            &self,
            handle: SurfaceHandle,
            _app_id: &str,
            _spec: kotton_wire::SurfaceSpec,
        ) {
            self.opened.lock().unwrap().push(handle);
        }
        async fn surface_commit(&self, _handle: SurfaceHandle, _patch: Vec<u8>) {
            unreachable!("not exercised by these tests")
        }
        async fn surface_close(&self, handle: SurfaceHandle) {
            self.closed.lock().unwrap().push(handle);
        }
        async fn surface_resize(&self, handle: SurfaceHandle, width: u32, height: u32) {
            self.resized.lock().unwrap().push((handle, width, height));
        }
        async fn surface_set_title(&self, handle: SurfaceHandle, title: String) {
            self.titled.lock().unwrap().push((handle, title));
        }
        async fn surface_raise(&self, _handle: SurfaceHandle) {
            unreachable!("not exercised by these tests")
        }
        async fn surface_windows(&self) -> Vec<kotton_wire::HostWindow> {
            unreachable!("not exercised by these tests")
        }
        async fn surface_restore(&self, _handle: SurfaceHandle) {
            unreachable!("not exercised by these tests")
        }
    }

    /// An instance that holds `surfaces` and has been shown no windows.
    ///
    /// The whole of what a surface verb is entitled to see ([`InstanceSurfaces`]) — which is
    /// the point: before that type existed this took a `LongLivedInstance`, and a
    /// `LongLivedInstance` owns a child process, so none of the audits below could be
    /// reached without spawning a runner.
    fn asking<'a>(
        surfaces: &'a mut Vec<SurfaceHandle>,
        shown: &'a mut Vec<SurfaceHandle>,
        designated: bool,
    ) -> InstanceSurfaces<'a> {
        InstanceSurfaces {
            surfaces,
            windows_shown: shown,
            app_id: "sh.kotton.shell",
            title: "Kotton",
            designated,
        }
    }

    /// **A size is asked for on a surface this instance holds, or the host never hears it.**
    ///
    /// `surface.request-size` was a stub on the host's side until
    /// `TASK-the-dock-is-its-pill-and-the-band-beside-it-is-nothing` made the dock's width
    /// real, and the audit it gained is the one `Close` has: the guest holds a `resource`
    /// and cannot write a handle, but the runner is a separate process, so the daemon
    /// declines to take that process's word for which surface is being named. Without it a
    /// runner bug would be one app resizing another app's dock.
    ///
    /// The refusal is answered to the guest rather than dropping the instance, because a
    /// handle is not an authority claim — it is a mistake, and nothing is revealed by
    /// saying so.
    #[tokio::test]
    async fn a_resize_reaches_the_host_only_for_a_surface_this_instance_holds() {
        let host = SurfaceSpy::default();
        let mine = SurfaceHandle::mint();
        let somebody_elses = SurfaceHandle::mint();
        let mut surfaces = vec![mine];
        let mut shown = Vec::new();

        let reply = service_surface_call(
            RunnerSurfaceVerb::Resize {
                surface: mine,
                width: 620,
                height: 64,
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("a held surface is not a confinement-boundary bug");
        assert!(
            matches!(reply, RunnerHostReply::SurfaceResized),
            "a held surface's ask is forwarded: {reply:?}"
        );
        assert_eq!(
            host.resized(),
            vec![(mine, 620, 64)],
            "the numbers the guest named, unchanged — the compositor does the clamping"
        );

        let reply = service_surface_call(
            RunnerSurfaceVerb::Resize {
                surface: somebody_elses,
                width: 4096,
                height: 64,
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("naming a surface you do not hold is a mistake, not a boundary bug");
        match reply {
            RunnerHostReply::SurfaceFailed { message } => assert!(
                message.contains("does not hold that surface"),
                "the refusal says what was wrong: {message}"
            ),
            other => panic!("a surface this instance does not hold was resized: {other:?}"),
        }
        assert_eq!(
            host.resized(),
            vec![(mine, 620, 64)],
            "**the host never saw it** — the audit is before the forward, not after"
        );
        assert_eq!(
            surfaces,
            vec![mine],
            "a resize is not a close: the list is the same either way"
        );

        // And it is not the designation doing the work. An ordinary app holds `surface`,
        // so an undesignated instance may ask for a size on a surface it holds — the audit
        // above is about *which* surface, which is the only question here.
        let reply = service_surface_call(
            RunnerSurfaceVerb::Resize {
                surface: mine,
                width: 700,
                height: 64,
            },
            &mut asking(&mut surfaces, &mut shown, false),
            &host,
        )
        .await
        .expect("`surface` is in every app's world");
        assert!(matches!(reply, RunnerHostReply::SurfaceResized));
        assert_eq!(host.resized().len(), 2);
    }

    /// **A title is set on a surface this instance holds, or the host never hears it.**
    ///
    /// The same audit `Resize` and `Close` carry, on the verb where it is sharpest: a
    /// title is *text the person reads in a title bar*, so a runner bug that let one app
    /// name another app's surface would be one app writing words into somebody else's
    /// window — which is the one thing a title must never be able to do, and the reason
    /// `set-title` is a verb on the resource rather than a function taking a handle.
    #[tokio::test]
    async fn a_title_reaches_the_host_only_for_a_surface_this_instance_holds() {
        let host = SurfaceSpy::default();
        let mine = SurfaceHandle::mint();
        let somebody_elses = SurfaceHandle::mint();
        let mut surfaces = vec![mine];
        let mut shown = Vec::new();

        let reply = service_surface_call(
            RunnerSurfaceVerb::SetTitle {
                surface: mine,
                title: "Files \u{2014} Documents".into(),
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("a held surface is not a confinement-boundary bug");
        assert!(
            matches!(reply, RunnerHostReply::SurfaceTitled),
            "a held surface's title is forwarded: {reply:?}"
        );
        assert_eq!(
            host.titled(),
            vec![(mine, "Files \u{2014} Documents".to_owned())],
            "the characters the guest wrote, unchanged — the host decides how they are drawn"
        );

        let reply = service_surface_call(
            RunnerSurfaceVerb::SetTitle {
                surface: somebody_elses,
                title: "Settings".into(),
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("naming a surface you do not hold is a mistake, not a boundary bug");
        match reply {
            RunnerHostReply::SurfaceFailed { message } => assert!(
                message.contains("does not hold that surface"),
                "the refusal says what was wrong: {message}"
            ),
            other => panic!("a surface this instance does not hold was titled: {other:?}"),
        }
        assert_eq!(
            host.titled().len(),
            1,
            "**the host never saw it** — the audit is before the forward, not after"
        );

        // And it is not the designation doing the work. `surface.set-title` is in every
        // app's world, so an undesignated instance may title a surface it holds: the
        // designation decides which *layers* may exist, not what an app may say about a
        // window it already has.
        let reply = service_surface_call(
            RunnerSurfaceVerb::SetTitle {
                surface: mine,
                title: "Terminal".into(),
            },
            &mut asking(&mut surfaces, &mut shown, false),
            &host,
        )
        .await
        .expect("`surface` is in every app's world");
        assert!(matches!(reply, RunnerHostReply::SurfaceTitled));
        assert_eq!(host.titled().len(), 2);
        assert!(!needs_the_designation(&RunnerSurfaceVerb::SetTitle {
            surface: mine,
            title: String::new(),
        }));
    }

    /// **A title is cut to the host's bound before anything holds it.**
    ///
    /// The bound is the host's business and not the guest's, so the string is cut where the
    /// handle is resolved — the first process on this path that a confined one is not —
    /// rather than where it is drawn. Without that, `kuserd` would store whatever length a
    /// guest chose, in a map every window list is built from, and a loop calling
    /// `set-title` would be a confined app deciding how much of the daemon's memory a
    /// window costs.
    ///
    /// **Characters, not bytes, and nothing appended.** A bound counted in bytes would mean
    /// a different number of letters in every script, and cutting mid-character would hand
    /// the compositor something that is not a string. An ellipsis would be the host writing
    /// a character the guest did not, into the one field whose rule is that the guest
    /// supplies the characters — and the bar already truncates visually, in CSS, at
    /// whatever width the window actually is.
    #[tokio::test]
    async fn a_title_is_cut_to_the_hosts_bound_and_never_mid_character() {
        let host = SurfaceSpy::default();
        let mine = SurfaceHandle::mint();
        let mut surfaces = vec![mine];
        let mut shown = Vec::new();

        // Four bytes per character, so a byte-counted bound would cut inside one.
        let long: String = "\u{1f5c2}".repeat(kotton_wire::MAX_TITLE_CHARS + 40);
        let reply = service_surface_call(
            RunnerSurfaceVerb::SetTitle {
                surface: mine,
                title: long.clone(),
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("a long title is not a boundary bug");
        assert!(matches!(reply, RunnerHostReply::SurfaceTitled), "{reply:?}");

        let (_, kept) = host.titled().pop().expect("the host was told");
        assert_eq!(
            kept.chars().count(),
            kotton_wire::MAX_TITLE_CHARS,
            "the bound is counted in characters"
        );
        assert!(
            kept.starts_with('\u{1f5c2}'),
            "it is still a string: {kept:?}"
        );
        assert!(long.starts_with(&kept), "nothing was added, only cut");

        // A title already inside the bound crosses untouched — the cut is a bound, not a
        // format.
        let short = "Files \u{2014} Documents";
        service_surface_call(
            RunnerSurfaceVerb::SetTitle {
                surface: mine,
                title: short.into(),
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("a short title is not a boundary bug");
        assert_eq!(host.titled().pop().expect("told").1, short);
    }

    /// **The same audit on `Close`, which is where it was written first and has never been
    /// tested.**
    ///
    /// It could not be: the dispatch took a `LongLivedInstance`, which owns a running
    /// child, so reaching four lines about a `Vec` meant spawning a runner. It is here now
    /// because [`InstanceSurfaces`] exists, and it is here rather than only on `Resize`
    /// because the two are one rule and a rule tested on one of its two sites is a rule
    /// half held.
    #[tokio::test]
    async fn a_close_reaches_the_host_only_for_a_surface_this_instance_holds() {
        let host = SurfaceSpy::default();
        let mine = SurfaceHandle::mint();
        let somebody_elses = SurfaceHandle::mint();
        let mut surfaces = vec![mine];
        let mut shown = Vec::new();

        let reply = service_surface_call(
            RunnerSurfaceVerb::Close {
                surface: somebody_elses,
            },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("naming a surface you do not hold is a mistake, not a boundary bug");
        assert!(matches!(reply, RunnerHostReply::SurfaceFailed { .. }));
        assert!(host.closed().is_empty(), "the host never saw it");
        assert_eq!(
            surfaces,
            vec![mine],
            "and nothing was taken off this instance's list"
        );

        let reply = service_surface_call(
            RunnerSurfaceVerb::Close { surface: mine },
            &mut asking(&mut surfaces, &mut shown, true),
            &host,
        )
        .await
        .expect("a held surface is not a confinement-boundary bug");
        assert!(matches!(reply, RunnerHostReply::SurfaceReleased));
        assert_eq!(host.closed(), vec![mine]);
        assert!(
            surfaces.is_empty(),
            "the cap is counted on this list, so a close that did not shorten it would be              an app charged for a surface it gave back"
        );
    }

    /// **An app runner's `Error` is printed as data, to the stated length,
    /// after the daemon's own word**: the words are written by the app's code,
    /// so a backtick and a line break in them are printed by their escapes, and
    /// words past the bound are cut and say so.
    #[test]
    fn a_runners_words_are_printed_as_data_and_to_the_bound() {
        let forged = "no `surface`\nFORGED: launched";
        assert_eq!(
            runner_failed("runner", forged).to_string(),
            "runner: `no \\u{60}surface\\u{60}\\nFORGED: launched`"
        );
        assert_eq!(
            runner_failed("runner init", forged).to_string(),
            "runner init: `no \\u{60}surface\\u{60}\\nFORGED: launched`"
        );
        let long = "x".repeat(kotton_wire::note::MAX_SAID_CHARS + 88);
        assert_eq!(
            runner_failed("runner", &long).to_string(),
            format!(
                "runner: `{}` (cut: 88 more characters)",
                "x".repeat(kotton_wire::note::MAX_SAID_CHARS)
            )
        );
    }
}

// ---------------------------------------------------------------------------
// The desk, and every other launch
// ---------------------------------------------------------------------------

/// The desk is the program beside the daemon, and an app a person installs is an ordinary app
/// whatever its manifest says.
#[cfg(test)]
pub(super) mod desk_tests {
    use super::*;
    use crate::daemon::db::{outside_db, transfers_db};

    /// The desk's own id, which an installed app may also declare.
    const DESKS_ID: &str = "sh.kotton.shell";

    /// A manifest for `id` that asks for every app's events.
    fn manifest(id: &str, kind: &str) -> String {
        format!(
            "[app]\n\
             id      = \"{id}\"\n\
             name    = \"Kotton\"\n\
             version = \"0.1.0\"\n\
             kind    = \"{kind}\"\n\
             \n\
             [capabilities]\n\
             \"events.subscribe\" = [\"*\"]\n"
        )
    }

    /// `dir` holding a program whose manifest names [`DESKS_ID`].
    fn a_body_in(dir: &Path, kind: &str) {
        std::fs::create_dir_all(dir).expect("the body's directory");
        std::fs::write(dir.join("app.wasm"), b"a program").expect("its wasm");
        std::fs::write(dir.join("manifest.toml"), manifest(DESKS_ID, kind)).expect("its manifest");
    }

    // ── The launch itself ────────────────────────────────────────────────────

    /// A host that answers the four questions `app_launch` asks before it spawns, and
    /// hands it a runner that writes down what it was told.
    ///
    /// `device` and `tree` are the two answers a hand-off needs: the person's device key, to
    /// sign the grant with, and the person's tree to say what a path names. A launch with
    /// neither hands nothing over.
    ///
    /// `keys_loaded` is whether the person's store holds their keys; `false`
    /// stands for a session whose store was opened without them, the launch
    /// that is demoted to nobody with a `notice`.
    ///
    /// `surfaces` is every surface it was asked to open, close or bring forward, in order.
    struct LaunchHost {
        events: Arc<EventBus>,
        device: Option<ed25519_dalek::SigningKey>,
        runner: PathBuf,
        shipped_apps: PathBuf,
        tree: Option<Arc<dyn PersonalTree>>,
        /// A drive of the person's beside the first, and its tree.
        own: Option<(NamedDrive, Arc<dyn PersonalTree>)>,
        /// Whether a storage keeps the person's tree in `data`, which is a drive only then.
        first_is_kept: bool,
        keys_loaded: bool,
        surfaces: std::sync::Mutex<Vec<SurfaceCall>>,
    }

    /// One surface call a [`LaunchHost`] was handed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SurfaceCall {
        Opened(SurfaceHandle),
        Closed(SurfaceHandle),
        Raised(SurfaceHandle),
        Restored(SurfaceHandle),
    }

    // Read only by the unix-only test of a second launch, which stands a shell in for the
    // first instance.
    #[cfg(unix)]
    impl LaunchHost {
        fn surface_calls(&self) -> Vec<SurfaceCall> {
            self.surfaces.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl AppHost for LaunchHost {
        fn events(&self) -> &Arc<EventBus> {
            &self.events
        }
        fn sign_app_grant(&self, _: &str, envelope: GrantEnvelope) -> io::Result<GrantEnvelope> {
            let device = self.device.as_ref().ok_or_else(|| io::Error::other("no key reads"))?;
            Ok(kotton_crypto::app_grant::sign(envelope, &[9; 32], device)?)
        }
        fn device_public_key(&self, _: &str) -> Option<[u8; 32]> {
            Some(self.device.as_ref()?.verifying_key().to_bytes())
        }
        fn runner(&self) -> &Path {
            &self.runner
        }
        fn shipped_apps(&self) -> &Path {
            &self.shipped_apps
        }
        /// No store behind this double, so no roots — which is a fact about
        /// this host and not an empty set (RFC-0071 R11).
        fn user_roots(&self, _: &Path, _: &str, _: &str) -> Result<Vec<RunnerRoot>, RootsUnread> {
            Err(RootsUnread::StoreNotLoaded)
        }
        fn keys_loaded(&self, _: &str) -> bool {
            self.keys_loaded
        }
        /// The tree of a drive when the test seeded one, and none otherwise.
        fn personal_tree(&self, _: &str, drive: &str) -> Option<Arc<dyn PersonalTree>> {
            match &self.own {
                Some((own, tree)) if own.id == drive => Some(Arc::clone(tree)),
                _ => self.tree.clone().filter(|_| drive == kotton_schemas::FIRST_DRIVE_ID),
            }
        }
        async fn drives(&self, _: &str) -> Vec<NamedDrive> {
            self.first_is_kept.then(first_drive).into_iter().chain(self.own.iter().map(|(own, _)| own.clone())).collect()
        }
        async fn surface_open(
            &self,
            handle: SurfaceHandle,
            _app_id: &str,
            _spec: kotton_wire::SurfaceSpec,
        ) {
            self.surfaces.lock().unwrap().push(SurfaceCall::Opened(handle));
        }
        async fn surface_commit(&self, _handle: SurfaceHandle, _patch: Vec<u8>) {}
        async fn surface_close(&self, handle: SurfaceHandle) {
            self.surfaces.lock().unwrap().push(SurfaceCall::Closed(handle));
        }
        async fn surface_resize(&self, _handle: SurfaceHandle, _width: u32, _height: u32) {}
        async fn surface_set_title(&self, _handle: SurfaceHandle, _title: String) {}
        async fn surface_raise(&self, handle: SurfaceHandle) {
            self.surfaces.lock().unwrap().push(SurfaceCall::Raised(handle));
        }
        async fn surface_windows(&self) -> Vec<kotton_wire::HostWindow> {
            vec![]
        }
        async fn surface_restore(&self, handle: SurfaceHandle) {
            self.surfaces.lock().unwrap().push(SurfaceCall::Restored(handle));
        }
    }

    /// A user database whose app registry is empty.
    async fn a_registry() -> Arc<SqlitePool> {
        let pool = SqlitePool::connect(":memory:").await.expect("in-memory db");
        sqlx::query(
            "CREATE TABLE app_registry (
                app_id        TEXT PRIMARY KEY,
                name          TEXT NOT NULL,
                version       TEXT NOT NULL,
                capabilities  TEXT NOT NULL,
                wasm_path     TEXT NOT NULL,
                installed_at  TEXT NOT NULL,
                wasm_hash     TEXT NOT NULL,
                approved_json TEXT,
                bindings_json TEXT
             )",
        )
        .execute(&pool)
        .await
        .expect("create app_registry");
        sqlx::query("CREATE TABLE app_roles (role TEXT PRIMARY KEY, app_id TEXT NOT NULL)")
            .execute(&pool)
            .await
            .expect("create app_roles");
        sqlx::query("CREATE TABLE app_grant_envelopes (id TEXT PRIMARY KEY, app_id TEXT NOT NULL, envelope_json TEXT NOT NULL)")
            .execute(&pool)
            .await
            .expect("create app_grant_envelopes");
        Arc::new(pool)
    }

    fn a_host(base: &Path, keys_loaded: bool) -> LaunchHost {
        LaunchHost {
            events: Arc::new(EventBus::with_default_capacity()),
            device: a_device(),
            runner: base.join("no-runner-is-spawned"),
            shipped_apps: base.join("beside/apps"),
            tree: None,
            own: None,
            first_is_kept: true,
            keys_loaded,
            surfaces: Default::default(),
        }
    }

    /// A host, and what is open on it.
    struct Open {
        host: LaunchHost,
        live: Arc<LiveInstances>,
    }

    impl Open {
        fn of<'a>(&'a self, person: &'a str) -> OpenApps<'a> {
            OpenApps { host: &self.host, live: &self.live, person: Some(person) }
        }
    }

    fn nothing_open(base: &Path) -> Open {
        Open { host: a_host(base, true), live: Arc::default() }
    }

    /// A machine with two apps installed: one that declares the desk's own id, and which the
    /// person gave the `shell` role, and the editor.
    async fn two_apps_installed() -> (tempfile::TempDir, Arc<SqlitePool>) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path();
        let db = a_registry().await;
        a_body_in(&base.join("apps").join(DESKS_ID), "long-lived");
        let dir = base.join("apps").join(EDITOR);
        std::fs::create_dir_all(&dir).expect("the editor's directory");
        std::fs::write(dir.join("app.wasm"), b"the editor").expect("its body");
        std::fs::write(dir.join("manifest.toml"), EDITOR_MANIFEST).expect("its manifest");
        for app in [DESKS_ID, EDITOR] {
            ardb::insert_app(
                &db,
                app,
                "An app",
                "0.1.0",
                "[]",
                &wasm_path_for(base, app).to_string_lossy(),
                "2026-09-25T00:00:00Z",
                "",
                "[]",
                None,
            )
            .await
            .expect("installed");
        }
        role_db::set_role(&db, "shell", DESKS_ID).await.expect("the role is given");
        (tmp, db)
    }

    /// The whole of what the runner is sent for a launch of `app_id` for `user_id`, on a host
    /// whose person's keys are or are not loaded, and what `on-launch` is called with.
    async fn sent_on_launch(
        base: &Path,
        db: &Arc<SqlitePool>,
        app_id: &str,
        user_id: Option<&str>,
        keys_loaded: bool,
    ) -> (Sent, Vec<(String, String)>) {
        sent_on_an_ask(base, db, app_id, user_id, keys_loaded, AskedBy::Terminal).await
    }

    /// [`sent_on_launch`], for whatever asked for it.
    async fn sent_on_an_ask(
        base: &Path,
        db: &Arc<SqlitePool>,
        app_id: &str,
        user_id: Option<&str>,
        keys_loaded: bool,
        asked_by: AskedBy<'_>,
    ) -> (Sent, Vec<(String, String)>) {
        let host = a_host(base, keys_loaded);
        let body = AppBody::to_open(db, host.shipped_apps(), app_id, false).await.expect("it opens");
        let prepared = prepare_launch(
            &host,
            db,
            base,
            &Arc::default(),
            app_id.to_owned(),
            body,
            vec![],
            user_id.map(str::to_owned),
            asked_by,
        )
        .await
        .expect("the launch is prepared");
        let PreparedLaunch::Run { input, launch_args, held, .. } = prepared else {
            panic!("{app_id} has a body, so its launch is a runner and not a bare event");
        };
        let RunnerOp::Launch { launch_args: told, .. } = &input.op else {
            panic!("a launch is a launch op");
        };
        assert_eq!(told, &launch_args, "the runner and the presenter are told the same list");
        (Sent { input: *input, held: held.at(grant_check::now()).cloned().collect() }, launch_args)
    }

    /// What a runner was sent for a launch, and beside it what this process says the app holds.
    #[derive(Debug)]
    struct Sent {
        input: RunnerInput,
        held: Vec<CapabilityGrant>,
    }

    impl std::ops::Deref for Sent {
        type Target = RunnerInput;
        fn deref(&self) -> &RunnerInput {
            &self.input
        }
    }

    /// **The desk is the program beside the daemon**, in the desk's world, granted nothing
    /// its manifest asks for, told nothing of who the person is, and keeping what it keeps
    /// where every app does.
    #[tokio::test]
    async fn the_desk_is_the_program_beside_the_daemon_and_is_granted_nothing() {
        let (base, beside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        a_body_in(beside.path(), "long-lived");
        let did = a_chain_for_the_person(base.path());

        let prepared = prepare_desk(&a_host(base.path(), true), base.path(), beside.path(), &LiveInstances::default(), OWNER)
            .await
            .expect("the desk is prepared");
        let PreparedLaunch::Run { input, user_id, held, .. } = prepared else {
            panic!("the desk is a runner");
        };
        assert_eq!(Path::new(&input.wasm_path), beside.path().join("app.wasm"));
        assert!(input.occupant && input.roots.is_some(), "the desk's world, whole");
        assert_eq!((input.given, held.at(grant_check::now()).count()), (Default::default(), 0), "the desk was granted something");
        assert_eq!(user_id.as_deref(), Some(OWNER));
        let sent = serde_json::to_string(&input).unwrap();
        for word in [OWNER, did.as_str()] {
            assert!(!sent.contains(word), "the desk's runner was sent `{word}`: {sent}");
        }
    }

    /// **No program is made the desk by its id, its role or its place.** An installed app that
    /// declares the desk's own id, and holds the `shell` role, is launched from the registry
    /// into an app's world. The body a base directory holds at `system/shell` is not run, and
    /// neither is one at the desk's data's name.
    #[tokio::test]
    async fn an_app_with_the_desks_id_and_the_shell_role_is_an_ordinary_app() {
        let (tmp, db) = two_apps_installed().await;
        let base = tmp.path();
        for placed in [base.join("system").join("shell"), base.join("apps").join(DESK)] {
            a_body_in(&placed, "long-lived");
        }
        let (input, _) = sent_on_launch(base, &db, DESKS_ID, Some(OWNER), true).await;
        assert_eq!(PathBuf::from(&input.wasm_path), wasm_path_for(base, DESKS_ID));
        assert!(!input.occupant, "an installed app was launched into the desk's world");
        assert!(input.roots.is_none(), "an installed app was handed the person's roots");

        let refused = AppBody::to_open(&db, &base.join("beside/apps"), DESK, false)
            .await
            .err()
            .expect("no app is called what the desk's instance is");
        assert!(refused.to_string().contains("app not found"), "{refused}");
        assert!(kotton_schemas::app_id::AppId::new(DESK).is_err(), "an app may be installed under the desk's key");
    }

    /// **A desk that is not whole does not start**, and one that is not there is told apart
    /// from one that is there and wrong. A person whose keys are not loaded is started none.
    #[tokio::test]
    async fn a_desk_that_is_not_there_or_not_whole_does_not_start() {
        let (base, beside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let why = |keys_loaded: bool| {
            let (base, beside) = (base.path().to_owned(), beside.path().join("desk"));
            async move {
                prepare_desk(&a_host(&base, keys_loaded), &base, &beside, &LiveInstances::default(), OWNER)
                    .await
                    .err()
                    .expect("no desk starts")
            }
        };
        assert_eq!(why(true).await.kind(), io::ErrorKind::NotFound);

        a_body_in(&beside.path().join("desk"), "long-lived");
        assert!(why(false).await.to_string().contains("holds no keys"));

        std::fs::remove_file(beside.path().join("desk").join("app.wasm")).unwrap();
        assert_eq!(why(true).await.kind(), io::ErrorKind::NotFound);

        a_body_in(&beside.path().join("desk"), "one-shot");
        assert!(why(true).await.to_string().contains("long-lived"));
    }

    fn value<'a>(args: &'a [(String, String)], key: &str) -> Option<&'a str> {
        args.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// **No app is told who the person is.** Launched for a person with their keys loaded and
    /// an identifier on this device, an app is handed no name and no identifier: no key, and
    /// no argument that holds one. Nothing else its runner is sent holds the person's id or a key
    /// of theirs either.
    #[tokio::test]
    async fn no_app_is_handed_the_persons_name_or_identifier() {
        let (tmp, db) = two_apps_installed().await;
        let did = a_chain_for_the_person(tmp.path());
        for app in [DESKS_ID, EDITOR] {
            let (sent, told) = sent_on_launch(tmp.path(), &db, app, Some(OWNER), true).await;
            for word in ["display_name", "did", did.as_str(), OWNER] {
                assert!(
                    !told.iter().any(|(k, v)| k == word || v.contains(word)),
                    "{app} was handed `{word}`: {told:?}"
                );
            }
            assert!(sent.for_a_person, "the runner is told that it is for a person, and not which");
            let sent = serde_json::to_string(&*sent).unwrap();
            for word in [OWNER, did.as_str()] {
                assert!(!sent.contains(word), "{app}'s runner was sent `{word}`: {sent}");
            }
        }
    }

    /// **A launch for a person whose keys are not loaded is for nobody, and says so** in the
    /// `notice`. With them loaded there is none.
    #[tokio::test]
    async fn a_launch_whose_keys_are_not_loaded_is_for_nobody_and_carries_the_notice() {
        let (tmp, db) = two_apps_installed().await;
        let (sent, told) = sent_on_launch(tmp.path(), &db, EDITOR, Some(OWNER), false).await;
        assert_eq!(value(&told, NOTICE_ARG), Some(KEYS_NOT_LOADED_NOTICE), "{told:?}");
        assert!(!sent.for_a_person);
        let (sent, told) = sent_on_launch(tmp.path(), &db, EDITOR, Some(OWNER), true).await;
        assert_eq!(value(&told, NOTICE_ARG), None, "{told:?}");
        assert!(sent.for_a_person);
    }

    // ── The powerbox: the file the person picked ─────────────────────────────

    /// The app the hand-off is for, in these tests.
    const EDITOR: &str = "sh.kotton.editor";
    /// The person.
    const OWNER: &str = "owner";

    /// The person's device key, so a grant can be signed. A host with none signs nothing, and
    /// the mint declines: the right behaviour, and useless for testing that the mint happens.
    fn a_device() -> Option<ed25519_dalek::SigningKey> {
        Some(ed25519_dalek::SigningKey::from_bytes(&[7; 32]))
    }

    /// A base directory with this person's VFS in it, holding `at` and a
    /// neighbour beside it, and a KEL the mint can read a DID out of.
    fn a_person_with_files(at: &str) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("users").join(OWNER).join("data");
        let folder = data.join("photos");
        std::fs::create_dir_all(&folder).expect("the person's files");
        std::fs::write(folder.join(at), b"the file they picked").expect("the file");
        std::fs::write(folder.join("receipts.md"), b"not this one").expect("its neighbour");

        a_chain_for_the_person(tmp.path());
        tmp
    }

    /// The person's key log on this device, and the identifier it stands for.
    fn a_chain_for_the_person(base: &Path) -> String {
        use kotton_wire::kel::{Aid, Authorization, EventKind, KelEvent, KeyState};

        const AID: &str = "did:kel:EOwnerInception";
        kotton_identity::kel_store::save_chain(
            base,
            OWNER,
            &[KelEvent {
                aid: Aid(AID.to_owned()),
                seq: 0,
                prev_event_digest: None,
                kind: EventKind::Inception,
                key_state: KeyState {
                    group_key: [7u8; 32],
                    threshold: 1,
                    participants: 1,
                },
                recovery_commitment: [0u8; 32],
                recovery_set: Vec::new(),
                authorization: Authorization::Quorum { sig: vec![0u8; 64] },
                contest_window: None,
            }],
        )
        .expect("the person has an identity");
        AID.to_owned()
    }

    /// The person's tree as the hand-off asks it: what a path names, answered
    /// from the scratch tree [`a_person_with_files`] seeds. The daemon's own
    /// answers come from the sealed store (`DaemonPersonalTree` in `kuserd`);
    /// what these tests hold is what the mint does with the answer.
    struct SeededTree(std::path::PathBuf);

    #[async_trait::async_trait]
    impl PersonalTree for SeededTree {
        async fn read(&self, _: &str, _: u64, _: u32) -> Result<Vec<u8>, String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn write(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn delete(&self, _: &str) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn create_dir(&self, _: &str) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<Vec<RunnerDirEntry>, String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn delete_dir(&self, _: &str) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn rename(&self, _: &str, _: &str, _: usize) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn deleted(&self) -> Result<Vec<RunnerDeletedEntry>, String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn put_back(&self, _: &[RunnerPutBackAsk]) -> Result<Vec<String>, String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn delete_now(&self, _: &[String]) -> Result<(), String> {
            unreachable!("the hand-off only asks what a path names")
        }
        async fn kind(&self, path: &str) -> Result<Option<RunnerPathKind>, String> {
            let at = self
                .0
                .join("users")
                .join(OWNER)
                .join("data")
                .join(path.trim_start_matches('/'));
            Ok(match std::fs::metadata(at) {
                Ok(m) if m.is_file() => Some(RunnerPathKind::File),
                Ok(_) => Some(RunnerPathKind::Dir),
                Err(_) => None,
            })
        }
    }

    /// A host whose person's first drive is the tree [`a_person_with_files`] seeds at `base`.
    fn a_host_of(base: &Path) -> LaunchHost {
        LaunchHost { tree: Some(Arc::new(SeededTree(base.to_path_buf()))), ..a_host(base, true) }
    }

    /// **No tree, no hand-off.** A person whose store is not open on this
    /// device has nothing the daemon can say is a file of theirs, so nothing
    /// is minted — the answer the mint gave when it read the disk and found
    /// nothing, now given without reading the disk.
    #[tokio::test]
    async fn with_no_tree_open_nothing_is_handed_over() {
        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;
        let mut args = vec![("path".to_owned(), "/photos/trip-notes.md".to_owned())];
        assert!(
            hand_over_picked_file(&a_host(tmp.path(), true), &db, tmp.path(), OWNER, EDITOR, &mut args)
                .await
                .is_none()
        );
        assert!(args.is_empty(), "the path stayed with no grant behind it: {args:?}");
    }

    /// The grant tables the mint and the teardown write.
    async fn grant_tables() -> Arc<SqlitePool> {
        let pool = SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory db");
        for ddl in [
            "CREATE TABLE app_grant_envelopes (id TEXT PRIMARY KEY, app_id TEXT NOT NULL, \
             envelope_json TEXT NOT NULL, stored_at INTEGER NOT NULL)",
            "CREATE TABLE grant_lifetime (envelope_id TEXT PRIMARY KEY, app_id TEXT NOT NULL, \
             kind TEXT NOT NULL, uses_remaining INTEGER, bound_instance TEXT, \
             set_at INTEGER NOT NULL)",
            "CREATE TABLE revocation_list (envelope_id TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL)",
        ] {
            sqlx::query(ddl).execute(&pool).await.expect("create the grant tables");
        }
        Arc::new(pool)
    }

    // ── What another app holds ───────────────────────────────────────────────

    /// The editor's shipped manifest, as far as this test needs it: one shape,
    /// `documents`, read and write, suggested at `/documents`.
    const EDITOR_MANIFEST: &str = r#"[app]
id      = "sh.kotton.editor"
name    = "Editor"
version = "0.1.0"
kind    = "long-lived"

[[capabilities]]
id      = "documents"
type    = "vfs-tree"
access  = ["read", "write"]
default = "/documents"
label   = "Your documents"
desc    = "The folder this editor reads and saves files in."
"#;

    /// A person with files, the grant tables, and the editor installed: in the
    /// registry, with its manifest on disk where the daemon keeps it.
    async fn the_editor_installed() -> (tempfile::TempDir, Arc<SqlitePool>) {
        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;
        sqlx::query(
            "CREATE TABLE app_registry (app_id TEXT PRIMARY KEY, name TEXT NOT NULL, \
             version TEXT NOT NULL, capabilities TEXT NOT NULL DEFAULT '[]', \
             wasm_path TEXT NOT NULL, installed_at TEXT NOT NULL, \
             wasm_hash TEXT NOT NULL DEFAULT '', bundle_path TEXT, \
             dev INTEGER NOT NULL DEFAULT 0, approved_json TEXT, bindings_json TEXT)",
        )
        .execute(db.as_ref())
        .await
        .expect("create app_registry");
        ardb::insert_app(&db, EDITOR, "Editor", "0.1.0", "[]", "/x.wasm", "2026-09-25T00:00:00Z", "", "[]", None)
            .await
            .expect("the editor is installed");
        let dir = tmp.path().join("apps").join(EDITOR);
        std::fs::create_dir_all(&dir).expect("the app's directory");
        std::fs::write(dir.join("manifest.toml"), EDITOR_MANIFEST).expect("its manifest");
        (tmp, db)
    }

    /// **The file the person picked, and nothing beside it.**
    ///
    /// The record's own condition, as one test: the occupant launches the
    /// editor on a path *outside* the `/documents` tree the editor's manifest
    /// declares, and the editor comes away holding read and write on that one
    /// file — not on its neighbour, not on the folder the two sit in — for as
    /// long as the instance runs.
    ///
    /// `CapabilitySet::allows` is the same predicate `check_grant` step 1 uses
    /// and the same one `granted_vfs_roots` mints a handle from, so asserting
    /// against it is asserting what the sandbox will do rather than a second
    /// reading of the grant.
    #[tokio::test]
    async fn the_occupants_launch_hands_over_one_file_outside_the_apps_own_tree() {
        use kotton_schemas::{CapabilitySet, CapabilityTarget};

        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;
        let mut args = vec![
            ("path".to_owned(), "/photos/trip-notes.md".to_owned()),
            ("theme".to_owned(), "light".to_owned()),
        ];

        let handed = hand_over_picked_file(&a_host_of(tmp.path()), &db, tmp.path(), OWNER, EDITOR, &mut args)
            .await
            .expect("the person picked a file of theirs, so it is handed over");
        assert_eq!(handed, "/photos/trip-notes.md");

        let envelopes = grant_db::get_envelopes_for_app(&db, EDITOR)
            .await
            .expect("read the editor's grants");
        assert_eq!(envelopes.len(), 1, "one grant per open, and one only");
        let caps = CapabilitySet::new(envelopes[0].grants.clone());

        let it = CapabilityTarget::Vfs {
            drive: GrantDrive::first(),
            path: "/photos/trip-notes.md".to_owned(),
        };
        assert!(
            caps.allows(&CapabilityKind::Read, &it),
            "the editor can read the file"
        );
        assert!(caps.allows(&CapabilityKind::Write, &it), "and write it");

        for beside in ["/photos/receipts.md", "/photos", "/documents", "/"] {
            let other = CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: beside.to_owned(),
            };
            assert!(
                !caps.allows(&CapabilityKind::Read, &other),
                "the hand-off reached {beside}, which the person did not pick"
            );
            assert!(
                !caps.allows(&CapabilityKind::Write, &other),
                "the hand-off could write {beside}, which the person did not pick"
            );
        }

        // Bound to the instance, not to a clock: `WhileOpen` carries no expiry,
        // and the daemon's lifetime row is what ends it.
        assert_eq!(envelopes[0].expires_at, None);
        assert_eq!(
            grant_db::lifetime_kind(&db, &envelopes[0].id)
                .await
                .unwrap()
                .as_deref(),
            Some("while_open"),
            "a hand-off that outlived its instance would be a standing grant nobody asked for"
        );
        assert_eq!(
            envelopes[0].app_id.as_deref(),
            Some(EDITOR),
            "and it names the app it is for"
        );
        // **An app the person did not pick is granted nothing** (RFC-0090
        // unit 5: the share sheet's *An app* hands over through this mint, as
        // *Edit* does). Read across the whole table rather than per app, so a
        // grant filed under any other app — the occupant that asked, or
        // another app that also takes a file — is counted.
        let everyone: Vec<(String, String)> =
            sqlx::query_as("SELECT id, app_id FROM app_grant_envelopes")
                .fetch_all(db.as_ref())
                .await
                .expect("read every grant");
        assert_eq!(
            everyone,
            vec![(envelopes[0].id.clone(), EDITOR.to_owned())],
            "the hand-off granted something to an app the person did not pick"
        );

        // What the launched app is told: the file's own name, against the
        // handle the sandbox mints for it. Never the person's path (RFC-0021).
        assert_eq!(
            args,
            vec![
                ("path".to_owned(), "trip-notes.md".to_owned()),
                ("theme".to_owned(), "light".to_owned()),
            ],
            "the launched app was told where the person keeps their files: {args:?}"
        );

        // And the grant is gone when the instance ends.
        app_closed(&nothing_open(tmp.path()).of(OWNER), &db, EDITOR).await;
        let after = grant_db::get_envelopes_for_app(&db, EDITOR).await.unwrap();
        assert!(
            after.is_empty(),
            "the hand-off outlived the window it was for: {after:?}"
        );
    }

    /// A path that is not a file of this person's hands nothing over — **and
    /// the argument goes with it**.
    ///
    /// Leaving the key in place is the failure worth naming: the launched app
    /// would resolve the same string inside its *own* granted root and write
    /// there, so a launch on `/photos/trip-notes.md` that minted nothing would
    /// have the editor quietly creating `photos/trip-notes.md` under
    /// `/documents`. A directory is refused for a second reason — a tree grant
    /// is what a manifest declares and the person places, not something a
    /// launch invents.
    #[tokio::test]
    async fn nothing_is_handed_over_for_a_folder_or_a_path_that_is_not_there() {
        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;

        for asked in [
            "/photos",
            "/photos/nothing-here.md",
            "/",
        ] {
            let mut args = vec![("path".to_owned(), asked.to_owned())];
            let handed =
                hand_over_picked_file(&a_host_of(tmp.path()), &db, tmp.path(), OWNER, EDITOR, &mut args).await;
            assert!(handed.is_none(), "`{asked}` was handed over");
            assert!(
                args.is_empty(),
                "`{asked}` stayed in the launch arguments with no grant behind it: {args:?}"
            );
        }
        assert!(
            grant_db::get_envelopes_for_app(&db, EDITOR)
                .await
                .unwrap()
                .is_empty(),
            "a refused hand-off still minted something"
        );
    }

    /// A drive of the person's beside their first, called *Desk*, holding what
    /// [`a_person_with_files`] seeds at `base`.
    fn a_desk_drive(base: &Path) -> Option<(NamedDrive, Arc<dyn PersonalTree>)> {
        let own = NamedDrive { id: OWN_DRIVE.into(), name: "Desk".into() };
        Some((own, Arc::new(SeededTree(base.to_path_buf()))))
    }

    /// **Nothing is handed over where the tree in `data` is no drive**: the file is there and the
    /// person's own drive is too, no storage keeps the tree, and no grant is made.
    #[tokio::test]
    async fn launch_with_args_hands_nothing_over_where_first_is_no_drive() {
        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;
        let host = LaunchHost { first_is_kept: false, own: a_desk_drive(tmp.path()), ..a_host_of(tmp.path()) };
        let mut args = vec![pair("path", "/photos/trip-notes.md"), pair("theme", "light")];
        assert_eq!(hand_over_picked_file(&host, &db, tmp.path(), OWNER, EDITOR, &mut args).await, None);
        assert_eq!(args, [pair("theme", "light")]);
        assert!(grant_db::get_envelopes_for_app(&db, EDITOR).await.unwrap().is_empty());
    }

    /// The id of [`a_desk_drive`].
    const OWN_DRIVE: &str = "0d2f1c4b5a697887";

    /// **A `drive` beside `path` is a key the host does not know**, and it is carried on to the app as
    /// any such key is. Whatever it says, the file is looked for in the first drive and the grant is on
    /// that one alone; a file that is only in the drive it names is not handed over.
    #[tokio::test]
    async fn a_drive_named_beside_a_path_is_ignored_and_the_file_is_of_the_first() {
        let tmp = a_person_with_files("trip-notes.md");
        let elsewhere = a_person_with_files("only-here.md");
        for drive in ["Desk", OWN_DRIVE, "Nowhere"] {
            let db = grant_tables().await;
            let host = LaunchHost { own: a_desk_drive(elsewhere.path()), ..a_host_of(tmp.path()) };
            let asked = |path: &str| vec![pair("drive", drive), pair("path", path)];

            let mut args = guest_launch_args(None, asked("/photos/only-here.md"), true);
            assert_eq!(hand_over_picked_file(&host, &db, tmp.path(), OWNER, EDITOR, &mut args).await, None, "{drive}");
            assert_eq!(args, [pair("drive", drive)]);
            assert!(grant_db::get_envelopes_for_app(&db, EDITOR).await.unwrap().is_empty(), "{drive}");

            let mut args = guest_launch_args(None, asked("/photos/trip-notes.md"), true);
            let handed = hand_over_picked_file(&host, &db, tmp.path(), OWNER, EDITOR, &mut args).await;
            assert_eq!(handed.as_deref(), Some("/photos/trip-notes.md"), "{drive}");
            assert_eq!(args, [pair("drive", drive), pair("path", "trip-notes.md")]);
            let envelope = grant_db::get_envelopes_for_app(&db, EDITOR).await.unwrap().remove(0);
            let reach = PersonalReach::granting(OWNER, envelope.grants);
            let reads = |drive| reach.allows(&CapabilityKind::Read, drive, "/photos/trip-notes.md");
            assert!(reads(kotton_schemas::FIRST_DRIVE_ID) && !reads(OWN_DRIVE), "{drive}");

            assert_eq!(guest_launch_args(None, asked("/photos/trip-notes.md"), false), [pair("drive", drive)]);
        }
    }

    /// A launch carrying no `path` mints nothing and changes nothing.
    ///
    /// The ordinary case, and the one that says the mint is driven by the
    /// argument rather than by the launch: a guest whose `path` was stripped by
    /// [`guest_launch_args`] arrives here exactly like an app opened from the
    /// dock, so this is the other half of
    /// `a_path_from_a_guest_that_is_not_the_occupant_is_stripped`.
    #[tokio::test]
    async fn a_launch_with_no_path_mints_nothing() {
        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;
        let mut args = vec![("theme".to_owned(), "light".to_owned())];

        assert!(
            hand_over_picked_file(&a_host_of(tmp.path()), &db, tmp.path(), OWNER, EDITOR, &mut args)
                .await
                .is_none()
        );
        assert_eq!(args, vec![("theme".to_owned(), "light".to_owned())]);
        assert!(grant_db::get_envelopes_for_app(&db, EDITOR)
            .await
            .unwrap()
            .is_empty());
    }

    /// The launch of `app_id`, prepared for the person with a key to sign
    /// with and their tree to ask, carrying `args`.
    async fn launch_for_the_person(
        tmp: &Path,
        db: &Arc<SqlitePool>,
        app_id: &str,
        args: Vec<(String, String)>,
        events: Arc<EventBus>,
    ) -> PreparedLaunch {
        let host = LaunchHost {
            events,
            device: a_device(),
            runner: tmp.join("no-runner-is-spawned"),
            shipped_apps: tmp.join("beside/apps"),
            tree: Some(Arc::new(SeededTree(tmp.to_path_buf()))),
            own: None,
            first_is_kept: true,
            keys_loaded: true,
            surfaces: Default::default(),
        };
        let body = AppBody::to_open(db, host.shipped_apps(), app_id, false).await.expect("it opens");
        prepare_launch(&host, db, tmp, &Arc::default(), app_id.to_owned(), body, args, Some(OWNER.to_owned()), AskedBy::Terminal)
            .await
            .expect("the launch is prepared")
    }

    fn pair(k: &str, v: &str) -> (String, String) {
        (k.to_owned(), v.to_owned())
    }

    /// **Two `path` pairs, one file handed over, and the person's path in
    /// neither.**
    ///
    /// The launch carries the file the person picked and, after it, a second
    /// `path` naming a real file of theirs beside it. What the runner is told
    /// to call `on-launch` with holds one `path`, the picked file's name, and
    /// no value that is a path in the person's tree; the one grant minted is on
    /// the first file, and the second is reached by nothing.
    #[tokio::test]
    async fn a_launch_with_two_paths_hands_the_app_one_name_and_no_path() {
        use kotton_schemas::{CapabilitySet, CapabilityTarget};

        let (tmp, db) = the_editor_installed().await;
        let prepared = launch_for_the_person(
            tmp.path(),
            &db,
            EDITOR,
            vec![
                pair("path", "/photos/trip-notes.md"),
                pair("theme", "light"),
                pair("path", "/photos/receipts.md"),
            ],
            Arc::new(EventBus::with_default_capacity()),
        )
        .await;
        let PreparedLaunch::Run { input, launch_args, .. } = prepared else {
            panic!("the editor has a body, so its launch is a runner");
        };
        let RunnerOp::Launch { launch_args: told, .. } = &input.op else {
            panic!("a launch is a launch op");
        };
        assert_eq!(told, &launch_args, "the runner and the presenter are told the same list");

        let paths: Vec<&str> = told
            .iter()
            .filter(|(k, _)| k == PICKED_FILE_ARG)
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(paths, vec!["trip-notes.md"], "the app was handed {told:?}");
        assert!(
            told.iter().all(|(_, v)| !v.contains("/photos")),
            "the launched app was told where the person keeps their files: {told:?}"
        );
        assert!(told.contains(&pair("theme", "light")), "a key that is not `path` is kept");

        let envelopes = grant_db::get_envelopes_for_app(&db, EDITOR).await.expect("read");
        assert_eq!(envelopes.len(), 1, "one file, one grant");
        let caps = CapabilitySet::new(envelopes[0].grants.clone());
        let at = |path: &str| CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.to_owned() };
        assert!(caps.allows(&CapabilityKind::Read, &at("/photos/trip-notes.md")));
        assert!(
            !caps.allows(&CapabilityKind::Read, &at("/photos/receipts.md")),
            "the second `path` was granted"
        );
    }

    /// **A start of an app that is not running inherits no `while_open` grant,** by a launch
    /// or by a message, however the instance it was made for ended. A launch that hands over
    /// a file has the grant on that file and none on the one before.
    #[tokio::test]
    async fn a_start_inherits_no_grant_of_an_instance_that_ended() {
        let (tmp, db) = the_editor_installed().await;
        let launch = |args| launch_for_the_person(tmp.path(), &db, EDITOR, args, Arc::new(EventBus::with_default_capacity()));
        let granted = |prepared: PreparedLaunch| match prepared {
            PreparedLaunch::Run { held, .. } => serde_json::to_string(&held.at(grant_check::now()).collect::<Vec<_>>()).unwrap(),
            PreparedLaunch::Answered(_) => panic!("the editor has a body, so its launch is a runner"),
        };

        assert!(granted(launch(vec![pair("path", "/photos/trip-notes.md")]).await).contains("trip-notes.md"));
        let second = granted(launch(vec![pair("path", "/photos/receipts.md")]).await);
        assert!(second.contains("receipts.md") && !second.contains("trip-notes.md"), "{second}");
        assert_eq!(granted(launch(vec![]).await), "[]");

        launch(vec![pair("path", "/photos/trip-notes.md")]).await;
        let host = a_host(tmp.path(), true);
        let live = Arc::new(LiveInstances::default());
        let started =
            app_message(&host, &db, tmp.path(), live, EDITOR.to_owned(), String::new(), Some(OWNER.to_owned())).await;
        assert!(started.is_err(), "there is no runner to start: {started:?}");
        assert!(grant_db::get_envelopes_for_app(&db, EDITOR).await.unwrap().is_empty());
    }

    /// **A refused first `path` does not promote the second.** The first names
    /// nothing of the person's, so nothing is handed over; the second names a
    /// real file, and it goes too, because only the first is ever asked about.
    #[tokio::test]
    async fn a_second_path_is_dropped_when_the_first_is_refused() {
        let tmp = a_person_with_files("trip-notes.md");
        let db = grant_tables().await;
        let mut args = vec![
            pair("path", "/photos/nothing-here.md"),
            pair("path", "/photos/receipts.md"),
            pair("theme", "light"),
        ];
        let handed = hand_over_picked_file(&a_host_of(tmp.path()), &db, tmp.path(), OWNER, EDITOR, &mut args)
            .await;
        assert!(handed.is_none(), "{handed:?} was handed over");
        assert_eq!(args, vec![pair("theme", "light")], "a `path` stayed with no grant behind it");
        assert!(grant_db::get_envelopes_for_app(&db, EDITOR).await.unwrap().is_empty());
    }

    /// **A bundle's launch announces no `path`.** An app with no WASM is
    /// answered with the launch event alone, and the event carries the launch
    /// arguments; a `path` in them would be the person's own path, with no
    /// grant behind it and no instance to hold one. Every `path` is gone from
    /// what is published, every other key is there, and nothing is minted.
    #[tokio::test]
    async fn a_bundle_launch_announces_no_path() {
        const BUNDLE: &str = "sh.example.bundle";
        let (tmp, db) = the_editor_installed().await;
        ardb::insert_app(&db, BUNDLE, "Bundle", "0.1.0", "[]", "", "2026-10-01T00:00:00Z", "", "[]", None)
            .await
            .expect("a bundle is installed with no body");

        let events = Arc::new(EventBus::with_default_capacity());
        let mut heard = events.subscribe();
        let prepared = launch_for_the_person(
            tmp.path(),
            &db,
            BUNDLE,
            vec![
                pair("path", "/photos/trip-notes.md"),
                pair("theme", "light"),
                pair("path", "/photos/receipts.md"),
            ],
            events,
        )
        .await;
        assert!(
            matches!(prepared, PreparedLaunch::Answered(_)),
            "a bundle is answered with the event, not run"
        );

        let event = heard.try_recv().expect("the launch is announced");
        let payload = event.payload.clone().expect("with its arguments");
        assert_eq!(payload["app_id"], BUNDLE);
        let announced: Vec<(String, String)> =
            serde_json::from_value(payload["launch_args"].clone()).expect("a list of pairs");
        assert_eq!(
            announced,
            vec![pair("theme", "light")],
            "the bundle's launch announced the person's path"
        );
        assert!(
            grant_db::get_envelopes_for_app(&db, BUNDLE).await.unwrap().is_empty(),
            "a grant was minted for an app with no instance to end it"
        );
    }

    /// `started`, holding `surfaces`.
    #[cfg(unix)]
    async fn holding(started: Arc<Started>, surfaces: Vec<SurfaceHandle>) -> Arc<Started> {
        started.held().await.expect("it is not over").extend(surfaces);
        started
    }

    /// A live instance of `app_id` whose process writes the first frame it is
    /// sent to `heard` and answers it, holding `surfaces`.
    ///
    /// Not a runner: a runner is spawned confined, and the frame is what this is
    /// for. A runner answers `Terminate` by calling `on-terminate`, so the frame
    /// written down is what says whether `on-terminate` was asked for.
    #[cfg(unix)]
    async fn an_instance_that_writes_down_what_it_hears(
        app_id: &str,
        heard: &Path,
        surfaces: Vec<SurfaceHandle>,
    ) -> LongLivedInstance {
        let mut child = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"IFS= read -r frame; printf '%s\n' "$frame" > "$0"; echo '{}'"#)
            .arg(heard)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("a shell to stand for the first instance");
        LongLivedInstance {
            stdin: tokio::io::BufWriter::new(child.stdin.take().expect("piped")),
            stdout: BufReader::new(child.stdout.take().expect("piped")),
            child: RunnerChild::standing_in(child),
            started: holding(Started::new(app_id, None), surfaces).await,
            app_id: app_id.to_owned(),
            title: "Editor".to_owned(),
            designated: false,
            for_a_person: false,
            personal: None,
            windows_shown: Vec::new(),
        }
    }

    /// **A launch of an app that is running for somebody else ends that one, through the
    /// host, before its own starts.**
    ///
    /// The editor is running for nobody with two surfaces open, and `app_launch` is called
    /// for it for a person, the call a client's `AppLaunch` reaches. The first instance
    /// is sent `Terminate`, the op its runner answers by calling `on-terminate`;
    /// both of its surfaces are closed through the host; and both happen before
    /// the second instance's surface is opened. No runner is there to start, so
    /// the second launch then fails and closes its own surface, which is far
    /// enough: everything held here has happened by the time it opens.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_launch_of_an_app_running_for_somebody_else_ends_that_one_before_it_starts() {
        let (tmp, db) = the_editor_installed().await;
        let heard = tmp.path().join("what-the-first-instance-heard");
        let (first, second) = (SurfaceHandle::mint(), SurfaceHandle::mint());
        let live = Arc::new(LiveInstances::default());
        live.lock().await.insert(
            EDITOR.to_owned(),
            an_instance_that_writes_down_what_it_hears(EDITOR, &heard, vec![first, second]).await,
        );
        let host = LaunchHost {
            events: Arc::new(EventBus::with_default_capacity()),
            device: None,
            runner: tmp.path().join("no-runner-is-spawned"),
            shipped_apps: tmp.path().join("beside/apps"),
            tree: None,
            own: None,
            first_is_kept: true,
            keys_loaded: true,
            surfaces: Default::default(),
        };

        let relaunched = app_launch(
            &host,
            &db,
            tmp.path(),
            Arc::clone(&live),
            EDITOR.to_owned(),
            vec![],
            Some(OWNER.to_owned()),
        )
        .await;
        assert!(
            relaunched.is_err(),
            "there is no runner, so the second launch fails once it has opened: {relaunched:?}"
        );

        let frame = std::fs::read_to_string(&heard).expect("the first instance was sent a frame");
        let frame: RunnerMessage = serde_json::from_str(frame.trim()).expect("a runner frame");
        assert!(
            matches!(frame.op, RunnerOp::Terminate),
            "the first instance was asked to end, which is what calls its `on-terminate`: {}",
            frame.op.name()
        );

        let calls = host.surface_calls();
        assert_eq!(
            calls.get(..2),
            Some(&[SurfaceCall::Closed(first), SurfaceCall::Closed(second)][..]),
            "the first instance's surfaces, both of them, are closed through the host \
             before anything of the second launch: {calls:?}"
        );
        let Some(SurfaceCall::Opened(launched)) = calls.get(2).copied() else {
            panic!("the second launch opened its surface after the first's were closed: {calls:?}");
        };
        assert!(
            ![first, second].contains(&launched),
            "the second instance draws on a surface of its own"
        );
        assert_eq!(
            calls.get(3),
            Some(&SurfaceCall::Closed(launched)),
            "and the launch that failed took its own surface back: {calls:?}"
        );
        assert!(
            live.lock().await.get(EDITOR).is_none(),
            "the first instance is gone from the map, not left behind the failed launch"
        );
    }

    // ── What a runner may write ───────────────────────────────────────────────

    /// `frame` with spaces before its newline, `len` bytes in all.
    fn padded(frame: &str, len: usize) -> Vec<u8> {
        let mut line = frame.as_bytes().to_vec();
        line.resize(len - 1, b' ');
        line.push(b'\n');
        line
    }

    /// **A frame is read up to the cap of its kind, which its first bytes name.** One of exactly
    /// the cap is read whole and the next one after it; one byte more is not a frame, and it is
    /// read no further.
    #[tokio::test]
    async fn a_frame_is_read_up_to_the_cap_of_its_kind_and_no_further() {
        use kotton_wire::runner::{ANSWER_FRAME_MAX, CALL_FRAME_MAX, WRITE_FRAME_MAX};
        for (head, cap) in [
            (r#"{"result":"host_call","call":{"call":"files","verb":{"verb":"write","path":"/a","data":""}}}"#, WRITE_FRAME_MAX),
            (r#"{"result":"input_handled","patches":[]}"#, ANSWER_FRAME_MAX),
            (r#"{"result":"surface_error_handled"}"#, CALL_FRAME_MAX),
            ("not a frame of any kind", CALL_FRAME_MAX),
        ] {
            let mut whole = padded(head, cap);
            whole.extend_from_slice(b"next\n");
            let mut frames = &whole[..];
            assert_eq!(read_frame(&mut frames).await.unwrap().map(|frame| frame.len()), Ok(cap), "{head}");
            assert_eq!(read_frame(&mut frames).await.unwrap().unwrap(), b"next\n", "{head}");

            let over = padded(head, cap + 100);
            let mut frames = &over[..];
            assert_eq!(read_frame(&mut frames).await.unwrap(), Err(cap), "{head}");
            assert_eq!(frames.len(), 99, "{head}: it was read past its cap");
        }
        for len in [FRAME_HEAD - 1, FRAME_HEAD, FRAME_HEAD + 1] {
            let line = padded("x", len);
            assert_eq!(read_frame(&mut &line[..]).await.unwrap().unwrap(), line);
        }
        assert_eq!(read_frame(&mut &b""[..]).await.unwrap().unwrap(), b"", "the end of the stream");
    }

    /// **The daemon writes no frame the runner may not read, and keeps all its app may say.**
    /// What the runner writes both measure by [`RunnerOutput::frame_max`]. The runner's other caps are in a crate this one does not build with, so they are read from
    /// its source.
    #[test]
    fn the_daemon_and_the_runner_hold_the_same_caps() {
        let limits = include_str!("../../../wasm/src/limits.rs");
        let of = |name: &str| -> u64 {
            let (_, rest) = limits.split_once(&format!("const {name}: u")).expect(name);
            let (_, rest) = rest.split_once(" = ").expect(name);
            let (product, _) = rest.split_once(';').expect(name);
            product.split('*').map(|n| n.trim().parse::<u64>().expect(name)).product()
        };
        assert!(MAX_RUNNER_STDERR > of("APP_STDERR_MAX"));
        assert!(MAX_RUNNER_STDIN as u64 <= of("DAEMON_FRAME_MAX"), "a frame written is a frame read");
        // What the sandbox host lets through the daemon answers, and it asks for no more.
        assert_eq!(MAX_FILE_READ as u64, of("READ_MAX"));
        assert_eq!(MAX_FILE_LISTING as u64, of("LISTING_MAX"));
        assert_eq!(MAX_FILE_PATH as u64, of("PATH_MAX"));
    }

    /// An instance whose process runs `script` under `/bin/sh`.
    #[cfg(unix)]
    pub(in super::super) fn an_instance_running(script: &str) -> LongLivedInstance {
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("a shell to stand for the runner");
        LongLivedInstance {
            stdin: tokio::io::BufWriter::new(child.stdin.take().expect("piped")),
            stdout: BufReader::new(child.stdout.take().expect("piped")),
            child: RunnerChild::standing_in(child),
            started: Started::new(EDITOR, None),
            app_id: EDITOR.to_owned(),
            title: "Editor".to_owned(),
            designated: false,
            for_a_person: false,
            personal: None,
            windows_shown: Vec::new(),
        }
    }

    /// A runner that writes a frame of exactly the cap is answered. One that writes a
    /// byte more is killed, and the error names the cap.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_frame_over_the_cap_ends_the_instance_and_its_runner() {
        use std::os::unix::process::ExitStatusExt as _;
        // A frame of `len` bytes: a whole one, and spaces before its newline.
        let cap = kotton_wire::runner::CALL_FRAME_MAX;
        let writes = |len: usize| {
            let frame = r#"{"result":"surface_error_handled"}"#;
            let spaces = len - frame.len() - 1;
            format!("printf '%s' '{frame}'; head -c {spaces} /dev/zero | tr '\\0' ' '; echo; exec sleep 600")
        };
        let mut kept = an_instance_running(&writes(cap));
        let frame = kept.next_frame().await.expect("a frame of exactly the cap");
        assert!(matches!(frame, RunnerOutput::SurfaceErrorHandled));

        let mut ended = an_instance_running(&writes(cap + 1));
        let why = ended.next_frame().await.expect_err("a frame over the cap").to_string();
        assert!(
            why.starts_with("over the limit: ") && why.contains(&cap.to_string()),
            "{why}"
        );
        let status = ended.child.wait().await.expect("it has ended");
        assert_eq!(status.signal(), Some(9), "the runner was killed: {status}");
    }

    /// A frame for a runner is at most the cap, its newline included.
    #[test]
    fn a_frame_for_a_runner_is_made_up_to_the_cap() {
        let message = |bytes: usize| RunnerMessage { op: RunnerOp::Message { msg: "a".repeat(bytes) } };
        let around = runner_frame(&message(0)).unwrap().unwrap().len();
        let most = runner_frame(&message(MAX_RUNNER_STDIN - around)).unwrap().expect("a frame of exactly the cap");
        assert_eq!((most.len(), most.last()), (MAX_RUNNER_STDIN, Some(&b'\n')));
        assert!(runner_frame(&message(MAX_RUNNER_STDIN - around + 1)).unwrap().is_none());
    }

    /// `why` is a refusal that names the cap on a frame for a runner.
    #[cfg(unix)]
    fn names_the_frame_cap(why: &str) {
        assert!(why.starts_with("over the limit: ") && why.contains(&MAX_RUNNER_STDIN.to_string()), "{why}");
    }

    /// **Whether an app may ask for a transfer, or for a file to be opened outside, is read off the
    /// input this process sent**, and not off what the runner answers: one that hands back both asks to
    /// every input is served at a click, a pointer release and a key, and at every other is refused with
    /// no dialog asked for.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_runner_that_asks_for_a_transfer_at_every_input_is_served_at_the_persons_own() {
        use kotton_wire::ipc::types::{InputEventPayload as Input, PasteOrigin, PointerAction};
        use kotton_wire::runner::{RunnerOutsideAsk, RunnerTransfer, RunnerTransferAsk, RunnerTransferState as State};
        let ask = RunnerTransferAsk::SavingOut { drive: 0, paths: vec!["/notes/a".to_owned()] };
        let answer = RunnerOutput::InputHandled { patches: vec![], launches: vec![], raises: vec![], transfer: Some(ask), outside: Some(RunnerOutsideAsk { drive: 0, path: "/notes/a.pdf".to_owned() }), drive_card: None };
        let answer = serde_json::to_string(&answer).unwrap();
        let db = Arc::new(SqlitePool::connect("sqlite::memory:").await.unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let host = a_host_with(Some(Arc::new(TooMuch(0))));
        let both = [CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, GrantDrive::first(), "/notes"));

        let pointer = |action| Input::Pointer { x: 0.0, y: 0.0, button_pressed: true, action };
        let dom = |kind: &str| Input::Dom { element_id: 1, event_type: kind.to_owned(), x: 0.0, y: 0.0, value: None };
        for (event, served) in [
            (Input::Key { key: "a".into(), pressed: true, shift: false, ctrl: false, alt: false }, true),
            (pointer(PointerAction::Up), true),
            (dom("click"), true),
            (pointer(PointerAction::Down), false),
            (pointer(PointerAction::Move), false),
            (dom("input"), false),
            (Input::Paste { text: "a".into(), origin: PasteOrigin::HostClipboard }, false),
            (Input::Resize { width: 1, height: 1 }, false),
            (Input::CloseRequest, false),
        ] {
            let what = format!("{event:?}");
            let mut instance = launched_for_ana(an_instance_running(&format!("read -r op; echo '{answer}'; exec sleep 600")));
            instance.personal = Some(PersonalReach::granting("ana", both.to_vec()));
            let started = Arc::clone(&instance.started);
            let live = Arc::new(LiveInstances::default());
            live.lock().await.insert(EDITOR.to_owned(), instance);
            let window = SurfaceHandle::mint();
            let sent =
                app_input_event(&host, Some(&db), tmp.path(), live, EDITOR.to_owned(), window, event, Some("ana".to_owned()), None);
            let (_, asks) = sent.await.unwrap();
            assert!(asks.outside.is_some(), "{what}: the app is told either way");
            let [file] = &started.outside_status(&PersonalReach::granting("ana", vec![]))[..] else { panic!("{what}: one file was asked for") };
            let refused = file.trouble.as_ref().is_some_and(|words| words.contains("only when you click or press a key"));
            assert_eq!(refused, !served, "{what}: {file:?}");
            assert!(asks.transfer.is_some_and(|transfer| transfer.raises_a_dialog() == served), "{what}");
            match started.transfer_status(true).await {
                Some(RunnerTransfer { state: State::Choosing, .. }) => assert!(served, "{what}"),
                Some(RunnerTransfer { state: State::Over { outcome }, .. }) => {
                    assert!(!served && outcome.refused.is_some_and(|words| words.contains("only when you click or press a key")), "{what}");
                }
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    /// Whether an app that writes every drive has its ask for a new one taken in answer to `event`,
    /// where its runner sends that ask to every input.
    #[cfg(unix)]
    async fn is_a_card_asked_for_at(event: kotton_wire::ipc::types::InputEventPayload) -> bool {
        let ask = Some(kotton_wire::runner::RunnerDriveCardAsk::NewDrive);
        let answer = RunnerOutput::InputHandled { patches: vec![], launches: vec![], raises: vec![], transfer: None, outside: None, drive_card: ask };
        let answer = serde_json::to_string(&answer).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut instance = launched_for_ana(an_instance_running(&format!("read -r op; echo '{answer}'; exec sleep 600")));
        instance.personal = Some(PersonalReach::granting("ana", vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::All, "/")]));
        let live = Arc::new(LiveInstances::default());
        live.lock().await.insert(EDITOR.to_owned(), instance);
        let host = a_host_with(None);
        let sent = app_input_event(&host, None, tmp.path(), live, EDITOR.to_owned(), SurfaceHandle::mint(), event, Some("ana".to_owned()), None);
        !sent.await.unwrap().1.is_empty()
    }

    #[cfg(unix)]
    fn a_key(key: &str, pressed: bool) -> kotton_wire::ipc::types::InputEventPayload {
        kotton_wire::ipc::types::InputEventPayload::Key { key: key.into(), pressed, shift: false, ctrl: false, alt: false }
    }

    /// **An ask for a card about a drive is taken at a click, a pointer release, Enter and Space**, read
    /// off the input this process sent, and at nothing else whatever the runner says.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_ask_for_a_new_drive_outside_a_click_draws_nothing() {
        use kotton_wire::ipc::types::{InputEventPayload as Input, PasteOrigin, PointerAction};
        let pointer = |action| Input::Pointer { x: 0.0, y: 0.0, button_pressed: true, action };
        let dom = |kind: &str| Input::Dom { element_id: 1, event_type: kind.to_owned(), x: 0.0, y: 0.0, value: None };
        for event in [dom("click"), pointer(PointerAction::Up), a_key("Enter", true), a_key(" ", true), a_key(" ", false)] {
            let what = format!("{event:?}");
            assert!(is_a_card_asked_for_at(event).await, "{what}");
        }
        for event in [
            pointer(PointerAction::Down),
            pointer(PointerAction::Move),
            dom("input"),
            Input::Paste { text: "a".into(), origin: PasteOrigin::HostClipboard },
            Input::Resize { width: 1, height: 1 },
            Input::CloseRequest,
        ] {
            let what = format!("{event:?}");
            assert!(!is_a_card_asked_for_at(event).await, "{what}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_card_ask_on_a_letter_key_draws_nothing() {
        for other in ["a", "Escape", "Tab", "ArrowDown", "Backspace", ""] {
            assert!(!is_a_card_asked_for_at(a_key(other, true)).await, "{other:?}");
        }
    }

    /// **An op over the cap is not sent, and leaves the instance as it was**: the call fails
    /// by name, and the next op is the first the runner reads.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_op_over_the_cap_is_not_sent_and_the_instance_goes_on() {
        let tmp = tempfile::tempdir().unwrap();
        let heard = tmp.path().join("heard");
        let instance = an_instance_running(&format!(
            "head -n 1 > '{}'; echo '{{\"result\":\"surface_error_handled\"}}'; exec sleep 600",
            heard.display()
        ));
        let live = Arc::new(LiveInstances::default());
        live.lock().await.insert(EDITOR.to_owned(), instance);
        let host = a_host_with(None);
        let long = "a".repeat(MAX_RUNNER_STDIN);

        let told = app_surface_error(live.clone(), EDITOR.to_owned(), long.clone()).await;
        names_the_frame_cap(&told.expect_err("over the cap").to_string());
        let typed = app_input_event(
            &host,
            None,
            tmp.path(),
            live.clone(),
            EDITOR.to_owned(),
            SurfaceHandle::mint(),
            kotton_wire::ipc::types::InputEventPayload::Key { key: long, pressed: true, shift: false, ctrl: false, alt: false },
            None,
            None,
        )
        .await;
        names_the_frame_cap(&typed.err().expect("over the cap").to_string());

        assert!(live.lock().await.contains_key(EDITOR), "the instance was not kept");
        app_surface_error(live.clone(), EDITOR.to_owned(), "short".to_owned()).await.expect("it goes on");
        let heard: RunnerMessage = serde_json::from_str(&std::fs::read_to_string(&heard).unwrap()).unwrap();
        assert!(matches!(heard.op, RunnerOp::SurfaceError { reason } if reason == "short"));
    }

    /// A tree whose every read answers this many bytes, whatever was asked for.
    #[cfg(unix)]
    struct TooMuch(usize);

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl PersonalTree for TooMuch {
        async fn read(&self, _: &str, _: u64, _: u32) -> Result<Vec<u8>, String> {
            Ok(vec![0; self.0])
        }
        async fn write(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn delete(&self, _: &str) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn create_dir(&self, _: &str) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<Vec<RunnerDirEntry>, String> {
            unreachable!("it is read")
        }
        async fn replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn delete_dir(&self, _: &str) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn rename(&self, _: &str, _: &str, _: usize) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn deleted(&self) -> Result<Vec<RunnerDeletedEntry>, String> {
            unreachable!("it is read")
        }
        async fn put_back(&self, _: &[RunnerPutBackAsk]) -> Result<Vec<String>, String> {
            unreachable!("it is read")
        }
        async fn delete_now(&self, _: &[String]) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn kind(&self, _: &str) -> Result<Option<RunnerPathKind>, String> {
            unreachable!("it is read")
        }
    }

    /// **A reply over the cap is not sent, and the call it answers fails by name.** The op goes
    /// on to its end.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_reply_over_the_cap_is_a_failure_that_names_it() {
        let tmp = tempfile::tempdir().unwrap();
        let heard = tmp.path().join("heard");
        let line = |output: &RunnerOutput| serde_json::to_string(output).unwrap();
        let verb = RunnerFileVerb::Read { path: "/a".into(), offset: 0, length: 1 };
        let asks = line(&RunnerOutput::HostCall { call: RunnerHostCall::Files { verb, drive: 0 } });
        let mut instance = an_instance_running(&format!(
            "echo '{asks}'; head -n 1 > '{}'; echo '{}'; exec sleep 600",
            heard.display(),
            line(&RunnerOutput::SurfaceErrorHandled)
        ));
        let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/")];
        instance.personal = Some(PersonalReach::granting(OWNER, grants));
        let host = a_host_with(Some(Arc::new(TooMuch(MAX_RUNNER_STDIN))));
        let ended = drain_until_result(&mut instance, &host, None).await.expect("the op goes on");
        assert!(matches!(ended, RunnerOutput::SurfaceErrorHandled));
        let heard: RunnerMessage = serde_json::from_str(&std::fs::read_to_string(&heard).unwrap()).unwrap();
        let RunnerOp::HostReply { reply: RunnerHostReply::FileFailed { message } } = heard.op else {
            panic!("the call was not failed: {}", heard.op.name())
        };
        names_the_frame_cap(&message);
    }

    /// **The daemon answers a desk call only for the instance it started as the desk.** With
    /// the desk's host at hand, each such call from any other instance is an error, which drops
    /// the instance, and the host is asked nothing. The desk's own is answered.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_desk_call_is_answered_only_for_the_instance_started_as_the_desk() {
        let tmp = tempfile::tempdir().unwrap();
        let heard = tmp.path().join("heard");
        let raising = |call: RunnerHostCall| {
            an_instance_running(&format!(
                "echo '{}'; head -n 1 > '{}'; echo '{}'; exec sleep 600",
                serde_json::to_string(&RunnerOutput::HostCall { call }).unwrap(),
                heard.display(),
                serde_json::to_string(&RunnerOutput::SurfaceErrorHandled).unwrap()
            ))
        };
        let host = a_host_with(None);
        let spy = super::host_call_tests::Spy::new();
        let browsers = || RunnerHostCall::Devices { verb: RunnerDeviceVerb::ListBrowsers };

        for call in [
            RunnerHostCall::Auth { verb: RunnerAuthVerb::ReadIdentity },
            browsers(),
            RunnerHostCall::Network { verb: RunnerNetworkVerb::ThisDevice },
        ] {
            let mut other = raising(call.clone());
            let refused = drain_until_result(&mut other, &host, Some(&spy)).await;
            let why = refused.err().unwrap_or_else(|| panic!("{call:?} was answered")).to_string();
            assert!(why.contains("not the occupant"), "{call:?}: {why}");
        }
        assert!(spy.asked().is_empty(), "the desk's host was asked: {:?}", spy.asked());

        let mut desk = launched_for_ana(raising(browsers()));
        desk.designated = true;
        let ended = drain_until_result(&mut desk, &host, Some(&spy)).await.expect("the desk is answered");
        assert!(matches!(ended, RunnerOutput::SurfaceErrorHandled));
        assert_eq!(spy.asked(), ["list-browsers"]);
        let heard: RunnerMessage = serde_json::from_str(&std::fs::read_to_string(&heard).unwrap()).unwrap();
        assert!(matches!(heard.op, RunnerOp::HostReply { reply: RunnerHostReply::Browsers { .. } }));
    }

    /// `instance`, as one launched for a person.
    #[cfg(unix)]
    fn launched_for_ana(mut instance: LongLivedInstance) -> LongLivedInstance {
        instance.personal = Some(PersonalReach::granting("ana", vec![]));
        instance.started = Started::new(EDITOR, Some("ana"));
        instance
    }

    /// **A desk is answered nothing while the person it was started for is not in.** One call
    /// by each port it has is answered that they are to unlock first, the desk's host and the
    /// daemon's own list of windows are asked nothing, and the desk goes on.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_desk_whose_person_is_not_in_is_answered_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let heard = tmp.path().join("heard");
        let host = a_host_with(None);
        let mut spy = super::host_call_tests::Spy::new();
        spy.person_is_in = false;
        for call in [
            RunnerHostCall::Auth { verb: RunnerAuthVerb::ReadIdentity },
            RunnerHostCall::Devices { verb: RunnerDeviceVerb::ListDevices },
            RunnerHostCall::Network { verb: RunnerNetworkVerb::ThisDevice },
            RunnerHostCall::Surface { verb: RunnerSurfaceVerb::ListWindows },
        ] {
            let mut desk = launched_for_ana(an_instance_running(&format!(
                "echo '{}'; head -n 1 > '{}'; echo '{}'; exec sleep 600",
                serde_json::to_string(&RunnerOutput::HostCall { call: call.clone() }).unwrap(),
                heard.display(),
                serde_json::to_string(&RunnerOutput::SurfaceErrorHandled).unwrap()
            )));
            desk.designated = true;
            drain_until_result(&mut desk, &host, Some(&spy)).await.expect("the desk goes on");
            let heard: RunnerMessage = serde_json::from_str(&std::fs::read_to_string(&heard).unwrap()).unwrap();
            let expected = RunnerOp::HostReply { reply: failure_of(&call)(PERSON_NOT_IN.to_string()) };
            assert_eq!(serde_json::to_value(&heard.op).unwrap(), serde_json::to_value(&expected).unwrap());
        }
        assert!(spy.asked().is_empty(), "the desk's host was asked: {:?}", spy.asked());
    }

    /// A recorded start of `app_id` whose instance runs `script`, holding one surface.
    #[cfg(unix)]
    async fn kept(live: &LiveInstances, app_id: &str, person: Option<&str>, script: &str) -> (Arc<Started>, SurfaceHandle) {
        let held = SurfaceHandle::mint();
        let started = holding(live.start(&a_host_with(None), app_id, person, 0).expect("it starts"), vec![held]).await;
        let mut instance = an_instance_running(script);
        instance.started = Arc::clone(&started);
        live.lock().await.insert(app_id.to_owned(), instance);
        (started, held)
    }

    /// Long enough for anything here that waits on no app, and far under how long one takes.
    #[cfg(unix)]
    const PROMPTLY: Duration = Duration::from_secs(20);

    /// **What was launched for a person ends with them, and nothing else does.** Ana's leaves
    /// the map and each surface it held is closed, and its runner is not waited on. An app
    /// launched for nobody stays.
    #[cfg(unix)]
    #[tokio::test]
    async fn what_was_launched_for_a_person_ends_and_what_was_not_stays() {
        let host = a_host_with(None);
        let live = Arc::new(LiveInstances::default());
        let (_, held) = kept(&live, "anas", Some("ana"), "exec sleep 600").await;
        kept(&live, "nobodys", None, "exec sleep 600").await;

        assert!(live.end_what_is_over(&host, |person| person == "bo").await.is_empty());
        let ended = live.end_what_is_over(&host, |person| person == "ana").await;
        assert_eq!(ended.iter().map(|one| one.app_id()).collect::<Vec<_>>(), ["anas"]);
        assert_eq!(live.lock().await.keys().collect::<Vec<_>>(), ["nobodys"]);
        assert_eq!(host.surface_calls(), [SurfaceCall::Closed(held)]);
        assert!(live.end_what_is_over(&host, |_| true).await.is_empty(), "it is ended once");
    }

    /// **A desk that gives back its last surface has ended**, and is not kept running with
    /// nothing behind the windows. One that gives back another goes on.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_desk_that_gives_back_its_last_surface_has_ended() {
        let host = a_host_with(None);
        let (last, other) = (SurfaceHandle::mint(), SurfaceHandle::mint());
        for (holds, goes_on) in [(vec![last], false), (vec![last, other], true)] {
            let verb = RunnerSurfaceVerb::Close { surface: last };
            let mut desk = an_instance_running(&format!(
                "echo '{}'; head -n 1 > /dev/null; echo '{}'; exec sleep 600",
                serde_json::to_string(&RunnerOutput::HostCall { call: RunnerHostCall::Surface { verb } }).unwrap(),
                serde_json::to_string(&RunnerOutput::SurfaceErrorHandled).unwrap()
            ));
            desk.designated = true;
            desk.started = holding(Started::new(DESK, Some("ana")), holds).await;
            assert_eq!(drain_until_result(&mut desk, &host, None).await.is_ok(), goes_on);
        }
    }

    /// **An end waits on no call an app is answering**, its own or another's. Each closes its
    /// surface at once, and what it was answering is an error whose instance is not kept.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_end_waits_on_no_app_that_is_answering() {
        let answering = |live: &Arc<LiveInstances>, app_id: &str| {
            let told = app_surface_error(Arc::clone(live), app_id.to_owned(), "a call".to_owned());
            tokio::spawn(told)
        };
        let hears = |heard: &Path| format!("head -n 1 > '{}'; exec sleep 600", heard.display());
        let tmp = tempfile::tempdir().unwrap();
        for whose in [None, Some("ana")] {
            let heard = tmp.path().join(whose.unwrap_or("nobody"));
            let host = a_host_with(None);
            let live = Arc::new(LiveInstances::default());
            let (_, idle) = kept(&live, "idle", Some("ana"), "exec sleep 600").await;
            let (_, busy) = kept(&live, "busy", whose, &hears(&heard)).await;
            let call = answering(&live, "busy");
            tokio::time::timeout(PROMPTLY, async {
                while std::fs::read(&heard).unwrap_or_default().is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("it is asked");

            let end = live.end_what_is_over(&host, |person| person == "ana");
            tokio::time::timeout(PROMPTLY, end).await.expect("an end waited on an app");
            let mut closed = vec![SurfaceCall::Closed(idle)];
            if whose.is_some() {
                closed.push(SurfaceCall::Closed(busy));
                let answer = tokio::time::timeout(PROMPTLY, call).await.expect("the call is dropped").unwrap();
                assert!(answer.expect_err("it ended").to_string().contains("is not in"));
                assert!(live.lock().await.is_empty(), "neither is kept");
            } else {
                assert!(!call.is_finished(), "nobody's app goes on");
                call.abort();
            }
            assert_eq!(host.surface_calls(), closed);
        }
    }

    /// **An app that is still starting when its person's instances end is shown nothing after**:
    /// what it had open is closed, it opens no more, and its launch is an error. A start of
    /// somebody whose keys are not loaded is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_still_starting_ends_with_its_person() {
        let host = a_host_with(None);
        let live = Arc::new(LiveInstances::default());
        let starting = live.start(&host, EDITOR, Some("ana"), 0).expect("ana's keys are loaded");
        let spec = || kotton_wire::SurfaceSpec {
            role: SurfaceRole::Window,
            edge: None,
            title: "Editor".to_owned(),
            width: 1,
            height: 1,
        };
        let launched = SurfaceHandle::mint();
        starting.open(&host, launched, spec()).await.expect("it is not over");
        assert_eq!(live.end_what_is_over(&host, |person| person == "ana").await.len(), 1);
        starting.open(&host, SurfaceHandle::mint(), spec()).await.expect_err("it is over");
        starting.unless_over(std::future::pending::<io::Result<()>>()).await.expect_err("it is over");
        assert_eq!(host.surface_calls(), [SurfaceCall::Opened(launched), SurfaceCall::Closed(launched)]);

        let locked = LaunchHost { keys_loaded: false, ..a_host_with(None) };
        assert!(live.start(&locked, EDITOR, Some("ana"), 0).is_err(), "her keys are not loaded");
        assert!(live.start(&locked, EDITOR, None, 0).is_ok(), "nobody has no keys to load");
    }

    /// **However a grant is taken back, its app ends for the person it was taken back by, and
    /// its windows are closed when the taking back answers**, one that is still starting among
    /// them. Another person's, and another app of theirs, go on. A start that read what the app
    /// holds before is refused, and one that reads it after is not.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_whose_grant_is_taken_back_ends_however_it_is_taken_back() {
        for way in ["a revoke", "an uninstall", "an update", "an approval", "a bundle", "a while-open grant ending"] {
            let (tmp, db) = a_person_and_their_database().await;
            match way {
                "an approval" => {
                    the_ledger_ships(tmp.path());
                    give_at(tmp.path(), &db, "/notes", a_device()).await.expect("given");
                }
                "a bundle" => {
                    bundle(&db, tmp.path(), "1.0.0", false).await.expect("registered");
                    let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
                    let held = build_signed_envelope(&a_host(tmp.path(), true), tmp.path(), OWNER, LEDGER, grants, GrantLifetime::UntilRevoked);
                    grant_db::store_envelope(db.as_ref(), LEDGER, &held.unwrap()).await.unwrap();
                }
                _ => {
                    let one = ledger("1.0.0", b"one", Some(1));
                    install_at(tmp.path(), &db, one, b"one", "/notes").await.expect("installed");
                }
            }
            let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
            let open = nothing_open(tmp.path());
            let (Open { host, live }, open) = (&open, open.of(OWNER));
            let (_, held) = kept(live, LEDGER, Some(OWNER), "exec sleep 600").await;
            let starting = SurfaceHandle::mint();
            holding(live.start(host, LEDGER, Some(OWNER), 0).unwrap(), vec![starting]).await;
            let anothers = live.start(host, LEDGER, Some("bo"), 0).unwrap();
            let (another, _) = kept(live, EDITOR, Some(OWNER), "exec sleep 600").await;

            grant_revoke(&open, &db, "names-nothing").await.expect("it answers");
            app_closed(&open, &db, LEDGER).await;
            assert!(host.surface_calls().is_empty(), "{way}: ended with nothing of its taken back");

            match way {
                "a revoke" => drop(grant_revoke(&open, &db, &envelope.id).await.expect("revoked")),
                "an uninstall" => drop(app_uninstall(&open, &db, tmp.path(), LEDGER.into()).await.expect("uninstalled")),
                "an update" => {
                    let approved = ApprovedCapabilities::approved_by_user(vec![]);
                    let (beside, two) = (tmp.path().join("beside/apps"), ledger("2.0.0", b"two", Some(1)));
                    let update = app_install(&open, &db, tmp.path(), &beside, OWNER, two, b"two".to_vec(), None, approved);
                    update.await.expect("updated");
                }
                "an approval" => {
                    let (beside, at) = (tmp.path().join("beside/apps"), vec![("home".to_owned(), "personal:/journal".to_owned())]);
                    let approve = app_shipped_approve(&open, &db, tmp.path(), &beside, OWNER, LEDGER.into(), vec![], at);
                    approve.await.expect("approved");
                }
                "a bundle" => drop(register(&open, &db, LEDGER, tmp.path(), "2.0.0", false).await.expect("registered")),
                _ => {
                    grant_db::set_lifetime(&db, LEDGER, &envelope.id, GrantLifetime::WhileOpen).await.unwrap();
                    app_closed(&open, &db, LEDGER).await;
                }
            }
            assert_eq!(host.surface_calls(), [SurfaceCall::Closed(held), SurfaceCall::Closed(starting)], "{way}");
            assert_eq!(live.lock().await.keys().collect::<Vec<_>>(), [EDITOR], "{way}");
            assert!(!anothers.is_over() && !another.is_over(), "{way}: it ended more than the app of that person");

            let now = live.taken_back(LEDGER, Some(OWNER));
            assert!(live.start(host, LEDGER, Some(OWNER), now - 1).is_err(), "{way}: it would start with what was taken back");
            assert!(live.start(host, LEDGER, Some(OWNER), now).is_ok(), "{way}");
        }
    }

    /// A tree whose reads each say they began, and then wait to be let go.
    #[cfg(unix)]
    #[derive(Default)]
    struct Waits {
        began: tokio::sync::Notify,
        go: tokio::sync::Notify,
    }

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl PersonalTree for Waits {
        async fn read(&self, _: &str, _: u64, _: u32) -> Result<Vec<u8>, String> {
            self.began.notify_one();
            self.go.notified().await;
            Ok(vec![])
        }
        async fn write(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!()
        }
        async fn delete(&self, _: &str) -> Result<(), String> {
            unreachable!()
        }
        async fn create_dir(&self, _: &str) -> Result<(), String> {
            unreachable!()
        }
        async fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<Vec<RunnerDirEntry>, String> {
            unreachable!()
        }
        async fn replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!()
        }
        async fn delete_dir(&self, _: &str) -> Result<(), String> {
            unreachable!()
        }
        async fn rename(&self, _: &str, _: &str, _: usize) -> Result<(), String> {
            unreachable!()
        }
        async fn deleted(&self) -> Result<Vec<RunnerDeletedEntry>, String> {
            unreachable!()
        }
        async fn put_back(&self, _: &[RunnerPutBackAsk]) -> Result<Vec<String>, String> {
            unreachable!()
        }
        async fn delete_now(&self, _: &[String]) -> Result<(), String> {
            unreachable!()
        }
        async fn kind(&self, _: &str) -> Result<Option<RunnerPathKind>, String> {
            unreachable!()
        }
    }

    /// **A taking back answers once nothing the app asked of the person's files is still being
    /// done.** What the app asked is not answered to it, and nothing it asks after is done.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_taking_back_answers_after_the_file_call_under_way() {
        let verb = RunnerFileVerb::Read { path: "/a".to_owned(), offset: 0, length: 1 };
        let asks = serde_json::to_string(&RunnerOutput::HostCall { call: RunnerHostCall::Files { verb, drive: 0 } }).unwrap();
        let mut instance = launched_for_ana(an_instance_running(&format!("echo '{asks}'; echo '{asks}'; exec sleep 600")));
        let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/")];
        instance.personal = Some(PersonalReach::granting("ana", grants));
        let live = Arc::new(LiveInstances::default());
        instance.started = live.start(&a_host_with(None), EDITOR, Some("ana"), 0).unwrap();
        let tree = Arc::new(Waits::default());
        let host = Arc::new(a_host_with(Some(Arc::clone(&tree) as _)));
        let answering = tokio::spawn({
            let host = Arc::clone(&host);
            async move { drain_until_result(&mut instance, &*host, None).await }
        });
        tokio::time::timeout(PROMPTLY, tree.began.notified()).await.expect("it asks for a file");

        let open = OpenApps { host: &*host, live: &live, person: Some("ana") };
        let mut taking = std::pin::pin!(open.taking_back(EDITOR, async { Ok(()) }));
        let waited = tokio::time::timeout(Duration::from_millis(200), &mut taking).await;
        assert!(waited.is_err(), "it answered with a read of the app's under way");
        tree.go.notify_one();
        tokio::time::timeout(PROMPTLY, taking).await.expect("the read is done").expect("taken back");
        let ended = tokio::time::timeout(PROMPTLY, answering).await.expect("the app's call is dropped").unwrap();
        assert!(ended.is_err(), "the app went on");
        assert!(tokio::time::timeout(Duration::ZERO, tree.began.notified()).await.is_err(), "its next read was begun");
    }

    /// A host with `tree` for the person's files, that starts no runner.
    #[cfg(unix)]
    fn a_host_with(tree: Option<Arc<dyn PersonalTree>>) -> LaunchHost {
        LaunchHost {
            events: Arc::new(EventBus::with_default_capacity()),
            device: None,
            runner: PathBuf::from("no-runner-is-spawned"),
            shipped_apps: PathBuf::from("no-app-ships"),
            tree,
            own: None,
            first_is_kept: true,
            keys_loaded: true,
            surfaces: Default::default(),
        }
    }

    /// A runner's stderr is logged up to its total and then said to be cut, and it is
    /// read to its end, so the runner is never left waiting to write.
    #[tokio::test]
    async fn a_runners_stderr_is_logged_up_to_its_total_and_read_to_its_end() {
        let line = MAX_RUNNER_STDERR_LINE as usize;
        let logged = |bytes: Vec<u8>| async move {
            let (mut runner, daemon) = tokio::io::duplex(4096);
            let mut lines = Vec::new();
            let writes = async move {
                runner.write_all(&bytes).await.expect("the pipe is read to its end");
            };
            tokio::join!(writes, drain_stderr(daemon, |l| lines.push(l.to_owned())));
            lines
        };
        // A line of exactly the cap is one, and a longer one is logged in pieces.
        let mut text = vec![b'a'; line - 1];
        text.push(b'\n');
        text.extend(vec![b'b'; line + 1]);
        let lines = logged(text).await;
        assert_eq!(lines.iter().map(String::len).collect::<Vec<_>>(), [line - 1, line, 1]);

        let most = MAX_RUNNER_STDERR as usize;
        let lines = logged(vec![b'a'; most]).await;
        assert_eq!(lines.iter().map(String::len).sum::<usize>(), most, "exactly the total, and no marker");
        let mut lines = logged(vec![b'a'; most + 100_000]).await;
        let last = lines.pop().unwrap();
        assert!(last.starts_with("[over the limit: ") && last.contains(&most.to_string()), "{last}");
        assert_eq!(lines.iter().map(String::len).sum::<usize>(), most);
    }

    // ── Installing over an id, and uninstalling ──────────────────────────────

    const LEDGER: &str = "com.example.ledger";

    fn key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    /// The ledger's manifest at `version`, signed over `code` by `publisher` if there is one.
    fn ledger(version: &str, code: &[u8], publisher: Option<u8>) -> String {
        let manifest = format!(
            "[app]\nid = \"{LEDGER}\"\nname = \"Ledger\"\nversion = \"{version}\"\n\n\
             [[capabilities]]\nid = \"home\"\ntype = \"vfs-tree\"\naccess = [\"read\"]\ndefault = \"/notes\"\n"
        );
        match publisher {
            Some(seed) => crate::app_signature::signed_manifest(&manifest, code, &key(seed)).expect("signed"),
            None => manifest,
        }
    }

    /// A person with an identity, and their database as the daemon's own migrations make it.
    async fn a_person_and_their_database() -> (tempfile::TempDir, Arc<SqlitePool>) {
        let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("../kuserd/migrations_user");
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory db");
        sqlx::migrate::Migrator::new(migrations).await.expect("read").run(&db).await.expect("migrated");
        (a_person_with_files("trip-notes.md"), Arc::new(db))
    }

    /// Install `manifest` and `code` for the person, who approves reading `at`.
    async fn install_at(base: &Path, db: &Arc<SqlitePool>, manifest: String, code: &[u8], at: &str) -> io::Result<UserResponse> {
        let shapes = AppManifest::from_toml(&manifest).unwrap().vfs_shapes();
        let approved = ApprovedCapabilities::from_bindings(&shapes, &[("home".into(), format!("personal:{at}"))], &a_host(base, true).drives(OWNER).await, vec![]).unwrap();
        let open = nothing_open(base);
        app_install(&open.of(OWNER), db, base, &base.join("beside/apps"), OWNER, manifest, code.to_vec(), None, approved).await
    }

    /// Uninstall the ledger, with nothing open.
    async fn uninstall(db: &Arc<SqlitePool>, base: &Path) -> io::Result<UserResponse> {
        app_uninstall(&nothing_open(base).of(OWNER), db, base, LEDGER.into()).await
    }

    /// Every file under `dir`, with its bytes.
    fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        let mut found = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            if entry.is_dir() {
                found.extend(files(&entry));
            } else {
                found.insert(entry.clone(), std::fs::read(&entry).unwrap());
            }
        }
        found
    }

    /// The registry's rows and the grants stored, as they are in the database.
    async fn recorded(db: &Arc<SqlitePool>) -> (Vec<(String, String, String, String, String)>, Vec<(String, String)>) {
        let rows = sqlx::query_as("SELECT app_id, version, installed_at, wasm_hash, approved_json FROM app_registry")
            .fetch_all(db.as_ref())
            .await
            .unwrap();
        let grants = sqlx::query_as("SELECT app_id, envelope_json FROM app_grant_envelopes")
            .fetch_all(db.as_ref())
            .await
            .unwrap();
        (rows, grants)
    }

    /// What the ledger reaches when it is launched for the person at `base`, from what is recorded.
    async fn reach_of_the_ledger(db: &Arc<SqlitePool>, base: &Path) -> PersonalReach {
        let envelopes = grant_db::get_envelopes_for_app(db, LEDGER).await.unwrap();
        let approved = approved_for(db, LEDGER).await.unwrap();
        let (held, _) = what_it_holds(&a_host(base, true), db, base, Some(OWNER), LEDGER, approved, (envelopes, Default::default())).await;
        PersonalReach::of(Some(OWNER), held).unwrap()
    }

    /// **An install for a person whose key does not read is refused, and writes nothing**: over no
    /// app, and over one installed, whose files, row and grant stand.
    #[tokio::test]
    async fn an_install_nothing_signs_is_refused_and_writes_nothing() {
        let (tmp, db) = a_person_and_their_database().await;
        let no_key = Open { host: LaunchHost { device: None, ..a_host(tmp.path(), true) }, live: Arc::default() };
        let none = no_key.of(OWNER);
        for installed in [false, true] {
            if installed {
                install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("her key reads");
            }
            let before = (files(tmp.path()), recorded(&db).await);
            assert_eq!((before.1 .0.len(), before.1 .1.len()), (installed.into(), installed.into()));
            let manifest = ledger("2.0.0", b"two", Some(1));
            let asked = AppManifest::from_toml(&manifest).unwrap().requested(&GrantDrive::first());
            let approved = ApprovedCapabilities::approved_by_user(asked);
            let beside = tmp.path().join("beside/apps");
            let refused = app_install(&none, &db, tmp.path(), &beside, OWNER, manifest, b"two".to_vec(), None, approved);
            let why = refused.await.expect_err("nothing signs the grant").to_string();
            assert!(why.contains("was not installed: your key is not here"), "{why}");
            assert_eq!((files(tmp.path()), recorded(&db).await), before, "a refused install wrote something");
        }
    }

    /// Install the ledger signed by `first`, then hold that one signed by `second` is refused
    /// over it, and that nothing on disk or in the database changed.
    async fn refused_over(first: Option<u8>, second: Option<u8>) {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", first), b"one", "/notes").await.expect("the first install");
        let before = (files(tmp.path()), recorded(&db).await);
        assert_eq!((before.1 .0.len(), before.1 .1.len()), (1, 1), "one row and one grant");

        let err = install_at(tmp.path(), &db, ledger("2.0.0", b"two", second), b"two", "/journal")
            .await
            .expect_err("an install over another's id");
        assert!(err.to_string().contains(&format!("uninstall it first with `app rm {LEDGER}`")), "{err}");
        assert_eq!((files(tmp.path()), recorded(&db).await), before, "a refused install changed something");
    }

    #[tokio::test]
    async fn an_install_over_another_publishers_app_is_refused() {
        refused_over(Some(1), Some(2)).await;
    }

    #[tokio::test]
    async fn an_unsigned_install_over_a_signed_app_is_refused() {
        refused_over(Some(1), None).await;
    }

    #[tokio::test]
    async fn a_signed_install_over_an_unsigned_app_is_refused() {
        refused_over(None, Some(1)).await;
    }

    #[tokio::test]
    async fn an_unsigned_install_over_an_unsigned_app_is_refused() {
        refused_over(None, None).await;
    }

    /// Two first installs of one id, asked for at once: one is installed whole, and the other
    /// is an install over it.
    #[tokio::test]
    async fn of_two_installs_of_an_id_at_once_one_is_refused() {
        let (tmp, db) = a_person_and_their_database().await;
        let (one, two) = tokio::join!(
            install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes"),
            install_at(tmp.path(), &db, ledger("2.0.0", b"two", Some(2)), b"two", "/journal"),
        );
        assert!(one.is_ok() != two.is_ok(), "one of the two is installed");
        let (version, code) = if one.is_ok() { ("1.0.0", b"one") } else { ("2.0.0", b"two") };
        let (rows, grants) = recorded(&db).await;
        assert_eq!((rows.len(), grants.len(), rows[0].1.as_str()), (1, 1, version));
        assert_eq!(std::fs::read(wasm_path_for(tmp.path(), LEDGER)).unwrap(), code);
    }

    /// **The installed app's signature is checked, not only the key it names**: over a body
    /// the installed manifest's signature does not cover, that key's update is refused.
    #[tokio::test]
    async fn an_update_over_a_body_the_publisher_did_not_sign_is_refused() {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
        std::fs::write(wasm_path_for(tmp.path(), LEDGER), b"other").unwrap();
        let before = (files(tmp.path()), recorded(&db).await);
        install_at(tmp.path(), &db, ledger("2.0.0", b"two", Some(1)), b"two", "/journal")
            .await
            .expect_err("the installed app is not signed by its key");
        assert_eq!((files(tmp.path()), recorded(&db).await), before, "a refused install changed something");
    }

    /// **An app reaches what a person approved for it**: the same publisher's update goes
    /// ahead, and what the app then reaches is the update's approval alone.
    #[tokio::test]
    async fn an_update_by_the_same_publisher_reaches_only_what_was_approved_for_it() {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
        install_at(tmp.path(), &db, ledger("2.0.0", b"two", Some(1)), b"two", "/journal").await.expect("updated");

        let (rows, grants) = recorded(&db).await;
        assert_eq!((rows.len(), rows[0].1.as_str()), (1, "2.0.0"));
        assert_eq!(std::fs::read(wasm_path_for(tmp.path(), LEDGER)).unwrap(), b"two");
        assert_eq!(grants.len(), 1, "the update's grant and no other: {grants:?}");
        let reach = reach_of_the_ledger(&db, tmp.path()).await;
        assert!(reach.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, "/journal/a.md"));
        assert!(!reach.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, "/notes/a.md"), "the update reaches what it was not approved for");
    }

    /// **An update that stops part-way leaves an app that reaches nothing**: its row is not
    /// written, and no grant and no approval is recorded for the id. The same update, asked for
    /// again, goes ahead with its own approval.
    #[tokio::test]
    async fn an_update_whose_insert_fails_leaves_the_app_with_no_approval() {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
        sqlx::query("CREATE TRIGGER full BEFORE INSERT ON app_registry BEGIN SELECT RAISE(ABORT, 'no room'); END")
            .execute(db.as_ref())
            .await
            .unwrap();
        let update = || install_at(tmp.path(), &db, ledger("2.0.0", b"two", Some(1)), b"two", "/journal");
        let err = update().await.expect_err("the row is not written");
        assert!(err.to_string().contains("no room"), "{err}");

        let (rows, grants) = recorded(&db).await;
        assert_eq!((rows.len(), rows[0].1.as_str(), rows[0].4.as_str()), (1, "1.0.0", ""), "no approval is recorded");
        assert_eq!(grants, vec![]);
        assert_eq!(ardb::get_bindings(&db, LEDGER).await.unwrap(), None);
        let reach = reach_of_the_ledger(&db, tmp.path()).await;
        for path in ["/notes/a.md", "/journal/a.md"] {
            assert!(!reach.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, path), "{path} is reached");
        }

        sqlx::query("DROP TRIGGER full").execute(db.as_ref()).await.unwrap();
        update().await.expect("the update asked for again");
        assert!(reach_of_the_ledger(&db, tmp.path()).await.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, "/journal/a.md"));
    }

    /// Register `at` as the ledger's bundle.
    async fn bundle(db: &Arc<SqlitePool>, at: &Path, version: &str, dev: bool) -> io::Result<UserResponse> {
        register(&nothing_open(Path::new("")).of(OWNER), db, LEDGER, at, version, dev).await
    }

    /// Register `at` as the bundle of `app_id`, with what is `open`.
    async fn register(open: &OpenApps<'_>, db: &Arc<SqlitePool>, app_id: &str, at: &Path, version: &str, dev: bool) -> io::Result<UserResponse> {
        let at = at.to_str().unwrap().to_owned();
        app_register_bundle(open, db, Path::new("no-app-ships"), app_id.into(), "Ledger".into(), version.into(), "[]".into(), at, dev).await
    }

    /// **A bundle is registered under an app id and no other**, the desk's own above all: the
    /// refusal says so, nothing is recorded, and the desk that is running goes on.
    ///
    /// **No taking back is counted against the desk's start**, of an app's grant or under the
    /// desk's own id: it gets as far as its window, which is all it can on a host with no runner.
    #[tokio::test]
    async fn a_bundle_is_no_desk_and_the_desk_starts_whatever_was_taken_back() {
        let (tmp, db) = a_person_and_their_database().await;
        let beside = tempfile::tempdir().unwrap();
        a_body_in(beside.path(), "long-lived");
        let open = nothing_open(tmp.path());
        let occupant = super::host_call_tests::Spy::new();
        let running = open.live.start(&open.host, DESK, Some(OWNER), 0).unwrap();
        for id in [DESK, "", "../desk", "Com.Example.Ledger"] {
            let refused = register(&open.of(OWNER), &db, id, tmp.path(), "1.0.0", false).await.unwrap_err();
            assert!(refused.to_string().contains("registered under an app id"), "{refused}");
        }
        assert_eq!(recorded(&db).await, (vec![], vec![]), "a refused bundle was recorded");
        assert!(!running.is_over(), "a refused bundle ended the desk");

        for taken_back in [None, Some(LEDGER), Some(DESK)] {
            if let Some(id) = taken_back {
                open.of(OWNER).taking_back(id, async { Ok(()) }).await.unwrap();
            }
            open.host.surfaces.lock().unwrap().clear();
            let desk = launch_desk(&open.host, tmp.path(), beside.path(), Arc::clone(&open.live), OWNER, &occupant);
            assert!(desk.await.is_err(), "there is no runner to start");
            assert!(opened(&open.host), "the desk was refused after a taking back under {taken_back:?}");
        }
    }

    /// **A bundle over an installed id is refused**, over an app and over a bundle of the other
    /// kind, and nothing recorded changes.
    #[tokio::test]
    async fn a_bundle_over_an_installed_id_of_another_kind_is_refused() {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
        for over_a_bundle in [false, true] {
            if over_a_bundle {
                uninstall(&db, tmp.path()).await.expect("uninstalled");
                bundle(&db, tmp.path(), "1.0.0", false).await.expect("a bundle over no app");
            }
            let before = recorded(&db).await;
            let err = bundle(&db, tmp.path(), "2.0.0", true).await.expect_err("a dev bundle over an installed id");
            assert!(err.to_string().contains(&format!("uninstall it first with `app rm {LEDGER}`")), "{err}");
            assert_eq!(recorded(&db).await, before, "a refused bundle changed something");
        }
    }

    /// **A bundle over its own row replaces it**, and the grants stored for the id go.
    #[tokio::test]
    async fn a_bundle_over_its_own_row_replaces_it_and_holds_no_grant() {
        for dev in [false, true] {
            let (tmp, db) = a_person_and_their_database().await;
            bundle(&db, tmp.path(), "1.0.0", dev).await.expect("registered");
            let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
            let envelope =
                build_signed_envelope(&a_host(tmp.path(), true), tmp.path(), OWNER, LEDGER, grants, GrantLifetime::UntilRevoked).unwrap();
            grant_db::store_envelope(db.as_ref(), LEDGER, &envelope).await.unwrap();
            bundle(&db, tmp.path(), "2.0.0", dev).await.expect("registered again");
            let (rows, grants) = recorded(&db).await;
            assert_eq!((rows.len(), rows[0].1.as_str(), grants), (1, "2.0.0", vec![]));
        }
    }

    /// **Uninstalling an app removes its data**, SQLite's files beside it with it and another
    /// app's left, and an install after it starts with none.
    #[tokio::test]
    async fn an_uninstall_leaves_no_data_and_an_install_after_it_starts_with_none() {
        let (tmp, db) = a_person_and_their_database().await;
        let data = app_data_path_for(tmp.path(), LEDGER);
        let folder = data.parent().unwrap().to_path_buf();
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", None), b"one", "/notes").await.expect("installed");
        std::fs::create_dir_all(&folder).unwrap();
        for beside in ["", "-wal", "-shm", "-journal"] {
            std::fs::write(folder.join(format!("{LEDGER}.db{beside}")), b"records").unwrap();
        }
        let neighbour = app_data_path_for(tmp.path(), EDITOR);
        std::fs::write(&neighbour, b"the editor's").unwrap();

        let answer = uninstall(&db, tmp.path()).await.expect("uninstalled");
        assert!(matches!(answer, UserResponse::AppUninstalled), "{answer:?}");
        assert_eq!(files(&folder).into_keys().collect::<Vec<_>>(), vec![neighbour.clone()]);
        assert_eq!(recorded(&db).await, (vec![], vec![]));

        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(2)), b"one", "/notes").await.expect("installed anew");
        assert_eq!(files(&folder).into_keys().collect::<Vec<_>>(), vec![neighbour]);
        uninstall(&db, tmp.path()).await.expect("no data file is no error");
    }

    /// How many rows each table that has an `app_id` holds under `app_id`.
    async fn rows_under(db: &Arc<SqlitePool>, app_id: &str) -> std::collections::BTreeMap<String, i64> {
        let keyed: Vec<String> = sqlx::query_scalar(
            "SELECT t.name FROM sqlite_master t, pragma_table_info(t.name) c WHERE t.type = 'table' AND c.name = 'app_id'",
        )
        .fetch_all(db.as_ref())
        .await
        .unwrap();
        let mut rows = std::collections::BTreeMap::new();
        for table in keyed {
            let count = format!("SELECT COUNT(*) FROM {table} WHERE app_id = ?");
            let count = sqlx::query_scalar(&count).bind(app_id).fetch_one(db.as_ref()).await.unwrap();
            rows.insert(table, count);
        }
        rows
    }

    /// The one table with an `app_id` that an uninstall leaves: it says that the app beside the
    /// daemon was given grants, and that app is not the one uninstalled.
    const STAYS: &str = "shipped_apps_given";

    /// **An uninstall leaves nothing recorded under the id**, in any table that has one but
    /// [`STAYS`], and another app's rows as they were. **One that fails at any table leaves every
    /// row**, the app's own among them, and goes ahead when it is asked again.
    #[tokio::test]
    async fn an_uninstall_leaves_nothing_recorded_under_the_id_or_all_of_it() {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", None), b"one", "/notes").await.expect("installed");
        ardb::insert_app(&db, EDITOR, "Editor", "1", "[]", "/x", "t", "", "[]", None).await.unwrap();
        for app_id in [LEDGER, EDITOR] {
            let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
            let envelope = build_signed_envelope(&a_host(tmp.path(), true), tmp.path(), OWNER, app_id, grants, GrantLifetime::Uses(2)).unwrap();
            ardb::give_shipped(&db, app_id, &envelope).await.unwrap();
            grant_db::set_lifetime(&db, app_id, &envelope.id, GrantLifetime::Uses(2)).await.unwrap();
            kotton_grant::daemon::db::schema_grants_db::set_grant(&db, app_id, "com.example.entry", true, true, true).await.unwrap();
            hrdb::upsert_handler(&db, app_id, "com.example.entry", 0).await.unwrap();
            role_db::set_role(&db, &format!("role of {app_id}"), app_id).await.unwrap();
            transfers_db::begin(&db, app_id, kotton_wire::runner::TransferDirection::SavingOut).await.unwrap();
            outside_db::begin(&db, app_id).await.unwrap();
        }
        let (before, editors) = (rows_under(&db, LEDGER).await, rows_under(&db, EDITOR).await);
        assert!(before.values().all(|rows| *rows > 0), "a table this test records nothing in: {before:?}");

        for table in before.keys().filter(|table| *table != STAYS) {
            let full = format!("CREATE TRIGGER stuck BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'stuck'); END");
            sqlx::query(&full).execute(db.as_ref()).await.unwrap();
            let failed = uninstall(&db, tmp.path()).await.expect_err("a row was not removed");
            assert!(failed.to_string().contains("stuck"), "{failed}");
            assert_eq!(rows_under(&db, LEDGER).await, before, "a failure at {table} removed something");
            sqlx::query("DROP TRIGGER stuck").execute(db.as_ref()).await.unwrap();
        }

        uninstall(&db, tmp.path()).await.expect("uninstalled");
        let mut left = rows_under(&db, LEDGER).await;
        left.retain(|_, rows| *rows > 0);
        assert_eq!(left, [(STAYS.to_owned(), 1)].into(), "what an uninstall leaves under the id");
        assert_eq!(rows_under(&db, EDITOR).await, editors);
    }

    // ── What ships beside the daemon ─────────────────────────────────────────

    /// The ledger, put where an app that ships with Kotton is.
    fn the_ledger_ships(base: &Path) -> PathBuf {
        let dir = base.join("beside/apps").join(LEDGER);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.toml"), ledger("1.0.0", b"ships", None)).unwrap();
        std::fs::write(dir.join("app.wasm"), b"ships").unwrap();
        dir
    }

    /// Give the ledger that ships what the person approves: to read `at`.
    async fn give_at(base: &Path, db: &Arc<SqlitePool>, at: &str, device: Option<ed25519_dalek::SigningKey>) -> io::Result<UserResponse> {
        let bindings = vec![("home".to_owned(), format!("personal:{at}"))];
        let open = Open { host: LaunchHost { device, ..a_host(base, true) }, live: Arc::default() };
        app_shipped_approve(&open.of(OWNER), db, base, &base.join("beside/apps"), OWNER, LEDGER.into(), vec![], bindings).await
    }

    /// **An app that ships opens with no install, and its first opening gives it exactly what its
    /// manifest asks.** A second records nothing more. Given another folder at the terminal it
    /// holds that one alone. **Once the grant is revoked it holds nothing, and a later opening
    /// gives nothing**, until the person gives it at the terminal again.
    #[tokio::test]
    async fn an_app_that_ships_opens_with_no_install_and_holds_what_its_grants_give() {
        let (tmp, db) = a_person_and_their_database().await;
        a_chain_for_the_person(tmp.path());
        let dir = the_ledger_ships(tmp.path());
        let said = |grants: Vec<CapabilityGrant>| grants.iter().map(|g| g.display_string()).collect::<Vec<_>>();
        let reads = |at: &str| said(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), at)]);
        let shipped_apps = tmp.path().join("beside/apps");
        let held = || async {
            match app_grants(&db, tmp.path(), &shipped_apps, a_host(tmp.path(), true).drives(OWNER).await, LEDGER.into()).await.expect("it answers") {
                UserResponse::AppGrants { approved, requested, .. } => {
                    assert_eq!(requested.len(), 1, "what it asks is read from beside the daemon");
                    approved.map(said)
                }
                other => panic!("{other:?}"),
            }
        };

        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert_eq!(Path::new(&sent.wasm_path), dir.join("app.wasm"));
        assert_eq!((said(sent.held.clone()), sent.occupant), (reads("/notes"), false));
        let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
        assert_eq!((envelope.app_id.as_deref(), envelope.expires_at), (Some(LEDGER), None));
        assert_eq!(held().await, Some(reads("/notes")));
        let given = recorded(&db).await;
        assert_eq!((given.0.len(), given.1.len()), (0, 1), "one grant, and nothing installed");
        sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert_eq!(recorded(&db).await, given, "a second opening recorded something");

        for at in ["/journal", "/diary"] {
            give_at(tmp.path(), &db, at, a_device()).await.expect("it is given");
            let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
            assert_eq!(said(sent.held), reads(at));
            assert_eq!(held().await, Some(reads(at)));

            let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
            grant_db::revoke_envelope(&db, &envelope.id).await.unwrap();
            let before = recorded(&db).await;
            let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
            assert!(sent.held.is_empty() && grant_db::is_revoked(&db, &envelope.id).await.unwrap(), "{sent:?}");
            assert_eq!((recorded(&db).await, held().await), (before, Some(vec![])), "what was taken back was given again");
        }
    }

    /// **An approval at the terminal before the first opening is the giving**: with it taken back,
    /// that opening gives nothing.
    #[tokio::test]
    async fn a_first_opening_gives_nothing_back_that_was_given_and_revoked_before_it() {
        let (tmp, db) = a_person_and_their_database().await;
        the_ledger_ships(tmp.path());
        give_at(tmp.path(), &db, "/journal", a_device()).await.expect("it is given");
        let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
        grant_db::revoke_envelope(&db, &envelope.id).await.unwrap();
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert!(sent.held.is_empty(), "{sent:?}");
    }

    /// **What was taken back stays taken back whatever was installed under the id since**: given,
    /// revoked, and an app installed under the id and uninstalled, the next opening gives nothing.
    #[tokio::test]
    async fn an_uninstall_under_the_id_does_not_make_the_next_opening_the_first() {
        let (tmp, db) = a_person_and_their_database().await;
        the_ledger_ships(tmp.path());
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert_eq!(sent.held.len(), 1, "the first opening gives");
        let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
        grant_db::revoke_envelope(&db, &envelope.id).await.unwrap();

        std::fs::remove_dir_all(tmp.path().join("beside")).unwrap();
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", None), b"one", "/notes").await.expect("installed");
        uninstall(&db, tmp.path()).await.expect("uninstalled");
        the_ledger_ships(tmp.path());

        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert!(sent.held.is_empty(), "{sent:?}");
        assert_eq!(recorded(&db).await, (vec![], vec![]), "what was taken back was given again");
    }

    /// The ledger's manifest, asking to read all of every drive.
    fn asks_for_all_drives() -> String {
        ledger("1.0.0", b"ships", None).replace("default = \"/notes\"", "default = \"/\"\ndrives = \"all\"")
    }

    /// **An app that ships and asks for all the person's drives starts with them**, one made
    /// later among them, and once that is taken back no opening gives it again.
    #[tokio::test]
    async fn a_shipped_app_starts_with_all_drives_and_is_not_given_them_again_after_a_take_back() {
        let (tmp, db) = a_person_and_their_database().await;
        std::fs::write(the_ledger_ships(tmp.path()).join("manifest.toml"), asks_for_all_drives()).unwrap();
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        let held = kotton_schemas::CapabilitySet::new(sent.held);
        let later = CapabilityTarget::Vfs { drive: GrantDrive::One("made-later".into()), path: "/a".into() };
        assert!(held.allows(&CapabilityKind::Read, &later) && !held.allows(&CapabilityKind::Write, &later), "{held:?}");

        let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
        grant_db::revoke_envelope(&db, &envelope.id).await.unwrap();
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert!(sent.held.is_empty(), "what was taken back was given again: {sent:?}");
    }

    /// **No drive's id, and nothing of who the person is, is in what a runner is sent, or in what a call
    /// of its for files is answered**: the bytes are searched, for their root identifier and the name they
    /// are kept under here too. The app holds every drive, one of the device's own among them.
    #[tokio::test]
    async fn no_frame_and_no_runner_input_carries_a_drive_id() {
        let (tmp, db) = a_person_and_their_database().await;
        let root = a_chain_for_the_person(tmp.path());
        std::fs::write(the_ledger_ships(tmp.path()).join("manifest.toml"), asks_for_all_drives()).unwrap();
        let names_the_person = |bytes: &str| bytes.contains(OWNER) || bytes.contains(&root);
        // The first drive's id is a word, so it is looked for as the grant spells it.
        let names_one = |bytes: &str| bytes.contains(OWN_DRIVE) || bytes.contains("\"first\"") || bytes.contains("envelope");
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        let held = serde_json::to_string(&sent.held).unwrap();
        assert!(held.contains("\"all\""), "the premise: it holds every drive: {held}");
        let input = serde_json::to_string(&*sent).unwrap();
        assert!(!names_one(&input) && !input.contains("\"all\"") && !names_the_person(&input), "{input}");
        let envelope = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0);
        assert!(names_the_person(&serde_json::to_string(&envelope).unwrap()), "the premise: the grant names them");

        let grants = [CapabilityKind::Read, CapabilityKind::Write]
            .into_iter()
            .flat_map(|kind| [GrantDrive::first(), GrantDrive::One(OWN_DRIVE.into())].map(|drive| CapabilityGrant::vfs(kind.clone(), drive, "/")));
        let reach = PersonalReach::of(Some(OWNER), grants.collect::<Vec<_>>().into()).unwrap();
        let host = LaunchHost { own: a_desk_drive(tmp.path()), ..a_host_of(tmp.path()) };
        let drives = reach.drives(&host.drives(OWNER).await);
        assert_eq!(drives.iter().map(|drive| drive.number).collect::<Vec<_>>(), [0, 1]);
        let mut replies = vec![RunnerHostReply::FileDrives { drives }];
        let started = Started::new(LEDGER, Some(OWNER));
        for drive in [0, 1, 2] {
            let kind = RunnerFileVerb::Kind { path: "/photos".into() };
            for verb in [RunnerFileVerb::Drive, kind, RunnerFileVerb::CloseOutside { path: "/photos/a".into() }] {
                replies.push(service_files_call(verb, drive, Some(&reach), &FilesAt { host: &host, started: &started }).await.unwrap());
            }
        }
        for reply in replies {
            let frame = runner_frame(&RunnerMessage { op: RunnerOp::HostReply { reply } }).unwrap().unwrap();
            let frame = String::from_utf8(frame).unwrap();
            assert!(!names_one(&frame) && !names_the_person(&frame), "{frame}");
        }
    }

    /// **An app that asks for one drive is offered the device's own where no storage keeps the tree
    /// in `data`**, and that tree where a storage does. Where the person has no drive at all it is
    /// given that tree still, and an approval of it is taken.
    #[tokio::test]
    async fn an_app_that_asks_for_one_drive_is_offered_the_computers_where_no_storage_keeps_one() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = ledger("1.0.0", b"one", None);
        for (first_is_kept, own, offered) in [
            (false, true, OWN_DRIVE),
            (true, true, kotton_schemas::FIRST_DRIVE_ID),
            (false, false, kotton_schemas::FIRST_DRIVE_ID),
        ] {
            let own = own.then(|| a_desk_drive(tmp.path())).flatten();
            let drives = LaunchHost { first_is_kept, own, ..a_host(tmp.path(), true) }.drives(OWNER).await;
            let UserResponse::AppInstallPreview { requested, .. } = app_install_preview(&manifest, b"one", drives.clone()).unwrap() else {
                panic!("no preview");
            };
            let [CapabilityGrant { target: CapabilityTarget::Vfs { drive, .. }, .. }] = requested.as_slice() else {
                panic!("it asks for one folder: {requested:?}");
            };
            assert_eq!(*drive, GrantDrive::One(offered.into()));
            approval_of(&manifest, requested, &[], &drives).unwrap();
        }
    }

    /// **A grant of the tree in `data` reaches it once a storage keeps it**, and until then the app
    /// is told of no drive. The grant is not written again.
    #[tokio::test]
    async fn a_grant_of_first_reaches_it_once_a_storage_keeps_it() {
        let tmp = a_person_with_files("trip-notes.md");
        let grant = CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/photos");
        let reach = PersonalReach::of(Some(OWNER), vec![grant].into()).unwrap();
        let mut host = LaunchHost { first_is_kept: false, own: a_desk_drive(tmp.path()), ..a_host_of(tmp.path()) };
        assert_eq!(reach.drives(&host.drives(OWNER).await), []);
        assert_eq!(reach.drive(0), None, "no number of the app's names it");
        host.first_is_kept = true;
        let told = reach.drives(&host.drives(OWNER).await);
        assert_eq!(told.iter().map(|drive| (drive.number, drive.granted.len())).collect::<Vec<_>>(), [(0, 1)]);
        assert_eq!(reach.drive(0).as_deref(), Some(kotton_schemas::FIRST_DRIVE_ID));
    }

    /// **A running app is told when a storage comes to keep the tree in `data`**: it is a drive more
    /// to one that holds every drive, and to one that was given that tree while nothing kept it.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_is_told_when_a_storage_comes_to_keep_personal() {
        let tmp = tempfile::tempdir().unwrap();
        let done = serde_json::to_string(&RunnerOutput::MessageHandled { patches: vec![], launches: vec![], raises: vec![] }).unwrap();
        for (n, (drive, told)) in [(GrantDrive::All, true), (GrantDrive::first(), true), (GrantDrive::One(OWN_DRIVE.into()), false)].into_iter().enumerate() {
            let heard = tmp.path().join(n.to_string());
            let mut instance = an_instance_running(&format!("head -n 1 > '{}'; echo '{done}'; exec sleep 600", heard.display()));
            instance.personal = Some(PersonalReach::granting(OWNER, vec![CapabilityGrant::vfs(CapabilityKind::Read, drive, "/")]));
            let live = Arc::new(LiveInstances::default());
            live.lock().await.insert(EDITOR.to_owned(), instance);
            app_drives_changed(&a_host_with(None), &live, OWNER, kotton_schemas::FIRST_DRIVE_ID, DriveChange::Is, None).await;
            let heard = std::fs::read_to_string(&heard).unwrap_or_default();
            assert_eq!(heard.contains("kotton:drives-changed"), told, "case {n}: {heard}");
        }
    }

    /// **Which drives wait is told to an instance that writes every drive**, by the number each will
    /// have once it is added, and so is that it changed. One that reads them all, or writes a folder
    /// of each or one drive, is told of none.
    #[test]
    fn only_what_writes_every_drive_is_told_which_wait() {
        let waits = || vec![WaitingDrive {
            id: "w".into(), name: "Photos".into(), kept_by: RunnerKeeperKind::Host, keeper: Some("Study".into()), keeps_unsent: true, after_recovery: true,
        }];
        let write = CapabilityKind::Write;
        for (grant, told) in [
            (CapabilityGrant::vfs(write.clone(), GrantDrive::All, "/"), true),
            (CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::All, "/"), false),
            (CapabilityGrant::vfs(write.clone(), GrantDrive::All, "/notes"), false),
            (CapabilityGrant::vfs(write.clone(), GrantDrive::first(), "/"), false),
            (CapabilityGrant::vfs(write.clone(), GrantDrive::One("w".into()), "/"), false),
        ] {
            let reach = PersonalReach::granting(OWNER, vec![grant.clone()]);
            let said = reach.waiting(waits());
            assert_eq!(said.len(), usize::from(told), "{grant:?}");
            for drive in said {
                assert_eq!((drive.name.as_str(), drive.keeper.as_deref()), ("Photos", Some("Study")));
                assert_eq!(reach.drive(drive.number).as_deref(), Some("w"));
            }
        }
    }

    /// A drive made and one gone are each a drive more or less, one called or kept otherwise is
    /// not, and one that is as it was is nothing. So is one that waits as it did.
    #[test]
    fn what_differs_is_what_is_told() {
        let desk = |name: &str, copies: u32| {
            Some(RunnerDriveFacts { name: name.into(), kept_by: kotton_wire::runner::RunnerKeeperKind::ThisDevice, keeper: None, copies, kept_back: Default::default() })
        };
        let wait = |id: &str, name: &str| WaitingDrive {
            id: id.into(), name: name.into(), kept_by: RunnerKeeperKind::Host, keeper: None, keeps_unsent: false, after_recovery: false,
        };
        let drives = |here: Vec<_>, waiting: Vec<_>| super::Drives { here, waiting };
        let before = drives(
            vec![("first".to_owned(), desk("personal", 1)), ("a".to_owned(), desk("Desk", 1)), ("b".to_owned(), None)],
            vec![wait("w", "Photos"), wait("c", "New"), wait("s", "Study")],
        );
        assert_eq!(changes(&before, &before), []);
        let after = drives(
            vec![("first".to_owned(), desk("personal", 2)), ("a".to_owned(), desk("Desk", 1)), ("c".to_owned(), desk("New", 1))],
            vec![wait("w", "Pictures"), wait("b", "Letters"), wait("s", "Study")],
        );
        // One added and one ejected are told as drives more and less, and not again as waiting.
        let told = [("b", DriveChange::Is), ("first", DriveChange::Facts), ("c", DriveChange::Is), ("w", DriveChange::Waits)];
        assert_eq!(changes(&before, &after), told.map(|(id, change)| (id.to_owned(), change)));
    }

    /// **An app is told when its drives change**, in one constant line: one made or removed where it
    /// holds something there, and what one is where it holds the whole. An app that holds nothing there,
    /// and another person's, are told nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_is_told_when_its_drives_change() {
        use DriveChange::{Facts, Is};
        let tmp = tempfile::tempdir().unwrap();
        let done = serde_json::to_string(&RunnerOutput::MessageHandled { patches: vec![], launches: vec![], raises: vec![] }).unwrap();
        let on = |drive, path| CapabilityGrant::vfs(CapabilityKind::Read, drive, path);
        let own = || GrantDrive::One(OWN_DRIVE.into());
        for (n, (person, grant, change, told)) in [
            ("ana", on(GrantDrive::All, "/"), Is, true),
            ("ana", on(GrantDrive::All, "/"), Facts, true),
            ("ana", on(own(), "/"), Facts, true),
            ("ana", on(own(), "/notes"), Is, true),
            ("ana", on(own(), "/notes"), Facts, false),
            ("ana", on(GrantDrive::first(), "/"), Is, false),
            ("ben", on(GrantDrive::All, "/"), Is, false),
        ]
        .into_iter()
        .enumerate()
        {
            let heard = tmp.path().join(n.to_string());
            let mut instance = an_instance_running(&format!("head -n 1 > '{}'; echo '{done}'; exec sleep 600", heard.display()));
            instance.personal = Some(PersonalReach::granting(person, vec![grant]));
            let live = Arc::new(LiveInstances::default());
            live.lock().await.insert(EDITOR.to_owned(), instance);
            app_drives_changed(&a_host_with(None), &live, "ana", OWN_DRIVE, change, None).await;
            let heard = std::fs::read_to_string(&heard).unwrap_or_default();
            if !told {
                assert_eq!(heard, "", "case {n}");
                continue;
            }
            let RunnerOp::Message { msg } = serde_json::from_str::<RunnerMessage>(&heard).unwrap().op else { panic!("{heard}") };
            assert_eq!(msg, r#"{"kind":"kotton:drives-changed","body":null}"#, "case {n}");
            assert!(live.lock().await.contains_key(EDITOR), "it goes on");
        }
    }

    /// **An app a person installs is offered one drive**, the first of theirs, and holds the one
    /// they pick. A drive that is not theirs, a path in none, and every drive where one was
    /// asked are each refused.
    #[test]
    fn an_installed_app_is_offered_one_drive() {
        let manifest = ledger("1.0.0", b"one", None);
        let drives = [("d1", "Laptop"), ("d2", "Photos")].map(|(id, name)| NamedDrive { id: id.into(), name: name.into() });
        let UserResponse::AppInstallPreview { requested_display, drives: said, .. } =
            app_install_preview(&manifest, b"one", drives.to_vec()).unwrap()
        else {
            panic!("no preview");
        };
        assert_eq!((requested_display, said), (vec!["vfs.read:d1:/notes".to_owned()], drives.to_vec()));

        let bound = |at: &str| approval_of(&manifest, vec![], &[("home".into(), at.into())], &drives);
        let held = |approved: ApprovedCapabilities| approved.grants().iter().map(|g| g.display_string()).collect::<Vec<_>>();
        assert_eq!(held(bound("Photos:/notes").unwrap()), ["vfs.read:d2:/notes"]);
        for refused in ["/notes", "Music:/notes", "d2:/notes", "*:/notes"] {
            assert!(bound(refused).is_err(), "{refused}");
        }

        let read = |drive| vec![CapabilityGrant::vfs(CapabilityKind::Read, drive, "/notes")];
        assert!(approval_of(&manifest, read(GrantDrive::One("d3".into())), &[], &drives).is_err(), "no drive of theirs");
        let every = approval_of(&manifest, read(GrantDrive::All), &[], &drives).unwrap();
        let parsed = AppManifest::from_toml(&manifest).unwrap();
        assert!(refuse_a_wider_approval(&parsed, &every, GivenBy::Approval).is_err(), "it asked for one drive");
    }

    /// **A list of apps says a drive by its name and never by its id**: it is answered to the
    /// person's browser, beyond this device.
    #[tokio::test]
    async fn a_list_of_apps_names_no_drive_by_its_id() {
        let (tmp, db) = a_person_and_their_database().await;
        let installed = install_at(tmp.path(), &db, ledger("1.0.0", b"one", None), b"one", "/notes").await.expect("installed");
        let UserResponse::AppInstalled { capabilities, .. } = installed else { panic!("{installed:?}") };
        assert_eq!(capabilities, ["vfs.read:first:/notes"], "the receipt, on this device, reads back as the grant");
        let listed = ardb::list_apps(&db, &[first_drive()]).await.unwrap();
        assert_eq!(listed[0].capabilities, ["vfs.read:personal:/notes"]);
    }

    /// **A list of apps says each drive by the name it has now**, for an app and for a bundle: a
    /// drive renamed since is said by its new name, and one no longer held by no name and no id.
    #[tokio::test]
    async fn a_list_of_apps_says_a_drive_by_the_name_it_has_now() {
        let (_tmp, db) = a_person_and_their_database().await;
        let read = CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::One("d2-its-id".into()), "/trips");
        let approved = serde_json::to_string(&[&read]).unwrap();
        let spelled = serde_json::to_string(&[read.display_string()]).unwrap();
        ardb::insert_app(&db, LEDGER, "Ledger", "1", "[]", "/x", "t", "", &approved, None).await.unwrap();
        ardb::insert_bundle_app(&db, "com.example.bundle", "Bundle", "1", &spelled, "/b", "t", false).await.unwrap();
        for (names, said) in [
            (vec!["Photos"], "vfs.read:Photos:/trips"),
            (vec!["Travels"], "vfs.read:Travels:/trips"),
            (vec![], "vfs.read:a drive with no name here:/trips"),
        ] {
            let own = names.iter().map(|name| NamedDrive { id: "d2-its-id".into(), name: (*name).into() });
            let drives: Vec<_> = [first_drive()].into_iter().chain(own).collect();
            let UserResponse::AppList { apps } = app_list(&db, &drives, &Default::default()).await.unwrap() else { panic!() };
            assert_eq!(apps.len(), 2);
            for app in apps {
                assert_eq!(app.capabilities, [said], "{}", app.app_id);
            }
        }
    }

    /// **A manifest that names a path twice asks for it once.**
    #[tokio::test]
    async fn a_path_asked_for_twice_is_given_once() {
        let (tmp, db) = a_person_and_their_database().await;
        let twice = format!(
            "[app]\nid = \"{LEDGER}\"\nname = \"Ledger\"\nversion = \"1\"\n\n\
             [capabilities]\n\"files.read\" = [\"/notes\", \"/notes\"]\n"
        );
        std::fs::write(the_ledger_ships(tmp.path()).join("manifest.toml"), twice).unwrap();
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert_eq!(sent.held.len(), 1, "{sent:?}");
    }

    /// **What an app holds of one drive reaches no other's files**, and what it holds of every drive
    /// reaches each.
    #[test]
    fn a_grant_to_another_drive_reaches_nothing_in_the_first() {
        let reach = |held: GrantDrive, drive: &str| {
            let reach = PersonalReach::granting(OWNER, vec![CapabilityGrant::vfs(CapabilityKind::Read, held, "/")]);
            (reach.allows(&CapabilityKind::Read, drive, "/notes"), reach.is_granted_itself(drive, "/"), reach.longest_path(drive) > MAX_FILE_PATH)
        };
        let first = kotton_schemas::FIRST_DRIVE_ID;
        assert_eq!(reach(GrantDrive::first(), first), (true, true, true));
        assert_eq!(reach(GrantDrive::first(), "d2"), (false, false, false));
        assert_eq!(reach(GrantDrive::One("d2".into()), first), (false, false, false));
        for drive in [first, "d2"] {
            assert_eq!(reach(GrantDrive::All, drive), (true, true, true));
        }
    }

    /// **An app whose stored grant names no drive does not open, and is told why**, whatever its
    /// approval says, until it is given again.
    #[tokio::test]
    async fn a_stored_grant_that_names_no_drive_opens_nothing_and_says_so() {
        let (tmp, db) = a_person_and_their_database().await;
        a_chain_for_the_person(tmp.path());
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
        let done = sqlx::query("UPDATE app_grant_envelopes SET envelope_json = replace(envelope_json, '\"drive\":{\"one\":\"first\"},', '')")
            .execute(db.as_ref())
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
        let live = Arc::new(LiveInstances::default());
        let host = a_host(tmp.path(), true);
        let opening = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, AskedBy::Terminal).await.unwrap_err();
        let message = app_message(&host, &db, tmp.path(), live, LEDGER.into(), "hi".into(), Some(OWNER.into())).await.unwrap_err();
        for why in [opening, message] {
            assert!(why.to_string().contains("does not say which drive"), "{why}");
        }
        assert!(!opened(&host));

        install_at(tmp.path(), &db, ledger("1.0.1", b"two", Some(1)), b"two", "/notes").await.expect("given again");
        let _no_runner = ask_for(LEDGER, &host, (tmp.path(), &db), &Arc::default(), vec![], OWNER, AskedBy::Terminal).await;
        assert!(opened(&host), "given again, it opens");
    }

    /// **An app does not open when its approval, or the record of what was taken back from it,
    /// cannot be read**, by an opening or by a message, and `app grants` says why too. One that
    /// ships and one that is installed are alike in it.
    #[tokio::test]
    async fn an_app_does_not_open_when_its_approval_or_its_take_back_record_cannot_be_read() {
        let old_approval = "UPDATE app_registry SET approved_json = replace(approved_json, '\"drive\":{\"one\":\"first\"},', '')";
        let old_grant = "UPDATE app_grant_envelopes SET envelope_json = replace(envelope_json, '\"drive\":{\"one\":\"first\"},', '')";
        let no_record = "ALTER TABLE revocation_list RENAME TO elsewhere";
        for (ships, unread, why) in [
            (false, old_approval, "does not say which drive"),
            (true, old_grant, "does not say which drive"),
            (false, no_record, "what you took back"),
            (true, no_record, "what you took back"),
        ] {
            let (tmp, db) = a_person_and_their_database().await;
            a_chain_for_the_person(tmp.path());
            let host = a_host(tmp.path(), true);
            if ships {
                the_ledger_ships(tmp.path());
                let _no_runner = ask_for(LEDGER, &host, (tmp.path(), &db), &Arc::default(), vec![], OWNER, AskedBy::Terminal).await;
                assert_eq!(recorded(&db).await.1.len(), 1, "its first opening gave it what it asks");
            } else {
                install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
            }
            sqlx::query(unread).execute(db.as_ref()).await.unwrap();

            let host = a_host(tmp.path(), true);
            let live = Arc::new(LiveInstances::default());
            let opening = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, AskedBy::Terminal).await.unwrap_err();
            let message = app_message(&host, &db, tmp.path(), live, LEDGER.into(), "hi".into(), Some(OWNER.into())).await.unwrap_err();
            let shown = app_grants(&db, tmp.path(), host.shipped_apps(), host.drives(OWNER).await, LEDGER.into()).await.unwrap_err();
            for said in [opening, message, shown] {
                assert!(said.to_string().contains(why), "ships: {ships}, {unread}: {said}");
            }
            assert!(!opened(&host), "ships: {ships}, {unread}");
        }
    }

    /// **An app does not open when the record of how long its permissions last cannot be read**,
    /// and is given nothing by the opening that finds it so. It opens once the record reads.
    #[tokio::test]
    async fn an_app_does_not_open_when_how_long_its_permissions_last_cannot_be_read() {
        let (tmp, db) = a_person_and_their_database().await;
        a_chain_for_the_person(tmp.path());
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", Some(1)), b"one", "/notes").await.expect("installed");
        let id = grant_db::get_envelopes_for_app(&db, LEDGER).await.unwrap().remove(0).id;
        grant_db::set_lifetime(&db, LEDGER, &id, GrantLifetime::Uses(1)).await.unwrap();
        let stored = recorded(&db).await;

        sqlx::query("ALTER TABLE grant_lifetime RENAME TO elsewhere").execute(db.as_ref()).await.unwrap();
        let host = a_host(tmp.path(), true);
        let refused = ask_for(LEDGER, &host, (tmp.path(), &db), &Arc::default(), vec![], OWNER, AskedBy::Terminal).await.unwrap_err();
        assert!(refused.to_string().contains("how long what you gave"), "{refused}");
        assert!(!opened(&host));
        let refused = app_message(&host, &db, tmp.path(), Arc::default(), LEDGER.into(), "hi".into(), Some(OWNER.into())).await.unwrap_err();
        assert!(refused.to_string().contains("how long what you gave"), "by a message: {refused}");
        assert!(!opened(&host));
        assert_eq!(recorded(&db).await, stored);

        sqlx::query("ALTER TABLE elsewhere RENAME TO grant_lifetime").execute(db.as_ref()).await.unwrap();
        assert!(grant_db::lifetime_kind(&db, &id).await.unwrap().is_some());
        let _no_runner = ask_for(LEDGER, &host, (tmp.path(), &db), &Arc::default(), vec![], OWNER, AskedBy::Terminal).await;
        assert!(opened(&host));
        assert!(grant_db::is_revoked(&db, &id).await.unwrap(), "the one opening it was good for is counted");
    }

    /// **An opening another app asks for gives nothing and records nothing**, so the first the
    /// person asks for, at the desk or at the terminal, still gives. After it an app's ask opens
    /// the app with what it holds.
    #[tokio::test]
    async fn an_opening_another_app_asks_for_gives_nothing_and_is_not_the_first() {
        let (desk, app) = (Started::new(DESK, Some(OWNER)), Started::new(EDITOR, Some(OWNER)));
        for the_person in [AskedBy::Desk(&desk), AskedBy::Terminal] {
            let (tmp, db) = a_person_and_their_database().await;
            the_ledger_ships(tmp.path());
            let live = Arc::new(LiveInstances::default());
            let (host, at) = (a_host(tmp.path(), true), (tmp.path(), &db));

            let _no_runner = ask_for(LEDGER, &host, at, &live, vec![], OWNER, AskedBy::App(&app)).await;
            assert!(opened(&host), "an app's ask was refused");
            assert_eq!(recorded(&db).await, (vec![], vec![]), "an app's ask gave something");
            assert!(!ardb::shipped_was_given(&db, LEDGER).await.unwrap(), "an app's ask counted as the first");
            let (sent, _) = sent_on_an_ask(tmp.path(), &db, LEDGER, Some(OWNER), true, AskedBy::App(&app)).await;
            assert!(sent.held.is_empty(), "{sent:?}");

            let _no_runner = ask_for(LEDGER, &host, at, &live, vec![], OWNER, the_person).await;
            let given = recorded(&db).await;
            assert_eq!(given.1.len(), 1, "the person's ask gave nothing");
            let (sent, _) = sent_on_an_ask(tmp.path(), &db, LEDGER, Some(OWNER), true, AskedBy::App(&app)).await;
            assert_eq!(sent.held.len(), 1, "it opens with what it holds");
            assert_eq!(recorded(&db).await, given);
        }
    }

    /// **A message that starts an app that ships gives it nothing**, and is not its first opening.
    #[tokio::test]
    async fn a_message_that_starts_an_app_that_ships_gives_it_nothing() {
        let (tmp, db) = a_person_and_their_database().await;
        the_ledger_ships(tmp.path());
        let (host, live) = (a_host(tmp.path(), true), Arc::new(LiveInstances::default()));
        let started = app_message(&host, &db, tmp.path(), live, LEDGER.into(), "hi".into(), Some(OWNER.into())).await;
        assert!(started.is_err(), "there is no runner to start: {started:?}");
        assert_eq!(recorded(&db).await, (vec![], vec![]), "a message gave something");
        assert!(!ardb::shipped_was_given(&db, LEDGER).await.unwrap(), "a message counted as the first opening");
    }

    /// **Two openings at once give once.** Both are at the giving together, without the lock that
    /// [`launch_app`] holds over them, and every grant that is stored is counted.
    #[tokio::test]
    async fn two_openings_at_once_give_once() {
        let (tmp, db) = a_person_and_their_database().await;
        let manifest = AppManifest::from_toml(&ledger("1.0.0", b"ships", None)).unwrap();
        let count = "CREATE TABLE stored (id TEXT); CREATE TRIGGER counted AFTER INSERT ON app_grant_envelopes \
                     BEGIN INSERT INTO stored VALUES (NEW.app_id); END";
        sqlx::raw_sql(count).execute(db.as_ref()).await.unwrap();
        let host = a_host(tmp.path(), true);
        let give = || give_at_first_opening(&host, &db, tmp.path(), OWNER, &manifest);
        let (one, other) = tokio::join!(give(), give());
        one.and(other).expect("neither opening is refused");
        let stored: Vec<String> = sqlx::query_scalar("SELECT id FROM stored").fetch_all(db.as_ref()).await.unwrap();
        assert_eq!(stored, [LEDGER], "it was not given exactly once");
    }

    /// **What was given to an app that ships before the giving was recorded counts as given**, and
    /// what an installed app holds does not.
    #[tokio::test]
    async fn a_grant_kept_for_an_app_that_is_not_installed_is_recorded_as_given() {
        let (tmp, db) = a_person_and_their_database().await;
        install_at(tmp.path(), &db, ledger("1.0.0", b"one", None), b"one", "/notes").await.expect("installed");
        let envelope = build_signed_envelope(&a_host(tmp.path(), true), tmp.path(), OWNER, EDITOR, vec![], GrantLifetime::UntilRevoked).unwrap();
        grant_db::store_envelope(db.as_ref(), EDITOR, &envelope).await.unwrap();
        let migration = include_str!("../../../kuserd/migrations_user/0015_shipped_apps_given.sql");
        sqlx::raw_sql(migration).execute(db.as_ref()).await.unwrap();
        let given = (ardb::shipped_was_given(&db, EDITOR).await.unwrap(), ardb::shipped_was_given(&db, LEDGER).await.unwrap());
        assert_eq!(given, (true, false));
    }

    /// **A first opening that cannot give what the manifest asks fails, says why, and records
    /// nothing**: where no app may ask it, where there is no key to sign with, and where the record of the giving cannot be written. The
    /// next opening is still the first.
    #[tokio::test]
    async fn a_first_opening_that_cannot_give_what_is_asked_fails_and_records_nothing() {
        let (tmp, db) = a_person_and_their_database().await;
        let manifest = the_ledger_ships(tmp.path()).join("manifest.toml");
        let live = Arc::new(LiveInstances::default());
        let app = format!("[app]\nid = \"{LEDGER}\"\nname = \"Ledger\"\nversion = \"1\"\n\n[capabilities]\n");
        let kept = kotton_schemas::CoreSchema::all().iter().find(|schema| schema.is_kept_from_apps()).unwrap().id();
        let kept = format!("{app}\"schema.read\" = [\"{kept}\"]\n");
        let good = std::fs::read_to_string(&manifest).unwrap();

        let no_key = || LaunchHost { device: None, ..a_host(tmp.path(), true) };
        let any = || a_host(tmp.path(), true);
        for (toml, host, stuck, why) in [
            (&kept, any(), false, "kept from every app"),
            (&good, no_key(), false, "your key is not here"),
            (&good, any(), true, "stuck"),
        ] {
            std::fs::write(&manifest, toml).unwrap();
            if stuck {
                let full = "CREATE TRIGGER stuck BEFORE INSERT ON shipped_apps_given BEGIN SELECT RAISE(ABORT, 'stuck'); END";
                sqlx::query(full).execute(db.as_ref()).await.unwrap();
            }
            let ask = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, AskedBy::Terminal);
            let refused = ask.await.unwrap_err().to_string();
            assert!(refused.contains(why) && !opened(&host), "{refused}");
            assert_eq!(recorded(&db).await, (vec![], vec![]), "{why}: something was recorded");
        }
        sqlx::query("DROP TRIGGER stuck").execute(db.as_ref()).await.unwrap();
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert_eq!(sent.held.len(), 1, "a refused opening counted as the first");
    }

    /// **Opening gives nothing to an app a person installed, and nothing for a person whose keys
    /// are not loaded.**
    #[tokio::test]
    async fn an_opening_gives_nothing_to_an_installed_app_or_for_a_person_who_is_out() {
        let (tmp, db) = a_person_and_their_database().await;
        let open = nothing_open(tmp.path());
        let none = open.of(OWNER);
        the_ledger_ships(tmp.path());
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), false).await;
        assert!(sent.held.is_empty() && !sent.for_a_person, "{sent:?}");
        assert_eq!(recorded(&db).await, (vec![], vec![]));

        std::fs::remove_dir_all(tmp.path().join("beside")).unwrap();
        let nothing = ApprovedCapabilities::approved_by_user(vec![]);
        let (beside, manifest) = (tmp.path().join("beside/apps"), ledger("1.0.0", b"one", None));
        app_install(&none, &db, tmp.path(), &beside, OWNER, manifest, b"one".to_vec(), None, nothing).await.expect("installed");
        let before = recorded(&db).await;
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert!(sent.held.is_empty(), "{sent:?}");
        assert_eq!(recorded(&db).await, before, "opening an installed app gave it something");
    }

    /// **An app that ships is given no more than its manifest asks**, and where the person's key
    /// is not there to sign, nothing, and what it held stands. A folder whose manifest names
    /// another app ships neither.
    #[tokio::test]
    async fn an_app_that_ships_is_given_no_more_than_it_asks_and_only_under_a_signature() {
        let (tmp, db) = a_person_and_their_database().await;
        let open = nothing_open(tmp.path());
        let none = open.of(OWNER);
        a_chain_for_the_person(tmp.path());
        let dir = the_ledger_ships(tmp.path());
        let shipped_apps = tmp.path().join("beside/apps");
        give_at(tmp.path(), &db, "/notes", a_device()).await.expect("it is given");
        let before = recorded(&db).await;

        let wider = vec![CapabilityGrant::action(CapabilityTarget::AppLaunch)];
        let refused = app_shipped_approve(&none, &db, tmp.path(), &shipped_apps, OWNER, LEDGER.into(), wider, vec![]);
        assert!(refused.await.unwrap_err().to_string().contains("never declared"));
        let unsigned = give_at(tmp.path(), &db, "/journal", None).await.unwrap_err();
        assert!(unsigned.to_string().contains("your key is not here"), "{unsigned}");
        assert_eq!(recorded(&db).await, before, "a refused approval changed what it holds");

        let other = dir.with_file_name("com.example.other");
        std::fs::rename(&dir, &other).unwrap();
        let named = app_shipped_preview(&db, &shipped_apps, vec![], "com.example.other").await.unwrap_err();
        assert!(named.to_string().contains("and not of com.example.other"), "{named}");
        for nothing in [LEDGER, "../desk", "desk"] {
            let none = app_shipped_preview(&db, &shipped_apps, vec![], nothing).await.unwrap_err();
            assert!(none.to_string().contains("no app ships with Kotton"), "{none}");
        }
    }

    /// Ask for `app_id` for `person`, as the desk, an app or a terminal does.
    async fn ask_for(
        app_id: &str,
        host: &LaunchHost,
        (tmp, db): (&Path, &Arc<SqlitePool>),
        live: &Arc<LiveInstances>,
        args: Vec<(String, String)>,
        person: &str,
        asked_by: AskedBy<'_>,
    ) -> io::Result<UserResponse> {
        launch_app(host, db, tmp, Arc::clone(live), app_id.into(), args, Some(person.into()), asked_by).await
    }

    /// Whether anything was opened, for a host no runner is on: an ask that gets as far as a
    /// window opens it and closes it again.
    fn opened(host: &LaunchHost) -> bool {
        host.surfaces.lock().unwrap().iter().any(|call| matches!(call, SurfaceCall::Opened(_)))
    }

    /// **Nothing is installed under an id that ships**, an app or a bundle, and the refusal says
    /// why. An id that was installed before one shipped under it **opens neither, whoever asks**,
    /// and is given nothing; what is said names the way out. With the installed one uninstalled
    /// the one that ships opens, and holds what it asks itself and nothing the other was given.
    #[tokio::test]
    async fn an_id_that_is_installed_and_ships_opens_neither_until_the_installed_one_goes() {
        let (tmp, db) = a_person_and_their_database().await;
        let open = nothing_open(tmp.path());
        let none = open.of(OWNER);
        a_chain_for_the_person(tmp.path());
        let manifest = ledger("1.0.0", b"installed", Some(1));
        install_at(tmp.path(), &db, manifest.clone(), b"installed", "/journal").await.expect("nothing ships yet");
        let dir = the_ledger_ships(tmp.path());
        let before = recorded(&db).await;

        let (host, live) = (a_host(tmp.path(), true), Arc::new(LiveInstances::default()));
        let (desk, app) = (Started::new(DESK, Some(OWNER)), Started::new(EDITOR, Some(OWNER)));
        let mut refusals = vec![give_at(tmp.path(), &db, "/journal", a_device()).await.unwrap_err()];
        for asked_by in [AskedBy::Terminal, AskedBy::App(&app), AskedBy::Desk(&desk)] {
            refusals.push(ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, asked_by).await.unwrap_err());
        }
        let message = app_message(&host, &db, tmp.path(), Arc::clone(&live), LEDGER.into(), "hi".into(), Some(OWNER.into()));
        refusals.push(message.await.unwrap_err());
        for why in refusals {
            let why = why.to_string();
            assert!(why.contains("neither opens") && why.contains(&format!("`kotton app rm {LEDGER}`")), "{why}");
        }
        assert!(host.surfaces.lock().unwrap().is_empty(), "something was opened or raised");
        assert_eq!(recorded(&db).await, before);

        uninstall(&db, tmp.path()).await.expect("uninstalled");
        let (sent, _) = sent_on_launch(tmp.path(), &db, LEDGER, Some(OWNER), true).await;
        assert_eq!(PathBuf::from(&sent.wasm_path), dir.join("app.wasm"));
        let held: Vec<_> = sent.held.iter().map(|g| g.display_string()).collect();
        let asks = CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes").display_string();
        assert_eq!(held, [asks], "the installed one's grants outlived it");
        let before = recorded(&db).await;

        let app = install_at(tmp.path(), &db, manifest, b"installed", "/notes").await.unwrap_err();
        let at = tmp.path().to_string_lossy().into_owned();
        let bundle = app_register_bundle(&none, &db, dir.parent().unwrap(), LEDGER.into(), "Ledger".into(), "1".into(), "[]".into(), at, true);
        for refused in [app, bundle.await.unwrap_err()] {
            assert!(refused.to_string().contains("ships with Kotton"), "{refused}");
        }
        assert_eq!(recorded(&db).await, before);
    }

    /// **The desk opens an app that ships, and no other.** An app that is installed and does not
    /// ship is refused to the desk before a window is opened, and opens for a terminal and for
    /// another app.
    #[tokio::test]
    async fn the_desk_opens_what_ships_and_an_installed_app_is_the_terminals_and_an_apps_to_open() {
        let (tmp, db) = a_person_and_their_database().await;
        a_chain_for_the_person(tmp.path());
        let installed = ledger("1.0.0", b"installed", Some(1));
        install_at(tmp.path(), &db, installed, b"installed", "/notes").await.expect("installed");
        let live = Arc::new(LiveInstances::default());
        let (desk, app) = (Started::new(DESK, Some(OWNER)), Started::new(EDITOR, Some(OWNER)));

        let host = a_host(tmp.path(), true);
        let ask = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, AskedBy::Desk(&desk));
        let refused = ask.await.unwrap_err();
        assert!(refused.to_string().contains("does not ship with Kotton") && !opened(&host), "{refused}");
        for asked_by in [AskedBy::Terminal, AskedBy::App(&app)] {
            let host = a_host(tmp.path(), true);
            let _no_runner = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, asked_by).await;
            assert!(opened(&host), "an installed app was refused");
        }

        uninstall(&db, tmp.path()).await.expect("uninstalled");
        the_ledger_ships(tmp.path());
        let _no_runner = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, AskedBy::Desk(&desk)).await;
        assert!(opened(&host), "an app that ships was refused to the desk");
    }

    /// **A launch takes an app's id, and not a path.** One with a separator or `..` in it is
    /// refused to the desk and to a terminal, where the folder it would name holds a body too.
    #[tokio::test]
    async fn a_launch_of_an_id_with_a_separator_or_dots_is_refused() {
        let (tmp, db) = a_person_and_their_database().await;
        let ships = the_ledger_ships(tmp.path());
        for placed in [tmp.path().join("beside/desk"), ships.join("inner")] {
            a_body_in(&placed, "long-lived");
        }
        let (host, live) = (a_host(tmp.path(), true), Arc::new(LiveInstances::default()));
        let desk = Started::new(DESK, Some(OWNER));
        let back = format!("../apps/{LEDGER}");
        let inner = format!("{LEDGER}/inner");
        let whole = ships.to_string_lossy().into_owned();
        for id in ["..", "../desk", "..\\desk", &back, &inner, &whole] {
            for asked_by in [AskedBy::Terminal, AskedBy::Desk(&desk)] {
                let refused = ask_for(id, &host, (tmp.path(), &db), &live, vec![], OWNER, asked_by).await.unwrap_err();
                assert!(refused.to_string().contains("app not found"), "{id}: {refused}");
            }
        }
        assert!(host.surfaces.lock().unwrap().is_empty());
    }

    /// **An app that is open for the person is raised, and nothing is started or ended.** So it is
    /// for the desk and for the terminal; an app that asks for itself is raised where it is, and
    /// not brought back from where its person put it. Asked to open a file, the running one is not
    /// given it, and the answer says so. An app that a message started, with nothing on screen, is
    /// not open.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_that_is_open_for_the_person_is_raised_and_not_started_again() {
        let (tmp, db) = a_person_and_their_database().await;
        the_ledger_ships(tmp.path());
        let at = (tmp.path(), &db);
        let host = a_host(tmp.path(), true);
        let live = Arc::new(LiveInstances::default());
        let (started, window) = kept(&live, LEDGER, Some("ana"), "cat > /dev/null").await;
        let desk = Started::new(DESK, Some("ana"));
        let desk = AskedBy::Desk(&desk);

        ask_for(LEDGER, &host, at, &live, vec![], "ana", desk).await.expect("the desk's ask is met");
        ask_for(LEDGER, &host, at, &live, vec![], "ana", AskedBy::Terminal).await.expect("the terminal's is");
        ask_for(LEDGER, &host, at, &live, vec![], "ana", AskedBy::App(&started)).await.expect("its own is");
        let picked = vec![pair("path", "/photos/trip-notes.md")];
        let unread = ask_for(LEDGER, &host, at, &live, picked, "ana", desk).await.unwrap_err();
        assert!(unread.to_string().contains("not given the file"), "{unread}");
        let (raised, restored) = (SurfaceCall::Raised(window), SurfaceCall::Restored(window));
        assert_eq!(host.surface_calls(), [restored, restored, raised, restored]);
        assert!(!started.is_over() && live.lock().await.contains_key(LEDGER), "the running instance was replaced");

        let unseen = live.start(&host, EDITOR, Some("ana"), 0).unwrap();
        unseen.hold_unshown().await.unwrap();
        assert_eq!(live.window_of(EDITOR, Some("ana")).await, None);
        started.note_gone();
        assert_eq!(live.window_of(LEDGER, Some("ana")).await, None, "its runner has ended");
    }

    /// **A window that is open for somebody else is not raised**: the owner's ask, at their desk or
    /// at their terminal, opens a window of their own.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_that_is_open_for_somebody_else_is_not_raised() {
        let (tmp, db) = a_person_and_their_database().await;
        the_ledger_ships(tmp.path());
        let desk = Started::new(DESK, Some(OWNER));
        for asked_by in [AskedBy::Desk(&desk), AskedBy::Terminal] {
            let host = a_host(tmp.path(), true);
            let live = Arc::new(LiveInstances::default());
            let (_, bos) = kept(&live, LEDGER, Some("bo"), "cat > /dev/null").await;
            let _no_runner = ask_for(LEDGER, &host, (tmp.path(), &db), &live, vec![], OWNER, asked_by).await;
            let calls = host.surface_calls();
            assert!(!calls.contains(&SurfaceCall::Raised(bos)) && !calls.contains(&SurfaceCall::Restored(bos)), "{calls:?}");
            assert!(opened(&host), "they were opened none of their own: {calls:?}");
        }
    }

    /// **What the desk asks for once its person is out is not started**, for them or for nobody:
    /// where the desk has ended, and where their keys have gone and it has not ended yet.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_asked_for_by_a_desk_whose_person_is_out_is_not_started() {
        let (tmp, db) = the_editor_installed().await;
        let live = Arc::new(LiveInstances::default());
        let ended = Started::new(DESK, Some("ana"));
        ended.end(&a_host(tmp.path(), true)).await;
        for (keys_loaded, desk) in [(true, ended), (false, Started::new(DESK, Some("ana")))] {
            let host = a_host(tmp.path(), keys_loaded);
            let refused = ask_for(EDITOR, &host, (tmp.path(), &db), &live, vec![], "ana", AskedBy::Desk(&desk)).await.unwrap_err();
            assert!(refused.to_string().contains("ended with the person"), "{refused}");
            assert_eq!(host.surface_calls(), []);
        }
    }
}

#[cfg(test)]
mod bound_from_record_tests {
    use super::{ardb, bound_from_record};
    use kotton_schemas::{ApprovedCapabilities, CapabilityGrant, CapabilityKind, CapabilityShape, GrantDrive, NamedDrive};
    use std::sync::Arc;

    fn shape(id: &str, access: &[CapabilityKind], default: &str) -> CapabilityShape {
        CapabilityShape { id: id.into(), access: access.to_vec(), default_target: default.into(), all_drives: false, label: None, desc: None }
    }

    /// What an install through binding grants, and whose each path is said to be: every shape's
    /// place is sent, as the shell sends them, one not in `record` at its default.
    fn bound(shapes: &[CapabilityShape], record: &[(&str, &str)]) -> Option<Vec<bool>> {
        let at = |shape: &CapabilityShape| {
            record.iter().find(|(id, _)| *id == shape.id).map_or(shape.default_target.clone(), |(_, path)| path.to_string())
        };
        let places = |drive: &str| shapes.iter().map(|s| (s.id.clone(), format!("{drive}:{}", at(s)))).collect::<Vec<_>>();
        let drives = [NamedDrive { id: "d1".into(), name: "Home".into() }];
        let approved = ApprovedCapabilities::from_bindings(shapes, &places("Home"), &drives, Vec::new()).expect("the bindings");
        assert_eq!(approved.bindings(), Some(&places("d1")[..]), "the record names the drive by its id");
        bound_from_record(shapes, approved.grants(), approved.bindings().unwrap())
    }

    use CapabilityKind::{Read, Write};

    /// **A bind to another shape's default is the person's, for every kind its shape
    /// carries**: `notes` (read and write) bound to `/private`, which `private` (read)
    /// suggests, holds both its grants at a path the person bound, and `private` holds its
    /// own at the app's.
    #[test]
    fn a_cross_shape_bind_is_the_persons_for_each_kind() {
        let shapes = [shape("notes", &[Read, Write], "/notes"), shape("private", &[Read], "/private")];
        assert_eq!(bound(&shapes, &[("notes", "/private")]), Some(vec![true, true, false]));
        // The shell sends every shape's target: an unbound one at its default.
        assert_eq!(
            bound(&shapes, &[("notes", "/private"), ("private", "/private")]),
            Some(vec![true, true, false])
        );
    }

    /// **Two shapes of one kind are told apart**: each answers for its own grant.
    #[test]
    fn two_shapes_of_one_kind_are_each_their_own() {
        let shapes = [shape("a", &[Read], "/a"), shape("b", &[Read], "/b")];
        assert_eq!(bound(&shapes, &[("b", "/elsewhere")]), Some(vec![false, true]));
        assert_eq!(bound(&shapes, &[("a", "/b")]), Some(vec![true, false]));
    }

    /// **A bind to another shape's default whose access differs** is the person's.
    #[test]
    fn a_bind_to_a_default_of_other_access_is_the_persons() {
        let shapes = [shape("drafts", &[Write], "/drafts"), shape("library", &[Read], "/library")];
        assert_eq!(bound(&shapes, &[("drafts", "/library")]), Some(vec![true, false]));
    }

    /// **A bind equal to its own default, normalised, leaves the app's path.**
    #[test]
    fn a_bind_to_the_default_is_the_apps() {
        let shapes = [shape("home", &[Read, Write], "/notes")];
        assert_eq!(bound(&shapes, &[("home", "/notes")]), Some(vec![false, false]));
        assert_eq!(bound(&shapes, &[("home", "/notes/")]), Some(vec![false, false]));
        assert_eq!(bound(&shapes, &[]), Some(vec![false, false]));
    }

    /// **A grant no slot answers to leaves whose its path is unsaid**, and a grant with no
    /// path is never the person's.
    #[test]
    fn a_grant_that_answers_to_no_shape_is_said_by_no_one() {
        let shapes = [shape("home", &[Read], "/notes")];
        let stray = [CapabilityGrant::vfs(Read, GrantDrive::first(), "/elsewhere")];
        assert_eq!(bound_from_record(&shapes, &stray, &[]), None);
        let plain = [CapabilityGrant::action(kotton_schemas::CapabilityTarget::Network)];
        assert_eq!(bound_from_record(&shapes, &plain, &[]), Some(vec![false]));
        assert!(ApprovedCapabilities::approved_by_user(stray.to_vec()).bindings().is_none());
    }

    /// **A row with no record reads as none**, and a record reads back as given.
    #[tokio::test]
    async fn a_row_with_no_record_has_none() {
        let pool = Arc::new(sqlx::SqlitePool::connect(":memory:").await.expect("in-memory db"));
        sqlx::query(
            "CREATE TABLE app_registry (app_id TEXT PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL, \
             capabilities TEXT NOT NULL, wasm_path TEXT NOT NULL, installed_at TEXT NOT NULL, \
             wasm_hash TEXT NOT NULL, approved_json TEXT, bindings_json TEXT)",
        )
        .execute(pool.as_ref())
        .await
        .expect("create app_registry");
        ardb::insert_app(&pool, "com.example.old", "Old", "1", "[]", "/x", "t", "", "[]", None).await.unwrap();
        assert_eq!(ardb::get_bindings(&pool, "com.example.old").await.unwrap(), None);
        assert_eq!(ardb::get_bindings(&pool, "com.example.absent").await.unwrap(), None);
        let record = r#"[["home","/journal"]]"#;
        ardb::insert_app(&pool, "com.example.new", "New", "1", "[]", "/x", "t", "", "[]", Some(record)).await.unwrap();
        assert_eq!(
            ardb::get_bindings(&pool, "com.example.new").await.unwrap(),
            Some(vec![("home".to_owned(), "/journal".to_owned())])
        );
        // A record that does not parse says no more than none, and is not an error.
        ardb::insert_app(&pool, "com.example.torn", "Torn", "1", "[]", "/x", "t", "", "[]", Some("[[\"home\""))
            .await
            .unwrap();
        assert_eq!(ardb::get_bindings(&pool, "com.example.torn").await.unwrap(), None);
    }
}

#[cfg(test)]
mod unconfinable_runner_tests {
    use super::{on_unsupported, runner_profile, RunnerInput, RunnerOp};
    use kotton_proc::SandboxError;

    fn refusal(os: &'static str) -> SandboxError {
        SandboxError::Unsupported {
            purpose: "kotton-runner".into(),
            os,
        }
    }

    /// A Linux build with no filter for its architecture is refused, as the
    /// escalation's default says of every Linux spawn the kernel cannot
    /// confine. Before, this arm spawned on every platform and its comment
    /// said no Linux build could reach it, which was false off x86-64 and
    /// aarch64.
    #[test]
    fn a_linux_runner_that_cannot_be_confined_is_refused() {
        let err = on_unsupported("linux", &refusal("linux")).expect_err("refused on Linux");
        assert!(err.to_string().contains("cannot be confined on linux"), "{err}");
    }

    /// Windows is refused too: a runner there starts inside the operating
    /// system's sandbox or not at all.
    #[test]
    fn a_windows_runner_that_cannot_be_confined_is_refused() {
        let err = on_unsupported("windows", &refusal("windows")).expect_err("refused on Windows");
        assert!(err.to_string().contains("cannot be confined on windows"), "{err}");
    }

    /// The runner's own image is granted where the kernel checks it as the
    /// runner starts, and on Windows, where the daemon opens it, not at all: a
    /// grant there writes on a file an ordinary person's daemon may not change.
    #[tokio::test]
    async fn the_runners_image_is_granted_everywhere_but_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let input = RunnerInput {
            manifest_toml: String::new(),
            wasm_path: dir.path().join("app.wasm").to_string_lossy().into_owned(),
            given: Default::default(),
            for_a_person: false,
            occupant: false,
            roots: None,
            op: RunnerOp::Terminate,
        };
        let runner = dir.path().join("kotton-runner");
        let profile = runner_profile(&runner, &input).await.unwrap();
        let on_the_image: Vec<_> =
            profile.grants().iter().filter(|g| g.path == runner).map(|g| g.reach).collect();
        let expected = if cfg!(windows) { vec![] } else { vec![kotton_proc::Reach::Execute] };
        assert_eq!(on_the_image, expected);
        let the_rest: Vec<_> = profile.grants().iter().filter(|g| g.path != runner).map(|g| (g.path.clone(), g.reach)).collect();
        assert_eq!(the_rest, [(dir.path().join("app.wasm"), kotton_proc::Reach::Read)], "an app's profile names its body alone");
    }

    /// On macOS, which has no provider, the concession stands: wasmtime is the
    /// only layer, and the launch goes ahead.
    #[test]
    fn a_macos_runner_still_launches_with_one_layer() {
        assert!(on_unsupported("macos", &refusal("macos")).is_ok());
    }
}

#[cfg(test)]
mod files_call_tests {
    //! The daemon's half of `files`
    //! (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`):
    //! a frame is answered from the person's tree only for a path the
    //! instance's own grant covers, and the grant is the daemon's record of it.

    use super::{
        runner_frame, service_files_call, PersonalReach, PersonalTree, MAX_FILE_LISTING, MAX_FILE_PATH, MAX_FILE_READ,
    };
    use kotton_schemas::{CapabilityGrant, CapabilityKind, GrantDrive};
    use crate::daemon::apps::FilesOf;
    use crate::daemon::grant_check::{self, Grants};
    use kotton_wire::runner::{
        RunnerDeletedEntry, RunnerDirEntry, RunnerFileVerb, RunnerHostReply, RunnerDriveFacts, RunnerMessage, RunnerOp, RunnerPathKind,
        RunnerPutBackAsk,
    };
    use kotton_wire::GrantEnvelope;
    use std::sync::{Arc, Mutex};

    const APP: &str = "sh.kotton.editor";

    /// A tree that records what it was asked. Every file in it is `file`, and every folder
    /// holds `folder`, which is in order.
    struct Spy {
        asked: Mutex<Vec<String>>,
        file: Vec<u8>,
        folder: Vec<RunnerDirEntry>,
        deleted: Vec<RunnerDeletedEntry>,
    }

    impl Default for Spy {
        fn default() -> Self {
            Self { asked: Mutex::default(), file: b"sealed bytes".to_vec(), folder: vec![], deleted: vec![] }
        }
    }

    #[async_trait::async_trait]
    impl PersonalTree for Spy {
        async fn read(&self, path: &str, offset: u64, length: u32) -> Result<Vec<u8>, String> {
            self.asked.lock().unwrap().push(format!("read {path}"));
            Ok(self.file.iter().skip(offset as usize).take(length as usize).copied().collect())
        }
        async fn write(&self, path: &str, _: &[u8]) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("write {path}"));
            Ok(())
        }
        async fn delete(&self, path: &str) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("delete {path}"));
            Ok(())
        }
        async fn create_dir(&self, path: &str) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("create-dir {path}"));
            Ok(())
        }
        async fn list(&self, path: &str, after: Option<&str>, limit: usize) -> Result<Vec<RunnerDirEntry>, String> {
            self.asked.lock().unwrap().push(format!("list {path}"));
            let children = self.folder.iter().filter(|c| after.is_none_or(|after| c.name.as_str() > after));
            Ok(children.take(limit).cloned().collect())
        }
        async fn kind(&self, path: &str) -> Result<Option<RunnerPathKind>, String> {
            self.asked.lock().unwrap().push(format!("kind {path}"));
            Ok(Some(RunnerPathKind::Dir))
        }
        async fn replace(&self, path: &str, _: &[u8]) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("replace {path}"));
            Ok(())
        }
        async fn delete_dir(&self, path: &str) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("delete-dir {path}"));
            Ok(())
        }
        async fn rename(&self, path: &str, name: &str, longest: usize) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("rename {path} {name} {longest}"));
            Ok(())
        }
        async fn deleted(&self) -> Result<Vec<RunnerDeletedEntry>, String> {
            self.asked.lock().unwrap().push("deleted".to_string());
            Ok(self.deleted.clone())
        }
        async fn put_back(&self, asks: &[RunnerPutBackAsk]) -> Result<Vec<String>, String> {
            let each = |ask: &RunnerPutBackAsk| format!(" {}>{}", ask.id, ask.other_name.as_deref().unwrap_or(""));
            self.asked.lock().unwrap().push(format!("put-back{}", asks.iter().map(each).collect::<String>()));
            Ok(asks.iter().skip(1).map(|ask| ask.id.clone()).collect())
        }
        async fn delete_now(&self, ids: &[String]) -> Result<(), String> {
            self.asked.lock().unwrap().push(format!("delete-now {}", ids.join(" ")));
            Ok(())
        }
    }

    /// What an app granted `grants` reaches.
    fn granted(grants: Vec<CapabilityGrant>) -> PersonalReach {
        PersonalReach::granting("owner", grants)
    }

    /// The person's drives: the first, and [`OWN`].
    struct Drives(Arc<Spy>, Arc<Spy>);

    /// The id of the drive beside the first.
    const OWN: &str = "own-drive";

    #[async_trait::async_trait]
    impl FilesOf for Drives {
        fn tree(&self, _: &str, drive: &str) -> Option<Arc<dyn PersonalTree>> {
            match drive {
                kotton_schemas::FIRST_DRIVE_ID => Some(Arc::clone(&self.0) as _),
                OWN => Some(Arc::clone(&self.1) as _),
                _ => None,
            }
        }
        async fn facts(&self, _: &str, drive: &str) -> Option<RunnerDriveFacts> {
            let name = if drive == OWN { "Desk" } else { "personal" };
            Some(RunnerDriveFacts { name: name.into(), kept_by: kotton_wire::runner::RunnerKeeperKind::ThisDevice, keeper: None, copies: 1, kept_back: kotton_wire::ipc::KeptBack { not_at_host: 1, not_shown: 2 } })
        }
        fn done_outside(&self, _: &str, _: &str) -> bool {
            false
        }
        fn holds_outside(&self, _: &str, _: &str) -> bool {
            false
        }
    }

    /// Ask `verb` of the first drive, whose tree is `spy`.
    async fn ask(
        verb: RunnerFileVerb,
        reach: Option<&PersonalReach>,
        spy: &Arc<Spy>,
    ) -> std::io::Result<RunnerHostReply> {
        service_files_call(verb, 0, reach, &Drives(Arc::clone(spy), Arc::default())).await
    }

    /// What an app granted reading and writing on `path` reaches.
    fn both(path: &str) -> PersonalReach {
        let grants = [CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, GrantDrive::first(), path));
        granted(grants.into())
    }

    /// `answer` is a refusal that names `cap`.
    fn names_the_cap(answer: RunnerHostReply, cap: usize) {
        assert!(
            matches!(&answer, RunnerHostReply::FileFailed { message }
                if message.starts_with("over the limit: ") && message.contains(&cap.to_string())),
            "it was not refused for {cap}: {answer:?}"
        );
    }

    /// **The daemon holds each cap on a files call itself**, whatever the runner's frame asks
    /// for: past the cap the tree is not asked, and at it the tree is.
    #[tokio::test]
    async fn a_files_call_over_a_cap_is_refused_by_name_and_the_tree_not_asked() {
        let reach = both("/documents");
        let spy = Arc::new(Spy::default());
        let read = |length: usize| RunnerFileVerb::Read { path: "/documents/a".into(), offset: 0, length: length as u32 };
        let list = |limit: usize, after: usize| RunnerFileVerb::List {
            path: "/documents".into(),
            after: Some("a".repeat(after)),
            limit: limit as u32,
        };
        names_the_cap(ask(read(MAX_FILE_READ + 1), Some(&reach), &spy).await.unwrap(), MAX_FILE_READ);
        for limit in [0, MAX_FILE_LISTING + 1] {
            names_the_cap(ask(list(limit, 1), Some(&reach), &spy).await.unwrap(), MAX_FILE_LISTING);
        }
        names_the_cap(ask(list(1, MAX_FILE_PATH + 1), Some(&reach), &spy).await.unwrap(), MAX_FILE_PATH);
        assert!(spy.asked.lock().unwrap().is_empty());
        for verb in [read(MAX_FILE_READ), list(MAX_FILE_LISTING, MAX_FILE_PATH)] {
            let answer = ask(verb, Some(&reach), &spy).await.unwrap();
            assert!(!matches!(answer, RunnerHostReply::FileFailed { .. }), "{answer:?}");
        }
        assert_eq!(spy.asked.lock().unwrap().len(), 2);
    }

    /// **A path is bounded beneath the folder it was granted**, for every verb and whatever
    /// folder that is, so the refusal says nothing of how long the folder's own path is.
    #[tokio::test]
    async fn a_path_is_as_long_as_its_cap_beneath_any_grant() {
        for (granted, beneath) in [("/", "/"), ("/documents", "/documents/"), ("/clinic/2f9c/", "/clinic/2f9c/")] {
            let reach = both(granted);
            let spy = Arc::new(Spy::default());
            let verbs = |bytes: usize| {
                let path = format!("{beneath}{}", "a".repeat(bytes));
                [
                    RunnerFileVerb::Read { path: path.clone(), offset: 0, length: 1 },
                    RunnerFileVerb::Write { path: path.clone(), data: vec![] },
                    RunnerFileVerb::Replace { path: path.clone(), data: vec![] },
                    RunnerFileVerb::Delete { path: path.clone() },
                    RunnerFileVerb::DeleteDir { path: path.clone() },
                    RunnerFileVerb::CreateDir { path: path.clone() },
                    RunnerFileVerb::Rename { path: path.clone(), name: "b".into() },
                    RunnerFileVerb::List { path: path.clone(), after: None, limit: 1 },
                    RunnerFileVerb::Kind { path },
                ]
            };
            for verb in verbs(MAX_FILE_PATH + 1) {
                names_the_cap(ask(verb, Some(&reach), &spy).await.unwrap(), MAX_FILE_PATH);
            }
            assert!(spy.asked.lock().unwrap().is_empty());
            for verb in verbs(MAX_FILE_PATH) {
                let answer = ask(verb, Some(&reach), &spy).await.unwrap();
                assert!(!matches!(answer, RunnerHostReply::FileFailed { .. }), "{granted}: {answer:?}");
            }
        }
    }

    /// **A file larger than one read is read whole in ranges**, and nothing is read at its end
    /// or past it. The largest answer is a frame the runner reads.
    #[tokio::test]
    async fn a_file_larger_than_a_read_is_read_whole_in_ranges() {
        let reach = both("/");
        let file: Vec<u8> = (0..MAX_FILE_READ * 2 + 5).map(|i| (i % 251) as u8).collect();
        let size = file.len() as u64;
        let spy = Arc::new(Spy { file: file.clone(), ..Spy::default() });
        let read = |offset| ask(
            RunnerFileVerb::Read { path: "/film".into(), offset, length: MAX_FILE_READ as u32 },
            Some(&reach),
            &spy,
        );
        let mut whole = Vec::new();
        let mut lengths = Vec::new();
        while lengths.last().is_none_or(|last| *last == MAX_FILE_READ) {
            let reply = read(whole.len() as u64).await.unwrap();
            assert!(runner_frame(&RunnerMessage { op: RunnerOp::HostReply { reply: reply.clone() } }).unwrap().is_some());
            let RunnerHostReply::FileContent { data } = reply else { panic!("it was not read") };
            lengths.push(data.len());
            whole.extend(data);
        }
        assert_eq!(lengths, [MAX_FILE_READ, MAX_FILE_READ, 5]);
        assert!(whole == file, "the ranges are not the file");
        for offset in [size, size + 1, u64::MAX] {
            assert_eq!(read(offset).await.unwrap(), RunnerHostReply::FileContent { data: vec![] });
        }
    }

    /// Every page of the folder `reach` may read, asked for `limit` at a time.
    async fn pages(reach: &PersonalReach, spy: &Arc<Spy>, limit: usize) -> Vec<Vec<RunnerDirEntry>> {
        let mut pages: Vec<Vec<RunnerDirEntry>> = Vec::new();
        loop {
            let after = pages.last().and_then(|p| p.last()).map(|c| c.name.clone());
            let list = RunnerFileVerb::List { path: "/".into(), after, limit: limit as u32 };
            let reply = ask(list, Some(reach), spy).await.unwrap();
            let line = runner_frame(&RunnerMessage { op: RunnerOp::HostReply { reply: reply.clone() } }).unwrap();
            assert!(line.unwrap().len() <= MAX_FILE_READ, "a page is over its cap on the wire");
            let RunnerHostReply::FileEntries { entries, more } = reply else { panic!("not a listing: {reply:?}") };
            assert!(!more || !entries.is_empty(), "a page of nothing that is not the last");
            pages.push(entries);
            if !more {
                return pages;
            }
        }
    }

    fn child(name: String) -> RunnerDirEntry {
        RunnerDirEntry { name, is_dir: false, size: 1, modified: None }
    }

    /// **A folder of more than one page lists whole, in order, each entry once.** A page holds
    /// what was asked for, and `more` is said of every page but the last.
    #[tokio::test]
    async fn a_folder_larger_than_a_page_is_listed_whole_in_pages() {
        let reach = both("/");
        for (count, lengths) in [
            (MAX_FILE_LISTING, vec![MAX_FILE_LISTING]),
            (MAX_FILE_LISTING * 2 + 1, vec![MAX_FILE_LISTING, MAX_FILE_LISTING, 1]),
        ] {
            let folder: Vec<_> = (0..count).map(|n| child(format!("{n:05}"))).collect();
            let spy = Arc::new(Spy { folder: folder.clone(), ..Spy::default() });
            let pages = pages(&reach, &spy, MAX_FILE_LISTING).await;
            assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), lengths);
            assert!(pages.concat() == folder, "the pages are not the folder");
        }
    }

    /// **A page stops before its frame would be over its cap**, and says that more come. The
    /// names are of characters JSON writes in six bytes. A name that no page can carry is
    /// said to be one.
    #[tokio::test]
    async fn a_page_stops_before_its_frame_is_over_the_cap() {
        let reach = both("/");
        let folder: Vec<_> = (0..MAX_FILE_LISTING).map(|n| child(format!("{n:05}{}", "\u{1}".repeat(4000)))).collect();
        let each = serde_json::to_vec(&folder[0]).unwrap().len() + 1;
        let spy = Arc::new(Spy { folder: folder.clone(), ..Spy::default() });
        let pages = pages(&reach, &spy, MAX_FILE_LISTING).await;
        assert_eq!(pages[0].len(), MAX_FILE_READ / each, "a page is as many as fit");
        assert!(pages.concat() == folder, "the pages are not the folder");

        let spy = Arc::new(Spy { folder: vec![child("a".repeat(MAX_FILE_READ))], ..Spy::default() });
        let list = RunnerFileVerb::List { path: "/".into(), after: None, limit: 1 };
        names_the_cap(ask(list, Some(&reach), &spy).await.unwrap(), MAX_FILE_READ);
    }

    /// **Inside the grant, the tree is asked at the normalised path; outside
    /// it, the tree is never asked.** An editor approved `/documents` writes
    /// and reads there, and a path that climbs out — which no handle the
    /// sandbox mints can produce, so only an escaped runner could send it — is
    /// answered `permission denied` without the store hearing of it.
    #[tokio::test]
    async fn a_files_call_reaches_the_tree_only_inside_the_instances_grant() {
        let reach = granted(vec![
                    CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/documents"),
                    CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/documents"),
                ]);
        let spy = Arc::new(Spy::default());

        let wrote = ask(
            RunnerFileVerb::Write {
                path: "/documents/./a.md".into(),
                data: b"x".to_vec(),
            },
            Some(&reach),
            &spy,
        )
        .await
        .unwrap();
        assert_eq!(wrote, RunnerHostReply::FileDone);
        let read = ask(RunnerFileVerb::Read { path: "/documents/a.md".into(), offset: 0, length: 99 }, Some(&reach), &spy)
            .await
            .unwrap();
        assert_eq!(read, RunnerHostReply::FileContent { data: b"sealed bytes".to_vec() });

        for outside in [
            "/documents/../photos/a.jpg",
            "/documents/..\\photos\\a.jpg",
            "/documents/sub\\..\\..\\photos\\a.jpg",
            "/photos",
            "/documents-private/x",
            "/",
        ] {
            let answer = ask(RunnerFileVerb::Read { path: outside.into(), offset: 0, length: 99 }, Some(&reach), &spy)
                .await
                .unwrap();
            assert!(
                matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")),
                "{outside} was not refused: {answer:?}"
            );
        }
        assert_eq!(
            spy.asked.lock().unwrap().clone(),
            vec!["write /documents/a.md".to_string(), "read /documents/a.md".to_string()],
            "the tree was asked for something the grant does not cover"
        );
    }

    /// **A folder is made, and deleted, only inside the grant, at the path the store will
    /// resolve** (`TASK-the-files-world-cannot-make-a-folder`). The daemon's
    /// check is the same one `write` passes — write authority over the
    /// canonical path — so a `create-dir` reaches nothing a `write` cannot:
    /// every climbing spelling is refused before the tree hears of it, and one
    /// that stays inside is handed on canonicalised.
    #[tokio::test]
    async fn a_folder_is_made_only_inside_the_instances_grant() {
        let reach = granted(vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/documents")]);
        let spy = Arc::new(Spy::default());
        let made = ask(
            RunnerFileVerb::CreateDir { path: "/documents/./trip/../trip".into() },
            Some(&reach),
            &spy,
        )
        .await
        .unwrap();
        assert_eq!(made, RunnerHostReply::FileDone);
        let deleted = ask(RunnerFileVerb::DeleteDir { path: "/documents/trip/../trip".into() }, Some(&reach), &spy);
        assert_eq!(deleted.await.unwrap(), RunnerHostReply::FileDone);
        for outside in [
            "/documents/../photos/trip",
            "/documents/..\\photos",
            "/photos/trip",
            "/documents-private/trip",
            "/",
        ] {
            for verb in [
                RunnerFileVerb::CreateDir { path: outside.into() },
                RunnerFileVerb::DeleteDir { path: outside.into() },
                RunnerFileVerb::Replace { path: outside.into(), data: vec![] },
            ] {
                let answer = ask(verb, Some(&reach), &spy).await.unwrap();
                assert!(
                    matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")),
                    "{outside} was not refused: {answer:?}"
                );
            }
        }
        assert_eq!(
            spy.asked.lock().unwrap().clone(),
            vec!["create-dir /documents/trip".to_string(), "delete-dir /documents/trip".to_string()],
            "the tree was asked for a folder the grant does not cover"
        );
    }

    /// **The folder a grant is on is not deleted by the app that holds it**, however the grant or
    /// the call spells it, and a folder in it is.
    #[tokio::test]
    async fn a_granted_folder_is_not_itself_deleted() {
        for (granted, itself, inside) in [
            ("/documents", &["/documents", "/documents/", "/documents/trip/..", "documents"][..], "/documents/trip"),
            ("/documents/", &["/documents"], "/documents/trip"),
            ("/", &["/", "", "/trip/.."], "/trip"),
        ] {
            let spy = Arc::new(Spy::default());
            for path in itself {
                let verb = RunnerFileVerb::DeleteDir { path: path.to_string() };
                let answer = ask(verb, Some(&both(granted)), &spy).await.unwrap();
                assert!(
                    matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")),
                    "{granted} {path:?}: {answer:?}"
                );
            }
            assert!(spy.asked.lock().unwrap().is_empty(), "{granted}: the tree was asked");
            let answer = ask(RunnerFileVerb::DeleteDir { path: inside.into() }, Some(&both(granted)), &spy).await.unwrap();
            assert_eq!(answer, RunnerHostReply::FileDone, "{granted}");
        }
    }

    /// **A rename is held to the grant**, to write, on the path the store will resolve, and to one
    /// name in the folder the thing is in. No name takes it out of that folder.
    #[tokio::test]
    async fn a_rename_is_held_to_the_grant() {
        let reach = granted(vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/documents")]);
        let reads = granted(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/documents")]);
        let spy = Arc::new(Spy::default());
        let rename = |path: &str, name: &str| RunnerFileVerb::Rename { path: path.into(), name: name.into() };
        let trip = "/documents/./day/../trip";
        assert_eq!(ask(rename(trip, "tour"), Some(&reach), &spy).await.unwrap(), RunnerHostReply::FileDone);
        let longest = "a".repeat(MAX_FILE_PATH);
        assert_eq!(ask(rename(trip, &longest), Some(&reach), &spy).await.unwrap(), RunnerHostReply::FileDone);
        let asked = ["tour", &longest].map(|name| format!("rename /documents/trip {name} {}", "/documents/".len() + MAX_FILE_PATH));
        assert_eq!(std::mem::take(&mut *spy.asked.lock().unwrap()), asked);

        let over = "a".repeat(MAX_FILE_PATH + 1);
        let not_one = ["", ".", "..", "/", "a/b", "../photos", "a\\b", "..\\photos", "a/", &over].map(|name| (&reach, trip, name));
        let outside = ["/documents/../photos/a", "/documents/..\\photos", "/photos/a", "/documents-private/a", "/"];
        let refusals = not_one.into_iter().chain(outside.map(|path| (&reach, path, "tour"))).chain([(&reads, trip, "tour")]);
        for (reach, path, name) in refusals {
            let answer = ask(rename(path, name), Some(reach), &spy).await.unwrap();
            assert!(
                matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied: ")),
                "{path} {name:.9}: {answer:?}"
            );
        }
        assert!(spy.asked.lock().unwrap().is_empty(), "the tree was asked");
    }

    /// **What a grant is on is not renamed by the app that holds it**, a file or a folder, however the
    /// grant or the call spells it. What is in it is.
    #[tokio::test]
    async fn what_was_granted_itself_is_not_renamed() {
        for (granted, itself, inside) in [
            ("/documents", &["/documents", "/documents/", "/documents/trip/..", "documents"][..], "/documents/trip"),
            ("/documents/", &["/documents"], "/documents/trip"),
            ("/", &["/", "", "/trip/.."], "/trip"),
            ("/documents/one.md", &["/documents/one.md"], "/documents/one.md/a"),
        ] {
            let spy = Arc::new(Spy::default());
            for path in itself {
                let verb = RunnerFileVerb::Rename { path: path.to_string(), name: "other".into() };
                let answer = ask(verb, Some(&both(granted)), &spy).await.unwrap();
                assert!(
                    matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied: ")),
                    "{granted} {path:?}: {answer:?}"
                );
            }
            assert!(spy.asked.lock().unwrap().is_empty(), "{granted}: the tree was asked");
            let verb = RunnerFileVerb::Rename { path: inside.into(), name: "other".into() };
            assert_eq!(ask(verb, Some(&both(granted)), &spy).await.unwrap(), RunnerHostReply::FileDone, "{granted}");
        }
    }

    /// A file that is not open outside is closed by nobody, and one the grant does not cover is refused
    /// first, in other words.
    #[tokio::test]
    async fn a_file_that_is_not_open_outside_is_not_closed() {
        let spy = Arc::new(Spy::default());
        for (path, why) in [("/documents/a.pdf", "not open outside"), ("/documents/../photos/a.pdf", "permission denied: ")] {
            let answer = ask(RunnerFileVerb::CloseOutside { path: path.into() }, Some(&both("/documents")), &spy).await.unwrap();
            assert!(matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with(why)), "{answer:?}");
        }
        assert!(spy.asked.lock().unwrap().is_empty(), "the tree was asked");
    }

    /// **Read and write are separate.** A read-only grant lists and reads, and
    /// a write or delete through it is refused before the tree hears of it.
    #[tokio::test]
    async fn a_read_grant_does_not_write() {
        let reach = granted(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/")]);
        let spy = Arc::new(Spy::default());
        let listed = ask(RunnerFileVerb::List { path: "/".into(), after: None, limit: 9 }, Some(&reach), &spy).await.unwrap();
        assert_eq!(listed, RunnerHostReply::FileEntries { entries: vec![], more: false });
        for verb in [
            RunnerFileVerb::Write { path: "/mine.md".into(), data: b"x".to_vec() },
            RunnerFileVerb::Replace { path: "/mine.md".into(), data: b"x".to_vec() },
            RunnerFileVerb::DeleteDir { path: "/trip".into() },
            RunnerFileVerb::Delete { path: "/mine.md".into() },
            RunnerFileVerb::CreateDir { path: "/trip".into() },
            RunnerFileVerb::Rename { path: "/trip".into(), name: "tour".into() },
            RunnerFileVerb::CloseOutside { path: "/mine.pdf".into() },
        ] {
            let answer = ask(verb, Some(&reach), &spy).await.unwrap();
            assert!(
                matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")),
                "{answer:?}"
            );
        }
        assert_eq!(spy.asked.lock().unwrap().clone(), vec!["list /".to_string()]);
    }

    fn deleted(id: &str, name: String) -> RunnerDeletedEntry {
        RunnerDeletedEntry { id: id.to_string(), name, size: 1, deleted: 7, expires: 9 }
    }

    fn back(id: &str, other_name: Option<&str>) -> RunnerPutBackAsk {
        RunnerPutBackAsk { id: id.to_string(), other_name: other_name.map(str::to_string) }
    }

    /// The three verbs that name no path.
    fn of_what_was_deleted() -> [RunnerFileVerb; 4] {
        [
            RunnerFileVerb::ListDeleted { after: None, limit: 9 },
            RunnerFileVerb::ListDeleted { after: Some("del-1".into()), limit: 9 },
            RunnerFileVerb::PutBack { asks: vec![back("del-1", None), back("del-2", Some("b.md"))] },
            RunnerFileVerb::DeleteNow { ids: vec!["del-1".into(), "del-2".into()] },
        ]
    }

    /// **What was deleted is listed for a grant to read the whole tree, and changed for one to
    /// read and to write it, and for no other.** Any other is refused in the same words whether or not anything was deleted,
    /// and the tree is not asked.
    #[tokio::test]
    async fn what_was_deleted_is_answered_for_a_grant_on_the_whole_tree_alone() {
        let on = |kind, path| CapabilityGrant::vfs(kind, GrantDrive::first(), path);
        let kept = || Arc::new(Spy { deleted: vec![deleted("del-1", "notes/a.md".into())], ..Spy::default() });
        for grants in [
            vec![],
            vec![on(CapabilityKind::Read, "/")],
            vec![on(CapabilityKind::Write, "/")],
            vec![on(CapabilityKind::Read, "/"), on(CapabilityKind::Write, "/notes")],
            vec![on(CapabilityKind::Read, "/notes"), on(CapabilityKind::Write, "/")],
            vec![on(CapabilityKind::Read, "/notes"), on(CapabilityKind::Write, "/notes")],
        ] {
            let reach = granted(grants.clone());
            for verb in of_what_was_deleted() {
                let lists = matches!(verb, RunnerFileVerb::ListDeleted { .. });
                if lists && reach.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, "/") {
                    let answer = ask(verb, Some(&reach), &kept()).await.unwrap();
                    assert!(matches!(answer, RunnerHostReply::FileDeleted { .. }), "{grants:?}: {answer:?}");
                    continue;
                }
                let (some, none) = (kept(), Arc::new(Spy::default()));
                let answer = ask(verb.clone(), Some(&reach), &some).await.unwrap();
                assert!(
                    matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")),
                    "{grants:?} {verb:?}: {answer:?}"
                );
                assert_eq!(answer, ask(verb, Some(&reach), &none).await.unwrap());
                assert!(some.asked.lock().unwrap().is_empty() && none.asked.lock().unwrap().is_empty());
            }
        }
        let spy = kept();
        for verb in of_what_was_deleted() {
            let puts_back = matches!(verb, RunnerFileVerb::PutBack { .. });
            let answer = ask(verb, Some(&both("/")), &spy).await.unwrap();
            assert!(!matches!(answer, RunnerHostReply::FileFailed { .. }), "{answer:?}");
            if puts_back {
                assert_eq!(answer, RunnerHostReply::FilesLeft { ids: vec!["del-2".into()] });
            }
        }
        assert_eq!(
            *spy.asked.lock().unwrap(),
            [
                "deleted",
                "deleted",
                "put-back del-1> del-2>b.md",
                "delete-now del-1 del-2"
            ]
        );
    }

    /// **The other name a file is put back under stays in its folder**: a call with one that is
    /// not one name, or is over the cap on a path, does not reach the tree. Nor does a call that
    /// names more files than its cap.
    #[tokio::test]
    async fn a_file_is_put_back_under_one_name_only() {
        let reach = both("/");
        let spy = Arc::new(Spy::default());
        let named = |name: &str| RunnerFileVerb::PutBack { asks: vec![back("del-1", None), back("del-2", Some(name))] };
        let most = |over: usize| vec!["del-1".to_string(); MAX_FILE_LISTING + over];
        for verb in [
            RunnerFileVerb::PutBack { asks: most(1).iter().map(|id| back(id, None)).collect() },
            RunnerFileVerb::DeleteNow { ids: most(1) },
        ] {
            names_the_cap(ask(verb, Some(&reach), &spy).await.unwrap(), MAX_FILE_LISTING);
        }
        for name in ["", ".", "..", "/a", "a/b", "../a", "..\\a", "a\\b", "a/"] {
            let answer = ask(named(name), Some(&reach), &spy).await.unwrap();
            assert!(matches!(answer, RunnerHostReply::FileFailed { .. }), "{name}: {answer:?}");
        }
        names_the_cap(ask(named(&"a".repeat(MAX_FILE_PATH + 1)), Some(&reach), &spy).await.unwrap(), MAX_FILE_PATH);
        assert!(spy.asked.lock().unwrap().is_empty());
        let verb = RunnerFileVerb::PutBack { asks: most(0).iter().map(|id| back(id, None)).collect() };
        assert!(matches!(ask(verb, Some(&reach), &spy).await.unwrap(), RunnerHostReply::FilesLeft { .. }));
        let verb = RunnerFileVerb::DeleteNow { ids: most(0) };
        assert_eq!(ask(verb, Some(&reach), &spy).await.unwrap(), RunnerHostReply::FileDone);
    }

    /// **What was deleted lists whole in pages, each no larger than its cap on the wire**, and
    /// a page after a file no longer kept is refused by name.
    #[tokio::test]
    async fn what_was_deleted_is_listed_whole_in_pages() {
        let reach = both("/");
        let long = "\u{1}".repeat(4000);
        let kept: Vec<_> = (0..MAX_FILE_LISTING).map(|n| deleted(&format!("del-{n}"), format!("{n}{long}"))).collect();
        let spy = Arc::new(Spy { deleted: kept.clone(), ..Spy::default() });
        let list = |after, limit: usize| RunnerFileVerb::ListDeleted { after, limit: limit as u32 };
        let mut whole: Vec<RunnerDeletedEntry> = Vec::new();
        let mut pages = 0;
        loop {
            let after = whole.last().map(|file| file.id.clone());
            let reply = ask(list(after, MAX_FILE_LISTING), Some(&reach), &spy).await.unwrap();
            let line = runner_frame(&RunnerMessage { op: RunnerOp::HostReply { reply: reply.clone() } }).unwrap();
            assert!(line.unwrap().len() <= MAX_FILE_READ, "a page is over its cap on the wire");
            let RunnerHostReply::FileDeleted { entries, more } = reply else { panic!("not a listing: {reply:?}") };
            assert!(!entries.is_empty());
            whole.extend(entries);
            pages += 1;
            if !more {
                break;
            }
        }
        assert!(pages > 1, "it was one page");
        assert!(whole == kept, "the pages are not what was deleted");

        let gone = ask(list(Some("del-x".into()), 1), Some(&reach), &spy).await.unwrap();
        assert_eq!(gone, RunnerHostReply::FileFailed { message: "not found".into() });
        for limit in [0, MAX_FILE_LISTING + 1] {
            names_the_cap(ask(list(None, limit), Some(&reach), &spy).await.unwrap(), MAX_FILE_LISTING);
        }
    }

    /// **The envelopes decide when there are any**, as they do in the sandbox:
    /// one issued to another app, one revoked, and one expired all grant
    /// nothing, and the approval is not consulted beside them.
    #[tokio::test]
    async fn the_reach_is_the_envelopes_this_app_holds_and_not_the_approval() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let reads = |path| vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), path)];
        let signed = |id, app: Option<&str>, path, expires_at| {
            let mut envelope = grant_check::tests::envelope(&key, id, APP, reads(path));
            (envelope.app_id, envelope.expires_at) = (app.map(str::to_string), expires_at);
            grant_check::tests::sign(&mut envelope, &key);
            envelope
        };
        let grants = Grants {
            envelopes: vec![
                signed("mine", Some(APP), "/notes", None),
                signed("theirs", Some("sh.kotton.other"), "/photos", None),
                signed("unbound", None, "/legacy", None),
                signed("revoked", Some(APP), "/gone", None),
                GrantEnvelope { issuer_signature: String::new(), ..signed("unsigned", Some(APP), "/unsigned", None) },
                signed("expired", Some(APP), "/old", Some(1)),
            ],
            approved: kotton_schemas::CapabilitySet::new(reads("/approved-only")),
            revoked_ids: ["revoked".to_string()].into(),
            ..Default::default()
        };
        let reach = PersonalReach::of(Some("owner"), grants.held(APP, grant_check::now())).unwrap();
        assert!(reach.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, "/notes/a.md"));
        for denied in ["/photos/a", "/legacy/a", "/gone/a", "/old/a", "/unsigned/a", "/approved-only/a"] {
            assert!(!reach.allows(&CapabilityKind::Read, kotton_schemas::FIRST_DRIVE_ID, denied), "{denied} was reachable");
        }
    }

    /// **An app whose only grant is `schema.read` reaches no file of the
    /// person's** — the records app's case (`sh.kotton.records`, whose
    /// manifest declares a schema and nothing under `files`;
    /// `TASK-the-records-app-browses-the-project-root-in-kuid`). It is launched
    /// for a person, so it has a reach, and the reach is empty: every verb on
    /// every path is refused before the tree hears of it.
    ///
    /// **This is the daemon's guard, not the reason the app cannot reach a
    /// file.** The reason is upstream: `kotton:app/files` is linked only for a
    /// `Vfs` grant (`DeclaredInterfaces::from` in `kotton-wasm`), so the app has
    /// no import to make a call through, and `granted_vfs_roots` would mint it
    /// no handle if it had. This pins the last layer — that a frame nothing in
    /// the app could produce is still refused by the daemon's own record of
    /// the grant, on the launch path the sealed-store merge rebuilt.
    #[tokio::test]
    async fn a_schema_grant_alone_reaches_no_file() {
        let nsid = kotton_schemas::SchemaId::from_static(kotton_common::namespace::NSID_GOVERNANCE_RECORD);
        let reach = granted(vec![CapabilityGrant::schema(CapabilityKind::Read, nsid)]);
        let spy = Arc::new(Spy::default());
        for verb in [
            RunnerFileVerb::List { path: "/".into(), after: None, limit: 9 },
            RunnerFileVerb::Kind { path: "/".into() },
            RunnerFileVerb::Read { path: "/records/RFC-0088.md".into(), offset: 0, length: 99 },
            RunnerFileVerb::Write { path: "/a.md".into(), data: b"x".to_vec() },
            RunnerFileVerb::Replace { path: "/a.md".into(), data: b"x".to_vec() },
            RunnerFileVerb::DeleteDir { path: "/trip".into() },
            RunnerFileVerb::Delete { path: "/a.md".into() },
            RunnerFileVerb::CreateDir { path: "/trip".into() },
            RunnerFileVerb::Rename { path: "/trip".into(), name: "tour".into() },
        ] {
            let answer = ask(verb.clone(), Some(&reach), &spy).await.unwrap();
            assert!(
                matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")),
                "{verb:?} was not refused: {answer:?}"
            );
        }
        assert!(spy.asked.lock().unwrap().is_empty(), "the tree was asked for a schema-only app");
    }

    /// **A frame from an instance launched for nobody drops the instance.** Its
    /// runner builds no file port, so the frame is a call it could not have
    /// been asked for — and there is no person's tree to answer it from.
    #[tokio::test]
    async fn a_files_call_from_an_instance_for_nobody_is_a_fault() {
        let reads = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/")];
        assert!(PersonalReach::of(None, reads.into()).is_none());
        let spy = Arc::new(Spy::default());
        assert!(ask(RunnerFileVerb::Read { path: "/a".into(), offset: 0, length: 99 }, None, &spy).await.is_err());
        assert!(spy.asked.lock().unwrap().is_empty());
    }

    /// **A person whose store is not open is told so**, not handed anything.
    #[tokio::test]
    async fn a_files_call_with_no_tree_open_is_answered_not_serviced() {
        let reach = granted(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::All, "/")]);
        let gone = reach.number_of("gone");
        let read = RunnerFileVerb::Read { path: "/a".into(), offset: 0, length: 99 };
        let answer = service_files_call(read, gone, Some(&reach), &Drives(Arc::default(), Arc::default())).await.unwrap();
        let RunnerHostReply::FileFailed { message } = answer else { panic!("{answer:?}") };
        assert_eq!(message, "this person's files are not open on this device");
    }

    /// Every verb there is, asked of `path` where it names one.
    fn every_verb(path: &str) -> Vec<RunnerFileVerb> {
        let path = || path.to_owned();
        let mut verbs = vec![
            RunnerFileVerb::Read { path: path(), offset: 0, length: 9 },
            RunnerFileVerb::Write { path: path(), data: vec![] },
            RunnerFileVerb::Replace { path: path(), data: vec![] },
            RunnerFileVerb::Delete { path: path() },
            RunnerFileVerb::DeleteDir { path: path() },
            RunnerFileVerb::CreateDir { path: path() },
            RunnerFileVerb::Rename { path: path(), name: "b".into() },
            RunnerFileVerb::List { path: path(), after: None, limit: 9 },
            RunnerFileVerb::Kind { path: path() },
            RunnerFileVerb::CloseOutside { path: path() },
            RunnerFileVerb::Drive,
        ];
        verbs.extend(of_what_was_deleted());
        verbs
    }

    /// **A number the instance was not told is refused, whatever it holds**, and so is one it was told
    /// of a drive it holds nothing in. The tree of neither drive is asked.
    #[tokio::test]
    async fn a_frame_for_a_drive_the_instance_was_not_given_is_refused() {
        let both_in = |drive: GrantDrive| {
            granted([CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, drive.clone(), "/")).into())
        };
        let (every, first) = (both_in(GrantDrive::All), both_in(GrantDrive::first()));
        let told = first.number_of(OWN);
        for (reach, number) in [(&every, 1), (&every, u32::MAX), (&first, told)] {
            let drives = Drives(Arc::default(), Arc::default());
            for verb in every_verb("/a") {
                let answer = service_files_call(verb.clone(), number, Some(reach), &drives).await.unwrap();
                let refused = matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied"));
                assert!(refused, "{number} {verb:?}: {answer:?}");
            }
            assert!(drives.0.asked.lock().unwrap().is_empty() && drives.1.asked.lock().unwrap().is_empty());
        }
    }

    /// **A verb acts on the drive it names and on no other**, and what a drive is, is told by a grant
    /// on the whole of it alone.
    #[tokio::test]
    async fn a_verb_reaches_the_drive_it_names_alone() {
        let every = granted([CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, GrantDrive::All, "/")).into());
        let own = every.number_of(OWN);
        let drives = Drives(Arc::default(), Arc::default());
        for verb in every_verb("/a") {
            service_files_call(verb, own, Some(&every), &drives).await.unwrap();
        }
        assert!(drives.0.asked.lock().unwrap().is_empty() && !drives.1.asked.lock().unwrap().is_empty());

        let facts = |answer| match answer {
            RunnerHostReply::FileDrive { facts } => Some(facts.name),
            _ => None,
        };
        assert_eq!(facts(service_files_call(RunnerFileVerb::Drive, own, Some(&every), &drives).await.unwrap()), Some("Desk".into()));
        let answer = service_files_call(RunnerFileVerb::Drive, 0, Some(&both("/notes")), &drives).await.unwrap();
        assert!(matches!(&answer, RunnerHostReply::FileFailed { message } if message.starts_with("permission denied")), "{answer:?}");
    }

    /// **An app's process is given neither count of what a pass kept back**, which the daemon's own
    /// facts of the drive have.
    #[tokio::test]
    async fn an_app_that_asks_what_a_drive_is_is_not_told_what_a_pass_kept_back() {
        let drives = Drives(Arc::new(Spy::default()), Arc::new(Spy::default()));
        assert!(!drives.facts("owner", OWN).await.unwrap().kept_back.is_none(), "the premise: a pass kept some back");
        let every = [CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, GrantDrive::All, "/"));
        let reply = service_files_call(RunnerFileVerb::Drive, 0, Some(&granted(every.into())), &drives).await.unwrap();
        assert!(matches!(&reply, RunnerHostReply::FileDrive { facts } if facts.kept_back.is_none()), "{reply:?}");
        assert!(!serde_json::to_string(&reply).unwrap().contains("kept_back"));
    }
}
