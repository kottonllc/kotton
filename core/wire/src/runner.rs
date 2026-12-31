// SPDX-License-Identifier: AGPL-3.0-or-later
//! Wire protocol between `kotton-daemon` and the `kotton-runner` subprocess.
//!
//! ## Authentication — who may speak on this channel
//!
//! **The process boundary, and nothing else.** Stated here per RFC-0082 rule 6.
//! The runner does not listen anywhere: the daemon spawns it and holds the only
//! ends of its stdin and stdout, so "who may speak" is answered by who forked the
//! process rather than by any check in this file. There is no token, and none
//! would add anything — a party that could inject a frame here already controls
//! the pipe.
//!
//! That makes this the one channel whose authority is genuinely *possessed*
//! rather than asserted, which is why `IDEA-channel-handles-are-the-ladder-not-the-leap`
//! names it the highest-value place to adopt real capability handles: the
//! component model already supplies unforgeable ones and this boundary is
//! currently newline-delimited JSON.
//!
//! The daemon serializes a [`RunnerInput`] to a newline-terminated JSON line and
//! writes it to the runner's stdin. For long-lived apps the init frame is a full
//! `RunnerInput`; subsequent frames are [`RunnerMessage`] (op only, no manifest
//! payload). The runner writes a single [`RunnerOutput`] JSON line to stdout.
//!
//! ## Host calls (DEC-0045)
//!
//! An app answers the daemon: one op in, one result out. While it runs an op it may
//! also need what the runner process deliberately does not hold, because a sandbox
//! escape must land somewhere with nothing worth stealing: a person's files, a
//! surface to draw on, and, for the **occupant**, who the person is, their devices
//! and their network.
//!
//! So the runner asks the daemon and waits. During any op, the stdout stream
//! may carry zero or more [`RunnerOutput::HostCall`] frames, each answered by a
//! [`RunnerOp::HostReply`] frame on stdin, before the single terminating
//! result.
//!
//! **This wire names only what a world has.** Which calls a guest may make is decided
//! by its world, and a call no world has is not a frame here: it does not decode, and
//! the daemon ends the instance that sent it.

use serde::{Deserialize, Serialize};

/// What the daemon gives an instance beside the one interface every app has, from what the person
/// approved. The manifest is not asked: what it declares is a request.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerGiven {
    /// `interface files`: the person approved a grant to files. What of theirs it reaches now is
    /// asked, since a grant may end and leave the interface.
    pub files: bool,
    /// `interface apps`: the person approved that it opens apps.
    pub apps: bool,
    /// Whether it may open another app, and until when. `None` is that it may not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launches: Option<RunnerLaunches>,
}

/// That an instance may open other apps.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerLaunches {
    /// The last second it may, since the Unix epoch, or `None` where what grants it does not end.
    pub until: Option<i64>,
}

/// Input JSON sent to the `kotton-runner` subprocess via stdin on startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerInput {
    pub manifest_toml: String,
    pub wasm_path: String,
    /// What this instance's world has beside `surface`, and whether it may open other apps.
    ///
    /// The daemon reads the grants, checks each and sends what comes of them. No grant is here,
    /// so neither is what only a grant says: who the person is, the key that signed it, and the
    /// id of the drive it is on. Which of the person's drives the instance reaches it asks
    /// ([`RunnerInstanceVerb::Drives`]), and is told each by a number.
    ///
    /// Absent, it gives nothing.
    #[serde(default)]
    pub given: RunnerGiven,
    /// Whether this instance was started for a person, so that the daemon has files
    /// of theirs to answer its `files` calls from. It does not say which person: the
    /// daemon keeps that beside the instance. `false` for the shell shown before
    /// anybody is unlocked, and where the field is absent, and then the app has no
    /// file port.
    #[serde(default)]
    pub for_a_person: bool,
    /// Instantiate into `world occupant` rather than `world app` — i.e. add the
    /// pre-auth `auth` interface to this guest's linker (DEC-0045).
    ///
    /// Set by the daemon for the one app the user designated `shell`, and by
    /// nothing else. It is not a claim the guest makes: the guest never sees
    /// this frame, and a component that imports `auth` while this is `false`
    /// fails to instantiate rather than running without it.
    ///
    /// `#[serde(default)]` so a runner from before this field existed still
    /// parses — false is the safe default in the direction that matters.
    #[serde(default)]
    pub occupant: bool,
    /// This person's roots, as the store knows them (RFC-0071 R11–R16) — or
    /// why they could not be read — and `None` for a guest that is not the
    /// occupant.
    ///
    /// **`None` and the absent interface are the same fact — and the occupant
    /// is never `None`.** `world occupant` is the only world with
    /// `kotton:app/roots` in it, and the host links the interface exactly when
    /// this is `Some`, the arrangement `devices` and `auth` already use. So a
    /// launch into the occupant world sends `Some` every time. A `None` for the
    /// occupant is not "no roots"; it is a component that fails to instantiate,
    /// which is what happened on 2026-09-21 the first time the shell imported
    /// the interface.
    ///
    /// **What it says is one of two things** ([`RunnerRoots`]): *these are the
    /// roots*, which may be none, or *the roots could not be read, and why*.
    /// Until 2026-09-24 every failure below this line — the shell launched for
    /// nobody, no chain to name the person by, a store not loaded or loaded
    /// without keys, an index that would not open — was sent as an **empty**
    /// list, and the file browser drew every one of them as a person with no
    /// places (`TASK-a-roots-failure-is-drawn-as-no-roots`). An empty list now
    /// means exactly that the index opened and holds no roots.
    ///
    /// A snapshot, like `revoked_ids` and `kel_keys` beside it, and for the same
    /// reason: nothing in this unit can create or retarget a root while a guest
    /// runs, so a live port would be marshalling for a value that cannot change.
    /// When creating a root becomes a thing a surface does, this field is the
    /// seam — it becomes a port, exactly as the device roster did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots: Option<RunnerRoots>,
    pub op: RunnerOp,
}

/// What a launch hands the occupant as its roots: the roots, or why not.
///
/// Two arms rather than a `Vec` that is empty on failure, because those are
/// opposite facts and a surface must draw them differently — *you have no
/// places yet* and *your places could not be read* — and only the daemon, which
/// held the error, can tell them apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "kebab-case")]
pub enum RunnerRoots {
    /// The index opened. These are the roots, in the index's order; an empty
    /// list is a person with none.
    Read(Vec<RunnerRoot>),
    /// The index could not be read, and this is why.
    Unread(RootsUnread),
}

impl RunnerRoots {
    /// The roots, where they were read. `None` is *unread*, never *none*.
    pub fn read(&self) -> Option<&[RunnerRoot]> {
        match self {
            RunnerRoots::Read(roots) => Some(roots),
            RunnerRoots::Unread(_) => None,
        }
    }
}

/// Why a person's roots could not be read, named where the daemon found it.
///
/// **Typed, so the raw error never crosses.** The daemon logs the error chain
/// where the failure happens — that text is for an operator reading a log —
/// and hands the guest the *cause*, which [`Self::words`] turns into the one
/// sentence a person is shown (`TASK-a-roots-failure-is-drawn-as-no-roots`,
/// clause b). Networking's readout put the store's operator-facing chain in
/// front of the owner on 2026-09-24, doubled full stop and all; this enum is
/// the shape that makes that impossible here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RootsUnread {
    /// It was launched for nobody.
    Nobody,
    /// No KEL chain names this person, so the index cannot be opened under
    /// the right member (RFC-0038 8c).
    NoIdentity,
    /// This person's store is not loaded in the daemon.
    StoreNotLoaded,
    /// This person's store is loaded without keys — locked. The meaning half
    /// is sealed under keys only an unlock brings.
    Locked,
    /// The store has keys and the sealed index still would not open.
    IndexUnopenable,
}

impl RootsUnread {
    /// One sentence in the person's words: what happened and what it means
    /// for them. Never the error chain, and one full stop.
    pub fn words(self) -> &'static str {
        match self {
            RootsUnread::Nobody => "No one is signed in, so there are no locations to list.",
            RootsUnread::NoIdentity => {
                "Kotton couldn't load your identity, so it can't list your locations."
            }
            RootsUnread::StoreNotLoaded => {
                "Your account isn't loaded on this device, so Kotton can't list your locations."
            }
            RootsUnread::Locked => {
                "Your files are locked on this device, so Kotton can't list your locations until you unlock."
            }
            RootsUnread::IndexUnopenable => {
                "Kotton couldn't open your list of locations on this device."
            }
        }
    }
}

/// A subsequent message frame sent to a long-lived runner after the init frame.
///
/// Only carries the `op` — the manifest and environment fields are already
/// held by the running process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerMessage {
    pub op: RunnerOp,
}

/// The operation the daemon wants the runner to perform.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RunnerOp {
    /// Start the app. `launch_args` is the key-value list passed to `on-launch`.
    Launch {
        launch_args: Vec<(String, String)>,
        /// The surface the daemon minted for this instance (RFC-0087).
        ///
        /// **This field is the only place the handle crosses into the runner
        /// process**, and `WasmSandbox::on_launch` is the only place it becomes
        /// a resource on the far side. The daemon mints it, opens it on `kuid`,
        /// and sends it here as data; the runner pushes it into the guest's
        /// table and passes the table entry. The value itself never reaches the
        /// guest, so the guest cannot name a surface — it holds one or it does
        /// not, which is the invariant that deletes the ownership check nobody
        /// has to write (RFC-0087, *Invariants*).
        ///
        /// No `#[serde(default)]`, unlike most fields added to this wire. The
        /// others have a safe meaning when absent — no grants, not the occupant
        /// — and a launch with no surface has none: it would be an app with
        /// nothing to draw on and no way to say so. A runner and a daemon from
        /// the same build are the supported pair; a mismatch fails at the
        /// decoder, loudly, rather than launching something blind.
        surface: crate::surface::SurfaceHandle,
    },
    /// Deliver a message to the running app. `msg` is the raw JSON string.
    Message { msg: String },
    /// Deliver a user input event (keyboard / pointer) to the running app,
    /// **on the surface it happened on**.
    Input {
        /// Which of the instance's surfaces the event is for.
        ///
        /// The compositor's own `SurfaceInputEvent` has carried this handle
        /// since RFC-0087 stage 1 and the daemon read it to find the owning
        /// app, then dropped it — so an instance with two surfaces was told
        /// that *something* was clicked and the SDK dispatched into whichever
        /// virtual DOM was first. It travels the last hop now.
        ///
        /// No `#[serde(default)]`, for the reason `Launch::surface` gives: a
        /// runner and a daemon from the same build are the supported pair, and
        /// an input with no surface has no safe meaning to invent.
        surface: crate::surface::SurfaceHandle,
        event: crate::ipc::types::InputEventPayload,
    },
    /// Request a clean shutdown. The runner calls `on-terminate` then exits 0.
    Terminate,
    /// Notify the guest that a surface patch was rejected after one retry.
    SurfaceError {
        /// Human-readable rejection reason from the compositor.
        reason: String,
    },
    /// The daemon's answer to a [`RunnerOutput::HostCall`] the runner is
    /// blocked on.
    HostReply { reply: RunnerHostReply },
}

variant_names!(RunnerOp { Launch, Message, Input, Terminate, SurfaceError, HostReply });

/// Something the runner needs the daemon to do for a confined app, mid-op.
///
/// A wire frame rather than an in-process call because the capabilities behind it, the
/// object store and the keys among them, stay on the daemon's side of the process
/// boundary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "call", rename_all = "snake_case")]
pub enum RunnerHostCall {
    /// A verb of the desk's about the person it is for: who they are, and what they are
    /// called.
    ///
    /// The runner is blocked until it is answered, because the answer is a value
    /// the guest needs and not an effect it can queue.
    ///
    /// **The frame is not the authority.** A runner emits this only for a guest
    /// that resolved the `identity` import, which the host adds to the linker
    /// only for the desk. The daemon still refuses the frame from a runner it
    /// did not start as the desk — not as the security boundary, but
    /// because a runner emitting a call its world cannot make is a bug, and a
    /// bug in a confinement boundary must fail loudly rather than be serviced.
    Auth { verb: RunnerAuthVerb },
    /// A device-roster verb from the **occupant** (DEC-0045, DEC-0050).
    ///
    /// Rides the same blocked-call mechanism as `Auth` and for the same reason:
    /// a device list is a value the surface needs before it can draw, not an
    /// effect it can queue. Everything said about `Auth` above applies verbatim
    /// — the frame is not the authority, the daemon refuses it from a runner it
    /// did not spawn as the occupant, and a runner emitting a call its world
    /// cannot make is a bug that must fail loudly.
    Devices { verb: RunnerDeviceVerb },
    /// A guest asking the host for another surface (RFC-0087 stage 2).
    ///
    /// Rides the blocked-call mechanism rather than the effect queue that
    /// carries `launches` and `raises`, and the difference is the return value:
    /// `create-surface` hands the guest a `surface` **resource**, which the
    /// sandbox can only build once the daemon has minted a handle. A queued
    /// effect cannot answer a call whose result the guest is holding.
    ///
    /// **Not occupant-only, and the role is what decides that.** Any app may ask
    /// for a `Window`. `Background` and `Panel` arrive only from a guest that
    /// resolved the `layer-surface` import, which the host adds to the linker
    /// only for the designated app — so a frame naming either of those from an
    /// undesignated instance is a bug in the confinement boundary and the daemon
    /// fails loudly rather than servicing it, exactly as it does for `Auth`.
    Surface { verb: RunnerSurfaceVerb },
    /// A network readout from the **occupant** — the relay this device is
    /// paired with, the vaults enrolled through it, and this device's own name
    /// and local reach.
    ///
    /// On the same terms as `Auth` and `Devices`, and it can express nothing but
    /// a read: see [`RunnerNetworkVerb`].
    Network { verb: RunnerNetworkVerb },
    /// A `files` verb from any guest holding a file handle, on the person's own
    /// tree (`TASK-a-file-an-app-writes-rests-in-the-clear-in-the-sealed-stores-own-directory`).
    ///
    /// **The person's files rest in the sealed store (RFC-0070), and the store's
    /// keys are the daemon's.** A process running untrusted WASM holds none, so
    /// the runner cannot seal a write or open a read itself; it asks, the way
    /// every other blocked call here asks. Before this the runner wrote the
    /// guest's bytes straight into the store's own backing directory, in the
    /// clear and under the file's own name.
    ///
    /// **Not occupant-only.** Any app may hold a `files` handle; which paths it
    /// may name is its grant, and the daemon answers every frame against its
    /// own record of that grant rather than trusting the path on the frame.
    ///
    /// `drive` is the number [`RunnerInstanceVerb::Drives`] told this instance the drive by. It
    /// names nothing to another instance, and one this instance was not told is refused. It is
    /// written after the verb, whose name [`RunnerOutput::frame_max_of`] reads at the frame's
    /// beginning.
    Files { verb: RunnerFileVerb, drive: u32 },
    /// What the instance holds of the person's files and how what it asked for stands, which is
    /// of no one drive.
    Instance { verb: RunnerInstanceVerb },
}

// A call the host has no import for is named, never printed: the daemon says
// which variant the guest raised and nothing of what it held.
variant_names!(RunnerHostCall { Auth, Devices, Surface, Network, Files, Instance });

/// The `files` verbs, mirroring `resource directory` in `interface files`.
///
/// Each is asked of one drive ([`RunnerHostCall::Files`]).
///
/// Every `path` is an **absolute path in that drive's tree** (`/notes/a.md`):
/// the sandbox has already resolved the guest's relative name under the handle
/// it holds, so the handle's root is inside the string. The daemon checks the
/// string against the instance's grant again before it touches the store — the
/// path on this wire is a name the runner computed, not the authority.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum RunnerFileVerb {
    /// At most `length` bytes of a file, from `offset`. Fewer only at the end of
    /// the file, and none at or past it. The daemon holds a cap on `length` of
    /// its own and refuses more.
    Read { path: String, offset: u64, length: u32 },
    /// Create or overwrite a file. Sealed, blinded and packable exactly as a
    /// `kotton fs write` of the same path would be.
    Write {
        path: String,
        #[serde(with = "crate::base64_bytes")]
        data: Vec<u8>,
    },
    /// [`Self::Write`], keeping the file it replaces as [`Self::Delete`] keeps
    /// one, in one step.
    Replace {
        path: String,
        #[serde(with = "crate::base64_bytes")]
        data: Vec<u8>,
    },
    /// Delete a file, which is kept for its term. `not found` when there was
    /// none.
    Delete { path: String },
    /// Delete a folder and what is in it, in one step, each file kept as
    /// [`Self::Delete`] keeps one. `not found` when there was none.
    DeleteDir { path: String },
    /// Make an empty folder — an object in the store, not a placeholder file.
    /// `already exists` when anything is at the path. Write authority, as
    /// `Write` and `Delete` are.
    CreateDir { path: String },
    /// Call the file or folder at `path` `name`, in the folder it is in, in one
    /// step, a folder with everything in it. `not found` where nothing is, and
    /// `already exists` where a file or a folder has the name. Write authority
    /// on `path`, and the daemon refuses what is itself what was granted, a
    /// name that is not one name, as [`PATHS_TOO_LONG`] one that makes a path
    /// too long, and, as [`OPEN_ELSEWHERE`], what is open outside.
    Rename { path: String, name: String },
    /// At most `limit` immediate children of a directory, in the order of the
    /// bytes of their names: those after the name `after`, or from the first.
    /// The daemon holds a cap on `limit` of its own and refuses more.
    List {
        path: String,
        after: Option<String>,
        limit: u32,
    },
    /// Whether a path names a file, a directory, or nothing — what the sandbox
    /// asks once per grant target, to shape the handle it mints (one file
    /// handed over, or a tree).
    Kind { path: String },
    /// At most `limit` of the files deleted and still kept, newest first: those
    /// after the one whose id is `after`, or from the first. This verb and the
    /// two below name no path. This one is answered for a grant to read the
    /// whole drive, and they for one to read and to write it, and for no other.
    ListDeleted { after: Option<String>, limit: u32 },
    /// Put deleted files back, each at its place or under another name in the
    /// folder it was deleted from. Answered by [`RunnerHostReply::FilesLeft`].
    /// The daemon holds a cap on how many of its own.
    PutBack { asks: Vec<RunnerPutBackAsk> },
    /// Let go of deleted files now, for good. An id no longer kept is passed
    /// over. Capped as [`Self::PutBack`] is.
    DeleteNow { ids: Vec<String> },
    /// The person is done with this file, which is open outside. Write authority, as the ask to open
    /// it is held to ([`RunnerOutsideAsk`]). `not open outside` where it is not.
    CloseOutside { path: String },
    /// What the drive is, answered by [`RunnerHostReply::FileDrive`] for a grant on the whole of it
    /// and for no other.
    Drive,
}

/// What an instance asks of itself, for the person's files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum RunnerInstanceVerb {
    /// The drives a grant of the instance's reaches now, and what of each, answered by
    /// [`RunnerHostReply::FileDrives`].
    Drives,
    /// The person's drives that are not added on this device, answered by
    /// [`RunnerHostReply::FileAvailable`]: none for an instance whose grant does not write every
    /// drive.
    AvailableDrives,
    /// How this instance's transfer stands. It names no path and is answered from memory, by
    /// [`RunnerHostReply::FileTransfer`]. `told` is whether the app is told the answer: a transfer
    /// that was cut short is recorded until it has been.
    TransferStatus { told: bool },
    /// Stop this instance's transfer between drives, answered by [`RunnerHostReply::FileDone`].
    /// `not running` where none is, or it is past stopping. It names no path.
    StopTransfer,
    /// The files this instance asked to open outside, through whichever of its directories: the
    /// sandbox host tells each through the one it was asked through. It names no path and is answered
    /// from memory, by [`RunnerHostReply::FilesOutside`].
    OutsideStatus,
    /// Whether a file an earlier start of this app had open outside was closed by a lock, a quit or a
    /// stop of the daemon. `true` once an instance. It names no path, and is answered by
    /// [`RunnerHostReply::FilesOutsideCutShort`].
    OutsideCutShort,
}

/// A transfer an app asked for while it answered an input, carried by
/// [`RunnerOutput::InputHandled`] and by no other frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "direction", rename_all = "snake_case")]
pub enum RunnerTransferAsk {
    /// Save copies of these files, absolute in the drive's tree, into a folder of the computer's
    /// that the person picks. The daemon holds each path to the grant, and a cap on how many.
    SavingOut { drive: u32, paths: Vec<String> },
    /// Copy files of the computer's that the person picks into this folder, absolute in the
    /// drive's tree. The daemon holds it to the grant.
    BringingIn { drive: u32, folder: String },
    /// Copy the file or folder at `path` in `drive` into the folder `folder` of another drive,
    /// `into`, each path absolute in its drive's tree, and then remove it from `drive` where it
    /// `removes`. The daemon holds both paths to the grant.
    Across { drive: u32, path: String, into: u32, folder: String, removes: bool },
}

/// Which way a transfer goes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    BringingIn,
    SavingOut,
    CopyingAcross,
    MovingAcross,
}

/// Why a file was not copied.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutReason {
    TooLarge,
    NotAFile,
    NotReadable,
    NameNotUsable,
    /// Where it was going would not take it, and the transfer stopped at it.
    NotWritten,
    /// The transfer stopped before it.
    NotReached,
}

/// A file that was not copied: by its path in the person's tree, as the runner asked for it, or by
/// its name alone where it was to come in. The sandbox host tells the app its own name for it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerLeftOut {
    pub path: String,
    pub why: LeftOutReason,
}

/// How a transfer ended: counts, and names in the person's tree. Where on the computer is not here.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerTransferOutcome {
    pub picked: bool,
    pub copied: u32,
    pub kept_both: u32,
    /// The first [`LEFT_OUT_NAMED`] of `left_out_count`.
    pub left_out: Vec<RunnerLeftOut>,
    pub left_out_count: u32,
    pub cut_short: bool,
    pub refused: Option<String>,
    /// Whether what moved left the drive it was in.
    pub removed: bool,
    /// Between drives, the name the thing has in the folder it went to, or `None` where nothing of it is
    /// there. A name and no path.
    pub kept_as: Option<String>,
}

/// The most files an outcome names as left out.
pub const LEFT_OUT_NAMED: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RunnerTransferState {
    /// The computer's dialog is open.
    Choosing,
    /// How many files there are to copy: between drives, how many are left, and 0 until they are
    /// counted.
    Running { files: u32 },
    Over { outcome: RunnerTransferOutcome },
}

/// An app's one transfer, as it stands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerTransfer {
    pub direction: TransferDirection,
    pub state: RunnerTransferState,
}

impl RunnerTransfer {
    /// Whether it has ended, so that another may be asked for.
    pub fn is_over(&self) -> bool {
        matches!(self.state, RunnerTransferState::Over { .. })
    }
}

/// A file an app asked to have opened in another program of the computer's while it answered an
/// input, carried by [`RunnerOutput::InputHandled`] and by no other frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerOutsideAsk {
    pub drive: u32,
    /// Absolute in the drive's tree. The daemon holds it to a grant that writes.
    pub path: String,
}

/// Which of Kotton's cards about a drive an app asked for while it answered an input, carried by
/// [`RunnerOutput::InputHandled`] and by no other frame. It holds no text: what a drive is called is
/// between the person and Kotton's card.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "card", rename_all = "snake_case")]
pub enum RunnerDriveCardAsk {
    /// The one a drive is made on. The daemon holds it to a grant that writes every drive.
    NewDrive,
    /// The one of this drive. The daemon holds it to a grant that writes the whole of it.
    Settings { drive: u32 },
    /// The one that adds this drive, of those [`RunnerInstanceVerb::AvailableDrives`] named. The
    /// daemon holds it to a grant that writes every drive.
    Add { drive: u32 },
}

/// How a file asked to be opened outside stands: `files.outside-state` on the wire.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunnerOutsideState {
    /// The compositor's card is asking the person.
    Asking,
    /// Over, and no program was started: the ask was refused, the person declined, or the computer has
    /// no program for the file. `trouble` says which.
    NotOpened,
    Open,
    /// Open, and a save is coming in: the copy has changed and is not in the file yet.
    Saving,
    /// The open ended, and its copy is removed.
    Closed,
    /// Over, and the copy is still there.
    NotRemoved,
}

/// A file an app asked to open outside: `files.outside-file` on the wire. Where on the computer its
/// copy is is not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerOutsideFile {
    pub drive: u32,
    /// In the drive's tree, as the runner asked for it. The sandbox host tells the app its own name
    /// for it.
    pub path: String,
    pub state: RunnerOutsideState,
    pub saves: u32,
    pub kept_before: bool,
    /// One name, in the file's own folder.
    pub beside: Option<String>,
    pub trouble: Option<String>,
}

impl RunnerOutsideFile {
    /// Whether it counts toward [`OUTSIDE_OPEN_MAX`], and may not be asked for again.
    pub fn is_open(&self) -> bool {
        self.state == RunnerOutsideState::Asking || self.is_started()
    }

    /// Whether the program was started for it and the open has not ended, a save coming in or not.
    pub fn is_started(&self) -> bool {
        matches!(self.state, RunnerOutsideState::Open | RunnerOutsideState::Saving)
    }
}

/// The most files an app may have open outside at once, one the person is being asked about among
/// them. Each is a copy in the clear and a program's window: a person works in a few.
pub const OUTSIDE_OPEN_MAX: usize = 8;

/// What a rename is answered that would make a path longer than one may be, the thing's own or one of
/// what is in it.
pub const PATHS_TOO_LONG: &str = "permission denied: a path here would be longer than one may be";

/// What a rename of a file that is open outside is answered, through whichever app, and of a folder
/// holding one: what is saved there comes back to the name it was opened by.
pub const OPEN_ELSEWHERE: &str = "permission denied: this is open in another program, or holds a file that is";

/// The most files an app is told of as asked for outside. The first asked for of those that are over
/// is let go for one more, so that an app that goes on asking is held to a bound.
pub const OUTSIDE_TOLD_MAX: usize = 64;

/// The kinds of file opened outside, by the end of the name: documents, pictures, sound and film.
///
/// The computer picks the program by this end, so it says what an open does. A kind the computer
/// runs, or opens as a page with script, is not here, `svg` and `html` among them; nor is an office
/// kind that is named for its macros, or one whose name does not say whether it holds any, as `doc`
/// and `odt` do not.
/// What is not named here is not opened.
pub const OUTSIDE_KINDS: &[&str] = &[
    "pdf", "txt", "md", "rtf", "csv", "docx", "xlsx", "pptx", //
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "heic", "heif", "avif", //
    "mp3", "m4a", "aac", "wav", "flac", "ogg", "opus", "aif", "aiff", //
    "mp4", "m4v", "mov", "mkv", "webm", "avi", "mpg", "mpeg",
];

/// Whether the file at `path` is of a kind opened outside ([`OUTSIDE_KINDS`]). Both the sandbox host
/// and the daemon ask it.
pub fn is_opened_outside(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    name.rsplit_once('.')
        .is_some_and(|(stem, kind)| !stem.is_empty() && OUTSIDE_KINDS.iter().any(|one| one.eq_ignore_ascii_case(kind)))
}

/// A drive an instance reaches, and what of it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerDrive {
    /// What this instance names it by, for as long as the instance runs.
    pub number: u32,
    /// Each path granted, once.
    pub granted: Vec<RunnerGrantedPath>,
}

/// A path an instance was granted, absolute in its drive's tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerGrantedPath {
    pub path: String,
    pub readable: bool,
    pub writable: bool,
}

/// Who keeps a drive: `files.keeper-kind` on the wire.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunnerKeeperKind {
    ThisDevice,
    /// A storage on a computer the person runs.
    OwnComputer,
    /// A storage a host runs.
    Host,
}

/// What a drive is: `files.drive-facts` on the wire. Its id is not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerDriveFacts {
    pub name: String,
    pub kept_by: RunnerKeeperKind,
    pub keeper: Option<String>,
    pub copies: u32,
    /// What this device's last pass with it kept back. An app is not told of it.
    #[serde(default, skip_serializing_if = "crate::ipc::KeptBack::is_none")]
    pub kept_back: crate::ipc::KeptBack,
}

/// A drive that waits to be added on this device: `files.available-drive` on the wire. Its id is
/// not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerAvailableDrive {
    /// As [`RunnerDrive::number`]: the number stays the drive's once it is added.
    pub number: u32,
    pub name: String,
    pub kept_by: RunnerKeeperKind,
    pub keeper: Option<String>,
}

/// One file to put back: `files.put-back-ask` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerPutBackAsk {
    /// The [`RunnerDeletedEntry::id`].
    pub id: String,
    /// One name in the folder it was deleted from, or `None` for its place.
    pub other_name: Option<String>,
}

/// One file deleted and still kept: `files.deleted-entry` on the wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerDeletedEntry {
    /// The id of its delete. It opens nothing and names nothing else.
    pub id: String,
    /// The path it was deleted from in the person's tree, with no leading `/`.
    pub name: String,
    /// Its length in bytes.
    pub size: u64,
    /// When it was deleted, seconds since the Unix epoch.
    pub deleted: u64,
    /// When this device lets go of it, seconds since the Unix epoch.
    pub expires: u64,
}

/// One immediate child of a listed directory — `files.dir-entry` on the wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerDirEntry {
    /// The child's own name, one segment, no trailing slash.
    pub name: String,
    /// Whether the child is a directory — in the store, a prefix some file
    /// lies under.
    pub is_dir: bool,
    /// The file's length in bytes; `0` for a directory, which the store keeps
    /// no entry for.
    pub size: u64,
    /// When the file was last written, seconds since the Unix epoch, where the
    /// store records it; `None` for a directory.
    pub modified: Option<u64>,
}

/// What a path names in the person's tree.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunnerPathKind {
    /// A file: an object is stored at this path.
    File,
    /// A directory: at least one file lies beneath this path.
    Dir,
}

/// One relay this person runs, as its card reads it
/// (`TASK-settings-has-one-door-and-it-takes-a-code`, clause (3)).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerOperatedRelay {
    /// The name its credential is kept under, which `kotton relay` speaks to.
    pub name: String,
    /// Its key, 64 hex: what it is (RFC-0084 V9). `None` for a relay that
    /// showed none when it was enrolled.
    pub key: Option<String>,
    /// Where it was last found.
    pub address: String,
    /// The person's nodes this desktop told to stand there: each vault by its
    /// name, and this device when its own relay is this one, by key.
    pub standing: Vec<String>,
    /// Whether this device reserves here — its own relay proved this key.
    pub here: bool,
    /// For a credential whose kept key is present and names no Ed25519 key,
    /// the sentence that says so and the verb that removes it
    /// ([`crate::note::sentence`]); such a card carries no `key`, nothing
    /// `standing` and is not `here`. `None`, and off the wire, for every other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_key: Option<String>,
}

/// The device-roster verbs, mirroring `interface devices` in `world occupant`.
///
/// Separate from [`RunnerAuthVerb`] on the same grounds that one is separate
/// from [`RunnerHostCall`]: the whole of what the occupant may ask about devices
/// should be one list a reader can finish, and adding an auth verb should not
/// read as widening this.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum RunnerDeviceVerb {
    /// Every device paired to this account.
    ListDevices,
    /// Every browser admitted for this person (DEC-0053: a browser is paired
    /// *like a device*, so it is listed where devices are).
    ListBrowsers,
}

/// The network readouts, mirroring `interface network` in `world occupant`.
///
/// A separate enum from [`RunnerDeviceVerb`] for the reason that one is
/// separate from [`RunnerHostCall`], and for one more: **every variant here is
/// a read, and there is no variant that could be anything else.** The relay
/// address, the bind scope and this machine's name are `device_config` keys in
/// kdeviced's file, and a guest-facing host must not hold that pool
/// (`interface devices` says so where it explains why `set-device-name` is
/// absent). Read is not write — this enum is what makes that checkable by
/// reading three lines instead of auditing a verb list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum RunnerNetworkVerb {
    /// The relay this device is paired with, if one is named.
    PairedRelay,
    /// Every relay this person runs, as each card reads it.
    OperatedRelays,
    /// Every vault this device has enrolled.
    EnrolledVaults,
    /// This device's own name and local reachability.
    ThisDevice,
}

/// Where a pairing ceremony has got to, as the surface sees it.
///
/// **Pushed, not polled.** Each of these reaches the app at `on-message` the
/// moment the daemon learns it, wrapped in [`PAIRING_FRAME_KIND`]. The ceremony is
/// two people reading digits to each other; a surface that learned its state on a
/// timer would show a stale one for the length of that timer, in the one step
/// whose purpose is confirming nothing in between altered the meeting.
///
/// The token that answers the digits is **not** here. It stays in the host, so a
/// guest can only confirm the ceremony the host is running for it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum RunnerPairingState {
    /// The words are live. Say them to the other person. They are the PAKE's
    /// password, as `UserResponse::PairAdvertising`'s are, so they cross as
    /// [`crate::ipc::SecretText`].
    Advertising { code: crate::ipc::SecretText },
    /// Both sides met. Compare these digits aloud and answer.
    Compare {
        digits: String,
        /// `None` from this build: a contact pairing's prompt carries no label
        /// on either side (kottonllc/kotton#668). The surface draws its own
        /// words over the digits, and the other person's name from `Paired`,
        /// as data.
        peer_label: Option<String>,
    },
    /// It held: this person is now a contact.
    Paired { contact: RunnerContact },
    /// It is over, and why. Includes a refusal on either screen — a ceremony
    /// somebody answered `no` to has failed, which is it working.
    Failed { reason: String },
}

/// The `on-message` envelope kind carrying a [`RunnerPairingState`].
///
/// `on-message` is one string channel shared by everything the host pushes, so
/// each sender names itself and an app matches on the name. Without it a second
/// pusher would silently break the first, and the failure would look like a
/// ceremony that stopped halfway.
pub const PAIRING_FRAME_KIND: &str = "kotton:contact-pairing";

/// Where joining a network has got to, as the surface sees it
/// (`TASK-the-desktop-pairs-a-relay-and-enrols-a-vault-from-settings-network`).
///
/// **Pushed, not polled**, for the reason [`RunnerPairingState`] is: admitting
/// an invite is the same six-digit ceremony, and a person is about to type the
/// digits the other end shows. A surface that learned its state on a timer
/// would be stale in the one step whose purpose is confirming that nothing in
/// between altered the meeting.
///
/// Neither the token that answers the digits **nor the digits themselves** are
/// here. Both stay in the host: the token so a guest can only confirm the
/// ceremony the host is running for it, the digits so the confirm is a
/// transcription and not a yes/no (RFC-0076).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum RunnerJoiningState {
    /// Reaching the relay — dialling it to pair, or meeting the invite at it.
    Reaching { relay: String },
    /// Both ends met at the relay. The other end printed six digits on its
    /// `sas=` line; type them, and answer with what was typed.
    ///
    /// **No digits here**, unlike [`RunnerPairingState::Compare`]. This device
    /// is the issuer, and RFC-0076's asymmetric confirm is that the issuer
    /// *does not display* the code: the digits must come from the other
    /// machine, or a person who never looks at it approves blind. The daemon
    /// keeps the SAS and compares what is typed against it.
    Compare,
    /// It held. The network is joined, named the way the readout names it.
    Joined {
        /// The relay, by the name the readout will show it under: the one the
        /// vault was met at, or the relay this device now stands at.
        relay: String,
        /// The vault admitted through it, where this flow admitted one —
        /// `None` for a relay alone, which joins no vault.
        vault: Option<String>,
        /// This device stands at no relay, and is offered `relay` as its own:
        /// said in words, and taken only on the person's yes. Admitting never
        /// takes it.
        #[serde(default)]
        offered: bool,
    },
    /// It is over, and why, in the person's words. A wrong name, a refused
    /// dial and a lapsed invite all arrive here.
    Failed { reason: String },
}

/// The `on-message` envelope kind carrying a [`RunnerJoiningState`].
///
/// A second name on the one string channel, which is what
/// [`PAIRING_FRAME_KIND`]'s own doc says the names are for: without it this
/// pusher would silently break the contact ceremony, and the failure would look
/// like a ceremony that stopped halfway.
pub const JOINING_FRAME_KIND: &str = "kotton:network-joining";

/// The `on-message` envelope kind that tells the designated app its window list
/// is out of date (`TASK-the-docks-window-list-is-as-stale-as-its-last-repaint`).
pub const WINDOWS_CHANGED_FRAME_KIND: &str = "kotton:windows-changed";

/// **The whole frame, as a constant — which is the argument.** `ask again`,
/// carrying nothing.
///
/// `layer-surface.list-windows` is a pull, and RFC-0087 stage 3b chose that for
/// the confinement argument: the designated app learns what the host tells it at
/// the moment it asks, and nothing it was not asking for. A push that carried a
/// window — a name, an id, a count — would be the push that stage rejected, in a
/// channel chosen because it was not one. So this is not a type with a body that
/// happens to be empty today; it is a string with no field to fill, and the guest
/// SDK matches it byte for byte (`a_windows_frame_is_the_same_bytes_on_both_sides`, in
/// the SDK's `host_wire_tests`).
/// A frame that grew a field would stop matching and the dock would go back to
/// being stale, which is the failure this shape makes loud rather than quiet.
///
/// The body is `null` rather than absent so the frame has the one shape every
/// [`HostFrame`] has; a reader that parses frames generically reads a kind and
/// nothing.
pub const WINDOWS_CHANGED_FRAME: &str = r#"{"kind":"kotton:windows-changed","body":null}"#;

/// The `on-message` envelope kind that tells an app its transfer moved on.
pub const TRANSFER_CHANGED_FRAME_KIND: &str = "kotton:transfer-changed";

/// The whole frame that tells an app to ask `transfer-status` again. It is sent when the pick is
/// answered, or a transfer between drives starts, and when the transfer is over.
/// While a folder goes to another drive it is sent too when the files are counted and as the
/// count falls, at most twice a second.
///
/// A constant, for the reason [`WINDOWS_CHANGED_FRAME`] is one, and for one more: a string on
/// `on-message` may come from a client on the person's session too, so an app is not to believe what
/// one says of a transfer. This says nothing, and what the app pulls is the daemon's.
pub const TRANSFER_CHANGED_FRAME: &str = r#"{"kind":"kotton:transfer-changed","body":null}"#;

/// The `on-message` envelope kind that tells an app a file it asked to open outside moved on.
pub const OUTSIDE_CHANGED_FRAME_KIND: &str = "kotton:outside-changed";

/// The whole frame that tells an app to ask `outside-status` again, sent when any of that changes. A
/// constant, for the reasons [`TRANSFER_CHANGED_FRAME`] is one.
pub const OUTSIDE_CHANGED_FRAME: &str = r#"{"kind":"kotton:outside-changed","body":null}"#;

/// The word to an app that a drive it holds was made, renamed or removed, or is kept otherwise.
pub const DRIVES_CHANGED_FRAME_KIND: &str = "kotton:drives-changed";

/// The whole word: the app asks `preopens` again, and is told there what it holds. A constant, for
/// the reasons [`TRANSFER_CHANGED_FRAME`] is one.
pub const DRIVES_CHANGED_FRAME: &str = r#"{"kind":"kotton:drives-changed","body":null}"#;

#[cfg(test)]
mod pairing_frame_tests {
    use super::*;

    /// The guest SDK spells the frames out rather than importing them — it is
    /// compiled for wasm and does not depend on this crate — and its own tests
    /// hold its copies to these (`host_wire_tests` in `guest/sdk/kotton-app`):
    /// a release of this crate ships without the SDK, so they are held there.
    /// What this crate holds of them is that they are three: two pushers sharing
    /// one name is what the name exists to prevent.
    #[test]
    fn the_three_frames_have_three_names() {
        assert_ne!(JOINING_FRAME_KIND, PAIRING_FRAME_KIND);
        for other in [PAIRING_FRAME_KIND, JOINING_FRAME_KIND] {
            assert_ne!(WINDOWS_CHANGED_FRAME_KIND, other);
        }
    }

    /// And the shape the SDK parses is the shape this crate writes.
    #[test]
    fn a_frame_round_trips_through_the_shape_the_guest_reads() {
        let frame = HostFrame::new(
            PAIRING_FRAME_KIND,
            RunnerPairingState::Compare {
                digits: "042137".to_string(),
                peer_label: Some("alice".to_string()),
            },
        );
        let json = serde_json::to_string(&frame).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["kind"], PAIRING_FRAME_KIND);
        assert_eq!(v["body"]["state"], "compare");
        assert_eq!(v["body"]["digits"], "042137");
        assert_eq!(v["body"]["peer_label"], "alice");
    }

    /// **It carries no window data** — the one thing the record says to get right.
    ///
    /// Read as the generic frame shape: a kind, and a body that is `null`. Not an
    /// empty object, not an empty list — there is no field in it for a later
    /// change to fill without this test naming it.
    #[test]
    fn the_windows_frame_is_a_kind_and_nothing() {
        let v: serde_json::Value = serde_json::from_str(WINDOWS_CHANGED_FRAME).unwrap();
        assert_eq!(v["kind"], WINDOWS_CHANGED_FRAME_KIND);
        assert!(v["body"].is_null(), "the nudge carries a body: {v}");
        assert_eq!(
            v.as_object().map(|o| o.len()),
            Some(2),
            "the nudge carries a field beside kind and body: {v}"
        );
        // And it is exactly what the host's own frame type writes for no body, so
        // it is one of the family rather than a lookalike.
        assert_eq!(
            serde_json::to_string(&HostFrame::new(WINDOWS_CHANGED_FRAME_KIND, ())).unwrap(),
            WINDOWS_CHANGED_FRAME
        );
    }

    /// **The transfer's frame carries nothing**: a kind no other frame has, and a `null` body.
    #[test]
    fn the_transfer_frame_is_a_kind_and_nothing() {
        for other in [PAIRING_FRAME_KIND, JOINING_FRAME_KIND, WINDOWS_CHANGED_FRAME_KIND] {
            assert_ne!(TRANSFER_CHANGED_FRAME_KIND, other);
        }
        let frame = serde_json::to_string(&HostFrame::new(TRANSFER_CHANGED_FRAME_KIND, ())).unwrap();
        assert_eq!(frame, TRANSFER_CHANGED_FRAME);
    }

    /// The frame for a file open outside carries as little.
    #[test]
    fn the_outside_frame_is_a_kind_and_nothing() {
        for other in [PAIRING_FRAME_KIND, JOINING_FRAME_KIND, WINDOWS_CHANGED_FRAME_KIND, TRANSFER_CHANGED_FRAME_KIND] {
            assert_ne!(OUTSIDE_CHANGED_FRAME_KIND, other);
        }
        let frame = serde_json::to_string(&HostFrame::new(OUTSIDE_CHANGED_FRAME_KIND, ())).unwrap();
        assert_eq!(frame, OUTSIDE_CHANGED_FRAME);
    }

    /// The frame for a change of an app's drives says no drive and no count.
    #[test]
    fn the_drives_frame_is_a_kind_and_nothing() {
        for other in [PAIRING_FRAME_KIND, JOINING_FRAME_KIND, WINDOWS_CHANGED_FRAME_KIND, TRANSFER_CHANGED_FRAME_KIND, OUTSIDE_CHANGED_FRAME_KIND] {
            assert_ne!(DRIVES_CHANGED_FRAME_KIND, other);
        }
        let frame = serde_json::to_string(&HostFrame::new(DRIVES_CHANGED_FRAME_KIND, ())).unwrap();
        assert_eq!(frame, DRIVES_CHANGED_FRAME);
    }

    /// And every joining state the daemon writes is the shape the guest reads.
    ///
    /// All four, not one: the surface branches on the tag, and a variant whose
    /// tag or field names drifted would be dropped by `serde` at the guest and
    /// look exactly like a join that stopped.
    #[test]
    fn every_joining_state_round_trips_through_the_shape_the_guest_reads() {
        let cases = [
            (
                RunnerJoiningState::Reaching {
                    relay: "droplet.austin.dev:7700".to_string(),
                },
                "reaching",
            ),
            (RunnerJoiningState::Compare, "compare"),
            (
                RunnerJoiningState::Joined {
                    relay: "droplet.austin.dev:7700".to_string(),
                    vault: Some("Vault \u{00b7} droplet".to_string()),
                    offered: true,
                },
                "joined",
            ),
            (
                RunnerJoiningState::Failed {
                    reason: "that invite has lapsed".to_string(),
                },
                "failed",
            ),
        ];
        for (state, tag) in cases {
            let json = serde_json::to_string(&HostFrame::new(JOINING_FRAME_KIND, state)).unwrap();
            let v: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(v["kind"], JOINING_FRAME_KIND);
            assert_eq!(v["body"]["state"], tag, "in {json}");
        }
        // And the compare step carries nothing but its name: the issuer does
        // not display the code (RFC-0076), so no digits reach the guest.
        let json =
            serde_json::to_string(&HostFrame::new(JOINING_FRAME_KIND, RunnerJoiningState::Compare))
                .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["body"], serde_json::json!({ "state": "compare" }), "in {json}");
    }
}

/// One `on-message` push, named so an app can tell senders apart.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostFrame<T> {
    /// Which sender this is — [`PAIRING_FRAME_KIND`] and its siblings.
    pub kind: String,
    pub body: T,
}

impl<T> HostFrame<T> {
    pub fn new(kind: &str, body: T) -> Self {
        Self { kind: kind.to_string(), body }
    }
}

/// One contact, as the occupant sees it.
///
/// Deliberately narrower than `Member`, on the same grounds as
/// [`RunnerPairedDevice`]: a name and the DID a message is addressed to. The
/// relay a contact resolves through and the epoch of their handle are the
/// node's business and would be an account map the guest has no use for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerContact {
    pub did: String,
    pub label: Option<String>,
}

// ---------------------------------------------------------------------------
// Roots (RFC-0071 R11–R16)
// ---------------------------------------------------------------------------

/// How much of a root this device holds (R15). Never topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerResidency {
    Full,
    OnDemand,
}

/// Where a root is kept, as the host can honestly state it.
///
/// [`RunnerKeeping::NotYetKeptAnywhereButHere`] is the one that earns this enum
/// its third arm: a recorded target is not a copy, and a surface that renders
/// the two the same tells somebody their only copy is backed up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerKeeping {
    ThisDeviceOnly,
    Replicated,
    NotYetKeptAnywhereButHere,
}

/// A vault a root is kept at, as the occupant sees it (R13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerRootTarget {
    /// The handle the device's own enrolment gave the vault (`DEC-0068`).
    /// Local — never the blinded per-target id R14 requires on the wire.
    pub handle: String,
    pub label: Option<String>,
}

/// One member of a root, by AID (RFC-0038).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerRootMember {
    pub aid: String,
    /// Whether this is the person whose device this is. The daemon decides,
    /// like `RunnerPairedDevice::is_this_device` — a guest cannot recognise an
    /// AID it has no other way to know.
    pub is_you: bool,
}

/// One root, as the occupant sees it.
///
/// Deliberately narrower than the store's own `Root`: no key material, and no
/// per-path anything, because a root has no per-path anything (R12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerRoot {
    /// The store's local id for this root. Not shown to a person and never
    /// presented to infrastructure.
    pub id: String,
    /// The person's own word for it.
    pub name: String,
    pub members: Vec<RunnerRootMember>,
    pub targets: Vec<RunnerRootTarget>,
    pub residency: RunnerResidency,
    pub kept: RunnerKeeping,
    /// Where this root's tree resolves on disk.
    ///
    /// **Host-side only.** There is no guest accessor for it, for the reason a
    /// `directory` answers its label and never its path: a path the person
    /// chose is a durable identifier two guests could join on (RFC-0021, and
    /// `TASK-the-root-path-is-handed-to-the-guest`). It is here so the daemon
    /// can say, when it confines the runner, which trees the runner may open;
    /// `kotton-wasm` opens none of them.
    pub tree_path: String,
    /// Whether this root's tree is the one the occupant was handed at launch
    /// through its `files` grant (`files.preopens`) — the person's files on
    /// this machine, adopted in place by the store's first run.
    ///
    /// The host's word, from the store's own marker (`Root::adopts_the_mount`),
    /// so a surface finds that root by this and never by its name: it is
    /// *This PC* on a device whose first run was on or after 2026-09-24,
    /// *Personal* on one whose first run was before, and whatever the person
    /// has renamed it since (`TASK-this-pc-is-the-one-root-everyone-starts-with`).
    /// It is also the root `tree_path` is empty for: one tree, one door.
    #[serde(default)]
    pub granted: bool,
    /// Whether the occupant may **write** this root's tree, as the host decides
    /// it — the one fact both `roots.tree`'s handle and the runner's kernel
    /// profile read, so the two layers cannot disagree.
    ///
    /// **`false` for every root today, pending a ruling.** A root's boundary is
    /// its sharing boundary (RFC-0071 R12), so a person writes a root they are
    /// a member of — but the occupant is software, any installed app can be
    /// designated it, and three written rules say designation carries no data
    /// reach: RFC-0087 (*"The tier grants drawing and nothing else. No
    /// capability, no data reach."*), RFC-0069 (*"No code path reaches user
    /// data without a grant."*) and R12's own last sentence (*"a grant to
    /// software is not membership"*). Whether the occupant writes a root on its
    /// designation alone is an open design question, and a default that crosses
    /// the design does not go through by silence. `runner_roots` in `kuserd` sets this.
    ///
    /// `#[serde(default)]`, so an input written before the field existed reads
    /// as read-only — the side that crosses nothing.
    #[serde(default)]
    pub writable: bool,
}

/// One paired device, as the occupant sees it.
///
/// Deliberately narrower than `PairedNode`: no raw public key, no socket
/// addresses. The surface renders a name, a fingerprint and a date; handing it
/// the key material and the last-known addresses would be handing the guest an
/// account map it has no use for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerPairedDevice {
    /// The name a person chose, from the member record. `None` for a device
    /// that was paired without one — most of them — because the alternative
    /// source, `paired_nodes.id`, is an internal identifier.
    pub name: Option<String>,
    pub did: String,
    pub paired_at: i64,
    /// Whether this is the device the surface is running on. The daemon decides.
    pub is_this_device: bool,
    /// Whether it opens the person's files: an own device holding the data
    /// keys (`Posture::Full`), read from its member record. A vault and
    /// the gateway are paired and answer `false` — they carry and hold
    /// no root a person reads (RFC-0071 R13, R15) — and so does
    /// a row whose member record could not be read.
    ///
    /// `#[serde(default)]`, so a frame written before the field existed reads
    /// as `false` — the side that offers a hand-over to nothing.
    #[serde(default)]
    pub opens_your_files: bool,
}

/// One admitted browser, as the occupant sees it.
///
/// A name and two dates, and nothing else crosses: not the credential id the
/// daemon keys its sessions by, not the browser's public key, not a session
/// token. The surface draws a row and names the row back to revoke it; the
/// daemon resolves the name to the admission itself, so there is nothing here
/// a guest could hold on to or replay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerAdmittedBrowser {
    /// The label given at admission, e.g. `"iphone"`. Unique per person: it is
    /// the handle a revoke names.
    pub name: String,
    /// Unix seconds when the browser was admitted.
    pub admitted_at: i64,
    /// Unix seconds of its most recent visit; `None` until it returns.
    pub last_visit: Option<i64>,
}

/// The relay this device is paired with, as the occupant sees it.
///
/// Three named facts with a state each, never a sentence: a relay carries and
/// keeps nothing past delivery, so its name, whether it answered, and how much
/// of the fleet it carries for is the whole of what a person needs off the row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerRelay {
    /// The address it is reached by, without the scheme.
    pub name: String,
    /// Whether a reservation is held there now (RFC-0083 R6).
    pub reachable: bool,
    /// How many of this person's devices it carries for, counting this one.
    /// Only devices that have said they reserve there are counted.
    pub relays_for: u32,
}

/// A vault this device has enrolled, as the occupant sees it.
///
/// Deliberately narrower than the enrolment record: no cache directory, no key
/// format, no mount name. What is here is what a person reads off a row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerVault {
    /// The word the person saw when they enrolled it, where there was one.
    pub label: Option<String>,
    /// The relay it reserves at, as this device last learned it (RFC-0083 R5).
    pub through: Option<String>,
    /// What it holds, in the person's words.
    pub holds: String,
    /// Bytes held and bytes bought, as the vault last told this device.
    ///
    /// `None` rather than `0`, for the reason [`crate::ipc::SyncStatusResult`]'s
    /// `pending_changes` is an option: the capacity of a vault nobody has asked
    /// is not zero, and a number that says otherwise is the product
    /// misreporting itself.
    pub held_bytes: Option<u64>,
    pub bought_bytes: Option<u64>,
    /// Whether this device has a live connection to it right now.
    pub answering: bool,
    /// Whether this person holds the vault's operator credential — the vault
    /// is their own, and Settings lists it as *yours*, enrolled or not
    /// (`TASK-the-landlords-verbs-reach-the-desktop-over-the-wire`). Read from
    /// the sealed object the credential is kept in; nothing is dialled.
    #[serde(default)]
    pub yours: bool,
    /// The vault's name when [`Self::yours`] — the name its operator
    /// credential was minted under, which the landlord's vault verbs are
    /// spoken to. `Some` exactly when `yours` is true.
    #[serde(default)]
    pub vault_name: Option<String>,
    /// The name of the relay this person operates that their desktop told this
    /// vault to stand at, matched by the relay's key and never its URL
    /// (`TASK-the-desktop-tells-the-vault-which-relays-to-stand-at`) — what the
    /// relay's rule is read and set by. `None` when they operate no such relay.
    #[serde(default)]
    pub relay_name: Option<String>,
    /// Where this desktop told the vault to stand — the first relay of the set,
    /// at the address it was told — and when, in Unix seconds. `None` for a
    /// vault it told nothing, or one not its own
    /// (`TASK-settings-has-one-door-and-it-takes-a-code`, clause (3)).
    #[serde(default)]
    pub stands_at: Option<String>,
    #[serde(default)]
    pub told_at: Option<u64>,
}

/// What this device says about its own name and reach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerThisDevice {
    /// The name this device answers to on the person's own network.
    pub name: String,
    /// Whether a peer on the same network can reach this one without the relay
    /// carrying anything — read from where the peer listener actually bound.
    pub local_reach: bool,
}

/// What the desk may ask about identity, mirroring `interface identity`.
///
/// A separate enum from [`RunnerHostCall`] so that the whole of it is one list a reader can
/// finish. **None makes an identity, unlocks one or suggests a passphrase**: the compositor
/// asks for those on the daemon's behalf, before any runner is started.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum RunnerAuthVerb {
    /// Change what this device calls the one identity it holds. Empty clears
    /// it. Refused unless that person is unlocked.
    SetDisplayName { name: String },
    /// Ask which identity this device holds. Takes no argument: there is one
    /// answer, or the device has several identities and naming one would be
    /// picking for the person.
    ReadIdentity,
}

/// The identity a device holds, as the occupant sees it.
///
/// Narrower than `UserRecord`, which is the file this is read from: a `did`,
/// the day it was registered and the name the person goes by, and nothing else
/// the record grows later. The surface renders the name, a fingerprint and a
/// date.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerIdentity {
    /// The local account id: the directory under `users/`. **Carried, never
    /// drawn.** `owner` on a device enrolled before 2026-09-24; a minted value
    /// the person has never seen on one enrolled since
    /// (`TASK-the-name-the-welcome-asks-for-goes-nowhere`).
    pub user_id: String,
    /// What the desktop calls the person, if they have said. `None` on an
    /// older device and on an identity the CLI made, for which the surface
    /// draws its no-name fallbacks and offers to set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The canonical `did:kel` AID. Public by construction: it is the name
    /// other people's devices address this account by.
    pub did: String,
    /// Unix seconds when this identity was registered on this device.
    pub registered_at: i64,
}

/// Why an auth verb failed, as the daemon classified it.
///
/// Mirrors the WIT `auth-error` variant. It is spelled out on the wire rather
/// than flattened to a string because the *guest* branches on it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum RunnerAuthError {
    NoIdentity,
    /// The device holds several identities and the verb named none.
    ///
    /// Typed so that a surface wanting to say so has a case to match and not a
    /// sentence.
    SeveralIdentities,
    Daemon { message: String },
}

/// What a guest may ask of the surface interfaces, marshalled to the daemon.
///
/// One verb. `commit`, `close` and `raise` are effects on a surface the guest
/// already holds and ride the drained queues instead; only *getting* one needs
/// an answer.
// `Copy` was dropped when `SetTitle` arrived: the verb carries a `String` now, and
// nothing moved — every call site already passes it by value or by reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RunnerSurfaceVerb {
    /// Open an additional surface for this instance.
    ///
    /// The size is a request, as it is at launch: the compositor owns geometry
    /// and treats it as a maximum.
    Create {
        role: crate::surface::SurfaceRole,
        /// Which screen edge a `Panel` hangs from; `None` for every other role.
        /// An anchor the host places from, never a position the app names —
        /// see [`crate::surface::PanelEdge`].
        edge: Option<crate::surface::PanelEdge>,
        width: u32,
        height: u32,
    },
    /// Give a surface back (RFC-0087 stage 3c).
    ///
    /// **A call, not a queued effect, because the daemon's list is what answers
    /// it.** The instance's surfaces are counted against
    /// [`crate::surface::MAX_SURFACES_PER_INSTANCE`] on the daemon's side, so a
    /// close that had not reached the daemon yet would leave an app that gave
    /// up a window still holding it as far as the cap is concerned — and a
    /// desktop that opens and closes windows all day would run out.
    ///
    /// It was a stub until stage 3c: `surface.close` logged and returned `ok`,
    /// so the WIT said an app could give a surface back and nothing did. That
    /// went unnoticed while every app had exactly one surface it never wanted
    /// to be rid of.
    Close { surface: crate::surface::SurfaceHandle },
    /// Ask again for a size on a surface this instance already holds — the
    /// guest's `surface.request-size`.
    ///
    /// **Real since `TASK-the-dock-is-its-pill-and-the-band-beside-it-is-nothing`;
    /// a stub before it.** The WIT has carried `request-size` since stage 1 and
    /// `KuidRequest::SurfaceResize` has existed the whole time with nothing
    /// sending it, so the promise that an app could ask again was a promise
    /// nothing kept. The dock is what needed it: a bottom panel's surface is now
    /// the width it asked for, and the width its items need is something the
    /// shell knows only after it has laid them out — so the size at creation
    /// cannot be the last word.
    ///
    /// **A call, not a queued effect, because the daemon's list is what answers
    /// it** — the same reason [`Self::Close`] is one. The surface is resolved
    /// against this instance's own surfaces before anything is forwarded, so a
    /// handle the runner got wrong is refused here rather than resized in the
    /// compositor. `raise` queues because it names nothing the daemon holds; this
    /// does.
    ///
    /// The size is a request, exactly as it is at `Create`. The compositor owns
    /// geometry, clamps it to the output, and may answer with nothing happening.
    Resize {
        surface: crate::surface::SurfaceHandle,
        width: u32,
        height: u32,
    },
    /// Say what one of this instance's surfaces is about — the guest's
    /// `surface.set-title`.
    ///
    /// **A call, not a queued effect, for the reason [`Self::Close`] and
    /// [`Self::Resize`] are**: the surface is resolved against this instance's
    /// own surfaces before anything is forwarded, so a handle the runner got
    /// wrong is refused here rather than retitling somebody else's window. It is
    /// also where the string is *cut* to
    /// [`crate::surface::MAX_TITLE_CHARS`] — the daemon holds the bound, because
    /// the daemon is the first process on this path a confined one cannot be.
    ///
    /// What happens to the text after that is the host's whole answer: it is
    /// drawn in the host's chrome, in the host's font and ink, in the position
    /// the host chose. The guest supplies characters and nothing else, which is
    /// what keeps a title from being a place to draw a second system.
    SetTitle {
        surface: crate::surface::SurfaceHandle,
        title: String,
    },
    /// Every open `Window` surface, as the designated app is told about them
    /// (RFC-0087 stage 3b).
    ///
    /// Answered rather than pushed, for the reason `Create` is: the guest is
    /// holding the call, and what it gets back has to be built on the daemon's
    /// side — the ids in it are minted for *this* instance out of a list only
    /// the daemon holds. A push would need an export the designated world alone
    /// carries, and the two worlds' exports are identical by construction (see
    /// `core/wasm`'s bindgen note).
    ///
    /// A frame naming this verb from an undesignated instance is a bug in the
    /// confinement boundary, exactly as a `Background` create is: the interface
    /// that can ask is not in an ordinary app's linker.
    ListWindows,
    /// The designated app asks that a window it was listed be brought to the
    /// front, restoring it first if the person had minimised it.
    ///
    /// The id is the one **this instance** was given in [`Self::ListWindows`].
    /// It is resolved against that instance's own list, so an id it was never
    /// given names nothing and the answer is an error rather than another app's
    /// window. What happens then is `kuid`'s: this is the same ask
    /// `surface.raise` makes, on behalf of a window the asker does not hold.
    RaiseWindow { window: u64 },
}

/// The daemon's answer to a [`RunnerHostCall`].
///
/// Errors are carried as strings rather than typed variants: the runner's only
/// job is to hand them back to the guest as its world's error type, and keeping
/// the wire shape flat avoids duplicating the error taxonomy in a third place.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum RunnerHostReply {
    /// The identity this device holds.
    AuthIdentityRead { identity: RunnerIdentity },
    /// The display name was changed.
    AuthDisplayNameSet,
    /// An auth verb failed, classified.
    AuthFailed { error: RunnerAuthError },
    /// The device roster.
    Devices { devices: Vec<RunnerPairedDevice> },
    /// The browsers admitted for this person, oldest first.
    Browsers { browsers: Vec<RunnerAdmittedBrowser> },
    /// The relay this device is paired with, `None` when none is named.
    NetworkRelay { relay: Option<RunnerRelay> },
    /// Every vault this device has enrolled.
    NetworkVaults { vaults: Vec<RunnerVault> },
    /// This device's own name and local reachability.
    NetworkDevice { device: RunnerThisDevice },
    /// Every relay this person runs.
    NetworkOperatedRelays { relays: Vec<RunnerOperatedRelay> },
    /// A network readout failed; the message is shown to the guest.
    NetworkFailed { message: String },
    /// The bytes of a file in the range asked for, answering
    /// [`RunnerFileVerb::Read`].
    FileContent {
        #[serde(with = "crate::base64_bytes")]
        data: Vec<u8>,
    },
    /// A verb that changes something, and answers nothing else, was done.
    FileDone,
    /// A page of a directory's children, answering [`RunnerFileVerb::List`].
    /// `more` says that others come after the last of `entries`: a page can
    /// stop short of its `limit`, before the reply would be over the daemon's
    /// cap on its length.
    FileEntries {
        entries: Vec<RunnerDirEntry>,
        more: bool,
    },
    /// A page of the files deleted and still kept, answering
    /// [`RunnerFileVerb::ListDeleted`]. `more` is as [`Self::FileEntries`]' is.
    FileDeleted {
        entries: Vec<RunnerDeletedEntry>,
        more: bool,
    },
    /// The ids of the files that were left as they were, answering
    /// [`RunnerFileVerb::PutBack`]: the place of each is taken, or it is no
    /// longer kept. The rest were put back.
    FilesLeft { ids: Vec<String> },
    /// What a path names, answering [`RunnerFileVerb::Kind`]; `None` is nothing.
    FileKind { kind: Option<RunnerPathKind> },
    /// The instance's transfer, answering [`RunnerInstanceVerb::TransferStatus`]; `None` where it has
    /// asked for none.
    FileTransfer { transfer: Option<RunnerTransfer> },
    /// The files the instance asked to open outside, in the order it asked, answering
    /// [`RunnerInstanceVerb::OutsideStatus`]. At most [`OUTSIDE_TOLD_MAX`].
    FilesOutside { files: Vec<RunnerOutsideFile> },
    /// Whether an open was cut short, answering [`RunnerInstanceVerb::OutsideCutShort`]. Nothing of which.
    FilesOutsideCutShort { cut_short: bool },
    /// The drives this instance reaches, in the order each came to this device, answering
    /// [`RunnerInstanceVerb::Drives`].
    FileDrives { drives: Vec<RunnerDrive> },
    /// The drives that wait to be added on this device, answering
    /// [`RunnerInstanceVerb::AvailableDrives`].
    FileAvailable { drives: Vec<RunnerAvailableDrive> },
    /// What a drive is, answering [`RunnerFileVerb::Drive`].
    FileDrive { facts: RunnerDriveFacts },
    /// A `files` verb was refused or failed; the message is shown to the guest.
    FileFailed { message: String },
    /// The daemon minted and opened a surface; this is its handle.
    ///
    /// The runner turns it into a `resource` in the asking guest's own table and
    /// the value never goes back the other way — the guest holds the resource,
    /// never the handle, so there is nothing for it to forge from.
    SurfaceCreated { handle: crate::surface::SurfaceHandle },
    /// The surface named by [`RunnerSurfaceVerb::Close`] is closed and is no
    /// longer counted against this instance.
    SurfaceReleased,
    /// The size asked for by [`RunnerSurfaceVerb::Resize`] was forwarded to the
    /// compositor.
    ///
    /// It says the ask reached the display server, not that a surface changed
    /// size: geometry is `kuid`'s and it may answer nothing, which is not an
    /// error. The same sentence [`Self::SurfaceRaised`] carries, for the same
    /// reason.
    SurfaceResized,
    /// The title asked for by [`RunnerSurfaceVerb::SetTitle`] was recorded and
    /// forwarded to the compositor.
    ///
    /// It says the daemon took the string, not that any pixels changed — the
    /// bar is redrawn by `kuid` when `kuid` gets to it, which is the same
    /// sentence [`Self::SurfaceResized`] carries. It also does not say the
    /// string arrived whole: a title past
    /// [`crate::surface::MAX_TITLE_CHARS`] is cut, and the guest is not told,
    /// because how long the host's bar can be is not the guest's business.
    SurfaceTitled,
    /// The surface was not created, and the message is shown to the guest.
    ///
    /// The one reachable reason is the per-instance cap
    /// ([`crate::surface::MAX_SURFACES_PER_INSTANCE`]), which is a resource
    /// bound rather than an authority check: a guest that may not create a
    /// `Background` has no interface to ask on, so it never arrives here.
    SurfaceFailed { message: String },
    /// The window list, in the host's words, with ids minted for the asking
    /// instance (RFC-0087 stage 3b).
    ///
    /// Front-most last, which is the order the compositor paints in, so a dock
    /// can show the stack without being told what the stack means.
    SurfaceWindows { windows: Vec<crate::surface::WindowView> },
    /// The raise was forwarded to the compositor.
    ///
    /// It says the ask reached the display server, not that a window moved:
    /// stacking is `kuid`'s and it may answer nothing, which is not an error
    /// (`surface.raise` says the same).
    SurfaceRaised,
    /// A device verb failed; the message is shown to the guest.
    ///
    /// One error type, unlike auth's taxonomy, because the guest has nothing to
    /// branch on: there is no "ask again" arm for a revoke that did not happen.
    DeviceFailed { message: String },
}

// A reply that answers a call it was not sent for is named to the guest, never
// printed: the runner's ports say which variant came and nothing of what it held.
variant_names!(RunnerHostReply {
    AuthIdentityRead, AuthDisplayNameSet,
    AuthFailed, Devices, Browsers, DeviceFailed, NetworkRelay, NetworkVaults, NetworkDevice,
    NetworkOperatedRelays, NetworkFailed, FileContent, FileDone, FileEntries, FileDeleted, FilesLeft, FileKind,
    FileTransfer, FilesOutside, FilesOutsideCutShort, FileDrives, FileAvailable, FileDrive, FileFailed, SurfaceCreated, SurfaceReleased, SurfaceResized, SurfaceTitled, SurfaceFailed,
    SurfaceWindows, SurfaceRaised,
});

/// One app a running guest asked the host to open, and what it asked for it to
/// be opened on.
///
/// A record rather than a tuple because it crosses the runner's stdio boundary:
/// `(String, Option<String>, Vec<(String, String)>)` in a JSON frame is three
/// positions a reader has to count, and the third one is the interesting one.
///
/// **`args` is what the caller *asked* for, not what the launched app receives.**
/// The host composes the real launch arguments and drops every key it authors
/// itself — who the app is running as, and which screen a shell opens on — in
/// `guest_launch_args` (`core/app/src/daemon/apps.rs`). The pen principle: the
/// confined thing names what it wants, the host writes what actually happens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchRequest {
    /// The app to open, by NSID.
    pub app_nsid: String,
    /// What to put in the title bar of a freshly opened window.
    #[serde(default)]
    pub name: Option<String>,
    /// Launch arguments the caller asked for. Empty for `apps::launch`, which
    /// carries none; the conventional key from `apps::launch-with-args` is
    /// `"path"`, relative to the *launched* app's own granted root.
    #[serde(default)]
    pub args: Vec<(String, String)>,
}

/// One rendered patch and the surface it is for (RFC-0087 stage 2).
///
/// **The handle is what makes a patch stream per-surface.** Until 2026-09-18
/// this wire carried a bare `Vec<u8>` and the daemon routed every patch to the
/// instance's one surface — `AppHost::surface_of`, the reverse lookup stage 1
/// left behind as *"the one assumption stage 2 has to revisit"*. The SDK's
/// render path already took its surface as an argument; this wire did not, so
/// an instance with two surfaces would have painted both of them onto the
/// first.
///
/// The guest cannot write a handle it was not given: `commit` is a method on a
/// `resource` it holds, and the host reads the handle off its own table entry
/// (`SurfaceEntry`). So the daemon forwards this without an ownership check,
/// for the same reason it forwards a raise without one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfacePatch {
    /// Which of the instance's surfaces this patch paints.
    pub surface: crate::surface::SurfaceHandle,
    /// Format: first byte is version (`0x01` = full HTML string, `0x02` =
    /// Dioxus mutation batch). Base64 on the wire, as a file's bytes are, so
    /// that a frame decodes to no more patch than it is long.
    #[serde(with = "crate::base64_bytes")]
    pub patch: Vec<u8>,
}

/// Output JSON written by `kotton-runner` to stdout after handling an op.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum RunnerOutput {
    /// Successful launch. `patches` contains surface patches committed during `on-launch`.
    Launched {
        #[serde(default)]
        patches: Vec<SurfacePatch>,
        /// Apps the guest requested to launch via `apps::launch` or
        /// `apps::launch-with-args`.
        #[serde(default)]
        launches: Vec<LaunchRequest>,
        /// Surfaces the guest asked to be raised (RFC-0087).
        #[serde(default)]
        raises: Vec<crate::surface::SurfaceHandle>,
    },
    /// A message was delivered and the app optionally committed surface patches.
    MessageHandled {
        #[serde(default)]
        patches: Vec<SurfacePatch>,
        /// Apps the guest requested to launch via `apps::launch` or
        /// `apps::launch-with-args`.
        #[serde(default)]
        launches: Vec<LaunchRequest>,
        /// Surfaces the guest asked to be raised (RFC-0087).
        #[serde(default)]
        raises: Vec<crate::surface::SurfaceHandle>,
    },
    /// An input event was delivered and the app optionally re-rendered.
    InputHandled {
        #[serde(default)]
        patches: Vec<SurfacePatch>,
        /// Apps the guest requested to launch via `apps::launch` or
        /// `apps::launch-with-args`.
        #[serde(default)]
        launches: Vec<LaunchRequest>,
        /// Surfaces the guest asked to be raised (RFC-0087).
        ///
        /// A queued effect, like `launches` and for the same reason: `raise` is
        /// a request with no answer the guest waits for, so it rides out with
        /// the result rather than blocking the call. The handle is one the
        /// guest *holds* — it has no way to write a handle it was not given —
        /// so the daemon forwards it without an ownership check.
        #[serde(default)]
        raises: Vec<crate::surface::SurfaceHandle>,
        /// The one transfer the app asked for, if it did. No other answer has this field, so an ask
        /// can arrive only in answer to an input.
        #[serde(default)]
        transfer: Option<RunnerTransferAsk>,
        /// The one file the app asked to open outside, if it did. An open is not a transfer, so an
        /// answer may have both.
        #[serde(default)]
        outside: Option<RunnerOutsideAsk>,
        /// The one card about a drive the app asked for, if it did.
        #[serde(default)]
        drive_card: Option<RunnerDriveCardAsk>,
    },
    /// `on-surface-error` completed (fire-and-forget; no patches expected).
    SurfaceErrorHandled,
    /// The runner is **blocked** on the daemon: an app called a host capability
    /// the runner deliberately does not hold.
    ///
    /// Not a terminal frame. The daemon must answer with a
    /// [`RunnerOp::HostReply`] on stdin; the runner then resumes the guest and
    /// eventually emits a terminating result.
    HostCall { call: RunnerHostCall },
    /// The op failed. `message` is a human-readable error string, written by
    /// the app's code the runner ran: another party's text, which the daemon
    /// prints as data and to a bounded length (`crate::note::quoted_cut`).
    Error { message: String },
}

// A frame the daemon did not ask for is named, never printed: which result
// came and nothing of what it held.
variant_names!(RunnerOutput {
    Launched, MessageHandled, InputHandled, SurfaceErrorHandled, HostCall, Error,
});

/// The bytes one frame from the runner may be, its newline included, where it carries a file an
/// app writes. The file crosses in base64, so the largest is just under 48 MiB.
pub const WRITE_FRAME_MAX: usize = 64 * 1024 * 1024;

/// The bytes one frame from the runner may be where it answers a launch, a message or an input.
/// It holds what a call may queue at its most, which is just under it: the patches in base64, and
/// the launches and the paths of a copy in the longest form JSON gives them.
pub const ANSWER_FRAME_MAX: usize = 24 * 1024 * 1024;

/// The bytes any other frame from the runner may be. The longest it has to hold are paths, a
/// title and an error's words.
pub const CALL_FRAME_MAX: usize = 1024 * 1024;

/// How much of a frame [`RunnerOutput::frame_max_of`] reads: more than the longest beginning it
/// knows.
pub const FRAME_HEAD: usize = 128;

impl RunnerOutput {
    /// The most bytes this frame may be, its newline included.
    pub fn frame_max(&self) -> usize {
        match self {
            Self::HostCall {
                call: RunnerHostCall::Files { verb: RunnerFileVerb::Write { .. } | RunnerFileVerb::Replace { .. }, .. },
            } => WRITE_FRAME_MAX,
            Self::Launched { .. } | Self::MessageHandled { .. } | Self::InputHandled { .. } => ANSWER_FRAME_MAX,
            Self::SurfaceErrorHandled | Self::HostCall { .. } | Self::Error { .. } => CALL_FRAME_MAX,
        }
    }

    /// [`Self::frame_max`] of the frame that begins with `head`, read before the rest of it is.
    ///
    /// The names of a frame's kind are the first thing in it, because a tagged enum is written
    /// tag first. A frame that begins any other way is held to the least of the caps, so what a
    /// runner says of a frame can only be what the frame is then decoded as.
    pub fn frame_max_of(head: &[u8]) -> usize {
        const WRITES: [&[u8]; 2] = [
            br#"{"result":"host_call","call":{"call":"files","verb":{"verb":"write","#,
            br#"{"result":"host_call","call":{"call":"files","verb":{"verb":"replace","#,
        ];
        const ANSWERS: [&[u8]; 3] =
            [br#"{"result":"launched","#, br#"{"result":"message_handled","#, br#"{"result":"input_handled","#];
        const { assert!(WRITES[0].len() <= FRAME_HEAD && WRITES[1].len() <= FRAME_HEAD) };
        if WRITES.iter().any(|write| head.starts_with(write)) {
            WRITE_FRAME_MAX
        } else if ANSWERS.iter().any(|answer| head.starts_with(answer)) {
            ANSWER_FRAME_MAX
        } else {
            CALL_FRAME_MAX
        }
    }
}

#[cfg(test)]
mod outside_tests {
    use super::*;
    use serde_json::json;

    /// A kind is opened outside only where it is on the list. What a computer runs, or opens as a page
    /// with script, is not, and neither is a name with no kind.
    #[test]
    fn a_kind_that_is_not_listed_is_not_opened_outside() {
        for path in ["/a.docx", "/trip/IMG.JPG", "/a.tar.pdf", "/.kept/a.mp4"] {
            assert!(is_opened_outside(path), "{path}");
        }
        for path in [
            "/", "", "/a", "/pdf", "/.pdf", "/a.pdf/", "/a.pdf/b", "/a.", "/a.pdf.", "/a.pdf ", "/a.pdf\u{202e}", "/a.docm", "/a.doc", "/a.odt", "/a.ods", "/a.odp",
            "/a.exe", "/a.pdf.exe", "/a.bat", "/a.cmd", "/a.ps1", "/a.sh", "/a.py", "/a.js", "/a.vbs", "/a.lnk", "/a.url", "/a.desktop",
            "/a.command", "/a.app", "/a.jar", "/a.msi", "/a.scr", "/a.html", "/a.htm", "/a.xhtml", "/a.svg", "/a.xml", "/a.zip",
        ] {
            assert!(!is_opened_outside(path), "{path}");
        }
    }

    #[test]
    fn the_ask_for_what_waits_and_its_reply_are_these_bytes() {
        let ask = RunnerInstanceVerb::AvailableDrives;
        assert_eq!(serde_json::to_value(&ask).unwrap(), json!({ "verb": "available_drives" }));
        assert_eq!(serde_json::from_value::<RunnerInstanceVerb>(json!({ "verb": "available_drives" })).unwrap(), ask);
        let drive = RunnerAvailableDrive { number: 3, name: "personal".into(), kept_by: RunnerKeeperKind::OwnComputer, keeper: Some("Study".into()) };
        let wire = json!({ "number": 3, "name": "personal", "kept_by": "own_computer", "keeper": "Study" });
        let reply = serde_json::to_value(RunnerHostReply::FileAvailable { drives: vec![drive.clone()] }).unwrap();
        assert_eq!(reply["drives"], json!([wire]), "{reply}");
        let RunnerHostReply::FileAvailable { drives } = serde_json::from_value(reply).unwrap() else { panic!("the reply did not arrive as itself") };
        assert_eq!(drives, [drive]);
    }

    /// **The frame of an ask for a card about a drive holds which card and at most a drive's number**:
    /// one with any text beside is read without it.
    #[test]
    fn a_card_ask_holds_a_kind_and_a_number_and_no_text() {
        use RunnerDriveCardAsk::{Add, NewDrive, Settings};
        for (ask, wire) in [
            (NewDrive, json!({ "card": "new_drive" })),
            (Settings { drive: 3 }, json!({ "card": "settings", "drive": 3 })),
            (Add { drive: 3 }, json!({ "card": "add", "drive": 3 })),
        ] {
            let answer = RunnerOutput::InputHandled { patches: vec![], launches: vec![], raises: vec![], transfer: None, outside: None, drive_card: Some(ask) };
            assert_eq!(serde_json::to_value(answer).unwrap()["drive_card"], wire);
            let mut named = wire;
            named["name"] = json!("Letters");
            assert_eq!(serde_json::from_value::<RunnerDriveCardAsk>(named).unwrap(), ask);
        }
        serde_json::from_value::<RunnerDriveCardAsk>(json!({ "card": "settings", "drive": "Letters" })).unwrap_err();
    }

    /// The ask, the three verbs and their answers, as they are on the wire.
    #[test]
    fn what_is_asked_of_a_file_open_outside_crosses_as_written() {
        let path = || "/notes/a.docx".to_owned();
        let asked = RunnerOutput::InputHandled {
            patches: vec![],
            launches: vec![],
            raises: vec![],
            transfer: None,
            outside: Some(RunnerOutsideAsk { drive: 3, path: path() }),
            drive_card: None,
        };
        assert_eq!(serde_json::to_value(asked).unwrap()["outside"], json!({ "drive": 3, "path": path() }));
        let instance = |verb| RunnerHostCall::Instance { verb };
        for (call, wire) in [
            (
                RunnerHostCall::Files { verb: RunnerFileVerb::CloseOutside { path: path() }, drive: 3 },
                json!({ "call": "files", "drive": 3, "verb": { "verb": "close_outside", "path": path() } }),
            ),
            (instance(RunnerInstanceVerb::OutsideStatus), json!({ "call": "instance", "verb": { "verb": "outside_status" } })),
            (instance(RunnerInstanceVerb::OutsideCutShort), json!({ "call": "instance", "verb": { "verb": "outside_cut_short" } })),
        ] {
            assert_eq!(serde_json::to_value(&call).unwrap(), wire);
            assert_eq!(serde_json::from_value::<RunnerHostCall>(wire).unwrap(), call);
        }
        let cut_short = serde_json::to_value(RunnerHostReply::FilesOutsideCutShort { cut_short: true }).unwrap();
        assert_eq!(cut_short, json!({ "reply": "files_outside_cut_short", "cut_short": true }));
        for (state, wire) in [
            (RunnerOutsideState::Asking, "asking"),
            (RunnerOutsideState::NotOpened, "not_opened"),
            (RunnerOutsideState::Open, "open"),
            (RunnerOutsideState::Saving, "saving"),
            (RunnerOutsideState::Closed, "closed"),
            (RunnerOutsideState::NotRemoved, "not_removed"),
        ] {
            let file = RunnerOutsideFile { drive: 3, path: path(), state, saves: 2, kept_before: true, beside: Some("a (2).docx".into()), trouble: None };
            let wire = json!({
                "drive": 3, "path": path(), "state": wire, "saves": 2, "kept_before": true, "beside": "a (2).docx", "trouble": null,
            });
            assert_eq!(serde_json::to_value(&file).unwrap(), wire);
            assert_eq!(serde_json::from_value::<RunnerOutsideFile>(wire).unwrap(), file);
        }
    }
}

#[cfg(test)]
mod frame_max_tests {
    use super::*;

    /// **A frame's cap is read from its first bytes as it is from the frame**, for each kind a
    /// runner writes.
    #[test]
    fn the_cap_of_a_frame_is_in_its_first_bytes() {
        let files = |verb| RunnerOutput::HostCall { call: RunnerHostCall::Files { verb, drive: u32::MAX } };
        let path = || "write".to_owned();
        for (output, max) in [
            (files(RunnerFileVerb::Write { path: path(), data: vec![7; 500] }), WRITE_FRAME_MAX),
            (files(RunnerFileVerb::Replace { path: path(), data: vec![7; 500] }), WRITE_FRAME_MAX),
            (files(RunnerFileVerb::Read { path: path(), offset: 0, length: 1 }), CALL_FRAME_MAX),
            (files(RunnerFileVerb::PutBack { asks: vec![RunnerPutBackAsk { id: path(), other_name: Some(path()) }] }), CALL_FRAME_MAX),
            (files(RunnerFileVerb::Kind { path: path() }), CALL_FRAME_MAX),
            (RunnerOutput::Launched { patches: vec![], launches: vec![], raises: vec![] }, ANSWER_FRAME_MAX),
            (RunnerOutput::MessageHandled { patches: vec![], launches: vec![], raises: vec![] }, ANSWER_FRAME_MAX),
            (RunnerOutput::InputHandled { patches: vec![], launches: vec![], raises: vec![], transfer: None, outside: None, drive_card: None }, ANSWER_FRAME_MAX),
            (RunnerOutput::SurfaceErrorHandled, CALL_FRAME_MAX),
            (RunnerOutput::Error { message: "a".repeat(500) }, CALL_FRAME_MAX),
        ] {
            let frame = serde_json::to_vec(&output).unwrap();
            assert_eq!(output.frame_max(), max, "{}", output.name());
            assert_eq!(RunnerOutput::frame_max_of(&frame[..frame.len().min(FRAME_HEAD)]), max, "{}", output.name());
        }
        let reordered = br#"{"patches":[],"result":"launched"}"#;
        assert_eq!(RunnerOutput::frame_max_of(reordered), CALL_FRAME_MAX);
    }
}

#[cfg(test)]
mod what_a_world_has_tests {
    use super::*;

    /// **A frame naming a call no world has does not decode**, nor an op or a result that
    /// no runner serves, whatever the frame carries. Beside each is one of the same shape
    /// that does, so it is the name that is refused.
    #[test]
    fn a_frame_naming_what_no_world_has_is_refused() {
        let call = |call: serde_json::Value| {
            serde_json::from_value::<RunnerOutput>(serde_json::json!({ "result": "host_call", "call": call }))
        };
        let verb = |name: &str, verb: serde_json::Value| call(serde_json::json!({ "call": name, "verb": verb }));
        verb("devices", serde_json::json!({ "verb": "list_devices" })).expect("the desk's own call decodes");
        call(serde_json::json!({ "call": "files", "drive": 0, "verb": { "verb": "kind", "path": "/a" } })).expect("a files call decodes");
        assert!(verb("files", serde_json::json!({ "verb": "kind", "path": "/a" })).is_err(), "a files call that names no drive decodes");

        for (name, body) in [
            ("infer", serde_json::json!({ "verb": "models" })),
            ("messages", serde_json::json!({ "verb": "poll_inbox" })),
            ("contacts", serde_json::json!({ "verb": "list" })),
            ("joining", serde_json::json!({ "verb": "cancel" })),
            ("records", serde_json::json!({ "verb": "list", "root": "r", "nsid": "n" })),
            ("landlord", serde_json::json!({ "verb": "people", "vault": "v" })),
            ("operators", serde_json::json!({ "verb": "read" })),
            ("grants", serde_json::json!({ "verb": "opens_files" })),
            ("devices", serde_json::json!({ "verb": "revoke_device", "did": "d" })),
            ("devices", serde_json::json!({ "verb": "revoke_browser", "name": "n" })),
        ] {
            assert!(verb(name, body.clone()).is_err(), "`{name}` {body} decodes");
        }
        for body in [
            serde_json::json!({ "call": "net_request", "request": { "method": "GET", "url": "u", "headers": [], "body": [] } }),
            serde_json::json!({ "call": "quarantine_write", "key": "k", "content": [] }),
            serde_json::json!({ "call": "quarantine_read_own", "key": "k" }),
            serde_json::json!({ "call": "quarantine_list_own", "prefix": "p" }),
            serde_json::json!({ "call": "kept", "nsid": "n" }),
            serde_json::json!({ "call": "files", "drive": 0, "verb": { "verb": "logged", "path": "/a" } }),
        ] {
            assert!(call(body.clone()).is_err(), "{body} decodes");
        }
        serde_json::from_str::<RunnerOutput>(r#"{"result":"surface_error_handled"}"#).expect("a result decodes");
        assert!(serde_json::from_str::<RunnerOutput>(r#"{"result":"fetched","wrote":[]}"#).is_err());
        serde_json::from_str::<RunnerOp>(r#"{"op":"terminate"}"#).expect("an op decodes");
        assert!(serde_json::from_str::<RunnerOp>(r#"{"op":"fetch","config":[]}"#).is_err());
    }
}

#[cfg(test)]
mod file_frame_tests {
    use super::*;

    /// A file's bytes cross the runner wire as base64, both ways, and come back
    /// byte for byte — including bytes that are not text.
    ///
    /// A bare `Vec<u8>` in JSON is an array of numbers, about four times the
    /// size of the file; every save the editor makes and every read the file
    /// browser makes now crosses this pipe, so the encoding is not cosmetic.
    #[test]
    fn a_files_frame_carries_its_bytes_as_base64_and_round_trips() {
        let data: Vec<u8> = (0u8..=255).collect();
        let call = RunnerHostCall::Files {
            verb: RunnerFileVerb::Write {
                path: "/notes/a.md".to_string(),
                data: data.clone(),
            },
            drive: 0,
        };
        let json = serde_json::to_string(&call).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            v["verb"]["data"].is_string(),
            "the bytes are not a base64 string on the wire: {json}"
        );
        assert_eq!(serde_json::from_str::<RunnerHostCall>(&json).unwrap(), call);

        let reply = RunnerHostReply::FileContent { data };
        let json = serde_json::to_string(&reply).unwrap();
        assert!(json.len() < 2 * 256 + 64, "a 256-byte read took {} bytes", json.len());
        match serde_json::from_str::<RunnerHostReply>(&json).unwrap() {
            RunnerHostReply::FileContent { data: back } => {
                assert_eq!(back, (0u8..=255).collect::<Vec<u8>>())
            }
            other => panic!("expected FileContent, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod secret_debug_tests {
    //! **No secret the runner wire carries prints through `Debug`.** Every
    //! enum here derives it, and the daemon formats a frame it could not
    //! service into the error that drops the instance, so every field that
    //! holds a code that admits is [`SecretText`]: the
    //! plain string on the wire, `<redacted>` in a `{:?}`. What a guest is
    //! shown of a reply it was not owed is narrower still: its `name()`.

    use super::*;
    use crate::ipc::SecretText;

    const WORDS: &str = "ember-tundra-sapphire";

    fn s(text: &str) -> SecretText {
        SecretText::new(text)
    }

    /// `value` prints `<redacted>` and not `secret`, and its JSON still
    /// carries `secret` as it was written.
    fn hides<T: std::fmt::Debug + Serialize>(value: &T, secret: &str) {
        let printed = format!("{value:?}");
        let wire = serde_json::to_string(value).unwrap();
        assert!(!printed.contains(secret), "{secret:?} prints in {printed}");
        let on_wire = serde_json::to_string(secret).unwrap();
        assert!(wire.contains(&on_wire), "{secret:?} is not on the wire as written: {wire}");
        assert!(printed.contains("<redacted>"), "{printed}");
    }

    /// **No frame on this wire makes an identity, unlocks one or suggests a passphrase**, and
    /// what refuses one that asks says nothing it carried.
    #[test]
    fn no_frame_makes_or_unlocks_an_identity() {
        for verb in [
            r#"{"verb":"unlock","passphrase":"velvet-orchard-4417"}"#,
            r#"{"verb":"unlock_with_pin","user_id":"alice","pin":"velvet-orchard-4417"}"#,
            r#"{"verb":"create_identity","passphrase":"velvet-orchard-4417","display_name":"Ana"}"#,
            r#"{"verb":"suggest_credential"}"#,
        ] {
            let refused = serde_json::from_str::<RunnerHostCall>(&format!(r#"{{"call":"auth","verb":{verb}}}"#));
            let refused = refused.expect_err(verb).to_string();
            assert!(!refused.contains("4417"), "{refused}");
        }
        let kept = r#"{"call":"auth","verb":{"verb":"read_identity"}}"#;
        assert!(serde_json::from_str::<RunnerHostCall>(kept).is_ok(), "or nothing above says anything");
    }

    #[test]
    fn no_code_that_admits_prints_on_the_runner_wire() {
        hides(&RunnerPairingState::Advertising { code: s(WORDS) }, WORDS);
    }

    /// A variant's name is its identifier and carries nothing of its fields:
    /// the content, the secret and the handle a reply holds are all absent.
    #[test]
    fn a_reply_is_named_without_anything_it_holds() {
        let read = RunnerHostReply::FileContent { data: b"meet me at the harbour".to_vec() };
        assert_eq!(read.name(), "FileContent");
        let failed = RunnerAuthError::Daemon { message: "meet me at the harbour".into() };
        assert_eq!(RunnerHostReply::AuthFailed { error: failed }.name(), "AuthFailed");
        assert_eq!(RunnerHostReply::FileDone.name(), "FileDone");
        assert_eq!(RunnerOp::Message { msg: "{\"secret\":1}".into() }.name(), "Message");
        assert_eq!(RunnerOp::Terminate.name(), "Terminate");
    }

    /// The JSON a guest and a runner from before this change read is the JSON
    /// they read now: `SecretText` is transparent, so the frame decodes from
    /// the plain string it always was.
    #[test]
    fn a_secret_decodes_from_the_plain_string_it_always_was() {
        let state: RunnerPairingState =
            serde_json::from_str(&format!(r#"{{"state":"advertising","code":"{WORDS}"}}"#)).unwrap();
        assert_eq!(state, RunnerPairingState::Advertising { code: s(WORDS) });
    }

    /// The rule for a field not written yet: one named for a secret is
    /// `SecretText`, or this names it. Read from this file's own source,
    /// skipping its test modules (each a `#[cfg(test)]` through the `}` that
    /// closes it at the margin), because the runner wire has no recorded
    /// surface.
    ///
    /// `value` is here though no field on this wire has the name: one added later is
    /// asked the same question rather than passed by default.
    #[test]
    fn every_runner_field_named_for_a_secret_is_secret_text() {
        const SECRET_NAMES: [&str; 10] = [
            "passphrase", "pin", "token", "credential", "code", "invite", "recovery_key", "share_hex", "secret",
            "value",
        ];
        let mut in_tests = false;
        let wire = include_str!("runner.rs").lines().filter(|line| {
            if *line == "#[cfg(test)]" {
                in_tests = true;
            } else if in_tests && *line == "}" {
                in_tests = false;
                return false;
            }
            !in_tests
        });
        let mut plain = Vec::new();
        let mut seen = 0;
        for line in wire.map(str::trim).filter(|l| !l.starts_with("//")) {
            for (at, _) in line.match_indices(": ") {
                let name = line[..at].rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap_or("");
                if !SECRET_NAMES.contains(&name) {
                    continue;
                }
                let ty = line[at + 2..].split([',', '}']).next().unwrap_or("").trim();
                seen += 1;
                if !ty.contains("SecretText") {
                    plain.push(format!("{name}: {ty}"));
                }
            }
        }
        assert_eq!(seen, 1, "the source names {seen} secret-named fields; a field added, renamed or removed changes this count, so change it here on purpose");
        assert!(plain.is_empty(), "runner fields that print a secret through Debug: {plain:?}");
    }
}

#[cfg(test)]
mod operated_relay_tests {
    use super::*;

    /// **A relay's card carries `no_key` only when it has a sentence to say**:
    /// an empty field is left off the wire, so a card that names its key
    /// encodes as it did before the field, and a card without the field still
    /// decodes; one whose kept key names no key carries it (kottonllc/kotton#605).
    #[test]
    fn a_relays_card_leaves_no_key_off_the_wire_when_empty() {
        let card = RunnerOperatedRelay {
            name: "gate".to_owned(),
            key: Some("00".repeat(32)),
            address: "http://203.0.113.9:7700".to_owned(),
            standing: vec!["kotton".to_owned()],
            here: true,
            no_key: None,
        };
        let json = serde_json::to_string(&card).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v.get("no_key").is_none(), "an empty no_key is on the wire: {json}");
        assert_eq!(
            v.as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(),
            ["address", "here", "key", "name", "standing"],
            "{json}"
        );
        assert_eq!(serde_json::from_str::<RunnerOperatedRelay>(&json).unwrap(), card);

        let said = RunnerOperatedRelay { key: None, standing: Vec::new(), here: false, no_key: Some("a sentence".to_owned()), ..card };
        let json = serde_json::to_string(&said).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&json).unwrap()["no_key"], "a sentence", "{json}");
        assert_eq!(serde_json::from_str::<RunnerOperatedRelay>(&json).unwrap(), said);
    }
}

#[cfg(test)]
mod surface_patch_tests {
    use super::*;

    /// **A patch crosses as base64 and comes back as it was**, and a list of numbers is not a
    /// patch, so a frame decodes to no more patch than it is long.
    #[test]
    fn a_patch_crosses_as_base64_and_as_nothing_else() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let patch = SurfacePatch { surface: crate::surface::SurfaceHandle::mint(), patch: bytes.clone() };
        let mut json = serde_json::to_value(&patch).unwrap();
        assert!(json["patch"].is_string(), "{json}");
        let back: SurfacePatch = serde_json::from_value(json.clone()).unwrap();
        assert_eq!((back.surface, back.patch), (patch.surface, bytes));

        json["patch"] = serde_json::json!([1, 2, 3]);
        assert!(serde_json::from_value::<SurfacePatch>(json).is_err());
    }
}
