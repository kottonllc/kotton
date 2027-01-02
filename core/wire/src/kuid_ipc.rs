// SPDX-License-Identifier: AGPL-3.0-or-later
//! IPC contract for the **`kuid` socket** — the compositor channel (RFC-0018).
//!
//! `KuidRequest` / `KuidResponse` are the wire types for the socket `kuid`
//! is handed at spawn as its standard streams. It is
//! a different socket from the per-user `kuserd-{did_short}` one, and this is a
//! different conversation: **`kuserd` drives the display server**, and nothing
//! else speaks here.
//!
//! ## Direction is the type
//!
//! The channel is two-way and carries **two types, one per direction**:
//!
//! | Type | Direction | Meaning |
//! |---|---|---|
//! | [`KuidRequest`] | `kuserd` → `kuid` | *Do this to a surface.* |
//! | [`CompositorEvent`] | `kuid` → `kuserd` | *This is what I observed.* |
//!
//! The up direction shares its wire with [`KuidRequest`]'s replies, so it is
//! framed as [`FromCompositor`] — see that type for why the wrapper is forced
//! by the descriptor topology rather than chosen.
//!
//! RFC-0082's rule is one acceptor per request type, not one direction per
//! channel — so a second type satisfies it, and direction stays something the
//! compiler carries rather than a runtime arm that rejects. There is no
//! `KuidRequest` a client could build to travel the wrong way, and no
//! `CompositorEvent` kuserd could send back down.
//!
//! `KuidRequest`'s four variants used to live in `UserRequest`, which made
//! `kuid` the second acceptor of a 151-variant type it used four of, and left
//! the direction rule to a dispatch arm returning *"surface requests are
//! kuserd→kuid internal protocol"*.
//!
//! `CompositorEvent`'s variants came home the same way and later. They lived in
//! `UserRequest` too — as `SurfaceInputEvent`, `SurfaceError` and
//! `SurfaceClosed` — and this module's doc used to name them as the exception
//! it had to explain: *"traffic in the other direction is not part of this
//! channel"*. A channel doc that has to disclaim half its own traffic is
//! describing a split that does not hold. Moving them here is what let the
//! whole named-socket connection go (below).
//!
//! ## Authentication — who may speak on this channel
//!
//! **Nobody else can.** `kuserd` creates a `socketpair` before forking and hands
//! kuid the far end as its standard streams. There is no path, so there is no
//! way for a third process to reach this channel and nothing for an acceptor to
//! turn away — possession of the descriptor *is* the authorisation, in both
//! directions.
//!
//! This used to read "none, deliberately — the boundary is the socket
//! permission", describing a socket at a path that any process of this user
//! could open. Writing that sentence down under RFC-0082 rule 6 is what made it
//! obvious it should not be true, and the guards it needed — a `0o700`
//! directory, then a parent-pid admission check — are both gone rather than
//! relocated. Counting the guards is what pointed at the cause.
//!
//! ### What the second direction was worth — 2026-08-27
//!
//! Until this channel carried both directions, `kuid` also held a client
//! connection to kuserd's **named** socket, authenticated by a bearer token
//! read from `KUID_BOOTSTRAP_TOKEN`, over which it sent six verbs. That
//! connection is gone, and so is the token. Three of the six moved here; the
//! other three were deleted rather than moved, which is the more interesting
//! half:
//!
//! - `AppGetRole` + `AppLaunch` — kuid used these to resolve which app fills
//!   the `shell` role and launch it, at boot and again from the tray's *Open*.
//!   That is app-lifecycle **policy running inside the display server**. kuserd
//!   is the one booting and it spawned kuid, so it starts the desk itself,
//!   after a person is unlocked.
//! - `Authenticate` — with no client verb left there was nothing to
//!   authenticate for.
//!
//! The reason this mattered beyond tidiness: a session token names a **user**,
//! so every one of those six verbs was unreachable on a machine where no user
//! exists yet — which is every machine on its first boot. The fix could have
//! been a principal that is not a user
//! (`TASK-a-new-machine-has-no-display-server` costed it at fifteen call sites),
//! or adding the surface verbs to the pre-auth set (a real regression —
//! `SurfaceInputEvent` delivers a keystroke into a running app). Removing the
//! reachability instead means the question is not answered, it stops being
//! asked: there is no session to mint for a user who does not exist.
//!
//! ## How the compositor ends
//!
//! The status `kuid` exits with is part of this contract:
//!
//! - **Status 0 is the person closing Kotton's window**, and it stops the daemon, whether or
//!   not [`CompositorEvent::QuitRequested`] came first. That event stops it by itself.
//! - **Status 4 is a machine that cannot show a window**: no graphics it can use, or a `kuid`
//!   built with no window ([`KUID_NO_WINDOW`]). The daemon does not start it again, says so in
//!   one line of its log, and runs on without a window.
//! - **Any other exit is the compositor failing.** The daemon starts it again after a wait,
//!   and raises the front door again on the one that attaches.
//!
//! **By the time the daemon hears of a close, the window is gone**, so it is the window that asks
//! before one. [`KuidRequest::ClosingAsks`] tells it beforehand that closing is to ask, and why:
//! *Keep open* sends nothing, and *Close anyway* is the close it always was.
//!
//! So a `kuid` that ends for any reason but the person closing the window, the end of this
//! channel among them, exits with a status that is not 0.


use kotton_schemas::petname::is_printed_as_is;
use serde::{Deserialize, Serialize};

use crate::ipc::SecretText;
use crate::surface::{SurfaceHandle, SurfaceRole};

/// The status `kuid` exits with where the machine cannot show a window: see *How the compositor
/// ends*, above.
pub const KUID_NO_WINDOW: i32 = 4;

/// The most bytes one frame on this channel may be, in either direction.
///
/// Each end refuses to write a longer one and refuses to read one, and a frame is
/// refused whole rather than cut. It holds the largest patch the app contract lets one
/// call commit, in base64, with room: 12 MiB is 16 MiB there. A test in
/// `core/wasm/src/limits.rs` holds the two together.
pub const MAX_KUID_FRAME_LEN: usize = 20 * 1024 * 1024;

/// Requests sent by `kuserd` to the `kuid` display server.
///
/// One direction, one acceptor. Adding a variant here is adding to the
/// compositor protocol; anything a *client* asks of kuserd belongs in
/// `UserRequest` instead.
///
/// ## Nothing here names an app — 2026-09-18
///
/// Every variant used to carry an `app_id`, and that was the whole of what a
/// surface *was*: the key was the app, so an app had exactly one surface and
/// could never have two (RFC-0087). They carry a [`SurfaceHandle`] now, minted
/// by the daemon once per launched instance.
///
/// The app id was not moved here as a second field beside the handle, which is
/// the shape this change exists to prevent: a field that is still there is a
/// field something will read, and what read it was `kuid` deciding which app
/// was the desktop by comparing against a constant. Which app holds a handle is
/// `kuserd`'s knowledge and stays on `kuserd`'s side of this wire
/// (`SurfaceProxy`); what `kuid` is told is what it has to draw — the title the
/// person approved at install, and the [`SurfaceRole`] the surface opens as.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum KuidRequest {
    /// Create or show a surface.
    SurfaceOpen {
        handle: SurfaceHandle,
        /// What it opens as. `kuserd` reads the person's own designation to
        /// answer this; `kuid` holds no app roles and no default.
        ///
        /// One field, not a tier *and* a role: see [`SurfaceRole`]. `Window` is
        /// framed and stacked; `Background` and `Panel` are pinned, unframed,
        /// and reachable only through an interface an undesignated app does not
        /// have.
        role: SurfaceRole,
        /// The name the host draws in the frame: `manifest.app.name`, as the
        /// install prompt showed it. The guest cannot set it, cannot read it
        /// back, and is never asked.
        title: String,
        /// Which screen edge a `Panel` hangs from; `None` for every other role
        /// (RFC-0087 stage 3c).
        ///
        /// An `Option` rather than a member of [`SurfaceRole`] so that `Panel`
        /// stays one role — the RFC's own open question warns that guessing at
        /// panel sub-roles is how a role enum becomes a junk drawer — and so
        /// that the one role it means anything for is the only one that can
        /// carry it. A `Window` with an edge would be an app placing itself.
        edge: Option<crate::surface::PanelEdge>,
        width: u32,
        height: u32,
    },
    /// Commit a rendered patch to an existing surface.
    SurfaceCommit {
        handle: SurfaceHandle,
        /// Format: first byte is version (`0x00` = raw JSON transitional,
        /// `0x01` = full HTML string, `0x02` = reserved for Dioxus mutations).
        /// It crosses as base64.
        #[serde(with = "crate::base64_bytes")]
        patch: Vec<u8>,
    },
    /// Close and destroy a surface.
    SurfaceClose {
        handle: SurfaceHandle,
    },
    /// Resize request forwarded from the guest's `surface.request-size` call.
    SurfaceResize {
        handle: SurfaceHandle,
        width: u32,
        height: u32,
    },
    /// What the holder of `handle` calls this window — the guest's
    /// `surface.set-title`, forwarded.
    ///
    /// **The one string on this wire the guest wrote**, and it is separate from
    /// the `title` on [`Self::SurfaceOpen`] for exactly that reason: that one is
    /// `manifest.app.name` as the install prompt showed it, and it is the
    /// attribution. This one is what the window is *about*, and the compositor
    /// draws it in the frame's bar in its own chrome — its font, its ink, its
    /// position, escaped as markup where it lands. Nothing about it is read back
    /// and nothing decides anything from it.
    ///
    /// Bounded before it gets here: `kuserd` cuts it to
    /// [`crate::surface::MAX_TITLE_CHARS`] at the call, so this wire never
    /// carries more, and a guest cannot make the compositor hold a string it
    /// chose the length of.
    SurfaceSetTitle {
        handle: SurfaceHandle,
        title: String,
    },
    /// The holder of `handle` asked for it to be brought to the front.
    ///
    /// **A request, not an instruction** (RFC-0087). The guest calls `raise` on
    /// the surface it holds; the daemon forwards that ask; `kuid` decides. A
    /// surface that is not in the app stack — the desktop — is not raisable by
    /// it, and no app can name another app's surface to raise, because it holds
    /// no resource for one.
    SurfaceRaise {
        handle: SurfaceHandle,
    },
    /// The **designated** app asked that a window be brought back to the person
    /// (RFC-0087 stage 3b): restored if they had minimised it, and raised.
    ///
    /// Separate from [`Self::SurfaceRaise`] because the two are different asks
    /// from different askers. `SurfaceRaise` is a guest asking about a surface
    /// it holds, and it deliberately does **not** un-minimise: a window the
    /// person put away does not come back because the app inside it would like
    /// it to. This one comes from the app the person designated, acting on a
    /// window it does not hold, and answering *where did my things go* — which
    /// is the only way back from minimise there is.
    ///
    /// The handle is one `kuserd` resolved from the asking instance's own list
    /// of ids; the designated app never sees a handle and cannot name one.
    SurfaceRestore {
        handle: SurfaceHandle,
    },
    /// **Draw the platform's own prompt**, on the compositor's prompt layer: above
    /// every window and the dock, below the menubar, over the whole desk blurred
    /// and darkened (`DEC-0081`).
    ///
    /// **Not a surface, and addressed by no [`SurfaceHandle`].** A surface is
    /// something a guest holds and draws into; this is a question only the
    /// platform asks, drawn by the compositor from the facts it names, in words
    /// and in a layer no guest reaches. No app's call is this request: only the
    /// daemon sends it, for an act of its own that needs the person's answer, and
    /// the answer comes back up as [`CompositorEvent::PromptAnswered`] carrying
    /// the same `id`.
    ///
    /// One prompt at a time. A raise while another is up answers the older one
    /// as declined and shows the newer, so no question is ever left asked on a
    /// desk that no longer shows it.
    PromptRaise { id: u64, prompt: PlatformPrompt },
    /// Take prompt `id` down unanswered: the daemon stopped waiting for it.
    /// A withdraw for a prompt no longer up is nothing.
    PromptWithdraw { id: u64 },
    /// **Open one of the computer's own file dialogs** over the window `handle`, titled in the
    /// compositor's own words.
    ///
    /// Answered by [`CompositorEvent::Picked`] with the same `id`, however long the person takes.
    /// There is no withdraw: such a dialog cannot be closed from outside it. One is open at a
    /// time, and a raise while another is open is answered `shown: false`.
    ///
    /// `saving` is there for [`ComputerPick::SaveInto`] and for no other, as `count` and `names`
    /// beside the other fields. The person is shown every name, on a card the compositor draws before
    /// the dialog opens; the dialog's title carries the count alone. A copy saved out is in the clear,
    /// so the person is told of what before they pick.
    PickRaise {
        id: u64,
        handle: SurfaceHandle,
        pick: ComputerPick,
        #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
        saving: Option<CopiesAsked>,
    },
    /// Ask the person, on a card of the compositor's own, whether `name` may be opened in
    /// another program. Nothing is written for it before they choose Open, and nothing is started by it.
    ///
    /// Answered by [`CompositorEvent::OutsideAnswered`] with the same `id`, however long the person
    /// takes: [`OutsideAnswer::Open`], [`OutsideAnswer::Declined`] or [`OutsideAnswer::NotShown`]. The
    /// card is over the window `handle`. `name` is as [`shown_name`] makes one, and is a [`SecretText`],
    /// so a `{:?}` of the request does not print it.
    OutsideRaise { id: u64, handle: SurfaceHandle, name: SecretText, how: OutsideHow },
    /// Start the computer's program for the file at `path`, which the daemon has written since the
    /// person chose Open on the card `id`.
    ///
    /// Answered by [`CompositorEvent::OutsideAnswered`] with the same `id`: [`OutsideAnswer::Started`]
    /// or [`OutsideAnswer::NoProgram`]. The compositor starts only an `id` whose card the person chose
    /// Open on, by that card's [`OutsideHow`], and each once. For any other, one whose card the person did
    /// not choose Open on or that it started before, it answers [`OutsideAnswer::NotShown`] and starts
    /// nothing. The daemon waits ten seconds for the answer, and then takes it as not started. The ids
    /// begin again with the daemon, and a compositor lives no longer than its daemon does. The
    /// compositor passes `path` to the call that starts the program, and reads and logs none of it.
    OutsideStart { id: u64, path: SecretText },
    /// Show `card`, the compositor's own, over the window `handle`: a drive is made on it, or one is
    /// shown and renamed.
    ///
    /// Answered by [`CompositorEvent::DriveCardAnswered`] with the same `id`, as often as the person
    /// gives a name and however long they take. It names no app and no drive's id: which drive the
    /// card is about the daemon holds, by the card's `id`.
    DriveCardRaise { id: u64, handle: SurfaceHandle, card: DriveCard },
    /// What the card `id` says from now: a name it sent was refused, a rename was done, or its space
    /// was measured. What is typed on it stays. For a card no longer up it is nothing.
    DriveCardNow { id: u64, card: DriveCard },
    /// Take the card `id` down: what it asked for is done, or what asked has ended. For one no longer
    /// up it is nothing.
    DriveCardWithdraw { id: u64 },
    /// From now, closing Kotton's window asks the person first, or with no `why` no longer does:
    /// see *How the compositor ends*, above. Said to each compositor that attaches where there is a
    /// reason to ask, and again when that changes. It is a fact and has no answer of its own.
    ClosingAsks { why: Option<ClosingWhy> },
}

/// What ends with Kotton that the person may want to go on ([`KuidRequest::ClosingAsks`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClosingWhy {
    /// Kotton keeps a host on this computer, which stops while Kotton is closed.
    KeepsAHost,
}

/// What a card about a drive says ([`KuidRequest::DriveCardRaise`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveCard {
    /// A new drive, which the person names on the card. `refused` is why the name before made none.
    /// `keepers` is what "Which computer keeps it" lists, in this order. Empty: the card has no such
    /// list, a name makes a drive of this device's own, and the card's bytes hold no `keepers`.
    New {
        refused: Option<DriveNameRefusal>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        keepers: Vec<DriveKeeper>,
    },
    /// A drive this device keeps and nothing else does.
    OneComputer {
        name: SecretText,
        /// The size in bytes of the files in the drive, Trash included, or `None` until it is measured.
        space_used: Option<u64>,
        /// Why the name before did not become this drive's.
        refused: Option<DriveNameRefusal>,
    },
    /// A drive a host keeps, added on this device. A name on it is not taken.
    Shared {
        name: SecretText,
        /// What this device calls the host that keeps it, where it has a name for it.
        kept_by: Option<String>,
        /// Whether this device holds a channel to that host now, or is the computer the host is on;
        /// false where holding is set off, which `hold_off` says.
        on_now: bool,
        /// The person set off that this device holds a channel to that host, which is why it holds
        /// none. With this and `on_now` both false the host is not reached.
        #[serde(default)]
        hold_off: bool,
        holds: DriveHolds,
        /// How many places hold all of it, this device among them where it does.
        copies: u32,
        /// `false` on the computer whose host keeps it, which takes no [`DriveCardAnswer::Eject`].
        can_eject: bool,
        /// This device holds something of the drive that its host has not shown it holds: after an
        /// Eject this device keeps that until the host has shown it.
        #[serde(default)]
        unsent: bool,
    },
    /// A drive a host keeps, not added on this device. Nothing on it is chosen for the person.
    Add {
        name: SecretText,
        /// As for [`Self::Shared`].
        kept_by: Option<String>,
        /// This device still keeps something of the drive its host has not shown it holds.
        #[serde(default)]
        keeps_unsent: bool,
        /// The person recovered their identity here from what this drive holds, and has not said
        /// since how this device holds it. Kotton raises the card by itself then, with
        /// [`DriveHolds::All`] as the choice marked.
        #[serde(default)]
        after_recovery: bool,
    },
}

/// How a device holds a drive a host keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveHolds {
    /// Every file of it, as far as there is room.
    All,
    /// A file is fetched when it is opened, and may be let go again.
    WhenNeeded,
}

/// Whether the recovery words a person made earlier get them back in from the host that is to keep
/// their drive, where the one that kept it is gone ([`PlatformPrompt::HostGone`]). What that host
/// is handed is this device's sealed copies alone, one for each set of words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EarlierWords {
    /// They made none.
    NoneMade,
    /// Every set does.
    StillWork,
    /// This device holds no copy for some sets, and those do not.
    SomeLost,
    /// This device holds no copy for any set, and none does. The new host is then handed
    /// nothing that gets the person back in, the log included.
    AllLost,
}

/// Who may keep a new drive ([`DriveCard::New`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveKeeper {
    /// The host on this computer, which is set up if there is none. The drive can be added on
    /// the person's other computers. The only full copy is on this computer.
    ThisComputer,
    /// This device and nothing else: a drive of its own.
    OnlyThisComputer,
}

/// Why a name given on a card did not become a drive's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveNameRefusal {
    /// A drive the person is shown has it.
    Taken,
    TooLong,
    /// It is no name a drive may have.
    NotUsable,
    /// The name is a good one and the act failed. The daemon's log says why.
    Failed,
}

/// What the person did on a card about a drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveCardAnswer {
    /// The name they gave: for this drive, or for a new one on a card that lists no keeper. The
    /// card stays up.
    Named(SecretText),
    /// A new drive's name and who keeps it. The card stays up, as for [`Self::Named`].
    NamedFor { name: SecretText, keeper: DriveKeeper },
    /// To [`DriveCard::Add`]: add the drive on this device, held so. The card is down.
    Add(DriveHolds),
    /// To [`DriveCard::Shared`]: the drive is no longer added on this device. The card is down.
    Eject,
    /// To [`DriveCard::Shared`]: another host is to keep the drive. The card is down, and what
    /// follows is asked as [`PlatformPrompt::ChangeHost`].
    ChangeHost,
    /// Cancel, Done or Escape. The card is down.
    Closed,
    /// No card was shown, or it went with its window.
    NotShown,
}

/// Which program the person is asked about by a [`KuidRequest::OutsideRaise`], for its
/// [`KuidRequest::OutsideStart`] to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutsideHow {
    /// The one the computer uses for the file's kind.
    Default,
    /// One the person picks in the computer's own chooser. The daemon does not ask for it yet.
    Choose,
}

/// What became of a [`KuidRequest::OutsideRaise`] or a [`KuidRequest::OutsideStart`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutsideAnswer {
    /// To a raise: the person chose Open. Nothing is started yet.
    Open,
    /// To a start: the computer was asked to open the file.
    Started,
    /// To a raise.
    Declined,
    /// To a start: the computer has no program for the file. A computer with no program is not told of
    /// before the person has chosen Open.
    NoProgram,
    /// To a raise: no card was shown, or the card went before the person answered: a card goes with its
    /// window. To a start: nothing was started for this `id`.
    NotShown,
}

/// What a person is asked to save copies of, for the compositor to say on its card: how many files,
/// and the name of every one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopiesAsked {
    /// How many files, which is how many `names` there are.
    pub count: u32,
    /// The name of each, without its folder, in the order the app named them. As many as one ask may
    /// name, which the daemon holds to 1024, cross in one frame ([`MAX_KUID_FRAME_LEN`]).
    pub names: Vec<String>,
}

impl CopiesAsked {
    /// The most characters of a name. One that is longer is cut, and ends in `…`. It is also the
    /// longest name a copy is written under, so no name of a file that is saved is cut.
    pub const NAME_CHARS: usize = 255;

    /// Of the files at `paths`, each by its [`shown_name`].
    pub fn of(paths: &[String]) -> Self {
        Self { count: paths.len() as u32, names: paths.iter().map(|path| shown_name(path)).collect() }
    }
}

/// The name of the file at `path`, without its folder, as the compositor's card shows it: cut to
/// [`CopiesAsked::NAME_CHARS`]. Each character that [`is_printed_as_is`] does not hold is
/// `\u{fffd}`, but for `\`, which stays; and a run of spaces is one space. So what draws nothing,
/// what reorders the text and every separator but the space are seen to be there, and no run of
/// spaces pushes the end of a name out of sight.
pub fn shown_name(path: &str) -> String {
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    let mut shown: Vec<char> = name.chars().map(|c| if c == '\\' || is_printed_as_is(c, false) { c } else { '\u{fffd}' }).collect();
    shown.dedup_by(|c, before| (*c, *before) == (' ', ' '));
    if shown.len() > CopiesAsked::NAME_CHARS {
        shown.truncate(CopiesAsked::NAME_CHARS - 1);
        shown.push('…');
    }
    shown.into_iter().collect()
}

/// Which of the computer's dialogs a [`KuidRequest::PickRaise`] opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComputerPick {
    /// Files to bring in, one or many.
    Files,
    /// One folder to save copies into.
    SaveInto,
}

/// **What the platform is asking**, as facts the compositor words and draws.
///
/// The facts and not the sentences: the compositor writes the question, in its
/// own document, escaped where each fact lands — so nothing that reaches a
/// prompt can bring markup or a look with it, including a name a guest chose.
///
/// Those the front door raises are [`Self::Welcome`] and what follows it here. No act
/// of the daemon asks [`Self::DropTenant`] or [`Self::RemoveOperator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlatformPrompt {
    /// Drop `pool` from the vault this person operates as `vault` — their
    /// sealed pool, identity chain and sealed recovery copy there, and their
    /// devices' pairings — confirmed by the pool's name typed back, as `vault
    /// drop <v> <name> --confirm <name>` and `kvaultd drop` ask for it.
    ///
    /// The compositor carries back what was typed; the daemon's door compares
    /// it. The compositor's own check — the button that acts only once the name
    /// is whole — is for the person, not the guard.
    DropTenant { vault: String, pool: String },
    /// Step `name` down as one of this machine's operators — every key of
    /// theirs — confirmed by their name typed back
    /// (`TASK-this-devices-operators-box-speaks-to-kdeviced-under-the-persons-own-key`).
    /// Their account and their data stay theirs; the machine keeps at least one
    /// operator, which the daemon checked before asking.
    RemoveOperator { name: String },
    /// Nobody is on this device. The person gives a name and a passphrase, answered as
    /// [`PromptAnswer::NewIdentity`]. The compositor's form asks for the passphrase
    /// twice and answers once the two agree. `refused` is why the answer before this one
    /// made nobody. Somebody who has an identity already answers
    /// [`PromptAnswer::AnotherWay`], and is asked for their words.
    Welcome { refused: Option<WelcomeRefusal> },
    /// Somebody is on this device and locked. `name` is the name they set, as the device
    /// keeps it to greet them, and empty where they set none. Answered as
    /// [`PromptAnswer::Typed`]. `refused` is why the answer before this one opened
    /// nothing. Somebody who cannot give it answers [`PromptAnswer::AnotherWay`], and is
    /// asked for their words.
    Unlock { name: String, refused: Option<UnlockRefusal> },
    /// Asked once an identity is made: see the words that recover it
    /// ([`PromptAnswer::Now`]), or later ([`PromptAnswer::Later`]). No words exist when
    /// this is asked.
    RecoveryOffer,
    /// The words that recover the identity, shown because the person asked to see them
    /// now, until they say they have them ([`PromptAnswer::Seen`]). The daemon keeps no
    /// copy, and the compositor keeps none past the answer.
    RecoveryWords { words: SecretText },
    /// A person is unlocked and there is no desk to show them. Answered as
    /// [`PromptAnswer::Seen`], which takes it down.
    NoDesk,
    /// Getting an identity back: the twenty-four words, answered as [`PromptAnswer::Words`],
    /// or [`PromptAnswer::Back`] to the question before it. `words` is what was typed before,
    /// empty at first, so what is right need not be typed again; `refused` is what is wrong
    /// with it.
    RecoverWords { words: SecretText, refused: Option<WordsRefusal> },
    /// After the words: whether the network this computer is on is the person's home. Answered as
    /// [`PromptAnswer::AtHome`], which asks that network for their host;
    /// [`PromptAnswer::Elsewhere`], which asks the person for the host's line and the network for
    /// nothing; or [`PromptAnswer::Back`] to the words. Not asked again once a line was given
    /// before any ask, nor of a compositor that cannot show it, which is asked for the line.
    HostWhere,
    /// The line of the host that keeps their copy, whole, answered as [`PromptAnswer::Line`], or
    /// [`PromptAnswer::Back`] to the question before it. `refused` is what is wrong with the line
    /// before. `looked` is why it is asked after [`PromptAnswer::AtHome`]; none where the person
    /// said they are somewhere else, came back to it, or gave a line that was refused.
    HostLine {
        refused: Option<LineRefusal>,
        #[serde(default)]
        looked: Option<Looked>,
    },
    /// More than one host on the person's home network keeps a copy their words open, or one does
    /// and the ask reached its bound. None is kept yet. Answered as [`PromptAnswer::Host`], or
    /// [`PromptAnswer::Back`] to where they are.
    WhichHost { hosts: Vec<FoundHost> },
    /// A passphrase for this computer, asked for `why_asked` and answered as
    /// [`PromptAnswer::Typed`], once the compositor's form has it twice and the two agree; or
    /// [`PromptAnswer::Back`] to what said which host.
    NewPassphrase { why_asked: WhyPassphrase, refused: Option<PassphraseRefusal> },
    /// The daemon is doing something that takes a while. It takes no answer, and the daemon
    /// takes it down.
    Working { doing: Doing },
    /// The identity was not got back, and nothing was changed on the host. Answered as
    /// [`PromptAnswer::Back`], which asks for the host's line, or [`PromptAnswer::Again`],
    /// which tries once more with what was given; after [`RecoverStop::NothingForTheseWords`],
    /// where the same would end the same, it asks for the words.
    RecoverStopped { why: RecoverStop },
    /// The identity is on this computer again. `name` is the name this device keeps to greet
    /// them, empty where it keeps none; `things` is how many came back; `words_retired` is how
    /// many other sets of their words stopped working. Where `still_coming`, the rest is not
    /// here yet and `things` counts nothing. Where `alone`, their host did not answer for their
    /// words and they were recovered from this computer alone, which the window says; left off the
    /// pipe where it did. Answered as [`PromptAnswer::Seen`].
    Recovered {
        name: String,
        things: u32,
        words_retired: u32,
        still_coming: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        alone: bool,
    },
    /// Whether the network this computer is on is the person's home network. Answered as
    /// [`PromptAnswer::Yes`] or [`PromptAnswer::No`].
    HomeNetwork,
    /// The host on this computer keeps the drive that was asked for. `line` is the host's line,
    /// which confers nothing. Answered as [`PromptAnswer::Seen`].
    HostReady { line: String },
    /// No drive was made. Answered as [`PromptAnswer::Seen`], or [`PromptAnswer::Again`] where
    /// [`HostStop::again`].
    HostStopped { why: HostStop },
    /// Which host is to keep a drive that `kept_by` keeps now. Answered as
    /// [`PromptAnswer::HostGiven`], or [`PromptAnswer::Back`], which changes nothing. `refused` is
    /// what is wrong with what was given before. Nothing was dialled for it.
    ChangeHost { kept_by: Option<String>, refused: Option<GivenRefusal> },
    /// Where a host's line says the host is, shown before anything is dialled there. `host` is
    /// what this device calls the host. Answered as [`PromptAnswer::Yes`], which dials it and,
    /// where that host does not keep the drive, moves the drive to it with nothing more asked, or
    /// [`PromptAnswer::No`], which dials nothing and changes nothing.
    HostAt { host: Option<String>, address: String },
    /// The six digits this device derived with the host it is taking, for the person to hold
    /// against the host's own. Answered as [`PromptAnswer::Yes`], after which the host is taken and
    /// the drive moved to it with nothing more asked, or [`PromptAnswer::No`], after which the host
    /// was handed nothing.
    HostDigits { digits: String },
    /// `host` did not answer, and the person said that it is gone. `holds` is what this device holds
    /// of the drive, as its last pass left it, which is what the other host will be given: all of
    /// it, or the files opened here, and then the rest is lost with that host. `words` is whether
    /// the recovery words made earlier get the person back in after it. Answered as
    /// [`PromptAnswer::Yes`], which lets go of it and has the other host keep the drive, or
    /// [`PromptAnswer::No`], which changes nothing.
    HostGone { host: Option<String>, holds: DriveHolds, words: EarlierWords },
    /// `kept_by` keeps the drive. `line` is that host's line as this device reaches it, which a
    /// host file holds: it says where the host is and lets nobody in, so it brings another of the
    /// person's devices there only where that device has the host already, as one that synced while
    /// the host was changed has. It is none where this device holds no address for the host.
    /// `moved` is false where the host kept the drive already. Answered as [`PromptAnswer::Seen`].
    HostChanged { kept_by: Option<String>, line: Option<String>, moved: bool },
    /// The host was not changed, or not wholly. `host` is the one `why` is about, where it is about
    /// one. Answered as [`PromptAnswer::Seen`]; [`PromptAnswer::Again`] where
    /// [`HostChangeStop::again`]; or [`PromptAnswer::Gone`] where [`HostChangeStop::gone`].
    HostChangeStopped { why: HostChangeStop, host: Option<String> },
}

impl PlatformPrompt {
    /// Whether `answer` is of a kind this prompt takes. One it does not take is read as
    /// declined.
    pub fn takes(&self, answer: &PromptAnswer) -> bool {
        match self {
            Self::DropTenant { .. } | Self::RemoveOperator { .. } => matches!(answer, PromptAnswer::Typed(_)),
            Self::Unlock { .. } => matches!(answer, PromptAnswer::Typed(_) | PromptAnswer::AnotherWay),
            Self::Welcome { .. } => matches!(answer, PromptAnswer::NewIdentity { .. } | PromptAnswer::AnotherWay),
            Self::RecoveryOffer => matches!(answer, PromptAnswer::Now | PromptAnswer::Later),
            Self::RecoveryWords { .. } | Self::NoDesk | Self::Recovered { .. } => matches!(answer, PromptAnswer::Seen),
            Self::RecoverWords { .. } => matches!(answer, PromptAnswer::Words(_) | PromptAnswer::Back),
            Self::HostWhere => matches!(answer, PromptAnswer::AtHome | PromptAnswer::Elsewhere | PromptAnswer::Back),
            Self::WhichHost { .. } => matches!(answer, PromptAnswer::Host(_) | PromptAnswer::Back),
            Self::HostLine { .. } => matches!(answer, PromptAnswer::Line(_) | PromptAnswer::Back),
            Self::NewPassphrase { .. } => matches!(answer, PromptAnswer::Typed(_) | PromptAnswer::Back),
            Self::Working { .. } => false,
            Self::RecoverStopped { .. } => matches!(answer, PromptAnswer::Again | PromptAnswer::Back),
            Self::HomeNetwork | Self::HostAt { .. } | Self::HostDigits { .. } | Self::HostGone { .. } => {
                matches!(answer, PromptAnswer::Yes | PromptAnswer::No)
            }
            Self::HostReady { .. } | Self::HostChanged { .. } => matches!(answer, PromptAnswer::Seen),
            Self::ChangeHost { .. } => matches!(answer, PromptAnswer::HostGiven(_) | PromptAnswer::Back),
            Self::HostChangeStopped { why, .. } => match answer {
                PromptAnswer::Seen => true,
                PromptAnswer::Again => why.again(),
                PromptAnswer::Gone => why.gone(),
                _ => false,
            },
            Self::HostStopped { why } => match answer {
                PromptAnswer::Seen => true,
                PromptAnswer::Again => why.again(),
                _ => false,
            },
        }
    }
}

/// What is wrong with the words a [`PlatformPrompt::RecoverWords`] was answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WordsRefusal {
    /// The first that is no recovery word, counted from 1.
    NotAWord { number: u32 },
    /// Each is a recovery word, and they are not one whole set in its order.
    DoNotFit,
}

/// What is wrong with the line a [`PlatformPrompt::HostLine`] was answered with. Nothing was
/// dialled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineRefusal {
    /// It is no line, or one that is damaged or cut short.
    NotWhole,
    /// It is whole, and it is something other than a host's line: a relay's, or an invite.
    AnotherKind,
    /// It is a host's line, and names nowhere this device can reach the host.
    NoAddress,
}

/// Why a [`PlatformPrompt::HostLine`] is asked of a person who is at home.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Looked {
    /// Their network was asked, and no host there that answered keeps a copy their words open.
    NothingAnswered,
    /// No ask was made: this computer holds no private address on a network it can tell.
    CannotAsk,
}

/// One host a [`PlatformPrompt::WhichHost`] asks about. It says neither the host's key nor its
/// line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundHost {
    /// What answers for it, counted from 1.
    pub number: u32,
    /// Where it is on the person's own network, its port beside it.
    pub address: String,
    /// Whether its copy of the identity's log is longer than every other's.
    pub newest: bool,
}

/// What a [`PlatformPrompt::NewPassphrase`] is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WhyPassphrase {
    /// To open the identity being got back, in place of any passphrase this computer knew.
    GetItBack,
}

/// Why a [`PlatformPrompt::NewPassphrase`] is raised again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PassphraseRefusal {
    Weak,
}

/// What the daemon is doing while a [`PlatformPrompt::Working`] is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Doing {
    AskingYourHost,
    BringingThingsBack,
    SettingUpYourHost,
    LookingForYourHost,
    ReachingYourHost,
    MovingYourDrive,
}

/// Why no drive was made on the host on this computer ([`PlatformPrompt::HostStopped`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostStop {
    /// The host did not start.
    NotStarted,
    /// The network this computer is on is not the person's home network.
    NotHome,
    /// Which network this computer is on could not be told.
    CannotTellNetwork,
    /// The host that answered is not the person's.
    NotYourHost,
    /// The digits to be compared were not the same.
    DigitsDiffer,
    /// The host was not reached.
    NotReached,
    /// The daemon could not finish. Its log says why.
    Failed,
}

impl HostStop {
    /// Whether the card offers to try once more: where a second try can end otherwise. It does
    /// not where the network is not the person's home or another host answered.
    pub fn again(self) -> bool {
        match self {
            Self::NotStarted | Self::CannotTellNetwork | Self::DigitsDiffer | Self::NotReached | Self::Failed => true,
            Self::NotHome | Self::NotYourHost => false,
        }
    }
}

/// What is wrong with what a [`PlatformPrompt::ChangeHost`] was answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GivenRefusal {
    /// It is nothing a host gives.
    NotRead,
    /// It is the line of a host this device does not have: it says where, and lets nobody in.
    OnlySaysWhere,
}

/// Why a host was not changed ([`PlatformPrompt::HostChangeStopped`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostChangeStop {
    /// Another of the person's devices changes it: the one that holds the identity's newest
    /// key, which takes a host, and which alone can check every copy of what gets the person back
    /// in.
    RunItElsewhere,
    /// This device does not have that host, and does not hold the identity's newest key to take it.
    NotHeld,
    /// What answered there is another host, or is no host.
    NotThatHost,
    /// The new host did not answer.
    NoAnswer,
    /// The host answered, and does not know this device.
    NotAdmitted,
    /// The person did not say that the digits are the same.
    DigitsDiffer,
    /// The host was not taken. The daemon's log says why.
    NotTaken,
    /// The host that keeps the drive, or still holds a copy that a change left, did not answer.
    /// This try changed nothing.
    OldHostSilent,
    /// The new host does not serve back what gets the person back in. The drive is where it was.
    CopyNotKept,
    /// The drive is where it was. The daemon's log says why.
    NotChanged,
    /// The new host keeps the drive, and the old one still holds its copy.
    BothHold,
    /// The host the person said is gone is let go of, and the new one does not keep the drive yet, or
    /// not all that this device holds of it. This device holds what it held.
    NotThereYet,
    /// The daemon could not finish. Its log says why.
    Failed,
}

impl HostChangeStop {
    /// Whether the card offers to try once more: where the same, tried again, can end otherwise.
    pub fn again(self) -> bool {
        match self {
            Self::NoAnswer | Self::OldHostSilent | Self::CopyNotKept | Self::NotChanged | Self::BothHold | Self::NotThereYet | Self::Failed => true,
            Self::RunItElsewhere | Self::NotHeld | Self::NotThatHost | Self::NotAdmitted | Self::DigitsDiffer | Self::NotTaken => false,
        }
    }

    /// Whether the card lets the person say that the host it is about is gone: where that host did
    /// not answer, and nowhere else.
    pub fn gone(self) -> bool {
        matches!(self, Self::OldHostSilent)
    }
}

/// Why an identity was not got back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoverStop {
    /// Nothing answered as the host the line names.
    NotReached,
    /// The host answered, and holds nothing for these words; or they are not the words of the
    /// person the unlock asks for, which is found once the host has answered.
    NothingForTheseWords,
    /// The host does not say which name it keeps the person under, as an older one does not.
    HostSaysNoName,
    /// The daemon could not finish. Its log says why.
    Failed,
}

/// Why a [`PlatformPrompt::Welcome`] is raised again. Nothing was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WelcomeRefusal {
    WeakPassphrase,
    NameNotUsable,
    /// The daemon could not make the identity. Its log says why.
    Failed,
}

/// Why a [`PlatformPrompt::Unlock`] is raised again. Nothing was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockRefusal {
    /// It is not their passphrase.
    Wrong { attempts_remaining: Option<u32> },
    /// Too many were wrong: none is checked for this long.
    Wait { seconds: u64 },
    /// The daemon could not open what the passphrase is for. Its log says why.
    Failed,
}

/// What the person answered a [`PlatformPrompt`] with.
///
/// Which kind a prompt takes is [`PlatformPrompt::takes`]. What a person typed to unlock,
/// their words, and what a host gave them are each a [`SecretText`], so a `{:?}` of any prints
/// `<redacted>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PromptAnswer {
    Typed(SecretText),
    NewIdentity { name: String, passphrase: SecretText },
    Now,
    Later,
    Seen,
    /// The way in that is not this question's: with the words.
    AnotherWay,
    /// The recovery words, in lowercase, a space between each two.
    Words(SecretText),
    /// A host's line, whole.
    Line(String),
    Back,
    Again,
    Yes,
    No,
    AtHome,
    Elsewhere,
    /// The host of this number.
    Host(u32),
    /// What a host gave its person: its line, or its invite, which lets its holder in.
    HostGiven(SecretText),
    /// The host that did not answer is gone.
    Gone,
}

/// Replies from `kuid`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum KuidResponse {
    /// The request was queued for the compositor's event loop.
    ///
    /// Delivery is best-effort by design: `kuserd` is the source of truth for
    /// app state, so a compositor that is absent or slow must not block it.
    SurfaceOk,
    /// The compositor could not act on the request.
    Error { message: String },
}

// `KuidResponse::name`: the variant's name and nothing of its fields, what
// kuserd's reader of kuid logs of a reply it did not ask for (an answer not
// asked for is said by its name and no field; `crate::ipc::unasked`).
variant_names!(KuidResponse { SurfaceOk, Error });

/// One window in [`CompositorEvent::WindowsChanged`] — the compositor's half of
/// a [`HostWindow`](crate::HostWindow).
///
/// Two fields, and neither is a name. The compositor has the title it draws in
/// the frame and deliberately does not send it back: a list assembled from what
/// `kuid` was told would be `kuserd` quoting its own words through a process
/// that has no need to be trusted with them. What travels up is what only this
/// side knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositorWindow {
    pub handle: SurfaceHandle,
    /// Alive, not painted, out of the stack — the state the frame's minimise
    /// control puts a window in, and the one thing in a window list that no
    /// other process can answer.
    pub minimised: bool,
}

/// Events sent by the `kuid` display server **up** to `kuserd`.
///
/// One direction, one acceptor — the mirror of [`KuidRequest`]. These are
/// *observations*, not requests: the compositor reports what happened at the
/// glass and kuserd decides what it means.
///
/// Possession of the handed descriptor is the authorisation (see the module
/// doc). There is no token and no session, which is what lets a compositor run
/// before any user exists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CompositorEvent {
    /// A keyboard or pointer event on a surface, for kuserd to route to the
    /// WASM runner as `RunnerOp::Input`.
    ///
    /// The handle is the whole address. `kuid` could not name the owning app if
    /// it wanted to — it never learns one — which is the stronger form of the
    /// note the compositor's event drain already carried: *"an `app_id`
    /// arriving over a channel cannot vouch for whose app it is"*. Now nothing
    /// arrives that could.
    SurfaceInputEvent {
        handle: SurfaceHandle,
        event: crate::ipc::types::InputEventPayload,
    },
    /// A surface patch the compositor could not apply, after one retry. kuserd
    /// forwards `reason` to the holder's `on-surface-error` export.
    SurfaceError {
        handle: SurfaceHandle,
        reason: String,
    },
    /// The user dismissed a surface. kuserd tears down the instance that held
    /// it — otherwise it lingers and a relaunch is treated as "already running"
    /// and no-ops.
    SurfaceClosed {
        handle: SurfaceHandle,
    },
    /// The app stack changed: these are the `Window` surfaces there are, in
    /// paint order, front-most last (RFC-0087 stage 3b).
    ///
    /// Sent whenever a window opens, closes, is raised, minimised or restored —
    /// the compositor reporting what it has, not answering a question. There is
    /// no *list windows* request on this channel, because `kuserd` must not have
    /// to ask the display server for a fact a guest is waiting on: the ask would
    /// block a blocked host call behind a process that is free to be slow.
    ///
    /// **What is in it is what only the compositor knows** — membership, order,
    /// and which windows are minimised. It carries no title and no app id, so
    /// nothing about *whose* window this is round-trips through the display
    /// server: kuserd joins these handles against its own private record to say
    /// that, exactly as it does for every other event here.
    WindowsChanged { windows: Vec<CompositorWindow> },
    /// The person closed Kotton's window: the daemon stops too.
    ///
    /// An observation, like every other variant here. kuid does not stop the daemon: it
    /// says what happened at the glass, and kuserd decides that it means ending its own
    /// process. A kuid that exits with status 0 without having said this is read the
    /// same way.
    ///
    /// It carries nothing, because that the window was closed is the only fact kuid
    /// holds.
    QuitRequested,
    /// **The person answered the platform's prompt `id`**, or `None` when they declined
    /// it or the prompt was replaced by another.
    ///
    /// An observation like every other variant here: what was answered at the glass, not
    /// a verdict. Whether it is what the act needs is decided by the daemon's door that
    /// raised the prompt, which is the one place that knows what was asked. An answer of
    /// a kind the prompt does not take ([`PlatformPrompt::takes`]) is read as declined.
    PromptAnswered { id: u64, answer: Option<PromptAnswer> },
    /// **What the person picked in the dialog `id`.**
    ///
    /// The paths go to the daemon and no further: the compositor opens none of them, and neither
    /// process logs one. One whose `id` the daemon does not wait on is dropped unread.
    Picked {
        id: u64,
        /// False where no dialog could be shown: one is open, the surface is gone, or the
        /// computer offers none.
        shown: bool,
        /// What was picked, at most 4096, each as Unicode. Empty where the person closed it.
        paths: Vec<String>,
        /// Picks left out for not being Unicode, or for being past the 4096th.
        dropped: u32,
    },
    /// What became of `id`. Nothing of the program is said: not its name, not whether it is running.
    OutsideAnswered { id: u64, answer: OutsideAnswer },
    /// What the person did on the card `id`, about a drive. A name goes to the daemon and no further:
    /// neither process logs one. One whose `id` the daemon does not wait on is dropped unread.
    DriveCardAnswered { id: u64, answer: DriveCardAnswer },
}

impl CompositorEvent {
    /// The variant's name, for logs and metrics.
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::SurfaceInputEvent { .. } => "SurfaceInputEvent",
            Self::SurfaceError { .. } => "SurfaceError",
            Self::SurfaceClosed { .. } => "SurfaceClosed",
            Self::WindowsChanged { .. } => "WindowsChanged",
            Self::QuitRequested => "QuitRequested",
            Self::PromptAnswered { .. } => "PromptAnswered",
            Self::Picked { .. } => "Picked",
            Self::OutsideAnswered { .. } => "OutsideAnswered",
            Self::DriveCardAnswered { .. } => "DriveCardAnswered",
        }
    }
}

/// Everything `kuid` writes on its end of the pair.
///
/// ## Why a wrapper exists at all
///
/// The child cannot rebuild a socket from a bare descriptor without `unsafe`,
/// which this workspace denies, so kuserd hands it one pair end as *both*
/// standard streams and kuid reads `stdin` and writes `stdout`. That fixes the
/// topology: **one readable fd in, one writable fd out**, and no room for a
/// third. A second `socketpair` would not help — it would land on the same two
/// std handles and split each direction the same way.
///
/// So the up direction carries two kinds of message on one wire, and the
/// discriminator has to be in the frame. That is this enum. kuserd's reader
/// routes a [`Self::Response`] to whichever [`KuidRequest`] is outstanding and
/// a [`Self::Event`] to the dispatcher.
///
/// The down direction needs no such wrapper, because events are **one-way**:
/// there is no ack. kuserd is the source of truth for app state and the
/// compositor must never block on it, so "the user pressed a key" is reported,
/// not asked. An earlier draft of this module had a `CompositorAck`; it carried
/// no information either end could act on, which is the tell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FromCompositor {
    /// A reply to the [`KuidRequest`] kuserd is currently waiting on.
    Response(KuidResponse),
    /// Something the compositor observed, sent on its own initiative.
    Event(CompositorEvent),
}

impl KuidRequest {
    /// The variant's name, for logs and metrics.
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::SurfaceOpen { .. } => "SurfaceOpen",
            Self::SurfaceCommit { .. } => "SurfaceCommit",
            Self::SurfaceClose { .. } => "SurfaceClose",
            Self::SurfaceResize { .. } => "SurfaceResize",
            Self::SurfaceSetTitle { .. } => "SurfaceSetTitle",
            Self::SurfaceRaise { .. } => "SurfaceRaise",
            Self::SurfaceRestore { .. } => "SurfaceRestore",
            Self::PromptRaise { .. } => "PromptRaise",
            Self::PromptWithdraw { .. } => "PromptWithdraw",
            Self::PickRaise { .. } => "PickRaise",
            Self::OutsideRaise { .. } => "OutsideRaise",
            Self::OutsideStart { .. } => "OutsideStart",
            Self::DriveCardRaise { .. } => "DriveCardRaise",
            Self::DriveCardNow { .. } => "DriveCardNow",
            Self::DriveCardWithdraw { .. } => "DriveCardWithdraw",
            Self::ClosingAsks { .. } => "ClosingAsks",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every *surface* variant on this channel is addressed by handle. The two
    /// prompt variants are the compositor's own layer and address no surface —
    /// `a_prompt_is_no_surface_and_names_no_app` holds them.
    ///
    /// This replaces `the_move_did_not_change_the_wire`, which pinned the exact
    /// JSON these variants had inside `UserRequest` so that a `kuid` built
    /// before the split still parsed them. That compatibility claim is over:
    /// RFC-0087 changes the key, deliberately, and a test asserting the old
    /// bytes would now be asserting the defect. What is worth pinning instead
    /// is the property the change exists for.
    #[test]
    fn every_request_is_addressed_by_handle() {
        let h = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
        let requests = [
            KuidRequest::SurfaceOpen {
                handle: h,
                role: SurfaceRole::Window,
                title: "Editor".into(),
                edge: None,
                width: 1,
                height: 2,
            },
            KuidRequest::SurfaceCommit {
                handle: h,
                patch: vec![],
            },
            KuidRequest::SurfaceClose { handle: h },
            KuidRequest::SurfaceResize {
                handle: h,
                width: 1,
                height: 2,
            },
            KuidRequest::SurfaceRaise { handle: h },
            KuidRequest::SurfaceRestore { handle: h },
            KuidRequest::PickRaise { id: 7, handle: h, pick: ComputerPick::SaveInto, saving: None },
            KuidRequest::OutsideRaise { id: 7, handle: h, name: SecretText::new("a.pdf"), how: OutsideHow::Default },
        ];
        for req in requests {
            let name = req.variant_name();
            let json = serde_json::to_string(&req).unwrap();
            assert!(
                json.contains(r#""handle":"00000000-0000-0000-0000-000000000000""#),
                "{name} does not address a surface by handle: {json}"
            );
            assert!(
                !json.contains("app_id"),
                "{name} still names an app on the compositor wire: {json}"
            );
        }
    }

    /// The role is what replaced `app_id == \"sh.kotton.shell\"`, and it says
    /// nothing about *which* app holds the surface.
    ///
    /// Both halves matter. Without a role, `kuid` cannot tell the screen's base
    /// from a window and the first screen does not draw; with an app id in it,
    /// the designation is back in the display server, which is what RFC-0087 is
    /// removing.
    #[test]
    fn the_role_is_a_position_not_an_identity() {
        for role in [
            SurfaceRole::Window,
            SurfaceRole::Background,
            SurfaceRole::Panel,
        ] {
            let json = serde_json::to_string(&role).unwrap();
            assert!(
                !json.contains('.'),
                "a role that spells an app id is the designation back in the \
                 display server: {json}"
            );
        }
        assert_eq!(
            serde_json::to_string(&SurfaceRole::Background).unwrap(),
            r#""Background""#
        );
    }

    /// The direction rule is the type, not a rejection arm: neither direction's
    /// wire form deserializes into the other's enum, so a message travelling the
    /// wrong way cannot be *built*, let alone accepted.
    ///
    /// This used to assert one half. The other half only became assertable when
    /// `CompositorEvent` existed — before that the kuid → kuserd direction had
    /// no type of its own, which is exactly the gap that let it ride the named
    /// socket instead.
    #[test]
    fn neither_direction_is_expressible_as_the_other() {
        let up = r#"{"SurfaceInputEvent":{"handle":"00000000-0000-0000-0000-000000000000","event":{}}}"#;
        assert!(serde_json::from_str::<KuidRequest>(up).is_err());

        let down = r#"{"SurfaceCommit":{"handle":"00000000-0000-0000-0000-000000000000","patch":[]}}"#;
        assert!(serde_json::from_str::<CompositorEvent>(down).is_err());
    }

    /// The up direction names no app either.
    ///
    /// The mirror of `every_request_is_addressed_by_handle`, and the half that
    /// matters most: what `kuid` *says* is what `kuserd` routes on. While these
    /// carried an `app_id`, the display server was naming whose app a keystroke
    /// belonged to — an assertion only `kuserd` can make, and one it now makes
    /// from its own map rather than from the frame.
    #[test]
    fn no_observation_names_an_app() {
        let h = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
        let events = [
            CompositorEvent::SurfaceClosed { handle: h },
            CompositorEvent::SurfaceError {
                handle: h,
                reason: "r".into(),
            },
        ];
        for event in events {
            let name = event.variant_name();
            let json = serde_json::to_string(&event).unwrap();
            assert!(
                json.contains(r#""handle":"00000000-0000-0000-0000-000000000000""#),
                "{name} does not address a surface by handle: {json}"
            );
            assert!(
                !json.contains("app_id"),
                "{name} still names an app on the compositor wire: {json}"
            );
        }
    }

    /// A response and an event are distinguishable on the shared up wire.
    ///
    /// The whole point of [`FromCompositor`]: kuserd's reader has to tell a
    /// reply to its own outstanding request from something kuid said on its own
    /// initiative, and the frame is the only place that distinction can live.
    #[test]
    fn the_up_wire_distinguishes_a_reply_from_an_observation() {
        let reply = serde_json::to_string(&FromCompositor::Response(KuidResponse::SurfaceOk))
            .unwrap();
        let observed = serde_json::to_string(&FromCompositor::Event(
            CompositorEvent::SurfaceClosed {
                handle: crate::surface::SurfaceHandle::mint(),
            },
        ))
        .unwrap();
        assert_ne!(reply, observed);

        assert!(matches!(
            serde_json::from_str::<FromCompositor>(&reply).unwrap(),
            FromCompositor::Response(_)
        ));
        assert!(matches!(
            serde_json::from_str::<FromCompositor>(&observed).unwrap(),
            FromCompositor::Event(_)
        ));
    }

    /// Closing the window crosses as a gesture and nothing else: a reason, a user or a
    /// status would be the compositor asserting something only kuserd can know.
    #[test]
    fn closing_the_window_says_quit_and_carries_nothing() {
        let quit = serde_json::to_string(&CompositorEvent::QuitRequested).unwrap();
        assert_eq!(quit, r#""QuitRequested""#);
        assert_eq!(CompositorEvent::QuitRequested.variant_name(), "QuitRequested");
    }

    /// The quit gesture survives the wrapper the up wire puts it in.
    ///
    /// `FromCompositor` is what kuserd's reader actually decodes, and the one
    /// frame this unit depends on is the one that ends the daemon — so it is
    /// read back through the wrapper rather than bare.
    #[test]
    fn the_quit_gesture_arrives_as_an_observation() {
        let framed =
            serde_json::to_string(&FromCompositor::Event(CompositorEvent::QuitRequested)).unwrap();
        match serde_json::from_str::<FromCompositor>(&framed).unwrap() {
            FromCompositor::Event(CompositorEvent::QuitRequested) => {}
            other => panic!("the quit gesture did not arrive as itself: {other:?}"),
        }
    }

    /// **A prompt is no surface and names no app** (`DEC-0081`).
    ///
    /// The prompt layer is the compositor's, so its requests carry no
    /// [`SurfaceHandle`] — a handle is what a guest holds, and a prompt addressed
    /// by one would be a prompt some guest's surface could be. And the answer
    /// travels up as an observation keyed by the prompt's own id, carrying what
    /// was typed and nothing about whose verb raised it.
    #[test]
    fn a_prompt_is_no_surface_and_names_no_app() {
        let prompt = PlatformPrompt::DropTenant {
            vault: "kotton".into(),
            pool: "sam".into(),
        };
        for req in [
            KuidRequest::PromptRaise { id: 7, prompt: prompt.clone() },
            KuidRequest::PromptWithdraw { id: 7 },
        ] {
            let name = req.variant_name();
            let json = serde_json::to_string(&req).unwrap();
            assert!(!json.contains("handle"), "{name} addresses a surface: {json}");
            assert!(!json.contains("app_id"), "{name} names an app: {json}");
            let back: KuidRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(back.variant_name(), name);
        }
        for answer in [Some(PromptAnswer::Typed(SecretText::new("sam"))), None] {
            let framed = serde_json::to_string(&FromCompositor::Event(CompositorEvent::PromptAnswered {
                id: 7,
                answer: answer.clone(),
            }))
            .unwrap();
            assert!(!framed.contains("handle") && !framed.contains("app_id"), "{framed}");
            match serde_json::from_str::<FromCompositor>(&framed).unwrap() {
                FromCompositor::Event(CompositorEvent::PromptAnswered { id: 7, answer: back }) => {
                    assert_eq!(back, answer)
                }
                other => panic!("the answer did not arrive as itself: {other:?}"),
            }
        }
    }

    /// The person is told of every file, however many: each by its name, in the order asked for.
    #[test]
    fn a_dialog_is_told_the_name_of_every_file() {
        for count in [3, 40, 1024] {
            // Not in the order of their names.
            let names: Vec<String> = (0..count).rev().map(|n| format!("{n}.txt")).collect();
            let paths: Vec<String> = names.iter().enumerate().map(|(n, name)| format!("/folder {n}/{name}")).collect();
            let asked = CopiesAsked::of(&paths);
            assert_eq!((asked.count as usize, asked.names), (count, names));
        }
    }

    /// The most files one ask may name, each with the longest name in the most bytes, are one frame
    /// with room to spare.
    #[test]
    fn every_name_of_the_largest_ask_fits_one_frame() {
        for widest in ["\u{1f4c4}", "\"", "\\", "\u{1}"] {
            let saving = CopiesAsked::of(&vec![format!("/{}", widest.repeat(4096 / widest.len())); 1024]);
            assert!(saving.names.iter().all(|name| name.chars().count() == CopiesAsked::NAME_CHARS));
            let handle = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
            let raise = KuidRequest::PickRaise { id: u64::MAX, handle, pick: ComputerPick::SaveInto, saving: Some(saving) };
            let frame = serde_json::to_vec(&raise).unwrap().len();
            assert!(frame < MAX_KUID_FRAME_LEN / 16, "{widest:?}: {frame} bytes");
        }
    }

    /// A dialog is told each name without its folder, within its length, and with what draws nothing or
    /// reorders the text replaced. A run of spaces is one, and an ordinary name of any script is as it
    /// was.
    #[test]
    fn a_dialog_is_told_names_that_read_as_they_are_written() {
        let hides = [
            '\u{ad}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{e0061}', '\u{200b}', '\u{2800}', '\u{200f}', '\u{202e}', '\u{2066}',
            '\u{a0}', '\u{2003}', '\u{3000}', '\u{2028}', '\t', '\u{e000}',
        ];
        for hidden in hides {
            assert_eq!(CopiesAsked::of(&[format!("/a/b{hidden}c")]).names, ["b\u{fffd}c"], "{hidden:?}");
        }
        let paths = ["/a/one.txt", "/b/gpj.\u{202e}exe\n", &format!("/c/{}", "é".repeat(256)), "/d/four"];
        let asked = CopiesAsked::of(&paths.map(str::to_owned));
        assert_eq!(asked.count, 4);
        assert_eq!(asked.names, ["one.txt", "gpj.\u{fffd}exe\u{fffd}", &format!("{}…", "é".repeat(254)), "four"]);
        let whole = "é".repeat(CopiesAsked::NAME_CHARS);
        assert_eq!(CopiesAsked::of(&[format!("/{whole}")]).names, [whole]);
        for (name, shown) in [("a.pdf      .exe", "a.pdf .exe"), (&format!("a{}b", " ".repeat(4000)), "a b"), ("  a  b c ", " a b c ")] {
            assert_eq!(CopiesAsked::of(&[format!("/{name}")]).names, [shown], "{name:?}");
        }
        for name in [
            "Letter to Zoë (2).docx", "cafe\u{301}.txt", "письмо.pdf", "γράμμα.pdf", "契約書 最終版.pdf", "편지.txt", "رسالة.pdf",
            "מכתב.pdf", "चिट्ठी.pdf", "จดหมาย.pdf", "a\\b_#1 & 50%.csv", "📄 plan.md",
        ] {
            assert_eq!(CopiesAsked::of(&[format!("/notes/{name}")]).names, [name]);
        }
    }

    /// The two dialog messages, as they are on the wire.
    #[test]
    fn a_pick_and_its_answer_cross_as_written() {
        let handle = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
        let asked = CopiesAsked::of(&["/notes/a.pdf".to_owned()]);
        let nil = "00000000-0000-0000-0000-000000000000";
        for (pick, saving, wire) in [
            (ComputerPick::Files, None, serde_json::json!({ "id": 7, "handle": nil, "pick": "Files" })),
            (
                ComputerPick::SaveInto,
                Some(asked),
                serde_json::json!({ "id": 7, "handle": nil, "pick": "SaveInto", "count": 1, "names": ["a.pdf"] }),
            ),
        ] {
            let wire = serde_json::json!({ "PickRaise": wire });
            let raise = KuidRequest::PickRaise { id: 7, handle, pick, saving: saving.clone() };
            assert_eq!(serde_json::to_value(raise).unwrap(), wire);
            let KuidRequest::PickRaise { saving: back, .. } = serde_json::from_value(wire).unwrap() else {
                panic!("the raise did not arrive as itself")
            };
            assert_eq!(back, saving);
        }
        let picked = CompositorEvent::Picked { id: 7, shown: true, paths: vec!["/a".into()], dropped: 1 };
        let framed = serde_json::to_value(FromCompositor::Event(picked)).unwrap();
        let wire = serde_json::json!({ "Event": { "Picked": {
            "id": 7, "shown": true, "paths": ["/a"], "dropped": 1,
        } } });
        assert_eq!(framed, wire);
        let back = serde_json::from_value::<FromCompositor>(wire).unwrap();
        let FromCompositor::Event(CompositorEvent::Picked { id, shown, paths, dropped }) = back else {
            panic!("the pick did not arrive as itself")
        };
        assert_eq!((id, shown, paths, dropped), (7, true, vec!["/a".to_owned()], 1));
    }

    /// The ask to open a file outside and its answer, as they are on the wire.
    #[test]
    fn an_open_outside_and_its_answer_cross_as_written() {
        let handle = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
        for (how, wire) in [(OutsideHow::Default, "Default"), (OutsideHow::Choose, "Choose")] {
            let raise = KuidRequest::OutsideRaise { id: 7, handle, name: SecretText::new("a.pdf"), how };
            let wire = serde_json::json!({ "OutsideRaise": {
                "id": 7, "handle": "00000000-0000-0000-0000-000000000000", "name": "a.pdf", "how": wire,
            } });
            let printed = format!("{raise:?}");
            assert!(!printed.contains("a.pdf") && printed.contains("name: <redacted>"), "{printed}");
            assert_eq!(serde_json::to_value(raise).unwrap(), wire);
            let KuidRequest::OutsideRaise { how: back, .. } = serde_json::from_value(wire).unwrap() else {
                panic!("the raise did not arrive as itself")
            };
            assert_eq!(back, how);
        }
        let start = KuidRequest::OutsideStart { id: 7, path: SecretText::new("/o/5f/a.pdf") };
        assert_eq!(format!("{start:?}"), "OutsideStart { id: 7, path: <redacted> }");
        let wire = serde_json::json!({ "OutsideStart": { "id": 7, "path": "/o/5f/a.pdf" } });
        assert_eq!(serde_json::to_value(start).unwrap(), wire);
        assert!(matches!(serde_json::from_value(wire).unwrap(), KuidRequest::OutsideStart { id: 7, path } if path.expose() == "/o/5f/a.pdf"));
        for (answer, wire) in [
            (OutsideAnswer::Open, "Open"),
            (OutsideAnswer::Started, "Started"),
            (OutsideAnswer::Declined, "Declined"),
            (OutsideAnswer::NoProgram, "NoProgram"),
            (OutsideAnswer::NotShown, "NotShown"),
        ] {
            let framed = serde_json::to_value(FromCompositor::Event(CompositorEvent::OutsideAnswered { id: 7, answer })).unwrap();
            let wire = serde_json::json!({ "Event": { "OutsideAnswered": { "id": 7, "answer": wire } } });
            assert_eq!(framed, wire);
            let FromCompositor::Event(CompositorEvent::OutsideAnswered { id: 7, answer: back }) = serde_json::from_value(wire).unwrap() else {
                panic!("the answer did not arrive as itself")
            };
            assert_eq!(back, answer);
        }
    }

    /// The card about a drive, what it says from then, and its answers, as they are on the wire.
    /// **No `{:?}` of any of them prints a name.**
    #[test]
    fn a_drive_card_does_not_print_the_name() {
        let handle = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
        let name = || SecretText::new("Letters");
        let new = |refused| DriveCard::New { refused, keepers: Vec::new() };
        let one = |space_used, refused| DriveCard::OneComputer { name: name(), space_used, refused };
        for (card, wire) in [
            (new(None), serde_json::json!({ "New": { "refused": null } })),
            (new(Some(DriveNameRefusal::Taken)), serde_json::json!({ "New": { "refused": "Taken" } })),
            (new(Some(DriveNameRefusal::TooLong)), serde_json::json!({ "New": { "refused": "TooLong" } })),
            (one(None, None), serde_json::json!({ "OneComputer": { "name": "Letters", "space_used": null, "refused": null } })),
            (
                one(Some(7), Some(DriveNameRefusal::NotUsable)),
                serde_json::json!({ "OneComputer": { "name": "Letters", "space_used": 7, "refused": "NotUsable" } }),
            ),
            (
                one(Some(7), Some(DriveNameRefusal::Failed)),
                serde_json::json!({ "OneComputer": { "name": "Letters", "space_used": 7, "refused": "Failed" } }),
            ),
        ] {
            let raise = KuidRequest::DriveCardRaise { id: 7, handle, card: card.clone() };
            let now = KuidRequest::DriveCardNow { id: 7, card: card.clone() };
            for (request, wire) in [
                (raise, serde_json::json!({ "DriveCardRaise": { "id": 7, "handle": "00000000-0000-0000-0000-000000000000", "card": wire } })),
                (now, serde_json::json!({ "DriveCardNow": { "id": 7, "card": wire } })),
            ] {
                let printed = format!("{request:?}");
                assert!(!printed.contains("Letters"), "{printed}");
                assert_eq!(serde_json::to_value(request).unwrap(), wire);
                match serde_json::from_value(wire).unwrap() {
                    KuidRequest::DriveCardRaise { id: 7, card: back, .. } | KuidRequest::DriveCardNow { id: 7, card: back } => assert_eq!(back, card),
                    other => panic!("it did not arrive as itself: {}", other.variant_name()),
                }
            }
        }
        let withdraw = serde_json::to_value(KuidRequest::DriveCardWithdraw { id: 7 }).unwrap();
        assert_eq!(withdraw, serde_json::json!({ "DriveCardWithdraw": { "id": 7 } }));
        for (answer, wire) in [
            (DriveCardAnswer::Named(name()), serde_json::json!({ "Named": "Letters" })),
            (DriveCardAnswer::Closed, serde_json::json!("Closed")),
            (DriveCardAnswer::NotShown, serde_json::json!("NotShown")),
        ] {
            let event = FromCompositor::Event(CompositorEvent::DriveCardAnswered { id: 7, answer: answer.clone() });
            let printed = format!("{event:?}");
            assert!(!printed.contains("Letters"), "{printed}");
            let wire = serde_json::json!({ "Event": { "DriveCardAnswered": { "id": 7, "answer": wire } } });
            assert_eq!(serde_json::to_value(event).unwrap(), wire);
            let FromCompositor::Event(CompositorEvent::DriveCardAnswered { id: 7, answer: back }) = serde_json::from_value(wire).unwrap() else {
                panic!("the answer did not arrive as itself")
            };
            assert_eq!(back, answer);
        }
    }

    /// The cards of a drive a host keeps and their two answers, as they are on the wire. A card with
    /// none of the later fields is read with each `false`.
    #[test]
    fn the_cards_of_a_drive_a_host_keeps_are_these_bytes() {
        let name = || SecretText::new("Letters");
        let kept_by = || Some("Study".to_string());
        let shared = |on_now, hold_off, unsent| DriveCard::Shared {
            name: name(), kept_by: kept_by(), on_now, hold_off, holds: DriveHolds::WhenNeeded, copies: 2, can_eject: true, unsent,
        };
        let add = |keeps_unsent, after_recovery| DriveCard::Add { name: name(), kept_by: kept_by(), keeps_unsent, after_recovery };
        for (card, wire, earlier) in [
            (
                shared(false, true, true),
                r#"{"Shared":{"name":"Letters","kept_by":"Study","on_now":false,"hold_off":true,"holds":"WhenNeeded","copies":2,"can_eject":true,"unsent":true}}"#,
                (shared(true, false, false), r#"{"Shared":{"name":"Letters","kept_by":"Study","on_now":true,"holds":"WhenNeeded","copies":2,"can_eject":true}}"#),
            ),
            (
                add(true, true),
                r#"{"Add":{"name":"Letters","kept_by":"Study","keeps_unsent":true,"after_recovery":true}}"#,
                (add(false, false), r#"{"Add":{"name":"Letters","kept_by":"Study"}}"#),
            ),
        ] {
            assert!(!format!("{card:?}").contains("Letters"), "{card:?}");
            assert_eq!(serde_json::to_string(&card).unwrap(), wire);
            assert_eq!(serde_json::from_str::<DriveCard>(wire).unwrap(), card);
            assert_eq!(serde_json::from_str::<DriveCard>(earlier.1).unwrap(), earlier.0);
        }
        for (answer, wire) in [
            (DriveCardAnswer::Add(DriveHolds::All), r#"{"Add":"All"}"#),
            (DriveCardAnswer::Add(DriveHolds::WhenNeeded), r#"{"Add":"WhenNeeded"}"#),
            (DriveCardAnswer::Eject, r#""Eject""#),
            (DriveCardAnswer::ChangeHost, r#""ChangeHost""#),
        ] {
            assert_eq!(serde_json::to_string(&answer).unwrap(), wire);
            assert_eq!(serde_json::from_str::<DriveCardAnswer>(wire).unwrap(), answer);
        }
    }

    #[test]
    fn a_new_drive_card_lists_its_keepers_in_these_bytes() {
        let card = DriveCard::New { refused: None, keepers: vec![DriveKeeper::ThisComputer, DriveKeeper::OnlyThisComputer] };
        let wire = r#"{"New":{"refused":null,"keepers":["ThisComputer","OnlyThisComputer"]}}"#;
        assert_eq!(serde_json::to_string(&card).unwrap(), wire);
        assert_eq!(serde_json::from_str::<DriveCard>(wire).unwrap(), card);
    }

    #[test]
    fn a_card_with_no_keepers_is_the_bytes_it_was() {
        let card = DriveCard::New { refused: None, keepers: Vec::new() };
        let wire = r#"{"New":{"refused":null}}"#;
        assert_eq!(serde_json::to_string(&card).unwrap(), wire);
        assert_eq!(serde_json::from_str::<DriveCard>(wire).unwrap(), card);
    }

    #[test]
    fn a_name_for_a_keeper_is_these_bytes() {
        for (keeper, said) in [(DriveKeeper::ThisComputer, "ThisComputer"), (DriveKeeper::OnlyThisComputer, "OnlyThisComputer")] {
            let answer = DriveCardAnswer::NamedFor { name: SecretText::new("Letters"), keeper };
            let wire = format!(r#"{{"NamedFor":{{"name":"Letters","keeper":"{said}"}}}}"#);
            assert!(!format!("{answer:?}").contains("Letters"), "{answer:?}");
            assert_eq!(serde_json::to_string(&answer).unwrap(), wire);
            assert_eq!(serde_json::from_str::<DriveCardAnswer>(&wire).unwrap(), answer);
        }
    }

    #[test]
    fn the_hosts_three_cards_are_these_bytes() {
        fn is<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(value: T, wire: &str) {
            assert_eq!(serde_json::to_string(&value).unwrap(), wire);
            assert_eq!(serde_json::from_str::<T>(wire).unwrap(), value);
        }
        is(PlatformPrompt::HomeNetwork, r#""HomeNetwork""#);
        is(PlatformPrompt::HostReady { line: "kotton-instance abc".into() }, r#"{"HostReady":{"line":"kotton-instance abc"}}"#);
        for (why, said) in [
            (HostStop::NotStarted, "NotStarted"),
            (HostStop::NotHome, "NotHome"),
            (HostStop::CannotTellNetwork, "CannotTellNetwork"),
            (HostStop::NotYourHost, "NotYourHost"),
            (HostStop::DigitsDiffer, "DigitsDiffer"),
            (HostStop::NotReached, "NotReached"),
            (HostStop::Failed, "Failed"),
        ] {
            is(PlatformPrompt::HostStopped { why }, &format!(r#"{{"HostStopped":{{"why":"{said}"}}}}"#));
        }
        is(PlatformPrompt::Working { doing: Doing::SettingUpYourHost }, r#"{"Working":{"doing":"SettingUpYourHost"}}"#);
        is(PromptAnswer::Yes, r#""Yes""#);
        is(PromptAnswer::No, r#""No""#);
    }

    /// The questions that find a host at home, and their answers, as the window reads and writes
    /// them.
    #[test]
    fn the_questions_about_a_host_at_home_are_these_bytes() {
        fn is<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(value: T, wire: &str) {
            assert_eq!(serde_json::to_string(&value).unwrap(), wire);
            assert_eq!(serde_json::from_str::<T>(wire).unwrap(), value);
        }
        is(PlatformPrompt::HostWhere, r#""HostWhere""#);
        for (looked, said) in [
            (None, "null"),
            (Some(Looked::NothingAnswered), r#""NothingAnswered""#),
            (Some(Looked::CannotAsk), r#""CannotAsk""#),
        ] {
            is(PlatformPrompt::HostLine { refused: None, looked }, &format!(r#"{{"HostLine":{{"refused":null,"looked":{said}}}}}"#));
        }
        let host = |number, address: &str, newest| FoundHost { number, address: address.into(), newest };
        is(
            PlatformPrompt::WhichHost { hosts: vec![host(1, "192.168.4.31:7710", false), host(2, "192.168.4.32:7710", true)] },
            r#"{"WhichHost":{"hosts":[{"number":1,"address":"192.168.4.31:7710","newest":false},{"number":2,"address":"192.168.4.32:7710","newest":true}]}}"#,
        );
        is(PlatformPrompt::Working { doing: Doing::LookingForYourHost }, r#"{"Working":{"doing":"LookingForYourHost"}}"#);
        is(PromptAnswer::AtHome, r#""AtHome""#);
        is(PromptAnswer::Elsewhere, r#""Elsewhere""#);
        is(PromptAnswer::Host(2), r#"{"Host":2}"#);
    }

    /// Every stop of a change of host, and whether its card offers to try again.
    const CHANGE_STOPS: [(HostChangeStop, &str, bool); 13] = [
        (HostChangeStop::RunItElsewhere, "RunItElsewhere", false),
        (HostChangeStop::NotHeld, "NotHeld", false),
        (HostChangeStop::NotThatHost, "NotThatHost", false),
        (HostChangeStop::NoAnswer, "NoAnswer", true),
        (HostChangeStop::NotAdmitted, "NotAdmitted", false),
        (HostChangeStop::DigitsDiffer, "DigitsDiffer", false),
        (HostChangeStop::NotTaken, "NotTaken", false),
        (HostChangeStop::OldHostSilent, "OldHostSilent", true),
        (HostChangeStop::CopyNotKept, "CopyNotKept", true),
        (HostChangeStop::NotChanged, "NotChanged", true),
        (HostChangeStop::BothHold, "BothHold", true),
        (HostChangeStop::NotThereYet, "NotThereYet", true),
        (HostChangeStop::Failed, "Failed", true),
    ];

    /// The cards of a change of host and the answer that is theirs, as the window reads and writes
    /// them.
    #[test]
    fn the_cards_of_a_change_of_host_are_these_bytes() {
        fn is<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(value: T, wire: &str) {
            assert_eq!(serde_json::to_string(&value).unwrap(), wire);
            assert_eq!(serde_json::from_str::<T>(wire).unwrap(), value);
        }
        let study = || Some("Study".to_string());
        is(PlatformPrompt::ChangeHost { kept_by: study(), refused: None }, r#"{"ChangeHost":{"kept_by":"Study","refused":null}}"#);
        for (refused, said) in [(GivenRefusal::NotRead, "NotRead"), (GivenRefusal::OnlySaysWhere, "OnlySaysWhere")] {
            is(
                PlatformPrompt::ChangeHost { kept_by: None, refused: Some(refused) },
                &format!(r#"{{"ChangeHost":{{"kept_by":null,"refused":"{said}"}}}}"#),
            );
        }
        is(
            PlatformPrompt::HostAt { host: study(), address: "203.0.113.9:7710".into() },
            r#"{"HostAt":{"host":"Study","address":"203.0.113.9:7710"}}"#,
        );
        is(PlatformPrompt::HostDigits { digits: "042095".into() }, r#"{"HostDigits":{"digits":"042095"}}"#);
        for (holds, said) in [(DriveHolds::All, "All"), (DriveHolds::WhenNeeded, "WhenNeeded")] {
            is(
                PlatformPrompt::HostGone { host: study(), holds, words: EarlierWords::StillWork },
                &format!(r#"{{"HostGone":{{"host":"Study","holds":"{said}","words":"StillWork"}}}}"#),
            );
        }
        for (words, said) in [
            (EarlierWords::NoneMade, "NoneMade"),
            (EarlierWords::StillWork, "StillWork"),
            (EarlierWords::SomeLost, "SomeLost"),
            (EarlierWords::AllLost, "AllLost"),
        ] {
            is(
                PlatformPrompt::HostGone { host: None, holds: DriveHolds::All, words },
                &format!(r#"{{"HostGone":{{"host":null,"holds":"All","words":"{said}"}}}}"#),
            );
        }
        is(
            PlatformPrompt::HostChanged { kept_by: study(), line: Some("kotton-instance abc".into()), moved: true },
            r#"{"HostChanged":{"kept_by":"Study","line":"kotton-instance abc","moved":true}}"#,
        );
        for (why, said, _) in CHANGE_STOPS {
            is(
                PlatformPrompt::HostChangeStopped { why, host: study() },
                &format!(r#"{{"HostChangeStopped":{{"why":"{said}","host":"Study"}}}}"#),
            );
        }
        for (doing, said) in [(Doing::ReachingYourHost, "ReachingYourHost"), (Doing::MovingYourDrive, "MovingYourDrive")] {
            is(PlatformPrompt::Working { doing }, &format!(r#"{{"Working":{{"doing":"{said}"}}}}"#));
        }
        is(PromptAnswer::HostGiven(SecretText::new("abc")), r#"{"HostGiven":"abc"}"#);
        is(PromptAnswer::Gone, r#""Gone""#);
    }

    #[test]
    fn a_change_of_host_takes_its_own_answers_and_no_other() {
        for (why, said, again) in CHANGE_STOPS {
            let stopped = PlatformPrompt::HostChangeStopped { why, host: None };
            for (kind, answer) in every_answer() {
                let gone = why == HostChangeStop::OldHostSilent && kind == "gone";
                assert_eq!(stopped.takes(&answer), kind == "seen" || (again && kind == "again") || gone, "{said} and {kind}");
            }
        }
        for (prompt, _) in every_prompt() {
            let given = PromptAnswer::HostGiven(SecretText::new("abc"));
            assert_eq!(prompt.takes(&given), matches!(prompt, PlatformPrompt::ChangeHost { .. }), "{prompt:?}");
        }
    }

    #[test]
    fn a_host_line_written_before_this_still_reads() {
        let before: PlatformPrompt = serde_json::from_str(r#"{"HostLine":{"refused":"NotWhole"}}"#).unwrap();
        assert_eq!(before, PlatformPrompt::HostLine { refused: Some(LineRefusal::NotWhole), looked: None });
    }

    #[test]
    fn home_network_takes_yes_and_no_and_nothing_else() {
        for (kind, answer) in every_answer() {
            assert_eq!(PlatformPrompt::HomeNetwork.takes(&answer), ["yes", "no"].contains(&kind), "{kind}");
        }
    }

    /// That closing asks, and that it no longer does, as they are on the wire.
    #[test]
    fn closing_asks_is_the_bytes_the_window_reads() {
        for (why, wire) in [
            (Some(ClosingWhy::KeepsAHost), serde_json::json!({ "ClosingAsks": { "why": "KeepsAHost" } })),
            (None, serde_json::json!({ "ClosingAsks": { "why": null } })),
        ] {
            assert_eq!(serde_json::to_value(KuidRequest::ClosingAsks { why }).unwrap(), wire);
            let KuidRequest::ClosingAsks { why: back } = serde_json::from_value(wire).unwrap() else {
                panic!("it did not arrive as itself")
            };
            assert_eq!(back, why);
        }
    }

    const PASSPHRASE: &str = "velvet-orchard-passphrase-4417";
    const WORDS: &str = "ember tundra sapphire quartz";

    /// Every prompt, and which kinds of answer it takes.
    fn every_prompt() -> Vec<(PlatformPrompt, &'static [&'static str])> {
        vec![
            (PlatformPrompt::DropTenant { vault: "v".into(), pool: "p".into() }, &["typed"]),
            (PlatformPrompt::RemoveOperator { name: "n".into() }, &["typed"]),
            (PlatformPrompt::Welcome { refused: Some(WelcomeRefusal::WeakPassphrase) }, &["new", "another way"]),
            (
                PlatformPrompt::Unlock {
                    name: "Ada".into(),
                    refused: Some(UnlockRefusal::Wrong { attempts_remaining: Some(2) }),
                },
                &["typed", "another way"],
            ),
            (PlatformPrompt::RecoveryOffer, &["now", "later"]),
            (PlatformPrompt::RecoveryWords { words: SecretText::new(WORDS) }, &["seen"]),
            (PlatformPrompt::NoDesk, &["seen"]),
            (
                PlatformPrompt::RecoverWords {
                    words: SecretText::new(WORDS),
                    refused: Some(WordsRefusal::NotAWord { number: 3 }),
                },
                &["words", "back"],
            ),
            (PlatformPrompt::HostWhere, &["at home", "elsewhere", "back"]),
            (PlatformPrompt::HostLine { refused: Some(LineRefusal::AnotherKind), looked: None }, &["line", "back"]),
            (PlatformPrompt::WhichHost { hosts: Vec::new() }, &["host", "back"]),
            (
                PlatformPrompt::NewPassphrase {
                    why_asked: WhyPassphrase::GetItBack,
                    refused: Some(PassphraseRefusal::Weak),
                },
                &["typed", "back"],
            ),
            (PlatformPrompt::Working { doing: Doing::AskingYourHost }, &[]),
            (PlatformPrompt::RecoverStopped { why: RecoverStop::NotReached }, &["again", "back"]),
            (
                PlatformPrompt::Recovered { name: "Ada".into(), things: 3, words_retired: 1, still_coming: false, alone: false },
                &["seen"],
            ),
            (PlatformPrompt::HomeNetwork, &["yes", "no"]),
            (PlatformPrompt::HostReady { line: "a line".into() }, &["seen"]),
            (PlatformPrompt::HostStopped { why: HostStop::NotStarted }, &["seen", "again"]),
            (PlatformPrompt::HostStopped { why: HostStop::NotHome }, &["seen"]),
            (PlatformPrompt::HostStopped { why: HostStop::CannotTellNetwork }, &["seen", "again"]),
            (PlatformPrompt::HostStopped { why: HostStop::NotYourHost }, &["seen"]),
            (PlatformPrompt::HostStopped { why: HostStop::DigitsDiffer }, &["seen", "again"]),
            (PlatformPrompt::HostStopped { why: HostStop::NotReached }, &["seen", "again"]),
            (PlatformPrompt::HostStopped { why: HostStop::Failed }, &["seen", "again"]),
            (PlatformPrompt::Working { doing: Doing::SettingUpYourHost }, &[]),
            (PlatformPrompt::Working { doing: Doing::LookingForYourHost }, &[]),
            (PlatformPrompt::ChangeHost { kept_by: None, refused: Some(GivenRefusal::NotRead) }, &["host given", "back"]),
            (PlatformPrompt::HostAt { host: None, address: "203.0.113.9:7710".into() }, &["yes", "no"]),
            (PlatformPrompt::HostDigits { digits: "798095".into() }, &["yes", "no"]),
            (PlatformPrompt::HostGone { host: None, holds: DriveHolds::WhenNeeded, words: EarlierWords::AllLost }, &["yes", "no"]),
            (PlatformPrompt::HostChanged { kept_by: None, line: None, moved: true }, &["seen"]),
        ]
    }

    fn every_answer() -> [(&'static str, PromptAnswer); 17] {
        let passphrase = SecretText::new(PASSPHRASE);
        [
            ("typed", PromptAnswer::Typed(passphrase.clone())),
            ("new", PromptAnswer::NewIdentity { name: "Ada".into(), passphrase }),
            ("now", PromptAnswer::Now),
            ("later", PromptAnswer::Later),
            ("seen", PromptAnswer::Seen),
            ("another way", PromptAnswer::AnotherWay),
            ("words", PromptAnswer::Words(SecretText::new(PASSPHRASE))),
            ("line", PromptAnswer::Line("a line".into())),
            ("back", PromptAnswer::Back),
            ("again", PromptAnswer::Again),
            ("yes", PromptAnswer::Yes),
            ("no", PromptAnswer::No),
            ("at home", PromptAnswer::AtHome),
            ("elsewhere", PromptAnswer::Elsewhere),
            ("host", PromptAnswer::Host(1)),
            ("host given", PromptAnswer::HostGiven(SecretText::new(PASSPHRASE))),
            ("gone", PromptAnswer::Gone),
        ]
    }

    #[test]
    fn a_prompt_takes_its_own_kinds_of_answer_and_no_other() {
        for (prompt, kinds) in every_prompt() {
            for (kind, answer) in every_answer() {
                assert_eq!(prompt.takes(&answer), kinds.contains(&kind), "{prompt:?} and {kind}");
            }
        }
    }

    /// **Nothing on this channel that carries a passphrase, the words or what a host gave prints
    /// it**, bare or in the frame it crosses in, and each is on the wire as written.
    #[test]
    fn no_prompt_or_answer_prints_the_secret_it_carries() {
        fn hides<T: std::fmt::Debug + Serialize>(value: &T, secret: &str) {
            let printed = format!("{value:?}");
            assert!(!printed.contains(secret), "{secret:?} prints in {printed}");
            assert!(printed.contains("<redacted>"), "{printed}");
            assert!(serde_json::to_string(value).unwrap().contains(secret), "not on the wire as written");
        }
        for (prompt, _) in every_prompt() {
            let framed = KuidRequest::PromptRaise { id: 1, prompt: prompt.clone() };
            if matches!(prompt, PlatformPrompt::RecoveryWords { .. } | PlatformPrompt::RecoverWords { .. }) {
                hides(&prompt, WORDS);
                hides(&framed, WORDS);
            }
            let back: KuidRequest = serde_json::from_str(&serde_json::to_string(&framed).unwrap()).unwrap();
            assert!(matches!(back, KuidRequest::PromptRaise { id: 1, prompt: p } if p == prompt));
        }
        for (kind, answer) in every_answer() {
            let framed =
                FromCompositor::Event(CompositorEvent::PromptAnswered { id: 1, answer: Some(answer.clone()) });
            if matches!(kind, "typed" | "new" | "words" | "host given") {
                hides(&answer, PASSPHRASE);
                hides(&framed, PASSPHRASE);
            }
            let back: FromCompositor = serde_json::from_str(&serde_json::to_string(&framed).unwrap()).unwrap();
            let FromCompositor::Event(CompositorEvent::PromptAnswered { answer: back, .. }) = back else {
                panic!("the answer did not arrive as itself")
            };
            assert_eq!(back, Some(answer));
        }
    }

    /// A patch crosses as base64, and a list of numbers is not a patch.
    #[test]
    fn a_patch_crosses_as_base64() {
        let handle = crate::surface::SurfaceHandle::from_uuid(uuid::Uuid::nil());
        let json = serde_json::to_string(&KuidRequest::SurfaceCommit { handle, patch: vec![1, 2, 3] }).unwrap();
        assert!(json.contains(r#""patch":"AQID""#), "{json}");
        assert!(serde_json::from_str::<KuidRequest>(&json.replace(r#""AQID""#, "[1,2,3]")).is_err());
    }

    /// **No guest verb names the prompt layer or the dim** (`DEC-0081`,
    /// `TASK-the-platforms-prompts-are-a-compositor-layer-over-a-dimmed-desk`).
    ///
    /// The ruling's second clause: a dim across the whole desk is a signal only
    /// while nothing a guest can say produces it, so there is no verb for it on
    /// the guest's wire and never will be — the rule is an absence, and an
    /// absence is held by reading everything a guest can say. That is three
    /// files: the WIT a guest imports, the runner wire its imports become
    /// (`runner.rs` — every host call, verb and output), and the surface roles
    /// and edges a guest may ask to open (`surface.rs`, where a `Prompt` role or
    /// a `dim` field on a panel would be the breach in its most likely shape).
    /// This crate's two are read here. The WIT is the SDK's, and a release of
    /// this crate ships without it, so the SDK's own test reads it against these
    /// words (`no_import_names_the_prompt_layer_or_the_dim`, in
    /// `guest/sdk/kotton-app/src/host_wire_tests.rs`), taking them from this
    /// test so there is one list.
    ///
    /// Read as source, comments and string literals stripped, every identifier
    /// split at case and at `-`/`_`: a variant, a field, a type, a function or an
    /// interface whose words include the prompt layer's or the dim's is a verb
    /// that reaches them. The compositor's own wire — this file — is not read:
    /// only the daemon speaks it.
    #[test]
    fn no_guest_verb_names_the_prompt_layer_or_the_dim() {
        const RUNNER: &str = include_str!("runner.rs");
        const SURFACE: &str = include_str!("surface.rs");
        // What the layer and the dim are called anywhere they are named.
        const THE_LAYERS_WORDS: [&str; 11] = [
            "prompt", "prompts", "dim", "dims", "dimmed", "dimming", "scrim", "veil", "mist",
            "darken", "shade",
        ];
        for (file, src) in [("runner.rs", RUNNER), ("surface.rs", SURFACE)] {
            for word in guest_words(src) {
                assert!(
                    !THE_LAYERS_WORDS.contains(&word.as_str()),
                    "{file} gives a guest the word `{word}` — a verb, field or role that \
                     reaches the prompt layer or the dim, which only the compositor may draw"
                );
            }
        }
    }

    /// Every word of every identifier in `src`, lowercased, with `//` comments
    /// and string literals taken out first.
    fn guest_words(src: &str) -> Vec<String> {
        let mut code = String::new();
        for line in src.lines() {
            let line = match line.find("//") {
                Some(at) => &line[..at],
                None => line,
            };
            let mut in_str = false;
            let mut escaped = false;
            for c in line.chars() {
                if in_str {
                    match (escaped, c) {
                        (true, _) => escaped = false,
                        (false, '\\') => escaped = true,
                        (false, '"') => in_str = false,
                        _ => {}
                    }
                    continue;
                }
                if c == '"' {
                    in_str = true;
                    code.push(' ');
                } else {
                    code.push(c);
                }
            }
            code.push('\n');
        }
        // Rust's tests are the file's own business, not a guest's wire: each
        // `#[cfg(test)]` item is cut out to its closing brace — and only it. A
        // test module can sit in the middle of a file (`runner.rs` has one
        // above half its verbs), so cutting at the first one would leave
        // everything after it unread.
        while let Some(at) = code.find("#[cfg(test)]") {
            let Some(open) = code[at..].find('{').map(|o| at + o) else {
                code.truncate(at);
                break;
            };
            let mut depth = 0usize;
            let mut end = code.len();
            for (i, c) in code[open..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = open + i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            code.replace_range(at..end, "");
        }
        let mut words = Vec::new();
        for ident in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
            for part in ident.split(['_', '-']) {
                let mut word = String::new();
                for c in part.chars() {
                    if c.is_ascii_uppercase() && !word.is_empty() {
                        words.push(std::mem::take(&mut word));
                    }
                    word.push(c.to_ascii_lowercase());
                }
                if !word.is_empty() {
                    words.push(word);
                }
            }
        }
        words
    }
}
