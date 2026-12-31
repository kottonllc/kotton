// SPDX-License-Identifier: AGPL-3.0-or-later
//! kuserd's end of the surface channel to `kuid`.
//!
//! ## One connection, not one per message
//!
//! kuid has no socket to open: `kuserd` makes the pair before forking and
//! hands kuid the far end, so there is exactly one connection and it lasts as
//! long as the process does.
//!
//! Reconnect logic never appears. Connection
//! lifetime *is* process lifetime, and `supervise_kuid` already owns restart:
//! it makes a new pair, calls [`SurfaceProxy::attach`], and on exit calls
//! [`SurfaceProxy::detach`]. There is no state where a stale connection needs
//! re-establishing, because a broken pair means a dead child.
//!
//! ## Why a mutex rather than a channel
//!
//! Requests are request/response and the far end answers them in order, so
//! sends have to be serialised. A mutex says that directly. Contention is not
//! a concern at surface-patch rates, and the alternative — a writer task with a
//! queue — would add a place for patches to pile up unobserved.
//!
//! ## Both directions, one wire
//!
//! kuserd sends `KuidRequest` and reads the reply, and everything kuid has to
//! *say* — input events, a patch it could not apply, a window the user closed —
//! arrives here too, as [`CompositorEvent`], and not on kuserd's **named**
//! socket as a client with a bearer token (see [`kotton_wire::kuid_ipc`]).
//!
//! That makes this a two-direction channel on one descriptor, which is what the
//! reader task below is for. It cannot be avoided by adding a second
//! `socketpair`: the child rebuilds its end from the standard streams, because
//! doing it from a bare fd needs `unsafe` and the workspace denies it, so there
//! are exactly two std handles and a second pair would land on the same two.
//! The discriminator therefore lives in the frame — [`FromCompositor`] — and
//! the reader routes by it.
//!
//! Replies go to the one outstanding request (the mutex guarantees there is at
//! most one); events go to the sink kuserd drains. An event needs no reply, so
//! nothing flows back the other way for it.
//!
//! ## Who holds which surface
//!
//! `kuid` is told a minted [`SurfaceHandle`] for every surface, not an
//! `app_id`, and the association an app id would carry — *which app holds this
//! surface* — lives on this side of the wire, in [`SurfaceProxy::owners`].
//!
//! It is here rather than on the daemon because this is the one object that
//! spans both directions of the channel: the same type that sends `SurfaceOpen`
//! is the one that receives the keystroke that has to be routed back. A second
//! home would be a second answer.
//!
//! What this buys is not tidiness. Given an app id, `kuid` could decide which
//! surface is the desktop by comparing it against a hardcoded
//! `"sh.kotton.shell"`, which any installed app may also carry: the desk is the
//! program the daemon started as one, and only the daemon knows which that is.
//! With no app id on this wire there is nothing to compare.
//!
//! ## What is sent before a compositor attaches
//!
//! The daemon opens the shell's surface as part of booting, and `kuid` is a
//! child process that takes milliseconds to come up. On the owner's machine
//! the `SurfaceOpen` arrives here about 14 ms before [`SurfaceProxy::attach`]
//! does; dropped, `kuid` would buffer every commit for a surface nobody had
//! told it about, and no window would ever open.
//!
//! So a request sent with no writer attached is **held**, per surface, and
//! written in order when one attaches. Dropping still exists, behind a bound
//! that **frames cannot fill at structure's expense**.
//! [`Held`] carries the rules — an open is held once, a close cancels a held
//! open, geometry and stacking keep only their latest, and commits accumulate as
//! an ordered run because `0x02` mutation batches are incremental. The bounds
//! are [`BACKLOG_SURFACES`] and [`BACKLOG_BYTES`], and only the second one ever
//! drops anything an app sent.
//!
//! A queue that bounded *requests* and dropped the newest at the bound would
//! put frames and structure in one queue: one drawing app fills sixty-four
//! slots in a second or two, and then the `SurfaceOpen` of the next window is
//! what gives way — the same defect under a new name, on exactly the path
//! `detach` keeps open while `supervise_kuid` backs off for up to sixty
//! seconds.
//!
//! The backlog lives *inside* the same lock as the writer, which is what makes
//! "in order" true rather than hoped for: [`SurfaceProxy::send`] cannot take the
//! lock while a flush holds it, so a request racing the attach lands behind the
//! held ones instead of overtaking them.
//!
//! The other repair — have the daemon await the compositor before launching the
//! shell — is not taken: it couples the shell's launch to a process a headless
//! machine never spawns, and a headless machine is a real one.

use kotton_ipc::{frame_within, read_frame_within};
use kotton_wire::ipc::SecretText;
use kotton_wire::kuid_ipc::{shown_name, MAX_KUID_FRAME_LEN};
use kotton_app::daemon::transfers::{drive_card, NotShown, Picked};
use kotton_wire::{ClosingWhy, CompositorEvent, ComputerPick, CopiesAsked, DriveCard, DriveCardAnswer, FromCompositor, KuidRequest, KuidResponse, OutsideAnswer, OutsideHow, PromptAnswer};
use kotton_wire::SurfaceHandle;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tracing::warn;

/// How many *surfaces* the backlog holds while no compositor is attached.
///
/// The bound is on surfaces rather than on requests, and that is the whole
/// repair over the first version of this queue. A bound on requests is a bound a
/// **drawing app fills**: one app committing frames pushes the queue to its
/// limit in a second or two, and then the next `SurfaceOpen` — a window the
/// person just asked for — is the thing that gives way. Frames are unbounded in
/// number and structure is not, so they cannot share a bound.
///
/// Only a surface nobody has held anything for yet can be refused here, and only
/// when sixty-four others are already held. No amount of drawing creates an
/// entry, so no amount of drawing can push out an open or a close.
const BACKLOG_SURFACES: usize = 64;

/// How many bytes of held commit payload the backlog holds, across all surfaces.
///
/// Commits are the only variable-size thing here and one frame may be up to
/// [`MAX_KUID_FRAME_LEN`], so a count would not be a bound on
/// memory. **Structure is never dropped for this**: exceeding it evicts held
/// *frames*, starting with the run of whichever surface is holding the most —
/// the app that filled it loses its own frames rather than a quiet window losing
/// its two boot patches.
const BACKLOG_BYTES: usize = 4 * 1024 * 1024;

/// The bytes of `req` that are not a fixed-size field.
///
/// Only two variants carry any: a commit's patch, and the title on an open.
/// Every other variant is a handle and a couple of integers, so its contribution
/// to a memory bound is noise and is counted as nothing.
fn payload_bytes(req: &KuidRequest) -> usize {
    match req {
        KuidRequest::SurfaceCommit { patch, .. } => patch.len(),
        KuidRequest::SurfaceOpen { title, .. } => title.len(),
        _ => 0,
    }
}

/// Which surface `req` is about. Every *surface* variant on this wire addresses
/// one, which is what lets the backlog be keyed by surface at all.
///
/// `None` for the computer's dialogs ([`SurfaceProxy::pick`]), the card that asks to open a file
/// outside ([`SurfaceProxy::open_outside`]) and those about a drive
/// ([`SurfaceProxy::raise_drive_card`]), and for the platform's prompts, which are the compositor's
/// own layer and no surface's — and which are never held: a question asked of a
/// desk that is not there is answered *no desk* now ([`SurfaceProxy::ask`]),
/// not asked later of whoever attaches.
fn handle_of(req: &KuidRequest) -> Option<SurfaceHandle> {
    match req {
        KuidRequest::SurfaceOpen { handle, .. }
        | KuidRequest::SurfaceCommit { handle, .. }
        | KuidRequest::SurfaceClose { handle }
        | KuidRequest::SurfaceResize { handle, .. }
        | KuidRequest::SurfaceSetTitle { handle, .. }
        | KuidRequest::SurfaceRaise { handle }
        | KuidRequest::SurfaceRestore { handle } => Some(*handle),
        KuidRequest::PromptRaise { .. } | KuidRequest::PromptWithdraw { .. } | KuidRequest::PickRaise { .. } => None,
        KuidRequest::OutsideRaise { .. } | KuidRequest::OutsideStart { .. } => None,
        KuidRequest::DriveCardRaise { .. } | KuidRequest::DriveCardNow { .. } | KuidRequest::DriveCardWithdraw { .. } => None,
        KuidRequest::ClosingAsks { .. } => None,
    }
}

/// What is waiting to be read off one attached channel.
///
/// One per attachment, shared by the writer and that attachment's reader, so a
/// reader that ends wakes the askers of its own channel and of no later one.
#[derive(Default)]
struct Waiting {
    /// The reader has ended, so nothing more is ever answered here. Checked under
    /// the lock a slot is registered under, which is what makes a request sent after
    /// the last read fail rather than wait.
    closed: bool,
    /// The one outstanding request's slot. At most one at a time — the mutex around
    /// the whole [`Channel`] is what makes that true.
    reply: Option<oneshot::Sender<KuidResponse>>,
    /// **The platform's prompts, asked and not yet answered**, by id.
    ///
    /// The reader fulfils a slot the moment the answer arrives — **not** through the
    /// event sink. The sink is drained one event at a time by
    /// `handle_compositor_event`, and an asker waiting on this answer may be serviced
    /// *inside* one of those events. An answer queued behind the event that is waiting
    /// for it would never be read.
    prompts: HashMap<u64, oneshot::Sender<Option<PromptAnswer>>>,
    /// The computer's dialogs that are open, by id, answered as the prompts are. One whose asker
    /// went is here until it is answered: it is open on the glass until then.
    picks: HashMap<u64, oneshot::Sender<Result<Picked, NotShown>>>,
    /// What was asked of the files to open outside, by id, answered as the prompts are.
    opens: HashMap<u64, (AskedOutside, oneshot::Sender<OutsideAnswer>)>,
    /// The cards of those the person chose Open on, of which nothing was started yet.
    chosen: std::collections::HashSet<u64>,
    /// The cards about a drive that are up, by id. Each is answered as often as the person gives a
    /// name, and is here until it is down.
    drive_cards: HashMap<u64, mpsc::UnboundedSender<DriveCardAnswer>>,
}

/// Which of the two an answer about a file to open outside is waited on for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AskedOutside {
    Raise,
    Start,
}

type Shared = Arc<std::sync::Mutex<Waiting>>;

/// What became of one request.
enum Wrote {
    /// The compositor did it.
    Done,
    /// The compositor answered that it could not.
    Declined,
    /// It is over [`MAX_KUID_FRAME_LEN`], so nothing was written and the channel is as
    /// it was. The words name the cap.
    OverCap(String),
    /// The channel is gone.
    Gone,
}

/// Why a prompt could not be asked: there is no desk to ask it on.
///
/// A headless machine, a compositor between restarts, or one that refused the
/// frame. The verb that needed the answer is refused in these words rather than
/// taken without it — the prompt is the verb's guard, not a courtesy.
pub const NO_DESK: &str =
    "there is no desktop to ask on — this needs the person's answer on the platform's own prompt, \
     and no compositor is drawing one";

/// What is being held for one surface, and the one place the rules about
/// superseding live.
///
/// **Kept, because it is structure and there is at most one of each:**
///
/// - `open` — held once. A surface is opened once; the handle is minted per
///   surface and never reused, so there is no second open to reconcile.
/// - `close` — and it **cancels a held open**: if `kuid` was never told the
///   surface exists, the honest delivery is nothing at all. Without that rule a
///   window opens on the glass that nothing will ever close, and
///   [`SurfaceProxy::close`] has already dropped the owner, so it is not even in
///   [`SurfaceProxy::windows`] for the person to act on.
/// - `resize`, `title` and `front` (raise/restore) — **latest wins**. Each is a
///   single current wish — about geometry, about what the window is called,
///   about stacking — and an older one is not a step towards the newer one.
///
/// **Kept whole, and deliberately not coalesced:**
///
/// - `commits` — an ordered run. It is tempting to keep only the newest, and it
///   would be wrong: `0x02` mutation batches are *incremental* and are the
///   primary path (`guest/sdk/kotton-app/src/render.rs`). The
///   shell's own boot is `commit_css` (a `0x01` document establishing `<head>`
///   and an empty `<body>`) followed by `commit_component` (a `0x02` batch
///   against that body) — two patches, measured on its boot.
///   Keeping "the latest" there delivers the batch without the document it
///   mutates, which is the desk not drawing. `kuid` says the same
///   thing from its side about its own buffer: *"a surface may send multiple
///   patches before Open fires … so we queue all of them and replay in order"*
///   (`core/kuid/src/main.rs`).
#[derive(Default)]
struct Held {
    open: Option<KuidRequest>,
    resize: Option<KuidRequest>,
    /// The latest title. One slot, because a title is a single current wish
    /// about what the frame says and an older one is not a step towards it.
    title: Option<KuidRequest>,
    /// The ordered run of commits, oldest first. Never partially dropped — a
    /// suffix of incremental batches applied to a document that never got its
    /// earlier ones is corruption wearing a frame's clothes.
    commits: VecDeque<KuidRequest>,
    /// [`payload_bytes`] summed over [`Self::commits`].
    commit_bytes: usize,
    /// This surface's run was evicted for the byte bound, so its held frames are
    /// no longer a run and further ones are refused rather than held as a
    /// fragment. The window still opens; what it shows is whatever the app draws
    /// next.
    run_evicted: bool,
    /// The latest raise/restore. One slot for both: each is the same ask — put
    /// this window in front of the person — and the newer one is the live wish.
    front: Option<KuidRequest>,
    close: Option<KuidRequest>,
}

impl Held {
    /// Everything held for this surface, in the order it must cross.
    ///
    /// Open, then geometry, then what the frame says, then the frames in the
    /// order they were drawn, then the stacking ask, then the close.
    fn into_requests(self) -> Vec<KuidRequest> {
        let mut out = Vec::with_capacity(3 + self.commits.len());
        out.extend(self.open);
        out.extend(self.resize);
        out.extend(self.title);
        out.extend(self.commits);
        out.extend(self.front);
        out.extend(self.close);
        out
    }
}

/// The half of a live pair that kuserd writes on, plus the slot the reader task
/// fulfils replies into.
struct Writer {
    /// The child's stdin.
    ///
    /// Boxed rather than typed as `ChildStdin` so the tests below can drive the
    /// real [`SurfaceProxy::send`] and [`SurfaceProxy::attach`] over a `duplex`
    /// without spawning a process — the same move [`crate::infer_proxy`] made,
    /// and for the same reason. The security property is untouched by it: it
    /// comes from the descriptors being *handed to the child at spawn*, not from
    /// their Rust type. What the spawn site passes is still a pipe pair, which
    /// exists on every platform this builds for where `tokio::net::unix` does
    /// not.
    half: Box<dyn AsyncWrite + Unpin + Send>,
    /// Registered in before a frame is written, and fulfilled by the reader.
    waiting: Shared,
}

/// The writer, if one is attached, and what is waiting for one.
///
/// One lock over both, deliberately. Two would be two orders — the order things
/// were queued in and the order they are written in — and the whole point of the
/// backlog is that there is only one.
#[derive(Default)]
struct Channel {
    /// `None` before the first attach, and again once the child exits.
    writer: Option<Writer>,
    /// What is held for each surface, in the order the surfaces were first seen.
    ///
    /// A `Vec` rather than a map plus a separate order: the order *is* the
    /// structure, at most [`BACKLOG_SURFACES`] entries are ever in it, and a
    /// linear scan of sixty-four handles at surface-patch rates is nothing. Two
    /// structures would be two things that can disagree about which surfaces
    /// exist.
    ///
    /// **Not cleared by [`SurfaceProxy::detach`].** After a compositor exits the
    /// surfaces it drew are gone, so what is held across a restart is mostly
    /// frames a fresh `kuid` has no surface for — and `kuid` already buffers
    /// exactly those. Holding them is no worse than dropping them, and it keeps
    /// the case that matters, which
    /// `a_request_sent_after_a_detach_is_held_for_the_next_attach` and
    /// `a_flood_of_frames_cannot_evict_an_open_or_a_close` are the proof of: a
    /// surface opened while the compositor is down still opens when it returns.
    backlog: Vec<(SurfaceHandle, Held)>,
    /// [`Held::commit_bytes`] summed over [`Self::backlog`], kept as it changes
    /// so the bound is a comparison rather than a walk of every run per send.
    backlog_bytes: usize,
}

/// kuserd's handle on the surface channel.
pub struct SurfaceProxy {
    conn: Arc<Mutex<Channel>>,
    /// Where [`CompositorEvent`]s go. Set once at startup by
    /// [`SurfaceProxy::on_event`]; the reader task clones it per attach.
    events: std::sync::Mutex<Option<mpsc::UnboundedSender<CompositorEvent>>>,
    /// Which app holds each open surface — the host's private map.
    ///
    /// **Not on the wire, and that is the point.** `kuid` is told a handle, a
    /// tier and a title; the association between a handle and an app is written
    /// here, by [`SurfaceProxy::open`], and read here, by
    /// [`SurfaceProxy::owner`], when an event comes back up. A compositor that
    /// could name the owner of the surface it is reporting would be asserting
    /// something only this daemon knows.
    ///
    /// A `std::sync::Mutex` rather than tokio's: every access is a map lookup
    /// with no await inside it, and `owner` is called from the event drain where
    /// an async lock would be a lock held across a routing decision for no
    /// reason.
    owners: std::sync::Mutex<HashMap<SurfaceHandle, SurfaceOwner>>,
    /// The app stack, as the compositor last reported it.
    ///
    /// Front-most last. Written by the event drain when
    /// [`CompositorEvent::WindowsChanged`] arrives and read when the designated app asks
    /// for the window list, which is why it is held rather than requested: a guest is
    /// blocked on that ask, and asking the display server inside it would put a process
    /// that is free to be slow in the path of a call it is not otherwise part of.
    ///
    /// Empty until the first report, which is the truth on a headless node — there is no
    /// compositor, so there are no windows, and the list says so rather than inventing the
    /// surfaces this daemon opened into nothing.
    windows: std::sync::Mutex<Vec<kotton_wire::kuid_ipc::CompositorWindow>>,
    /// The last prompt id handed out. Ids are this daemon's, per process, and
    /// mean nothing but *which question*.
    next_prompt: std::sync::atomic::AtomicU64,
    /// Held by the one supervisor of a compositor: see [`SurfaceProxy::supervise`].
    supervised: Arc<Mutex<()>>,
    /// How many times a compositor has attached: see [`SurfaceProxy::attachments`].
    attached: watch::Sender<u64>,
}

/// What this daemon privately knows about a surface it opened.
///
/// **Never on any wire.** `kuid` is told a handle, a role and a title; the association
/// between a handle, an app and the name the person approved is written here and read here.
/// It is more than a bare `app_id` because a window list has to say what each window is
/// *called*, and the honest source for that is the name this
/// daemon sent to be drawn, not the copy the display server holds.
struct SurfaceOwner {
    app_id: String,
    /// `manifest.app.name`, as the install prompt showed it. The host's word,
    /// written here when the surface was opened and never by a guest.
    name: String,
    /// What the holder calls this surface — `surface.set-title`, bounded to
    /// [`kotton_wire::MAX_TITLE_CHARS`] before it reaches this daemon.
    ///
    /// **Kept here and not asked of the compositor.** `kuid` draws the title
    /// because it draws the frame, and its window reports deliberately carry no
    /// strings at all ([`kotton_wire::kuid_ipc::CompositorWindow`]) — a list
    /// assembled from what `kuid` was told would be this daemon quoting its own
    /// words back through a process that has no need to be trusted with them.
    /// So the copy every window list is built from is this one.
    title: Option<String>,
}

impl Default for SurfaceProxy {
    fn default() -> Self {
        Self::new()
    }
}

impl SurfaceProxy {
    pub fn new() -> Self {
        Self {
            conn: Arc::new(Mutex::new(Channel::default())),
            events: std::sync::Mutex::new(None),
            owners: std::sync::Mutex::new(HashMap::new()),
            windows: std::sync::Mutex::new(Vec::new()),
            next_prompt: std::sync::atomic::AtomicU64::new(0),
            supervised: Arc::default(),
            attached: watch::Sender::new(0),
        }
    }

    /// Route [`CompositorEvent`]s to `sink` from here on.
    ///
    /// Called once during daemon startup, before any pair is attached. An event
    /// arriving with no sink installed is dropped with a warning rather than
    /// buffered: the alternative is a queue that fills during a startup failure
    /// and then replays a flood of stale keystrokes into whatever launched
    /// afterwards.
    pub fn on_event(&self, sink: mpsc::UnboundedSender<CompositorEvent>) {
        *self.events.lock().unwrap() = Some(sink);
    }

    /// Take ownership of kuserd's end of a freshly created pair.
    ///
    /// Called as soon as the child is spawned, so a surface event racing its start
    /// finds a channel rather than a hole.
    ///
    /// The ends are the pipes the child was given as its standard streams, on every
    /// platform. There is no path to them, so there is no admission check to write.
    pub async fn attach<W, R>(&self, write_half: W, read_half: R)
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        // Already two independent handles -- a pipe pair arrives split, where a
        // socket had to be halved.
        let waiting = Shared::default();
        let events = self.events.lock().unwrap().clone();
        let (conn, theirs) = (Arc::clone(&self.conn), Arc::clone(&waiting));

        let mut guard = self.conn.lock().await;
        guard.writer = Some(Writer {
            half: Box::new(write_half),
            waiting,
        });
        // The reader's end is this channel's end. Our half of it goes too, so a
        // compositor still running reads that its daemon has gone from this channel. It is
        // to exit then with a status that is not 0, which is what has it started again
        // (`kotton_wire::kuid_ipc`, *How the compositor ends*).
        tokio::spawn(async move {
            read_from_compositor(Box::new(read_half), Arc::clone(&theirs), events).await;
            let mut channel = conn.lock().await;
            if channel.writer.as_ref().is_some_and(|w| Arc::ptr_eq(&w.waiting, &theirs)) {
                channel.writer = None;
            }
        });

        // Everything sent before there was anywhere to send it, in the order it
        // must cross, before this lock is released to anyone else. A held
        // `SurfaceOpen` is the window opening at all; the run behind it is the
        // frames that were drawn into nothing.
        let queued = guard.drain();
        if !queued.is_empty() {
            tracing::info!(
                held = queued.len(),
                "SurfaceProxy: compositor attached; delivering what was held"
            );
        }
        let mut rest = queued.into_iter();
        for req in rest.by_ref() {
            // The pair broke mid-flush. What is left goes back on the backlog
            // for the next attach rather than into a dead pipe one frame at a
            // time.
            match guard.write_one(&req).await {
                Wrote::Gone => break,
                Wrote::OverCap(why) => self.say_over_cap(&req, why),
                Wrote::Done | Wrote::Declined => {}
            }
        }
        for req in rest {
            guard.hold(req);
        }
        drop(guard);
        self.attached.send_modify(|n| *n += 1);
    }

    /// The place of the one supervisor of a compositor, held for as long as it supervises.
    /// `None` while another holds it.
    pub fn supervise(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        Arc::clone(&self.supervised).try_lock_owned().ok()
    }

    /// How many times a compositor has attached, and word of the next time.
    ///
    /// What the front door waits on: a prompt goes with the compositor that drew it,
    /// so the question is asked again of the one that follows.
    pub fn attachments(&self) -> watch::Receiver<u64> {
        self.attached.subscribe()
    }

    /// Whether a compositor is attached and still being read.
    pub async fn is_attached(&self) -> bool {
        let guard = self.conn.lock().await;
        guard.writer.as_ref().is_some_and(|w| !w.waiting.lock().unwrap().closed)
    }

    /// Tell the app that `req`, about one of its surfaces, was too large to send.
    ///
    /// By the road a surface error the compositor reports takes, so the app is told in
    /// its own export and never waits on this channel. The channel stays up.
    fn say_over_cap(&self, req: &KuidRequest, reason: String) {
        warn!(variant = req.variant_name(), "SurfaceProxy: {reason} (request dropped)");
        let Some(handle) = handle_of(req) else { return };
        if let Some(sink) = &*self.events.lock().unwrap() {
            let _ = sink.send(CompositorEvent::SurfaceError { handle, reason });
        }
    }

    /// Drop our end, because the child that held the other one is gone.
    pub async fn detach(&self) {
        let mut guard = self.conn.lock().await;
        guard.writer = None;
    }

    /// Record who holds `handle`, then tell `kuid` to open it.
    ///
    /// The recording happens first and unconditionally, including on a headless
    /// node where the send is dropped: the map is what routes a *future* event,
    /// and a surface whose owner was never written down is one whose keystrokes
    /// have nowhere to go.
    pub async fn open(
        &self,
        handle: SurfaceHandle,
        app_id: &str,
        spec: kotton_wire::SurfaceSpec,
    ) -> io::Result<()> {
        self.owners.lock().unwrap().insert(
            handle,
            SurfaceOwner {
                app_id: app_id.to_string(),
                name: spec.title.clone(),
                title: None,
            },
        );
        let kotton_wire::SurfaceSpec {
            role,
            edge,
            title,
            width,
            height,
        } = spec;
        self.send(KuidRequest::SurfaceOpen {
            handle,
            role,
            edge,
            title,
            width,
            height,
        })
        .await
    }

    pub async fn commit(&self, handle: SurfaceHandle, patch: Vec<u8>) -> io::Result<()> {
        self.send(KuidRequest::SurfaceCommit { handle, patch })
            .await
    }

    pub async fn close(&self, handle: SurfaceHandle) -> io::Result<()> {
        self.owners.lock().unwrap().remove(&handle);
        self.send(KuidRequest::SurfaceClose { handle }).await
    }

    pub async fn resize(&self, handle: SurfaceHandle, width: u32, height: u32) -> io::Result<()> {
        self.send(KuidRequest::SurfaceResize {
            handle,
            width,
            height,
        })
        .await
    }

    /// Record what the holder calls `handle`, and tell the compositor to draw it.
    ///
    /// **Both halves, and the order matters less than the fact that there are two.** The
    /// record here is what [`Self::windows`] answers from, so a dock sees the new title on
    /// its next paint whether or not a compositor is attached; the send is what puts it in
    /// the frame. A surface this daemon has no owner for is one that closed while the call
    /// was in flight — the record is simply not written, and nothing is forwarded either,
    /// because a title for a surface that is gone is a title `kuid` would hold forever.
    ///
    /// The string arrived already cut to [`kotton_wire::MAX_TITLE_CHARS`]: the bound is
    /// applied where the handle is resolved against the asking instance's own surfaces
    /// (`core/app`'s `bounded_title`), so no unbounded copy is ever stored here.
    pub async fn set_title(&self, handle: SurfaceHandle, title: String) -> io::Result<()> {
        {
            let mut owners = self.owners.lock().unwrap();
            let Some(owner) = owners.get_mut(&handle) else {
                return Ok(());
            };
            owner.title = Some(title.clone());
        }
        self.send(KuidRequest::SurfaceSetTitle { handle, title })
            .await
    }

    /// Forward a guest's ask that `handle` be brought to the front.
    ///
    /// Nothing is checked here. The handle came out of the asking guest's own
    /// resource table, so it is one that guest holds; what happens to it is
    /// `kuid`'s call.
    pub async fn raise(&self, handle: SurfaceHandle) -> io::Result<()> {
        self.send(KuidRequest::SurfaceRaise { handle }).await
    }

    /// Drop the record of a surface that is already gone.
    ///
    /// For the direction [`Self::close`] does not cover: the *person* dismissed
    /// the window, so `kuid` dropped the layer and told us about it rather than
    /// being told. Without this the map keeps an entry for a surface nothing can
    /// draw on, and a later event for that handle would be routed to an app
    /// that no longer holds it — the first bug a `handle -> app_id` map can
    /// have, and the reason it is written here beside the map rather than left
    /// to the caller.
    pub fn forget(&self, handle: SurfaceHandle) {
        self.owners.lock().unwrap().remove(&handle);
    }

    /// Which app holds `handle`, if this daemon opened it.
    ///
    /// `None` for a handle nobody opened — which is what a forged one would be,
    /// though nothing can forge one: the compositor only ever reports handles
    /// this daemon sent it.
    pub fn owner(&self, handle: SurfaceHandle) -> Option<String> {
        self.owners
            .lock()
            .unwrap()
            .get(&handle)
            .map(|o| o.app_id.clone())
    }

    /// Record the app stack the compositor just reported, and answer whether it moved.
    ///
    /// Last one wins, wholesale: the compositor sends what it has rather than a diff, so
    /// there is no order to reconcile and no state here that can drift from the glass.
    ///
    /// **The answer is what decides whether the designated app is nudged**, so the
    /// dock's window list is not as stale as its last repaint, which is why it is
    /// the compositor's report that is compared and not the joined list [`Self::windows`]
    /// builds. A window the person closed is taken out of `owners` by the close event,
    /// which can reach this daemon before the report that drops it from the stack; the
    /// joined list would already have lost it by then and would read the report as no
    /// change. The report cannot: it is what the glass says, before and after.
    ///
    /// And an unchanged report is not a nudge. That is what keeps the nudge from being a
    /// loop — the dock repaints, the pill resizes, and a panel is not in this list — and
    /// what keeps a compositor that reports on every repaint from making the dock repaint
    /// on every repaint.
    pub fn note_windows(&self, windows: Vec<kotton_wire::kuid_ipc::CompositorWindow>) -> bool {
        let mut held = self.windows.lock().unwrap();
        let moved = *held != windows;
        *held = windows;
        moved
    }

    /// Every open `Window` surface, in the host's words.
    ///
    /// **The join that makes the list the host's view.** The compositor says which windows
    /// are in the stack, in what order, and which are minimised — the half only it knows.
    /// This daemon says what each one is called, out of [`SurfaceOwner`] — the half only it
    /// knows.
    ///
    /// Two strings come out of the second half and they are not interchangeable: `name` is
    /// the host's attribution, which no guest writes, and `title` is what the holder called
    /// the window through `surface.set-title`. The guest's words travel — that is what a
    /// title is for — and they travel in a field that says *what this window is about* and
    /// can never be mistaken for the one that says whose it is.
    ///
    /// A handle the daemon has no owner for is **dropped**, not listed with a placeholder:
    /// it is a surface closed while the report was in flight, and a window in the list that
    /// nothing can be said about is a row the person cannot act on.
    pub fn windows(&self) -> Vec<kotton_wire::HostWindow> {
        let owners = self.owners.lock().unwrap();
        self.windows
            .lock()
            .unwrap()
            .iter()
            .filter_map(|w| {
                owners.get(&w.handle).map(|o| kotton_wire::HostWindow {
                    handle: w.handle,
                    name: o.name.clone(),
                    title: o.title.clone(),
                    minimised: w.minimised,
                })
            })
            .collect()
    }

    /// Forward the designated app's ask that a window be brought back to the person.
    ///
    /// The handle was resolved on the caller's side from the asking instance's own list of
    /// ids, so it is a window that instance was shown. What happens to it is `kuid`'s.
    pub async fn restore(&self, handle: SurfaceHandle) -> io::Result<()> {
        self.send(KuidRequest::SurfaceRestore { handle }).await
    }

    /// **Ask the person the platform's question, on the compositor's prompt
    /// layer, and wait for their answer: at most `within`, or as long as they take.**
    ///
    /// `Ok(Some(answer))` is of a kind `prompt` takes. `Ok(None)` is declined: by the
    /// person, by another prompt taking its place, by an answer of a kind it does not
    /// take, or by `within` running out, in which case the prompt is withdrawn so the
    /// desk does not go on asking a question nobody is waiting on. `Err` is
    /// [`NO_DESK`]: no compositor is attached, the one attached could not raise it, or it
    /// went away before it was answered; [`Self::is_attached`] tells the second from the
    /// others. Nothing is held for the next one.
    ///
    /// **Whether the answer is right is the caller's.** This decides nothing about it;
    /// the door that raised the prompt is the one that knows what was asked.
    pub async fn ask(
        &self,
        prompt: kotton_wire::PlatformPrompt,
        within: Option<std::time::Duration>,
    ) -> Result<Option<PromptAnswer>, String> {
        match within {
            None => self.ask_until(prompt, std::future::pending()).await,
            Some(within) => self.ask_until(prompt, async { tokio::time::sleep(within).await }).await,
        }
    }

    /// [`Self::ask`], for as long as the question holds: once `over` is done it is withdrawn, and
    /// is `Ok(None)`. `over` is first polled once the question is up, and an answer that is here
    /// by then is taken before it.
    pub(crate) async fn ask_until(
        &self,
        prompt: kotton_wire::PlatformPrompt,
        over: impl std::future::Future<Output = ()>,
    ) -> Result<Option<PromptAnswer>, String> {
        let id = self
            .next_prompt
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        let raise = KuidRequest::PromptRaise { id, prompt };
        let (tx, rx) = oneshot::channel();
        let waiting = {
            let mut guard = self.conn.lock().await;
            let Some(writer) = &guard.writer else {
                return Err(NO_DESK.to_string());
            };
            let waiting = Arc::clone(&writer.waiting);
            // Registered before the frame is written, as `write_one` registers its
            // reply slot: a person quicker than this task must not find no slot.
            waiting.lock().unwrap().prompts.insert(id, tx);
            if !matches!(guard.write_one(&raise).await, Wrote::Done) {
                waiting.lock().unwrap().prompts.remove(&id);
                return Err(NO_DESK.to_string());
            }
            waiting
        };
        let answered = tokio::select! {
            biased;
            answered = rx => answered,
            () = over => {
                waiting.lock().unwrap().prompts.remove(&id);
                let _ = self.send(KuidRequest::PromptWithdraw { id }).await;
                return Ok(None);
            }
        };
        // The reader dropped the slot: the channel closed with the question up.
        let answer = answered.map_err(|_| NO_DESK.to_string())?;
        let KuidRequest::PromptRaise { prompt, .. } = &raise else {
            unreachable!("raised above")
        };
        Ok(answer.filter(|a| prompt.takes(a)))
    }

    /// Show the computer's own dialog over the window `handle` is, and wait for what the person
    /// picks, as long as they take. An error where none was shown, or where the compositor went
    /// with it up.
    ///
    /// The compositor says that it showed none and not why. That another is open is this
    /// daemon's to know, which asked for it.
    ///
    /// The slot is this call's. An answer that finds none moves nothing.
    pub async fn pick(&self, handle: SurfaceHandle, pick: ComputerPick, saving: Option<CopiesAsked>) -> Result<Picked, NotShown> {
        self.owner(handle).ok_or(NotShown::NoWindow)?;
        let id = self.next_prompt.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();
        let not_shown = {
            let mut guard = self.conn.lock().await;
            let waiting = Arc::clone(&guard.writer.as_ref().ok_or(NotShown::NoWindow)?.waiting);
            let not_shown = {
                let mut waiting = waiting.lock().unwrap();
                let not_shown = if waiting.picks.is_empty() { NotShown::NoPicker } else { NotShown::AnotherOpen };
                waiting.picks.insert(id, tx);
                not_shown
            };
            let wrote = guard.write_one(&KuidRequest::PickRaise { id, handle, pick, saving }).await;
            if !matches!(wrote, Wrote::Done) {
                waiting.lock().unwrap().picks.remove(&id);
                return Err(if matches!(wrote, Wrote::Gone) { NotShown::NoWindow } else { not_shown });
            }
            not_shown
        };
        // The reader dropped the slot: the compositor went with the dialog up.
        rx.await.unwrap_or(Err(NotShown::NoWindow)).map_err(|why| if why == NotShown::NoWindow { why } else { not_shown })
    }

    /// Ask the person, on the compositor's card over the window `handle` is, whether the file at
    /// `file` in their tree may be opened in another program. It waits as long as they take, and
    /// answers the card's id where they chose Open, for [`Self::start_outside`]. Otherwise it is
    /// [`OutsideAnswer::Declined`], or [`OutsideAnswer::NotShown`] where no card was shown or the
    /// compositor went with it up.
    ///
    /// The card is given the file's name as a person can read it ([`shown_name`]), and no folder. An
    /// answer that finds nobody waiting moves nothing.
    pub async fn ask_outside(&self, handle: SurfaceHandle, file: &str) -> Result<u64, OutsideAnswer> {
        if self.owner(handle).is_none() {
            return Err(OutsideAnswer::NotShown);
        }
        let id = self.next_prompt.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let raise = KuidRequest::OutsideRaise { id, handle, name: SecretText::new(shown_name(file)), how: OutsideHow::Default };
        match self.answered_outside(id, AskedOutside::Raise, raise, |_| true).await {
            Some(OutsideAnswer::Open) => Ok(id),
            Some(OutsideAnswer::Declined) => Err(OutsideAnswer::Declined),
            _ => Err(OutsideAnswer::NotShown),
        }
    }

    /// Have the computer open `copy`, a place this daemon wrote, for the card `id` that the person chose
    /// Open on ([`Self::ask_outside`]). Whether a program was started. `None` where the compositor answers
    /// neither, and where the one that showed the card is gone or has been asked to start it before: then
    /// nothing is sent.
    pub async fn start_outside(&self, id: u64, copy: String) -> Option<bool> {
        let start = KuidRequest::OutsideStart { id, path: SecretText::new(copy) };
        match self.answered_outside(id, AskedOutside::Start, start, |waiting| waiting.chosen.remove(&id)).await? {
            OutsideAnswer::Started => Some(true),
            OutsideAnswer::NoProgram => Some(false),
            _ => None,
        }
    }

    /// Send `request`, where `may_send` says so of what waits on the compositor that is attached, and
    /// wait for its answer about `id`.
    async fn answered_outside(
        &self,
        id: u64,
        asked: AskedOutside,
        request: KuidRequest,
        may_send: impl FnOnce(&mut Waiting) -> bool,
    ) -> Option<OutsideAnswer> {
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.conn.lock().await;
            let waiting = guard.writer.as_ref().map(|writer| Arc::clone(&writer.waiting))?;
            {
                let mut waiting = waiting.lock().unwrap();
                if !may_send(&mut waiting) {
                    return None;
                }
                waiting.opens.insert(id, (asked, tx));
            }
            if !matches!(guard.write_one(&request).await, Wrote::Done) {
                waiting.lock().unwrap().opens.remove(&id);
                return None;
            }
        }
        rx.await.ok()
    }

    /// Show the compositor's `card` about a drive over the window `handle` is. `None` where nobody
    /// holds the window, no compositor is attached, or the one attached could not: there is then
    /// nothing to wait on. What is answered ends where the compositor goes with the card up.
    pub async fn raise_drive_card(&self, handle: SurfaceHandle, card: DriveCard) -> Option<drive_card::Up> {
        self.owner(handle)?;
        let id = self.next_prompt.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let (tx, answers) = mpsc::unbounded_channel();
        let mut guard = self.conn.lock().await;
        let waiting = Arc::clone(&guard.writer.as_ref()?.waiting);
        waiting.lock().unwrap().drive_cards.insert(id, tx);
        if !matches!(guard.write_one(&KuidRequest::DriveCardRaise { id, handle, card }).await, Wrote::Done) {
            waiting.lock().unwrap().drive_cards.remove(&id);
            return None;
        }
        Some(drive_card::Up { id, answers })
    }

    /// Have the card `id` ([`Self::raise_drive_card`]) say `card` from now.
    pub async fn drive_card_now(&self, id: u64, card: DriveCard) {
        let _ = self.send(KuidRequest::DriveCardNow { id, card }).await;
    }

    /// Take the card `id` ([`Self::raise_drive_card`]) down. An answer to it moves nothing after this.
    pub async fn withdraw_drive_card(&self, id: u64) {
        if let Some(writer) = &self.conn.lock().await.writer {
            writer.waiting.lock().unwrap().drive_cards.remove(&id);
        }
        let _ = self.send(KuidRequest::DriveCardWithdraw { id }).await;
    }

    /// Tell the window that closing it asks first, and why, or that it no longer does. A compositor
    /// that does not know the request says so and goes on. With none attached it is not kept: what
    /// attaches is told then (`home_host`).
    pub async fn closing_asks(&self, why: Option<ClosingWhy>) {
        let _ = self.send(KuidRequest::ClosingAsks { why }).await;
    }

    /// Send one request, or hold it until a compositor attaches.
    ///
    /// Always returns `Ok`. A compositor that is not running, or a channel that
    /// broke mid-frame, must not fail the app that was drawing — the reason the
    /// old name said "fire and forget". It never was: when there is a writer it
    /// awaits the response. Only the *errors* are forgotten.
    ///
    /// **Holding, not dropping, is what changed in 2026-09.** With no writer the
    /// request goes on the backlog and the caller is answered now; it
    /// is written when [`Self::attach`] runs. A caller cannot be told "later"
    /// any other way — `open` is awaited inside a launch, and blocking it on a
    /// process that a headless node never starts is a coupling refused.
    async fn send(&self, req: KuidRequest) -> io::Result<()> {
        let mut guard = self.conn.lock().await;
        // Read under the lock the frame is written under, and [`Self::close`] forgets the
        // holder before it takes it, so no frame about a surface follows its close.
        if let Some(handle) = handle_of(&req) {
            if !matches!(req, KuidRequest::SurfaceClose { .. }) && self.owner(handle).is_none() {
                tracing::debug!(surface = %handle, variant = req.variant_name(), "SurfaceProxy: nobody holds the surface; not sent");
                return Ok(());
            }
        }
        if guard.writer.is_none() {
            guard.hold(req);
            return Ok(());
        }
        // The backlog is empty whenever a writer is attached: `attach` drains it
        // under this same lock before releasing it, and the only thing that
        // clears the writer also stops the drain. So writing straight through
        // here cannot overtake anything.
        if let Wrote::OverCap(why) = guard.write_one(&req).await {
            self.say_over_cap(&req, why);
        }
        Ok(())
    }
}

impl Channel {
    /// Keep `req` for the compositor that has not attached yet.
    ///
    /// Held **per surface**, under the rules on [`Held`]: structure supersedes
    /// or cancels, frames accumulate as a run. Nothing a drawing app sends can
    /// displace an open or a close, because frames and structure do not share a
    /// bound: sharing one would let a drawing app's frames push out the open of
    /// the next window, and that window would never appear.
    fn hold(&mut self, req: KuidRequest) {
        // A prompt is never held — see [`handle_of`]. [`SurfaceProxy::ask`] does
        // not send one without a writer, so this is a withdraw for a desk that
        // has already gone, and a desk that has gone has taken the prompt with it.
        let Some(handle) = handle_of(&req) else {
            tracing::debug!(variant = req.variant_name(), "SurfaceProxy: no desk; a prompt request is not held");
            return;
        };
        let idx = match self.backlog.iter().position(|(h, _)| *h == handle) {
            Some(i) => i,
            None => {
                if self.backlog.len() >= BACKLOG_SURFACES {
                    warn!(
                        variant = req.variant_name(),
                        surface = %handle,
                        held_surfaces = self.backlog.len(),
                        "SurfaceProxy: no surface channel and the backlog is full of other surfaces (request dropped)"
                    );
                    return;
                }
                self.backlog.push((handle, Held::default()));
                self.backlog.len() - 1
            }
        };

        match req {
            KuidRequest::SurfaceOpen { .. } => self.backlog[idx].1.open = Some(req),
            KuidRequest::SurfaceResize { .. } => self.backlog[idx].1.resize = Some(req),
            KuidRequest::SurfaceSetTitle { .. } => self.backlog[idx].1.title = Some(req),
            KuidRequest::SurfaceRaise { .. } | KuidRequest::SurfaceRestore { .. } => {
                self.backlog[idx].1.front = Some(req)
            }
            KuidRequest::SurfaceClose { .. } => {
                let held = &mut self.backlog[idx].1;
                let freed = held.commit_bytes;
                // A close over a held open is the whole exchange cancelling.
                // `kuid` was never told this surface exists, so telling it now
                // and then telling it to forget is two frames of a window that
                // was never wanted — and the owner is already gone from
                // `owners`, so the person could not close it themselves.
                let never_opened = held.open.is_some();
                *held = Held::default();
                if !never_opened {
                    held.close = Some(req);
                }
                self.backlog_bytes -= freed;
                if never_opened {
                    self.backlog.remove(idx);
                }
            }
            KuidRequest::PromptRaise { .. } | KuidRequest::PromptWithdraw { .. } | KuidRequest::PickRaise { .. }
            | KuidRequest::OutsideRaise { .. } | KuidRequest::OutsideStart { .. }
            | KuidRequest::DriveCardRaise { .. } | KuidRequest::DriveCardNow { .. } | KuidRequest::DriveCardWithdraw { .. }
            | KuidRequest::ClosingAsks { .. } => {
                unreachable!("a prompt has no handle and returned above")
            }
            KuidRequest::SurfaceCommit { .. } => {
                let bytes = payload_bytes(&req);
                if self.backlog[idx].1.close.is_some() {
                    // A frame for a window that is on its way out.
                    return;
                }
                // Make room by evicting whole runs, biggest first, which is the
                // app that filled the budget rather than whoever committed next.
                while self.backlog_bytes + bytes > BACKLOG_BYTES && self.evict_largest_run() {}
                if self.backlog_bytes + bytes > BACKLOG_BYTES || self.backlog[idx].1.run_evicted {
                    let held = &mut self.backlog[idx].1;
                    if !held.run_evicted {
                        let freed = held.commit_bytes;
                        held.commits.clear();
                        held.commit_bytes = 0;
                        held.run_evicted = true;
                        self.backlog_bytes -= freed;
                    }
                    return;
                }
                let held = &mut self.backlog[idx].1;
                held.commit_bytes += bytes;
                held.commits.push_back(req);
                self.backlog_bytes += bytes;
            }
        }
    }

    /// Drop the held frames of whichever surface holds the most, keeping its
    /// structure. `false` when there were none to drop.
    ///
    /// **A run goes whole or not at all.** A `0x02` batch edits the document its
    /// predecessors built, so a surviving suffix would be applied to a document
    /// that never received the earlier ones — a corrupted window rather than a
    /// stale one. Dropping the run leaves the surface opening with whatever the
    /// app draws next, which is the honest outcome and the one stated in the
    /// record.
    fn evict_largest_run(&mut self) -> bool {
        let Some((idx, _)) = self
            .backlog
            .iter()
            .enumerate()
            .map(|(i, (_, h))| (i, h.commit_bytes))
            .filter(|(_, bytes)| *bytes > 0)
            .max_by_key(|(_, bytes)| *bytes)
        else {
            return false;
        };
        let handle = self.backlog[idx].0;
        let held = &mut self.backlog[idx].1;
        let freed = held.commit_bytes;
        let dropped = held.commits.len();
        held.commits.clear();
        held.commit_bytes = 0;
        held.run_evicted = true;
        self.backlog_bytes -= freed;
        warn!(
            surface = %handle,
            dropped,
            freed_bytes = freed,
            "SurfaceProxy: held frames exceed the backlog budget; dropping this surface's run (its window still opens)"
        );
        true
    }

    /// Everything held, in the order it must cross: surfaces in the order they
    /// were first seen, and within a surface the order on [`Held`].
    fn drain(&mut self) -> Vec<KuidRequest> {
        self.backlog_bytes = 0;
        std::mem::take(&mut self.backlog)
            .into_iter()
            .flat_map(|(_, held)| held.into_requests())
            .collect()
    }

    /// Write one request on the attached writer and await its reply.
    ///
    /// [`Wrote::Gone`] when the pair broke, having dropped the writer: nothing
    /// further will succeed on it, so the next caller gets the clear "no
    /// channel" path — now a hold — rather than another write into a dead pipe.
    async fn write_one(&mut self, req: &KuidRequest) -> Wrote {
        let Some(writer) = self.writer.as_mut() else {
            return Wrote::Gone;
        };
        // Refused before anything is written, so the compositor reads no frame it
        // would have to refuse and end the channel over.
        let frame = match frame_within(req, MAX_KUID_FRAME_LEN) {
            Ok(frame) => frame,
            Err(e) => return Wrote::OverCap(e.to_string()),
        };

        // Register the reply slot *before* writing. The reader task is already
        // running, so a compositor that answers instantly would otherwise find
        // no slot and log a stray reply.
        let (tx, rx) = oneshot::channel();
        {
            let mut waiting = writer.waiting.lock().unwrap();
            if !waiting.closed {
                waiting.reply = Some(tx);
            }
        }

        let sent = async {
            writer.half.write_all(&frame).await?;
            writer.half.flush().await
        };
        if let Err(e) = sent.await {
            warn!(error = %e, variant = req.variant_name(), "SurfaceProxy: send to kuid failed (request dropped)");
            writer.waiting.lock().unwrap().reply.take();
            self.writer = None;
            return Wrote::Gone;
        }

        match rx.await {
            Ok(KuidResponse::SurfaceOk) => Wrote::Done,
            // The answer has two variants, so this is kuid's `Error`, in answer
            // to the request. kuid is this device's own daemon, and its `Error`
            // is said (a reader of this device's own daemon says the daemon's
            // `Error` as written); but its text may carry an app's words, and a
            // guest's text is another party's, so it is quoted within this
            // sentence.
            Ok(KuidResponse::Error { message }) => {
                warn!(
                    "SurfaceProxy: kuid could not act on the request: {}",
                    kotton_wire::note::quoted_cut(&message)
                );
                Wrote::Declined
            }
            // The slot was dropped: the reader has ended, or ended before this was
            // written. Same terminal state as a failed write.
            Err(_) => {
                warn!("SurfaceProxy: surface channel closed awaiting reply (request dropped)");
                self.writer = None;
                Wrote::Gone
            }
        }
    }
}

/// Read kuid's side of the pair until it closes, routing by frame kind.
///
/// This is the only reader of the descriptor. A second one would race for
/// buffered bytes and lose a frame silently, which is the same reason the guest
/// runner has exactly one owner of its stdio.
async fn read_from_compositor(
    mut half: Box<dyn AsyncRead + Unpin + Send>,
    waiting: Shared,
    events: Option<mpsc::UnboundedSender<CompositorEvent>>,
) {
    loop {
        let frame = match read_frame_within::<FromCompositor, _>(&mut half, MAX_KUID_FRAME_LEN).await {
            kotton_ipc::FrameRead::Frame(frame) => frame,
            // The pair closed. For a channel handed over at spawn that is how
            // the conversation ends, and `supervise_kuid` is already watching
            // the child that held the other end.
            kotton_ipc::FrameRead::EndOfStream => break,
            // The compositor is still there and sent something this end will
            // not read. Said out loud rather than folded into the close above:
            // a stray line on kuid's stdout and a kuid that exited are
            // different events, and only one of them is anybody's fault.
            kotton_ipc::FrameRead::Refused(refusal) => {
                tracing::error!(
                    %refusal,
                    "SurfaceProxy: kuid sent a frame this end refuses; dropping the channel"
                );
                break;
            }
        };
        match frame {
            FromCompositor::Response(resp) => match waiting.lock().unwrap().reply.take() {
                Some(tx) => {
                    // The receiver is gone only if `send` was cancelled. Nothing
                    // to do about a reply nobody is waiting for.
                    let _ = tx.send(resp);
                }
                // A reply nobody asked for: by its name and no field (an
                // answer not asked for is said by its name and no field).
                None => warn!(answer = %resp.name(), "SurfaceProxy: reply with no outstanding request"),
            },
            // **Straight to the one waiting, never through the sink** — see
            // [`Waiting::prompts`] for the deadlock that routing it through
            // the drain would be.
            FromCompositor::Event(CompositorEvent::PromptAnswered { id, answer }) => {
                match waiting.lock().unwrap().prompts.remove(&id) {
                    Some(slot) => {
                        let _ = slot.send(answer);
                    }
                    None => tracing::debug!(id, "SurfaceProxy: an answer to a prompt nobody is waiting on"),
                }
            }
            // The same way, and no further than the one waiting: these are paths on the computer.
            FromCompositor::Event(CompositorEvent::Picked { id, shown, paths, dropped }) => {
                match waiting.lock().unwrap().picks.remove(&id) {
                    Some(slot) => {
                        let paths = paths.into_iter().map(Into::into).collect();
                        let _ = slot.send(if shown { Ok(Picked { paths, dropped }) } else { Err(NotShown::NoPicker) });
                    }
                    None => tracing::debug!(id, "SurfaceProxy: an answer to a dialog nobody is waiting on"),
                }
            }
            FromCompositor::Event(CompositorEvent::OutsideAnswered { id, answer }) => {
                let mut waiting = waiting.lock().unwrap();
                match waiting.opens.remove(&id) {
                    Some((asked, slot)) => {
                        // Before the asker is woken, so that it finds it. To a start it says nothing.
                        if (asked, answer) == (AskedOutside::Raise, OutsideAnswer::Open) {
                            waiting.chosen.insert(id);
                        }
                        if slot.send(answer).is_err() {
                            waiting.chosen.remove(&id);
                        }
                    }
                    None => tracing::debug!(id, "SurfaceProxy: an answer about a file to open outside nobody is waiting on"),
                }
            }
            FromCompositor::Event(CompositorEvent::DriveCardAnswered { id, answer }) => {
                let mut waiting = waiting.lock().unwrap();
                let stays_up = matches!(answer, DriveCardAnswer::Named(_) | DriveCardAnswer::NamedFor { .. });
                let was_waited_on = waiting.drive_cards.get(&id).is_some_and(|slot| slot.send(answer).is_ok());
                if !(was_waited_on && stays_up) {
                    waiting.drive_cards.remove(&id);
                }
                if !was_waited_on {
                    tracing::debug!(id, "SurfaceProxy: an answer to a card about a drive nobody is waiting on");
                }
            }
            FromCompositor::Event(event) => match &events {
                Some(sink) => {
                    if sink.send(event).is_err() {
                        warn!("SurfaceProxy: event sink closed; compositor events are being lost");
                    }
                }
                None => warn!(
                    variant = event.variant_name(),
                    "SurfaceProxy: compositor event with no sink installed (dropped)"
                ),
            },
        }
    }
    // Nothing more is read here. Every slot is dropped, which is what `write_one`
    // reads as gone and `ask` as no desk, and none is taken after this.
    let mut waiting = waiting.lock().unwrap();
    waiting.closed = true;
    waiting.reply = None;
    waiting.prompts.clear();
    waiting.picks.clear();
    waiting.opens.clear();
    waiting.chosen.clear();
    waiting.drive_cards.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_ipc::write_frame;
    use kotton_wire::SurfaceRole;
    use tokio::io::{AsyncReadExt, DuplexStream};

    /// A compositor that answers without deserialising, deliberately.
    ///
    /// A test double that read `KuidRequest` frames would be a second acceptor
    /// of that type — the thing `channel-check` forbids, and one it could not
    /// tell apart from `kuid` itself. So this reads the length-prefixed frame as
    /// bytes, reports it verbatim, and answers `SurfaceOk`. What the test then
    /// asserts on is the wire, which is the only place the order is real.
    fn fake_compositor(
        read: DuplexStream,
        write: DuplexStream,
    ) -> mpsc::UnboundedReceiver<String> {
        compositor_answering(read, write, KuidResponse::SurfaceOk)
    }

    /// [`fake_compositor`], answering every frame with `answer`.
    fn compositor_answering(
        mut read: DuplexStream,
        mut write: DuplexStream,
        answer: KuidResponse,
    ) -> mpsc::UnboundedReceiver<String> {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let mut len = [0u8; 4];
                if read.read_exact(&mut len).await.is_err() {
                    break;
                }
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                if read.read_exact(&mut body).await.is_err() {
                    break;
                }
                if tx
                    .send(String::from_utf8_lossy(&body).into_owned())
                    .is_err()
                {
                    break;
                }
                if write_frame(
                    &mut write,
                    &FromCompositor::Response(answer.clone()),
                )
                .await
                .is_err()
                {
                    break;
                }
            }
        });
        rx
    }

    /// **An answer not asked for is said by its name and no field**: a reply
    /// kuid sends with no request outstanding is logged by its name, and
    /// nothing it carries.
    #[test]
    fn a_reply_nobody_asked_for_is_logged_by_its_name_alone() {
        let said = crate::logged(|| {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let (read, mut write) = tokio::io::duplex(64 * 1024);
                let stray = FromCompositor::Response(KuidResponse::Error { message: "FIELD-d1e5".into() });
                write_frame(&mut write, &stray).await.unwrap();
                drop(write);
                read_from_compositor(Box::new(read), Shared::default(), None).await;
            })
        });
        assert!(!said.contains("FIELD-d1e5"), "a field of the reply was logged: {said}");
        assert!(said.contains("answer=Error"), "the reply was not named: {said}");
    }

    /// **A reader of this device's own daemon says the daemon's `Error` as
    /// written**, and a guest's text is another party's: kuid's `Error` in
    /// answer to a request is logged with its message, quoted within the
    /// proxy's own sentence, since the message may carry an app's words.
    #[test]
    fn kuids_error_in_answer_to_a_request_is_logged_quoted() {
        let message = "the app said: no room\nFORGED-e7a0 line";
        let said = crate::logged(|| {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let proxy = SurfaceProxy::new();
                let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
                let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
                let mut seen =
                    compositor_answering(kuid_read, kuid_write, KuidResponse::Error { message: message.into() });
                proxy.attach(daemon_write, daemon_read).await;
                let (_, h) = handle();
                proxy
                    .open(
                        h,
                        "com.example.notes",
                        kotton_wire::SurfaceSpec {
                            role: SurfaceRole::Window,
                            edge: None,
                            title: "Notes".into(),
                            width: 400,
                            height: 300,
                        },
                    )
                    .await
                    .expect("an open kuid refuses does not fail the launch");
                seen.recv().await.expect("the open crossed");
            })
        });
        let quoted = kotton_wire::note::quoted_cut(message);
        assert!(
            said.contains(&format!("kuid could not act on the request: {quoted}")),
            "kuid's message was not said, quoted: {said}"
        );
        assert!(!said.contains("no room\nFORGED-e7a0"), "kuid's message was printed unquoted: {said}");
    }

    /// A handle with a value the test can look for in the frame the proxy
    /// wrote. `mint` would do for everything but that one assertion.
    fn handle() -> (uuid::Uuid, SurfaceHandle) {
        let id = uuid::Uuid::from_u128(0x5eed);
        (id, SurfaceHandle::from_uuid(id))
    }

    /// Open `h`, since only a surface somebody holds is drawn on.
    async fn open(proxy: &SurfaceProxy, h: SurfaceHandle) {
        let spec = kotton_wire::SurfaceSpec {
            role: SurfaceRole::Window,
            edge: None,
            title: "Kotton".into(),
            width: 1024,
            height: 768,
        };
        proxy.open(h, "sh.kotton.shell", spec).await.expect("an open does not fail the launch");
    }

    /// **No frame about a surface follows its close**: a commit, a raise and a resize that come
    /// after are not sent, and the next surface's frames are.
    #[tokio::test]
    async fn nothing_about_a_surface_follows_its_close() {
        let proxy = SurfaceProxy::new();
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;
        let (_, h) = handle();
        open(&proxy, h).await;
        proxy.close(h).await.unwrap();
        proxy.commit(h, vec![1]).await.unwrap();
        proxy.raise(h).await.unwrap();
        proxy.resize(h, 1, 1).await.unwrap();
        open(&proxy, SurfaceHandle::mint()).await;
        for name in ["SurfaceOpen", "SurfaceClose", "SurfaceOpen"] {
            let crossed = seen.recv().await.expect("the channel stays up");
            assert!(crossed.contains(name), "{name}, and not {crossed}");
        }
    }

    /// **A report that moved the stack says so, and one that did not says nothing.**
    /// The answer is
    /// whether the designated app is nudged, so a false `true` is a repaint loop and a
    /// false `false` is the stale dock this was built to end.
    ///
    /// The close case is the one that needs the compositor's report and not the joined
    /// list: the close event takes the window out of `owners` first, after which
    /// [`SurfaceProxy::windows`] has already lost it — and the report that drops it from
    /// the stack must still read as a move.
    #[tokio::test]
    async fn a_windows_report_answers_whether_the_stack_moved() {
        use kotton_wire::kuid_ipc::CompositorWindow;
        let proxy = SurfaceProxy::new();
        let (_, h) = handle();
        let spec = || kotton_wire::SurfaceSpec {
            role: SurfaceRole::Window,
            edge: None,
            title: "Files".into(),
            width: 400,
            height: 300,
        };
        proxy.open(h, "sh.kotton.shell", spec()).await.unwrap();
        let open = vec![CompositorWindow { handle: h, minimised: false }];

        assert!(proxy.note_windows(open.clone()), "a window appeared: that is a move");
        assert!(!proxy.note_windows(open.clone()), "the same stack again is not a move");
        assert!(
            proxy.note_windows(vec![CompositorWindow { handle: h, minimised: true }]),
            "a window put away is a move — the dock draws it differently"
        );
        assert!(proxy.note_windows(open.clone()));

        // The person closes it: the close lands first and the owner goes …
        proxy.forget(h);
        assert!(proxy.windows().is_empty(), "the joined list has already lost it");
        // … and the report that follows is still a move, because it is the glass that
        // is compared and not the join.
        assert!(proxy.note_windows(Vec::new()), "a window closed: that is a move");
        assert!(!proxy.note_windows(Vec::new()));
    }

    /// The measured failure, as a test: the shell's surface is opened and
    /// committed 14 ms before `kuid` gets its pipes, and both have to arrive —
    /// in that order — once it does.
    #[tokio::test]
    async fn a_surface_opened_before_the_compositor_attaches_is_delivered_on_attach() {
        let proxy = SurfaceProxy::new();
        let (id, h) = handle();

        proxy
            .open(
                h,
                "sh.kotton.shell",
                kotton_wire::SurfaceSpec {
                    role: SurfaceRole::Window,
                    edge: None,
                    title: "Kotton".into(),
                    width: 1024,
                    height: 768,
                },
            )
            .await
            .expect("an open with no compositor does not fail the launch");
        proxy
            .commit(h, b"\x01<h1>welcome</h1>".to_vec())
            .await
            .expect("a commit with no compositor does not fail the draw");

        // Nothing has been written anywhere yet — there was nowhere to write.
        // The owner was still recorded, which is what routes a later event.
        assert_eq!(proxy.owner(h).as_deref(), Some("sh.kotton.shell"));

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);

        proxy.attach(daemon_write, daemon_read).await;

        let first = seen.recv().await.expect("the open crossed");
        let second = seen.recv().await.expect("the commit crossed");
        assert!(first.contains("SurfaceOpen"), "first frame: {first}");
        assert!(
            !first.contains("welcome"),
            "the open carries no patch: {first}"
        );
        assert!(second.contains("SurfaceCommit"), "second frame: {second}");
        assert!(
            second.contains(&id.to_string()),
            "the commit addresses the surface that was opened: {second}"
        );
    }

    /// **The defect the first version of this queue had.** A drawing app floods
    /// the backlog while the compositor is down — `supervise_kuid` backs off for
    /// up to sixty seconds, so this is a second or two of frames — and then a
    /// second window opens and a third one closes. With one bound over frames
    /// and structure, the open and the close were what gave way. Here neither
    /// can be reached by drawing.
    #[tokio::test]
    async fn a_flood_of_frames_cannot_evict_an_open_or_a_close() {
        let proxy = SurfaceProxy::new();
        let (_, drawing) = handle();
        let opening_id = uuid::Uuid::from_u128(0xbee);
        let closing_id = uuid::Uuid::from_u128(0xcafe);
        let opening = SurfaceHandle::from_uuid(opening_id);
        let closing = SurfaceHandle::from_uuid(closing_id);

        // `closing` was opened before the compositor went away, so its open is
        // not held here — only its close is, and a close with no held open has
        // to cross.
        let megabyte = vec![0u8; 1024 * 1024];
        for _ in 0..16 {
            proxy
                .commit(drawing, megabyte.clone())
                .await
                .expect("held or dropped, never an error");
        }
        proxy
            .open(
                opening,
                "com.example.notes",
                kotton_wire::SurfaceSpec {
                    role: SurfaceRole::Window,
                    edge: None,
                    title: "Notes".into(),
                    width: 400,
                    height: 300,
                },
            )
            .await
            .expect("the open is held");
        proxy.close(closing).await.expect("the close is held");

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;

        let mut frames = Vec::new();
        while let Ok(frame) = seen.try_recv() {
            frames.push(frame);
        }
        assert!(
            frames
                .iter()
                .any(|f| f.contains("SurfaceOpen") && f.contains(&opening_id.to_string())),
            "the open of a window asked for during the flood crossed: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|f| f.contains("SurfaceClose") && f.contains(&closing_id.to_string())),
            "the close crossed: {frames:?}"
        );
        // Sixteen megabytes were committed into a four-megabyte budget, so the
        // drawing surface's run was evicted whole rather than delivered as a
        // fragment.
        assert!(
            !frames.iter().any(|f| f.contains("SurfaceCommit")),
            "no fragment of the evicted run crossed: {frames:?}"
        );
    }

    /// An open held and then closed before anything attached: `kuid` is told
    /// **neither**.
    ///
    /// It was never told the surface exists, so opening it now and closing it in
    /// the next frame is a window flashing onto the glass that nobody asked to
    /// see — and `close` has already dropped the owner, so between those two
    /// frames it is not in `windows()` either and the person could not act on
    /// it.
    #[tokio::test]
    async fn an_open_closed_before_attach_reaches_kuid_as_nothing() {
        let proxy = SurfaceProxy::new();
        let (_, h) = handle();

        proxy
            .open(
                h,
                "com.example.notes",
                kotton_wire::SurfaceSpec {
                    role: SurfaceRole::Window,
                    edge: None,
                    title: "Notes".into(),
                    width: 400,
                    height: 300,
                },
            )
            .await
            .expect("the open is held");
        proxy
            .commit(h, b"\x01<p>gone</p>".to_vec())
            .await
            .expect("held");
        proxy.close(h).await.expect("the close cancels it");

        assert!(
            proxy.conn.lock().await.backlog.is_empty(),
            "nothing is left to send"
        );

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;

        assert!(
            seen.try_recv().is_err(),
            "a surface kuid never heard of is not opened and then closed"
        );
    }

    /// A surface's frames are a **run**, not a latest: the shell's boot is a
    /// `0x01` document followed by a `0x02` batch against it, and keeping only
    /// the newest would deliver the batch without the document it mutates.
    #[tokio::test]
    async fn the_held_frames_of_a_surface_cross_as_a_run() {
        let proxy = SurfaceProxy::new();
        let (_, h) = handle();

        proxy
            .open(
                h,
                "sh.kotton.shell",
                kotton_wire::SurfaceSpec {
                    role: SurfaceRole::Window,
                    edge: None,
                    title: "Kotton".into(),
                    width: 1024,
                    height: 768,
                },
            )
            .await
            .expect("held");
        proxy
            .commit(
                h,
                b"\x01<html><head><style>body{}</style></head><body></body></html>".to_vec(),
            )
            .await
            .expect("held");
        proxy
            .commit(h, b"\x02{\"edits\":[]}".to_vec())
            .await
            .expect("held");

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;

        let first = seen.recv().await.expect("the open crossed");
        let second = seen.recv().await.expect("the css document crossed");
        let third = seen.recv().await.expect("the mutation batch crossed");
        assert!(first.contains("SurfaceOpen"), "{first}");
        // The patch is base64 on the wire: `ATxo` is the document (`0x01`, `<h`) and
        // `Ansi` the batch against it (`0x02`, `{"`).
        assert!(
            second.contains(r#""patch":"ATxo"#),
            "the 0x01 document is not dropped for the newer batch: {second}"
        );
        assert!(
            third.contains(r#""patch":"Ansi"#),
            "the 0x02 batch follows it: {third}"
        );
    }

    /// The byte bound evicts whole runs rather than growing, and the structure
    /// of every surface survives it.
    #[tokio::test]
    async fn a_backlog_of_large_patches_is_bounded_by_bytes() {
        let proxy = SurfaceProxy::new();
        let (_, h) = handle();

        proxy
            .open(
                h,
                "sh.kotton.shell",
                kotton_wire::SurfaceSpec {
                    role: SurfaceRole::Window,
                    edge: None,
                    title: "Kotton".into(),
                    width: 1024,
                    height: 768,
                },
            )
            .await
            .expect("held");
        let megabyte = vec![0u8; 1024 * 1024];
        for _ in 0..8 {
            proxy
                .commit(h, megabyte.clone())
                .await
                .expect("held or dropped, never an error");
        }

        let guard = proxy.conn.lock().await;
        assert!(
            guard.backlog_bytes <= BACKLOG_BYTES,
            "held {} bytes",
            guard.backlog_bytes
        );
        assert_eq!(guard.backlog.len(), 1, "the surface is still held");
        assert!(
            guard.backlog[0].1.open.is_some(),
            "the open survives the eviction of the frames behind it"
        );
    }

    /// A surface nobody has held anything for can still be refused — but only by
    /// sixty-four *other surfaces*, never by frames.
    #[tokio::test]
    async fn the_backlog_is_bounded_by_surfaces() {
        let proxy = SurfaceProxy::new();
        for i in 0..(BACKLOG_SURFACES as u128 + 8) {
            let h = SurfaceHandle::from_uuid(uuid::Uuid::from_u128(0x1000 + i));
            proxy
                .open(
                    h,
                    "com.example.notes",
                    kotton_wire::SurfaceSpec {
                        role: SurfaceRole::Window,
                        edge: None,
                        title: "Notes".into(),
                        width: 10,
                        height: 10,
                    },
                )
                .await
                .expect("held or dropped, never an error");
        }
        let guard = proxy.conn.lock().await;
        assert_eq!(guard.backlog.len(), BACKLOG_SURFACES);
    }

    /// A compositor that exits does not take the daemon's next surface with it:
    /// what is sent while it is gone is held for the one that replaces it.
    #[tokio::test]
    async fn a_request_sent_after_a_detach_is_held_for_the_next_attach() {
        let proxy = SurfaceProxy::new();
        let (_, h) = handle();

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;
        proxy.detach().await;

        proxy
            .open(
                h,
                "sh.kotton.shell",
                kotton_wire::SurfaceSpec {
                    role: SurfaceRole::Window,
                    edge: None,
                    title: "Kotton".into(),
                    width: 1024,
                    height: 768,
                },
            )
            .await
            .expect("the open survives the gap");
        assert!(
            seen.try_recv().is_err(),
            "nothing was written while the compositor was gone"
        );

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;

        let first = seen
            .recv()
            .await
            .expect("the open reaches the new compositor");
        assert!(first.contains("SurfaceOpen"), "first frame: {first}");
    }

    /// **A desk that asks the person**: a fake compositor that answers each frame
    /// `SurfaceOk` and, when the frame is a prompt, answers it with `answer` — read
    /// as JSON rather than as a `KuidRequest`, for `fake_compositor`'s reason.
    /// `answer: None` stands for a person who declines; `hang` for one who never
    /// answers.
    fn asking_desk(
        mut read: DuplexStream,
        mut write: DuplexStream,
        answer: Option<PromptAnswer>,
        hang: bool,
    ) -> mpsc::UnboundedReceiver<String> {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let mut len = [0u8; 4];
                if read.read_exact(&mut len).await.is_err() {
                    break;
                }
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                if read.read_exact(&mut body).await.is_err() {
                    break;
                }
                let frame = String::from_utf8_lossy(&body).into_owned();
                let _ = tx.send(frame.clone());
                if write_frame(&mut write, &FromCompositor::Response(KuidResponse::SurfaceOk))
                    .await
                    .is_err()
                {
                    break;
                }
                let value: serde_json::Value = serde_json::from_str(&frame).unwrap();
                if let (Some(id), false) = (value["PromptRaise"]["id"].as_u64(), hang) {
                    let answer = CompositorEvent::PromptAnswered {
                        id,
                        answer: answer.clone(),
                    };
                    if write_frame(&mut write, &FromCompositor::Event(answer)).await.is_err() {
                        break;
                    }
                }
            }
        });
        rx
    }

    fn drop_sam() -> kotton_wire::PlatformPrompt {
        kotton_wire::PlatformPrompt::DropTenant {
            vault: "kotton".into(),
            pool: "sam".into(),
        }
    }

    /// **No desk, no question — and nothing held for the next one.**
    ///
    /// A prompt asked with no compositor attached is refused now, in words, and
    /// is not put on the backlog: a question asked of whoever attaches next would
    /// be a question the person never saw asked, answered on a desk drawn later.
    #[tokio::test]
    async fn a_prompt_with_no_desk_is_refused_and_not_held() {
        let proxy = SurfaceProxy::new();
        let refused = proxy
            .ask(drop_sam(), Some(std::time::Duration::from_secs(5)))
            .await
            .expect_err("no desk is no answer");
        assert_eq!(refused, NO_DESK);
        assert!(proxy.conn.lock().await.backlog.is_empty(), "a prompt was held");
    }

    /// **The answer reaches the one asking, and never through the event drain.**
    ///
    /// The sink is installed and **never read** here — which is exactly the
    /// daemon's case, where the drain is blocked inside the input event whose
    /// handler raised the prompt. Routed through it, this would hang.
    #[tokio::test]
    async fn a_prompts_answer_reaches_the_asker_without_the_event_drain() {
        let proxy = SurfaceProxy::new();
        let (sink, _never_read) = mpsc::unbounded_channel();
        proxy.on_event(sink);
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let sam = PromptAnswer::Typed(SecretText::new("sam"));
        let mut seen = asking_desk(kuid_read, kuid_write, Some(sam.clone()), false);
        proxy.attach(daemon_write, daemon_read).await;

        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            proxy.ask(drop_sam(), None),
        )
        .await
        .expect("the answer went through the drain and was never read")
        .expect("a desk is attached");
        assert_eq!(answer, Some(sam));
        let raised = tokio::time::timeout(std::time::Duration::from_secs(5), seen.recv())
            .await
            .expect("no prompt was raised")
            .unwrap();
        assert!(raised.contains("PromptRaise") && raised.contains("\"sam\""), "{raised}");
        assert!(!raised.contains("handle"), "a prompt addressed a surface: {raised}");
        assert!(still_asked(&proxy).await.is_empty());

        // A person who declines is `None`, not an error: the question was asked.
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let _seen = asking_desk(kuid_read, kuid_write, None, false);
        proxy.attach(daemon_write, daemon_read).await;
        let declined = proxy.ask(drop_sam(), None).await.expect("a desk is attached");
        assert_eq!(declined, None);
    }

    /// What is logged on this thread while the guard beside it is held, at every level.
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

    impl io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Logged {
        fn everything() -> (Self, tracing::subscriber::DefaultGuard) {
            let logged = Self::default();
            let writer = logged.clone();
            let logs = tracing_subscriber::fmt()
                .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
                .with_writer(move || writer.clone())
                .finish();
            (logged, tracing::subscriber::set_default(logs))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// **A file is opened outside in two steps, each answered to the one waiting by its id**, as a pick is,
    /// with two asked at once. The card is sent the file's name without its folder and no place, and asks
    /// for the computer's own program. A place is sent only for a card the person chose Open on, once, and
    /// to the compositor that showed it. With no window, no desk, or a desk that went there is no open.
    /// Where the copy is is not logged.
    #[tokio::test]
    async fn an_open_outside_is_asked_and_then_started_by_its_id() {
        use OutsideAnswer::{Declined, NoProgram, NotShown, Open, Started};
        let (logged, _logging) = Logged::everything();
        let proxy = SurfaceProxy::new();
        let (sink, mut drained) = mpsc::unbounded_channel();
        proxy.on_event(sink);
        let (_, window) = handle();
        let spec = kotton_wire::SurfaceSpec { role: SurfaceRole::Window, edge: None, title: "Files".into(), width: 1, height: 1 };
        proxy.open(window, "sh.kotton.files", spec).await.unwrap();
        let ask = || {
            let asked = proxy.ask_outside(window, "/notes/a\u{202e}.pdf");
            async { tokio::time::timeout(std::time::Duration::from_secs(5), asked).await.unwrap() }
        };
        let start = |id: u64| {
            let started = proxy.start_outside(id, format!("/copy/{id}"));
            async { tokio::time::timeout(std::time::Duration::from_secs(5), started).await.unwrap() }
        };
        assert_eq!(ask().await, Err(NotShown), "there is no desk");
        assert_eq!(proxy.conn.lock().await.backlog.len(), 1, "an ask was held beside the open");

        // The first two cards are answered once both are up, after an answer to neither: Open on each. The
        // third is declined, and the three after it are answered Open. Of the starts the first has a
        // program, the second none, the third is answered Open, and the fourth is never answered.
        let compositor = |mut kuid_read: DuplexStream, mut kuid_write: DuplexStream| {
            tokio::spawn(async move {
                let (mut cards, mut starts) = (Vec::new(), Vec::new());
                loop {
                    let mut len = [0u8; 4];
                    if kuid_read.read_exact(&mut len).await.is_err() {
                        return starts;
                    }
                    let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                    kuid_read.read_exact(&mut body).await.unwrap();
                    let frame: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    write_frame(&mut kuid_write, &FromCompositor::Response(KuidResponse::SurfaceOk)).await.unwrap();
                    let mut answers = Vec::new();
                    if let Some(raise) = frame.get("OutsideRaise") {
                        let id = raise["id"].as_u64().unwrap();
                        let card = serde_json::json!({ "id": id, "handle": window, "name": "a\u{fffd}.pdf", "how": "Default" });
                        assert_eq!(*raise, card, "the card is told more, or less");
                        cards.push(id);
                        match cards[..] {
                            [_, _, _] => answers.push((id, Declined)),
                            [first, second] => answers.extend([(first + 100, Declined), (second, Open), (first, Open), (first, Started)]),
                            [_, _, _, _] | [_, _, _, _, _] | [_, _, _, _, _, _] => answers.push((id, Open)),
                            _ => {}
                        }
                    }
                    if let Some(start) = frame.get("OutsideStart") {
                        let id = start["id"].as_u64().unwrap();
                        assert_eq!(*start, serde_json::json!({ "id": id, "path": format!("/copy/{id}") }));
                        starts.push(id);
                        match starts.len() {
                            1 => answers.push((id, Started)),
                            2 => answers.push((id, NoProgram)),
                            3 => answers.push((id, Open)),
                            _ => return starts,
                        }
                    }
                    for (id, answer) in answers {
                        write_frame(&mut kuid_write, &FromCompositor::Event(CompositorEvent::OutsideAnswered { id, answer })).await.unwrap();
                    }
                }
            })
        };
        let next = || {
            let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
            let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
            (compositor(kuid_read, kuid_write), daemon_write, daemon_read)
        };
        let (kuid, write, read) = next();
        proxy.attach(write, read).await;
        assert_eq!(proxy.ask_outside(SurfaceHandle::mint(), "/notes/a.pdf").await, Err(NotShown), "nobody holds that window");
        let (one, two) = tokio::join!(ask(), ask());
        let (one, two) = (one.unwrap(), two.unwrap());
        assert_eq!((start(one).await, start(two).await), (Some(true), Some(false)));
        assert_eq!(start(one).await, None, "it was started twice");
        assert_eq!(ask().await, Err(Declined));
        assert_eq!(start(two + 1).await, None, "it was started on a no");
        let (four, five, six) = (ask().await.unwrap(), ask().await.unwrap(), ask().await.unwrap());
        assert_eq!(start(four).await, None, "Open is no answer to a start");
        assert_eq!(start(four).await, None, "that answer had it started again");
        assert_eq!(start(five).await, None, "the desk went");
        assert_eq!(kuid.await.unwrap(), [one, two, four, five], "another was started");
        proxy.detach().await;

        // The next compositor showed no card.
        let (kuid, write, read) = next();
        proxy.attach(write, read).await;
        assert_eq!(start(six).await, None);
        proxy.detach().await;
        assert!(kuid.await.unwrap().is_empty(), "it was asked to start what it showed no card for");
        assert!(drained.try_recv().is_err(), "an answer went to the drain");
        let logged = logged.text();
        assert!(logged.contains("a file to open outside nobody is waiting on"), "nothing was logged: {logged}");
        assert!(!logged.contains("/copy/"), "{logged}");
    }

    /// **A name for a keeper leaves the card up**, so what follows it on the same card arrives.
    #[tokio::test]
    async fn a_name_for_a_keeper_keeps_the_card_up() {
        let named = DriveCardAnswer::NamedFor { name: SecretText::new("Letters"), keeper: kotton_wire::DriveKeeper::ThisComputer };
        let said = [named.clone(), DriveCardAnswer::Closed];
        assert_eq!(what_arrives_of(said).await, [Some(named), Some(DriveCardAnswer::Closed)]);
    }

    /// **An Add and an Eject each take their card down**: what follows either on the same card moves
    /// nothing.
    #[tokio::test]
    async fn add_and_eject_take_the_card_down() {
        for answer in [DriveCardAnswer::Add(kotton_wire::DriveHolds::All), DriveCardAnswer::Eject] {
            assert_eq!(what_arrives_of([answer.clone(), DriveCardAnswer::Eject]).await, [Some(answer), None]);
        }
    }

    /// What of the two answers `said` on one card about a drive reaches the one waiting on it.
    async fn what_arrives_of(said: [DriveCardAnswer; 2]) -> [Option<DriveCardAnswer>; 2] {
        let proxy = SurfaceProxy::new();
        let (_, window) = handle();
        let spec = kotton_wire::SurfaceSpec { role: SurfaceRole::Window, edge: None, title: "Files".into(), width: 1, height: 1 };
        proxy.open(window, "sh.kotton.files", spec).await.unwrap();
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let (mut relayed, relay) = tokio::io::duplex(64 * 1024);
        let mut asked = fake_compositor(kuid_read, relay);
        let kuid_write = Arc::new(Mutex::new(kuid_write));
        let answers = Arc::clone(&kuid_write);
        tokio::spawn(async move {
            while let kotton_ipc::FrameRead::Frame(reply) = read_frame_within::<FromCompositor, _>(&mut relayed, MAX_KUID_FRAME_LEN).await {
                write_frame(&mut *answers.lock().await, &reply).await.unwrap();
            }
        });
        proxy.attach(daemon_write, daemon_read).await;
        asked.recv().await.expect("the open");
        let card = DriveCard::New { refused: None, keepers: vec![kotton_wire::DriveKeeper::ThisComputer] };
        let mut up = proxy.raise_drive_card(window, card).await.expect("it is up");
        for answer in said {
            let event = FromCompositor::Event(CompositorEvent::DriveCardAnswered { id: up.id, answer });
            write_frame(&mut *kuid_write.lock().await, &event).await.unwrap();
        }
        [up.answers.recv().await, up.answers.recv().await]
    }

    /// **A card about a drive is raised, said again and taken down by its id**, and each name on it
    /// reaches the one waiting, for as long as it is up. An answer to another id, one after the card is
    /// down and one after it was taken down reach nobody. With no window or no desk, or where the one
    /// there could not, nothing is raised, waited on or held. No name is logged.
    #[tokio::test]
    async fn a_drive_card_is_raised_said_again_and_withdrawn_by_its_id() {
        use DriveCardAnswer::{Closed, Named};
        let (logged, _logging) = Logged::everything();
        let proxy = SurfaceProxy::new();
        let (sink, mut drained) = mpsc::unbounded_channel();
        proxy.on_event(sink);
        let (_, window) = handle();
        let spec = kotton_wire::SurfaceSpec { role: SurfaceRole::Window, edge: None, title: "Files".into(), width: 1, height: 1 };
        proxy.open(window, "sh.kotton.files", spec).await.unwrap();
        let new = |refused| DriveCard::New { refused, keepers: Vec::new() };
        assert!(proxy.raise_drive_card(window, new(None)).await.is_none(), "there is no desk");
        proxy.drive_card_now(1, new(None)).await;
        proxy.withdraw_drive_card(1).await;
        assert_eq!(proxy.conn.lock().await.backlog.len(), 1, "a card was held beside the open");

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        // Its second half is written by the test too, so the frames of both are on one wire.
        let (mut relayed, relay) = tokio::io::duplex(64 * 1024);
        let mut asked = fake_compositor(kuid_read, relay);
        let kuid_write = Arc::new(Mutex::new(kuid_write));
        let answers = Arc::clone(&kuid_write);
        tokio::spawn(async move {
            while let kotton_ipc::FrameRead::Frame(reply) = read_frame_within::<FromCompositor, _>(&mut relayed, MAX_KUID_FRAME_LEN).await {
                write_frame(&mut *answers.lock().await, &reply).await.unwrap();
            }
        });
        let says = |id, answer| {
            let kuid_write = Arc::clone(&kuid_write);
            async move {
                let event = FromCompositor::Event(CompositorEvent::DriveCardAnswered { id, answer });
                write_frame(&mut *kuid_write.lock().await, &event).await.unwrap();
            }
        };
        let named = |name: &str| Named(SecretText::new(name));
        proxy.attach(daemon_write, daemon_read).await;
        asked.recv().await.expect("the open");
        assert!(proxy.raise_drive_card(SurfaceHandle::mint(), new(None)).await.is_none(), "nobody holds that window");

        let mut one = proxy.raise_drive_card(window, new(None)).await.expect("it is up");
        let mut two = proxy.raise_drive_card(window, new(None)).await.expect("it is up");
        assert_ne!(one.id, two.id);
        says(one.id + 100, named("Stray")).await;
        says(two.id, named("Second")).await;
        says(one.id, named("First")).await;
        says(one.id, named("Again")).await;
        assert_eq!(two.answers.recv().await, Some(named("Second")));
        assert_eq!((one.answers.recv().await, one.answers.recv().await), (Some(named("First")), Some(named("Again"))));
        proxy.drive_card_now(one.id, new(Some(kotton_wire::DriveNameRefusal::Taken))).await;
        proxy.withdraw_drive_card(one.id).await;
        says(one.id, named("Late")).await;
        assert_eq!(one.answers.recv().await, None);
        says(two.id, Closed).await;
        says(two.id, named("Later")).await;
        assert_eq!((two.answers.recv().await, two.answers.recv().await), (Some(Closed), None));

        let sent: Vec<serde_json::Value> = std::iter::from_fn(|| asked.try_recv().ok()).map(|frame| serde_json::from_str(&frame).unwrap()).collect();
        let raise = |id: u64| serde_json::json!({ "DriveCardRaise": { "id": id, "handle": window, "card": { "New": { "refused": null } } } });
        let now = serde_json::json!({ "DriveCardNow": { "id": one.id, "card": { "New": { "refused": "Taken" } } } });
        assert_eq!(sent, [raise(one.id), raise(two.id), now, serde_json::json!({ "DriveCardWithdraw": { "id": one.id } })]);

        let mut last = proxy.raise_drive_card(window, new(None)).await.expect("it is up");
        proxy.detach().await;
        drop(kuid_write);
        assert_eq!(last.answers.recv().await, None, "the desk went");
        assert!(drained.try_recv().is_err(), "an answer went to the drain");

        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let _asked = compositor_answering(kuid_read, kuid_write, KuidResponse::Error { message: "it is not known".into() });
        proxy.attach(daemon_write, daemon_read).await;
        assert!(proxy.raise_drive_card(window, new(None)).await.is_none(), "it could not");

        let logged = logged.text();
        assert!(logged.contains("a card about a drive nobody is waiting on"), "nothing was logged: {logged}");
        for name in ["Stray", "First", "Second", "Again", "Late"] {
            assert!(!logged.contains(name), "{logged}");
        }
    }

    /// **A dialog's answer reaches the one waiting for it, by its id, and none that nobody waits
    /// for reaches anything**: an answer to another id, one that comes twice, and one that comes
    /// after the asker went. With no window, no desk, or no dialog shown there is no pick, and an
    /// ask is not held for the next desk. No path of any answer is logged.
    #[tokio::test]
    async fn a_pick_is_answered_by_its_id_and_an_answer_nobody_waits_on_moves_nothing() {
        let (logged, _logging) = Logged::everything();

        let proxy = SurfaceProxy::new();
        let (sink, mut drained) = mpsc::unbounded_channel();
        proxy.on_event(sink);
        let (_, window) = handle();
        let spec = kotton_wire::SurfaceSpec { role: SurfaceRole::Window, edge: None, title: "Files".into(), width: 1, height: 1 };
        proxy.open(window, "sh.kotton.files", spec).await.unwrap();
        assert!(proxy.pick(window, ComputerPick::SaveInto, None).await.is_err_and(|why| why == NotShown::NoWindow));
        assert_eq!(proxy.conn.lock().await.backlog.len(), 1, "a dialog was held beside the open");

        let (mut kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, mut kuid_write) = tokio::io::duplex(64 * 1024);
        let kuid = tokio::spawn(async move {
            let picked = |id, shown, path: &str| CompositorEvent::Picked { id, shown, paths: vec![path.into()], dropped: 0 };
            for asked in 0.. {
                let mut len = [0u8; 4];
                if kuid_read.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
                kuid_read.read_exact(&mut body).await.unwrap();
                let frame: serde_json::Value = serde_json::from_slice(&body).unwrap();
                write_frame(&mut kuid_write, &FromCompositor::Response(KuidResponse::SurfaceOk)).await.unwrap();
                let Some(id) = frame["PickRaise"]["id"].as_u64() else { continue };
                assert_eq!(frame["PickRaise"]["pick"], "SaveInto");
                assert_eq!((&frame["PickRaise"]["count"], &frame["PickRaise"]["names"]), (&1.into(), &vec!["a.txt"].into()));
                // The second dialog could not be shown, the third is never answered, and the fourth
                // is asked for beside it.
                for answer in match asked {
                    1 => vec![picked(id + 100, true, "/not/asked"), picked(id, true, "/picked"), picked(id, true, "/again")],
                    2 | 4 => vec![picked(id, false, "/not/shown")],
                    _ => vec![],
                } {
                    write_frame(&mut kuid_write, &FromCompositor::Event(answer)).await.unwrap();
                }
            }
        });
        proxy.attach(daemon_write, daemon_read).await;
        let within = std::time::Duration::from_secs(5);
        let saving = || Some(CopiesAsked::of(&["/notes/a.txt".to_owned()]));
        let pick = || tokio::time::timeout(within, proxy.pick(window, ComputerPick::SaveInto, saving()));

        assert!(proxy.pick(SurfaceHandle::mint(), ComputerPick::SaveInto, None).await.is_err(), "nobody holds that window");
        let picked = pick().await.unwrap().expect("a dialog was shown");
        assert_eq!((picked.paths, picked.dropped), (vec![std::path::PathBuf::from("/picked")], 0));
        let refused = |answered: Result<Picked, NotShown>| answered.err();
        assert_eq!(refused(pick().await.unwrap()), Some(NotShown::NoPicker));
        tokio::join!(async { assert_eq!(refused(pick().await.unwrap()), Some(NotShown::NoWindow), "the desk went") }, async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert_eq!(refused(pick().await.unwrap()), Some(NotShown::AnotherOpen));
            kuid.abort();
        });
        assert!(drained.try_recv().is_err(), "a path went to the drain");
        let logged = logged.text();
        assert!(logged.contains("a dialog nobody is waiting on"), "nothing was logged: {logged}");
        for path in ["/not/asked", "/picked", "/again", "/not/shown"] {
            assert!(!logged.contains(path), "{logged}");
        }
    }

    /// The prompts the attached channel still waits on.
    async fn still_asked(proxy: &SurfaceProxy) -> Vec<u64> {
        let guard = proxy.conn.lock().await;
        let waiting = guard.writer.as_ref().expect("attached").waiting.lock().unwrap();
        waiting.prompts.keys().copied().collect()
    }

    /// **An answer of a kind its prompt does not take is read as declined.**
    #[tokio::test]
    async fn an_answer_of_another_kind_is_declined() {
        for answer in [PromptAnswer::Now, PromptAnswer::Later, PromptAnswer::Seen] {
            let proxy = SurfaceProxy::new();
            let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
            let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
            let _seen = asking_desk(kuid_read, kuid_write, Some(answer), false);
            proxy.attach(daemon_write, daemon_read).await;
            assert_eq!(proxy.ask(drop_sam(), None).await.expect("a desk is attached"), None);
        }
    }

    /// **A commit over the cap is told to the app and the channel stays up**: nothing
    /// of it crosses, the reason names the cap, and the next commit crosses.
    #[tokio::test]
    async fn a_commit_over_the_cap_is_a_surface_error_and_the_next_one_crosses() {
        let proxy = SurfaceProxy::new();
        let (sink, mut events) = mpsc::unbounded_channel();
        proxy.on_event(sink);
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;
        let (_, h) = handle();
        open(&proxy, h).await;
        assert!(seen.recv().await.expect("it opened").contains("SurfaceOpen"));

        proxy.commit(h, vec![0; MAX_KUID_FRAME_LEN]).await.unwrap();
        proxy.commit(h, vec![1, 2, 3]).await.unwrap();

        let crossed = seen.recv().await.expect("the channel stayed up");
        assert!(crossed.contains(r#""patch":"AQID""#), "{}", &crossed[..crossed.len().min(200)]);
        let told = events.try_recv().expect("the app was not told");
        let CompositorEvent::SurfaceError { handle, reason } = told else {
            panic!("{told:?}")
        };
        assert_eq!(handle, h);
        assert!(reason.contains(&MAX_KUID_FRAME_LEN.to_string()), "{reason}");
    }

    /// **A frame from the compositor over the cap ends its channel and nothing else.**
    /// Whoever was waiting is told, what is sent afterwards is held and not waited on,
    /// and our half is closed so the compositor reads that too.
    #[tokio::test]
    async fn a_frame_over_the_cap_from_the_compositor_ends_only_its_channel() {
        let proxy = SurfaceProxy::new();
        let mut attachments = proxy.attachments();
        let (mut kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, mut kuid_write) = tokio::io::duplex(64 * 1024);
        proxy.attach(daemon_write, daemon_read).await;
        assert_eq!(*attachments.borrow_and_update(), 1);
        let within = std::time::Duration::from_secs(5);

        let over = u32::try_from(MAX_KUID_FRAME_LEN + 1).unwrap().to_le_bytes();
        let (asked, ()) = tokio::time::timeout(within, async {
            tokio::join!(proxy.ask(drop_sam(), None), async {
                kuid_write.write_all(&over).await.unwrap();
            })
        })
        .await
        .expect("an asker was left waiting");
        assert_eq!(asked.expect_err("the channel ended"), NO_DESK);
        let mut rest = Vec::new();
        tokio::time::timeout(within, kuid_read.read_to_end(&mut rest))
            .await
            .expect("our half was left open")
            .unwrap();

        let (_, h) = handle();
        tokio::time::timeout(within, async {
            open(&proxy, h).await;
            proxy.commit(h, vec![1]).await
        })
        .await
        .expect("a commit waited on a channel nothing reads")
        .unwrap();
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = fake_compositor(kuid_read, kuid_write);
        proxy.attach(daemon_write, daemon_read).await;
        assert!(seen.recv().await.expect("held for the next one").contains("SurfaceOpen"));
        assert!(seen.recv().await.expect("held for the next one").contains("SurfaceCommit"));
        assert!(attachments.has_changed().unwrap(), "the next attach was not said");
    }

    /// **A question nobody answers is taken down, and one whose desk goes is
    /// *no desk*.** Waiting past `within` withdraws the prompt so the desk
    /// stops asking it; a compositor that exits with the question up leaves the
    /// asker told so rather than hung.
    #[tokio::test]
    async fn an_unanswered_prompt_is_withdrawn_and_a_vanished_desk_is_no_desk() {
        let proxy = SurfaceProxy::new();
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        let mut seen = asking_desk(kuid_read, kuid_write, None, true);
        proxy.attach(daemon_write, daemon_read).await;
        let answer = proxy
            .ask(drop_sam(), Some(std::time::Duration::from_millis(50)))
            .await
            .expect("a desk is attached");
        assert_eq!(answer, None);
        // Bounded: a proxy that never writes the raise, or never withdraws, fails
        // here rather than hanging the suite.
        let within = std::time::Duration::from_secs(5);
        let raised = tokio::time::timeout(within, seen.recv()).await.expect("no prompt was raised").unwrap();
        let withdrawn = tokio::time::timeout(within, seen.recv())
            .await
            .expect("the unanswered prompt was not withdrawn")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&raised).unwrap()["PromptRaise"]["id"].clone();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&withdrawn).unwrap()["PromptWithdraw"]["id"],
            id,
            "{withdrawn}"
        );
        assert!(still_asked(&proxy).await.is_empty());

        // The desk goes with the question up.
        let (kuid_read, daemon_write) = tokio::io::duplex(64 * 1024);
        let (daemon_read, kuid_write) = tokio::io::duplex(64 * 1024);
        proxy.attach(daemon_write, daemon_read).await;
        let asking = proxy.ask(drop_sam(), None);
        let closing = async move {
            // Answer the raise's reply, then leave: the pair closes.
            let mut kuid_read = kuid_read;
            let mut kuid_write = kuid_write;
            let mut len = [0u8; 4];
            kuid_read.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
            kuid_read.read_exact(&mut body).await.unwrap();
            write_frame(&mut kuid_write, &FromCompositor::Response(KuidResponse::SurfaceOk))
                .await
                .unwrap();
            drop(kuid_write);
            drop(kuid_read);
        };
        let (answer, ()) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            async { tokio::join!(asking, closing) },
        )
        .await
        .expect("an asker was left hung by a desk that went away");
        assert_eq!(answer.expect_err("the desk went"), NO_DESK);
    }
}

