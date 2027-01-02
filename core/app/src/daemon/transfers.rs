// SPDX-License-Identifier: AGPL-3.0-or-later
//! Copies of files, between a person's own and their computer, because an app asked and they picked
//! which or where, and from one drive of theirs to another ([`across`]).
//!
//! The app names files to save out, or a folder to bring files into ([`bringing_in`]), under a handle
//! it holds. The person picks in the computer's own dialog, and that pick is the authority: to write
//! beneath the folder, over nothing, or to read the files, for this one transfer. Where on the
//! computer it is stays in this process. No frame to a runner carries it, no line of the log does,
//! and nothing keeps it ([`transfers_db`] records the app and the direction alone).
//!
//! An ask comes with the answer to an input ([`accept`]), and the bytes move in a task of their
//! own ([`Transfer::run`]), which holds the table of running apps only while it tells the app.

use super::apps::{in_the_tree, tell, AppHost, OccupantHost, PersonalReach, PersonalTree, MAX_FILE_LISTING, MAX_FILE_READ};
use super::db::transfers_db;
use super::started::{LiveInstances, Started};
use kotton_schemas::{is_the_record_of_what_is_kept, CapabilityKind};
use kotton_wire::runner::{
    LeftOutReason, RunnerLeftOut, RunnerPathKind, RunnerTransfer, RunnerTransferAsk, RunnerTransferOutcome, RunnerTransferState,
    TransferDirection, LEFT_OUT_NAMED, TRANSFER_CHANGED_FRAME,
};
use kotton_wire::{ComputerPick, CopiesAsked, SurfaceHandle};
use sqlx::SqlitePool;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempPath;
use tokio::sync::{watch, MutexGuard};

mod across;
mod bringing_in;
pub mod drive_card;
pub(crate) mod outside;
use bringing_in::Landing;

/// What the person picked in the computer's dialog.
#[derive(Default)]
pub struct Picked {
    /// Absolute paths on the computer, or none where they closed the dialog.
    pub paths: Vec<PathBuf>,
    /// How many more they picked that have no name Kotton can write.
    pub dropped: u32,
}

/// Why the computer's dialog was not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotShown {
    /// The compositor is there, no other dialog is open, and it could show none.
    NoPicker,
    /// Another dialog is open, and one is at a time.
    AnotherOpen,
    /// No compositor is there to show one, or it went with the dialog up.
    NoWindow,
}

impl NotShown {
    /// The words for the person.
    fn words(self) -> &'static str {
        match self {
            Self::NoPicker => "This computer has no file picker Kotton can open.",
            Self::AnotherOpen => "Another file dialog is open.",
            Self::NoWindow => "Kotton's window is not here to show the dialog.",
        }
    }
}

/// The end of the name a copy has until it is whole.
const PART: &str = ".kotton-part";

/// The most one name in a folder may be, on every system Kotton runs on, as [`length`] counts it. It
/// is what the person is shown of a name, so that each name a copy is written under is shown whole.
const NAME_MAX: usize = CopiesAsked::NAME_CHARS;

/// How many numbers are tried for a name that is taken.
const NUMBERS: u32 = 10_000;

/// The least time from one word to the app that fewer files are left to the next.
const COUNT_EVERY: Duration = Duration::from_millis(500);

/// An app's one transfer, as it is told of it.
#[derive(Default)]
pub(crate) struct Standing {
    now: Option<RunnerTransfer>,
    /// Where a transfer that was cut short is still recorded, until the app has been told.
    recorded: Option<Arc<SqlitePool>>,
    /// Set to stop it, where it is between drives and not past stopping.
    stop: Option<Arc<AtomicBool>>,
}

impl Standing {
    fn is_running(&self) -> bool {
        self.now.as_ref().is_some_and(|transfer| !transfer.is_over())
    }
}

impl Started {
    fn stands(&self, direction: TransferDirection, state: RunnerTransferState) {
        *self.transfer.lock().unwrap() = Standing { now: Some(RunnerTransfer { direction, state }), ..Default::default() };
    }

    /// A transfer between drives begins, its files not counted yet. What is answered is set to stop it.
    fn begins_across(&self, direction: TransferDirection) -> Arc<AtomicBool> {
        let (now, stop) = (Some(RunnerTransfer { direction, state: RunnerTransferState::Running { files: 0 } }), Arc::default());
        *self.transfer.lock().unwrap() = Standing { now, stop: Some(Arc::clone(&stop)), ..Default::default() };
        stop
    }

    /// Say how many files of a transfer that runs are left.
    fn has_left(&self, left: usize) {
        if let Some(RunnerTransfer { state: RunnerTransferState::Running { files }, .. }) = &mut self.transfer.lock().unwrap().now {
            *files = left as u32;
        }
    }

    /// Stop its transfer between drives, whose own task then ends it. Whether there was one to stop.
    pub(crate) fn stop_transfer(&self) -> bool {
        self.transfer.lock().unwrap().stop.as_ref().inspect(|stop| stop.store(true, Ordering::Relaxed)).is_some()
    }

    /// Stop nothing of its transfer from here on, unless it was stopped before. Whether it was not.
    fn is_past_stopping(&self) -> bool {
        let mut standing = self.transfer.lock().unwrap();
        let stopped = standing.stop.as_ref().is_some_and(|stop| stop.load(Ordering::Relaxed));
        if !stopped {
            standing.stop = None;
        }
        !stopped
    }

    fn was_cut_short(&self, direction: TransferDirection, db: Arc<SqlitePool>) {
        let outcome = RunnerTransferOutcome { picked: true, cut_short: true, ..Default::default() };
        let now = Some(RunnerTransfer { direction, state: RunnerTransferState::Over { outcome } });
        *self.transfer.lock().unwrap() = Standing { now, recorded: Some(db), ..Default::default() };
    }

    /// How its transfer stands. Where the app is `told`, what was recorded of one cut short is
    /// removed.
    pub(crate) async fn transfer_status(&self, told: bool) -> Option<RunnerTransfer> {
        let (now, recorded) = {
            let mut standing = self.transfer.lock().unwrap();
            (standing.now.clone(), if told { standing.recorded.take() } else { None })
        };
        if let Some(db) = recorded {
            if let Err(e) = transfers_db::forget(db.as_ref(), self.app_id()).await {
                tracing::warn!(app_id = %self.app_id(), error = %e, "the record of a transfer cut short was not removed");
            }
        }
        now
    }

    /// Hold what `db` records of a transfer an earlier start of the app was cut short in.
    pub(crate) async fn recall_transfer(&self, db: &Arc<SqlitePool>) {
        match transfers_db::recorded(db, self.app_id()).await {
            Ok(None) => {}
            Ok(Some(direction)) => self.was_cut_short(direction, Arc::clone(db)),
            Err(e) => tracing::warn!(app_id = %self.app_id(), error = %e, "whether a transfer was cut short did not read"),
        }
    }
}

/// What an app asked for in answer to one input, taken and not yet run. An open outside is not a
/// transfer, and neither is a card about a drive, so an answer may have all three.
#[derive(Default)]
pub struct Asks {
    pub(crate) transfer: Option<Transfer>,
    pub(crate) outside: Option<outside::Ask>,
    pub(crate) drive_card: Option<drive_card::Ask>,
}

impl Asks {
    /// Whether there is nothing to run.
    pub fn is_empty(&self) -> bool {
        self.transfer.is_none() && self.outside.is_none() && self.drive_card.is_none()
    }

    /// Run each, beside the other ([`Transfer::run`]).
    pub async fn run(self, host: &dyn AppHost, live: &LiveInstances, occupant: Option<&dyn OccupantHost>) {
        let transfer = async {
            if let Some(transfer) = self.transfer {
                transfer.run(host, live, occupant).await;
            }
        };
        let outside = async {
            if let Some(outside) = self.outside {
                outside.run(host, live, occupant).await;
            }
        };
        let drive_card = async {
            if let Some(card) = self.drive_card {
                card.run(host, live, occupant).await;
            }
        };
        tokio::join!(transfer, outside, drive_card);
    }
}

/// [`tell`] the app `frame`, or log that it was not told.
async fn tell_or_say(host: &dyn AppHost, live: &LiveInstances, started: &Arc<Started>, frame: &'static str, occupant: Option<&dyn OccupantHost>) {
    if let Err(e) = tell(host, live, started, frame, occupant).await {
        tracing::warn!(app_id = %started.app_id(), error = %e, "an app was not told that what it asked for changed");
    }
}

/// Tell the app that a transfer between drives began, and again as the count of files `left` changes: at
/// once, and then no more often than [`COUNT_EVERY`]. It ends when what counts them is done.
async fn tell_of_the_count<F: Future<Output = ()>>(tell: impl Fn() -> F, mut left: watch::Receiver<u32>) {
    tell().await;
    // A count that changed last before the files were done is not told: how it ended is.
    while left.changed().await.is_ok() && left.has_changed().is_ok() {
        tell().await;
        // Until the time has passed, or no more are counted. This one's own place is not moved on.
        let mut counts = left.clone();
        let _ = tokio::time::timeout(COUNT_EVERY, counts.wait_for(|_| false)).await;
    }
}

/// An ask that was taken: a transfer to run, or a refusal to tell the app of.
pub struct Transfer {
    started: Arc<Started>,
    asked: Option<(Asked, Moves)>,
}

/// What a transfer moves.
enum Moves {
    /// Between the person's files and their computer, which or where being theirs to pick.
    Picked(Picks),
    /// One thing, into another drive.
    Across(across::Crossing),
}

/// What a transfer to or from the computer moves.
enum Picks {
    /// Copies of these files, saved out.
    Out(Vec<String>),
    /// The files picked, brought in.
    In(Landing),
}

struct Asked {
    /// The window the input was on, which the dialog is over.
    surface: SurfaceHandle,
    person: String,
    /// The id of the drive it was asked in. Every file of it is in this one, and in the one it goes
    /// to where it goes [`Moves::Across`].
    drive: String,
    db: Arc<SqlitePool>,
    /// Changes when the app's last window closes.
    closed: watch::Receiver<()>,
}

/// Take an app's ask, or refuse it. Nothing refused raises a dialog.
///
/// `may_ask` is whether the input this process sent was one the app may ask in. The sandbox
/// refuses the same to the app first; what the runner sent is measured here whatever it says of
/// itself. `None` is an ask beside a transfer that is not over, whose state stays as it is.
pub(crate) fn accept(
    host: &dyn AppHost,
    started: &Arc<Started>,
    reach: Option<&PersonalReach>,
    db: Option<&Arc<SqlitePool>>,
    surface: SurfaceHandle,
    may_ask: bool,
    ask: RunnerTransferAsk,
) -> io::Result<Option<Transfer>> {
    let Some(reach) = reach else {
        return Err(io::Error::other(
            "an instance launched for nobody asked for a transfer; its runner holds no file port, so it \
             emitted an ask it could not have been asked for",
        ));
    };
    if started.transfer.lock().unwrap().is_running() {
        tracing::warn!(app_id = %started.app_id(), "a transfer was asked for beside one that is not over; refused");
        return Ok(None);
    }
    let person = reach.person();
    let (direction, number) = match ask {
        RunnerTransferAsk::SavingOut { drive, .. } => (TransferDirection::SavingOut, drive),
        RunnerTransferAsk::BringingIn { drive, .. } => (TransferDirection::BringingIn, drive),
        RunnerTransferAsk::Across { drive, removes: false, .. } => (TransferDirection::CopyingAcross, drive),
        RunnerTransferAsk::Across { drive, removes: true, .. } => (TransferDirection::MovingAcross, drive),
    };
    // One this instance was not told of is granted nothing.
    let drive = reach.drive(number);
    let granted = |kind, path: &str| {
        drive.as_deref().is_some_and(|drive| path.len() <= reach.longest_path(drive) && reach.allows(&kind, drive, &in_the_tree(path)))
    };
    let refused = match &ask {
        RunnerTransferAsk::SavingOut { .. } if !may_ask => {
            Some("An app may ask to save copies only when you click or press a key in its window.")
        }
        RunnerTransferAsk::SavingOut { paths, .. } if paths.is_empty() || paths.len() > MAX_FILE_LISTING => {
            Some("An app may ask to save between 1 and 1024 files at a time.")
        }
        RunnerTransferAsk::SavingOut { paths, .. } if !paths.iter().all(|path| granted(CapabilityKind::Read, path)) => {
            Some("This app has not been given every file it asked to save.")
        }
        RunnerTransferAsk::BringingIn { .. } if !may_ask => {
            Some("An app may ask to bring files in only when you click or press a key in its window.")
        }
        RunnerTransferAsk::BringingIn { folder, .. } if !granted(CapabilityKind::Write, folder) => {
            Some("This app may not add files to the folder it asked to bring them into.")
        }
        RunnerTransferAsk::BringingIn { folder, .. } if is_the_record_of_what_is_kept(folder) => {
            Some("Kotton keeps its own record in this folder, and no file is brought into it.")
        }
        RunnerTransferAsk::Across { path, into, folder, removes, .. } => {
            across::refused(host, started, reach, may_ask, (drive.as_deref(), path), (reach.drive(*into).as_deref(), folder), *removes)
        }
        _ if drive.as_deref().and_then(|drive| host.personal_tree(person, drive)).is_none() => Some("Your files are not open on this device."),
        _ => None,
    };
    let asked = match (refused, db, drive) {
        (None, Some(db), Some(drive)) => {
            let moves = match ask {
                RunnerTransferAsk::Across { path, into, folder, removes, .. } => {
                    Moves::Across(across::Crossing::of(reach, &path, reach.drive(into).unwrap_or_default(), &folder, removes, started.begins_across(direction)))
                }
                RunnerTransferAsk::SavingOut { paths, .. } => Moves::Picked(Picks::Out(paths)),
                RunnerTransferAsk::BringingIn { folder, .. } => Moves::Picked(Picks::In(Landing {
                    folder: in_the_tree(&folder),
                    longest_path: reach.longest_path(&drive),
                    limits: Default::default(),
                })),
            };
            if let Moves::Picked(_) = moves {
                started.stands(direction, RunnerTransferState::Choosing);
            }
            Some((Asked { surface, person: person.to_owned(), drive, db: Arc::clone(db), closed: started.closed.subscribe() }, moves))
        }
        (refused, ..) => {
            let words = refused.unwrap_or("Your files are not open on this device.");
            tracing::warn!(app_id = %started.app_id(), "a transfer was refused: {words}");
            started.stands(direction, over_unpicked(Some(words)));
            None
        }
    };
    Ok(Some(Transfer { started: Arc::clone(started), asked }))
}

fn over_unpicked(refused: Option<&str>) -> RunnerTransferState {
    let refused = refused.map(str::to_owned);
    RunnerTransferState::Over { outcome: RunnerTransferOutcome { refused, ..Default::default() } }
}

impl Transfer {
    /// Whether it asks the person where. One that was refused has only the app to tell.
    // Read by the one case that stands a shell in for a runner, which is built on unix alone.
    #[cfg(all(test, unix))]
    pub(crate) fn raises_a_dialog(&self) -> bool {
        matches!(self.asked, Some((_, Moves::Picked(_))))
    }

    /// Ask the person which or where, copy what they picked, and tell the app: once when the
    /// pick is answered and once when the transfer is over, which for a pick of nothing is one
    /// moment and one frame. Of a folder that goes to another drive it is told also as the count of
    /// files left falls ([`tell_of_the_count`]).
    ///
    /// It ends with the app's last window, its runner, a lock, and a grant of the app taken back:
    /// the file in flight leaves nothing, and what is recorded is left for the app's next start.
    pub async fn run(self, host: &dyn AppHost, live: &LiveInstances, occupant: Option<&dyn OccupantHost>) {
        let Self { started, asked } = self;
        let tell = || tell_or_say(host, live, &started, TRANSFER_CHANGED_FRAME, occupant);
        let Some((mut asked, moves)) = asked else { return tell().await };
        let picks = match moves {
            Moves::Picked(picks) => picks,
            Moves::Across(crossing) => {
                let direction = crossing.direction();
                let (counts, left) = watch::channel(0);
                let crossed = asked.under_way(&started, direction, tell_of_the_count(tell, left), asked.cross(host, &started, &crossing, counts)).await;
                match crossed {
                    Some(outcome) => started.stands(direction, RunnerTransferState::Over { outcome }),
                    None => {
                        let ended = asked.has_ended(&started);
                        started.was_cut_short(direction, asked.db);
                        if ended {
                            return;
                        }
                        // Its grant ran out, and the app is there to be told.
                    }
                }
                return tell().await;
            }
        };
        let direction = match picks {
            Picks::Out(_) => TransferDirection::SavingOut,
            Picks::In(_) => TransferDirection::BringingIn,
        };

        let (pick, saving) = match &picks {
            // From this process's own record of the ask, every path of which was held to the grant.
            Picks::Out(paths) => {
                let paths: Vec<String> = paths.iter().map(|path| in_the_tree(path)).collect();
                (ComputerPick::SaveInto, Some(CopiesAsked::of(&paths)))
            }
            Picks::In(into) => {
                let folder = into.folder.clone();
                match asked.with_the_tree(host, &started, |tree| async move { tree.kind(&folder).await }).await {
                    None => return started.stands(direction, over_unpicked(None)),
                    Some(Some(Ok(Some(RunnerPathKind::File)))) => {
                        started.stands(direction, over_unpicked(Some("Files are brought into a folder, and this is a file.")));
                        return tell().await;
                    }
                    Some(_) => (ComputerPick::Files, None),
                }
            }
        };
        let surface = asked.surface;
        let picked = tokio::select! {
            biased;
            () = asked.ended(&started) => return started.stands(direction, over_unpicked(None)),
            picked = host.surface_pick(surface, pick, saving) => picked,
        };
        let state = match picked {
            Err(why) => over_unpicked(Some(why.words())),
            Ok(Picked { paths, dropped: 0 }) if paths.is_empty() => over_unpicked(None),
            Ok(Picked { paths, dropped }) => {
                let files = match &picks {
                    Picks::Out(files) => files.len(),
                    Picks::In(_) => paths.len(),
                };
                started.stands(direction, RunnerTransferState::Running { files: files as u32 });
                let copying = async {
                    match &picks {
                        Picks::Out(files) => {
                            let into = match &paths[..] {
                                [one] if dropped == 0 && one.is_absolute() => Some(one.as_path()),
                                _ => None,
                            };
                            asked.save_all(host, &started, files, into).await
                        }
                        Picks::In(into) => asked.bring_all(host, &started, into, &paths, dropped).await,
                    }
                };
                let Some(outcome) = asked.under_way(&started, direction, tell(), copying).await else {
                    return started.was_cut_short(direction, asked.db);
                };
                RunnerTransferState::Over { outcome }
            }
        };
        started.stands(direction, state);
        tell().await;
    }
}

/// What became of one file.
enum Copied {
    AsNamed,
    Beside,
    LeftOut(LeftOutReason),
}

impl Copied {
    /// One that is there whole, under its own name or `beside` what had it.
    fn whole(beside: bool) -> Self {
        if beside { Self::Beside } else { Self::AsNamed }
    }
}

/// The count of a transfer, as its files are done.
struct Tally {
    outcome: RunnerTransferOutcome,
    /// Where it was going would take no more.
    stopped: bool,
}

impl Default for Tally {
    fn default() -> Self {
        Self { outcome: RunnerTransferOutcome { picked: true, ..Default::default() }, stopped: false }
    }
}

impl Tally {
    /// Count the file the app is told of as `name`.
    fn add(&mut self, name: &str, copied: Copied) {
        let outcome = &mut self.outcome;
        match copied {
            Copied::AsNamed => outcome.copied += 1,
            Copied::Beside => {
                outcome.copied += 1;
                outcome.kept_both += 1;
            }
            Copied::LeftOut(why) => {
                self.stopped |= why == LeftOutReason::NotWritten;
                outcome.left_out_count += 1;
                if outcome.left_out.len() < LEFT_OUT_NAMED {
                    outcome.left_out.push(RunnerLeftOut { path: name.to_owned(), why });
                }
            }
        }
    }
}

impl Asked {
    /// Wait until what asked has ended.
    async fn ended(&mut self, started: &Started) {
        tokio::select! {
            _ = self.closed.changed() => {}
            () = started.until_over() => {}
            () = started.gone() => {}
        }
    }

    fn has_ended(&self, started: &Started) -> bool {
        started.is_over() || started.is_gone() || self.closed.has_changed().unwrap_or(true)
    }

    /// Do `copying`, recorded as under way until it is over by itself, beside the app being told of it
    /// (`tell`), so that an app slow to answer holds up no file.
    async fn under_way(
        &self,
        started: &Started,
        direction: TransferDirection,
        tell: impl Future<Output = ()>,
        copying: impl Future<Output = Option<RunnerTransferOutcome>>,
    ) -> Option<RunnerTransferOutcome> {
        if let Err(e) = transfers_db::begin(&self.db, started.app_id(), direction).await {
            tracing::warn!(app_id = %started.app_id(), error = %e, "a transfer was not recorded as under way");
        }
        let ((), copied) = tokio::join!(tell, copying);
        let outcome = copied?;
        if let Err(e) = transfers_db::forget(self.db.as_ref(), started.app_id()).await {
            tracing::warn!(app_id = %started.app_id(), error = %e, "a transfer that is over is still recorded as under way");
        }
        Some(outcome)
    }

    fn tree(&self, host: &dyn AppHost) -> Option<Arc<dyn PersonalTree>> {
        host.personal_tree(&self.person, &self.drive)
    }

    /// Hold while one thing is done with the person's files, which is counted as a call of the app's
    /// is ([`Started::answering`]). `None` once what asked has ended.
    async fn answering<'a>(&self, started: &'a Started) -> Option<MutexGuard<'a, ()>> {
        let answering = started.answering().await.ok()?;
        (!self.has_ended(started)).then_some(answering)
    }

    /// Do one thing with the person's files ([`Self::answering`]). `None` once what asked has ended,
    /// and `None` within where their files are not open.
    async fn with_the_tree<T, F: std::future::Future<Output = T>>(
        &self,
        host: &dyn AppHost,
        started: &Started,
        work: impl FnOnce(Arc<dyn PersonalTree>) -> F,
    ) -> Option<Option<T>> {
        self.with_the_tree_of(host, started, &self.drive, work).await
    }

    /// [`Self::with_the_tree`], of `drive`.
    async fn with_the_tree_of<T, F: std::future::Future<Output = T>>(
        &self,
        host: &dyn AppHost,
        started: &Started,
        drive: &str,
        work: impl FnOnce(Arc<dyn PersonalTree>) -> F,
    ) -> Option<Option<T>> {
        let _answering = self.answering(started).await?;
        match host.personal_tree(&self.person, drive) {
            Some(tree) => Some(Some(work(tree).await)),
            None => Some(None),
        }
    }

    /// Copy every file into the folder `into`, or into none where what was picked is no folder
    /// that can be named. `None` where what asked ended first.
    async fn save_all(&self, host: &dyn AppHost, started: &Started, files: &[String], into: Option<&Path>) -> Option<RunnerTransferOutcome> {
        let mut tally = Tally::default();
        for path in files {
            let copied = match tally.stopped {
                true => Copied::LeftOut(LeftOutReason::NotReached),
                false => self.save(host, started, path, into).await?,
            };
            tally.add(path, copied);
        }
        Some(tally.outcome)
    }

    /// Ask one thing of the person's files ([`Self::with_the_tree`]), which not being open is an error.
    async fn reading<T, F: std::future::Future<Output = Result<T, String>>>(
        &self,
        host: &dyn AppHost,
        started: &Started,
        read: impl FnOnce(Arc<dyn PersonalTree>) -> F,
    ) -> Option<Result<T, String>> {
        let read = self.with_the_tree(host, started, read).await?;
        Some(read.unwrap_or_else(|| Err("this person's files are not open on this device".into())))
    }

    /// Copy one file: written under a name of its own, and given its name once it is whole.
    async fn save(&self, host: &dyn AppHost, started: &Started, path: &str, into: Option<&Path>) -> Option<Copied> {
        use LeftOutReason::{NameNotUsable, NotAFile, NotReadable, NotWritten};
        let left_out = |why| Some(Copied::LeftOut(why));
        let path = in_the_tree(path);
        let of = path.clone();
        match self.reading(host, started, |tree| async move { tree.kind(&of).await }).await? {
            Ok(Some(RunnerPathKind::File)) => {}
            Ok(Some(RunnerPathKind::Dir)) => return left_out(NotAFile),
            Ok(None) | Err(_) => return left_out(NotReadable),
        }
        let Some(into) = into else { return left_out(NotWritten) };
        let Some(name) = path.rsplit('/').next().and_then(|name| usable(name, cfg!(windows))) else {
            return left_out(NameNotUsable);
        };

        // A file read in more than one range is one content only if it was not written meanwhile.
        let of = path.clone();
        let stamp = || {
            let of = of.clone();
            self.reading(host, started, |tree| async move { tree.stamp(&of).await })
        };
        let Ok(before) = stamp().await? else { return left_out(NotReadable) };

        let mut part: Option<Part> = None;
        let mut offset = 0;
        loop {
            let of = path.clone();
            let read = |tree: Arc<dyn PersonalTree>| async move { tree.read(&of, offset, MAX_FILE_READ as u32).await };
            let Ok(data) = self.reading(host, started, read).await? else { return left_out(NotReadable) };
            let last = data.len() < MAX_FILE_READ;
            offset += data.len() as u64;
            // Opened once the file has read, so one that does not read makes nothing. The writes
            // are waited for whatever ends meanwhile, so a part is never removed while one is
            // being made to it.
            let (into, was, named) = (into.to_owned(), part.take(), name.clone());
            let written = tokio::task::spawn_blocking(move || {
                let mut part = match was {
                    Some(part) => part,
                    None => Part::create(&into, &named)?,
                };
                part.file.write_all(&data)?;
                Ok(part)
            });
            part = match written.await.unwrap_or_else(|e| Err(io::Error::other(e))) {
                Ok(part) => Some(part),
                Err(e) => return left_out(why_not(&e)),
            };
            if last {
                break;
            }
        }
        if offset >= MAX_FILE_READ as u64 && stamp().await? != Ok(before) {
            return left_out(NotReadable);
        }
        if self.has_ended(started) {
            return None;
        }
        let part = part?;
        let into = into.to_owned();
        let named = tokio::task::spawn_blocking(move || part.become_whole(&into, &name));
        match named.await.unwrap_or_else(|e| Err(io::Error::other(e))) {
            Ok(beside) => Some(Copied::whole(beside)),
            Err(e) => left_out(why_not(&e)),
        }
    }
}

/// Why a file was not written, from what the computer answered. One with a name the folder cannot
/// hold is left out by itself; anything else is the folder's, and stops the transfer.
fn why_not(e: &io::Error) -> LeftOutReason {
    match e.kind() {
        io::ErrorKind::InvalidFilename | io::ErrorKind::InvalidInput => LeftOutReason::NameNotUsable,
        _ => LeftOutReason::NotWritten,
    }
}

/// A copy that is not whole. It is removed when this is dropped.
struct Part {
    // Closed before the name is removed, which is the order the fields are dropped in.
    file: File,
    at: TempPath,
}

impl Part {
    /// Make one for `name` in `into`, where nothing is.
    fn create(into: &Path, name: &str) -> io::Result<Self> {
        for number in 1..=NUMBERS {
            let at = into.join(part_name(name, number));
            match OpenOptions::new().write(true).create_new(true).open(&at) {
                Ok(file) => return Ok(Self { file, at: TempPath::try_from_path(at)? }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    /// Give it `name` in `into`, or the next number that is free, and say whether it was numbered.
    /// What has the name already is never written over.
    fn become_whole(self, into: &Path, name: &str) -> io::Result<bool> {
        let Self { file, mut at } = self;
        file.sync_all()?;
        drop(file);
        for number in 1..=NUMBERS {
            match at.persist_noclobber(into.join(numbered(name, number))) {
                Ok(()) => return Ok(number > 1),
                Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => at = e.path,
                Err(e) => return Err(e.error),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

/// `name`, or for a `number` above 1 the name beside it: `letter (2).pdf`.
fn numbered(name: &str, number: u32) -> String {
    if number == 1 {
        return name.to_owned();
    }
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => format!("{stem} ({number}).{extension}"),
        _ => format!("{name} ({number})"),
    }
}

/// The name of the unfinished copy of `name`, cut to what a folder can hold.
fn part_name(name: &str, number: u32) -> String {
    let end = if number == 1 { PART.to_owned() } else { format!(" ({number}){PART}") };
    let keep = name.floor_char_boundary(NAME_MAX - end.len());
    format!("{}{end}", &name[..keep])
}

/// The length of `name` as the computer counts it against [`NAME_MAX`]: bytes on Linux, and UTF-16
/// units elsewhere.
fn length(name: &str) -> usize {
    if cfg!(target_os = "linux") { name.len() } else { name.encode_utf16().count() }
}

/// `name` as one name in a folder of the computer's, or `None` where it cannot be one. On
/// `windows` a character no name there may hold is `_`, and so is a dot or a space at the end,
/// and a name the system keeps for a device has one before it.
fn usable(name: &str, windows: bool) -> Option<String> {
    if !kotton_schemas::is_one_name(name) || name.contains('\0') || length(name) > NAME_MAX {
        return None;
    }
    if !windows {
        return Some(name.to_owned());
    }
    let mut name: String = name.chars().map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c }).collect();
    if name.ends_with(['.', ' ']) {
        name.pop();
        name.push('_');
    }
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_uppercase();
    let numbered = |port: &str| stem.strip_prefix(port).is_some_and(|n| matches!(n.chars().next(), Some('0'..='9' | '¹' | '²' | '³')) && n.chars().count() == 1);
    if matches!(&stem[..], "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || numbered("COM") || numbered("LPT") {
        name.insert(0, '_');
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::apps::FileSink;
    use kotton_wire::OutsideAnswer;

    #[test]
    fn a_taken_name_gets_the_next_number_before_its_extension() {
        for (name, second) in [
            ("letter.pdf", "letter (2).pdf"),
            ("a.tar.gz", "a.tar (2).gz"),
            ("notes", "notes (2)"),
            (".profile", ".profile (2)"),
        ] {
            assert_eq!((numbered(name, 1).as_str(), numbered(name, 2).as_str()), (name, second));
        }
    }

    #[test]
    fn an_unfinished_copy_has_a_name_a_folder_can_hold() {
        assert_eq!(part_name("a.mov", 1), "a.mov.kotton-part");
        assert_eq!(part_name("a.mov", 2), "a.mov (2).kotton-part");
        for number in [1, NUMBERS] {
            let long = part_name(&"é".repeat(127), number);
            assert!(long.len() <= NAME_MAX && long.ends_with(PART), "{long}");
        }
    }

    #[test]
    fn a_name_is_one_name_in_the_folder_it_goes_to() {
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert_eq!((usable(name, false), usable(name, true)), (None, None), "{name:?}");
        }
        assert_eq!(usable("a:b?. ", false).as_deref(), Some("a:b?. "));
        for (name, there) in [
            ("a.txt", "a.txt"),
            ("a:b?.txt", "a_b_.txt"),
            ("end.", "end_"),
            ("end ", "end_"),
            ("nul", "_nul"),
            ("COM1.txt", "_COM1.txt"),
            ("LPT¹", "_LPT¹"),
            ("COM10", "COM10"),
            ("CONSOLE", "CONSOLE"),
        ] {
            assert_eq!(usable(name, true).as_deref(), Some(there), "{name:?}");
        }
    }

    /// A copy takes its name with nothing written over, and one that is dropped leaves nothing.
    #[test]
    fn a_copy_is_whole_under_its_name_or_is_not_there() {
        let into = tempfile::tempdir().unwrap();
        let names = || {
            let mut names: Vec<_> = std::fs::read_dir(into.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            names
        };
        std::fs::write(into.path().join("a.txt"), "theirs").unwrap();
        std::fs::write(into.path().join("a.txt.kotton-part"), "an earlier one").unwrap();

        let mut part = Part::create(into.path(), "a.txt").unwrap();
        part.file.write_all(b"ours").unwrap();
        assert_eq!(names(), ["a.txt", "a.txt (2).kotton-part", "a.txt.kotton-part"]);
        assert!(part.become_whole(into.path(), "a.txt").unwrap());
        drop(Part::create(into.path(), "b.txt").unwrap());

        assert_eq!(names(), ["a (2).txt", "a.txt", "a.txt.kotton-part"]);
        let holds = |name: &str| std::fs::read_to_string(into.path().join(name)).unwrap();
        assert_eq!((holds("a.txt"), holds("a (2).txt"), holds("a.txt.kotton-part")), ("theirs".into(), "ours".into(), "an earlier one".into()));
    }

    // ── A transfer, over a tree in memory and a dialog that answers from a script ────────────────

    pub(super) const APP: &str = "sh.kotton.files";

    fn saving_out(state: RunnerTransferState) -> RunnerTransfer {
        RunnerTransfer { direction: TransferDirection::SavingOut, state }
    }

    /// A second drive of the person's.
    pub(super) const OWN: &str = "own-drive";

    /// The person's files, and a dialog: `picks` is what it answers, or `None` where it is never
    /// answered. A read of `waits_at` says it began, and waits to be let go.
    #[derive(Default)]
    pub(super) struct Desk {
        pub(super) files: Arc<Tree>,
        /// What is in their drive [`OWN`].
        pub(super) own: Arc<Tree>,
        pub(super) picks: Option<Result<Vec<PathBuf>, NotShown>>,
        /// How many more were picked that have no name that can be written.
        pub(super) dropped: u32,
        pub(super) raised: std::sync::Mutex<Vec<(SurfaceHandle, ComputerPick, Option<CopiesAsked>)>>,
        pub(super) locked: bool,
        /// What comes of the card that asks to open a file outside, or `None` where the person does not
        /// answer it. They chose Open where a program was started, and where there was none to start.
        /// `Open` is a start answered neither that one was started nor that there is none.
        pub(super) opens: Option<kotton_wire::OutsideAnswer>,
        /// Whether a start is never answered.
        pub(super) start_unanswered: bool,
        /// The cards that were up: over which window, and for which file.
        pub(super) asked: std::sync::Mutex<Vec<(SurfaceHandle, String)>>,
        /// Those the computer was asked to start a program for.
        pub(super) cards: std::sync::Mutex<Vec<Card>>,
        /// Their drives, and the card about one.
        pub(super) hand: drive_card::tests::Hand,
    }

    /// A card the person chose Open on, and the copy the computer was asked to open for it.
    #[derive(Clone)]
    pub(super) struct Card {
        pub(super) over: SurfaceHandle,
        pub(super) file: String,
        pub(super) copy: PathBuf,
        /// What the copy held then.
        pub(super) held: Option<Vec<u8>>,
    }

    pub(super) type AtPack = Box<dyn Fn(&Tree, usize) + Send>;
    pub(super) type AtStamp = Box<dyn Fn(u64) + Send>;

    #[derive(Default)]
    pub(super) struct Tree {
        pub(super) files: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
        /// Whether it takes a file a piece at a time.
        pub(super) streams: bool,
        /// The path no write of is taken.
        pub(super) refuses: Option<String>,
        /// What was replaced and kept.
        pub(super) kept: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
        /// The files written whole since the last pack, the most there were, and the packs.
        pub(super) loose: std::sync::Mutex<(usize, usize, usize)>,
        pub(super) waits_at: Option<String>,
        /// A path another writes at once it has been said that nothing is there.
        pub(super) lands_at: Option<String>,
        /// A file that is written between one ask for its stamp and the next.
        pub(super) written: Option<String>,
        pub(super) stamps: std::sync::atomic::AtomicU64,
        /// What is done at each ask for a stamp, given how many there were before it.
        pub(super) at_stamp: std::sync::Mutex<Option<AtStamp>>,
        /// The folders made.
        pub(super) folders: std::sync::Mutex<std::collections::BTreeSet<String>>,
        /// What was deleted and is kept: its id, where it was and what it held.
        pub(super) trash: std::sync::Mutex<Vec<(String, String, Vec<u8>)>>,
        /// A file that holds other bytes than those written to it.
        pub(super) garbles: Option<String>,
        /// What is done when it is packed, given how many times it was before.
        pub(super) at_pack: std::sync::Mutex<Option<AtPack>>,
        /// What is done at each delete, of a file or of a folder.
        pub(super) at_delete: std::sync::Mutex<Option<Box<dyn Fn() + Send>>>,
        pub(super) began: tokio::sync::Notify,
        pub(super) go: tokio::sync::Notify,
    }

    impl Tree {
        pub(super) fn takes(&self, path: &str, data: &[u8]) -> Result<(), String> {
            if self.refuses.as_deref() == Some(path) {
                return Err("there is no room".into());
            }
            let garbled = self.garbles.as_deref() == Some(path);
            let data = if garbled { b"other bytes".to_vec() } else { data.to_vec() };
            self.files.lock().unwrap().insert(path.to_owned(), data);
            Ok(())
        }

        /// Move every file and folder that `is_it` says to the trash. Whether there was one.
        fn lets_go(&self, is_it: impl Fn(&str) -> bool) -> Result<(), String> {
            if let Some(at_delete) = &*self.at_delete.lock().unwrap() {
                at_delete();
            }
            let gone: Vec<_> = self.files.lock().unwrap().extract_if(|path, _| is_it(path)).collect();
            let mut folders = self.folders.lock().unwrap();
            let before = folders.len();
            folders.retain(|path| !is_it(path));
            if gone.is_empty() && folders.len() == before {
                return Err("not found".into());
            }
            let mut trash = self.trash.lock().unwrap();
            for (path, bytes) in gone {
                let id = format!("delete-{}-of-{path}", trash.len());
                trash.push((id, path, bytes));
            }
            Ok(())
        }

        fn takes_new(&self, path: &str, data: &[u8]) -> Result<bool, String> {
            let taken = self.files.lock().unwrap().contains_key(path);
            if !taken {
                self.takes(path, data)?;
            }
            Ok(!taken)
        }

        pub(super) fn paths(&self) -> Vec<String> {
            let mut paths: Vec<_> = self.files.lock().unwrap().keys().cloned().collect();
            paths.sort();
            paths
        }
    }

    /// A file written a piece at a time into a [`Tree`], which waits at the second.
    struct Pieces(Arc<Tree>, String, Vec<u8>);

    #[async_trait::async_trait]
    impl FileSink for Pieces {
        async fn push(&mut self, bytes: &[u8]) -> Result<(), String> {
            if !self.2.is_empty() && self.0.waits_at.as_deref() == Some(&self.1) {
                self.0.began.notify_one();
                self.0.go.notified().await;
            }
            self.2.extend_from_slice(bytes);
            Ok(())
        }
        async fn commit(&mut self) -> Result<bool, String> {
            self.0.takes_new(&self.1, &self.2)
        }
        async fn commit_over(&mut self, expect: &str, keep_replaced: bool) -> Result<Option<String>, String> {
            let was = self.0.files.lock().unwrap().get(&self.1).cloned();
            let Some(was) = was.filter(|was| content_id(was) == expect) else { return Ok(None) };
            self.0.takes(&self.1, &self.2)?;
            if keep_replaced && was != self.2 {
                self.0.kept.lock().unwrap().push((self.1.clone(), was));
            }
            Ok(Some(content_id(&self.2)))
        }
    }

    pub(super) fn content_id(bytes: &[u8]) -> String {
        format!("the-content-{}", blake3::hash(bytes))
    }

    #[async_trait::async_trait]
    impl PersonalTree for Arc<Tree> {
        async fn content_id(&self, path: &str) -> Result<Option<String>, String> {
            Ok(self.files.lock().unwrap().get(path).map(|bytes| content_id(bytes)))
        }
        async fn read(&self, path: &str, offset: u64, length: u32) -> Result<Vec<u8>, String> {
            if self.waits_at.as_deref() == Some(path) && offset > 0 {
                self.began.notify_one();
                self.go.notified().await;
            }
            let files = self.files.lock().unwrap();
            let file = files.get(path).filter(|_| !path.ends_with("torn")).ok_or("it does not read")?;
            Ok(file.iter().skip(offset as usize).take(length as usize).copied().collect())
        }
        async fn kind(&self, path: &str) -> Result<Option<RunnerPathKind>, String> {
            let beneath = format!("{path}/");
            let mut files = self.files.lock().unwrap();
            let kind = match files.contains_key(path) {
                true => Some(RunnerPathKind::File),
                false if path == "/" || self.folders.lock().unwrap().contains(path) => Some(RunnerPathKind::Dir),
                false => files.keys().any(|file| file.starts_with(&beneath)).then_some(RunnerPathKind::Dir),
            };
            if kind.is_none() && self.lands_at.as_deref() == Some(path) {
                files.insert(path.to_owned(), b"another's".to_vec());
            }
            Ok(kind)
        }
        async fn stamp(&self, path: &str) -> Result<Option<(u64, Option<u64>)>, String> {
            let asks = self.stamps.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(at_stamp) = &*self.at_stamp.lock().unwrap() {
                at_stamp(asks);
            }
            let size = self.files.lock().unwrap().get(path).map_or(1, |bytes| bytes.len() as u64);
            Ok(Some((size, Some(if self.written.as_deref() == Some(path) { asks } else { 0 }))))
        }
        async fn write(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!("nothing is written over")
        }
        async fn write_new(&self, path: &str, data: &[u8]) -> Result<bool, String> {
            let written = self.takes_new(path, data)?;
            if written {
                let mut loose = self.loose.lock().unwrap();
                loose.0 += 1;
                loose.1 = loose.1.max(loose.0);
            }
            Ok(written)
        }
        async fn begin_write(&self, path: &str) -> Result<Option<Box<dyn FileSink>>, String> {
            Ok(self.streams.then(|| Box::new(Pieces(Arc::clone(self), path.to_owned(), Vec::new())) as _))
        }
        async fn pack(&self) -> Result<(), String> {
            let packs = {
                let mut loose = self.loose.lock().unwrap();
                (loose.0, loose.2) = (0, loose.2 + 1);
                loose.2 - 1
            };
            if let Some(at_pack) = &*self.at_pack.lock().unwrap() {
                at_pack(self, packs);
            }
            Ok(())
        }
        async fn replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
            unreachable!("it is read")
        }
        async fn delete(&self, path: &str) -> Result<(), String> {
            self.lets_go(|one| one == path)
        }
        async fn delete_dir(&self, path: &str) -> Result<(), String> {
            let beneath = format!("{path}/");
            self.lets_go(|one| one == path || one.starts_with(&beneath))
        }
        async fn rename(&self, path: &str, name: &str, _: usize) -> Result<(), String> {
            let to = format!("{}/{name}", path.rsplit_once('/').expect("it is absolute").0);
            let beneath = format!("{path}/");
            let mut files = self.files.lock().unwrap();
            let renamed: Vec<_> = files.extract_if(|one, _| one == path || one.starts_with(&beneath)).collect();
            files.extend(renamed.into_iter().map(|(one, bytes)| (format!("{to}{}", &one[path.len()..]), bytes)));
            Ok(())
        }
        async fn create_dir(&self, path: &str) -> Result<(), String> {
            if self.kind(path).await?.is_some() {
                return Err("already exists".into());
            }
            self.folders.lock().unwrap().insert(path.to_owned());
            Ok(())
        }
        async fn list(&self, path: &str, after: Option<&str>, limit: usize) -> Result<Vec<kotton_wire::runner::RunnerDirEntry>, String> {
            let beneath = format!("{}/", path.trim_end_matches('/'));
            let mut children = std::collections::BTreeMap::new();
            let folders: Vec<_> = self.folders.lock().unwrap().iter().map(|folder| (format!("{folder}/"), 0)).collect();
            let files = self.files.lock().unwrap();
            for (path, size) in folders.into_iter().chain(files.iter().map(|(path, bytes)| (path.clone(), bytes.len() as u64))) {
                let Some(rest) = path.strip_prefix(&beneath).filter(|rest| !rest.is_empty()) else { continue };
                match rest.split_once('/') {
                    Some((folder, _)) => children.insert(folder.to_owned(), (true, 0)),
                    None => children.insert(rest.to_owned(), (false, size)),
                };
            }
            let page = children.into_iter().filter(|(name, _)| after.is_none_or(|after| name.as_str() > after)).take(limit);
            let entry = |(name, (is_dir, size))| kotton_wire::runner::RunnerDirEntry { name, is_dir, size, modified: None };
            Ok(page.map(entry).collect())
        }
        async fn deleted(&self) -> Result<Vec<kotton_wire::runner::RunnerDeletedEntry>, String> {
            // Named as the store names one, with no separator before it.
            let entry = |(id, path, bytes): &(String, String, Vec<u8>)| kotton_wire::runner::RunnerDeletedEntry {
                id: id.clone(),
                name: path[1..].to_owned(),
                size: bytes.len() as u64,
                deleted: 0,
                expires: 0,
            };
            Ok(self.trash.lock().unwrap().iter().map(entry).collect())
        }
        async fn put_back(&self, asks: &[kotton_wire::runner::RunnerPutBackAsk]) -> Result<Vec<String>, String> {
            for (_, path, bytes) in self.trash.lock().unwrap().extract_if(.., |(id, ..)| asks.iter().any(|ask| ask.id == *id)) {
                self.files.lock().unwrap().insert(path, bytes);
            }
            Ok(Vec::new())
        }
        async fn delete_now(&self, ids: &[String]) -> Result<(), String> {
            self.trash.lock().unwrap().retain(|(id, ..)| !ids.contains(id));
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl AppHost for Desk {
        fn personal_tree(&self, _: &str, drive: &str) -> Option<Arc<dyn PersonalTree>> {
            let files = match drive {
                kotton_schemas::FIRST_DRIVE_ID => &self.files,
                OWN => &self.own,
                _ => return None,
            };
            (!self.locked).then(|| Arc::new(Arc::clone(files)) as _)
        }
        async fn surface_pick(&self, handle: SurfaceHandle, pick: ComputerPick, saving: Option<CopiesAsked>) -> Result<Picked, NotShown> {
            self.raised.lock().unwrap().push((handle, pick, saving));
            match &self.picks {
                Some(answer) => answer.clone().map(|paths| Picked { paths, dropped: self.dropped }),
                None => std::future::pending().await,
            }
        }
        async fn surface_ask_outside(&self, over: SurfaceHandle, file: &str) -> Result<u64, kotton_wire::OutsideAnswer> {
            let card = {
                let mut asked = self.asked.lock().unwrap();
                asked.push((over, file.to_owned()));
                asked.len() as u64
            };
            match self.opens {
                Some(answer @ (OutsideAnswer::Declined | OutsideAnswer::NotShown)) => Err(answer),
                Some(_) => Ok(card),
                None => std::future::pending().await,
            }
        }
        async fn surface_start_outside(&self, card: u64, copy: String) -> Option<bool> {
            let held = std::fs::read(&copy).ok();
            let (over, file) = self.asked.lock().unwrap()[card as usize - 1].clone();
            self.cards.lock().unwrap().push(Card { over, file, copy: copy.into(), held });
            if self.start_unanswered {
                std::future::pending::<()>().await;
            }
            (self.opens != Some(OutsideAnswer::Open)).then_some(self.opens == Some(OutsideAnswer::Started))
        }
        async fn drives(&self, _: &str) -> Vec<kotton_schemas::NamedDrive> {
            self.hand.named()
        }
        async fn drive_facts(&self, _: &str, drive: &str) -> Option<kotton_wire::runner::RunnerDriveFacts> {
            self.hand.facts(drive)
        }
        async fn surface_raise_drive_card(&self, over: SurfaceHandle, card: kotton_wire::DriveCard) -> Option<drive_card::Up> {
            self.hand.raise(over, card)
        }
        async fn surface_drive_card_now(&self, id: u64, card: kotton_wire::DriveCard) {
            self.hand.says(id, card)
        }
        async fn surface_withdraw_drive_card(&self, id: u64) {
            self.hand.take_down(id)
        }
        async fn keepers(&self, _: &str) -> Vec<kotton_wire::DriveKeeper> {
            self.hand.keepers.lock().unwrap().clone()
        }

        async fn check_drive_name(&self, _: &str, name: &str) -> Result<String, kotton_wire::DriveNameRefusal> {
            self.hand.takes(name).map(|()| name.to_owned())
        }

        async fn keep_at_this_computer(&self, _: &str, name: &str) {
            self.hand.keep_here(name);
        }

        async fn make_drive(&self, _: &str, name: &str) -> Result<(), kotton_wire::DriveNameRefusal> {
            self.hand.make(name)
        }
        async fn rename_drive(&self, _: &str, drive: &str, name: &str) -> Result<String, kotton_wire::DriveNameRefusal> {
            self.hand.rename(drive, name)
        }
        async fn drive_space(&self, _: &str, _: &str) -> Option<u64> {
            self.hand.space().await
        }
        async fn waiting_drives(&self, _: &str) -> Vec<crate::daemon::apps::WaitingDrive> {
            self.hand.waiting.lock().unwrap().clone()
        }
        async fn shared_drive_card(&self, _: &str, drive: &str) -> Option<kotton_wire::DriveCard> {
            self.hand.shared(drive)
        }
        async fn add_drive(&self, _: &str, drive: &str, holds: kotton_wire::DriveHolds) -> bool {
            self.hand.add(drive, holds)
        }
        async fn eject_drive(&self, _: &str, drive: &str) -> bool {
            self.hand.eject(drive)
        }
        async fn change_host(&self, _: &str, drive: &str) {
            self.hand.change_host(drive);
        }
        fn keys_loaded(&self, _: &str) -> bool {
            !self.hand.locked.load(std::sync::atomic::Ordering::Relaxed)
        }
        async fn surface_close(&self, _: SurfaceHandle) {}
        fn events(&self) -> &Arc<kotton_diag::service::EventBus> {
            unreachable!()
        }
        fn sign_app_grant(&self, _: &str, _: kotton_wire::GrantEnvelope) -> io::Result<kotton_wire::GrantEnvelope> {
            unreachable!()
        }
        fn device_public_key(&self, _: &str) -> Option<[u8; 32]> {
            unreachable!()
        }
        async fn surface_open(&self, _: SurfaceHandle, _: &str, _: kotton_wire::SurfaceSpec) {}
        async fn surface_commit(&self, _: SurfaceHandle, _: Vec<u8>) {}
        async fn surface_resize(&self, _: SurfaceHandle, _: u32, _: u32) {}
        async fn surface_set_title(&self, _: SurfaceHandle, _: String) {}
        async fn surface_raise(&self, _: SurfaceHandle) {}
        async fn surface_restore(&self, _: SurfaceHandle) {}
        async fn surface_windows(&self) -> Vec<kotton_wire::HostWindow> {
            unreachable!()
        }
        fn runner(&self) -> &Path {
            unreachable!()
        }
        fn shipped_apps(&self) -> &Path {
            unreachable!()
        }
        fn user_roots(&self, _: &Path, _: &str, _: &str) -> Result<Vec<kotton_wire::runner::RunnerRoot>, kotton_wire::runner::RootsUnread> {
            unreachable!()
        }
    }

    /// A start of an app that ana lets read `/notes`, with one window, and her database.
    pub(super) struct Open {
        pub(super) live: Arc<LiveInstances>,
        pub(super) started: Arc<Started>,
        pub(super) window: SurfaceHandle,
        pub(super) reach: PersonalReach,
        pub(super) db: Arc<SqlitePool>,
    }

    impl Open {
        pub(super) async fn on(desk: &Desk) -> Self {
            Self::among(Arc::new(LiveInstances::default()), desk).await
        }

        pub(super) async fn among(live: Arc<LiveInstances>, desk: &Desk) -> Self {
            let started = live.start(desk, APP, Some("ana"), 0).unwrap();
            let window = SurfaceHandle::mint();
            started.held().await.unwrap().push(window);
            let grants = vec![kotton_schemas::CapabilityGrant::vfs(CapabilityKind::Read, kotton_schemas::GrantDrive::first(), "/notes")];
            let reach = PersonalReach::granting("ana", grants);
            let one = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1);
            let db = one.connect("sqlite::memory:").await.unwrap();
            for table in [
                include_str!("../../../kuserd/migrations_user/0016_transfers_under_way.sql"),
                include_str!("../../../kuserd/migrations_user/0017_outside_open.sql"),
            ] {
                sqlx::raw_sql(table).execute(&db).await.unwrap();
            }
            Self { live, started, window, reach, db: Arc::new(db) }
        }

        fn ask(&self, desk: &Desk, may_ask: bool, paths: &[&str]) -> Option<Transfer> {
            self.asks(desk, may_ask, RunnerTransferAsk::SavingOut { drive: 0, paths: paths.iter().map(|path| path.to_string()).collect() })
        }

        pub(super) fn asks(&self, desk: &Desk, may_ask: bool, ask: RunnerTransferAsk) -> Option<Transfer> {
            accept(desk, &self.started, Some(&self.reach), Some(&self.db), self.window, may_ask, ask).unwrap()
        }

        /// What the app is told of what it has open outside.
        pub(super) fn told_outside(&self) -> Vec<kotton_wire::runner::RunnerOutsideFile> {
            self.started.outside_status(&self.reach)
        }

        pub(super) async fn outcome(&self) -> RunnerTransferOutcome {
            match self.started.transfer_status(true).await.expect("one was asked for").state {
                RunnerTransferState::Over { outcome } => outcome,
                other => panic!("it is not over: {other:?}"),
            }
        }
    }

    pub(super) fn holding(files: &[(&str, &[u8])]) -> Tree {
        let files = files.iter().map(|(path, bytes)| (path.to_string(), bytes.to_vec())).collect();
        Tree { files: std::sync::Mutex::new(files), ..Default::default() }
    }

    fn names_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// **An ask is refused, and raises no dialog**: outside the grant by any one path, outside an
    /// input, for no file or too many, and with the person's files closed.
    #[tokio::test]
    async fn an_ask_that_is_refused_raises_no_dialog_and_says_why() {
        let desk = Desk { picks: Some(Err(NotShown::NoPicker)), ..Default::default() };
        let locked = Desk { locked: true, ..Default::default() };
        let open = Open::on(&desk).await;
        let many = vec!["/notes/a"; MAX_FILE_LISTING + 1];
        for (desk, may_ask, paths) in [
            (&desk, true, &["/notes/a", "/diary/a"][..]),
            (&desk, true, &["/notes/..\\diary/a"]),
            (&desk, false, &["/notes/a"]),
            (&desk, true, &[]),
            (&desk, true, &many),
            (&locked, true, &["/notes/a"]),
        ] {
            open.ask(desk, may_ask, paths).expect("the app is told").run(desk, &open.live, None).await;
            assert!(desk.raised.lock().unwrap().is_empty(), "a dialog was raised for {paths:?}");
            let outcome = open.outcome().await;
            assert!(!outcome.picked && outcome.refused.is_some(), "{outcome:?}");
        }
        let nobodys = RunnerTransferAsk::SavingOut { drive: 0, paths: vec!["/notes/a".into()] };
        assert!(accept(&desk, &open.started, None, Some(&open.db), open.window, true, nobodys).is_err());
    }

    /// **An ask beside a transfer that is not over is refused**, raises no second dialog, and leaves
    /// the first as it was.
    #[tokio::test]
    async fn an_ask_beside_a_running_transfer_is_refused() {
        let desk = Desk::default();
        let open = Open::on(&desk).await;
        let first = open.ask(&desk, true, &["/notes/a"]).unwrap();
        let mut first = std::pin::pin!(first.run(&desk, &open.live, None));
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut first).await.is_err());
        for paths in [&["/notes/a"], &["/diary/a"]] {
            assert!(open.ask(&desk, true, paths).is_none());
        }
        let named = CopiesAsked { count: 1, names: vec!["a".into()] };
        assert_eq!(*desk.raised.lock().unwrap(), [(open.window, ComputerPick::SaveInto, Some(named))]);
        assert_eq!(open.started.transfer_status(true).await, Some(saving_out(RunnerTransferState::Choosing)));
    }

    /// Each file is there whole or is not there, and one that is not is counted and named by why.
    #[tokio::test]
    async fn what_cannot_be_copied_is_left_out_and_the_rest_are_copied() {
        let into = tempfile::tempdir().unwrap();
        let big = vec![7; MAX_FILE_READ + 3];
        // Its end has a read of it fail, which would be said in place of its name.
        let too_long = format!("/notes/{}torn", "a".repeat(NAME_MAX));
        let mut files = holding(&[
            ("/notes/a.txt", b"a"),
            ("/notes/empty", b""),
            ("/notes/big", &big),
            ("/notes/exact", &big[..MAX_FILE_READ]),
            ("/notes/torn", b"t"),
            ("/notes/trip/a.txt", b"another"),
            ("/notes/edited", &big),
            (&too_long, b"it is not read"),
        ]);
        files.written = Some("/notes/edited".into());
        let desk = Desk { files: Arc::new(files), picks: Some(Ok(vec![into.path().into()])), ..Default::default() };
        let open = Open::on(&desk).await;
        let asked = ["/notes/a.txt", "/notes/trip", "/notes/none", "/notes/torn", "/notes/empty", "/notes/big", "/notes/exact", "/notes/edited", &too_long, "/notes/trip/a.txt"];
        open.ask(&desk, true, &asked).unwrap().run(&desk, &open.live, None).await;

        let left = |path: &str, why| RunnerLeftOut { path: path.into(), why };
        let outcome = open.outcome().await;
        assert_eq!(
            outcome,
            RunnerTransferOutcome {
                picked: true,
                copied: 5,
                kept_both: 1,
                left_out: vec![
                    left("/notes/trip", LeftOutReason::NotAFile),
                    left("/notes/none", LeftOutReason::NotReadable),
                    left("/notes/torn", LeftOutReason::NotReadable),
                    left("/notes/edited", LeftOutReason::NotReadable),
                    left(&too_long, LeftOutReason::NameNotUsable),
                ],
                left_out_count: 5,
                ..Default::default()
            }
        );
        assert_eq!(names_in(into.path()), ["a (2).txt", "a.txt", "big", "empty", "exact"]);
        assert!(std::fs::read(into.path().join("big")).unwrap() == big);
        assert_eq!(std::fs::read(into.path().join("a (2).txt")).unwrap(), b"another");
        assert_eq!(transfers_db::recorded(&open.db, APP).await.unwrap(), None);
    }

    /// Everything logged while it is held, at every level.
    #[derive(Clone, Default)]
    pub(super) struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Logged {
        /// What this thread logs from here on, for as long as the guard is held.
        pub(super) fn here() -> (Self, tracing::subscriber::DefaultGuard) {
            let logged = Self::default();
            let writer = logged.clone();
            let logs = tracing_subscriber::fmt()
                .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
                .with_writer(move || writer.clone())
                .finish();
            (logged, tracing::subscriber::set_default(logs))
        }

        pub(super) fn said(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// **Where the person picked is in no line of the log and no answer to the app**, where the copy
    /// went well, where the folder took nothing, and where the record of it could not be kept.
    #[tokio::test]
    async fn where_the_person_picked_is_logged_nowhere_and_told_to_no_app() {
        const MARKER: &str = "a-place-of-theirs-7f3a";
        let (logged, _logging) = Logged::here();

        let computer = tempfile::tempdir().unwrap();
        let there = computer.path().join(MARKER);
        std::fs::create_dir(&there).unwrap();
        for picked in [there.clone(), there.join("gone")] {
            let files = Arc::new(holding(&[("/notes/a", b"a")]));
            let desk = Desk { files, picks: Some(Ok(vec![picked])), ..Default::default() };
            let open = Open::on(&desk).await;
            open.db.close().await;
            open.ask(&desk, true, &["/notes/a"]).unwrap().run(&desk, &open.live, None).await;
            let told = serde_json::to_string(&open.started.transfer_status(true).await).unwrap();
            assert!(told.contains("\"picked\":true") && !told.contains(MARKER), "{told}");
        }
        assert_eq!(names_in(&there), ["a"]);
        let logged = logged.said();
        assert!(logged.contains("a transfer was not recorded as under way"), "nothing was logged: {logged}");
        assert!(!logged.contains(MARKER), "{logged}");
    }

    /// Where the place picked takes no file, the transfer stops: the first is said not to be
    /// written, the rest not to be reached, and at most 64 are named.
    #[tokio::test]
    async fn a_place_that_takes_no_file_stops_the_transfer() {
        let folder = tempfile::tempdir().unwrap();
        for picked in [vec![folder.path().join("gone")], vec!["not/absolute".into()], vec![folder.path().into(); 2]] {
            let desk = Desk { files: Arc::new(holding(&[("/notes/a", b"a")])), picks: Some(Ok(picked)), ..Default::default() };
            let open = Open::on(&desk).await;
            open.ask(&desk, true, &["/notes/a"; 70]).unwrap().run(&desk, &open.live, None).await;
            let outcome = open.outcome().await;
            assert!(outcome.picked);
            assert_eq!((outcome.copied, outcome.left_out_count, outcome.left_out.len()), (0, 70, LEFT_OUT_NAMED));
            assert_eq!(outcome.left_out[0].why, LeftOutReason::NotWritten);
            assert!(outcome.left_out[1..].iter().all(|file| file.why == LeftOutReason::NotReached));
            assert!(names_in(folder.path()).is_empty());
        }
    }

    /// A folder that goes in the middle stops the transfer there, and what was copied is counted.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_that_takes_no_more_stops_the_transfer_after_what_was_copied() {
        let into = tempfile::tempdir().unwrap();
        // Read in two ranges, the second of which waits.
        let big = vec![7; MAX_FILE_READ + 1];
        let mut files = holding(&[("/notes/a", b"a"), ("/notes/big", &big)]);
        files.waits_at = Some("/notes/big".into());
        let desk = Desk { files: Arc::new(files), picks: Some(Ok(vec![into.path().into()])), ..Default::default() };
        let open = Open::on(&desk).await;
        let transfer = open.ask(&desk, true, &["/notes/a", "/notes/big", "/notes/a"]).unwrap();
        tokio::join!(transfer.run(&desk, &open.live, None), async {
            desk.files.began.notified().await;
            std::fs::remove_dir_all(into.path()).unwrap();
            desk.files.go.notify_one();
        });
        let outcome = open.outcome().await;
        let left: Vec<_> = outcome.left_out.iter().map(|file| (file.path.as_str(), file.why)).collect();
        assert_eq!((outcome.picked, outcome.copied), (true, 1));
        assert_eq!(left, [("/notes/big", LeftOutReason::NotWritten), ("/notes/a", LeftOutReason::NotReached)]);
    }

    /// Each reason no dialog was shown has its own words, and copies nothing.
    #[tokio::test]
    async fn a_dialog_that_was_not_shown_is_said_for_what_it_was() {
        for (why, says) in [
            (NotShown::NoPicker, "no file picker"),
            (NotShown::AnotherOpen, "Another file dialog"),
            (NotShown::NoWindow, "window is not here"),
        ] {
            let desk = Desk { picks: Some(Err(why)), ..Default::default() };
            let open = Open::on(&desk).await;
            open.ask(&desk, true, &["/notes/a"]).unwrap().run(&desk, &open.live, None).await;
            let outcome = open.outcome().await;
            assert!(!outcome.picked && outcome.refused.is_some_and(|words| words.contains(says)), "{why:?}");
        }
    }

    /// **A transfer ends with its window, and with its app**, part way through a file: what is whole
    /// stays, the file in flight leaves nothing, and the app's next start is told once that it was
    /// cut short, of the app and the direction and no more.
    #[tokio::test]
    async fn a_transfer_cut_short_leaves_whole_files_and_is_told_of_once() {
        for way in ["the window closed", "the app was ended"] {
            let into = tempfile::tempdir().unwrap();
            let big = vec![7; MAX_FILE_READ * 2];
            let mut files = holding(&[("/notes/a", b"a"), ("/notes/big", &big)]);
            files.waits_at = Some("/notes/big".into());
            let desk = Desk { files: Arc::new(files), picks: Some(Ok(vec![into.path().into()])), ..Default::default() };
            let open = Open::on(&desk).await;
            let transfer = open.ask(&desk, true, &["/notes/a", "/notes/big", "/notes/a"]).unwrap();
            let ends = async {
                desk.files.began.notified().await;
                assert_eq!(names_in(into.path()), ["a", "big.kotton-part"]);
                let running = Some(saving_out(RunnerTransferState::Running { files: 3 }));
                assert_eq!(open.started.transfer_status(true).await, running);
                match way {
                    "the window closed" => drop(open.live.forget(open.window).await.expect("it was the last")),
                    _ => open.started.end(&desk).await,
                }
                desk.files.go.notify_one();
            };
            tokio::join!(transfer.run(&desk, &open.live, None), ends);
            assert_eq!(names_in(into.path()), ["a"], "{way}");

            let next = Started::new(APP, Some("ana"));
            next.recall_transfer(&open.db).await;
            assert!(next.transfer_status(false).await.is_some_and(|transfer| transfer.is_over()));
            let recorded = transfers_db::recorded(&open.db, APP).await.unwrap();
            assert_eq!(recorded, Some(TransferDirection::SavingOut), "{way}: forgotten, and the app was not told");
            let RunnerTransferState::Over { outcome } = next.transfer_status(true).await.expect("it is told").state else {
                panic!("{way}: it is not over")
            };
            assert_eq!(outcome, RunnerTransferOutcome { picked: true, cut_short: true, ..Default::default() });
            let after = Started::new(APP, Some("ana"));
            after.recall_transfer(&open.db).await;
            assert_eq!(after.transfer_status(true).await, None, "{way}: it is told twice");
        }
    }

    /// A window that closes with the dialog open ends the transfer with nothing copied, nothing
    /// recorded, and nobody waiting for the pick.
    #[tokio::test]
    async fn a_window_closed_with_the_dialog_open_ends_the_transfer() {
        let desk = Desk::default();
        let open = Open::on(&desk).await;
        let transfer = open.ask(&desk, true, &["/notes/a"]).unwrap();
        tokio::join!(transfer.run(&desk, &open.live, None), async { drop(open.live.forget(open.window).await) });
        assert_eq!(open.outcome().await, RunnerTransferOutcome::default());
        assert_eq!(transfers_db::recorded(&open.db, APP).await.unwrap(), None);
    }
}
