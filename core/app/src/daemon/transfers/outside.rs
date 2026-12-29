// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files an app asks to have opened in the computer's own program for their kind.
//!
//! An ask comes with the answer to an input ([`accept`]), as one for a transfer does, and an open is
//! not a transfer: each goes on beside the other. One that may be made is a task of its own
//! ([`Ask::run`]), from the copy to its removal:
//!
//! 1. The compositor asks the person. Nothing is written on the computer before they choose Open, nor on
//!    any other answer.
//! 2. The copy is written whole, in a folder of its own ([`folder`]), and the compositor starts the
//!    program for it. Where the computer has none the copy is removed.
//! 3. The copy is looked at by its name, so that a program that writes a new file and gives it that
//!    name is seen as one that writes into the file is. A save that has settled is streamed back over the
//!    content the open last knew, and over no other. The first keeps what it replaces. Where the file
//!    has other content, the save is put beside it under a name nothing has, and where it is gone, in its
//!    place. The later ones go over what was put there.
//! 4. The open ends when the app says that the person is done or a grant of the app is taken back, and
//!    then the last save is brought back first ([`Opens::take_back`]); or at a lock and at a quit. While
//!    the person's keys are still there each copy is then looked at once more, within a bound
//!    ([`Opens::look_once_more`]), and after that nothing is brought back ([`Opens::end`]). The copy is
//!    removed either way, and tried again where a program holds it.
//!
//! 5. One row in the person's own database says that the app has a file open, and nothing of which
//!    ([`outside_db`]). It is there before the program is asked for, and no program is given a copy that it
//!    could not be written for. It is removed where no program was started and at an end of the first kind.
//!    A lock, a quit and a crash leave it, so one that is there when the app starts again is of an open that
//!    was cut short. The app is told so once ([`Started::outside_cut_short`]).
//!
//! An open does not end with the app's window. It is kept with every other of the daemon's
//! ([`Opens`]), by whose it is, which app asked, the mount and the path.
//!
//! Where the copy is goes to the compositor and no further, and so does nothing of the content's id:
//! neither is in a frame to a runner, a line of the log, a `{:?}` or the store.

use super::bringing_in::{reading, Source};
use super::{in_the_tree, numbered, tell_or_say, usable, AppHost, LiveInstances, OccupantHost, PersonalReach, Started, NUMBERS};
use crate::daemon::apps::{FileSink, PersonalTree, MAX_FILE_READ};
use crate::daemon::db::outside_db;
use folder::{Folder, Run, Stamp};
use kotton_schemas::CapabilityKind;
use kotton_wire::ipc::MAX_STREAMED_FILE_BYTES;
use kotton_wire::runner::{
    is_opened_outside, RunnerOutsideAsk, RunnerOutsideFile, RunnerOutsideState, RunnerPathKind, OUTSIDE_CHANGED_FRAME, OUTSIDE_OPEN_MAX,
    OUTSIDE_TOLD_MAX,
};
use kotton_wire::{OutsideAnswer, SurfaceHandle};
use sqlx::SqlitePool;
use std::future::Future;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

mod folder;

const NOT_READ: &str = "Kotton could not read this file, so it was not opened.";
const NOT_ON_THIS_DEVICE: &str = "This file is not kept on this device, so Kotton does not open it in another program. Export it instead.";
const TOO_LARGE: &str = "This file is too large for Kotton to open in another program. Export it instead.";
const NOT_WRITTEN: &str = "Kotton could not write a copy of this file on the computer, so it was not opened.";
const STOPPED: &str = "Kotton stopped opening this file.";
const NOT_RECORDED: &str = "Kotton could not note that this file is open, so it was not opened.";
const NOT_STARTED: &str = "Kotton could not start a program for this file, so it was not opened.";
const NOT_BROUGHT_BACK: &str = "A save of this file could not be brought back. Save it again, or save a copy somewhere else.";
const TOO_LARGE_TO_BRING_BACK: &str = "A save of this file is too large to bring back. Save a copy somewhere else.";
const KEPT_BESIDE: &str = "This file was changed in Kotton while it was open in another program, so what you save there is kept \
                           beside it, as a file of its own.";
const NOT_REMOVED: &str = "Kotton could not remove the copy of this file on this computer: a program is using it. Close it there. Kotton \
                           keeps trying.";

/// How often the last save is read where the copy is written while it is.
const LAST_TRIES: usize = 5;

/// How often a copy is looked at, how long each wait is, and how large a file may be.
#[derive(Clone, Copy)]
struct Limits {
    look: Duration,
    /// How long a copy that no program has open to write is the same before it is read.
    whole: Duration,
    /// How long any other copy is the same before it is read, so that a save is not read half written.
    settled: Duration,
    /// How long after one look the next is, before the keys close and where the person is done.
    relook: Duration,
    /// How long until a removal that failed is tried again.
    again: Duration,
    /// How long all of the files that close together are looked at once more before their keys do.
    last: Duration,
    /// How long the compositor's answer to a start is waited for.
    start: Duration,
    /// The most bytes a file has, as it goes out and as it comes back.
    most: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let (look, whole, relook) = (Duration::from_millis(100), Duration::from_millis(100), Duration::from_millis(500));
        let (settled, again) = (Duration::from_secs(2), Duration::from_secs(5));
        let (last, start) = (Duration::from_secs(2), Duration::from_secs(10));
        Self { look, whole, settled, relook, again, last, start, most: MAX_STREAMED_FILE_BYTES }
    }
}

/// Why a copy that changed is taken as a save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// It was the same for [`Limits::whole`], and no program has it open to write.
    NoWriter,
    /// It was the same for [`Limits::settled`], whoever has it open.
    Settled,
}

impl Limits {
    /// Whether a copy that has been the same for `same_for` is taken as a save. `has_no_writer` is asked
    /// only where the answer turns on it.
    async fn takes(&self, same_for: Duration, has_no_writer: impl Future<Output = bool>) -> Option<Taken> {
        if same_for >= self.settled {
            Some(Taken::Settled)
        } else if same_for >= self.whole && has_no_writer.await {
            Some(Taken::NoWriter)
        } else {
            None
        }
    }
}

/// Which file is open, for whom, and which app asked.
struct Place {
    person: String,
    app_id: String,
    /// The id of the drive the file is in: one path in two drives is two files.
    drive: String,
    path: String,
}

impl Place {
    fn is(&self, drive: &str, path: &str) -> bool {
        (&*self.drive, &*self.path) == (drive, path)
    }
}

/// What ends an open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// The person is done: the last save is brought back first.
    Done,
    /// A grant of the app was taken back: the last save is the person's, and is brought back first.
    TakenBack,
    /// Their keys closed, or the daemon ends: nothing more is brought back. What was saved before is
    /// looked for ahead of this ([`Opens::look_once_more`]).
    Over,
}

/// A file an app asked for outside.
struct Opened {
    place: Place,
    /// As the app is told of it, but for what that start of the app names the drive by, which is put
    /// where it is told ([`Started::outside_status`]).
    stands: std::sync::Mutex<RunnerOutsideFile>,
    end: watch::Sender<Option<End>>,
    /// How many times it was asked to look at the copy once more, and how many of those it has done.
    look: watch::Sender<u64>,
    looked: watch::Sender<u64>,
    /// Whether its task has begun. Changed with [`Opens::open`] held. One that has not has no copy.
    begun: AtomicBool,
    /// The row that says it is open, from before its program is asked for. Set with [`Opens::rows`] held.
    row: OnceLock<i64>,
    /// Whether nothing of it is being done any more: its copy is removed, or its removal has failed and
    /// is tried again.
    left: watch::Sender<bool>,
}

impl Opened {
    fn new(place: Place, state: RunnerOutsideState, trouble: Option<&str>) -> Arc<Self> {
        let trouble = trouble.map(str::to_owned);
        let stands = RunnerOutsideFile { drive: 0, path: place.path.clone(), state, saves: 0, kept_before: false, beside: None, trouble };
        Arc::new(Self {
            place,
            stands: std::sync::Mutex::new(stands),
            end: watch::Sender::new(None),
            look: watch::Sender::new(0),
            looked: watch::Sender::new(0),
            begun: AtomicBool::new(false),
            row: OnceLock::new(),
            left: watch::Sender::new(false),
        })
    }

    fn stands(&self) -> RunnerOutsideFile {
        self.stands.lock().unwrap().clone()
    }

    fn becomes(&self, state: RunnerOutsideState, trouble: Option<&str>) {
        let mut stands = self.stands.lock().unwrap();
        stands.state = state;
        stands.trouble = trouble.map(str::to_owned);
    }

    /// Say whether a save of it is coming in, and answer whether that was said otherwise.
    fn has_a_save_coming_in(&self, coming: bool) -> bool {
        let state = if coming { RunnerOutsideState::Saving } else { RunnerOutsideState::Open };
        let mut stands = self.stands.lock().unwrap();
        stands.is_started() && std::mem::replace(&mut stands.state, state) != state
    }

    fn is_open(&self) -> bool {
        self.stands.lock().unwrap().is_open()
    }

    fn is_over(&self) -> bool {
        *self.end.borrow() == Some(End::Over)
    }

    fn is_taken_back(&self) -> bool {
        *self.end.borrow() == Some(End::TakenBack)
    }

    /// Whether what is not open yet is not to be opened.
    fn is_stopped(&self) -> bool {
        self.is_over() || self.is_taken_back()
    }

    async fn until_stopped(&self) {
        // The sender is `self`'s, so the wait ends by the value alone.
        let _ = self.end.subscribe().wait_for(|end| matches!(end, Some(End::Over | End::TakenBack))).await;
    }

    async fn until_it_ends(&self) -> End {
        let mut end = self.end.subscribe();
        let ends = end.wait_for(Option::is_some).await.map(|end| *end);
        ends.ok().flatten().unwrap_or(End::Over)
    }

    /// Ask it to look at the copy once more. Which look that is, for [`Self::until_looked`].
    fn ask_to_look(&self) -> u64 {
        let mut asked = 0;
        self.look.send_modify(|look| {
            *look += 1;
            asked = *look;
        });
        asked
    }

    /// Wait until more looks are asked for than the `done` that were made. How many are.
    async fn until_asked_to_look(&self, done: u64) -> u64 {
        // The sender is `self`'s, as above.
        self.look.subscribe().wait_for(|asked| *asked > done).await.map_or(done, |asked| *asked)
    }

    /// Wait until the look `asked` is made, or nothing of the open is being done any more.
    async fn until_looked(&self, asked: u64) {
        let (mut looked, mut left) = (self.looked.subscribe(), self.left.subscribe());
        tokio::select! {
            _ = looked.wait_for(|looked| *looked >= asked) => {}
            _ = left.wait_for(|left| *left) => {}
        }
    }
}

/// Every file that is open outside, for the daemon's life.
#[derive(Default)]
pub(crate) struct Opens {
    /// The base directory, or `None` where no copy is written.
    base: Option<PathBuf>,
    limits: Limits,
    /// This daemon's folder, from the first copy on.
    run: std::sync::Mutex<Option<Run>>,
    /// `None` once the daemon ends.
    open: std::sync::Mutex<Which>,
    /// Held while a row that says a file is open is written or removed, and while a start of an app reads
    /// them, so that it takes none of an open that goes on for one that was cut short.
    rows: tokio::sync::Mutex<()>,
}

struct Which(Option<Vec<Arc<Opened>>>);

impl Default for Which {
    fn default() -> Self {
        Self(Some(Vec::new()))
    }
}

impl Opens {
    /// Where copies are written under `base`.
    pub(crate) fn under(base: &Path) -> Self {
        Self { base: Some(base.to_owned()), ..Default::default() }
    }

    /// Remove what an earlier daemon left, unread. Whether nothing is left.
    pub(crate) async fn sweep(&self) -> bool {
        let Some(base) = self.base.clone() else { return true };
        tokio::task::spawn_blocking(move || folder::sweep(&base)).await.unwrap_or(false)
    }

    /// [`Self::sweep`] until nothing is left.
    pub(crate) async fn sweep_until_clear(&self) {
        while !self.sweep().await {
            tokio::time::sleep(self.limits.again).await;
        }
    }

    /// The files of `person`'s that `app_id` has open, asked for by whichever start of it.
    fn of(&self, person: &str, app_id: &str) -> Vec<Arc<Opened>> {
        let open = self.open.lock().unwrap();
        let theirs = |one: &&Arc<Opened>| one.place.person == person && one.place.app_id == app_id && one.is_open();
        open.0.iter().flatten().filter(theirs).cloned().collect()
    }

    /// Whether `person` has the file at `path` in `drive`, or one beneath it, open outside through any
    /// app.
    pub(super) fn holds(&self, person: &str, drive: &str, path: &str) -> bool {
        let beneath = format!("{path}/");
        let is_it = |place: &Place| place.person == person && place.drive == drive && (place.path == path || place.path.starts_with(&beneath));
        self.open.lock().unwrap().0.iter().flatten().any(|one| is_it(&one.place) && one.is_open())
    }

    /// The rows of those of them that go on.
    fn rows_of(&self, person: &str, app_id: &str) -> Vec<i64> {
        self.of(person, app_id).iter().filter(|one| !one.is_over()).filter_map(|one| one.row.get().copied()).collect()
    }

    /// Keep `opened` until its [`Kept`] is dropped, or `None` once the daemon ends.
    fn keep(self: &Arc<Self>, opened: &Arc<Opened>) -> Option<Kept> {
        self.open.lock().unwrap().0.as_mut()?.push(Arc::clone(opened));
        Some(Kept { opens: Arc::clone(self), opened: Arc::clone(opened) })
    }

    /// Begin the task of `opened`, unless it was ended before.
    fn begin(&self, opened: &Opened) -> bool {
        let _open = self.open.lock().unwrap();
        opened.begun.store(!opened.is_stopped(), Ordering::Relaxed);
        !opened.is_stopped()
    }

    /// `opened` is over, and nobody waits for it from here on.
    fn let_go(&self, opened: &Arc<Opened>) {
        if let Some(open) = &mut self.open.lock().unwrap().0 {
            open.retain(|one| !Arc::ptr_eq(one, opened));
        }
        opened.left.send_replace(true);
    }

    /// Say that the person is done with the file at `path` in `drive`. Whether `app_id` has it open.
    fn done(&self, person: &str, app_id: &str, drive: &str, path: &str) -> bool {
        let is_it = |one: &&Arc<Opened>| one.place.is(drive, path);
        let theirs = self.of(person, app_id);
        let Some(opened) = theirs.iter().find(is_it).filter(|one| one.stands().is_started()) else {
            return false;
        };
        opened.end.send_if_modified(|end| end.is_none() && end.replace(End::Done).is_none());
        true
    }

    /// Have the copy of every open whose person and app `which` names looked at once more, while their
    /// keys are still there, and a save that has finished brought back. Each looks beside the others, and
    /// this returns when all have, or after [`Limits::last`] whatever any of them is still doing. It
    /// waits for no program and ends nothing.
    pub(crate) async fn look_once_more(&self, which: impl Fn(&str, &str) -> bool) {
        let looking: Vec<_> = {
            let open = self.open.lock().unwrap();
            let is_it = |one: &&Arc<Opened>| which(&one.place.person, &one.place.app_id) && one.stands().is_started();
            open.0.iter().flatten().filter(is_it).map(|one| (Arc::clone(one), one.ask_to_look())).collect()
        };
        let all = async {
            for (one, asked) in &looking {
                one.until_looked(*asked).await;
            }
        };
        let _ = tokio::time::timeout(self.limits.last, all).await;
    }

    /// End every open whose person and app `which` names, with nothing more brought back. The copy of
    /// each is removed when this returns, or a program holds it and its removal is tried again.
    pub(crate) async fn end(&self, which: impl Fn(&str, &str) -> bool) {
        self.end_as(End::Over, which).await;
    }

    /// [`Self::end`], with the last save of each brought back first. That save is the person's own and
    /// goes where the ones before it went, whatever the app may do from here on.
    pub(crate) async fn take_back(&self, which: impl Fn(&str, &str) -> bool) {
        self.end_as(End::TakenBack, which).await;
    }

    async fn end_as(&self, end: End, which: impl Fn(&str, &str) -> bool) {
        let ending: Vec<_> = {
            let open = self.open.lock().unwrap();
            open.0.iter().flatten().filter(|one| which(&one.place.person, &one.place.app_id)).cloned().collect()
        };
        self.end_each(end, ending).await;
    }

    async fn end_each(&self, end: End, ending: Vec<Arc<Opened>>) {
        for one in &ending {
            // With the lock [`Self::begin`] takes, so that each has begun, or never does.
            let _open = self.open.lock().unwrap();
            one.end.send_if_modified(|now| *now != Some(End::Over) && now.replace(end) != Some(end));
        }
        for one in ending.iter().filter(|one| one.begun.load(Ordering::Relaxed)) {
            let _ = one.left.subscribe().wait_for(|left| *left).await;
        }
    }

    /// [`Self::end`] all of them, and take no more.
    pub(crate) async fn end_all(&self) {
        let ending = self.open.lock().unwrap().0.take();
        self.end_each(End::Over, ending.unwrap_or_default()).await;
        if let Some(run) = self.run.lock().unwrap().take() {
            run.end();
        }
    }

    /// A folder for the copy of `opened`, to be named `name` there, or `None` where it is not to be
    /// opened any more: nothing is made for one that was stopped, nor once the daemon ends.
    fn folder(&self, opened: &Opened, name: &str) -> io::Result<Option<Folder>> {
        let is_over = |open: &Which| open.0.is_none() || opened.is_stopped();
        // Before `open`, and never after it. [`Self::end_all`] takes the run once `open` says that the
        // daemon ends, so one begun here is seen by it.
        let mut run = self.run.lock().unwrap();
        if is_over(&self.open.lock().unwrap()) {
            return Ok(None);
        }
        let run = match &mut *run {
            Some(run) => run,
            // Another daemon may hold this up, so `open` is free meanwhile: a lock asks for it.
            none => none.insert(Run::begin(self.base.as_ref().ok_or(io::ErrorKind::NotFound)?)?),
        };
        // Held until the folder is there, as [`Self::begin`] holds it: an end is before this or after.
        let open = self.open.lock().unwrap();
        if is_over(&open) {
            return Ok(None);
        }
        run.folder(name).map(Some)
    }
}

/// An open, kept in [`Opens`] until it is over or this is dropped.
struct Kept {
    opens: Arc<Opens>,
    opened: Arc<Opened>,
}

impl Drop for Kept {
    fn drop(&mut self) {
        let mut stands = self.opened.stands.lock().unwrap();
        if stands.is_open() {
            stands.state = RunnerOutsideState::Closed;
        }
        drop(stands);
        self.opens.let_go(&self.opened);
    }
}

/// The files a start of an app asked to open outside, in the order it asked.
#[derive(Default)]
pub(crate) struct Outside(Vec<Arc<Opened>>);

impl Outside {
    /// Note `file` in place of what an earlier ask for it came to, and in place of the first that is
    /// over where [`OUTSIDE_TOLD_MAX`] are noted.
    fn note(&mut self, file: Arc<Opened>) {
        self.0.retain(|earlier| !earlier.place.is(&file.place.drive, &file.place.path));
        if self.0.len() >= OUTSIDE_TOLD_MAX {
            if let Some(over) = self.0.iter().position(|earlier| !earlier.is_open()) {
                self.0.remove(over);
            }
        }
        self.0.push(file);
    }
}

/// What says that opens of an app's were cut short.
pub(crate) struct CutShort {
    /// Not held open: the person's keys may close before the app asks.
    db: Weak<SqlitePool>,
    rows: Vec<i64>,
}

impl Started {
    /// Hold what `db` records of files the app had open that a lock, a quit or a stop of the daemon ended.
    pub(crate) async fn recall_outside(&self, db: &Arc<SqlitePool>) {
        let Some(person) = self.person() else { return };
        let _rows = self.opens.rows.lock().await;
        match outside_db::recorded(db, self.app_id()).await {
            Ok(mut rows) => {
                let going_on = self.opens.rows_of(person, self.app_id());
                rows.retain(|row| !going_on.contains(row));
                *self.cut_short.lock().unwrap() = (!rows.is_empty()).then(|| CutShort { db: Arc::downgrade(db), rows });
            }
            Err(e) => tracing::warn!(app_id = %self.app_id(), error = %e, "whether an open outside was cut short did not read"),
        }
    }

    /// Whether a file the app had open was closed by a lock, a quit or a stop of the daemon before this
    /// start. Answered `true` once, and what is recorded of it is removed.
    pub(crate) async fn outside_cut_short(&self) -> bool {
        let Some(cut_short) = self.cut_short.lock().unwrap().take() else { return false };
        // Where their keys have closed, this start has ended with them, and the next is told.
        let Some(db) = cut_short.db.upgrade() else { return false };
        if let Err(e) = outside_db::forget(&db, &cut_short.rows).await {
            tracing::warn!(app_id = %self.app_id(), error = %e, "the record of an open outside cut short was not removed");
        }
        true
    }

    /// The files it asked to open outside, as each stands, and before them those an earlier start of the
    /// app asked for that are open still.
    ///
    /// `reach` is this start's, which says what it names each file's drive by.
    pub(crate) fn outside_status(&self, reach: &PersonalReach) -> Vec<RunnerOutsideFile> {
        let told = |one: Arc<Opened>| RunnerOutsideFile { drive: reach.number_of(&one.place.drive), ..one.stands() };
        self.asked_outside().into_iter().map(told).collect()
    }

    fn asked_outside(&self) -> Vec<Arc<Opened>> {
        let own = self.outside.lock().unwrap();
        let earlier = self.person().map(|person| self.opens.of(person, self.app_id())).unwrap_or_default();
        let earlier = earlier.iter().filter(|one| !own.0.iter().any(|noted| Arc::ptr_eq(noted, one)));
        earlier.chain(&own.0).cloned().collect()
    }

    /// Say that the person is done with the file at `path` in `drive`, an id, as the store resolves it.
    /// Whether the app has it open outside. It is closed after this answers, and the app is told.
    pub(crate) fn done_outside(&self, drive: &str, path: &str) -> bool {
        self.person().is_some_and(|person| self.opens.done(person, self.app_id(), drive, path))
    }

    /// Whether the person has the file at `path` in `drive`, an id, or one beneath it, open outside
    /// through any app.
    pub(crate) fn holds_outside(&self, drive: &str, path: &str) -> bool {
        self.person().is_some_and(|person| self.opens.holds(person, drive, path))
    }
}

/// An ask that was taken: a file to open, or a refusal to tell the app of.
pub struct Ask {
    started: Arc<Started>,
    open: Option<Opening>,
}

/// Take an app's ask, or refuse it. Nothing refused writes anything on the computer.
///
/// `may_ask` is whether the input this process sent was one the app may ask in. The sandbox host
/// refuses the same to the app first; what the runner sent is measured here whatever it says of
/// itself. `None` is an ask for a file that is open already, which stays as it is, and one whose
/// path is too long to note or whose drive the app was not told of.
pub(crate) fn accept(
    host: &dyn AppHost,
    started: &Arc<Started>,
    reach: Option<&PersonalReach>,
    db: Option<&Arc<SqlitePool>>,
    surface: SurfaceHandle,
    may_ask: bool,
    ask: RunnerOutsideAsk,
) -> io::Result<Option<Ask>> {
    let Some(reach) = reach else {
        return Err(io::Error::other(
            "an instance launched for nobody asked to open a file outside; its runner holds no file port, so \
             it emitted an ask it could not have been asked for",
        ));
    };
    let Some(drive) = reach.drive(ask.drive) else {
        tracing::warn!(app_id = %started.app_id(), "a file was asked for outside in a drive the app was not told of; refused");
        return Ok(None);
    };
    if ask.path.len() > reach.longest_path(&drive) {
        tracing::warn!(app_id = %started.app_id(), "a file was asked for outside by a path over the limit; refused");
        return Ok(None);
    }
    let path = in_the_tree(&ask.path);
    let asked = started.asked_outside();
    if asked.iter().any(|file| file.place.is(&drive, &path) && file.is_open()) {
        tracing::warn!(app_id = %started.app_id(), "a file open outside was asked for again; refused");
        return Ok(None);
    }
    let name = written_name(&path);
    let refused = if !may_ask {
        Some("An app may ask to open a file in another program only when you click or press a key in its window.")
    } else if !reach.allows(&CapabilityKind::Write, &drive, &path) {
        Some("This app may not change this file, so Kotton does not open it in another program. Export it instead.")
    } else if name.is_none() {
        Some("Kotton does not open this kind of file in another program. Export it instead.")
    } else if asked.iter().filter(|file| file.is_open()).count() >= OUTSIDE_OPEN_MAX {
        Some("Eight files are open outside Kotton. Close one first.")
    } else if host.personal_tree(reach.person(), &drive).is_none() || db.is_none() {
        Some("Your files are not open on this device.")
    } else {
        None
    };
    let place = Place { person: reach.person().to_owned(), app_id: started.app_id().to_owned(), drive, path };
    let (opened, open) = match (refused, name, db) {
        (None, Some(name), Some(db)) => {
            let opened = Opened::new(place, RunnerOutsideState::Asking, None);
            // Kept before this asks whether they are over: what ends them says so first, and then ends
            // what is kept.
            let kept = started.opens.keep(&opened);
            let kept = kept.filter(|_| !started.is_over() && host.keys_loaded(reach.person()));
            if kept.is_none() {
                opened.becomes(RunnerOutsideState::NotOpened, Some(STOPPED));
            }
            (opened, kept.map(|kept| Opening { kept, surface, name, db: Arc::downgrade(db) }))
        }
        (refused, ..) => {
            let trouble = refused.unwrap_or(NOT_READ);
            tracing::warn!(app_id = %started.app_id(), "a file was not opened outside: {trouble}");
            (Opened::new(place, RunnerOutsideState::NotOpened, Some(trouble)), None)
        }
    };
    started.outside.lock().unwrap().note(opened);
    Ok(Some(Ask { started: Arc::clone(started), open }))
}

/// The name the copy of the file at `path` is written under, or `None` where Kotton opens no file so
/// named. The computer picks the program by the end of this name, so it is this one that is held to the
/// kinds, and not the one in the tree, and its end is one of them letter for letter. It is made as for
/// Windows on every computer: no dot or space at its end, `_` for a character that a name there may
/// not hold, and one before a name kept for a device.
fn written_name(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?.trim_end_matches(['.', ' ']);
    let name = usable(name, true).filter(|name| is_opened_outside(name))?;
    let (stem, kind) = name.rsplit_once('.')?;
    Some(format!("{stem}.{}", kind.to_ascii_lowercase()))
}

/// A file to open, whose ask was taken.
struct Opening {
    kept: Kept,
    /// The window the input was on, which the card is over.
    surface: SurfaceHandle,
    name: String,
    /// The person's own database, not held open: this may go on after their keys close, where a program
    /// holds the copy.
    db: Weak<SqlitePool>,
}

/// What this open last knew of the file, and of the copy.
struct Known {
    /// Where in the tree saves go: the file, or the one beside it that the last save made.
    at: String,
    /// The id of the content there. It goes nowhere but back to the store. `None` where it is not known
    /// to be this open's, and then no save goes over it.
    content: Option<String>,
    /// Whether that is the file as it was opened or a save of this open over it, and not one put where
    /// nothing was.
    first: bool,
    /// Of the bytes both had.
    hash: blake3::Hash,
    /// The copy, as it was when it was last read.
    read: Option<Stamp>,
    /// Whether the copy has a save that did not come back, which the app has been told of.
    unsaved: bool,
}

/// Why a save was not brought back.
enum NotBack {
    /// The copy is being written, or the open is over.
    NotNow,
    For(&'static str),
}

/// [`Source::next`] of `source` to its end, a piece at a time, each into `sink` where there is one, and
/// the hash of it all.
async fn read_through(opened: &Opened, mut source: Source, mut sink: Option<&mut dyn FileSink>) -> Result<(Source, blake3::Hash), NotBack> {
    let mut hasher = blake3::Hasher::new();
    loop {
        if opened.is_over() {
            return Err(NotBack::NotNow);
        }
        let read = reading(move || {
            let piece = source.next(MAX_FILE_READ)?;
            hasher.update(&piece);
            Ok((source, hasher, piece))
        });
        let (back, hashed, piece) = read.await.map_err(|_| NotBack::NotNow)?;
        (source, hasher) = (back, hashed);
        if piece.is_empty() || source.read > source.size {
            break;
        }
        if let Some(sink) = &mut sink {
            sink.push(&piece).await.map_err(|_| NotBack::For(NOT_BROUGHT_BACK))?;
        }
    }
    if source.is_as_it_was() { Ok((source, hasher.finalize())) } else { Err(NotBack::NotNow) }
}

impl Ask {
    /// Open the file and see it to its end, or tell the app that it was refused.
    ///
    /// The app is told at each change, beside the work and never before it: an app slow to answer
    /// holds up no save and no removal.
    pub(super) async fn run(self, host: &dyn AppHost, live: &LiveInstances, occupant: Option<&dyn OccupantHost>) {
        let Self { started, open } = self;
        let (changed, mut changes) = watch::channel(());
        changed.send_replace(());
        let working = async move {
            if let Some(open) = open {
                open.work(host, &changed).await;
            }
        };
        let telling = async {
            while changes.changed().await.is_ok() {
                tell_or_say(host, live, &started, OUTSIDE_CHANGED_FRAME, occupant).await;
            }
        };
        tokio::join!(working, telling);
    }
}

impl Opening {
    fn opened(&self) -> &Opened {
        &self.kept.opened
    }

    fn opens(&self) -> &Opens {
        &self.kept.opens
    }

    fn becomes(&self, changed: &watch::Sender<()>, state: RunnerOutsideState, trouble: Option<&str>) {
        self.opened().becomes(state, trouble);
        changed.send_replace(());
    }

    async fn work(self, host: &dyn AppHost, changed: &watch::Sender<()>) {
        use RunnerOutsideState::{Closed, NotOpened, Open};
        if !self.opens().begin(self.opened()) {
            return self.becomes(changed, NotOpened, Some(STOPPED));
        }
        if let Err(why) = self.may_be_opened(host).await {
            return self.becomes(changed, NotOpened, Some(why));
        }
        let answer = tokio::select! {
            biased;
            () = self.opened().until_stopped() => None,
            answer = host.surface_ask_outside(self.surface, &self.opened().place.path) => Some(answer),
        };
        let card = match answer {
            Some(Ok(card)) => card,
            Some(Err(OutsideAnswer::Declined)) => {
                return self.becomes(changed, NotOpened, Some("You chose not to open this file in another program."));
            }
            Some(Err(_)) => {
                return self.becomes(changed, NotOpened, Some("Kotton could not ask you about this file, so it was not opened."));
            }
            None => return self.becomes(changed, NotOpened, Some(STOPPED)),
        };
        // Asked again: the file is as it is now, however long the card was up.
        let content = match self.may_be_opened(host).await {
            Ok(content) => content,
            Err(why) => return self.becomes(changed, NotOpened, Some(why)),
        };
        let folder = match self.opens().folder(self.opened(), &self.name) {
            Ok(Some(folder)) => folder,
            Ok(None) => return self.becomes(changed, NotOpened, Some(STOPPED)),
            Err(e) => {
                tracing::warn!(app_id = %self.opened().place.app_id, kind = ?e.kind(), "no folder was made for a file to open outside");
                return self.becomes(changed, NotOpened, Some(NOT_WRITTEN));
            }
        };
        let (known, copy) = match (self.write(host, &folder, content).await, folder.copy().to_str()) {
            (Ok(known), Some(copy)) => (known, copy.to_owned()),
            (written, _) => return self.close(changed, folder, NotOpened, Some(written.err().unwrap_or(NOT_WRITTEN))).await,
        };
        if !self.is_recorded().await {
            return self.close(changed, folder, NotOpened, Some(NOT_RECORDED)).await;
        }
        let started = tokio::select! {
            biased;
            () = self.opened().until_stopped() => Err(STOPPED),
            // One not answered in time is not started. A program that comes up after finds no file.
            started = tokio::time::timeout(self.opens().limits.start, host.surface_start_outside(card, copy)) => {
                started.ok().flatten().ok_or(NOT_STARTED)
            }
        };
        let why_not = match started {
            Ok(true) => {
                self.becomes(changed, Open, None);
                let trouble = self.watch(host, &folder, known, changed).await;
                self.is_recorded_no_more().await;
                return self.close(changed, folder, Closed, trouble).await;
            }
            Ok(false) => "This computer has no program that opens this file.",
            Err(why) => why,
        };
        self.is_recorded_no_more().await;
        self.close(changed, folder, NotOpened, Some(why_not)).await;
    }

    /// Record that the app has a file open. Whether that is written.
    async fn is_recorded(&self) -> bool {
        let app_id = &self.opened().place.app_id;
        let _rows = self.opens().rows.lock().await;
        // Their keys have closed.
        let Some(db) = self.db.upgrade() else { return false };
        match outside_db::begin(&db, app_id).await {
            Ok(row) => self.opened().row.set(row).is_ok(),
            Err(e) => {
                tracing::warn!(%app_id, error = %e, "a file was not opened outside: that it is open was not recorded");
                false
            }
        }
    }

    /// Remove that record, unless the open was cut short: then it is what the app's next start is told by.
    async fn is_recorded_no_more(&self) {
        let _rows = self.opens().rows.lock().await;
        let Some(row) = self.opened().row.get().filter(|_| !self.opened().is_over()) else { return };
        let Some(db) = self.db.upgrade() else { return };
        if let Err(e) = outside_db::forget(&db, &[*row]).await {
            tracing::warn!(app_id = %self.opened().place.app_id, error = %e, "a file that is closed is still recorded as open outside");
        }
    }

    /// Remove the copy, and only then say how the open ended. One that is held is said to be there
    /// still, whoever waits for this open waits no more, and the removal is tried until it is done.
    async fn close(self, changed: &watch::Sender<()>, mut folder: Folder, state: RunnerOutsideState, trouble: Option<&str>) {
        while let Err(held) = folder.remove().await {
            folder = held;
            if self.opened().stands().state != RunnerOutsideState::NotRemoved {
                tracing::warn!(app_id = %self.opened().place.app_id, "a copy open outside is held and was not removed; it is tried again");
                self.becomes(changed, RunnerOutsideState::NotRemoved, Some(NOT_REMOVED));
                self.opens().let_go(&self.kept.opened);
            }
            tokio::time::sleep(self.opens().limits.again).await;
        }
        self.becomes(changed, state, trouble);
    }

    /// The id of the file's content, where it is one that may be opened: one file, on this device's own
    /// store, of a size that may come back, in a store that takes it back a piece at a time.
    async fn may_be_opened(&self, host: &dyn AppHost) -> Result<String, &'static str> {
        let place = &self.opened().place;
        let tree = host.personal_tree(&place.person, &place.drive).ok_or(NOT_READ)?;
        if tree.kind(&place.path).await != Ok(Some(RunnerPathKind::File)) {
            return Err(NOT_READ);
        }
        let content = tree.content_id(&place.path).await.map_err(|_| NOT_ON_THIS_DEVICE)?.ok_or(NOT_READ)?;
        if tree.stamp(&place.path).await.map_err(|_| NOT_READ)?.is_some_and(|(size, _)| size > self.opens().limits.most) {
            return Err(TOO_LARGE);
        }
        match tree.begin_write(&place.path).await {
            Ok(Some(_)) => Ok(content),
            Ok(None) | Err(_) => Err(NOT_ON_THIS_DEVICE),
        }
    }

    /// Write the copy whole, of the one content `content` names.
    async fn write(&self, host: &dyn AppHost, folder: &Folder, content: String) -> Result<Known, &'static str> {
        let place = &self.opened().place;
        if self.opened().is_stopped() {
            return Err(STOPPED);
        }
        let mut copy = folder.create().map_err(|_| NOT_WRITTEN)?;
        let mut hasher = blake3::Hasher::new();
        let mut offset = 0;
        loop {
            if self.opened().is_stopped() {
                return Err(STOPPED);
            }
            let tree = host.personal_tree(&place.person, &place.drive).ok_or(NOT_READ)?;
            let piece = tree.read(&place.path, offset, MAX_FILE_READ as u32).await.map_err(|_| NOT_READ)?;
            let last = piece.len() < MAX_FILE_READ;
            offset += piece.len() as u64;
            if offset > self.opens().limits.most {
                return Err(TOO_LARGE);
            }
            let written = tokio::task::spawn_blocking(move || {
                hasher.update(&piece);
                copy.write_all(&piece).map(|()| (copy, hasher))
            });
            (copy, hasher) = written.await.map_err(|_| NOT_WRITTEN)?.map_err(|_| NOT_WRITTEN)?;
            if last {
                // Read in more than one piece, it is one content only if it was not written meanwhile.
                return match tree.content_id(&place.path).await {
                    Ok(Some(now)) if now == content => {
                        drop(copy);
                        Ok(Known { at: place.path.clone(), content: Some(content), first: true, hash: hasher.finalize(), read: folder.stamp().await, unsaved: false })
                    }
                    _ => Err(NOT_READ),
                };
            }
        }
    }

    /// Bring each save back until the open ends, and answer what the app is to be told of where they
    /// went, or of one that did not come back.
    ///
    /// Where the person is done and the last save cannot come back, the app is told why and the file stays
    /// open, so that the edit is not removed before anybody has heard of it. Where the app has been told
    /// of that already, it is closed.
    async fn watch(&self, host: &dyn AppHost, folder: &Folder, mut known: Known, changed: &watch::Sender<()>) -> Option<&'static str> {
        let limits = self.opens().limits;
        let mut seen: Option<(Stamp, Instant)> = None;
        let mut gone: Option<Instant> = None;
        let mut trouble = None;
        let mut looked = 0;
        loop {
            let (ends, asked) = tokio::select! {
                biased;
                end = self.opened().until_it_ends() => (Some(end), None),
                asked = self.opened().until_asked_to_look(looked) => (None, Some(asked)),
                () = tokio::time::sleep(limits.look) => (None, None),
            };
            if ends == Some(End::Over) {
                return trouble;
            }
            let mut taken = None;
            if ends.is_none() && asked.is_none() {
                let there = folder.stamp().await;
                gone = there.is_none().then(|| gone.unwrap_or_else(Instant::now));
                let now = there.filter(|now| Some(*now) != known.read);
                seen = now.map(|now| seen.filter(|(was, _)| *was == now).unwrap_or_else(|| (now, Instant::now())));
                // Told from the look that sees the copy changed until what it has is in the file. A
                // program may take the copy away for a moment and put a new one at its name.
                if gone.is_none_or(|gone| gone.elapsed() >= limits.settled) && self.opened().has_a_save_coming_in(seen.is_some()) {
                    changed.send_replace(());
                }
                let Some((now, since)) = seen else { continue };
                let Some(why) = limits.takes(since.elapsed(), folder.has_no_writer()).await else { continue };
                taken = Some((why, now));
                seen = None;
            }
            let (was_told, before) = (known.unsaved, self.opened().stands());
            let brought = match (ends, asked) {
                (Some(_), _) => self.bring_the_last_back(host, folder, &mut known).await,
                (None, None) => {
                    // A program may begin to write just after it was asked whether one does.
                    let only = taken.and_then(|(why, now)| (why == Taken::NoWriter).then_some(now));
                    let brought = self.bring_back(host, folder, &mut known, only).await;
                    if let Some((why, _)) = taken.filter(|_| self.opened().stands().saves > before.saves) {
                        tracing::debug!(?why, "a copy that changed outside was taken as a save");
                    }
                    brought
                }
                (None, Some(asked)) => {
                    let brought = self.look_once_more(host, folder, &mut known).await;
                    looked = asked;
                    self.opened().looked.send_replace(looked);
                    let Some(brought) = brought else { continue };
                    seen = None;
                    brought
                }
            };
            let not_back = match brought {
                Ok(()) => None,
                Err(NotBack::NotNow) if ends.is_none() => continue,
                Err(NotBack::NotNow) => Some(NOT_BROUGHT_BACK),
                Err(NotBack::For(why)) => Some(why),
            };
            if self.opened().is_over() {
                return trouble;
            }
            known.unsaved = not_back.is_some();
            trouble = not_back.or((known.at != self.opened().place.path).then_some(KEPT_BESIDE));
            if let (Some(End::TakenBack), Some(why)) = (ends, not_back) {
                tracing::warn!(app_id = %self.opened().place.app_id, "the last save of a file open outside was not brought back, and its copy is removed: {why}");
            }
            if ends == Some(End::TakenBack) || ends == Some(End::Done) && (not_back.is_none() || was_told) {
                return trouble;
            }
            self.opened().becomes(RunnerOutsideState::Open, trouble);
            if self.opened().stands() != before {
                changed.send_replace(());
            }
            if ends.is_some() {
                self.opened().end.send_if_modified(|end| *end == Some(End::Done) && end.take().is_some());
            }
        }
    }

    /// Bring back a save that has finished, before the person's keys close: one look more, half a second
    /// after the first, and [`Self::bring_back`] once where the copy is the same at both. `None`, with no
    /// wait, where the copy is as it was when it was last read. A copy that is not the same is being
    /// written, and is not brought back.
    async fn look_once_more(&self, host: &dyn AppHost, folder: &Folder, known: &mut Known) -> Option<Result<(), NotBack>> {
        let now = folder.stamp().await;
        if now == known.read {
            return None;
        }
        tokio::time::sleep(self.opens().limits.relook).await;
        let brought = if now.is_some() && folder.stamp().await == now {
            self.bring_back(host, folder, known, None).await
        } else {
            Err(NotBack::NotNow)
        };
        let app_id = &self.opened().place.app_id;
        match &brought {
            Ok(()) => {}
            Err(NotBack::NotNow) => tracing::warn!(%app_id, "a save under way at a lock or a quit was not brought back"),
            Err(NotBack::For(why)) => tracing::warn!(%app_id, "the last save before a lock or a quit was not brought back: {why}"),
        }
        Some(brought)
    }

    /// [`Self::bring_back`] once no save is under way, and again where one began meanwhile.
    async fn bring_the_last_back(&self, host: &dyn AppHost, folder: &Folder, known: &mut Known) -> Result<(), NotBack> {
        for _ in 1..LAST_TRIES {
            self.wait_for_a_save_under_way(folder).await;
            match self.bring_back(host, folder, known, None).await {
                Err(NotBack::NotNow) if !self.opened().is_over() => {}
                brought => return brought,
            }
        }
        self.wait_for_a_save_under_way(folder).await;
        self.bring_back(host, folder, known, None).await
    }

    /// Wait until the copy is there and is the same from one look to the next, for as long as a save
    /// settles in and no longer.
    async fn wait_for_a_save_under_way(&self, folder: &Folder) {
        let limits = self.opens().limits;
        let began = Instant::now();
        let mut was = folder.stamp().await;
        while began.elapsed() < limits.settled && !self.opened().is_over() {
            tokio::time::sleep(limits.relook).await;
            let now = folder.stamp().await;
            if now.is_some() && now == was {
                return;
            }
            was = now;
        }
    }

    /// Write what the copy has now over the content this open last knew, and over no other: where other
    /// content is there it is put beside the file, and where the file is gone, in its place. Nothing is
    /// written where the copy has the bytes it had, or is not there, or is not the one `only` says once it
    /// has been read.
    async fn bring_back(&self, host: &dyn AppHost, folder: &Folder, known: &mut Known, only: Option<Stamp>) -> Result<(), NotBack> {
        let Some(stamp) = folder.stamp().await else { return Ok(()) };
        let copy = folder.copy();
        let source = reading(move || Source::open(&copy)).await.map_err(|_| NotBack::NotNow)?;
        if source.size > self.opens().limits.most {
            known.read = Some(stamp);
            return Err(NotBack::For(TOO_LARGE_TO_BRING_BACK));
        }
        let (source, hash) = read_through(self.opened(), source, None).await?;
        if only.is_some() && folder.stamp().await != only {
            return Err(NotBack::NotNow);
        }
        let brought = if hash == known.hash { Ok(()) } else { self.put(host, source, hash, known).await };
        // Whatever comes of it, these bytes are tried again only when the copy changes or the person is
        // done. Written meanwhile, it is read again once it has settled.
        if !matches!(brought, Err(NotBack::NotNow)) {
            known.read = Some(stamp);
        }
        brought
    }

    /// Put the save `source` reads, whose hash is `hash`, over the content last known, where the file was
    /// or beside it.
    async fn put(&self, host: &dyn AppHost, mut source: Source, hash: blake3::Hash, known: &mut Known) -> Result<(), NotBack> {
        let place = &self.opened().place;
        let failed = |_| NotBack::For(NOT_BROUGHT_BACK);
        let tree = &*host.personal_tree(&place.person, &place.drive).ok_or(NotBack::For(NOT_BROUGHT_BACK))?;
        // Asked first, so that a save that will be refused is not written into the store to find it out.
        let there = match tree.content_id(&known.at).await {
            // Nothing asks again after this, so a file that cannot be asked of is not written over.
            Err(_) if self.opened().is_taken_back() => None,
            there => there.map_err(failed)?,
        };
        if let Some(expect) = there.filter(|there| known.content.as_ref() == Some(there)) {
            let (back, mut sink) = self.write_at(tree, &known.at, source, hash).await?;
            source = back;
            // What the file was when it was opened is kept, and no version this open made.
            let keep = known.first && !self.opened().stands().kept_before;
            let written = match sink.commit_over(&expect, keep).await {
                Err(_) if self.opened().is_taken_back() => None,
                written => written.map_err(failed)?,
            };
            if let Some(content) = written {
                let mut stands = self.opened().stands.lock().unwrap();
                stands.saves += 1;
                stands.kept_before |= keep && content != expect;
                (known.content, known.hash) = (Some(content), hash);
                return Ok(());
            }
        }
        let (folder, name) = place.path.rsplit_once('/').ok_or(NotBack::For(NOT_BROUGHT_BACK))?;
        // Where the saves went before, if that file is gone, and then beside the file.
        let beside = (2..=NUMBERS).map(|number| format!("{folder}/{}", numbered(name, number)));
        for at in std::iter::once(known.at.clone()).chain(beside) {
            if tree.kind(&at).await.map_err(failed)?.is_some() {
                continue;
            }
            let (back, mut sink) = self.write_at(tree, &at, source, hash).await?;
            source = back;
            // Another may have taken the name since.
            if sink.commit().await.map_err(failed)? {
                (known.content, known.hash) = (self.id_of(tree, &at, hash).await, hash);
                let mut stands = self.opened().stands.lock().unwrap();
                stands.saves += 1;
                stands.beside = (at != place.path).then(|| at[folder.len() + 1..].to_owned());
                (known.at, known.first) = (at, false);
                return Ok(());
            }
        }
        Err(NotBack::For(NOT_BROUGHT_BACK))
    }

    /// Write what `source` reads, whose hash is `hash`, for `path`, to be put there by the sink's commit.
    async fn write_at(
        &self,
        tree: &dyn PersonalTree,
        path: &str,
        mut source: Source,
        hash: blake3::Hash,
    ) -> Result<(Source, Box<dyn FileSink>), NotBack> {
        let sink = tree.begin_write(path).await.map_err(|_| NotBack::For(NOT_BROUGHT_BACK))?;
        let mut sink = sink.ok_or(NotBack::For(NOT_BROUGHT_BACK))?;
        source.again().map_err(|_| NotBack::NotNow)?;
        let (source, again) = read_through(self.opened(), source, Some(&mut *sink)).await?;
        if again == hash && !self.opened().is_over() { Ok((source, sink)) } else { Err(NotBack::NotNow) }
    }

    /// The id of the content at `path`, where it is the bytes whose hash is `hash`: a file put there may
    /// have been written over before its id is asked for.
    async fn id_of(&self, tree: &dyn PersonalTree, path: &str, hash: blake3::Hash) -> Option<String> {
        let id = tree.content_id(path).await.ok()??;
        let (mut hasher, mut offset) = (blake3::Hasher::new(), 0);
        while !self.opened().is_over() {
            let piece = tree.read(path, offset, MAX_FILE_READ as u32).await.ok()?;
            hasher.update(&piece);
            offset += piece.len() as u64;
            if piece.len() < MAX_FILE_READ {
                let is_it = hasher.finalize() == hash && tree.content_id(path).await.ok()?.as_ref() == Some(&id);
                return is_it.then_some(id);
            }
        }
        None
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{content_id, holding, Card, Desk, Logged, Open, APP, OWN};
    use super::folder::{HELD, OUTSIDE};
    use super::*;
    use crate::daemon::apps::{service_files_call, FilesAt};
    use crate::daemon::started::OpenApps;
    use kotton_schemas::{CapabilityGrant, GrantDrive, FIRST_DRIVE_ID};
    use kotton_wire::runner::{RunnerFileVerb, RunnerHostReply, RunnerTransferAsk, OPEN_ELSEWHERE};
    use tokio::task::JoinHandle;

    const LETTER: &str = "/notes/letter.pdf";

    fn that_writes(path: &str) -> PersonalReach {
        PersonalReach::granting("ana", vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), path)])
    }

    fn asks(desk: &Desk, open: &Open, reach: &PersonalReach, may_ask: bool, path: &str) -> bool {
        accept(desk, &open.started, Some(reach), Some(&open.db), open.window, may_ask, RunnerOutsideAsk { drive: 0, path: path.into() }).unwrap().is_some()
    }

    /// The file at `path` in `drive`, open outside through another app of its person's until what is
    /// answered is dropped.
    pub(in super::super) fn opened_outside(started: &Started, drive: &str, path: &str) -> impl Send + use<> {
        let place = Place { person: "ana".into(), app_id: "sh.kotton.another".into(), drive: drive.into(), path: path.into() };
        started.opens.keep(&Opened::new(place, RunnerOutsideState::Open, None)).unwrap()
    }

    /// **A file open in another program is not renamed**, whichever app it was opened through, and nor
    /// is a folder that holds it. What is beside it is, and so is it once it is closed.
    #[tokio::test]
    async fn a_file_open_outside_is_not_renamed() {
        let asked = Writing::where_they_say(None).await;
        let started = &asked.open.started;
        asked.desk.files.write_new("/notes/day/c.pdf", b"c").await.unwrap();
        let rename = async |path: &str, name: &str| {
            let verb = RunnerFileVerb::Rename { path: path.into(), name: name.into() };
            service_files_call(verb, 0, Some(&that_writes("/notes")), &FilesAt { host: &*asked.desk, started }).await.unwrap()
        };
        let refused = RunnerHostReply::FileFailed { message: OPEN_ELSEWHERE.into() };
        let kept = opened_outside(started, FIRST_DRIVE_ID, "/notes/day/c.pdf");
        for (path, name) in [("/notes/day/c.pdf", "d.pdf"), ("/notes/day", "night")] {
            assert_eq!(rename(path, name).await, refused, "{path}");
        }
        assert!(asked.desk.files.paths().iter().any(|path| path == "/notes/day/c.pdf"));
        assert_eq!(rename("/notes/other.pdf", "beside.pdf").await, RunnerHostReply::FileDone);
        drop(kept);
        assert_eq!(rename("/notes/day", "night").await, RunnerHostReply::FileDone);
        assert!(asked.desk.files.paths().iter().any(|path| path == "/notes/night/c.pdf"));
    }

    fn standing(path: &str, state: RunnerOutsideState) -> Arc<Opened> {
        Opened::new(Place { person: "ana".into(), app_id: APP.into(), drive: FIRST_DRIVE_ID.into(), path: path.into() }, state, None)
    }

    /// Ana's files, with one letter in them, and an app of hers that may write where it is. `answer` is
    /// what comes of each card.
    struct Writing {
        desk: Arc<Desk>,
        base: tempfile::TempDir,
        opens: Arc<Opens>,
        open: Open,
        /// Whether the clock stands still but for the waits ([`Self::by_the_real_limits`]).
        paused: bool,
    }

    impl Writing {
        async fn where_they_say(answer: Option<OutsideAnswer>) -> Self {
            let mut tree = holding(&[(LETTER, b"dear"), ("/notes/other.pdf", b"other")]);
            tree.streams = true;
            let desk = Arc::new(Desk { files: Arc::new(tree), opens: answer, ..Default::default() });
            let base = tempfile::tempdir().unwrap();
            let quick = Limits {
                look: Duration::from_millis(10),
                whole: Duration::from_millis(20),
                settled: Duration::from_millis(60),
                relook: Duration::from_millis(10),
                again: Duration::from_millis(20),
                last: Duration::from_millis(200),
                start: Duration::from_secs(10),
                most: 40 * 1024 * 1024,
            };
            let live = Arc::new(LiveInstances::with(Opens { limits: quick, ..Opens::under(base.path()) }));
            let open = Open::among(live, &desk).await;
            let opens = Arc::clone(&open.started.opens);
            Self { desk, base, opens, open, paused: false }
        }

        /// The same, with Kotton's own limits, and with the clock from here on moving only when nothing
        /// is left to do but wait.
        async fn by_the_real_limits(self) -> Self {
            let mut real = self.by(Limits::default()).await;
            real.paused = true;
            tokio::time::pause();
            real
        }

        async fn by(mut self, limits: Limits) -> Self {
            let live = Arc::new(LiveInstances::with(Opens { limits, ..Opens::under(self.base.path()) }));
            self.open = Open::among(live, &self.desk).await;
            self.opens = Arc::clone(&self.open.started.opens);
            self
        }

        /// Have `says` answer, from here on, whether no program has a copy open to write.
        fn no_writer(&self, says: impl FnMut() -> bool + Send + 'static) {
            let run = self.opens.run.lock().unwrap();
            *run.as_ref().expect("a file is open").no_writer.lock().unwrap() = Some(Box::new(says));
        }

        fn asks(&self, path: &str) -> JoinHandle<()> {
            self.asks_by(&self.open.started, path)
        }

        fn asks_by(&self, started: &Arc<Started>, path: &str) -> JoinHandle<()> {
            let ask = RunnerOutsideAsk { drive: 0, path: path.into() };
            let ask = accept(&*self.desk, started, Some(&that_writes("/notes")), Some(&self.open.db), self.open.window, true, ask).unwrap();
            let (ask, desk, live) = (ask.expect("it is taken"), Arc::clone(&self.desk), Arc::clone(&self.open.live));
            tokio::spawn(async move { ask.run(&*desk, &live, None).await })
        }

        /// The last file asked for, once it is as `is` says.
        async fn stands(&self, is: impl Fn(&RunnerOutsideFile) -> bool) -> RunnerOutsideFile {
            let within = tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    match self.told().pop() {
                        Some(file) if is(&file) => return file,
                        _ => tokio::time::sleep(Duration::from_millis(5)).await,
                    }
                }
            });
            within.await.unwrap_or_else(|_| panic!("it stands so: {:?}", self.told()))
        }

        fn told(&self) -> Vec<RunnerOutsideFile> {
            self.open.told_outside()
        }

        async fn opened(&self, path: &str) -> (JoinHandle<()>, Card) {
            // The database works on a thread of its own, which a clock that stands still does not wait for.
            if self.paused {
                tokio::time::resume();
            }
            let running = self.asks(path);
            self.stands(|file| file.path == path && file.state == RunnerOutsideState::Open).await;
            if self.paused {
                tokio::time::pause();
            }
            (running, self.card())
        }

        fn card(&self) -> Card {
            self.desk.cards.lock().unwrap().last().expect("a card was up").clone()
        }

        async fn saves(&self, count: u32) -> RunnerOutsideFile {
            self.stands(|file| file.saves == count).await
        }

        fn holds(&self, path: &str) -> Vec<u8> {
            self.desk.files.files.lock().unwrap()[path].clone()
        }

        fn kept(&self) -> Vec<(String, Vec<u8>)> {
            self.desk.files.kept.lock().unwrap().clone()
        }

        /// The copies on the computer, each by its folder.
        fn copies(&self) -> usize {
            let folders = |at: &Path| std::fs::read_dir(at).into_iter().flatten().flatten().filter(|e| e.path().is_dir()).map(|e| e.path()).collect::<Vec<_>>();
            folders(&self.base.path().join(OUTSIDE)).iter().map(|run| folders(run).len()).sum()
        }
    }

    /// Long enough for a save to have come back, were it going to.
    async fn a_while() {
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    /// **An ask is held to the input, to the grant, to the kind and to the person's files being open**,
    /// each by this process, and the app is told which it was. None that is refused writes anything on
    /// the computer or shows a card.
    #[tokio::test]
    async fn an_ask_is_held_to_the_input_the_grant_and_the_kind() {
        let writing = Writing::where_they_say(None).await;
        let (desk, open) = (&*writing.desk, &writing.open);
        let locked = Desk { locked: true, ..Default::default() };
        let writes = that_writes("/notes");
        for (desk, reach, may_ask, path, why) in [
            (desk, &writes, false, "/notes/a.pdf", "only when you click or press a key"),
            // Its own reach reads and does not write.
            (desk, &open.reach, true, "/notes/a.pdf", "may not change this file"),
            (desk, &writes, true, "/diary/a.pdf", "may not change this file"),
            (desk, &writes, true, "/notes/..\\diary/a.pdf", "may not change this file"),
            (desk, &writes, true, "/notes/a.exe", "this kind of file"),
            (desk, &writes, true, "/notes/a.html", "this kind of file"),
            (desk, &writes, true, "/notes", "this kind of file"),
            (&locked, &writes, true, "/notes/a.pdf", "not open on this device"),
        ] {
            assert!(asks(desk, open, reach, may_ask, path), "the app is told of {path}");
            let told = open.told_outside().pop().expect("it is noted");
            assert_eq!((told.path, told.state), (in_the_tree(path), RunnerOutsideState::NotOpened));
            assert!(told.trouble.as_ref().is_some_and(|words| words.contains(why)), "{path}: {:?}", told.trouble);
        }
        let noted = open.told_outside();
        assert_eq!(noted.iter().filter(|file| file.path == "/notes/a.pdf").count(), 1, "one file, one place in the list");

        let long = format!("/notes/{}.pdf", "a".repeat(writes.longest_path(FIRST_DRIVE_ID)));
        assert!(!asks(desk, open, &writes, true, &long));
        assert_eq!(open.told_outside(), noted);
        let nobodys = accept(desk, &open.started, None, Some(&open.db), open.window, true, RunnerOutsideAsk { drive: 0, path: "/notes/a.pdf".into() });
        assert!(nobodys.is_err());
        assert!(desk.asked.lock().unwrap().is_empty(), "a card was shown");
        assert!(!writing.base.path().join(OUTSIDE).exists(), "something was written");
    }

    /// **What is no file, or no file that would come back, is not opened**, with no card and no copy.
    #[tokio::test]
    async fn what_could_not_come_back_is_not_opened() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        writing.desk.files.files.lock().unwrap().insert("/notes/folder.pdf/day".into(), vec![]);
        for path in ["/notes/gone.pdf", "/notes/folder.pdf"] {
            writing.asks(path).await.unwrap();
            let told = writing.stands(|file| file.path == path).await;
            assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(NOT_READ)));
        }
        // A store that takes a file only whole has no way to take a save back over one content.
        let whole = Arc::new(Desk { files: Arc::new(holding(&[(LETTER, b"dear")])), ..Default::default() });
        let writing = Writing { desk: whole, ..writing };
        writing.asks(LETTER).await.unwrap();
        assert_eq!(writing.stands(|file| file.path == LETTER).await.trouble.as_deref(), Some(NOT_ON_THIS_DEVICE));
        assert!(writing.desk.asked.lock().unwrap().is_empty());
        assert!(!writing.base.path().join(OUTSIDE).exists(), "something was written");
    }

    /// **A ninth file is refused while eight are open**, one the person is being asked about counted
    /// and one that is over not. A file that is open is not asked for twice, and stays as it is.
    #[tokio::test]
    async fn eight_files_are_open_at_once_and_no_more() {
        use RunnerOutsideState::{Asking, Closed, NotOpened, NotRemoved, Open as Opened};
        assert_eq!(OUTSIDE_OPEN_MAX, 8, "the words say eight");
        let desk = Desk::default();
        let open = Open::on(&desk).await;
        let writes = that_writes("/notes");
        let states = [Asking, Closed, NotRemoved, NotOpened].into_iter().chain([Opened; OUTSIDE_OPEN_MAX - 1]);
        let files: Vec<_> = states.enumerate().map(|(n, state)| standing(&format!("/notes/{n}.pdf"), state)).collect();
        open.started.outside.lock().unwrap().0 = files.clone();
        let stood = open.told_outside();

        for already in ["/notes/0.pdf", "/notes/10.pdf", "/notes/trip/../10.pdf"] {
            assert!(!asks(&desk, &open, &writes, true, already), "{already}");
        }
        assert_eq!(open.told_outside(), stood);
        assert!(asks(&desk, &open, &writes, true, "/notes/ninth.pdf"));
        let trouble = open.told_outside().pop().unwrap().trouble.unwrap();
        assert!(trouble.starts_with("Eight files are open"), "{trouble}");
        files[0].becomes(Closed, None);
        let ninth = RunnerOutsideAsk { drive: 0, path: "/notes/ninth.pdf".into() };
        let _taken = accept(&desk, &open.started, Some(&writes), Some(&open.db), open.window, true, ninth).unwrap();
        assert_eq!(open.told_outside().pop().unwrap().state, Asking);
    }

    /// An app that goes on asking is told of so many files, and never let go of one that is open.
    #[test]
    fn what_is_over_is_let_go_past_the_most_that_is_told() {
        let mut outside = Outside::default();
        outside.note(standing("/open.pdf", RunnerOutsideState::Open));
        for n in 0..OUTSIDE_TOLD_MAX + 5 {
            outside.note(standing(&format!("/{n}.pdf"), RunnerOutsideState::Closed));
        }
        assert_eq!(outside.0.len(), OUTSIDE_TOLD_MAX);
        assert_eq!((&outside.0[0].place.path[..], &outside.0[1].place.path[..]), ("/open.pdf", "/6.pdf"));
    }

    /// **The kind is read off the name the copy is written under**, which is what the computer picks a
    /// program by.
    #[test]
    fn the_kind_is_that_of_the_name_that_is_written() {
        for (path, written) in [
            ("/notes/letter.pdf", Some("letter.pdf")),
            ("/notes/Letter.PDF", Some("Letter.pdf")),
            ("/notes/run.exe:a.pdf", Some("run.exe_a.pdf")),
            ("/notes/a\nb\u{7}.pdf", Some("a_b_.pdf")),
            ("/notes/con.pdf", Some("_con.pdf")),
            ("/notes/NUL .tar.pdf", Some("_NUL .tar.pdf")),
            ("/notes/com1.pdf", Some("_com1.pdf")),
            ("/notes/a.pdf.", Some("a.pdf")),
            ("/notes/a.pdf . ", Some("a.pdf")),
            ("/notes/a.pdf.exe", None),
            ("/notes/a.exe. ", None),
            ("/notes/a.pdf:b", None),
            ("/notes/a.pdf::$DATA", None),
            ("/notes/a.pdf\u{a0}", None),
            ("/notes/a\u{202e}fdp.exe", None),
            ("/notes/. .", None),
            ("/notes/.pdf", None),
            ("/notes/pdf", None),
        ] {
            let name = written_name(path);
            assert_eq!(name.as_deref(), written, "{path:?}");
            let end = name.as_deref().map(|name| name.rsplit_once('.').unwrap().1);
            assert!(end.is_none_or(|end| kotton_wire::runner::OUTSIDE_KINDS.contains(&end)), "{path:?}");
        }
        assert_eq!(written_name(&format!("/{}.pdf", "a".repeat(300))), None, "no folder holds it");
    }

    /// **A file is opened, edited and closed**: its copy is whole before the card is up, each save comes
    /// back, a file renamed over the copy among them, the version it was opened with is kept once however
    /// many saves follow, and the copy is gone once the person is done.
    #[tokio::test]
    async fn a_save_comes_back_and_the_file_as_it_was_opened_is_kept_once() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, card) = writing.opened(LETTER).await;
        assert_eq!((card.over, &card.file[..], card.held.as_deref()), (writing.open.window, LETTER, Some(&b"dear"[..])));
        assert_eq!(card.copy.file_name().unwrap(), "letter.pdf");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |at: &Path| std::fs::metadata(at).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&card.copy), 0o600);
            let above = card.copy.ancestors().skip(1).take_while(|at| *at != writing.base.path());
            assert_eq!(above.map(mode).collect::<Vec<_>>(), [0o700; 3]);
        }

        std::fs::write(&card.copy, "dear ana").unwrap();
        let told = writing.saves(1).await;
        assert!(told.kept_before && told.trouble.is_none() && told.beside.is_none(), "{told:?}");
        assert_eq!(writing.holds(LETTER), b"dear ana");

        // As many programs save: another file, given the name. What else they write there is not read.
        std::fs::write(card.copy.with_file_name("~lock.pdf"), "not theirs").unwrap();
        let new = card.copy.with_file_name("new.tmp");
        std::fs::write(&new, "dear bo!").unwrap();
        std::fs::rename(&new, &card.copy).unwrap();
        writing.saves(2).await;
        assert_eq!(writing.holds(LETTER), b"dear bo!");

        // Done brings back a save that nothing has seen settle.
        std::fs::write(&card.copy, "dear all").unwrap();
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        running.await.unwrap();
        let told = writing.saves(3).await;
        assert_eq!((told.state, told.trouble), (RunnerOutsideState::Closed, None));
        assert_eq!(writing.holds(LETTER), b"dear all");
        assert_eq!(writing.kept(), [(LETTER.to_owned(), b"dear".to_vec())]);
        assert_eq!((writing.copies(), writing.desk.files.paths().len()), (0, 2));
        assert!(!writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER), "it is closed once");
    }

    /// A file of more than one read goes out and comes back whole.
    #[tokio::test]
    async fn a_large_file_goes_out_and_comes_back_whole() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let film: Vec<u8> = (0..MAX_FILE_READ as u32 * 2 + 7).map(|n| (n / 3) as u8).collect();
        writing.desk.files.files.lock().unwrap().insert("/notes/film.mov".into(), film.clone());
        let (running, card) = writing.opened("/notes/film.mov").await;
        assert!(card.held.as_ref() == Some(&film), "the copy is not the file");
        let cut = [&film[9..], b"the end"].concat();
        std::fs::write(&card.copy, &cut).unwrap();
        writing.saves(1).await;
        assert!(writing.holds("/notes/film.mov") == cut, "what came back is not the save");
        writing.opens.end_all().await;
        running.await.unwrap();
    }

    /// **A copy is taken as a save by one of two rules**, and the system is asked for a writer only where
    /// the answer turns on it.
    #[tokio::test]
    async fn a_copy_is_taken_once_it_has_no_writer_or_has_settled() {
        let limits = Limits::default();
        let ms = Duration::from_millis;
        assert_eq!((limits.look, limits.whole, limits.relook, limits.settled), (ms(100), ms(100), ms(500), ms(2000)), "the page says so");
        for (same_for, has_no_writer, taken) in [
            (0, None, None),
            (99, None, None),
            (100, Some(true), Some(Taken::NoWriter)),
            (100, Some(false), None),
            (1999, Some(true), Some(Taken::NoWriter)),
            (1999, Some(false), None),
            (2000, None, Some(Taken::Settled)),
        ] {
            let asked = async { has_no_writer.expect("it was asked for nothing") };
            assert_eq!(limits.takes(ms(same_for), asked).await, taken, "{same_for} {has_no_writer:?}");
        }
    }

    /// **A save is back within half a second where no program has the copy open to write**, and where one
    /// has, or the system does not say, once the copy has been the same for two seconds.
    #[tokio::test]
    async fn a_save_with_no_writer_is_back_sooner_than_one_that_has_to_settle() {
        for (has_no_writer, least, most) in [(true, 100, 300), (false, 2000, 2300)] {
            let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
            let (running, card) = writing.opened(LETTER).await;
            writing.no_writer(move || has_no_writer);
            std::fs::write(&card.copy, "dear ana").unwrap();
            let began = Instant::now();
            writing.saves(1).await;
            let took = began.elapsed();
            assert!((Duration::from_millis(least)..Duration::from_millis(most)).contains(&took), "{has_no_writer}: it took {took:?}");
            assert_eq!(writing.holds(LETTER), b"dear ana");
            writing.opens.end_all().await;
            running.await.unwrap();
            // The next one's database is waited for by the clock.
            tokio::time::resume();
        }
    }

    /// **An app is told that a save is coming in from the first look that sees the copy changed until it is
    /// in**, however long the program goes on saving, and not of a copy that has again what it had. Done
    /// said meanwhile brings the save back.
    #[tokio::test]
    async fn a_save_coming_in_is_told_until_it_is_taken() {
        use RunnerOutsideState::{Closed, Open, Saving};
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
        let (running, card) = writing.opened(LETTER).await;
        writing.no_writer(|| false);
        let now = || writing.told().pop().map(|file| (file.state, file.saves)).unwrap();
        let mut written = b"dear ana".to_vec();
        for _ in 0..6 {
            written.push(b'a');
            std::fs::write(&card.copy, &written).unwrap();
            // Two looks, for the clock and the one that sees it.
            tokio::time::sleep(Duration::from_millis(250)).await;
            for _ in 0..3 {
                assert_eq!(now(), (Saving, 0), "saves faster than the rule takes one");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        assert_eq!(writing.saves(1).await.state, Open, "it goes when the save is in");
        assert_eq!(writing.holds(LETTER), written);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(now(), (Open, 1));

        std::fs::write(&card.copy, &written).unwrap();
        writing.stands(|file| file.state == Saving).await;
        writing.stands(|file| (file.state, file.saves) == (Open, 1)).await;

        // The copy away for a moment, as while a program puts another at its name, it is still coming in,
        // and away for longer than a save settles in it is not.
        std::fs::write(&card.copy, "dear c").unwrap();
        writing.stands(|file| file.state == Saving).await;
        std::fs::remove_file(&card.copy).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(now(), (Saving, 1));
        writing.stands(|file| file.state == Open).await;

        std::fs::write(&card.copy, "dear bo").unwrap();
        writing.stands(|file| file.state == Saving).await;
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER), "it is open, to be done with");
        running.await.unwrap();
        assert_eq!((now(), writing.holds(LETTER)), ((Closed, 2), b"dear bo".to_vec()));
    }

    /// **A program half way through writing is never taken as a save**: not while it has the copy open to
    /// write, though it pauses for longer than a look, and not while the copy changes between two looks,
    /// though nothing has it open at either. Once it is done the save is back, once and whole.
    #[tokio::test]
    async fn a_copy_that_is_half_written_is_not_taken() {
        for (pause, has_it_open) in [(300, true), (100, true), (50, false)] {
            let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
            let (running, card) = writing.opened(LETTER).await;
            let open = Arc::new(AtomicBool::new(has_it_open));
            let is_open = Arc::clone(&open);
            writing.no_writer(move || !is_open.load(Ordering::Relaxed));
            let mut written = b"dear ana".to_vec();
            // For longer than a copy that is the same settles in.
            for _ in 0..3000 / pause {
                written.push(b'a');
                std::fs::write(&card.copy, &written).unwrap();
                tokio::time::sleep(Duration::from_millis(pause)).await;
                assert_eq!(writing.holds(LETTER), b"dear", "it was taken half written, at pauses of {pause} ms");
            }
            open.store(false, Ordering::Relaxed);
            let began = Instant::now();
            writing.saves(1).await;
            assert!(began.elapsed() < Duration::from_millis(300), "it took {:?}", began.elapsed());
            assert_eq!(writing.holds(LETTER), written);
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(writing.stands(|_| true).await.saves, 1);
            writing.opens.end_all().await;
            running.await.unwrap();
            tokio::time::resume();
        }
    }

    /// **A program that begins to write just after the system said that none does is not taken half
    /// written either**: what is brought back is the copy that was the same at both looks, or nothing.
    #[tokio::test]
    async fn a_write_begun_just_after_the_question_is_not_taken() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
        let (running, card) = writing.opened(LETTER).await;
        let (copy, done) = (card.copy.clone(), Arc::new(AtomicBool::new(false)));
        let (is_done, mut asked) = (Arc::clone(&done), false);
        writing.no_writer(move || {
            if !std::mem::replace(&mut asked, true) {
                std::fs::write(&copy, "half").unwrap();
                return true;
            }
            is_done.load(Ordering::Relaxed)
        });
        std::fs::write(&card.copy, "dear ana").unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(writing.holds(LETTER), b"dear");
        std::fs::write(&card.copy, "half and half").unwrap();
        done.store(true, Ordering::Relaxed);
        writing.saves(1).await;
        assert_eq!(writing.holds(LETTER), b"half and half");
        writing.opens.end_all().await;
        running.await.unwrap();
    }

    /// **A save made by a new file given the copy's name is taken once**, and as soon as any other.
    #[tokio::test]
    async fn a_file_renamed_over_the_copy_is_taken_once() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
        let (running, card) = writing.opened(LETTER).await;
        writing.no_writer(|| true);
        let (new, old) = (card.copy.with_file_name("new.tmp"), card.copy.with_file_name("old.tmp"));
        std::fs::write(&new, "dear ana").unwrap();
        // For a moment nothing has the name.
        std::fs::rename(&card.copy, &old).unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(writing.holds(LETTER), b"dear");
        std::fs::rename(&new, &card.copy).unwrap();
        std::fs::remove_file(&old).unwrap();
        let began = Instant::now();
        writing.saves(1).await;
        assert!(began.elapsed() < Duration::from_millis(300), "it took {:?}", began.elapsed());
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!((writing.stands(|_| true).await.saves, writing.holds(LETTER)), (1, b"dear ana".to_vec()));
        assert_eq!(writing.kept(), [(LETTER.to_owned(), b"dear".to_vec())]);
        writing.opens.end_all().await;
        running.await.unwrap();
    }

    /// **The system says that no program has the copy open to write on Windows alone, and only where that is
    /// so.** A reader is no writer, a copy that is not there has no answer, and the question leaves nothing
    /// open.
    #[tokio::test]
    async fn the_system_is_asked_whether_a_program_has_the_copy_open_to_write() {
        let base = tempfile::tempdir().unwrap();
        let run = Run::begin(base.path()).unwrap();
        let folder = run.folder("letter.pdf").unwrap();
        assert!(!folder.has_no_writer().await, "there is no copy");
        let writer = folder.create().unwrap();
        assert!(!folder.has_no_writer().await, "one has it open to write");
        drop(writer);
        assert_eq!(folder.has_no_writer().await, cfg!(windows));
        let reader = std::fs::File::open(folder.copy()).unwrap();
        assert_eq!(folder.has_no_writer().await, cfg!(windows), "a reader is no writer");
        drop(reader);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            // Opened so, it is shared with nobody, and is refused while anything has it open.
            let alone = std::fs::OpenOptions::new().write(true).share_mode(0).open(folder.copy()).expect("the question left it open");
            assert!(!folder.has_no_writer().await, "one has it open to write, for itself alone");
            drop(alone);
            assert!(folder.has_no_writer().await);
        }
    }

    /// **By Windows' own answer, a copy that a program holds open to write is not taken however long it
    /// pauses, and is once it is let go**, as is a file renamed over it. Nothing settles here, so no other
    /// rule brings a save back.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_save_is_taken_once_windows_says_that_no_program_writes_it() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let limits = Limits { settled: Duration::from_secs(3600), ..writing.opens.limits };
        let writing = writing.by(limits).await;
        let (running, card) = writing.opened(LETTER).await;
        let mut program = std::fs::File::create(&card.copy).unwrap();
        program.write_all(b"dear ").unwrap();
        a_while().await;
        assert_eq!(writing.holds(LETTER), b"dear", "it was taken half written");
        program.write_all(b"ana").unwrap();
        drop(program);
        writing.saves(1).await;
        assert_eq!(writing.holds(LETTER), b"dear ana");

        let new = card.copy.with_file_name("new.tmp");
        std::fs::write(&new, "dear bo, at length").unwrap();
        std::fs::rename(&new, &card.copy).unwrap();
        writing.saves(2).await;
        a_while().await;
        assert_eq!((writing.stands(|_| true).await.saves, writing.holds(LETTER)), (2, b"dear bo, at length".to_vec()));
        writing.opens.end_all().await;
        running.await.unwrap();
    }

    /// A file that is not saved is not written, touched or not, and nothing is kept of it.
    #[tokio::test]
    async fn a_copy_with_the_bytes_it_had_is_no_save() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, card) = writing.opened(LETTER).await;
        std::fs::write(&card.copy, "dear").unwrap();
        a_while().await;
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        running.await.unwrap();
        let told = writing.stands(|file| file.state == RunnerOutsideState::Closed).await;
        assert_eq!((told.saves, told.kept_before, writing.kept().len()), (0, false, 0));
    }

    /// **Nothing is written on the computer for a card the person did not choose Open on**, and a copy no
    /// program was started for is removed. The app is told that the file was not opened, and why.
    #[tokio::test]
    async fn an_open_that_was_not_started_leaves_no_copy() {
        for (answer, why) in [
            (OutsideAnswer::Declined, "You chose not to"),
            (OutsideAnswer::NoProgram, "no program that opens this file"),
            (OutsideAnswer::NotShown, "could not ask you"),
        ] {
            let writing = Writing::where_they_say(Some(answer)).await;
            writing.asks(LETTER).await.unwrap();
            let told = writing.stands(|_| true).await;
            assert_eq!(told.state, RunnerOutsideState::NotOpened, "{answer:?}");
            assert!(told.trouble.is_some_and(|words| words.contains(why)), "{answer:?}");
            assert_eq!(*writing.desk.asked.lock().unwrap(), [(writing.open.window, LETTER.to_owned())]);
            let started: Vec<_> = writing.desk.cards.lock().unwrap().iter().map(|card| card.held.clone()).collect();
            if answer == OutsideAnswer::NoProgram {
                assert_eq!(started, [Some(b"dear".to_vec())], "it is whole when the program is started");
            } else {
                assert!(started.is_empty() && !writing.base.path().join(OUTSIDE).exists(), "{answer:?}: something was written");
            }
            assert_eq!(writing.copies(), 0, "{answer:?}");
            assert_eq!(writing.holds(LETTER), b"dear");
        }
    }

    /// **A file changed in Kotton while it is open is not written over, and the edit is kept beside it**, under the next name nothing has. No later save is lost: each goes over that file, and
    /// where that one was changed too, beside it again. The app is told the name and why.
    #[tokio::test]
    async fn an_edit_of_a_file_changed_in_kotton_meanwhile_is_kept_beside_it() {
        const SECOND: &str = "/notes/letter (2).pdf";
        const THIRD: &str = "/notes/letter (3).pdf";
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, card) = writing.opened(LETTER).await;
        let here = |path: &str, bytes: &[u8]| drop(writing.desk.files.files.lock().unwrap().insert(path.into(), bytes.to_vec()));
        here(LETTER, b"from the phone");
        std::fs::write(&card.copy, "from the program").unwrap();
        let told = writing.saves(1).await;
        assert_eq!((told.state, told.beside.as_deref(), told.kept_before), (RunnerOutsideState::Open, Some("letter (2).pdf"), false));
        assert_eq!(writing.holds(SECOND), b"from the program");
        assert_eq!(writing.stands(|file| file.trouble.is_some()).await.trouble.as_deref(), Some(KEPT_BESIDE));

        std::fs::write(&card.copy, "a second save").unwrap();
        writing.saves(2).await;
        assert_eq!(writing.holds(SECOND), b"a second save");

        here(SECOND, b"from the phone too");
        std::fs::write(&card.copy, "a third save").unwrap();
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        running.await.unwrap();
        let told = writing.stands(|file| file.state == RunnerOutsideState::Closed).await;
        assert_eq!((told.saves, told.beside.as_deref(), told.trouble.as_deref()), (3, Some("letter (3).pdf"), Some(KEPT_BESIDE)));
        assert_eq!((writing.holds(SECOND), writing.holds(THIRD)), (b"from the phone too".to_vec(), b"a third save".to_vec()));
        assert_eq!(writing.holds(LETTER), b"from the phone");
        assert_eq!((writing.kept().len(), writing.copies()), (0, 0));
    }

    /// **An edit of a file deleted in Kotton meanwhile returns where the file was**, and the later saves go
    /// over it. Where another file is there by then, it is kept beside that one.
    #[tokio::test]
    async fn an_edit_of_a_file_deleted_in_kotton_meanwhile_returns_where_it_was() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, card) = writing.opened(LETTER).await;
        writing.desk.files.files.lock().unwrap().remove(LETTER);
        for (save, count) in [("from the program", 1), ("a second save", 2)] {
            std::fs::write(&card.copy, save).unwrap();
            let told = writing.saves(count).await;
            assert_eq!((told.beside, told.trouble, writing.holds(LETTER)), (None, None, save.into()));
        }
        writing.desk.files.files.lock().unwrap().insert(LETTER.into(), b"another".to_vec());
        std::fs::write(&card.copy, "a last save").unwrap();
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        running.await.unwrap();
        assert_eq!(writing.saves(3).await.beside.as_deref(), Some("letter (2).pdf"));
        assert_eq!((writing.holds(LETTER), writing.holds("/notes/letter (2).pdf")), (b"another".to_vec(), b"a last save".to_vec()));
        assert_eq!((writing.kept().len(), writing.copies()), (0, 0));
    }

    /// **A file past the bound is not opened, and a save past it is not brought back**: the app is told
    /// each, and a save of the bound itself is. Where a grant is taken back, a last save that cannot
    /// be brought back is in the log, by no name and no place.
    #[tokio::test]
    async fn a_file_past_the_bound_neither_goes_out_nor_comes_back() {
        const MOST: usize = 10;
        let (logged, _logging) = Logged::here();
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let limits = Limits { most: MOST as u64, ..writing.opens.limits };
        let live = Arc::new(LiveInstances::with(Opens { limits, ..Opens::under(writing.base.path()) }));
        writing.open = Open::among(live, &writing.desk).await;
        writing.opens = Arc::clone(&writing.open.started.opens);
        writing.desk.files.files.lock().unwrap().insert("/notes/film.mov".into(), vec![1; MOST + 1]);
        writing.asks("/notes/film.mov").await.unwrap();
        let told = writing.stands(|_| true).await;
        assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(TOO_LARGE)));
        assert!(writing.desk.asked.lock().unwrap().is_empty() && !writing.base.path().join(OUTSIDE).exists());

        writing.desk.files.files.lock().unwrap().insert("/notes/film.mov".into(), vec![1; MOST]);
        let (running, card) = writing.opened("/notes/film.mov").await;
        std::fs::write(&card.copy, [2; MOST + 1]).unwrap();
        let told = writing.stands(|file| file.trouble.is_some()).await;
        assert_eq!((told.saves, told.trouble.as_deref()), (0, Some(TOO_LARGE_TO_BRING_BACK)));
        assert_eq!(writing.holds("/notes/film.mov"), [1; MOST]);
        std::fs::write(&card.copy, [3; MOST]).unwrap();
        assert_eq!(writing.saves(1).await.trouble, None);
        assert_eq!(writing.holds("/notes/film.mov"), [3; MOST]);

        std::fs::write(&card.copy, [4; MOST + 1]).unwrap();
        assert!(!logged.said().contains("was not brought back"));
        let open = OpenApps { host: &*writing.desk, live: &writing.open.live, person: Some("ana") };
        open.taking_back(APP, async { Ok(()) }).await.unwrap();
        running.await.unwrap();
        assert_eq!((writing.copies(), writing.holds("/notes/film.mov")), (0, vec![3; MOST]));
        let logged = logged.said();
        assert!(logged.contains("the last save of a file open outside was not brought back"), "{logged}");
        assert!(!logged.contains("film") && !logged.contains(card.copy.parent().unwrap().to_str().unwrap()), "{logged}");
    }

    /// **Import and Export go on while a file is open outside**, and its saves come back beside them.
    #[tokio::test]
    async fn files_are_brought_in_and_saved_while_one_is_open_outside() {
        let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        std::fs::write(from.path().join("new.txt"), "new").unwrap();
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (_running, card) = writing.opened(LETTER).await;
        let grants = [CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, GrantDrive::first(), "/notes"));
        writing.open.reach = PersonalReach::granting("ana", grants.to_vec());
        for (ask, pick) in [
            (RunnerTransferAsk::BringingIn { drive: 0, folder: "/notes".into() }, from.path().join("new.txt")),
            (RunnerTransferAsk::SavingOut { drive: 0, paths: vec![LETTER.into()] }, to.path().to_owned()),
        ] {
            let desk = Desk { files: Arc::clone(&writing.desk.files), picks: Some(Ok(vec![pick])), ..Default::default() };
            let transfer = writing.open.asks(&desk, true, ask).expect("it is taken beside an open");
            transfer.run(&desk, &writing.open.live, None).await;
            let outcome = writing.open.outcome().await;
            assert_eq!((outcome.copied, outcome.left_out_count), (1, 0), "{outcome:?}");
        }
        assert_eq!(writing.holds("/notes/new.txt"), b"new");
        assert_eq!(std::fs::read(to.path().join("letter.pdf")).unwrap(), b"dear");
        std::fs::write(&card.copy, "dear ana").unwrap();
        writing.saves(1).await;
        assert_eq!(writing.holds(LETTER), b"dear ana");
        writing.opens.end_all().await;
    }

    /// **A link where the folder of all copies would be is not followed**: nothing is written through it,
    /// and a start removes nothing there.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_in_place_of_the_folder_of_copies_is_not_followed() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir(elsewhere.path().join("theirs")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), writing.base.path().join(OUTSIDE)).unwrap();
        assert!(writing.open.live.remove_copies_left_outside().await);
        writing.asks(LETTER).await.unwrap();
        let told = writing.stands(|_| true).await;
        assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(NOT_WRITTEN)));
        assert!(writing.desk.cards.lock().unwrap().is_empty(), "a program was started");
        let there: Vec<_> = std::fs::read_dir(elsewhere.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(there, ["theirs"]);
    }

    /// A name another takes as the edit is put there is left to it, and the next is tried.
    #[tokio::test]
    async fn an_edit_kept_beside_takes_no_name_another_took_first() {
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let mut tree = holding(&[(LETTER, b"dear"), ("/notes/letter (2).pdf", b"mine")]);
        (tree.streams, tree.lands_at) = (true, Some("/notes/letter (3).pdf".into()));
        writing.desk = Arc::new(Desk { files: Arc::new(tree), opens: Some(OutsideAnswer::Started), ..Default::default() });
        let (_running, card) = writing.opened(LETTER).await;
        writing.desk.files.files.lock().unwrap().insert(LETTER.into(), b"from the phone".to_vec());
        std::fs::write(&card.copy, "from the program").unwrap();
        assert_eq!(writing.saves(1).await.beside.as_deref(), Some("letter (4).pdf"));
        let names = ["/notes/letter (2).pdf", "/notes/letter (3).pdf", "/notes/letter (4).pdf"];
        assert_eq!(names.map(|name| writing.holds(name)), [&b"mine"[..], b"another's", b"from the program"].map(<[u8]>::to_vec));
        writing.opens.end_all().await;
    }

    /// An edit that can go nowhere is not let go of before the app has been told: the file stays open, and
    /// a second word that the person is done closes it.
    #[tokio::test]
    async fn an_edit_that_is_not_taken_is_not_let_go_of_unsaid() {
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let mut tree = holding(&[(LETTER, b"dear")]);
        (tree.streams, tree.refuses) = (true, Some(LETTER.into()));
        writing.desk = Arc::new(Desk { files: Arc::new(tree), opens: Some(OutsideAnswer::Started), ..Default::default() });
        let (running, card) = writing.opened(LETTER).await;
        std::fs::write(&card.copy, "dear ana").unwrap();
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        let told = writing.stands(|file| file.trouble.as_deref() == Some(NOT_BROUGHT_BACK)).await;
        assert_eq!(told.state, RunnerOutsideState::Open);
        a_while().await;
        assert!(card.copy.exists(), "the edit was let go of unsaid");
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        running.await.unwrap();
        assert_eq!((writing.saves(0).await.state, writing.copies()), (RunnerOutsideState::Closed, 0));
    }

    /// **A grant taken back lets go of no edit**: the last save goes over the file, or beside it where the
    /// file changed or does not take it, before the copy is removed.
    #[tokio::test]
    async fn a_grant_taken_back_brings_the_last_save_back_first() {
        for (changed, refuses) in [(false, false), (true, false), (false, true)] {
            let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
            let mut tree = holding(&[(LETTER, b"dear")]);
            (tree.streams, tree.refuses) = (true, refuses.then(|| LETTER.into()));
            writing.desk = Arc::new(Desk { files: Arc::new(tree), opens: Some(OutsideAnswer::Started), ..Default::default() });
            let (running, card) = writing.opened(LETTER).await;
            if changed {
                writing.desk.files.files.lock().unwrap().insert(LETTER.into(), b"from the phone".to_vec());
            }
            std::fs::write(&card.copy, "a last save").unwrap();
            let open = OpenApps { host: &*writing.desk, live: &writing.open.live, person: Some("ana") };
            open.taking_back(APP, async { Ok(()) }).await.unwrap();
            assert_eq!(writing.copies(), 0);
            if changed || refuses {
                assert_eq!(writing.holds("/notes/letter (2).pdf"), b"a last save");
                assert_eq!(writing.holds(LETTER), if changed { &b"from the phone"[..] } else { b"dear" });
            } else {
                assert_eq!((writing.holds(LETTER), writing.kept().len()), (b"a last save".to_vec(), 1));
            }
            running.await.unwrap();
        }
    }

    /// A save the store does not take is said, and the next that it takes clears what was said.
    #[tokio::test]
    async fn a_save_that_is_not_taken_is_said_until_one_is() {
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let mut tree = holding(&[(LETTER, b"dear")]);
        (tree.streams, tree.refuses) = (true, Some(LETTER.into()));
        let refusing = Arc::new(tree);
        writing.desk = Arc::new(Desk { files: Arc::clone(&refusing), opens: Some(OutsideAnswer::Started), ..Default::default() });
        let (_running, card) = writing.opened(LETTER).await;
        std::fs::write(&card.copy, "dear ana").unwrap();
        let told = writing.stands(|file| file.trouble.is_some()).await;
        assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::Open, Some(NOT_BROUGHT_BACK)));
        assert_eq!((told.saves, writing.holds(LETTER), told.beside), (0, b"dear".to_vec(), None));
        std::fs::write(&card.copy, "dear").unwrap();
        writing.stands(|file| file.trouble.is_none()).await;
        writing.opens.end_all().await;
    }

    /// **A lock, a quit and a grant taken back each end an open and remove its copy before they answer**,
    /// one whose card is up and one whose app has closed among them. The end a lock or a quit makes brings
    /// nothing back itself, and nothing comes back of a file that was not opened. The open of another app, or of another
    /// person's, goes on.
    #[tokio::test]
    async fn what_ends_an_open_removes_its_copy() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Ends {
            Lock,
            Quit,
            TakenBack,
        }
        for (ends, answer) in [Ends::Lock, Ends::Quit, Ends::TakenBack]
            .into_iter()
            .flat_map(|ends| [(ends, None), (ends, Some(OutsideAnswer::Started))])
        {
            let what = format!("{ends:?}, {answer:?}");
            let writing = Writing::where_they_say(answer).await;
            let live = &writing.open.live;
            let beside = live.start(&*writing.desk, "sh.kotton.other", Some("ana"), 0).unwrap();
            let running = [writing.asks(LETTER), writing.asks_by(&beside, LETTER)];
            while writing.desk.asked.lock().unwrap().len() < 2 || answer.is_some() && writing.desk.cards.lock().unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if answer.is_some() {
                // So that no save comes back by itself before the end.
                writing.no_writer(|| false);
            }
            for card in writing.desk.cards.lock().unwrap().iter() {
                std::fs::write(&card.copy, "a last save").unwrap();
            }
            // A card that is up has no copy.
            let each = usize::from(answer.is_some());
            assert_eq!(writing.copies(), 2 * each, "{what}");
            assert_eq!(writing.base.path().join(OUTSIDE).exists(), answer.is_some(), "{what}");
            // Its window closes, and the open goes on.
            drop(live.forget(writing.open.window).await);

            live.end_what_is_over(&*writing.desk, |person| person == "bo").await;
            let bo = OpenApps { host: &*writing.desk, live, person: Some("bo") };
            bo.taking_back(APP, async { Ok(()) }).await.unwrap();
            assert_eq!((writing.copies(), writing.opens.of("ana", APP).len()), (2 * each, 1), "{what}: it ended with another's");
            match ends {
                Ends::Lock => drop(live.end_what_is_over(&*writing.desk, |person| person == "ana").await),
                Ends::Quit => live.end_all_outside().await,
                Ends::TakenBack => {
                    let open = OpenApps { host: &*writing.desk, live, person: Some("ana") };
                    open.taking_back(APP, async { Ok(()) }).await.unwrap();
                }
            }
            let left = usize::from(ends == Ends::TakenBack);
            assert_eq!(writing.copies(), left * each, "{what}");
            assert_eq!(writing.opens.of("ana", "sh.kotton.other").len(), left, "{what}");
            let [first, second] = running;
            first.await.unwrap();
            assert!(!writing.told().iter().any(RunnerOutsideFile::is_open), "{what}");
            if ends != Ends::TakenBack {
                second.await.unwrap();
                assert_eq!(writing.holds(LETTER), b"dear", "{what}");
            } else {
                let last: &[u8] = if answer.is_some() { b"a last save" } else { b"dear" };
                assert_eq!(writing.holds(LETTER), last, "{what}");
                writing.opens.end_all().await;
            }
        }
    }

    /// **A save made one second before a lock is in Kotton after it**, long before it would have settled,
    /// and one made just before is too. It goes where any save goes, and the file as it was opened is
    /// kept once. A quit brings it back the same.
    #[tokio::test]
    async fn a_save_made_before_a_lock_or_a_quit_is_in_kotton_after_it() {
        for (before, quits) in [(1000, false), (0, false), (1000, true)] {
            let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
            let (running, card) = writing.opened(LETTER).await;
            // With a program that keeps it open to write, no save is back before it has settled.
            writing.no_writer(|| false);
            std::fs::write(&card.copy, "a last save").unwrap();
            tokio::time::sleep(Duration::from_millis(before)).await;
            assert_eq!(writing.holds(LETTER), b"dear", "it came back by itself");
            let live = &writing.open.live;
            if quits {
                live.look_once_more_outside().await;
                live.end_all_outside().await;
            } else {
                live.look_once_more_outside_of("bo").await;
                assert_eq!(writing.holds(LETTER), b"dear", "it came back at the lock of another");
                live.look_once_more_outside_of("ana").await;
                live.end_outside_of("ana").await;
            }
            running.await.unwrap();
            assert_eq!((writing.holds(LETTER), writing.copies()), (b"a last save".to_vec(), 0));
            assert_eq!(writing.kept(), [(LETTER.to_owned(), b"dear".to_vec())]);
            let told = writing.told().pop().unwrap();
            assert_eq!((told.saves, told.state, told.trouble), (1, RunnerOutsideState::Closed, None));
            // The next one's database is waited for by the clock.
            tokio::time::resume();
        }
    }

    /// **An edit of a file that changed in Kotton meanwhile is kept beside it at a lock too.**
    #[tokio::test]
    async fn a_save_made_before_a_lock_goes_over_no_other_content() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
        let (running, card) = writing.opened(LETTER).await;
        writing.desk.files.files.lock().unwrap().insert(LETTER.into(), b"from the phone".to_vec());
        std::fs::write(&card.copy, "a last save").unwrap();
        writing.opens.look_once_more(|_, _| true).await;
        writing.opens.end(|_, _| true).await;
        running.await.unwrap();
        assert_eq!((writing.holds(LETTER), writing.holds("/notes/letter (2).pdf")), (b"from the phone".to_vec(), b"a last save".to_vec()));
    }

    /// **A copy nothing was saved to costs a lock no wait**, one whose save has come back among them, and
    /// neither does a person with nothing open.
    #[tokio::test]
    async fn a_lock_with_nothing_saved_waits_for_nothing() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
        let looks = async || {
            let began = Instant::now();
            writing.opens.look_once_more(|_, _| true).await;
            began.elapsed()
        };
        assert_eq!(looks().await, Duration::ZERO);
        let (running, card) = writing.opened(LETTER).await;
        assert_eq!(looks().await, Duration::ZERO);
        std::fs::write(&card.copy, "dear ana").unwrap();
        writing.saves(1).await;
        assert_eq!(looks().await, Duration::ZERO);
        writing.opens.end_all().await;
        running.await.unwrap();
    }

    /// **A copy that is being written at a lock is not brought back, and is removed**, one that is not
    /// there at a look among them. The log says that it was not, by no name and no place.
    #[tokio::test]
    async fn a_copy_being_written_at_a_lock_is_not_brought_back_and_is_removed() {
        for is_there in [true, false] {
            let (logged, _logging) = Logged::here();
            let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await.by_the_real_limits().await;
            let (running, card) = writing.opened(LETTER).await;
            let copy = card.copy.clone();
            let program = tokio::spawn(async move {
                let mut written = vec![b'a'; 10];
                loop {
                    if is_there {
                        written.push(b'a');
                        std::fs::write(&copy, &written).unwrap();
                    } else {
                        let _ = std::fs::remove_file(&copy);
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
            tokio::time::sleep(Duration::from_millis(120)).await;
            let began = Instant::now();
            writing.opens.look_once_more(|_, _| true).await;
            assert!(began.elapsed() < writing.opens.limits.last, "{:?}", began.elapsed());
            // The program goes no further than the lock, so that what is removed is not made again.
            program.abort();
            writing.opens.end(|_, _| true).await;
            running.await.unwrap();
            assert_eq!((writing.holds(LETTER), writing.copies()), (b"dear".to_vec(), 0));
            let logged = logged.said();
            assert!(logged.contains("a save under way at a lock or a quit was not brought back"), "{logged}");
            assert!(!logged.contains("letter") && !logged.contains(card.copy.parent().unwrap().to_str().unwrap()), "{logged}");
            // The next one's database is waited for by the clock.
            tokio::time::resume();
        }
    }

    /// **The look takes two seconds at most for all the files together**, with eight open: six that have
    /// settled are back, one that is being written is not, and one the store is slow to take is not
    /// waited for, and does not come back once the lock has ended it.
    #[tokio::test]
    async fn the_last_look_keeps_its_bound_with_eight_files_open() {
        const SLOW: &str = "/notes/0.pdf";
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let paths: Vec<_> = (0..OUTSIDE_OPEN_MAX).map(|n| format!("/notes/{n}.pdf")).collect();
        let files: Vec<_> = paths.iter().map(|path| (&path[..], &b"dear"[..])).collect();
        let mut tree = holding(&files);
        (tree.streams, tree.waits_at) = (true, Some(SLOW.into()));
        writing.desk = Arc::new(Desk { files: Arc::new(tree), opens: Some(OutsideAnswer::Started), ..Default::default() });
        let writing = writing.by_the_real_limits().await;
        assert_eq!(writing.opens.limits.last, Duration::from_secs(2), "the page says two seconds");
        let (mut running, mut copies) = (Vec::new(), Vec::new());
        for path in &paths {
            let (runs, card) = writing.opened(path).await;
            running.push(runs);
            copies.push(card.copy);
        }
        // Of more than one piece, so that the store is met with the first already taken.
        std::fs::write(&copies[0], vec![b'a'; MAX_FILE_READ + 1]).unwrap();
        for copy in &copies[1..] {
            std::fs::write(copy, "a last save").unwrap();
        }
        let being_written = copies[7].clone();
        let program = tokio::spawn(async move {
            for n in 0.. {
                std::fs::write(&being_written, vec![b'a'; 20 + n]).unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let began = Instant::now();
        writing.opens.look_once_more(|_, _| true).await;
        let took = began.elapsed();
        assert!((Duration::from_secs(2)..Duration::from_millis(2010)).contains(&took), "it took {took:?}");
        program.abort();
        for path in &paths[1..7] {
            assert_eq!(writing.holds(path), b"a last save", "{path}");
        }

        let ending = writing.opens.end(|_, _| true);
        let store = async {
            tokio::task::yield_now().await;
            writing.desk.files.go.notify_one();
        };
        tokio::join!(ending, store);
        for runs in running {
            runs.await.unwrap();
        }
        assert_eq!((writing.holds(SLOW), writing.holds(&paths[7]), writing.copies()), (b"dear".to_vec(), b"dear".to_vec(), 0));
    }

    /// **The look keeps its bound while another daemon holds up the folder of copies**, and an open that was
    /// ended meanwhile makes no folder of its own.
    // One thread more than the three that wait where this does not hold, so that it is told and does not hang.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_last_look_waits_for_no_folder_that_is_held_up() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let all = writing.base.path().join(OUTSIDE);
        std::fs::create_dir(&all).unwrap();
        let gate = std::fs::File::create(all.join("lock")).unwrap();
        gate.lock().unwrap();
        let running = writing.asks(LETTER);
        let waits = async {
            while writing.opens.run.try_lock().is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), waits).await.expect("it comes to the folder");
        let opens = Arc::clone(&writing.opens);
        let looks = tokio::spawn(async move { opens.look_once_more(|_, _| true).await });
        let looked = tokio::time::timeout(writing.opens.limits.last * 5, looks).await;
        let opens = Arc::clone(&writing.opens);
        let ends = tokio::spawn(async move { opens.end(|_, _| true).await });
        let stopped = async {
            while !writing.open.started.outside.lock().unwrap().0[0].is_stopped() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let stopped = tokio::time::timeout(Duration::from_secs(5), stopped).await;
        // Let go before anything is held to, so that a failure is told and not waited for.
        drop(gate);
        looked.expect("the look waited for the folder").unwrap();
        stopped.expect("the end waited for the folder");
        ends.await.unwrap();
        running.await.unwrap();
        assert_eq!((writing.copies(), writing.desk.cards.lock().unwrap().len()), (0, 0));
        assert_eq!(writing.stands(|_| true).await.trouble.as_deref(), Some(STOPPED));
    }

    /// **A program that was not started leaves no copy, and the app is told**: where the start is answered
    /// neither way, and where it is not answered within the bound, which is ten seconds.
    #[tokio::test]
    async fn a_start_that_is_not_answered_is_not_waited_for() {
        assert_eq!(Limits::default().start, Duration::from_secs(10), "the page says ten seconds");
        let start = Duration::from_millis(300);
        for (opens, start_unanswered) in [(OutsideAnswer::Open, false), (OutsideAnswer::Started, true)] {
            let mut writing = Writing::where_they_say(None).await;
            let files = Arc::clone(&writing.desk.files);
            writing.desk = Arc::new(Desk { files, opens: Some(opens), start_unanswered, ..Default::default() });
            // By the clock, and by a shorter bound: the row is written before the start is waited for.
            let limits = Limits { start, ..writing.opens.limits };
            let live = Arc::new(LiveInstances::with(Opens { limits, ..Opens::under(writing.base.path()) }));
            writing.open = Open::among(live, &writing.desk).await;
            let began = Instant::now();
            let asked = tokio::time::timeout(Duration::from_secs(30), writing.asks(LETTER)).await;
            asked.expect("the start is not waited for").unwrap();
            assert!(!start_unanswered || began.elapsed() >= start, "{:?}", began.elapsed());
            let told = writing.stands(|_| true).await;
            assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(NOT_STARTED)));
            assert_eq!((writing.desk.cards.lock().unwrap().len(), writing.copies()), (1, 0));
        }
    }

    /// **An end between the person's answer and the copy leaves nothing on the computer**, no folder among
    /// it, and none is made once the daemon has ended.
    #[tokio::test]
    async fn an_end_after_the_card_and_before_the_copy_makes_no_folder() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let opens = Arc::clone(&writing.opens);
        // The file is asked for its size before the card and again after it.
        *writing.desk.files.at_stamp.lock().unwrap() = Some(Box::new(move |before| {
            if before == 1 {
                opens.of("ana", APP)[0].end.send_replace(Some(End::Over));
            }
        }));
        writing.asks(LETTER).await.unwrap();
        let told = writing.stands(|_| true).await;
        assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(STOPPED)));
        assert_eq!(writing.desk.asked.lock().unwrap().len(), 1, "the card was up");
        assert!(!writing.base.path().join(OUTSIDE).exists(), "a folder was made");

        writing.opens.end_all().await;
        assert!(writing.opens.folder(&standing(LETTER, RunnerOutsideState::Asking), "letter.pdf").unwrap().is_none());
        assert!(!writing.base.path().join(OUTSIDE).exists(), "a folder was made after the daemon's end");
    }

    /// **An ask on either side of an end is refused or is ended**: one taken before and not yet begun
    /// writes no copy, and one made after is not taken.
    #[tokio::test]
    async fn an_ask_beside_an_end_opens_nothing() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let ask = |path: &str| {
            let ask = RunnerOutsideAsk { drive: 0, path: path.into() };
            accept(&*writing.desk, &writing.open.started, Some(&that_writes("/notes")), Some(&writing.open.db), writing.open.window, true, ask).unwrap().unwrap()
        };
        let before = ask(LETTER);
        // It waits for no task that has not begun.
        writing.open.live.end_what_is_over(&*writing.desk, |_| true).await;
        for ask in [before, ask("/notes/other.pdf")] {
            ask.run(&*writing.desk, &writing.open.live, None).await;
            let told = writing.told().pop().unwrap();
            assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(STOPPED)));
        }
        assert!(writing.desk.asked.lock().unwrap().is_empty() && !writing.base.path().join(OUTSIDE).exists());
    }

    /// The next start of an app finds what an earlier one opened: it is not opened twice, and is closed
    /// by it. Another app's open of the same file is its own.
    #[tokio::test]
    async fn an_open_is_its_apps_whichever_start_asked() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, card) = writing.opened(LETTER).await;
        let start = |app| writing.open.live.start(&*writing.desk, app, Some("ana"), 0).unwrap();
        let (next, other) = (start(APP), start("sh.kotton.other"));
        assert_eq!(next.outside_status(&writing.open.reach), writing.told());
        assert!(other.outside_status(&writing.open.reach).is_empty() && !other.done_outside(FIRST_DRIVE_ID, LETTER));
        let again = RunnerOutsideAsk { drive: 0, path: LETTER.into() };
        assert!(accept(&*writing.desk, &next, Some(&that_writes("/notes")), Some(&writing.open.db), writing.open.window, true, again).unwrap().is_none());
        assert!(next.done_outside(FIRST_DRIVE_ID, LETTER));
        running.await.unwrap();
        assert!(!card.copy.exists() && next.outside_status(&writing.open.reach).is_empty());
    }

    /// **One path in two drives is two files**: each is open beside the other, is told by its own
    /// drive's number, and is closed alone.
    #[tokio::test]
    async fn the_same_path_open_outside_in_two_drives_is_two_files() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let mut own = holding(&[(LETTER, b"another")]);
        own.streams = true;
        let desk = Desk { files: Arc::clone(&writing.desk.files), own: Arc::new(own), opens: Some(OutsideAnswer::Started), ..Default::default() };
        let mut writing = Writing { desk: Arc::new(desk), ..writing };
        let reach = PersonalReach::granting("ana", vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::All, "/")]);
        let number = reach.number_of(OWN);
        writing.open.reach = reach;
        let open_in = |drive| {
            let ask = RunnerOutsideAsk { drive, path: LETTER.into() };
            let (desk, live) = (Arc::clone(&writing.desk), Arc::clone(&writing.open.live));
            let ask = accept(&*desk, &writing.open.started, Some(&writing.open.reach), Some(&writing.open.db), writing.open.window, true, ask);
            let ask = ask.unwrap().expect("it is taken");
            tokio::spawn(async move { ask.run(&*desk, &live, None).await })
        };
        let is_open = |file: &RunnerOutsideFile| file.state == RunnerOutsideState::Open;
        let first = open_in(0);
        writing.stands(|file| file.drive == 0 && is_open(file)).await;
        let second = open_in(number);
        writing.stands(|file| file.drive == number && is_open(file)).await;
        assert_eq!(writing.told().iter().filter(|file| is_open(file) && file.path == LETTER).count(), 2);
        assert_eq!(writing.card().held.as_deref(), Some(&b"another"[..]));

        assert!(writing.open.started.done_outside(OWN, LETTER));
        second.await.unwrap();
        let still: Vec<u32> = writing.told().iter().filter(|file| is_open(file)).map(|file| file.drive).collect();
        assert_eq!(still, [0]);
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        first.await.unwrap();
    }

    /// The rows that say an app has a file open.
    async fn recorded(writing: &Writing, app_id: &str) -> usize {
        outside_db::recorded(&writing.open.db, app_id).await.unwrap().len()
    }

    /// What a start of `app_id` is told, asked twice. `live` is the daemon's that it starts in.
    async fn told_at_a_start(writing: &Writing, live: &LiveInstances, app_id: &str) -> (bool, bool) {
        let started = live.start(&*writing.desk, app_id, Some("ana"), live.taken_back(app_id, Some("ana"))).unwrap();
        started.recall_outside(&writing.open.db).await;
        (started.outside_cut_short().await, started.outside_cut_short().await)
    }

    /// **An open that a lock, a quit or a crash ended is told of once, at the app's next start**, and to no
    /// other app. What says so holds the app's id and no name, no place and nothing of the content, in any
    /// byte of the database.
    #[tokio::test]
    async fn an_open_cut_short_is_told_of_once_and_by_no_name() {
        for ends in ["lock", "quit", "crash"] {
            let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
            let on_disk = writing.base.path().join("agent.db");
            let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&on_disk).create_if_missing(true);
            writing.open.db = Arc::new(SqlitePool::connect_with(options).await.unwrap());
            let table = include_str!("../../../../kuserd/migrations_user/0017_outside_open.sql");
            sqlx::raw_sql(table).execute(&*writing.open.db).await.unwrap();
            let (running, card) = writing.opened(LETTER).await;
            assert_eq!(recorded(&writing, APP).await, 1, "{ends}");
            match ends {
                "lock" => drop(writing.open.live.end_what_is_over(&*writing.desk, |person| person == "ana").await),
                "quit" => writing.open.live.end_all_outside().await,
                _ => running.abort(),
            }
            let _ = running.await;

            let columns: Vec<(String, String)> =
                sqlx::query_as("SELECT name, type FROM pragma_table_info('outside_open')").fetch_all(&*writing.open.db).await.unwrap();
            assert_eq!(columns, [("id", "INTEGER"), ("app_id", "TEXT")].map(|(name, kind)| (name.to_owned(), kind.to_owned())));
            let bytes = std::fs::read(&on_disk).unwrap();
            let holds = |text: &str| bytes.windows(text.len()).any(|at| at == text.as_bytes());
            assert!(holds(APP), "{ends}: the row is not in what was read");
            let folder = card.copy.parent().unwrap().file_name().unwrap().to_str().unwrap();
            let content = content_id(b"dear");
            for text in ["letter", "notes", ".pdf", "dear", "ana", folder, content.as_str()] {
                assert!(!holds(text), "{ends}: the database holds {text}");
            }

            // A crash and a quit are followed by another daemon, and a lock by the same.
            let next = Arc::new(LiveInstances::default());
            let live = if ends == "lock" { &writing.open.live } else { &next };
            assert_eq!(told_at_a_start(&writing, live, "sh.kotton.other").await, (false, false), "{ends}: another app");
            assert_eq!(told_at_a_start(&writing, live, APP).await, (true, false), "{ends}");
            assert_eq!(told_at_a_start(&writing, live, APP).await, (false, false), "{ends}: at the start after");
            assert_eq!(recorded(&writing, APP).await, 0, "{ends}");
        }
    }

    /// An app that is not told, since it never asks or is ended before it does, is told at a later start.
    #[tokio::test]
    async fn an_open_cut_short_is_told_of_when_the_app_asks() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, _) = writing.opened(LETTER).await;
        writing.opens.end(|_, _| true).await;
        running.await.unwrap();
        let silent = writing.open.live.start(&*writing.desk, APP, Some("ana"), 0).unwrap();
        silent.recall_outside(&writing.open.db).await;
        assert_eq!(recorded(&writing, APP).await, 1);
        assert_eq!(told_at_a_start(&writing, &writing.open.live, APP).await, (true, false));
    }

    /// **An open that ends in the ordinary way leaves no row**: the person is done, or a grant of the app is
    /// taken back. One that was not opened never has any.
    #[tokio::test]
    async fn an_open_that_ends_by_itself_leaves_nothing_to_tell() {
        for ends in ["done", "taken back"] {
            let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
            let (running, card) = writing.opened(LETTER).await;
            std::fs::write(&card.copy, "a last save").unwrap();
            if ends == "done" {
                assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
            } else {
                writing.opens.take_back(|_, _| true).await;
            }
            running.await.unwrap();
            assert_eq!(writing.holds(LETTER), b"a last save");
            assert_eq!(recorded(&writing, APP).await, 0, "{ends}");
            assert_eq!(told_at_a_start(&writing, &writing.open.live, APP).await, (false, false), "{ends}");
        }
        for answer in [OutsideAnswer::Declined, OutsideAnswer::NoProgram, OutsideAnswer::Open] {
            let writing = Writing::where_they_say(Some(answer)).await;
            writing.asks(LETTER).await.unwrap();
            assert_eq!(recorded(&writing, APP).await, 0, "{answer:?}");
        }
        let (writing, running) = a_start_that_is_waited_for().await;
        writing.opens.take_back(|_, _| true).await;
        running.await.unwrap();
        assert_eq!(recorded(&writing, APP).await, 0, "taken back before the program was started");
    }

    /// An open whose program was asked for, and whose start is not answered.
    async fn a_start_that_is_waited_for() -> (Writing, JoinHandle<()>) {
        let mut writing = Writing::where_they_say(None).await;
        let files = Arc::clone(&writing.desk.files);
        writing.desk = Arc::new(Desk { files, opens: Some(OutsideAnswer::Started), start_unanswered: true, ..Default::default() });
        let running = writing.asks(LETTER);
        let asked = async {
            while writing.desk.cards.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), asked).await.expect("the program is asked for");
        (writing, running)
    }

    /// **The row is there before the program is asked for**, so an open that a lock or a crash ended before
    /// the start was answered is told of too: the program may have come up with the copy.
    #[tokio::test]
    async fn an_open_cut_short_before_its_start_is_answered_is_told_of() {
        for ends in ["lock", "crash"] {
            let (writing, running) = a_start_that_is_waited_for().await;
            assert_eq!(recorded(&writing, APP).await, 1, "{ends}: the program was asked for with no row");
            if ends == "lock" {
                writing.opens.end(|_, _| true).await;
            } else {
                running.abort();
            }
            let _ = running.await;
            let next = Arc::new(LiveInstances::default());
            assert_eq!(told_at_a_start(&writing, &next, APP).await, (true, false), "{ends}");
        }
    }

    /// **No program is given a copy that no row could be written for**: the copy is removed, and the app is
    /// told why.
    #[tokio::test]
    async fn an_open_that_cannot_be_recorded_is_not_opened() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        sqlx::query("DROP TABLE outside_open").execute(&*writing.open.db).await.unwrap();
        writing.asks(LETTER).await.unwrap();
        let told = writing.stands(|_| true).await;
        assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotOpened, Some(NOT_RECORDED)));
        assert_eq!((writing.desk.cards.lock().unwrap().len(), writing.copies()), (0, 0));
    }

    /// **An open that goes on while the app starts again is not told of**, and is once it has been cut
    /// short. Of two, one that was closed and one that was cut short, the app is told once.
    #[tokio::test]
    async fn an_open_that_goes_on_is_not_told_of_as_cut_short() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (letter, _) = writing.opened(LETTER).await;
        let (other, _) = writing.opened("/notes/other.pdf").await;
        assert_eq!(recorded(&writing, APP).await, 2);
        assert_eq!(told_at_a_start(&writing, &writing.open.live, APP).await, (false, false));
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        letter.await.unwrap();
        assert_eq!(recorded(&writing, APP).await, 1, "one that is closed took the other's row");
        writing.opens.end(|_, _| true).await;
        other.await.unwrap();
        assert_eq!(told_at_a_start(&writing, &writing.open.live, APP).await, (true, false));
        assert_eq!(recorded(&writing, APP).await, 0);
    }

    /// **An open holds no database of a person's whose keys have closed**, where a program holds the copy,
    /// and neither does a start that was not asked.
    #[tokio::test]
    async fn an_open_that_was_cut_short_holds_no_database_open() {
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, _) = writing.opened(LETTER).await;
        writing.opens.run.lock().unwrap().as_ref().unwrap().in_use.store(true, Ordering::Relaxed);
        writing.opens.end(|_, _| true).await;
        let next = writing.open.live.start(&*writing.desk, APP, Some("ana"), 0).unwrap();
        next.recall_outside(&writing.open.db).await;
        let db = std::mem::replace(&mut writing.open.db, Arc::new(SqlitePool::connect_lazy("sqlite::memory:").unwrap()));
        assert_eq!(Arc::strong_count(&db), 1);
        drop(db);
        assert!(!next.outside_cut_short().await);
        running.abort();
    }

    /// **A copy a program holds is said to be there still, and is removed once it is let go**. What ends
    /// the open does not wait for the program.
    #[tokio::test]
    async fn a_copy_that_is_held_is_said_and_removed_later() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (running, card) = writing.opened(LETTER).await;
        let in_use = Arc::clone(&writing.opens.run.lock().unwrap().as_ref().unwrap().in_use);
        in_use.store(true, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(30), writing.opens.end(|_, _| true)).await.expect("it waits for no program");
        let told = writing.stands(|_| true).await;
        assert_eq!((told.state, told.trouble.as_deref()), (RunnerOutsideState::NotRemoved, Some(NOT_REMOVED)));
        assert!(card.copy.exists());
        in_use.store(false, Ordering::Relaxed);
        running.await.unwrap();
        assert_eq!(writing.stands(|_| true).await.state, RunnerOutsideState::Closed);
        assert_eq!(writing.copies(), 0);
    }

    /// **A start removes what an earlier daemon left, and nothing of one that runs.** One runs for each
    /// person of the device.
    #[tokio::test]
    async fn a_start_removes_what_was_left_and_nothing_that_is_held() {
        let writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let (_running, card) = writing.opened(LETTER).await;
        let all = writing.base.path().join(OUTSIDE);
        for (run, has_lock) in [("stopped", true), ("stopped-sooner", false)] {
            let copy = all.join(run).join("an-open");
            std::fs::create_dir_all(&copy).unwrap();
            std::fs::write(copy.join("letter.pdf"), "left").unwrap();
            if has_lock {
                std::fs::write(all.join(run).join(HELD), "").unwrap();
            }
        }
        // Opened, a pipe with nobody at its other end is waited on for good.
        #[cfg(target_os = "linux")]
        rustix::fs::mkfifoat(rustix::fs::CWD, all.join("stopped/an-open/unread.pdf"), rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR).unwrap();
        let next = LiveInstances::copying_outside_under(writing.base.path());
        let swept = tokio::time::timeout(Duration::from_secs(30), next.remove_copies_left_outside());
        assert!(swept.await.expect("what was left was opened"), "something was left");
        assert!(!all.join("stopped").exists() && !all.join("stopped-sooner").exists());
        assert!(card.copy.exists(), "a copy of a daemon that runs was removed");

        writing.opens.end_all().await;
        let left: Vec<_> = std::fs::read_dir(&all).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["lock"], "a daemon that ends leaves no folder");
        assert!(LiveInstances::copying_outside_under(&all.join("never")).remove_copies_left_outside().await);
    }

    /// **Where the copy is, and the id of the content, are in no line of the log, nothing an app is told
    /// and no `{:?}`, and the path of the copy names neither the person nor the app**: where all went well,
    /// where a save did not come back, where the copy was held, and where none could be written.
    #[tokio::test]
    async fn where_the_copy_is_is_logged_nowhere_and_told_to_no_app() {
        const MARKER: &str = "a-place-of-theirs-7f3a";
        let (logged, _logging) = Logged::here();
        let mut writing = Writing::where_they_say(Some(OutsideAnswer::Started)).await;
        let base = writing.base.path().join(MARKER);
        std::fs::create_dir(&base).unwrap();
        let live = Arc::new(LiveInstances::with(Opens { limits: writing.opens.limits, ..Opens::under(&base) }));
        writing.open = Open::among(live, &writing.desk).await;
        writing.opens = Arc::clone(&writing.open.started.opens);
        let mut said = String::new();
        let mut hear = |file: &RunnerOutsideFile| said += &format!("{file:?}{}", serde_json::to_string(file).unwrap());

        let (running, card) = writing.opened(LETTER).await;
        std::fs::write(&card.copy, "dear ana").unwrap();
        hear(&writing.saves(1).await);
        writing.desk.files.files.lock().unwrap().insert(LETTER.into(), b"another".to_vec());
        std::fs::write(&card.copy, "dear bo").unwrap();
        hear(&writing.stands(|file| file.trouble.is_some()).await);
        let in_use = Arc::clone(&writing.opens.run.lock().unwrap().as_ref().unwrap().in_use);
        in_use.store(true, Ordering::Relaxed);
        assert!(writing.open.started.done_outside(FIRST_DRIVE_ID, LETTER));
        hear(&writing.stands(|file| file.state == RunnerOutsideState::NotRemoved).await);
        in_use.store(false, Ordering::Relaxed);
        running.await.unwrap();
        hear(&writing.stands(|_| true).await);

        // A file where the folder of all copies would be.
        writing.opens.end_all().await;
        std::fs::remove_dir_all(base.join(OUTSIDE)).unwrap();
        std::fs::write(base.join(OUTSIDE), "").unwrap();
        let live = Arc::new(LiveInstances::with(Opens::under(&base)));
        writing.open = Open::among(live, &writing.desk).await;
        writing.asks(LETTER).await.unwrap();
        let told = writing.stands(|_| true).await;
        assert_eq!(told.trouble.as_deref(), Some(NOT_WRITTEN));
        hear(&told);

        let there = card.copy.strip_prefix(&base).unwrap().to_str().unwrap();
        assert!(!there.contains("ana") && !there.contains(APP) && !there.contains("notes"), "{there}");
        let folder = card.copy.parent().unwrap().file_name().unwrap().to_str().unwrap();
        let logged = logged.said();
        assert!(logged.contains("was not removed") && logged.contains("no folder was made"), "nothing was logged: {logged}");
        for at in [MARKER, folder, OUTSIDE_FOLDER, &content_id(b"dear")[..20]] {
            assert!(!said.contains(at) && !logged.contains(at), "{at}: {said}\n{logged}");
        }
    }

    /// As it is in a path.
    const OUTSIDE_FOLDER: &str = "/outside/";
}
