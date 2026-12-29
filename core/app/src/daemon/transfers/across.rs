// SPDX-License-Identifier: AGPL-3.0-or-later
//! A file or a folder of the person's, copied from one of their drives into another, and for a move
//! removed from the drive it was in.
//!
//! Each drive opens and seals its own content, so every byte is read here from the one and written to
//! the other. **What moved is removed only once every file of it was checked**: the drive it went to
//! answers, for each, the content id the drive it was in answered before the first was read, and the
//! drive it was in still holds the same files and folders with the same ids. The check is of what is on
//! this device, and waits on no storage. So the thing is whole in one of the two drives at every moment.
//!
//! **A content id goes nowhere from here.** It is compared in this process and is in no frame, no
//! answer and no line of the log, so nothing here that holds one can be printed.

use super::bringing_in::{Landing, Loose};
use super::{Asked, Copied, Tally};
use crate::daemon::apps::{in_the_tree, AppHost, PersonalReach, PersonalTree, MAX_FILE_LISTING, MAX_FILE_READ};
use crate::daemon::started::Started;
use kotton_schemas::{is_the_record_of_what_is_kept, CapabilityKind};
use kotton_wire::runner::{LeftOutReason, RunnerPathKind, RunnerTransferOutcome, TransferDirection};
use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

const NOT_A_FOLDER: &str = "Files are copied into a folder, and this is not one.";
const GRANTED_ITSELF: &str = "This folder is itself what this app was given, so it is not moved.";
const OPEN_OUTSIDE: &str = "This is open in another program, or holds a file that is. Close it there first.";

/// One thing to copy into a folder of another drive.
pub(super) struct Crossing {
    /// The file or folder, as the store resolves it.
    thing: String,
    /// The id of the drive it goes to.
    into: String,
    landing: Landing,
    /// Whether it is removed from the drive it is in, once checked.
    removes: bool,
    /// What the app holds, asked again at each file.
    reach: PersonalReach,
    /// Set to stop it.
    stop: Arc<AtomicBool>,
}

/// Why an ask to copy `thing` (a drive's id and a path in it) into the folder `to` is refused, or
/// `None`.
pub(super) fn refused(
    host: &dyn AppHost,
    started: &Started,
    reach: &PersonalReach,
    may_ask: bool,
    thing: (Option<&str>, &str),
    to: (Option<&str>, &str),
    removes: bool,
) -> Option<&'static str> {
    if !may_ask {
        return Some("An app may ask to copy or move something only when you click or press a key in its window.");
    }
    let ((Some(from), path), (Some(into), folder)) = (thing, to) else {
        return Some("This app was not given both of those drives.");
    };
    if from == into {
        return Some("Both of these are in one drive.");
    }
    let granted = |kind, drive: &str, path: &str| path.len() <= reach.longest_path(drive) && reach.allows(&kind, drive, &in_the_tree(path));
    if !granted(CapabilityKind::Read, from, path) {
        return Some("This app has not been given what it asked to copy.");
    }
    if !granted(CapabilityKind::Write, into, folder) {
        return Some("This app may not add files to the folder it asked to copy into.");
    }
    if removes && !granted(CapabilityKind::Write, from, path) {
        return Some("This app may not remove what it asked to move.");
    }
    let thing = in_the_tree(path);
    if thing == "/" {
        return Some("A whole drive is not copied or moved at once.");
    }
    if is_the_record_of_what_is_kept(&thing) || is_the_record_of_what_is_kept(folder) {
        return Some("Kotton keeps its own record in this folder, and nothing is copied into it or out of it.");
    }
    if removes && started.opens.holds(reach.person(), from, &thing) {
        return Some(OPEN_OUTSIDE);
    }
    let is_open = |drive| host.personal_tree(reach.person(), drive).is_some();
    (!is_open(from) || !is_open(into)).then_some("Your files are not open on this device.")
}

impl Crossing {
    /// Of an ask that was not refused.
    pub(super) fn of(reach: &PersonalReach, path: &str, into: String, folder: &str, removes: bool, stop: Arc<AtomicBool>) -> Self {
        let landing = Landing { folder: in_the_tree(folder), longest_path: reach.longest_path(&into), limits: Default::default() };
        Self { thing: in_the_tree(path), into, landing, removes, reach: reach.for_a_transfer(), stop }
    }

    pub(super) fn direction(&self) -> TransferDirection {
        if self.removes { TransferDirection::MovingAcross } else { TransferDirection::CopyingAcross }
    }
}

/// What ends the copying before every file has had its turn.
enum Halt {
    /// What asked ended, or a grant of it did. What was written stays.
    CutShort,
    /// It was stopped, or a file did not read or was not written. What was written is taken back.
    TakenBack,
}

/// What a thing holds. Each path is beneath the thing, and the thing's own is `""`.
#[derive(Default, PartialEq, Eq)]
struct Holds {
    /// The thing among them, where it is a folder, and each before what is in it.
    folders: Vec<String>,
    files: Vec<Held>,
}

#[derive(PartialEq, Eq)]
struct Held {
    path: String,
    size: u64,
    content: String,
}

/// What became of one file.
enum Became {
    /// Its turn has not come.
    Waits,
    /// It is at `path`, and `content` is what is there.
    There { path: String, content: Option<String>, beside: bool },
    LeftOut(LeftOutReason),
}

/// What a copy has made, to be told of, or taken back.
#[derive(Default)]
struct Made {
    /// Each folder, before what is in it.
    folders: Vec<String>,
    /// One for each of [`Holds::files`].
    files: Vec<Became>,
    /// Folders left out, by their paths where they were.
    left_out: Vec<(String, LeftOutReason)>,
    /// Whether the folder is beside one that had its name.
    beside: bool,
}

impl Asked {
    /// Copy the thing, check it, and where it moves remove it. `None` where what asked ended first.
    /// How many files of a folder are left goes to `counts`, which is let go when this is done.
    pub(super) async fn cross(&self, host: &dyn AppHost, started: &Started, crossing: &Crossing, counts: watch::Sender<u32>) -> Option<RunnerTransferOutcome> {
        Mover { asked: self, host, started, crossing, counts }.run().await.ok()
    }
}

/// One crossing under way.
struct Mover<'a> {
    asked: &'a Asked,
    host: &'a dyn AppHost,
    started: &'a Started,
    crossing: &'a Crossing,
    /// How many files of a folder are left.
    counts: watch::Sender<u32>,
}

impl Mover<'_> {
    /// Do one thing with the files of `drive`, unless what asked has ended.
    async fn with<T, F: Future<Output = T>>(&self, drive: &str, work: impl FnOnce(Arc<dyn PersonalTree>) -> F) -> Result<T, Halt> {
        // Files that are not open any more are a lock's doing.
        self.asked.with_the_tree_of(self.host, self.started, drive, work).await.flatten().ok_or(Halt::CutShort)
    }

    async fn from<T, F: Future<Output = T>>(&self, work: impl FnOnce(Arc<dyn PersonalTree>) -> F) -> Result<T, Halt> {
        self.with(&self.asked.drive, work).await
    }

    async fn into<T, F: Future<Output = T>>(&self, work: impl FnOnce(Arc<dyn PersonalTree>) -> F) -> Result<T, Halt> {
        self.with(&self.crossing.into, work).await
    }

    /// Whether to go on: not where it was stopped, nor where the app no longer holds both ends.
    fn goes_on(&self) -> Result<(), Halt> {
        let Crossing { thing, into, landing, removes, reach, stop } = self.crossing;
        let from = &self.asked.drive;
        let held = reach.allows(&CapabilityKind::Read, from, thing)
            && reach.allows(&CapabilityKind::Write, into, &landing.folder)
            && (!removes || reach.allows(&CapabilityKind::Write, from, thing));
        match (held, stop.load(Ordering::Relaxed)) {
            (false, _) => Err(Halt::CutShort),
            (true, true) => Err(Halt::TakenBack),
            (true, false) => Ok(()),
        }
    }

    /// Say how many files of what the thing `holds` are left. One file is said to be under way and no
    /// more.
    fn has_left(&self, holds: &Holds, left: usize) {
        self.started.has_left(left);
        if !holds.folders.is_empty() {
            self.counts.send_if_modified(|was| std::mem::replace(was, left as u32) != left as u32);
        }
    }

    /// Pack what is loose in `drive`, so that what is there is named and read from its index. Not
    /// counted as a call of the app's, so that its own are answered meanwhile.
    async fn pack(&self, drive: &str) {
        let packed = match self.host.personal_tree(&self.asked.person, drive) {
            Some(tree) => tree.pack().await,
            None => Ok(()),
        };
        if let Err(e) = packed {
            tracing::warn!(app_id = %self.started.app_id(), error = %e, "a drive was not packed for a copy between drives");
        }
    }

    async fn run(&self) -> Result<RunnerTransferOutcome, Halt> {
        let Crossing { thing, landing, removes, .. } = self.crossing;
        let refused = |words: &str| Ok(RunnerTransferOutcome { refused: Some(words.to_owned()), ..Default::default() });
        let folder = landing.folder.clone();
        if !matches!(self.into(|tree| async move { tree.kind(&folder).await }).await?, Ok(Some(RunnerPathKind::Dir))) {
            return refused(NOT_A_FOLDER);
        }
        let of = thing.clone();
        let kind = self.from(|tree| async move { tree.kind(&of).await }).await?;
        if *removes && kind == Ok(Some(RunnerPathKind::Dir)) && self.crossing.reach.is_granted_itself(&self.asked.drive, thing) {
            return refused(GRANTED_ITSELF);
        }

        self.pack(&self.asked.drive).await;
        let mut made = Made::default();
        let holds = match self.listed().await {
            Ok(Ok(holds)) => holds,
            Ok(Err(())) => {
                made.left_out.push((String::new(), LeftOutReason::NotReadable));
                return Ok(self.told(&Holds::default(), &made, false));
            }
            Err(Halt::TakenBack) => return Ok(self.told(&Holds::default(), &made, false)),
            Err(cut_short) => return Err(cut_short),
        };
        self.has_left(&holds, holds.files.len());
        made.files.resize_with(holds.files.len(), || Became::Waits);
        let removed = match self.copied_and_checked(&holds, &mut made).await {
            Ok(removed) => removed,
            Err(Halt::TakenBack) => {
                self.take_back(&mut made).await?;
                false
            }
            Err(cut_short) => return Err(cut_short),
        };
        Ok(self.told(&holds, &made, removed))
    }

    /// Copy all that the thing `holds`, check it, and where it moves remove it. Whether it was.
    async fn copied_and_checked(&self, holds: &Holds, made: &mut Made) -> Result<bool, Halt> {
        self.copy(holds, made).await?;
        self.pack(&self.crossing.into).await;
        self.check(holds, made).await?;
        let whole = made.left_out.is_empty() && made.files.iter().all(|file| matches!(file, Became::There { .. }));
        // The drive it was in is read once more, after all else.
        let as_it_was = self.crossing.removes && whole && matches!(self.listed().await?, Ok(now) if now == *holds);
        self.goes_on()?;
        if !self.started.is_past_stopping() {
            return Err(Halt::TakenBack);
        }
        let Self { asked, crossing, .. } = self;
        if !as_it_was || self.started.opens.holds(&asked.person, &asked.drive, &crossing.thing) {
            return Ok(false);
        }
        let (thing, is_folder) = (crossing.thing.clone(), !holds.folders.is_empty());
        let removed = self.from(|tree| async move { if is_folder { tree.delete_dir(&thing).await } else { tree.delete(&thing).await } });
        let removed = removed.await?;
        if removed.is_err() {
            tracing::warn!(app_id = %self.started.app_id(), "what was moved to another drive was not removed from its own");
        }
        Ok(removed.is_ok())
    }

    /// What the thing holds now, or an error where that does not read.
    async fn listed(&self) -> Result<Result<Holds, ()>, Halt> {
        let thing = &self.crossing.thing;
        let mut holds = Holds::default();
        self.goes_on()?;
        let of = thing.clone();
        match self.from(|tree| async move { (tree.kind(&of).await, tree.stamp(&of).await) }).await? {
            (Ok(Some(RunnerPathKind::Dir)), _) => holds.folders.push(String::new()),
            (Ok(Some(RunnerPathKind::File)), Ok(Some((size, _)))) => holds.files.push(Held { path: String::new(), size, content: String::new() }),
            _ => return Ok(Err(())),
        }
        let mut next = 0;
        while let Some(folder) = holds.folders.get(next).cloned() {
            next += 1;
            let mut after: Option<String> = None;
            loop {
                self.goes_on()?;
                let (at, from) = (format!("{thing}{folder}"), after.take());
                let Ok(page) = self.from(|tree| async move { tree.list(&at, from.as_deref(), MAX_FILE_LISTING).await }).await? else {
                    return Ok(Err(()));
                };
                if page.len() == MAX_FILE_LISTING {
                    after = page.last().map(|last| last.name.clone());
                }
                for entry in page {
                    let path = format!("{folder}/{}", entry.name);
                    match entry.is_dir {
                        true => holds.folders.push(path),
                        false => holds.files.push(Held { path, size: entry.size, content: String::new() }),
                    }
                }
                if after.is_none() {
                    break;
                }
            }
        }
        for file in &mut holds.files {
            self.goes_on()?;
            let at = format!("{thing}{}", file.path);
            match self.from(|tree| async move { tree.content_id(&at).await }).await? {
                Ok(Some(content)) => file.content = content,
                Ok(None) | Err(_) => return Ok(Err(())),
            }
        }
        Ok(Ok(holds))
    }

    /// Make each folder and write each file.
    async fn copy(&self, holds: &Holds, made: &mut Made) -> Result<(), Halt> {
        // The folder in the other drive that the thing's own place is beneath.
        let mut top = None;
        for folder in &holds.folders {
            self.goes_on()?;
            let at = match &top {
                None => self.make_the_folder().await?.map(|(path, beside)| {
                    made.beside = beside;
                    top = Some(path.clone());
                    Some(path)
                }),
                Some(top) => self.make_beneath(format!("{top}{folder}")).await?,
            };
            match at {
                Ok(path) => made.folders.extend(path),
                Err(why) => {
                    made.left_out.push((folder.clone(), why));
                    if top.is_none() || why == LeftOutReason::NotWritten {
                        return Err(Halt::TakenBack);
                    }
                }
            }
        }
        let mut loose = None;
        for (n, file) in holds.files.iter().enumerate() {
            self.goes_on()?;
            let (folder, name) = match (&top, file.path.rsplit_once('/')) {
                (Some(top), Some((folder, name))) => (format!("{top}{folder}"), name),
                _ => (self.crossing.landing.folder.clone(), self.name()),
            };
            let landing = Landing { folder, ..self.crossing.landing };
            made.files[n] = self.write(file, &landing, name, &mut loose).await?;
            if let Became::LeftOut(LeftOutReason::NotReadable | LeftOutReason::NotWritten) = made.files[n] {
                return Err(Halt::TakenBack);
            }
            self.has_left(holds, holds.files.len() - n - 1);
        }
        Ok(())
    }

    /// The thing's own name.
    fn name(&self) -> &str {
        self.crossing.thing.rsplit('/').next().unwrap_or_default()
    }

    /// Make the folder the thing is, under its name or the next number that is free, and say whether it
    /// was numbered.
    async fn make_the_folder(&self) -> Result<Result<(String, bool), LeftOutReason>, Halt> {
        let (landing, name) = (&self.crossing.landing, self.name());
        self.into(|tree| async move {
            let mut tried = 0;
            loop {
                let (path, number) = landing.free(&*tree, name, tried).await?;
                match tree.create_dir(&path).await {
                    Ok(()) => return Ok((path, number > 1)),
                    Err(e) if e == ALREADY_THERE => tried = number,
                    Err(_) => return Err(LeftOutReason::NotWritten),
                }
            }
        })
        .await
    }

    /// Make a folder beneath that one. `None` for one that another has made there since.
    async fn make_beneath(&self, path: String) -> Result<Result<Option<String>, LeftOutReason>, Halt> {
        if path.len() > self.crossing.landing.longest_path {
            return Ok(Err(LeftOutReason::NameNotUsable));
        }
        self.into(|tree| async move {
            match tree.create_dir(&path).await {
                Ok(()) => Ok(Some(path)),
                Err(e) if e == ALREADY_THERE => Ok(None),
                Err(_) => Err(LeftOutReason::NotWritten),
            }
        })
        .await
    }

    /// The next bytes of the file at `path`, from `offset`.
    async fn read(&self, path: &str, offset: u64) -> Result<Result<Vec<u8>, String>, Halt> {
        self.goes_on()?;
        self.from(|tree| async move { tree.read(path, offset, MAX_FILE_READ as u32).await }).await
    }

    /// Write one file, only where nothing is.
    async fn write(&self, file: &Held, landing: &Landing, name: &str, loose: &mut Option<Loose>) -> Result<Became, Halt> {
        use LeftOutReason::{NameNotUsable, NotReadable, NotWritten, TooLarge};
        let limits = &landing.limits;
        if file.size > limits.streamed {
            return Ok(Became::LeftOut(TooLarge));
        }
        if landing.at(name).is_none() {
            return Ok(Became::LeftOut(NameNotUsable));
        }
        let from = format!("{}{}", self.crossing.thing, file.path);
        if file.size > limits.whole {
            if let Some(became) = self.stream(&from, file.size, landing, name).await? {
                return Ok(became);
            }
            if file.size > limits.buffered {
                return Ok(Became::LeftOut(TooLarge));
            }
        }

        let mut whole = Vec::new();
        // One that has grown since it was listed is read no further, and is not what was listed.
        while whole.len() as u64 <= file.size {
            let Ok(piece) = self.read(&from, whole.len() as u64).await? else { return Ok(Became::LeftOut(NotReadable)) };
            let last = piece.len() < MAX_FILE_READ;
            whole.extend_from_slice(&piece);
            if last {
                break;
            }
        }
        let size = whole.len() as u64;
        if loose.is_none_or(|loose| loose.files >= limits.loose.files || loose.bytes.saturating_add(size) > limits.loose.bytes) {
            self.pack(&self.crossing.into).await;
            // It takes as long as what is loose there does.
            self.goes_on()?;
            *loose = Some(Loose::default());
        }
        let written = self.into(|tree| async move {
            let mut tried = 0;
            loop {
                let (path, number) = landing.free(&*tree, name, tried).await?;
                if tree.write_new(&path, &whole).await.map_err(|_| NotWritten)? {
                    return Ok(there(&*tree, path, number).await);
                }
                tried = number;
            }
        });
        let became = written.await?.unwrap_or_else(Became::LeftOut);
        if let Some(loose) = loose {
            loose.files += 1;
            loose.bytes += size;
        }
        Ok(became)
    }

    /// [`Self::write`] a piece at a time, or `None` where the store takes a file only whole.
    async fn stream(&self, from: &str, size: u64, landing: &Landing, name: &str) -> Result<Option<Became>, Halt> {
        use LeftOutReason::{NotReadable, NotWritten};
        let left_out = |why| Ok(Some(Became::LeftOut(why)));
        let mut tried = 0;
        loop {
            let begun = self.into(|tree| async move {
                let (path, number) = landing.free(&*tree, name, tried).await?;
                let sink = tree.begin_write(&path).await.map_err(|_| NotWritten)?;
                Ok((path, number, sink))
            });
            let (path, number, mut sink) = match begun.await? {
                Ok((path, number, Some(sink))) => (path, number, sink),
                Ok((_, _, None)) => return Ok(None),
                Err(why) => return left_out(why),
            };
            let mut read = 0;
            while read <= size {
                let Ok(piece) = self.read(from, read).await? else { return left_out(NotReadable) };
                read += piece.len() as u64;
                let last = piece.len() < MAX_FILE_READ;
                let sink = &mut sink;
                if self.into(|_| async move { sink.push(&piece).await }).await?.is_err() {
                    return left_out(NotWritten);
                }
                if last {
                    break;
                }
            }
            self.goes_on()?;
            let put = self.into(|tree| async move {
                // A folder made there meanwhile has the name too.
                let put = match tree.kind(&path).await {
                    Ok(None) => sink.commit().await,
                    taken => taken.map(|_| false),
                };
                match put {
                    Ok(true) => Ok(Some(there(&*tree, path, number).await)),
                    Ok(false) => Ok(None),
                    Err(_) => Err(NotWritten),
                }
            });
            match put.await? {
                Ok(Some(became)) => return Ok(Some(became)),
                Ok(None) => tried = number,
                Err(why) => return left_out(why),
            }
        }
    }

    /// Hold each file written to what the thing held when it was listed. One that is not that is taken
    /// back and left out.
    async fn check(&self, holds: &Holds, made: &mut Made) -> Result<(), Halt> {
        for (file, became) in holds.files.iter().zip(&mut made.files) {
            self.goes_on()?;
            let Became::There { path, content, .. } = became else { continue };
            let at = path.clone();
            let now = self.into(|tree| async move { tree.content_id(&at).await }).await?;
            if now.as_ref().is_ok_and(|now| now.as_deref() == Some(file.content.as_str())) {
                continue;
            }
            self.delete_for_good([(path.as_str(), content.as_deref())]).await?;
            *became = Became::LeftOut(LeftOutReason::NotReadable);
        }
        Ok(())
    }

    /// Take back all that was made.
    async fn take_back(&self, made: &mut Made) -> Result<(), Halt> {
        let written = made.files.iter().filter_map(|file| match file {
            Became::There { path, content, .. } => Some((path.as_str(), content.as_deref())),
            _ => None,
        });
        self.delete_for_good(written.collect::<Vec<_>>()).await?;
        for file in made.files.iter_mut().filter(|file| matches!(file, Became::There { .. })) {
            *file = Became::Waits;
        }
        // Those within before the one they are in. One that another has put something in stays.
        for path in std::mem::take(&mut made.folders).into_iter().rev() {
            let removed = self.into(|tree| async move {
                match tree.list(&path, None, 1).await?.is_empty() {
                    true => tree.delete_dir(&path).await,
                    false => Ok(()),
                }
            });
            if removed.await?.is_err() {
                tracing::warn!(app_id = %self.started.app_id(), "a folder a stopped copy had made was not taken back");
            }
        }
        Ok(())
    }

    /// Delete each of `files`, a path and what this wrote there, for good, where that is still there.
    async fn delete_for_good<'f>(&self, files: impl IntoIterator<Item = (&'f str, Option<&'f str>)>) -> Result<(), Halt> {
        let deleted = |paths: HashSet<String>| {
            self.into(|tree| async move {
                let kept = tree.deleted().await.unwrap_or_default().into_iter();
                kept.filter(|file| paths.contains(&in_the_tree(&file.name))).map(|file| file.id).collect::<HashSet<String>>()
            })
        };
        let files: Vec<_> = files.into_iter().collect();
        // What was deleted from the same place before is the person's.
        let theirs = deleted(files.iter().map(|(path, _)| path.to_string()).collect()).await?;
        let mut gone = HashSet::new();
        for (path, content) in files {
            let was_deleted = self.into(|tree| async move {
                let is_what_was_written = content.is_some() && tree.content_id(path).await?.as_deref() == content;
                if is_what_was_written { tree.delete(path).await.map(|()| true) } else { Ok(false) }
            });
            match was_deleted.await? {
                Ok(true) => drop(gone.insert(path.to_owned())),
                Ok(false) => {}
                Err(_) => tracing::warn!(app_id = %self.started.app_id(), "a file a copy had written was not taken back"),
            }
        }
        let ids: Vec<String> = deleted(gone).await?.difference(&theirs).cloned().collect();
        if self.into(|tree| async move { tree.delete_now(&ids).await }).await?.is_err() {
            tracing::warn!(app_id = %self.started.app_id(), "a file a copy had written and took back is still kept as deleted");
        }
        Ok(())
    }

    /// What the app is told. Each thing left out is named by its path in the drive it was in.
    fn told(&self, holds: &Holds, made: &Made, removed: bool) -> RunnerTransferOutcome {
        let mut tally = Tally::default();
        let at = |path: &str| format!("{}{path}", self.crossing.thing);
        for (path, why) in &made.left_out {
            tally.add(&at(path), Copied::LeftOut(*why));
        }
        for (file, became) in holds.files.iter().zip(&made.files) {
            let copied = match became {
                Became::There { beside, .. } => Copied::whole(*beside),
                Became::LeftOut(why) => Copied::LeftOut(*why),
                Became::Waits => Copied::LeftOut(LeftOutReason::NotReached),
            };
            tally.add(&at(&file.path), copied);
        }
        tally.outcome.kept_both += u32::from(made.beside && !made.folders.is_empty());
        tally.outcome.removed = removed;
        // Of a folder it is the folder's own, whatever came of the files in it.
        let at = match (&holds.folders[..], &made.files[..]) {
            ([], [Became::There { path, .. }]) => Some(path),
            _ => made.folders.first(),
        };
        tally.outcome.kept_as = at.and_then(|path| path.rsplit('/').next()).map(str::to_owned);
        tally.outcome
    }
}

/// The words a store answers where something is at a path already ([`PersonalTree::create_dir`]).
const ALREADY_THERE: &str = "already exists";

/// The file just written at `path`, under the `number`th name tried, and what is there.
async fn there(tree: &dyn PersonalTree, path: String, number: u32) -> Became {
    let content = tree.content_id(&path).await.ok().flatten();
    Became::There { path, content, beside: number > 1 }
}

#[cfg(test)]
mod tests {
    use super::super::outside::tests::opened_outside;
    use super::super::tests::{holding, Desk, Logged, Open, Tree, APP, OWN};
    use super::super::{accept, tell_of_the_count, Moves, Transfer};
    use super::*;
    use crate::daemon::db::transfers_db;
    use kotton_schemas::{CapabilityGrant, GrantDrive, FIRST_DRIVE_ID};
    use kotton_wire::runner::{RunnerPutBackAsk, RunnerTransfer, RunnerTransferAsk, RunnerTransferState};
    use std::time::Duration;

    fn on(kind: CapabilityKind, drive: &str, path: &str) -> CapabilityGrant {
        CapabilityGrant::vfs(kind, GrantDrive::One(drive.into()), path)
    }

    fn all() -> Vec<CapabilityGrant> {
        [CapabilityKind::Read, CapabilityKind::Write].map(|kind| CapabilityGrant::vfs(kind, GrantDrive::All, "/")).to_vec()
    }

    /// The first drive holding `here`, the other holding `there`, and the app holding `grants`, with the
    /// other drive told to it as 1.
    async fn between(here: Tree, there: Tree, grants: Vec<CapabilityGrant>) -> (Desk, Open) {
        let desk = Desk { files: Arc::new(here), own: Arc::new(there), ..Default::default() };
        let mut open = Open::on(&desk).await;
        open.reach = PersonalReach::granting("ana", grants);
        assert_eq!(open.reach.number_of(OWN), 1);
        (desk, open)
    }

    fn ask(path: &str, folder: &str, removes: bool) -> RunnerTransferAsk {
        RunnerTransferAsk::Across { drive: 0, path: path.into(), into: 1, folder: folder.into(), removes }
    }

    async fn ran(desk: &Desk, open: &Open, ask: RunnerTransferAsk) -> RunnerTransferOutcome {
        open.asks(desk, true, ask).expect("the app is told").run(desk, &open.live, None).await;
        assert_eq!(transfers_db::recorded(&open.db, APP).await.unwrap(), None);
        open.outcome().await
    }

    fn crossing(transfer: &mut Transfer) -> &mut Crossing {
        match &mut transfer.asked {
            Some((_, Moves::Across(crossing))) => crossing,
            _ => panic!("it was refused"),
        }
    }

    /// A trip of three files, a folder in it and an empty one.
    fn a_trip() -> Tree {
        let tree = holding(&[("/trip/a", b"one"), ("/trip/b", b"two"), ("/trip/day/c", b"three"), ("/other", b"stays")]);
        tree.folders.lock().unwrap().extend(["/trip", "/trip/day", "/trip/empty"].map(String::from));
        tree
    }

    const A_TRIP: [&str; 4] = ["/other", "/trip/a", "/trip/b", "/trip/day/c"];

    fn counts(outcome: &RunnerTransferOutcome) -> (u32, u32, u32, bool) {
        (outcome.copied, outcome.kept_both, outcome.left_out_count, outcome.removed)
    }

    /// Nothing of a copy is in `tree`, and nothing that was deleted is.
    fn assert_empty(tree: &Tree) {
        assert_eq!((tree.paths(), tree.folders.lock().unwrap().len(), tree.trash.lock().unwrap().len()), (vec![], 0, 0));
    }

    /// **An ask is refused, and nothing is read or written**: for each thing the app lacks, for one drive
    /// at both ends, for the whole of a drive, for Kotton's own record, for what is no folder, for the
    /// folder that was granted, and with no act of the person's.
    #[tokio::test]
    async fn an_ask_that_is_refused_copies_nothing_and_says_why() {
        use CapabilityKind::{Read, Write};
        let across = |drive, path: &str, into, folder: &str, removes| RunnerTransferAsk::Across {
            drive,
            path: path.into(),
            into,
            folder: folder.into(),
            removes,
        };
        let reads = || vec![on(Read, FIRST_DRIVE_ID, "/"), on(Write, OWN, "/")];
        for (grants, may_ask, asked) in [
            (all(), false, ask("/trip", "/", false)),
            (all(), true, across(0, "/trip", 0, "/", false)),
            (all(), true, across(0, "/trip", 0, "/new", true)),
            (all(), true, across(1, "/none", 1, "/", true)),
            (all(), true, across(0, "/trip", 7, "/", false)),
            (all(), true, across(7, "/trip", 1, "/", false)),
            (vec![on(Write, FIRST_DRIVE_ID, "/"), on(Write, OWN, "/")], true, ask("/trip", "/", false)),
            (vec![on(Read, FIRST_DRIVE_ID, "/"), on(Read, OWN, "/")], true, ask("/trip", "/", false)),
            (vec![on(Read, FIRST_DRIVE_ID, "/trip"), on(Write, OWN, "/in")], true, ask("/trip", "/in/../", false)),
            (reads(), true, ask("/trip", "/", true)),
            (all(), true, ask("/", "/", false)),
            (all(), true, ask("/.kept/x", "/", false)),
            (all(), true, ask("/trip", "/.kept", false)),
            (all(), true, ask("/trip", "/none", false)),
            (all(), true, ask("/trip", "/file", true)),
            (vec![on(Read, FIRST_DRIVE_ID, "/trip"), on(Write, FIRST_DRIVE_ID, "/trip"), on(Write, OWN, "/")], true, ask("/trip", "/", true)),
        ] {
            let what = format!("{asked:?}");
            let (desk, open) = between(a_trip(), holding(&[("/file", b"no folder")]), grants).await;
            open.asks(&desk, may_ask, asked).expect("the app is told").run(&desk, &open.live, None).await;
            let outcome = open.outcome().await;
            assert!(!outcome.picked && !outcome.removed && outcome.refused.is_some(), "{what}: {outcome:?}");
            assert_eq!((desk.files.paths(), desk.own.paths()), (A_TRIP.map(String::from).to_vec(), vec!["/file".into()]), "{what}");
        }
        // One that only reads copies.
        let (desk, open) = between(a_trip(), Tree::default(), reads()).await;
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", false)).await), (3, 0, 0, false));
        assert!(desk.raised.lock().unwrap().is_empty(), "a dialog was raised");
    }

    /// One that waits while it is read, asked for beside another ask.
    #[tokio::test]
    async fn a_second_transfer_is_refused_while_a_move_runs() {
        let tree = Tree { waits_at: Some("/film".into()), ..holding(&[("/film", &a_film()), ("/a", b"a")]) };
        let (desk, open) = between(tree, Tree::default(), all()).await;
        let moving = open.asks(&desk, true, ask("/film", "/", true)).unwrap();
        // It stands as running from the ask on.
        assert!(open.asks(&desk, true, ask("/a", "/", false)).is_none());
        let beside = async {
            desk.files.began.notified().await;
            assert!(open.asks(&desk, true, ask("/a", "/", false)).is_none());
            assert!(open.asks(&desk, true, RunnerTransferAsk::SavingOut { drive: 0, paths: vec!["/a".into()] }).is_none());
            let now = open.started.transfer_status(true).await;
            assert_eq!(now, moves(1));
            desk.files.go.notify_one();
        };
        tokio::join!(moving.run(&desk, &open.live, None), beside);
        assert_eq!(counts(&open.outcome().await), (1, 0, 0, true));
        assert_eq!((desk.files.paths(), desk.own.paths()), (vec!["/a".to_owned()], vec!["/film".to_owned()]));
    }

    /// The apps running, each writing what it is told to a file of its name in a folder.
    #[cfg(unix)]
    struct Hearing(tempfile::TempDir);

    #[cfg(unix)]
    impl Hearing {
        /// `started` runs as `app` and answers each word, the second and later ones only once
        /// [`Self::lets_answer`] where it `is_slow`.
        async fn runs(&self, open: &Open, app: &str, started: &Arc<Started>, is_slow: bool) {
            use crate::daemon::apps::desk_tests::an_instance_running;
            let (heard, may) = (self.0.path().join(app), self.0.path().join("may-answer"));
            let waits = format!("[ $(wc -l < '{0}') -lt 2 ] || while [ ! -e '{1}' ]; do sleep 0.01; done;", heard.display(), may.display());
            let waits = if is_slow { &waits } else { "" };
            let answer = r#"{"result":"message_handled","patches":[],"launches":[],"raises":[]}"#;
            let mut instance = an_instance_running(&format!("while read -r op; do echo \"$op\" >> '{}'; {waits} echo '{answer}'; done", heard.display()));
            (instance.started, instance.app_id) = (Arc::clone(started), app.to_owned());
            open.live.lock().await.insert(app.to_owned(), instance);
        }

        fn lets_answer(&self) {
            std::fs::write(self.0.path().join("may-answer"), "").unwrap();
        }

        /// How often `app` was told, always the same bytes.
        fn told(&self, app: &str) -> usize {
            let told = std::fs::read_to_string(self.0.path().join(app)).unwrap_or_default();
            let told: Vec<_> = told.split_inclusive('\n').filter(|line| line.ends_with('\n')).collect();
            assert!(told.iter().all(|line| line == &told[0] && line.contains("kotton:transfer-changed")), "{told:?}");
            told.len()
        }

        /// Until the app that asked was told so often.
        async fn hears(&self, times: usize) {
            let hears = async {
                while self.told(APP) < times {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), hears).await.expect("the app was not told");
        }
    }

    fn moves(files: u32) -> Option<RunnerTransfer> {
        Some(RunnerTransfer { direction: TransferDirection::MovingAcross, state: RunnerTransferState::Running { files } })
    }

    /// Bytes read and written in two pieces, the second of which can be waited at.
    fn a_film() -> Vec<u8> {
        vec![7; MAX_FILE_READ + 1]
    }

    /// What the app is answered in between is how many files are left, and after, how it ended. Another app
    /// of the same person's is told nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_app_is_told_as_a_folders_count_falls() {
        const ANOTHER: &str = "sh.kotton.another";
        let film = a_film();
        let here = Tree { waits_at: Some("/trip/b".into()), ..holding(&[("/trip/a", b"a"), ("/trip/b", &film), ("/trip/c", &film), ("/trip/d", b"d")]) };
        let there = Tree { waits_at: Some("/trip/c".into()), streams: true, ..Default::default() };
        here.folders.lock().unwrap().insert("/trip".into());
        let (desk, open) = between(here, there, all()).await;
        let hearing = Hearing(tempfile::tempdir().unwrap());
        let another = open.live.start(&desk, ANOTHER, Some("ana"), 0).unwrap();
        hearing.runs(&open, APP, &open.started, false).await;
        hearing.runs(&open, ANOTHER, &another, false).await;
        let mut moving = open.asks(&desk, true, ask("/trip", "/", true)).unwrap();
        crossing(&mut moving).landing.limits.whole = 1;
        let meanwhile = async {
            desk.files.began.notified().await;
            // Told that it began, and at once of the count.
            hearing.hears(2).await;
            assert_eq!(open.started.transfer_status(true).await, moves(3));
            let told = hearing.told(APP);
            desk.files.go.notify_one();
            desk.own.began.notified().await;
            hearing.hears(told + 1).await;
            assert_eq!(open.started.transfer_status(true).await, moves(2));
            desk.own.go.notify_one();
        };
        tokio::join!(moving.run(&desk, &open.live, None), meanwhile);
        assert_eq!(counts(&open.outcome().await), (4, 0, 0, true));
        assert_eq!(hearing.told(ANOTHER), 0, "an app that asked for nothing was told");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_move_of_one_file_is_told_at_its_start_and_its_end() {
        let here = Tree { waits_at: Some("/film".into()), ..holding(&[("/film", &a_film())]) };
        let (desk, open) = between(here, Tree::default(), all()).await;
        let hearing = Hearing(tempfile::tempdir().unwrap());
        hearing.runs(&open, APP, &open.started, false).await;
        let moving = open.asks(&desk, true, ask("/film", "/", true)).unwrap();
        let meanwhile = async {
            desk.files.began.notified().await;
            hearing.hears(1).await;
            // As long as a count would have been told in.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(open.started.transfer_status(true).await, moves(1));
            desk.files.go.notify_one();
        };
        tokio::join!(moving.run(&desk, &open.live, None), meanwhile);
        assert_eq!(counts(&open.outcome().await), (1, 0, 0, true));
        assert_eq!(hearing.told(APP), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_app_slow_to_answer_the_count_holds_up_no_file() {
        let here = Tree { waits_at: Some("/trip/b".into()), ..holding(&[("/trip/a", b"a"), ("/trip/b", &a_film()), ("/trip/c", b"c")]) };
        here.folders.lock().unwrap().insert("/trip".into());
        let (desk, open) = between(here, Tree::default(), all()).await;
        let hearing = Hearing(tempfile::tempdir().unwrap());
        hearing.runs(&open, APP, &open.started, true).await;
        let moving = open.asks(&desk, true, ask("/trip", "/", true)).unwrap();
        let meanwhile = async {
            desk.files.began.notified().await;
            hearing.hears(2).await;
            desk.files.go.notify_one();
            let moved = async {
                while !desk.files.paths().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), moved).await.expect("the files wait for the app");
            assert_eq!(hearing.told(APP), 2);
            hearing.lets_answer();
        };
        tokio::join!(moving.run(&desk, &open.live, None), meanwhile);
        assert_eq!(counts(&open.outcome().await), (3, 0, 0, true));
        assert_eq!(hearing.told(APP), 3, "its end is told once it answers");
    }

    /// A file each 10 ms: the first count at once, then each half second the one there is, and none once the
    /// files are done.
    #[tokio::test(start_paused = true)]
    async fn a_count_that_falls_fast_is_told_twice_a_second_at_most() {
        let (falls, left) = tokio::sync::watch::channel(0);
        let (began, seen) = (tokio::time::Instant::now(), left.clone());
        let told = std::sync::Mutex::new(Vec::new());
        let tell = || async { told.lock().unwrap().push((began.elapsed().as_millis(), *seen.borrow())) };
        let falling = async move {
            for left in (0..=120).rev() {
                falls.send_replace(left);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::join!(tell_of_the_count(tell, left), falling);
        let (at, counts): (Vec<_>, Vec<_>) = told.into_inner().unwrap().into_iter().unzip();
        assert_eq!(at.len(), 4, "{at:?}, {counts:?}");
        // The first is that it began, and what follows it the first count.
        assert!(at[1] <= 10 && at[1..].windows(2).all(|two| two[1] - two[0] >= 500), "{at:?}");
        assert!(counts[1..].windows(2).all(|two| two[0] > two[1]), "{counts:?}");
        assert!(began.elapsed() < Duration::from_millis(1300), "its end waited: {:?}", began.elapsed());
    }

    /// What the app is answered as each drive is packed is how many files are left.
    #[tokio::test]
    async fn the_count_left_is_of_all_the_files_and_then_of_none() {
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        let started = Arc::clone(&open.started);
        let left = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&left);
        *desk.own.at_pack.lock().unwrap() = Some(Box::new(move |_, _| seen.lock().unwrap().push(started.transfer.lock().unwrap().now.clone())));
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (3, 0, 0, true));

        assert_eq!(*left.lock().unwrap(), [moves(3), moves(0)]);
    }

    /// Written whole, streamed, and into a store that takes a large file only whole.
    #[tokio::test]
    async fn a_file_is_copied_and_has_the_content_id_it_had() {
        let film: Vec<u8> = (0..9 * 1024 * 1024).map(|n: u32| (n / 3) as u8).collect();
        for (streams, whole) in [(true, u64::MAX), (true, 1), (false, 1)] {
            let (desk, open) = between(holding(&[("/films/a.mov", &film), ("/empty", b"")]), Tree { streams, ..Default::default() }, all()).await;
            desk.own.folders.lock().unwrap().insert("/in".into());
            for (path, there) in [("/films/a.mov", "/in/a.mov"), ("/empty", "/in/empty")] {
                let mut transfer = open.asks(&desk, true, ask(path, "/in", false)).unwrap();
                crossing(&mut transfer).landing.limits.whole = whole;
                transfer.run(&desk, &open.live, None).await;
                assert_eq!(counts(&open.outcome().await), (1, 0, 0, false));
                let (was, is) = (desk.files.content_id(path).await.unwrap(), desk.own.content_id(there).await.unwrap());
                assert!(was.is_some() && was == is, "{path}, streamed over {whole}");
            }
            assert_eq!(desk.files.paths(), ["/empty", "/films/a.mov"]);
        }
        // One over the most a file may be is left out, and a move of it removes nothing.
        let (desk, open) = between(holding(&[("/a", b"four")]), Tree::default(), all()).await;
        let mut transfer = open.asks(&desk, true, ask("/a", "/", true)).unwrap();
        crossing(&mut transfer).landing.limits.streamed = 3;
        transfer.run(&desk, &open.live, None).await;
        let outcome = open.outcome().await;
        assert_eq!((counts(&outcome), outcome.left_out[0].why), ((0, 0, 1, false), LeftOutReason::TooLarge));
        assert_eq!(desk.files.paths(), ["/a"]);
    }

    /// Each way, from a page of one listing to the next.
    #[tokio::test]
    async fn a_folder_is_copied_with_what_is_in_it_and_its_empty_folders() {
        for removes in [false, true] {
            let (desk, open) = between(a_trip(), Tree::default(), all()).await;
            assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", removes)).await), (3, 0, 0, removes));
            assert_eq!(desk.own.paths(), A_TRIP[1..]);
            assert_eq!(Vec::from_iter(desk.own.folders.lock().unwrap().iter().cloned()), ["/trip", "/trip/day", "/trip/empty"]);
            for path in &A_TRIP[1..] {
                assert_eq!(desk.own.files.lock().unwrap()[*path], a_trip().files.lock().unwrap()[*path]);
            }
            assert_eq!(desk.files.paths().len(), if removes { 1 } else { 4 });
        }
        let many: Vec<(String, &[u8])> = (0..=MAX_FILE_LISTING).map(|n| (format!("/many/{n}"), &b"x"[..])).collect();
        let many: Vec<(&str, &[u8])> = many.iter().map(|(path, bytes)| (path.as_str(), *bytes)).collect();
        let (desk, open) = between(Tree::default(), holding(&many), all()).await;
        let back = RunnerTransferAsk::Across { drive: 1, path: "/many".into(), into: 0, folder: "/".into(), removes: true };
        assert_eq!(counts(&ran(&desk, &open, back).await), (MAX_FILE_LISTING as u32 + 1, 0, 0, true));
        assert_eq!((desk.files.paths().len(), desk.own.paths().len()), (MAX_FILE_LISTING + 1, 0));
    }

    /// One taken before, by a file or a folder, and one taken between the look for it and the write.
    #[tokio::test]
    async fn a_taken_name_is_kept_and_what_comes_in_is_name_2() {
        let there = || holding(&[("/a.txt", b"theirs"), ("/trip/a", b"theirs too")]);
        let (desk, open) = between(a_trip(), there(), all()).await;
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (3, 1, 0, true));
        assert_eq!(desk.own.paths(), ["/a.txt", "/trip (2)/a", "/trip (2)/b", "/trip (2)/day/c", "/trip/a"]);
        let (desk, open) = between(holding(&[("/a.txt", b"mine")]), there(), all()).await;
        assert_eq!(counts(&ran(&desk, &open, ask("/a.txt", "/", false)).await), (1, 1, 0, false));
        assert_eq!(desk.own.files.lock().unwrap()["/a.txt"], b"theirs");
        assert_eq!(desk.own.files.lock().unwrap()["/a (2).txt"], b"mine");

        for whole in [u64::MAX, 0] {
            let there = Tree { streams: true, lands_at: Some("/a.txt".into()), ..Default::default() };
            let (desk, open) = between(holding(&[("/a.txt", b"mine")]), there, all()).await;
            let mut transfer = open.asks(&desk, true, ask("/a.txt", "/", true)).unwrap();
            crossing(&mut transfer).landing.limits.whole = whole;
            transfer.run(&desk, &open.live, None).await;
            assert_eq!(counts(&open.outcome().await), (1, 1, 0, true));
            assert_eq!(desk.own.files.lock().unwrap()["/a.txt"], b"another's");
            assert_eq!(desk.own.files.lock().unwrap()["/a (2).txt"], b"mine");
        }
    }

    /// **The app is told the name the thing has where it went**, its own or `name (2)`, and no more of where
    /// that is. Where nothing of it is there, it is told none.
    #[tokio::test]
    async fn the_app_is_told_the_name_a_thing_was_kept_under() {
        let taken = || holding(&[("/in/a.txt", b"theirs"), ("/in/trip/a", b"theirs too")]);
        let free = || holding(&[("/in/else", b"theirs")]);
        for removes in [false, true] {
            for (there, thing, name) in [
                (free(), "/trip", "trip"),
                (taken(), "/trip", "trip (2)"),
                (free(), "/a.txt", "a.txt"),
                (taken(), "/a.txt", "a (2).txt"),
            ] {
                let from = holding(&[("/a.txt", b"mine"), ("/trip/a", b"one"), ("/trip/day/c", b"three")]);
                let (desk, open) = between(from, there, all()).await;
                assert_eq!(ran(&desk, &open, ask(thing, "/in", removes)).await.kept_as.as_deref(), Some(name), "{thing}, {removes}");
            }
        }
        for thing in ["/a.txt", "/none"] {
            let there = Tree { refuses: Some("/a.txt".into()), ..Default::default() };
            let (desk, open) = between(holding(&[("/a.txt", b"mine")]), there, all()).await;
            assert_eq!(ran(&desk, &open, ask(thing, "/", true)).await.kept_as, None, "{thing}");
        }
    }

    /// At the delete, the other drive holds every file with the id it had.
    #[tokio::test]
    async fn a_move_removes_only_after_every_content_id_matches() {
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        let (there, deletes) = (Arc::clone(&desk.own), Arc::new(std::sync::Mutex::new(0)));
        let counted = Arc::clone(&deletes);
        *desk.files.at_delete.lock().unwrap() = Some(Box::new(move || {
            *counted.lock().unwrap() += 1;
            let there = there.files.lock().unwrap();
            for path in &A_TRIP[1..] {
                assert!(there[*path] == a_trip().files.lock().unwrap()[*path], "{path} was not there at the delete");
            }
        }));
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (3, 0, 0, true));
        assert_eq!(*deletes.lock().unwrap(), 1, "it is removed in one step");
    }

    /// Of a file, and of one in a folder, the others of which are copied.
    #[tokio::test]
    async fn a_copy_whose_content_id_differs_removes_nothing_and_says_so() {
        for (thing, copied) in [("/other", 0), ("/trip", 2)] {
            let garbles = if thing == "/other" { "/other" } else { "/trip/b" };
            let (desk, open) = between(a_trip(), Tree { garbles: Some(garbles.into()), ..Default::default() }, all()).await;
            let outcome = ran(&desk, &open, ask(thing, "/", true)).await;
            assert_eq!(counts(&outcome), (copied, 0, 1, false));
            assert_eq!((outcome.left_out[0].path.as_str(), outcome.left_out[0].why), (garbles, LeftOutReason::NotReadable));
            assert_eq!(desk.files.paths(), A_TRIP);
            assert!(desk.files.trash.lock().unwrap().is_empty() && desk.own.trash.lock().unwrap().is_empty());
            assert_eq!(desk.own.paths().len(), copied as usize, "what is not what it was is not left there");
        }
    }

    /// Move the trip while `meanwhile` is done to its drive once all is copied, and hold that it stays.
    async fn stays(meanwhile: fn(&Tree)) -> Desk {
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        let here = Arc::clone(&desk.files);
        // The other drive is packed before the first file and after the last.
        *desk.own.at_pack.lock().unwrap() = Some(Box::new(move |_, packs| if packs == 1 { meanwhile(&here) }));
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (3, 0, 0, false));
        assert_eq!(desk.own.paths(), A_TRIP[1..]);
        assert!(desk.files.trash.lock().unwrap().is_empty());
        desk
    }

    #[tokio::test]
    async fn a_file_that_changed_while_it_moved_stays() {
        let desk = stays(|here| here.takes("/trip/a", b"ONE").unwrap()).await;
        assert_eq!((desk.files.paths(), &desk.files.files.lock().unwrap()["/trip/a"][..]), (A_TRIP.map(String::from).to_vec(), &b"ONE"[..]));
        // One that grew before it was read is not what was listed.
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        let here = Arc::clone(&desk.files);
        *desk.own.at_pack.lock().unwrap() = Some(Box::new(move |_, packs| if packs == 0 { here.takes("/trip/b", b"two more").unwrap() }));
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (2, 0, 1, false));
        assert_eq!((desk.files.paths().len(), desk.own.paths()), (4, vec!["/trip/a".to_owned(), "/trip/day/c".to_owned()]));
    }

    /// So does one a folder came into.
    #[tokio::test]
    async fn a_file_that_came_in_while_a_folder_moved_keeps_the_folder() {
        let desk = stays(|here| here.takes("/trip/day/new", b"new").unwrap()).await;
        assert_eq!(desk.files.paths().len(), 5);
        stays(|here| assert!(here.folders.lock().unwrap().insert("/trip/new".into()))).await;
    }

    #[tokio::test]
    async fn what_a_move_removed_is_in_its_own_drives_trash_and_is_put_back() {
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        assert!(ran(&desk, &open, ask("/trip", "/", true)).await.removed);
        assert_eq!(desk.files.paths(), ["/other"]);
        assert!(desk.own.trash.lock().unwrap().is_empty());
        let kept = desk.files.deleted().await.unwrap();
        assert_eq!(kept.len(), 3);
        let asks: Vec<_> = kept.into_iter().map(|file| RunnerPutBackAsk { id: file.id, other_name: None }).collect();
        desk.files.put_back(&asks).await.unwrap();
        assert_eq!(desk.files.paths(), A_TRIP);
    }

    /// While a file is read, while one is streamed, and after the last is written. An ask to stop where
    /// none runs, or one that is over, stops nothing. What was deleted from the same place before, and what another
    /// put in the folder meanwhile, are left.
    #[tokio::test]
    async fn a_stopped_move_leaves_nothing_where_it_was_going_and_everything_where_it_was() {
        let film = vec![7; MAX_FILE_READ + 1];
        for (reads, whole) in [(true, u64::MAX), (false, 0)] {
            let here = || holding(&[("/trip/a", b"one"), ("/trip/film", &film)]);
            let waits = |waits: bool| waits.then(|| "/trip/film".to_owned());
            let (here, there) = (Tree { waits_at: waits(reads), ..here() }, Tree { streams: true, waits_at: waits(!reads), ..Default::default() });
            let (desk, open) = between(here, there, all()).await;
            assert!(!open.started.stop_transfer(), "none was asked for");
            let mut transfer = open.asks(&desk, true, ask("/trip", "/", true)).unwrap();
            crossing(&mut transfer).landing.limits.whole = whole;
            let stopping = async {
                let waiting = if reads { &desk.files } else { &desk.own };
                waiting.began.notified().await;
                assert_eq!(desk.own.paths(), ["/trip/a"]);
                assert!(open.started.stop_transfer());
                waiting.go.notify_one();
            };
            tokio::join!(transfer.run(&desk, &open.live, None), stopping);
            let outcome = open.outcome().await;
            assert_eq!((counts(&outcome), outcome.cut_short, outcome.refused), ((0, 0, 2, false), false, None));
            assert_empty(&desk.own);
            assert_eq!((desk.files.paths().len(), desk.files.trash.lock().unwrap().len()), (2, 0));
            assert!(!open.started.stop_transfer(), "it is over");
        }

        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        desk.own.trash.lock().unwrap().push(("before".into(), "/trip/a".into(), b"theirs".to_vec()));
        let started = Arc::clone(&open.started);
        *desk.own.at_pack.lock().unwrap() = Some(Box::new(move |there, packs| {
            if packs == 1 {
                there.takes("/trip/day/theirs", b"theirs").unwrap();
                assert!(started.stop_transfer());
            }
        }));
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (0, 0, 3, false));
        assert_eq!((desk.own.paths(), desk.files.paths()), (vec!["/trip/day/theirs".to_owned()], A_TRIP.map(String::from).to_vec()));
        assert_eq!(desk.own.trash.lock().unwrap().iter().map(|(id, ..)| id.clone()).collect::<Vec<_>>(), ["before"]);
    }

    /// So does a file that does not read.
    #[tokio::test]
    async fn a_write_that_fails_takes_back_what_was_written() {
        for removes in [false, true] {
            let (desk, open) = between(a_trip(), Tree { refuses: Some("/trip/b".into()), ..Default::default() }, all()).await;
            let outcome = ran(&desk, &open, ask("/trip", "/", removes)).await;
            assert_eq!(counts(&outcome), (0, 0, 3, false));
            assert!(outcome.left_out.iter().any(|left| left.path == "/trip/b" && left.why == LeftOutReason::NotWritten), "{outcome:?}");
            assert_empty(&desk.own);
            assert_eq!((desk.files.paths(), desk.files.trash.lock().unwrap().len()), (A_TRIP.map(String::from).to_vec(), 0));
        }
        let (desk, open) = between(holding(&[("/trip/a", b"a"), ("/trip/torn", b"b")]), Tree::default(), all()).await;
        let outcome = ran(&desk, &open, ask("/trip", "/", true)).await;
        assert_eq!((counts(&outcome), outcome.left_out[1].why), ((0, 0, 2, false), LeftOutReason::NotReadable));
        assert_empty(&desk.own);
    }

    /// **A move of a file open in another program is refused**, by itself or in a folder, and a copy of
    /// it is not. One opened while the move ran stays where it was.
    #[tokio::test]
    async fn a_file_open_outside_is_not_moved() {
        for thing in ["/trip", "/trip/day/c"] {
            let (desk, open) = between(a_trip(), Tree::default(), all()).await;
            let kept = opened_outside(&open.started, FIRST_DRIVE_ID, "/trip/day/c");
            let outcome = ran(&desk, &open, ask(thing, "/", true)).await;
            assert_eq!(outcome.refused.as_deref(), Some(OPEN_OUTSIDE));
            assert!(desk.own.paths().is_empty());
            assert!(ran(&desk, &open, ask(thing, "/", false)).await.copied > 0);
            assert!(ran(&desk, &open, ask("/trip/a", "/", true)).await.removed, "one beside it moves");
            drop(kept);
            assert!(ran(&desk, &open, ask(thing, "/", true)).await.removed);
        }
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        let (started, kept) = (Arc::clone(&open.started), std::sync::Mutex::new(None));
        *desk.own.at_pack.lock().unwrap() =
            Some(Box::new(move |_, packs| if packs == 1 { *kept.lock().unwrap() = Some(opened_outside(&started, FIRST_DRIVE_ID, "/trip/a")) }));
        assert_eq!(counts(&ran(&desk, &open, ask("/trip", "/", true)).await), (3, 0, 0, false));
        assert_eq!(desk.files.paths(), A_TRIP);
    }

    /// **A content id is in no answer to the app, no frame of a transfer and no line of the log**: of a
    /// move that ended, one that found another content, one that was taken back and one that was refused.
    #[tokio::test]
    async fn no_frame_of_a_move_holds_a_content_id() {
        let (logged, _logging) = Logged::here();
        let mut told = String::new();
        for there in [
            Tree::default(),
            Tree { garbles: Some("/trip/b".into()), ..Default::default() },
            Tree { refuses: Some("/trip/b".into()), ..Default::default() },
            holding(&[("/file", b"no folder")]),
        ] {
            let folder = if there.paths().is_empty() { "/" } else { "/file" };
            let (desk, open) = between(a_trip(), there, all()).await;
            let asked = ask("/trip", folder, true);
            told += &(serde_json::to_string(&asked).unwrap() + &format!("{asked:?}"));
            open.asks(&desk, true, asked).unwrap().run(&desk, &open.live, None).await;
            let now = open.started.transfer_status(true).await.unwrap();
            told += &(serde_json::to_string(&now).unwrap() + &format!("{now:?}"));
        }
        assert!(told.contains("\"removed\":true") && told.contains("NotReadable"), "{told}");
        let logged = logged.said();
        for bytes in [&b"one"[..], b"two", b"three", b"other bytes"] {
            let id = super::super::tests::content_id(bytes);
            let digest = id.rsplit('-').next().unwrap();
            assert!(!told.contains(digest) && !logged.contains(digest), "{told}\n{logged}");
        }
    }

    /// **What ends the app ends its move, with what it had written left there, and it is told at its next
    /// start.** A grant of the app that ran out ends it too, and then the app is there to be told.
    #[tokio::test]
    async fn a_move_cut_short_is_recorded_and_removes_nothing() {
        for runs_out in [false, true] {
            let (desk, mut open) = between(a_trip(), Tree::default(), all()).await;
            if runs_out {
                open.reach = PersonalReach::until("ana", all(), crate::daemon::grant_check::now() + 1);
                assert_eq!((open.reach.number_of(FIRST_DRIVE_ID), open.reach.number_of(OWN)), (0, 1));
            }
            let started = Arc::clone(&open.started);
            *desk.own.at_pack.lock().unwrap() = Some(Box::new(move |_, packs| match (packs, runs_out) {
                (0, true) => std::thread::sleep(std::time::Duration::from_millis(2100)),
                (1, false) => started.closed.send_replace(()),
                _ => {}
            }));
            open.asks(&desk, true, ask("/trip", "/", true)).unwrap().run(&desk, &open.live, None).await;
            assert_eq!(transfers_db::recorded(&open.db, APP).await.unwrap(), Some(TransferDirection::MovingAcross));
            assert!(open.outcome().await.cut_short);
            assert_eq!((desk.files.paths(), desk.files.trash.lock().unwrap().len()), (A_TRIP.map(String::from).to_vec(), 0));
            assert_eq!(desk.own.paths().len(), if runs_out { 0 } else { 3 });
        }
    }

    /// An instance launched for nobody has no drive, so an ask of its is a runner's own.
    #[tokio::test]
    async fn an_ask_of_an_instance_for_nobody_is_an_error() {
        let (desk, open) = between(a_trip(), Tree::default(), all()).await;
        assert!(accept(&desk, &open.started, None, Some(&open.db), open.window, true, ask("/trip", "/", true)).is_err());
    }
}
