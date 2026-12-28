// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files of the computer's, copied into a folder of the person's.
//!
//! What the person picked is read here and nowhere else, and what lands in the tree is each file's
//! bytes and its name. A file is there whole under a name nothing had, or is not there.

use super::{numbered, Asked, Copied, Tally};
use crate::daemon::apps::{AppHost, PersonalTree, BYTES_BETWEEN_PACKS, FILES_BETWEEN_PACKS, MAX_FILE_READ};
use crate::daemon::started::Started;
use kotton_schemas::{is_one_name, is_the_record_of_what_is_kept};
use kotton_wire::ipc::{MAX_BUFFERED_FILE_BYTES, MAX_STREAMED_FILE_BYTES, STREAM_ABOVE_BYTES};
use kotton_wire::runner::{LeftOutReason, RunnerTransferOutcome};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _};
use std::path::Path;
use std::time::SystemTime;

/// How many numbers are tried for a name that is taken. Each asks the store, in a call that the app's
/// own wait behind.
const NUMBERS: u32 = 100;

/// Where files are brought to.
pub(super) struct Landing {
    /// The folder, as the store resolves it.
    pub(super) folder: String,
    /// The most bytes a path the app is to name may be.
    pub(super) longest_path: usize,
    pub(super) limits: Limits,
}

/// How much is written at a time, and the most one file may be.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    /// A file over this is streamed.
    pub(super) whole: u64,
    /// The most a file may be in a store that takes one only whole.
    pub(super) buffered: u64,
    pub(super) streamed: u64,
    /// What is written whole between two packing passes.
    pub(super) loose: Loose,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            whole: STREAM_ABOVE_BYTES,
            buffered: MAX_BUFFERED_FILE_BYTES,
            streamed: MAX_STREAMED_FILE_BYTES,
            loose: Loose { files: FILES_BETWEEN_PACKS, bytes: BYTES_BETWEEN_PACKS },
        }
    }
}

/// Files written whole and not packed.
#[derive(Clone, Copy, Default)]
pub(super) struct Loose {
    pub(super) files: usize,
    pub(super) bytes: u64,
}

impl Landing {
    /// The path of `name` in the folder, or `None` where the tree cannot hold it as one name there
    /// that the app could say.
    pub(super) fn at(&self, name: &str) -> Option<String> {
        let path = format!("{}/{name}", self.folder.trim_end_matches('/'));
        let holds = is_one_name(name)
            && !name.contains('\0')
            && path.len() <= self.longest_path
            && !is_the_record_of_what_is_kept(&path);
        holds.then_some(path)
    }

    /// The first path for `name` that nothing is at, of the numbers after `tried`, and its number.
    pub(super) async fn free(&self, tree: &dyn PersonalTree, name: &str, tried: u32) -> Result<(String, u32), LeftOutReason> {
        for number in tried + 1..=NUMBERS {
            let path = self.at(&numbered(name, number)).ok_or(LeftOutReason::NameNotUsable)?;
            match tree.kind(&path).await {
                Ok(None) => return Ok((path, number)),
                Ok(Some(_)) => {}
                Err(_) => return Err(LeftOutReason::NotWritten),
            }
        }
        Err(LeftOutReason::NameNotUsable)
    }
}

/// What was done, or answer that the file is left out and why.
macro_rules! or_left_out {
    ($done:expr) => {
        match $done {
            Ok(it) => it,
            Err(why) => return Some(Copied::LeftOut(why)),
        }
    };
}

impl Asked {
    /// Copy every file picked into the folder. `None` where what asked ended first.
    ///
    /// `dropped` were picked too, and have no name that can be written, so they are counted and
    /// not named.
    pub(super) async fn bring_all(
        &self,
        host: &dyn AppHost,
        started: &Started,
        into: &Landing,
        picked: &[std::path::PathBuf],
        dropped: u32,
    ) -> Option<RunnerTransferOutcome> {
        let mut tally = Tally::default();
        tally.outcome.left_out_count = dropped;
        // Nothing, until the first pass has packed what was there before.
        let mut loose = None;
        for from in picked {
            let name = from.file_name().and_then(|name| name.to_str()).unwrap_or_default();
            let copied = match tally.stopped {
                true => Copied::LeftOut(LeftOutReason::NotReached),
                false => self.bring(host, started, into, &mut loose, from, name).await?,
            };
            // The name, and no more of where it was.
            tally.add(name, copied);
        }
        Some(tally.outcome)
    }

    async fn bring(
        &self,
        host: &dyn AppHost,
        started: &Started,
        into: &Landing,
        loose: &mut Option<Loose>,
        from: &Path,
        name: &str,
    ) -> Option<Copied> {
        let limits = &into.limits;
        if self.has_ended(started) {
            return None;
        }
        if into.at(name).is_none() {
            return Some(Copied::LeftOut(LeftOutReason::NameNotUsable));
        }
        let from = from.to_owned();
        let mut source = or_left_out!(reading(move || Source::open(&from)).await);
        if source.size > limits.streamed {
            return Some(Copied::LeftOut(LeftOutReason::TooLarge));
        }
        if source.size > limits.whole {
            match self.stream(host, started, into, source, name).await? {
                Ok(copied) => return Some(copied),
                Err(back) => source = back,
            }
            if source.size > limits.buffered {
                return Some(Copied::LeftOut(LeftOutReason::TooLarge));
            }
        }

        let read = reading(move || {
            let whole = source.next(usize::MAX)?;
            source.is_as_it_was().then_some(whole).ok_or(LeftOutReason::NotReadable)
        });
        let whole = or_left_out!(read.await);
        let size = whole.len() as u64;
        let full = |loose: Loose| loose.files >= limits.loose.files || loose.bytes.saturating_add(size) > limits.loose.bytes;
        if loose.is_none_or(full) {
            // Not counted as a call of the app's, so that its own are answered meanwhile.
            let packed = match self.tree(host) {
                Some(tree) => tree.pack().await,
                None => Ok(()),
            };
            if let Err(e) = packed {
                tracing::warn!(app_id = %started.app_id(), error = %e, "files brought in were not packed");
            }
            *loose = Some(Loose::default());
        }
        let written = self.with_the_tree(host, started, |tree| async move {
            let mut tried = 0;
            loop {
                let (path, number) = into.free(&*tree, name, tried).await?;
                // `false` where something has taken it since.
                if tree.write_new(&path, &whole).await.map_err(|_| LeftOutReason::NotWritten)? {
                    return Ok(number > 1);
                }
                tried = number;
            }
        });
        let beside = or_left_out!(written.await?.unwrap_or(Err(LeftOutReason::NotWritten)));
        if let Some(loose) = loose {
            loose.files += 1;
            loose.bytes += size;
        }
        Some(Copied::whole(beside))
    }

    /// Write `source` a piece at a time, or hand it back where the store takes a file only whole.
    ///
    /// It is put there only where nothing is: another may have taken its name meanwhile, and then the
    /// file is written again under the next.
    async fn stream(&self, host: &dyn AppHost, started: &Started, into: &Landing, mut source: Source, name: &str) -> Option<Result<Copied, Source>> {
        let left_out = |why| Some(Ok(Copied::LeftOut(why)));
        let mut tried = 0;
        loop {
            let found = self.with_the_tree(host, started, |tree| async move { into.free(&*tree, name, tried).await }).await?;
            let (path, number) = match found.unwrap_or(Err(LeftOutReason::NotWritten)) {
                Ok(found) => found,
                Err(why) => return left_out(why),
            };
            let Some(tree) = self.tree(host) else { return left_out(LeftOutReason::NotWritten) };
            let mut sink = match tree.begin_write(&path).await {
                Ok(Some(sink)) => sink,
                Ok(None) => return Some(Err(source)),
                Err(_) => return left_out(LeftOutReason::NotWritten),
            };
            loop {
                let read = reading(move || source.next(MAX_FILE_READ).map(|piece| (source, piece)));
                let piece = match read.await {
                    Ok((back, piece)) => {
                        source = back;
                        piece
                    }
                    Err(why) => return left_out(why),
                };
                // At its end, or past where that was.
                if piece.is_empty() || source.read > source.size {
                    break;
                }
                let _answering = self.answering(started).await?;
                if sink.push(&piece).await.is_err() {
                    return left_out(LeftOutReason::NotWritten);
                }
            }
            if !source.is_as_it_was() {
                return left_out(LeftOutReason::NotReadable);
            }
            {
                let _answering = self.answering(started).await?;
                // A folder made there meanwhile has the name too.
                let put = match tree.kind(&path).await {
                    Ok(None) => sink.commit().await,
                    taken => taken.map(|_| false),
                };
                match put {
                    Ok(true) => return Some(Ok(Copied::whole(number > 1))),
                    Ok(false) => tried = number,
                    Err(_) => return left_out(LeftOutReason::NotWritten),
                }
            }
            drop(sink);
            if source.again().is_err() {
                return left_out(LeftOutReason::NotReadable);
            }
        }
    }
}

/// Do `read` where it may wait on the computer's disk.
pub(super) async fn reading<T: Send + 'static>(read: impl FnOnce() -> Result<T, LeftOutReason> + Send + 'static) -> Result<T, LeftOutReason> {
    tokio::task::spawn_blocking(read).await.unwrap_or(Err(LeftOutReason::NotReadable))
}

/// A picked file, open, and what it was when it was opened.
pub(super) struct Source {
    file: File,
    pub(super) size: u64,
    modified: Option<SystemTime>,
    pub(super) read: u64,
}

impl Source {
    /// Open the file at `picked` itself: a link there is left out, and so is what is no ordinary
    /// file. A path that is not absolute names no place, and none is guessed for it.
    pub(super) fn open(picked: &Path) -> Result<Self, LeftOutReason> {
        let unread = |_| LeftOutReason::NotReadable;
        if !picked.is_absolute() {
            return Err(LeftOutReason::NotReadable);
        }
        let picked = kotton_common::fs::own_entry(picked);
        if !std::fs::symlink_metadata(&picked).map_err(unread)?.is_file() {
            return Err(LeftOutReason::NotAFile);
        }
        let file = open_itself(&picked).map_err(unread)?;
        let is = file.metadata().map_err(unread)?;
        if !is.is_file() {
            return Err(LeftOutReason::NotAFile);
        }
        Ok(Self { file, size: is.len(), modified: is.modified().ok(), read: 0 })
    }

    /// The next bytes, at most `most`, and none at the end. One byte past the size it had is the
    /// most that is read of it.
    pub(super) fn next(&mut self, most: usize) -> Result<Vec<u8>, LeftOutReason> {
        let left = (self.size + 1).saturating_sub(self.read).min(most as u64);
        let mut piece = Vec::with_capacity(left as usize);
        (&self.file).take(left).read_to_end(&mut piece).map_err(|_| LeftOutReason::NotReadable)?;
        self.read += piece.len() as u64;
        Ok(piece)
    }

    /// Whether what was read is all of the file, and it was not written meanwhile.
    pub(super) fn is_as_it_was(&self) -> bool {
        let now = self.file.metadata();
        self.read == self.size && now.is_ok_and(|now| now.len() == self.size && now.modified().ok() == self.modified)
    }

    /// Read it from its start again.
    pub(super) fn again(&mut self) -> io::Result<()> {
        self.read = 0;
        self.file.rewind()
    }
}

/// Open `path` and never what a link there names, put there since it was looked at. A pipe there is
/// not waited on.
#[cfg(unix)]
fn open_itself(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt as _;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    OpenOptions::new().read(true).custom_flags(flags.bits() as _).open(path)
}

/// Open `path` and never what a link there names, put there since it was looked at. What is there is
/// held first, so that nothing takes its name, and then opened as any reader opens it: a file a
/// cloud folder has yet to fetch is fetched for one that does.
#[cfg(windows)]
fn open_itself(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    /// `FILE_SHARE_READ | FILE_SHARE_WRITE`, without the share that lets it be renamed or deleted.
    const SHARED: u32 = 0x1 | 0x2;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`.
    const ITSELF: u32 = 0x0020_0000;
    let held = OpenOptions::new().read(true).share_mode(SHARED).custom_flags(ITSELF).open(path)?;
    if !held.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    File::open(path)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{holding, Desk, Logged, Open, Tree, APP, OWN};
    #[cfg(unix)]
    use super::super::transfers_db;
    use super::super::{Moves, NotShown, Picks, Transfer};
    use super::*;
    use crate::daemon::apps::PersonalReach;
    use kotton_schemas::{CapabilityGrant, CapabilityKind, GrantDrive};
    use kotton_wire::runner::{RunnerTransferAsk, RunnerTransferState, TransferDirection, LEFT_OUT_NAMED};
    #[cfg(unix)]
    use kotton_wire::ComputerPick;
    use std::path::PathBuf;
    use std::sync::Arc;

    /// A start of an app that ana lets write `folder`.
    async fn may_write(desk: &Desk, folder: &str) -> Open {
        let mut open = Open::on(desk).await;
        open.reach = PersonalReach::granting("ana", vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), folder)]);
        open
    }

    fn into(folder: &str) -> RunnerTransferAsk {
        RunnerTransferAsk::BringingIn { drive: 0, folder: folder.into() }
    }

    fn limits(transfer: &mut Transfer) -> &mut Limits {
        match &mut transfer.asked.as_mut().expect("it was taken").1 {
            Moves::Picked(Picks::In(into)) => &mut into.limits,
            _ => panic!("it brings nothing in"),
        }
    }

    /// A folder of the computer's with `files` in it, and where each is.
    fn computer(files: &[(&str, &[u8])]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let there = tempfile::tempdir().unwrap();
        let paths = files.iter().map(|(name, bytes)| {
            let path = there.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        });
        let paths = paths.collect();
        (there, paths)
    }

    fn picking(files: Tree, picks: Vec<PathBuf>) -> Desk {
        Desk { files: Arc::new(files), picks: Some(Ok(picks)), ..Default::default() }
    }

    fn left(outcome: &RunnerTransferOutcome) -> Vec<(&str, LeftOutReason)> {
        outcome.left_out.iter().map(|file| (file.path.as_str(), file.why)).collect()
    }

    /// **Each file picked is in the folder whole, or is not there and is said.** One over 16 MiB is
    /// streamed. A name that is taken, by a file or by a folder, stays as it was, and what comes in
    /// is beside it. A link is left out and not followed, and so is all that is no ordinary file.
    #[cfg(unix)]
    #[tokio::test]
    async fn what_is_picked_is_brought_in_whole_or_left_out_and_said() {
        let film: Vec<u8> = (0..17 * 1024 * 1024).map(|n: u32| (n / 3) as u8).collect();
        let (there, mut picks) = computer(&[
            ("a.txt", b"theirs"),
            ("trip", b"a file"),
            ("empty", b""),
            ("film.mov", &film),
            ("over.mov", &[&film[..], b"."].concat()),
            ("back\\slash", b"no name in the tree"),
        ]);
        let (_elsewhere, secret) = computer(&[("secret", b"not picked")]);
        std::os::unix::fs::symlink(&secret[0], there.path().join("link")).unwrap();
        std::fs::create_dir(there.path().join("folder")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(there.path().join("socket")).unwrap();
        // Written with a slash after it, a link is still itself.
        picks.extend(["link", "link/", "folder", "socket", "gone"].map(|name| there.path().join(name)));
        picks.push("not/absolute".into());

        let mut tree = holding(&[("/notes/a.txt", b"mine"), ("/notes/a (2).txt", b"mine too"), ("/notes/trip/day", b"1")]);
        tree.streams = true;
        let desk = Desk { dropped: 2, ..picking(tree, picks.clone()) };
        let open = may_write(&desk, "/notes").await;
        let mut transfer = open.asks(&desk, true, into("/notes")).unwrap();
        limits(&mut transfer).streamed = film.len() as u64;
        transfer.run(&desk, &open.live, None).await;

        use LeftOutReason::{NameNotUsable, NotAFile, NotReadable, TooLarge};
        let outcome = open.outcome().await;
        assert_eq!((outcome.picked, outcome.copied, outcome.kept_both, outcome.left_out_count), (true, 4, 2, 10));
        assert_eq!(
            left(&outcome),
            [
                ("over.mov", TooLarge),
                ("back\\slash", NameNotUsable),
                ("link", NotAFile),
                ("link", NotAFile),
                ("folder", NotAFile),
                ("socket", NotAFile),
                ("gone", NotReadable),
                ("absolute", NotReadable),
            ]
        );
        let held = desk.files.files.lock().unwrap().clone();
        assert_eq!(held.len(), 7, "{:?}", desk.files.paths());
        for (path, bytes) in [
            ("/notes/a.txt", &b"mine"[..]),
            ("/notes/a (2).txt", b"mine too"),
            ("/notes/a (3).txt", b"theirs"),
            ("/notes/trip/day", b"1"),
            ("/notes/trip (2)", b"a file"),
            ("/notes/empty", b""),
        ] {
            assert_eq!(held[path], bytes, "{path}");
        }
        assert!(held["/notes/film.mov"] == film, "the film is not as it was");
        assert!(picks[..6].iter().all(|path| path.exists()), "a file picked is not where it was");
        assert_eq!(desk.raised.lock().unwrap()[..], [(open.window, ComputerPick::Files, None)]);
        assert_eq!(transfers_db::recorded(&open.db, APP).await.unwrap(), None);
    }

    /// **What comes in lands in the drive it was asked through** and in no other, and through a number
    /// the app was never told nothing comes in.
    #[tokio::test]
    async fn an_import_lands_in_the_drive_asked_through() {
        let (_there, picks) = computer(&[("b", b"b")]);
        let desk = picking(Tree::default(), picks);
        let mut open = Open::on(&desk).await;
        let all = vec![CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::All, "/")];
        open.reach = PersonalReach::granting("ana", all);
        let ask = |drive| RunnerTransferAsk::BringingIn { drive, folder: "/in".into() };

        open.asks(&desk, true, ask(1)).expect("the app is told").run(&desk, &open.live, None).await;
        assert!(open.outcome().await.refused.is_some());
        assert!(desk.raised.lock().unwrap().is_empty(), "a dialog was raised for a drive it was not told of");

        let own = open.reach.number_of(OWN);
        open.asks(&desk, true, ask(own)).unwrap().run(&desk, &open.live, None).await;
        assert_eq!(open.outcome().await.refused, None);
        assert_eq!((desk.own.paths(), desk.files.paths()), (vec!["/in/b".to_owned()], vec![]));
    }

    /// No name makes a file where the tree cannot hold one or no app could say it: Kotton's own
    /// record, at the root, and a path longer than an app may pass.
    #[tokio::test]
    async fn a_name_the_tree_cannot_hold_is_left_out_by_itself() {
        let (_there, picks) = computer(&[(".kept", b"a"), ("b", b"b")]);
        let desk = picking(Tree::default(), picks.clone());
        let open = may_write(&desk, "/").await;
        open.asks(&desk, true, into("/")).unwrap().run(&desk, &open.live, None).await;
        assert_eq!(left(&open.outcome().await), [(".kept", LeftOutReason::NameNotUsable)]);
        assert_eq!(desk.files.paths(), ["/b"]);

        let deep = format!("/{}", "a".repeat(open.reach.longest_path(kotton_schemas::FIRST_DRIVE_ID) - 3));
        let (_there, picks) = computer(&[("b", b"b"), ("cc", b"c")]);
        let desk = picking(Tree::default(), picks);
        let open = may_write(&desk, "/").await;
        open.asks(&desk, true, into(&deep)).unwrap().run(&desk, &open.live, None).await;
        assert_eq!(left(&open.outcome().await), [("cc", LeftOutReason::NameNotUsable)]);
        assert_eq!(desk.files.paths(), [format!("{deep}/b")]);
    }

    /// **A name taken between the look for it and the write stays as it was**, and what comes in is
    /// beside it, whether it is written whole or streamed.
    #[tokio::test]
    async fn a_name_taken_after_it_was_looked_for_stays_as_it_was() {
        for whole in [u64::MAX, 0] {
            let (_there, picks) = computer(&[("a", b"theirs")]);
            let tree = Tree { streams: true, lands_at: Some("/notes/a".into()), ..Default::default() };
            let desk = picking(tree, picks);
            let open = may_write(&desk, "/notes").await;
            let mut transfer = open.asks(&desk, true, into("/notes")).unwrap();
            limits(&mut transfer).whole = whole;
            transfer.run(&desk, &open.live, None).await;
            let outcome = open.outcome().await;
            assert_eq!((outcome.copied, outcome.kept_both, outcome.left_out_count), (1, 1, 0));
            assert_eq!(desk.files.paths(), ["/notes/a", "/notes/a (2)"]);
            let held = desk.files.files.lock().unwrap();
            assert_eq!((&held["/notes/a"][..], &held["/notes/a (2)"][..]), (&b"another's"[..], &b"theirs"[..]));
        }
    }

    /// A name is looked for under so many numbers and no more, and then the file is left out.
    #[tokio::test]
    async fn a_name_taken_under_every_number_tried_is_left_out() {
        for (taken, comes_in) in [(NUMBERS - 1, true), (NUMBERS, false)] {
            let (_there, picks) = computer(&[("a", b"theirs")]);
            let there: Vec<_> = (1..=taken).map(|number| format!("/notes/{}", numbered("a", number))).collect();
            let there: Vec<_> = there.iter().map(|path| (path.as_str(), &b"mine"[..])).collect();
            let desk = picking(holding(&there), picks);
            let open = may_write(&desk, "/notes").await;
            open.asks(&desk, true, into("/notes")).unwrap().run(&desk, &open.live, None).await;
            let left_out = [("a", LeftOutReason::NameNotUsable)];
            assert_eq!(left(&open.outcome().await), left_out[usize::from(comes_in)..]);
            assert_eq!(desk.files.paths().len(), NUMBERS as usize);
        }
    }

    /// A store that takes a file only whole is given one up to what may be held in memory.
    #[tokio::test]
    async fn a_store_that_cannot_stream_takes_what_may_be_held_and_no_more() {
        let (_there, picks) = computer(&[("fits", &[1; 20]), ("over", &[2; 21])]);
        let desk = picking(Tree::default(), picks);
        let open = may_write(&desk, "/notes").await;
        let mut transfer = open.asks(&desk, true, into("/notes")).unwrap();
        (limits(&mut transfer).whole, limits(&mut transfer).buffered) = (10, 20);
        transfer.run(&desk, &open.live, None).await;
        assert_eq!(left(&open.outcome().await), [("over", LeftOutReason::TooLarge)]);
        assert_eq!(desk.files.files.lock().unwrap()["/notes/fits"], [1; 20]);
    }

    /// **A store that refuses stops the transfer**: that file is said not to be written, each later
    /// one not to be reached, whether the file is written whole or streamed.
    #[tokio::test]
    async fn a_store_that_refuses_stops_the_transfer() {
        let (_there, picks) = computer(&[("a", b"a"), ("b", b"b"), ("c", b"c"), ("d", b"d")]);
        for whole in [1, 0] {
            let tree = Tree { streams: true, refuses: Some("/notes/b".into()), ..Default::default() };
            let desk = picking(tree, picks.clone());
            let open = may_write(&desk, "/notes").await;
            let mut transfer = open.asks(&desk, true, into("/notes")).unwrap();
            limits(&mut transfer).whole = whole;
            transfer.run(&desk, &open.live, None).await;
            use LeftOutReason::{NotReached, NotWritten};
            let outcome = open.outcome().await;
            assert_eq!((outcome.copied, outcome.left_out_count), (1, 3));
            assert_eq!(left(&outcome), [("b", NotWritten), ("c", NotReached), ("d", NotReached)]);
            assert_eq!(desk.files.paths(), ["/notes/a"]);
        }
    }

    /// Files are packed as they come in: first what was there before, and then before more are
    /// loose than a listing opens. At most 64 of those left out are named.
    #[tokio::test]
    async fn no_more_is_loose_at_a_time_than_a_listing_opens() {
        let there = tempfile::tempdir().unwrap();
        let mut picks: Vec<_> = (0..25).map(|n| there.path().join(n.to_string())).collect();
        picks.iter().for_each(|path| std::fs::write(path, "small").unwrap());
        picks.extend((0..70).map(|n| there.path().join(format!("gone {n}"))));
        for loose in [Loose { files: 10, bytes: u64::MAX }, Loose { files: usize::MAX, bytes: 50 }] {
            let desk = picking(Tree { loose: (9, 9, 0).into(), ..Default::default() }, picks.clone());
            let open = may_write(&desk, "/notes").await;
            let mut transfer = open.asks(&desk, true, into("/notes")).unwrap();
            limits(&mut transfer).loose = loose;
            transfer.run(&desk, &open.live, None).await;
            assert_eq!(*desk.files.loose.lock().unwrap(), (5, 10, 3), "loose at the end, the most, and the packs");
            let outcome = open.outcome().await;
            assert_eq!((outcome.copied, outcome.left_out_count, outcome.left_out.len()), (25, 70, LEFT_OUT_NAMED));
        }
    }

    /// **A transfer in the middle of a file**: what has ended leaves the whole files and nothing of
    /// that one, and the app's next start is told once that it was cut short; a file written
    /// meanwhile is left out; and a name taken meanwhile stays as it was.
    #[tokio::test]
    async fn what_happens_in_the_middle_of_a_file_leaves_whole_files_only() {
        for way in ["the window closed", "the app was ended", "the file was written", "the name was taken"] {
            let film = vec![7; MAX_FILE_READ + 1];
            let (_there, picks) = computer(&[("a", b"a"), ("film", &film), ("b", b"b")]);
            let waits_at = Some("/notes/film".into());
            let desk = picking(Tree { streams: true, waits_at, ..Default::default() }, picks.clone());
            let open = may_write(&desk, "/notes").await;
            let mut transfer = open.asks(&desk, true, into("/notes")).unwrap();
            limits(&mut transfer).whole = 1;
            let meanwhile = async {
                desk.files.began.notified().await;
                assert_eq!(desk.files.paths(), ["/notes/a"]);
                let status = open.started.transfer_status(true).await.unwrap();
                assert_eq!((status.direction, status.state), (TransferDirection::BringingIn, RunnerTransferState::Running { files: 3 }));
                match way {
                    "the window closed" => drop(open.live.forget(open.window).await.expect("it was the last")),
                    "the app was ended" => open.started.end(&desk).await,
                    "the file was written" => std::fs::write(&picks[1], [&film[..], b"more"].concat()).unwrap(),
                    _ => desk.files.takes("/notes/film", b"another's").unwrap(),
                }
                desk.files.go.notify_one();
            };
            tokio::join!(transfer.run(&desk, &open.live, None), meanwhile);

            match way {
                "the file was written" => {
                    assert_eq!(left(&open.outcome().await), [("film", LeftOutReason::NotReadable)]);
                    assert_eq!(desk.files.paths(), ["/notes/a", "/notes/b"]);
                }
                "the name was taken" => {
                    let outcome = open.outcome().await;
                    assert_eq!((outcome.copied, outcome.kept_both, outcome.left_out_count), (3, 1, 0));
                    let held = desk.files.files.lock().unwrap();
                    assert!(held["/notes/film"] == b"another's" && held["/notes/film (2)"] == film);
                }
                _ => {
                    assert_eq!(desk.files.paths(), ["/notes/a"], "{way}");
                    for told in [true, false] {
                        let next = Started::new(APP, Some("ana"));
                        next.recall_transfer(&open.db).await;
                        let status = next.transfer_status(true).await;
                        let outcome = RunnerTransferOutcome { picked: true, cut_short: true, ..Default::default() };
                        let over = RunnerTransferState::Over { outcome };
                        let was = status.map(|status| (status.direction, status.state));
                        assert_eq!(was, told.then_some((TransferDirection::BringingIn, over)), "{way}");
                    }
                }
            }
        }
    }

    /// A file written while it is read is not one content, whatever size it has after.
    #[test]
    fn a_file_written_while_it_is_read_is_not_as_it_was() {
        let (_there, picks) = computer(&[("a", b"as it was")]);
        let read = |meanwhile: &dyn Fn(&File)| {
            let mut source = Source::open(&picks[0]).unwrap();
            source.next(2).unwrap();
            meanwhile(&OpenOptions::new().append(true).open(&picks[0]).unwrap());
            while !source.next(2).unwrap().is_empty() {}
            source.is_as_it_was()
        };
        assert!(read(&|_| {}));
        assert!(!read(&|file| file.set_modified(SystemTime::UNIX_EPOCH).unwrap()));
        assert!(!read(&|mut file| io::Write::write_all(&mut file, b", and more").unwrap()));
    }

    /// **An ask that is refused raises no dialog and says why**: at no act of the person's, outside
    /// the grant or with it for reading alone, into Kotton's own record, into a file, beside another
    /// transfer, and with the person's files closed. One pick of nothing brings nothing in, and nor
    /// does a dialog that could not be shown, which the app is told in words for the person.
    #[tokio::test]
    async fn an_ask_that_is_refused_raises_no_dialog() {
        let files = || Arc::new(holding(&[("/notes/a", b"a")]));
        let desk = Desk { files: files(), picks: Some(Err(NotShown::NoPicker)), ..Default::default() };
        let locked = Desk { files: files(), locked: true, ..Default::default() };
        let too_long = format!("/notes/{}", "a".repeat(5000));
        for (desk, granted, may_ask, folder) in [
            (&desk, "/notes", false, "/notes"),
            (&desk, "/notes", true, "/diary"),
            (&desk, "/notes", true, "/notes/..\\diary"),
            (&desk, "/notes", true, &too_long),
            (&desk, "/", true, "/.kept/here"),
            (&desk, "/notes", true, "/notes/a"),
            (&locked, "/notes", true, "/notes"),
        ] {
            let open = may_write(desk, granted).await;
            open.asks(desk, may_ask, into(folder)).expect("the app is told").run(desk, &open.live, None).await;
            assert!(desk.raised.lock().unwrap().is_empty(), "a dialog was raised for {folder}");
            let outcome = open.outcome().await;
            assert!(!outcome.picked && outcome.refused.is_some(), "{folder}: {outcome:?}");
        }
        // `Open::on` grants reading, and no writing.
        let open = Open::on(&desk).await;
        open.asks(&desk, true, into("/notes")).unwrap().run(&desk, &open.live, None).await;
        assert!(desk.raised.lock().unwrap().is_empty() && open.outcome().await.refused.is_some());

        let open = may_write(&desk, "/notes").await;
        open.asks(&desk, true, into("/notes")).unwrap().run(&desk, &open.live, None).await;
        assert_eq!(desk.raised.lock().unwrap().len(), 1);
        let refused = Some(NotShown::NoPicker.words().to_string());
        assert_eq!(open.outcome().await, RunnerTransferOutcome { refused, ..Default::default() });
        assert_eq!(desk.files.paths(), ["/notes/a"]);

        let desk = picking(Tree::default(), vec![]);
        let open = may_write(&desk, "/notes").await;
        let first = open.asks(&desk, true, into("/notes")).unwrap();
        assert!(open.asks(&desk, true, into("/notes")).is_none(), "a second was taken beside it");
        first.run(&desk, &open.live, None).await;
        assert_eq!(open.outcome().await, RunnerTransferOutcome::default());
        assert_eq!(desk.raised.lock().unwrap().len(), 1);
    }

    /// **Where a file was is in no line of the log, no answer to the app and no path of the tree**,
    /// where it came in, where it did not, and where the record of it could not be kept.
    #[tokio::test]
    async fn where_a_file_was_is_logged_nowhere_and_told_to_nobody() {
        const MARKER: &str = "a-place-of-theirs-7f3a";
        let (logged, _logging) = Logged::here();
        let computer = tempfile::tempdir().unwrap();
        let there = computer.path().join(MARKER);
        std::fs::create_dir(&there).unwrap();
        for name in ["a", "b"] {
            std::fs::write(there.join(name), name).unwrap();
        }
        let tree = Tree { refuses: Some("/notes/b".into()), ..Default::default() };
        let desk = picking(tree, ["gone", "a", "b"].map(|name| there.join(name)).to_vec());
        let open = may_write(&desk, "/notes").await;
        open.db.close().await;
        open.asks(&desk, true, into("/notes")).unwrap().run(&desk, &open.live, None).await;
        let told = serde_json::to_string(&open.started.transfer_status(true).await).unwrap();
        assert!(told.contains("\"path\":\"gone\"") && !told.contains(MARKER), "{told}");
        assert_eq!(desk.files.paths(), ["/notes/a"]);
        let logged = logged.said();
        assert!(logged.contains("a transfer was not recorded as under way"), "nothing was logged: {logged}");
        assert!(!logged.contains(MARKER), "{logged}");
    }
}
