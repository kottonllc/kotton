// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files an app asks to have opened in the computer's own program for their kind.
//!
//! An ask comes with the answer to an input ([`accept`]), as one for a transfer does, and an open is
//! not a transfer: each goes on beside the other. What is held here is what may be asked, and what
//! the app is told of it, from memory. The working copy, the asking of the person and the bringing
//! back of a save are not built, so an ask that may be made is answered with [`NOT_YET`], and nothing
//! is written on the computer.

use super::{in_the_tree, tell_or_say, AppHost, LiveInstances, OccupantHost, PersonalReach, Started};
use kotton_schemas::CapabilityKind;
use kotton_wire::runner::{
    is_opened_outside, RunnerOutsideAsk, RunnerOutsideFile, RunnerOutsideState, OUTSIDE_CHANGED_FRAME, OUTSIDE_OPEN_MAX, OUTSIDE_TOLD_MAX,
};
use std::io;
use std::sync::Arc;

/// What an app is told of a file it may ask for, while nothing here opens one.
const NOT_YET: &str = "Kotton cannot open a file in another program yet. Export it instead.";

/// The files a start of an app asked to open outside, in the order it asked.
#[derive(Default)]
pub(crate) struct Outside(Vec<RunnerOutsideFile>);

impl Outside {
    /// Note `file` in place of what an earlier ask for it came to, and in place of the first that is
    /// over where [`OUTSIDE_TOLD_MAX`] are noted.
    fn note(&mut self, file: RunnerOutsideFile) {
        self.0.retain(|earlier| earlier.path != file.path);
        if self.0.len() >= OUTSIDE_TOLD_MAX {
            if let Some(over) = self.0.iter().position(|earlier| !earlier.is_open()) {
                self.0.remove(over);
            }
        }
        self.0.push(file);
    }
}

impl Started {
    /// The files it asked to open outside, as each stands.
    pub(crate) fn outside_status(&self) -> Vec<RunnerOutsideFile> {
        self.outside.lock().unwrap().0.clone()
    }
}

/// An ask the app is to be told of.
pub struct Ask {
    started: Arc<Started>,
}

/// Take an app's ask, or refuse it.
///
/// `may_ask` is whether the input this process sent was one the app may ask in. The sandbox host
/// refuses the same to the app first; what the runner sent is measured here whatever it says of
/// itself. `None` is an ask for a file that is open already, which stays as it is, and one whose
/// path is too long to note.
pub(crate) fn accept(
    host: &dyn AppHost,
    started: &Arc<Started>,
    reach: Option<&PersonalReach>,
    may_ask: bool,
    ask: RunnerOutsideAsk,
) -> io::Result<Option<Ask>> {
    let Some(reach) = reach else {
        return Err(io::Error::other(
            "an instance launched for nobody asked to open a file outside; its runner holds no file port, so \
             it emitted an ask it could not have been asked for",
        ));
    };
    if ask.path.len() > reach.longest_path() {
        tracing::warn!(app_id = %started.app_id(), "a file was asked for outside by a path over the limit; refused");
        return Ok(None);
    }
    let path = in_the_tree(&ask.path);
    let mut outside = started.outside.lock().unwrap();
    if outside.0.iter().any(|file| file.path == path && file.is_open()) {
        tracing::warn!(app_id = %started.app_id(), "a file open outside was asked for again; refused");
        return Ok(None);
    }
    let trouble = if !may_ask {
        "An app may ask to open a file in another program only when you click or press a key in its window."
    } else if !reach.allows(&CapabilityKind::Write, &path) {
        "This app may not change this file, so Kotton does not open it in another program. Export it instead."
    } else if !is_opened_outside(&path) {
        "Kotton does not open this kind of file in another program. Export it instead."
    } else if outside.0.iter().filter(|file| file.is_open()).count() >= OUTSIDE_OPEN_MAX {
        "Eight files are open outside Kotton. Close one first."
    } else if host.personal_tree(reach.person()).is_none() {
        "Your files are not open on this device."
    } else {
        NOT_YET
    };
    tracing::warn!(app_id = %started.app_id(), "a file was not opened outside: {trouble}");
    outside.note(RunnerOutsideFile {
        path,
        state: RunnerOutsideState::NotOpened,
        saves: 0,
        kept_before: false,
        beside: None,
        trouble: Some(trouble.to_owned()),
    });
    Ok(Some(Ask { started: Arc::clone(started) }))
}

impl Ask {
    /// Tell the app what came of it.
    pub(super) async fn run(self, host: &dyn AppHost, live: &LiveInstances, occupant: Option<&dyn OccupantHost>) {
        tell_or_say(host, live, &self.started, OUTSIDE_CHANGED_FRAME, occupant).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Desk, Open};
    use super::*;
    use kotton_schemas::CapabilityGrant;

    fn that_writes(path: &str) -> PersonalReach {
        PersonalReach::granting("ana", vec![CapabilityGrant::vfs(CapabilityKind::Write, path)])
    }

    fn asks(desk: &Desk, open: &Open, reach: &PersonalReach, may_ask: bool, path: &str) -> bool {
        accept(desk, &open.started, Some(reach), may_ask, RunnerOutsideAsk { path: path.into() }).unwrap().is_some()
    }

    fn standing(path: &str, state: RunnerOutsideState) -> RunnerOutsideFile {
        RunnerOutsideFile { path: path.into(), state, saves: 0, kept_before: false, beside: None, trouble: None }
    }

    /// **An ask is held to the input, to the grant, to the kind and to the person's files being open**,
    /// each by this process, and the app is told which it was. One that passes all of them opens
    /// nothing yet, and says so.
    #[tokio::test]
    async fn an_ask_is_held_to_the_input_the_grant_and_the_kind() {
        let desk = Desk::default();
        let locked = Desk { locked: true, ..Default::default() };
        let open = Open::on(&desk).await;
        let writes = that_writes("/notes");
        for (desk, reach, may_ask, path, why) in [
            (&desk, &writes, false, "/notes/a.pdf", "only when you click or press a key"),
            // Its own reach reads and does not write.
            (&desk, &open.reach, true, "/notes/a.pdf", "may not change this file"),
            (&desk, &writes, true, "/diary/a.pdf", "may not change this file"),
            (&desk, &writes, true, "/notes/..\\diary/a.pdf", "may not change this file"),
            (&desk, &writes, true, "/notes/a.exe", "this kind of file"),
            (&desk, &writes, true, "/notes/a.html", "this kind of file"),
            (&desk, &writes, true, "/notes", "this kind of file"),
            (&locked, &writes, true, "/notes/a.pdf", "not open on this device"),
            (&desk, &writes, true, "/notes/a.pdf", NOT_YET),
        ] {
            assert!(asks(desk, &open, reach, may_ask, path), "the app is told of {path}");
            let told = open.started.outside_status().pop().expect("it is noted");
            assert_eq!((told.path, told.state), (in_the_tree(path), RunnerOutsideState::NotOpened));
            assert!(told.trouble.as_ref().is_some_and(|words| words.contains(why)), "{path}: {:?}", told.trouble);
        }
        let noted = open.started.outside_status();
        assert_eq!(noted.iter().filter(|file| file.path == "/notes/a.pdf").count(), 1, "one file, one place in the list");

        let long = format!("/notes/{}.pdf", "a".repeat(writes.longest_path()));
        assert!(!asks(&desk, &open, &writes, true, &long));
        assert_eq!(open.started.outside_status(), noted);
        assert!(accept(&desk, &open.started, None, true, RunnerOutsideAsk { path: "/notes/a.pdf".into() }).is_err());
        assert!(desk.raised.lock().unwrap().is_empty(), "a dialog was raised");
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

        for already in ["/notes/0.pdf", "/notes/10.pdf", "/notes/trip/../10.pdf"] {
            assert!(!asks(&desk, &open, &writes, true, already), "{already}");
        }
        assert_eq!(open.started.outside_status(), files);
        let trouble = || open.started.outside_status().pop().unwrap().trouble.unwrap();
        assert!(asks(&desk, &open, &writes, true, "/notes/ninth.pdf"));
        assert!(trouble().starts_with("Eight files are open"), "{}", trouble());
        open.started.outside.lock().unwrap().0[0].state = Closed;
        assert!(asks(&desk, &open, &writes, true, "/notes/ninth.pdf"));
        assert_eq!(trouble(), NOT_YET);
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
        assert_eq!((&outside.0[0].path[..], &outside.0[1].path[..]), ("/open.pdf", "/6.pdf"));
    }
}
