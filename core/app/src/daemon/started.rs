// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the daemon has started and not ended, from before a runner answers its launch until the
//! last surface it held is closed.
//!
//! Ending what was started for a person waits on no app. An instance is kept in a map whose lock
//! is held for as long as the app takes to answer, so whom it is for, the surfaces it holds and
//! whether it is over are kept beside it, in [`Started`], and are read and changed without that
//! lock. An app that is still starting has a [`Started`] and no instance yet.

use super::apps::{terminate_long_lived_instance, AppHost, LongLivedInstance};
use kotton_wire::{SurfaceHandle, SurfaceSpec};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::{Arc, OnceLock};
use tokio::sync::{watch, MappedMutexGuard, Mutex, MutexGuard, OwnedMutexGuard};

/// Why nothing more is done for a start that is over.
const OVER: &str = "it has ended: its window was closed, or the person it was started for is not in";

/// One start of an app, or of the desk.
pub struct Started {
    app_id: String,
    person: Option<String>,
    /// Every surface it holds, launch surface first, or `None` once it is over: none is opened
    /// for it after that. Held while one is opened or closed, so that an end closes every one.
    ///
    /// The cap on an instance's surfaces ([`kotton_wire::MAX_SURFACES_PER_INSTANCE`]) is counted
    /// here. The runner holds no count and is not trusted with one.
    surfaces: Mutex<Option<Vec<SurfaceHandle>>>,
    /// The surface counted for a start nobody opened one for ([`Self::hold_unshown`]).
    unshown: OnceLock<SurfaceHandle>,
    over: watch::Sender<bool>,
    gone: watch::Sender<bool>,
}

impl Started {
    pub(crate) fn new(app_id: &str, person: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            app_id: app_id.to_owned(),
            person: person.map(str::to_owned),
            surfaces: Mutex::new(Some(Vec::new())),
            unshown: OnceLock::new(),
            over: watch::Sender::new(false),
            gone: watch::Sender::new(false),
        })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Whom it was started for, or `None` for nobody.
    pub fn person(&self) -> Option<&str> {
        self.person.as_deref()
    }

    /// Whether it has been ended ([`Self::end`]).
    pub(crate) fn is_over(&self) -> bool {
        *self.over.borrow()
    }

    pub(crate) fn why_over(&self) -> io::Error {
        io::Error::other(format!("{}: {OVER}", self.app_id))
    }

    /// `work`, unless this ends first. `work` is dropped where it does, so it is a read or a
    /// write of the runner's own pipes, which nobody uses after.
    pub(crate) async fn unless_over<T>(&self, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut over = self.over.subscribe();
        tokio::select! {
            biased;
            _ = over.wait_for(|over| *over) => Err(self.why_over()),
            done = work => done,
        }
    }

    /// Wait until its runner has ended, however it did.
    pub async fn gone(&self) {
        // The sender is `self`'s, so the wait ends by the value alone.
        let _ = self.gone.subscribe().wait_for(|gone| *gone).await;
    }

    pub(crate) fn note_gone(&self) {
        self.gone.send_replace(true);
    }

    /// The surfaces it holds, to change. Refused once it is over.
    pub(crate) async fn held(&self) -> io::Result<MappedMutexGuard<'_, Vec<SurfaceHandle>>> {
        MutexGuard::try_map(self.surfaces.lock().await, Option::as_mut).map_err(|_| self.why_over())
    }

    /// Open `handle` for it, unless it is over.
    pub(crate) async fn open(&self, host: &dyn AppHost, handle: SurfaceHandle, spec: SurfaceSpec) -> io::Result<()> {
        let mut held = self.held().await?;
        held.push(handle);
        host.surface_open(handle, &self.app_id, spec).await;
        Ok(())
    }

    /// Count a surface it was started without: one that a message started is shown nothing, and
    /// is counted a surface as one that was launched is.
    pub(crate) async fn hold_unshown(&self) -> io::Result<()> {
        let handle = *self.unshown.get_or_init(SurfaceHandle::mint);
        self.held().await?.push(handle);
        Ok(())
    }

    /// A surface of its that is on screen, the launch surface where it still holds that.
    async fn window(&self) -> Option<SurfaceHandle> {
        let surfaces = self.surfaces.lock().await;
        surfaces.as_ref()?.iter().copied().find(|held| self.unshown.get() != Some(held))
    }

    /// End it: nothing it is asked is waited for, no surface is opened for it again, and each it
    /// held is closed before this returns. Its runner is not waited for.
    pub async fn end(&self, host: &dyn AppHost) {
        self.over.send_replace(true);
        for handle in self.surfaces.lock().await.take().unwrap_or_default() {
            host.surface_close(handle).await;
        }
    }
}

/// An app id, and whom it is asked for: `None` for nobody.
type AppAndPerson = (String, Option<String>);

/// Everything the daemon has started: each running instance under its app id, and the
/// [`Started`] of each, which is there before the instance is.
#[derive(Default)]
pub struct LiveInstances {
    instances: Mutex<HashMap<String, LongLivedInstance>>,
    started: std::sync::Mutex<Vec<Arc<Started>>>,
    /// A lock for each app and person a launch is opening now ([`Self::opening`]).
    opening: std::sync::Mutex<HashMap<AppAndPerson, Arc<Mutex<()>>>>,
}

impl LiveInstances {
    /// The running instances, waiting for whatever one of them is answering. None in it is over:
    /// one that is leaves here, its runner ended on a task of its own.
    pub async fn lock(&self) -> MutexGuard<'_, HashMap<String, LongLivedInstance>> {
        let mut live = self.instances.lock().await;
        for (_, mut instance) in live.extract_if(|_, instance| instance.started.is_over()) {
            tokio::spawn(async move { terminate_long_lived_instance(&mut instance).await });
        }
        live
    }

    /// Held by a launch of `app_id` for `person` from its asking whether the app is open until its
    /// own window is. A launch of another app, or for somebody else, does not wait for it. `person`
    /// is as [`Self::window_of`] takes it: one whose keys are not loaded is `None`, as nobody is.
    pub(crate) async fn opening(&self, app_id: &str, person: Option<&str>) -> OwnedMutexGuard<()> {
        let theirs = {
            let mut opening = self.opening.lock().unwrap();
            // One that only this map knows of is held by no launch and waited for by none.
            opening.retain(|_, lock| Arc::strong_count(lock) > 1);
            Arc::clone(opening.entry((app_id.to_owned(), person.map(str::to_owned))).or_default())
        };
        theirs.lock_owned().await
    }

    /// Record a start of `app_id` for `person`, before anything of it runs or is shown.
    ///
    /// Refused for somebody whose keys are not loaded: a lock closes their keys and then ends
    /// what is recorded here, so a start on either side of it is refused or is ended.
    pub(crate) fn start(&self, host: &dyn AppHost, app_id: &str, person: Option<&str>) -> io::Result<Arc<Started>> {
        let new = Started::new(app_id, person);
        {
            let mut started = self.started.lock().unwrap();
            // One that only this list knows of, and that holds no surface, is ended already.
            started.retain(|one| Arc::strong_count(one) > 1 || one.surfaces.try_lock().is_ok_and(|held| held.as_ref().is_some_and(|held| !held.is_empty())));
            started.push(Arc::clone(&new));
        }
        if person.is_some_and(|person| !host.keys_loaded(person)) {
            new.over.send_replace(true);
            return Err(new.why_over());
        }
        Ok(new)
    }

    /// The window of the `app_id` that is open for `person`, or that is opening. One whose runner
    /// has ended is not open, whatever it left on screen.
    pub(crate) async fn window_of(&self, app_id: &str, person: Option<&str>) -> Option<SurfaceHandle> {
        let theirs: Vec<_> = {
            let started = self.started.lock().unwrap();
            let open = |one: &&Arc<Started>| {
                one.app_id == app_id && one.person() == person && !one.is_over() && !*one.gone.borrow()
            };
            started.iter().filter(open).cloned().collect()
        };
        for one in theirs {
            if let Some(window) = one.window().await {
                return Some(window);
            }
        }
        None
    }

    /// End everything started for a person `is_over` names, the desk among it and an app that is
    /// still starting too, and answer it. What was started for nobody is left.
    ///
    /// The close of each surface has been written when this returns, and no app is waited for:
    /// what one was answering is dropped, and its runner with it. One that was answering nothing
    /// is asked to end ([`terminate_long_lived_instance`]) on a task of its own.
    pub async fn end_what_is_over(self: &Arc<Self>, host: &dyn AppHost, is_over: impl Fn(&str) -> bool) -> Vec<Arc<Started>> {
        let ended: Vec<_> = self
            .started
            .lock()
            .unwrap()
            .extract_if(.., |one| one.person().is_some_and(&is_over))
            .collect();
        // All of them first, so that none opens another surface while the others' are closed.
        for one in &ended {
            one.over.send_replace(true);
        }
        for one in &ended {
            one.end(host).await;
        }
        if !ended.is_empty() {
            let live = Arc::clone(self);
            tokio::spawn(async move { drop(live.lock().await) });
        }
        ended
    }

    /// Forget a surface the person closed, and answer what held it and holds no other now.
    pub async fn forget(&self, handle: SurfaceHandle) -> Option<Arc<Started>> {
        let all = self.started.lock().unwrap().clone();
        for one in all {
            let mut surfaces = one.surfaces.lock().await;
            let Some(held) = surfaces.as_mut().filter(|held| held.contains(&handle)) else { continue };
            held.retain(|h| *h != handle);
            let holds_none = held.is_empty();
            drop(surfaces);
            return holds_none.then_some(one);
        }
        None
    }
}
