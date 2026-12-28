// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the daemon has started and not ended, from before a runner answers its launch until the
//! last surface it held is closed.
//!
//! Ending what was started for a person waits on no app. An instance is kept in a map whose lock
//! is held for as long as the app takes to answer, so whom it is for, the surfaces it holds and
//! whether it is over are kept beside it, in [`Started`], and are read and changed without that
//! lock. An app that is still starting has a [`Started`] and no instance yet.
//!
//! A grant taken back ends its app the same way ([`OpenApps::taking_back`]).

use super::apps::{terminate_long_lived_instance, AppHost, LongLivedInstance};
use super::transfers::outside::{CutShort, Opens, Outside};
use super::transfers::Standing;
use kotton_wire::{SurfaceHandle, SurfaceSpec};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tokio::sync::{watch, MappedMutexGuard, Mutex, MutexGuard};

/// Why nothing more is done for a start that is over.
const OVER: &str =
    "it has ended: its window was closed, a grant of it was taken back, or the person it was started for is not in";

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
    /// Held while a call of its for the person's files is answered ([`Self::answering`]).
    answering: Mutex<()>,
    over: watch::Sender<bool>,
    gone: watch::Sender<bool>,
    /// Changed when the last window it had on screen closes ([`Self::note_closed`]).
    pub(super) closed: watch::Sender<()>,
    pub(super) transfer: std::sync::Mutex<Standing>,
    pub(super) outside: std::sync::Mutex<Outside>,
    /// Where opens of the app's that were cut short before it started are recorded, until it asks.
    pub(super) cut_short: std::sync::Mutex<Option<CutShort>>,
    /// Every file open outside, which this is a part of ([`LiveInstances::outside`]).
    pub(super) opens: Arc<Opens>,
}

impl Started {
    #[cfg(test)]
    pub(crate) fn new(app_id: &str, person: Option<&str>) -> Arc<Self> {
        Self::beside(app_id, person, Arc::default())
    }

    fn beside(app_id: &str, person: Option<&str>, opens: Arc<Opens>) -> Arc<Self> {
        Arc::new(Self {
            app_id: app_id.to_owned(),
            person: person.map(str::to_owned),
            surfaces: Mutex::new(Some(Vec::new())),
            unshown: OnceLock::new(),
            answering: Mutex::new(()),
            over: watch::Sender::new(false),
            gone: watch::Sender::new(false),
            closed: watch::Sender::new(()),
            transfer: Default::default(),
            outside: Default::default(),
            cut_short: Default::default(),
            opens,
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

    /// Wait until it has been ended.
    pub(crate) async fn until_over(&self) {
        let _ = self.over.subscribe().wait_for(|over| *over).await;
    }

    pub(crate) fn is_gone(&self) -> bool {
        *self.gone.borrow()
    }

    /// Note that a surface of its closed and left `held`. A transfer ends with the last window.
    pub(crate) fn note_closed(&self, held: &[SurfaceHandle]) {
        if held.iter().all(|one| self.unshown.get() == Some(one)) {
            self.closed.send_replace(());
        }
    }

    pub(crate) fn note_gone(&self) {
        self.gone.send_replace(true);
    }

    /// The surfaces it holds, to change. Refused once it is over.
    pub(crate) async fn held(&self) -> io::Result<MappedMutexGuard<'_, Vec<SurfaceHandle>>> {
        MutexGuard::try_map(self.surfaces.lock().await, Option::as_mut).map_err(|_| self.why_over())
    }

    /// Hold while a call of its for the person's files is answered. Refused once it is over, so
    /// whoever ends it and then waits for this finds nothing it asked for still being done.
    pub(crate) async fn answering(&self) -> io::Result<MutexGuard<'_, ()>> {
        let answering = self.answering.lock().await;
        if self.is_over() { Err(self.why_over()) } else { Ok(answering) }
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

/// Everything the daemon has started: each running instance under its app id, and the
/// [`Started`] of each, which is there before the instance is.
#[derive(Default)]
pub struct LiveInstances {
    instances: Mutex<HashMap<String, LongLivedInstance>>,
    started: std::sync::Mutex<Vec<Arc<Started>>>,
    /// How many times a grant of each app was taken back by each person, counted with
    /// [`Self::started`] held ([`Self::taken_back`]).
    taken_back: std::sync::Mutex<HashMap<(String, Option<String>), u64>>,
    /// Held by a launch from its asking whether its app is open until its own window is.
    pub(crate) opening: Arc<Mutex<()>>,
    /// The files apps have open outside. One does not end with its app's window, so it is not the
    /// [`Started`]'s.
    outside: Arc<Opens>,
}

impl LiveInstances {
    /// Nothing started yet, where a file an app opens outside is copied under `base`.
    pub fn copying_outside_under(base: &Path) -> Self {
        Self::with(Opens::under(base))
    }

    pub(crate) fn with(opens: Opens) -> Self {
        Self { outside: Arc::new(opens), ..Default::default() }
    }

    /// Remove the copies of files open outside that an earlier daemon left, unread. Whether none is
    /// left: a program may still hold one.
    pub async fn remove_copies_left_outside(&self) -> bool {
        self.outside.sweep().await
    }

    /// [`Self::remove_copies_left_outside`], again and again until none is left.
    pub async fn keep_removing_copies_left_outside(&self) {
        self.outside.sweep_until_clear().await
    }

    /// Look once more at every file `person` has open outside, and bring back each save that has
    /// finished. Their keys are there still, and are closed after this. It returns within two seconds,
    /// however many files there are and whatever a program does.
    pub async fn look_once_more_outside_of(&self, person: &str) {
        self.outside.look_once_more(|whose, _| whose == person).await
    }

    /// [`Self::look_once_more_outside_of`] everyone, within the same two seconds in all, for the daemon's
    /// own end.
    pub async fn look_once_more_outside(&self) {
        self.outside.look_once_more(|_, _| true).await
    }

    /// End every file `person` has open outside, with nothing more brought back: what was saved before
    /// is looked for ahead of this ([`Self::look_once_more_outside_of`]). Their keys are closed
    /// before this, so that none is opened after. The copy of each is removed when this returns, or a
    /// program holds it and its removal is tried again.
    pub async fn end_outside_of(&self, person: &str) {
        self.outside.end(|whose, _| whose == person).await
    }

    /// End every file open outside, for the daemon's own end, with nothing more brought back
    /// ([`Self::look_once_more_outside`] is before it). None is opened after.
    pub async fn end_all_outside(&self) {
        self.outside.end_all().await
    }

    /// The running instances, waiting for whatever one of them is answering. None in it is over:
    /// one that is leaves here, its runner ended on a task of its own.
    pub async fn lock(&self) -> MutexGuard<'_, HashMap<String, LongLivedInstance>> {
        let mut live = self.instances.lock().await;
        for (_, mut instance) in live.extract_if(|_, instance| instance.started.is_over()) {
            tokio::spawn(async move { terminate_long_lived_instance(&mut instance).await });
        }
        live
    }

    /// How many times a grant of `app_id` was taken back by `person`. Read before what the app
    /// holds is read, and given to [`Self::start`].
    pub(crate) fn taken_back(&self, app_id: &str, person: Option<&str>) -> u64 {
        let whose = (app_id.to_owned(), person.map(str::to_owned));
        self.taken_back.lock().unwrap().get(&whose).copied().unwrap_or(0)
    }

    /// Record a start of `app_id` for `person`, before anything of it runs or is shown.
    ///
    /// Refused where a grant of it was taken back since `as_of` ([`Self::taken_back`]), when what
    /// it would start with was read: a start on either side of a take-back is refused or is ended.
    ///
    /// Refused for somebody whose keys are not loaded: a lock closes their keys and then ends
    /// what is recorded here, so a start on either side of it is refused or is ended.
    pub(crate) fn start(&self, host: &dyn AppHost, app_id: &str, person: Option<&str>, as_of: u64) -> io::Result<Arc<Started>> {
        let new = Started::beside(app_id, person, Arc::clone(&self.outside));
        {
            let mut started = self.started.lock().unwrap();
            if self.taken_back(app_id, person) != as_of {
                new.over.send_replace(true);
                return Err(new.why_over());
            }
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
    /// is asked to end ([`terminate_long_lived_instance`]) on a task of its own. Each file of theirs
    /// open outside has ended too, with nothing more brought back ([`Opens::end`]).
    pub async fn end_what_is_over(self: &Arc<Self>, host: &dyn AppHost, is_over: impl Fn(&str) -> bool) -> Vec<Arc<Started>> {
        let ended = self.started.lock().unwrap().extract_if(.., |one| one.person().is_some_and(&is_over)).collect();
        let ended = self.end_each(host, ended).await;
        // Of an app whose window closed before, too.
        self.outside.end(|person, _| is_over(person)).await;
        ended
    }

    /// End every start of `app_id` for `person`, one that is still starting among them, as
    /// [`Self::end_what_is_over`] ends what it ends, and refuse each that read what it holds
    /// before this ([`Self::start`]). Nothing any of them asked of the person's files is still
    /// being done when this returns, and each file the app opened outside has ended, its last save brought
    /// back first ([`Opens::take_back`]).
    async fn end_the_app(self: &Arc<Self>, host: &dyn AppHost, app_id: &str, person: Option<&str>) {
        let ended = {
            let mut started = self.started.lock().unwrap();
            *self.taken_back.lock().unwrap().entry((app_id.to_owned(), person.map(str::to_owned))).or_default() += 1;
            started.extract_if(.., |one| one.app_id == app_id && one.person() == person).collect()
        };
        for one in self.end_each(host, ended).await {
            drop(one.answering.lock().await);
            tracing::info!(%app_id, "a grant of it was taken back, so it ends");
        }
        self.outside.take_back(|whose, app| Some(whose) == person && app == app_id).await;
    }

    /// End each of `ended`, and answer them.
    async fn end_each(self: &Arc<Self>, host: &dyn AppHost, ended: Vec<Arc<Started>>) -> Vec<Arc<Started>> {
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
            one.note_closed(held);
            let holds_none = held.is_empty();
            drop(surfaces);
            return holds_none.then_some(one);
        }
        None
    }
}

/// Where one person's apps are open.
#[derive(Clone, Copy)]
pub struct OpenApps<'a> {
    pub host: &'a dyn AppHost,
    pub live: &'a Arc<LiveInstances>,
    /// Whose, or `None` for what was started for nobody.
    pub person: Option<&'a str>,
}

impl OpenApps<'_> {
    /// Take back what `app_id` holds of this person's, by `write` in their database: **the one
    /// way a grant of an app is taken back.**
    ///
    /// An instance holds what it was started with, so every one of the app that is open for them
    /// ends and its windows close before this answers. The app's next opening holds what is left.
    /// Where the write fails nothing ends.
    pub async fn taking_back<T>(&self, app_id: &str, write: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let written = write.await?;
        self.live.end_the_app(self.host, app_id, self.person).await;
        Ok(written)
    }
}
