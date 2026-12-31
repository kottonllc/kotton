// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draining what the compositor tells us — the kuid → kuserd direction.
//!
//! ## Why this is a loop and not a dispatch arm
//!
//! These three messages are not `UserRequest` variants on kuserd's **named**
//! socket, from `kuid` acting as an ordinary authenticated client. They are
//! [`CompositorEvent`]s riding the pair kuserd hands kuid at spawn, so they
//! arrive on a channel rather than a connection, and there is no session to
//! resolve them against.
//!
//! That difference is the point, not an inconvenience. A session token names a
//! **user**, and a machine on its first boot has none — so a display server
//! that needed one could not run before anybody had logged in, and first run
//! would have nothing to draw on. Possession
//! of the handed descriptor is the authorisation here, and the compositor has
//! that from the moment it is forked.
//!
//! ## Which user an event belongs to
//!
//! [`user_db_for_compositor`](super::dispatch::user_db_for_compositor), which
//! takes the one loaded principal by name
//! ([`user_db_for_principal`](super::dispatch::user_db_for_principal)): the
//! single resident user — on a one-user node, the same user a session of kuid's
//! would name. No verb that requires a session reaches it (#428); this channel
//! has no session to hand on. With two users loaded it names nobody, and so do
//! the infer and records hosts built beside it (#432): a compositor cannot know
//! whose screen it is, so it opens neither person's database rather than guess.
//! Who is let in at the window is asked in [`front_door`](super::front_door), and the desk
//! started for them carries whom it is for.
//!
//! It is deliberately *not* read from the event. An `app_id` arriving over a
//! channel cannot vouch for whose app it is, and a compositor that could name
//! the owner of the surface it is reporting would be asserting something only
//! kuserd knows.
//!
//! ## Which app an event belongs to
//!
//! An event names a [`SurfaceHandle`](kotton_wire::SurfaceHandle) and nothing
//! else, and the app is resolved here, out of `SurfaceProxy`'s own record of
//! what it opened.
//!
//! So the rule is a property rather than a discipline. There is no `app_id`
//! on this channel for a future reader to reach for, and the only answer
//! available is the one this daemon wrote down itself. An event whose handle is
//! unknown — a surface already closed, or one this daemon never opened — is
//! dropped with a line saying so, because there is no instance it could belong
//! to.

use std::sync::Arc;

use kotton_app::daemon::started::OpenApps;
use kotton_wire::CompositorEvent;
use tokio::sync::mpsc;

use super::DeviceDaemon;

impl DeviceDaemon {
    /// Install the compositor's event sink and drain it for the daemon's life.
    ///
    /// Called once at startup, **before** any `kuid` is supervised, so an event
    /// from a compositor that starts quickly finds a sink rather than a warning.
    pub(super) fn start_compositor_events(self: &Arc<Self>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<CompositorEvent>();
        self.surface_proxy.on_event(tx);

        let this = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                this.handle_compositor_event(event).await;
            }
            tracing::info!("kuserd: compositor event stream ended");
        });
    }

    /// Which app holds the surface an event names, or `None` with a line saying
    /// why not.
    ///
    /// The whole of the handle→app translation, in one place so there is one
    /// answer. It reads `SurfaceProxy`'s map — this daemon's own record of what
    /// it opened — and never the frame, which carries nothing to read.
    fn owner_of(&self, handle: kotton_wire::SurfaceHandle, what: &str) -> Option<String> {
        let owner = self.surface_proxy.owner(handle);
        if owner.is_none() {
            // Ordinary during teardown: the window closed, the daemon dropped
            // the surface, and one more event was already in flight.
            tracing::debug!(surface = %handle, event = what, "kuserd: event for a surface nobody holds");
        }
        owner
    }

    async fn handle_compositor_event(self: &Arc<Self>, event: CompositorEvent) {
        match event {
            CompositorEvent::SurfaceInputEvent { handle, event } => {
                let Some(app_id) = self.owner_of(handle, "SurfaceInputEvent") else {
                    return;
                };
                self.compositor_input(app_id, handle, event).await;
            }
            CompositorEvent::SurfaceError { handle, reason } => {
                let Some(app_id) = self.owner_of(handle, "SurfaceError") else {
                    return;
                };
                if let Err(e) = kotton_app::daemon::apps::app_surface_error(
                    Arc::clone(&self.live_instances),
                    app_id,
                    reason,
                )
                .await
                {
                    tracing::warn!(error = %e, "kuserd: surface error not delivered to the guest");
                }
            }
            CompositorEvent::SurfaceClosed { handle } => {
                let Some(app_id) = self.owner_of(handle, "SurfaceClosed") else {
                    return;
                };
                // The surface is gone at the glass, so this daemon's record of
                // who held it goes too — `SurfaceProxy::close` covers the other
                // direction only.
                self.surface_proxy.forget(handle);
                let emptied = self.live_instances.forget(handle).await;
                // **The instance ends when its *last* surface does, not when any one of
                // them does.** An app may have several surfaces: tearing the runner down
                // when one closes would mean the person closes one window of the desktop
                // and the desktop exits, taking every other window with it.
                //
                // What is still true is the reason the teardown exists — the user dismissed
                // the app, and an instance that lingers is a process with nothing on screen
                // that only the next launch of the app would end. That is a statement about
                // an app with nothing left on screen, and that is what is checked here.
                let mut live = self.live_instances.lock().await;
                let held = live.get(&app_id).map(|instance| instance.surfaces());
                let gone = match held {
                    Some(held) => held.await.is_empty(),
                    // Nothing live to ask. One that was still starting ends here, under the lock
                    // its launch would keep it under, and is not kept; the grant sweep below
                    // runs whatever there was.
                    None => {
                        if let Some(starting) = emptied {
                            starting.end(&self.app_host()).await;
                        }
                        true
                    }
                };
                let dying = if gone { live.remove(&app_id) } else { None };
                drop(live);
                if !gone {
                    tracing::debug!(
                        %app_id,
                        surface = %handle,
                        "kuserd: a surface closed and the app still has others"
                    );
                    return;
                }
                // Whose instance it was, read before it is torn down: the
                // instance is the one record of whom it was launched for.
                let launched_for = dying.as_ref().and_then(|i| i.launched_for().map(str::to_owned));
                if let Some(mut instance) = dying {
                    kotton_app::daemon::apps::terminate_long_lived_instance(&mut instance).await;
                }
                // The instance exited, so its `while_open` grants end with it: a
                // later launch does not inherit them.
                self.sweep_while_open(&app_id, launched_for.as_deref()).await;
            }
            // **Recorded, and the designated app told to ask again.** The report is the
            // compositor saying what the app stack now holds, and the designated app reads
            // it when it asks for the window list. The handles are joined against this
            // daemon's own record of who holds what — `SurfaceProxy::windows` — so the
            // attribution in that list is the host's own words rather than anything that
            // travelled.
            //
            // *When* it asks matters. Asking only when it repaints, the dock would repaint
            // when the shell's own state changed — in the same breath as the click that
            // opened a window, before this report had arrived — and list the window before
            // last. So a report that moved the stack is followed by a nudge carrying
            // nothing; see [`Self::nudge_the_window_list`].
            CompositorEvent::WindowsChanged { windows } => {
                if self.surface_proxy.note_windows(windows) {
                    self.nudge_the_window_list().await;
                }
            }
            // **The person closed Kotton's window, so the daemon stops too.** The
            // compositor said what happened at the glass and this daemon decides what it
            // means.
            //
            // It carries no session, and no check would have anybody to tell apart:
            // possession of the handed descriptor is the authorisation on this channel
            // (see the module doc), and its only holder is the compositor this daemon
            // forked itself.
            //
            // [`DeviceDaemon::quit`] does not tear anything down — it ends
            // `serve`, and `run` performs the one ordered shutdown this daemon
            // has.
            CompositorEvent::QuitRequested => {
                tracing::info!("kuserd: the person closed Kotton's window");
                self.quit();
            }
            // **Never routed here.** `SurfaceProxy`'s reader hands a prompt's answer
            // straight to the door waiting on it, because that door is usually
            // being serviced *inside* an event this drain is still handling.
            // An answer that reached this arm had nobody waiting.
            CompositorEvent::PromptAnswered { id, .. } => {
                tracing::debug!(id, "kuserd: a prompt's answer reached the drain with no one waiting");
            }
            // Fulfilled where it is read, as a prompt's answer is.
            CompositorEvent::Picked { id, .. } => {
                tracing::debug!(id, "kuserd: a dialog's answer reached the drain with no one waiting");
            }
            CompositorEvent::OutsideAnswered { id, .. } => {
                tracing::debug!(id, "kuserd: an answer about a file to open outside reached the drain with no one waiting");
            }
            CompositorEvent::DriveCardAnswered { id, .. } => {
                tracing::debug!(id, "kuserd: an answer to a card about a drive reached the drain with no one waiting");
            }
        }
    }

    /// End `app_id`'s `while_open` grants, because its instance has closed.
    ///
    /// For the user the instance was launched for, when it was launched for
    /// somebody. Otherwise — no live instance (`live_instances` is keyed by
    /// `app_id` device-wide, so there was none for anyone), or one launched for
    /// nobody — in every loaded user's database. That fails closed and picks
    /// nobody: no instance of the app is live, so no person has a `while_open`
    /// grant of it that is still open. It never asks the compositor's
    /// one-loaded rule, which with two people loaded is nobody, and a sweep
    /// skipped is a grant that outlives its window (#432).
    ///
    /// A database that will not open (a locked account) is logged and left:
    /// its grants end at the app's next start, before that start reads them.
    pub(super) async fn sweep_while_open(&self, app_id: &str, launched_for: Option<&str>) {
        let whose = match launched_for {
            Some(user) => vec![user.to_owned()],
            None => self.users.ids(),
        };
        for user in whose {
            match super::dispatch::user_db_named(&self.runtime, &self.user_dbs, &self.base, &user).await {
                Ok(user_db) => {
                    let open = OpenApps { host: &self.app_host(), live: &self.live_instances, person: Some(&user) };
                    kotton_app::daemon::apps::app_closed(&open, &user_db, app_id).await
                }
                Err(e) => tracing::warn!(
                    %app_id, user_id = %user, error = %e,
                    "kuserd: could not open a user database to end an app's while-open grants"
                ),
            }
        }
    }

    /// **What was started for a person ends with them**, for the daemon's life: the desk and
    /// every app launched for somebody whose keys closed, by a lock or by their window's end,
    /// or who has no live session left.
    ///
    /// Woken by each close, and every
    /// [`LIVENESS_TICK`](super::streamed::LIVENESS_TICK) for a session that ran out.
    pub(super) fn start_ending_what_was_started_for_a_person(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut closes = this.gates.closes();
            let mut tick = tokio::time::interval(super::streamed::LIVENESS_TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = closes.changed() => {}
                    _ = tick.tick() => {}
                }
                closes.mark_unchanged();
                this.end_what_was_started_for_a_person(None).await;
            }
        });
    }

    /// End everything started for a person who has been closed since the last time this ran, or
    /// who is not in now, or who is `also`, an app that is still starting among it. When it
    /// returns, the close of each of their surfaces has been written to the compositor, and no
    /// app has been waited for
    /// ([`LiveInstances::end_what_is_over`](kotton_app::daemon::started::LiveInstances::end_what_is_over)).
    ///
    /// The front door runs it before every question it asks of nobody let in, for the person it
    /// had let in before, and before it starts a desk, so each comes after those closes. One at a
    /// time: a second caller waits for the first.
    ///
    /// An app that was answering a call is dropped at once, and is not asked for its
    /// `on-terminate`; one that was answering nothing is. Somebody who unlocks again at once has
    /// ended all the same.
    pub(super) async fn end_what_was_started_for_a_person(&self, also: Option<&str>) {
        let mut seen = self.closes_ended.lock().await;
        let now = self.gates.closes().borrow().clone();
        let is_over = |user: &str| {
            Some(user) == also
                || now.get(user) != seen.get(user)
                || !super::occupant_host::is_in(&self.sessions, &self.users, user)
        };
        let ended = self.live_instances.end_what_is_over(&self.app_host(), is_over).await;
        *seen = now;
        for one in ended {
            let (app_id, user) = (one.app_id(), one.person().unwrap_or_default());
            tracing::info!(%app_id, user_id = %user, "kuserd: the person it was started for is no longer in, so it ends");
        }
    }

    /// **The daemon's end of the compositor's pair** — where the platform's prompts are asked.
    /// Public for the in-process harness, which stands a fake desk on it where
    /// `supervise_kuid` would attach the real one; nothing a guest holds reaches it.
    pub fn desk(&self) -> &crate::surface_proxy::SurfaceProxy {
        &self.surface_proxy
    }

    /// The host that answers what the desk asks, about the person it was started for and
    /// while they are in.
    ///
    /// One builder for every call that lends it.
    pub fn occupant_host(&self) -> super::occupant_host::DaemonOccupantHost<'_> {
        super::occupant_host::occupant_host(
            &self.runtime,
            &self.users,
            &self.sessions,
            &self.base,
            &self.db,
            &self.user_dbs,
            &self.device_db,
            &self.connected_peers,
        )
    }

    /// What app lifecycle asks of this daemon, borrowed for one call.
    pub(super) fn app_host(&self) -> super::app_host::DaemonAppHost<'_> {
        super::app_host::DaemonAppHost {
            events: self.runtime.event_bus(),
            surface: &self.surface_proxy,
            runner: &self.runner,
            shipped_apps: &self.shipped_apps,
            runtime: &self.runtime,
            users: &self.users,
            record_stores: &self.record_stores,
            db: &self.db,
            device_db: &self.device_db,
            hand_overs: self.sync_engine.hand_over_signal(),
            engine: &self.sync_engine,
            home_hosts: &self.home_hosts,
            holding: &self.holding,
        }
    }

    /// Tell the desk its window list moved, so the dock asks again.
    ///
    /// The frame is a constant and the recipient is chosen by the daemon; both halves are
    /// [`app_windows_changed`](kotton_app::daemon::apps::app_windows_changed)'s. What is
    /// here is the lending: the repaint this causes is a render like any other, and a
    /// render may make the occupant's calls, so it is lent the same host an input event
    /// is. Lending none would turn a repaint into a screen of
    /// refusals.
    async fn nudge_the_window_list(self: &Arc<Self>) {
        let occupant = self.occupant_host();
        if let Err(e) = kotton_app::daemon::apps::app_windows_changed(
            &self.app_host(),
            Arc::clone(&self.live_instances),
            Some(&occupant),
        )
        .await
        {
            tracing::warn!(error = %e, "kuserd: the window-list nudge was not delivered");
        }
    }

    async fn compositor_input(
        self: &Arc<Self>,
        app_id: String,
        // The surface the compositor hit-tested. It is what found `app_id`
        // above, and it travels on to the guest so an app with two windows can
        // tell which one was clicked.
        surface: kotton_wire::SurfaceHandle,
        event: kotton_wire::ipc::types::InputEventPayload,
    ) {
        // Only a launch the guest raises reads these: what the desk or an app starts, it
        // starts for the person it was itself launched for, out of their database, and so it
        // ends with them. With no person's database open there is nothing to launch out of,
        // and `app_input_event` says so where it ignores them.
        let launched_for = {
            let live = self.live_instances.lock().await;
            live.get(&app_id).and_then(|i| i.launched_for().map(str::to_owned))
        };
        let user_db = match &launched_for {
            Some(user) => super::dispatch::user_db_named(&self.runtime, &self.user_dbs, &self.base, user).await,
            None => {
                super::dispatch::user_db_for_compositor(&self.runtime, &self.users, &self.user_dbs, &self.base).await
            }
        }
        .ok();

        // Lent for every input event, whichever app it reaches, and answered only for the
        // instance the daemon started as the desk.
        let occupant = self.occupant_host();

        let delivered = kotton_app::daemon::apps::app_input_event(
            &self.app_host(),
            user_db.as_ref(),
            &self.base,
            Arc::clone(&self.live_instances),
            app_id.clone(),
            surface,
            event,
            launched_for,
            Some(&occupant),
        )
        .await;
        match delivered {
            // On a task of its own: this is the drain, and every other window's input is behind it.
            Ok((_, asks)) if !asks.is_empty() => {
                let this = Arc::clone(self);
                tokio::spawn(async move {
                    asks.run(&this.app_host(), &this.live_instances, Some(&this.occupant_host())).await;
                });
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "kuserd: input event failed"),
        }
    }
}
