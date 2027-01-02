// SPDX-License-Identifier: AGPL-3.0-or-later
//! The front door: what a person meets in Kotton's window before their desk.
//!
//! The daemon asks, on the compositor's prompt layer
//! ([`SurfaceProxy::ask`](crate::surface_proxy::SurfaceProxy::ask)), and no app is part of
//! it: until a person is unlocked the daemon starts no runner. On a device that holds nobody
//! it asks who they are, makes the one identity they answer with, and offers the words that
//! recover it. On a device that holds somebody it asks for their passphrase. From either, a
//! person with their words gets their identity back ([`get_it_back`](super::get_it_back)).
//! Then it starts the desk.
//!
//! The front door is walked each time a compositor attaches. A person let in stays let in
//! until their keys close or their session ends, so a compositor that starts again is drawn
//! the desk again and asks nothing. When either ends, the desk and what was started for them
//! end ([`compositor`](super::compositor)), and then the window asks again: the close of
//! every surface of theirs is written before the question is raised. A desk that ends while its
//! person is in is started again for them, and one that will not stay up is said in the window
//! to be none ([`DESK_STAYS`]), so a window has a desk or a question. A session opened
//! anywhere else, at the terminal, lets nobody in here. A question whose compositor went
//! before it was answered is asked again of the next one, and a question that could not be
//! asked is asked again of the same one after a short wait.
//!
//! The passphrase and the words cross between the daemon and the compositor and go nowhere
//! else. Neither is logged or written, and each is a
//! [`SecretText`](kotton_wire::ipc::SecretText), zeroed when it is dropped.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kotton_app::daemon::apps::AppHost as _;
use kotton_app::daemon::started::Started;
use kotton_app::daemon::transfers::drive_card::Ask;
use kotton_session::lock_policy::PinAttempt;
use kotton_session::service::tokens;
use kotton_wire::ipc::{unasked, SecretText, UserResponse};
use kotton_wire::{PlatformPrompt, PromptAnswer, UnlockRefusal, WelcomeRefusal};

use super::custody_window::Asking;
use super::get_it_back::Walked;
use super::{device_operator, handlers, AgentContext, DeviceDaemon};
use crate::device_users;

/// How long after a question is declined it is asked again, so that a compositor that
/// declines every question is not asked without pause.
pub(super) const ASKED_AGAIN_AFTER: Duration = Duration::from_millis(500);

/// How long after a question could not be asked the front door is walked again, while the
/// compositor that was to ask it is still attached.
const WALKED_AGAIN_AFTER: Duration = Duration::from_secs(2);

/// How long a desk stays up to count as one that does. A desk that ends sooner is started once
/// more, and where that one ends sooner too the window says there is none, so a desk that ends
/// as it starts is not started without pause.
const DESK_STAYS: Duration = Duration::from_secs(10);

/// The person the window let in.
#[derive(Clone)]
pub(super) struct Seat {
    pub(super) user_id: String,
    /// The session they were let in on. Once it ends, the window asks again.
    pub(super) token: String,
    /// How many times they had been closed when they were let in. Once they are closed again
    /// the window asks again, whoever has unlocked them since.
    pub(super) closes: u64,
    /// Whether the words are still to be offered: their identity was made here, and the
    /// offer has not been answered.
    pub(super) offer_words: bool,
    /// What they are to be told where they got their identity back here, until they have been.
    pub(super) came_back: Option<CameBack>,
}

/// What a person who got their identity back is told of the recovery.
#[derive(Clone, Copy)]
pub(super) struct CameBack {
    /// How many other sets of their words stopped working.
    pub(super) words_retired: u32,
    /// Whether it was from this computer alone, their host not having answered for the words.
    pub(super) alone: bool,
}

/// Why a walk of the front door stopped short of the desk.
pub(super) enum Stopped {
    /// A question could not be asked: no compositor is attached, the one attached could not
    /// raise it, or who to ask for could not be read.
    CannotAsk,
    /// The person let in is in no longer.
    SeatOver,
}

impl DeviceDaemon {
    /// Keep the front door for the daemon's life: walk it at every attach of a compositor,
    /// and again when the person it let in is in no longer.
    ///
    /// Waits for as long as none attaches, which on a headless device is always.
    pub(super) fn start_front_door(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let ctx = this.agent_context();
            let mut attachments = this.surface_proxy.attachments();
            let mut seat = None;
            let mut walked = 0;
            // How many desks in a row did not stay up.
            let mut short = 0;
            loop {
                if attachments.wait_for(|attached| *attached > 0).await.is_err() {
                    return;
                }
                walked = walked.max(*attachments.borrow_and_update());
                let next = attachments.wait_for(|attached| *attached > walked);
                let walk = this.walk_the_front_door(&ctx, &mut seat, short > 1).await;
                let before = std::mem::take(&mut short);
                match walk {
                    Ok((over, Some(desk))) => {
                        let up = Instant::now();
                        tokio::spawn(ask_about_what_was_recovered_from(ctx.clone(), over.user_id.clone(), Arc::clone(&desk)));
                        let ended = tokio::select! {
                            _ = next => false,
                            () = this.in_no_longer(&ctx, &over) => false,
                            () = desk.gone() => true,
                        };
                        if ended {
                            tracing::warn!(user_id = %over.user_id, "kuserd: the desk ended while its person is in");
                            desk.end(&this.app_host()).await;
                            if up.elapsed() < DESK_STAYS {
                                short = before + 1;
                            }
                        }
                    }
                    // It was said, and the person has answered: a desk is tried again.
                    Ok((over, None)) => tokio::select! {
                        _ = next => {}
                        () = this.in_no_longer(&ctx, &over) => {}
                        () = tokio::time::sleep(ASKED_AGAIN_AFTER) => {}
                    },
                    Err(Stopped::SeatOver) => {}
                    Err(Stopped::CannotAsk) if this.surface_proxy.is_attached().await => {
                        tokio::select! {
                            _ = next => {}
                            () = tokio::time::sleep(WALKED_AGAIN_AFTER) => {}
                        }
                    }
                    Err(Stopped::CannotAsk) => {
                        tracing::info!("kuserd: the window went before the front door was done; the next one is asked");
                        drop(next.await);
                    }
                }
            }
        });
    }

    /// Unlock `user_id` as the window does, for a suite whose daemon has no window.
    #[cfg(feature = "test-support")]
    pub async fn unlock_at_the_window(&self, user_id: &str, passphrase: &str) -> Result<String, String> {
        unlock(&self.agent_context(), user_id, passphrase).await.map_err(|(_, why)| why)
    }

    /// End every session but the one `token` names, as each ends when it runs out.
    #[cfg(feature = "test-support")]
    pub fn end_every_session_but(&self, token: &str) {
        self.sessions.write().unwrap().retain(|other, _| other == token);
    }

    /// Let somebody in, unless the person let in before still is, and start their desk, or say
    /// that there is none: without trying one where it `will_not_stay`.
    /// Answers whom it was started for, and the desk that was.
    async fn walk_the_front_door(
        &self,
        ctx: &AgentContext,
        seat: &mut Option<Seat>,
        will_not_stay: bool,
    ) -> Result<(Seat, Option<Arc<Started>>), Stopped> {
        let before = seat.take();
        let seat = seat.insert(match before {
            Some(before) if is_open(ctx, &before) => before,
            before => {
                let mut next = match self.let_somebody_in(ctx, before.as_ref()).await {
                    Ok(next) => next,
                    Err(stopped) => {
                        *seat = before;
                        return Err(stopped);
                    }
                };
                // An offer nobody answered is still to be made to the person it was for.
                if let Some(before) = before.filter(|before| before.user_id == next.user_id) {
                    next.offer_words |= before.offer_words;
                    next.came_back = next.came_back.or(before.came_back);
                }
                next
            }
        });
        if let Some(came_back) = seat.came_back {
            self.bring_things_back(ctx, seat, came_back).await?;
            seat.came_back = None;
        }
        if seat.offer_words {
            self.offer_the_words(ctx, seat).await?;
            seat.offer_words = false;
        }
        let desk = self.start_the_desk(ctx, seat, will_not_stay).await?;
        Ok((seat.clone(), desk))
    }

    pub(super) async fn ask(&self, prompt: PlatformPrompt) -> Result<Option<PromptAnswer>, Stopped> {
        self.surface_proxy.ask(prompt, None).await.map_err(|_| Stopped::CannotAsk)
    }

    /// Ask `prompt` for as long as this daemon has nobody loaded.
    pub(super) async fn ask_while_nobody_is_here(
        &self,
        ctx: &AgentContext,
        prompt: PlatformPrompt,
    ) -> Result<Option<PromptAnswer>, Stopped> {
        self.surface_proxy.ask_until(prompt, ctx.users.somebody()).await.map_err(|_| Stopped::CannotAsk)
    }

    /// Ask the person let in, for as long as they are in. What is asked next takes the place
    /// of a question they left up.
    pub(super) async fn ask_them(
        &self,
        ctx: &AgentContext,
        seat: &Seat,
        prompt: PlatformPrompt,
    ) -> Result<Option<PromptAnswer>, Stopped> {
        tokio::select! {
            biased;
            () = self.in_no_longer(ctx, seat) => Err(Stopped::SeatOver),
            answer = self.ask(prompt) => answer,
        }
    }

    /// Wait until the person let in is in no longer: read at each close of anybody, and every
    /// [`LIVENESS_TICK`](super::streamed::LIVENESS_TICK) for a session that ran out.
    async fn in_no_longer(&self, ctx: &AgentContext, seat: &Seat) {
        let mut closes = ctx.gates.closes();
        while is_open(ctx, seat) {
            let _ = tokio::time::timeout(super::streamed::LIVENESS_TICK, closes.changed()).await;
        }
    }

    /// Ask until somebody is in. Who is on the device is read before every question and
    /// again before anyone is made, so an identity made at another door is asked for its
    /// passphrase and a second is not made beside it. The welcome is up only while the device
    /// holds nobody: a person who comes by another door, as a join does, is asked for in its
    /// place. A person who is being taken off the device is asked for nothing: the next question
    /// waits for their removal ([`who_is_staying`]).
    ///
    /// Every question comes after the end of what was started for the person let in `before`,
    /// though a session of theirs opened elsewhere may live on: none is up over a desk.
    async fn let_somebody_in(&self, ctx: &AgentContext, before: Option<&Seat>) -> Result<Seat, Stopped> {
        let mut unwelcome = None;
        let mut shut = None;
        loop {
            let who = match who_is_staying(ctx).await {
                Ok(who) => who,
                // Not read as nobody: a welcome here would make a second person on a
                // device that holds one.
                Err(e) => {
                    tracing::error!(error = %e, "kuserd: who is on this device cannot be read, so the window asks nothing yet");
                    return Err(Stopped::CannotAsk);
                }
            };
            self.end_what_was_started_for_a_person(before.map(|b| b.user_id.as_str())).await;
            let let_in = match who {
                None => match self.ask_while_nobody_is_here(ctx, PlatformPrompt::Welcome { refused: unwelcome.take() }).await? {
                    Some(PromptAnswer::AnotherWay) => match self.get_it_back(ctx, None).await? {
                        Walked::In(seat) => Some(seat),
                        Walked::Out(refused) => {
                            shut = refused;
                            continue;
                        }
                    },
                    Some(PromptAnswer::NewIdentity { name, passphrase }) => {
                        match welcome(ctx, &name, passphrase).await {
                            Ok(seat) => Some(seat),
                            Err((refusal, why)) => {
                                tracing::warn!("kuserd: the welcome made nobody: {why}");
                                unwelcome = Some(refusal);
                                continue;
                            }
                        }
                    }
                    _ if ctx.users.count() > 0 => continue,
                    _ => None,
                },
                Some((user_id, name)) => {
                    match self.ask(PlatformPrompt::Unlock { name, refused: shut.take() }).await? {
                        Some(PromptAnswer::Typed(passphrase)) => {
                            let closes = closes_of(ctx, &user_id);
                            match unlock(ctx, &user_id, passphrase.expose()).await {
                                Ok(token) => Some(Seat { user_id, token, closes, offer_words: false, came_back: None }),
                                Err((refusal, why)) => {
                                    tracing::warn!(%user_id, "kuserd: the window's unlock was refused: {why}");
                                    shut = Some(refusal);
                                    continue;
                                }
                            }
                        }
                        Some(PromptAnswer::AnotherWay) => match self.get_it_back(ctx, Some(&user_id)).await? {
                            Walked::In(seat) => Some(seat),
                            Walked::Out(refused) => {
                                shut = refused;
                                continue;
                            }
                        },
                        _ => None,
                    }
                }
            };
            match let_in {
                Some(seat) => return Ok(seat),
                None => tokio::time::sleep(ASKED_AGAIN_AFTER).await,
            }
        }
    }

    /// Offer the words that recover the new identity, and show them only if the person asks
    /// to see them now. Until then none exist.
    async fn offer_the_words(&self, ctx: &AgentContext, seat: &Seat) -> Result<(), Stopped> {
        if self.ask_them(ctx, seat, PlatformPrompt::RecoveryOffer).await? != Some(PromptAnswer::Now) {
            return Ok(());
        }
        match make_words(ctx, seat).await {
            Ok(words) => self.ask_them(ctx, seat, PlatformPrompt::RecoveryWords { words }).await.map(drop),
            Err(why) => {
                tracing::error!(
                    user_id = %seat.user_id,
                    "kuserd: no recovery words were made, and the desk starts without them: {why}"
                );
                Ok(())
            }
        }
    }

    /// Start the desk from beside the daemon, or say in the window that there is none, as where
    /// it `will_not_stay`.
    async fn start_the_desk(
        &self,
        ctx: &AgentContext,
        seat: &Seat,
        will_not_stay: bool,
    ) -> Result<Option<Arc<Started>>, Stopped> {
        if !is_open(ctx, seat) {
            return Err(Stopped::SeatOver);
        }
        if will_not_stay {
            tracing::error!(user_id = %seat.user_id, "kuserd: the desk does not stay up, and the window says there is none");
            return self.ask_them(ctx, seat, PlatformPrompt::NoDesk).await.map(|_| None);
        }
        self.end_what_was_started_for_a_person(None).await;
        let user_id = seat.user_id.as_str();
        let (host, occupant) = (self.app_host(), self.occupant_host());
        let started = kotton_app::daemon::apps::launch_desk(
            &host,
            &self.base,
            &self.window.desk,
            Arc::clone(&self.live_instances),
            user_id,
            &occupant,
        )
        .await;
        match started {
            Ok(desk) => {
                tracing::info!(%user_id, "kuserd: started the desk");
                return Ok(Some(desk));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::error!(error = %e, "kuserd: there is no desk beside this daemon, and the window says so")
            }
            Err(e) => tracing::error!(error = %e, "kuserd: the desk did not start, and the window says there is none"),
        }
        self.ask_them(ctx, seat, PlatformPrompt::NoDesk).await.map(|_| None)
    }
}

/// Ask on Kotton's own card, over the `desk`, how this device holds the drive `person` was recovered
/// from, where they have not said. Closed, it is asked again when their desk next starts: nothing
/// answers for them.
async fn ask_about_what_was_recovered_from(ctx: AgentContext, person: String, desk: Arc<Started>) {
    let host = ctx.app_host();
    let Some(waits) = host.waiting_drives(&person).await.into_iter().find(|waits| waits.after_recovery) else { return };
    let Some(ask) = Ask::after_a_recovery(&desk, &person, waits.id).await else { return };
    let occupant = super::occupant_host::occupant_host(
        &ctx.runtime, &ctx.users, &ctx.sessions, &ctx.base, &ctx.db, &ctx.user_dbs, &ctx.device_db, &ctx.connected_peers,
    );
    ask.run(&host, &ctx.live_instances, Some(&occupant)).await;
}

/// Whether the person let in still is: the session they were let in on lives, their store
/// holds their keys, and they have not been closed since.
fn is_open(ctx: &AgentContext, seat: &Seat) -> bool {
    closes_of(ctx, &seat.user_id) == seat.closes
        && tokens::live_user(&ctx.sessions, &seat.token).as_deref() == Some(seat.user_id.as_str())
        && ctx.users.get(&seat.user_id).is_some_and(|store| store.sealing_keys().is_some())
}

/// How many times `user_id` has been closed in this daemon's life.
pub(super) fn closes_of(ctx: &AgentContext, user_id: &str) -> u64 {
    ctx.gates.closes().borrow().get(user_id).copied().unwrap_or_default()
}

/// The person the window asks for, and what this device calls them: empty where they gave no
/// name, and never their id. `None` where the device holds nobody.
///
/// Of several, one this daemon has loaded before one it has not, since it is for them that it
/// runs, and of those the first to have been made. A person who is loaded and has no line in
/// the device's list is here all the same, and is not welcomed as nobody.
pub(super) fn who_is_here(ctx: &AgentContext) -> std::io::Result<Option<(String, String)>> {
    let mut listed = device_users::load(&ctx.base)?;
    let unlisted = ctx.users.ids().into_iter().filter(|id| !listed.contains_key(id)).min();
    let first = listed.drain().min_by_key(|(id, record)| {
        // A time that does not read is after every one that does.
        let made = chrono::DateTime::parse_from_rfc3339(&record.registered_at).map(|t| t.timestamp_micros());
        (ctx.users.get(id).is_none(), made.unwrap_or(i64::MAX), id.clone())
    });
    Ok(match (first, unlisted) {
        (Some((id, _)), Some(loaded)) if ctx.users.get(&id).is_none() => Some((loaded, String::new())),
        (Some((id, record)), _) => Some((id, record.display_name.unwrap_or_default())),
        (None, unlisted) => unlisted.map(|id| (id, String::new())),
    })
}

/// [`who_is_here`], read once no removal of the person it names is under way.
///
/// A removal holds the person's lock from before anything of theirs is let go until the device's
/// list names them no longer, so their lock is taken and let go here and who is here is read
/// again, until the person read is one whose lock was had. The lock is taken for whoever is named
/// ([`PersonGates::hold`](super::custody_window::PersonGates::hold)): a removal takes the person
/// off the list that [`hold_here`](super::custody_window::PersonGates::hold_here) reads first,
/// and that would wait for none of what follows. A lock not given changes nothing: what is read
/// again says who is asked for.
///
/// No call that holds a person's lock waits on a question or on the front door.
async fn who_is_staying(ctx: &AgentContext) -> std::io::Result<Option<(String, String)>> {
    let mut waited_for = None;
    loop {
        let who = who_is_here(ctx)?;
        match &who {
            Some((user_id, _)) if waited_for.as_ref() != Some(user_id) => {
                if let Ok(held) = ctx.gates.hold(user_id, &Asking::NoSession).await {
                    held.arrived(&ctx.base);
                }
                waited_for = Some(user_id.clone());
            }
            _ => return Ok(who),
        }
    }
}

/// Make the identity a person asked for at the window, and let them in.
///
/// The id is minted and the name is stored beside it: it is drawn at random, from neither
/// the name nor the DID. Everything that can be refused is refused before anything is made.
pub(super) async fn welcome(
    ctx: &AgentContext,
    name: &str,
    passphrase: SecretText,
) -> Result<Seat, (WelcomeRefusal, String)> {
    let failed = |why: String| (WelcomeRefusal::Failed, why);
    match who_is_here(ctx) {
        Ok(None) => {}
        Ok(Some(_)) => return Err(failed("somebody was made at another door while it was asked".to_string())),
        Err(e) => return Err(failed(format!("who is on this device cannot be read: {e}"))),
    }
    let display_name = device_users::normalize_display_name(name)
        .map_err(|e| (WelcomeRefusal::NameNotUsable, e.to_string()))?;
    let user_id = device_users::mint_user_id();
    let created = handlers::user::create_user(
        &ctx.runtime,
        &ctx.users,
        &ctx.gates,
        &ctx.user_dbs,
        &ctx.event_log_tasks,
        &ctx.db,
        &ctx.base,
        handlers::user::NewIdentity { user_id: user_id.clone(), passphrase, display_name },
        &ctx.sessions,
        &ctx.stands,
    )
    .await
    .map_err(|e| failed(e.to_string()))?;
    let token = session_made(created)?;
    let closes = closes_of(ctx, &user_id);
    Ok(Seat { user_id, token: token.expose().to_owned(), closes, offer_words: true, came_back: None })
}

/// The session a made identity is let in on. The daemon's `Error` is said as written, and an
/// answer not asked for by its name and no field.
fn session_made(answer: UserResponse) -> Result<SecretText, (WelcomeRefusal, String)> {
    match answer {
        UserResponse::UserCreated { session_token, .. } => Ok(session_token),
        UserResponse::WeakCredential { message } => Err((WelcomeRefusal::WeakPassphrase, message)),
        UserResponse::Error { message } => Err((WelcomeRefusal::Failed, message)),
        other => Err((WelcomeRefusal::Failed, format!("making an identity answered {}", unasked(&other)))),
    }
}

/// The recovery words made, or why there are none, said as [`session_made`] says it.
fn words_made(answer: UserResponse) -> Result<SecretText, String> {
    match answer {
        UserResponse::RecoveryPhraseAdded { recovery_key, .. } => Ok(recovery_key),
        UserResponse::Error { message } => Err(message),
        other => Err(format!("making them answered {}", unasked(&other))),
    }
}

/// Check `user_id`'s passphrase and open a session for them, their roots restored from the
/// vault where this is a cold start. What `UnlockWithPin` does, less the connection.
///
/// The refusal is what the window is told; the words beside it are for the log.
pub(super) async fn unlock(
    ctx: &AgentContext,
    user_id: &str,
    passphrase: &str,
) -> Result<String, (UnlockRefusal, String)> {
    let failed = |why: String| (UnlockRefusal::Failed, why);
    // The person's lock and files are found by their name: a name `validate_user_id` refuses
    // is refused before either is reached, as at every door that takes a person's lock.
    device_users::validate_user_id(user_id).map_err(|e| failed(e.to_string()))?;
    let token = match super::custody_window::check_the_credential(&ctx.base, user_id, passphrase, &ctx.sessions) {
        Ok(PinAttempt::Unlocked(token)) => token,
        Ok(PinAttempt::Wrong { attempts_remaining }) => {
            let attempts_remaining = Some(u32::from(attempts_remaining));
            return Err((UnlockRefusal::Wrong { attempts_remaining }, "it is not their passphrase".to_string()));
        }
        Ok(PinAttempt::RateLimited { retry_after_secs }) => {
            let seconds = retry_after_secs;
            return Err((UnlockRefusal::Wait { seconds }, format!("too many attempts, for {seconds} seconds")));
        }
        Err(e) => return Err(failed(e.to_string())),
    };
    // The one function both doors call, under the person's lock: the roots back from the
    // vault, then the resident store rebuilt with the key the unlock restored. Where it
    // refuses, the session just opened is closed again, since nothing past here can read a
    // key the store cannot.
    match super::custody_window::open_person(ctx.residence(), &ctx.base, user_id, passphrase, false).await {
        Ok((held, _)) => drop(held),
        Err(e) => {
            ctx.sessions.write().unwrap().remove(&token);
            return Err(failed(e.to_string()));
        }
    }
    make_their_operator_key_known(ctx, user_id);
    Ok(token)
}

/// **This person's own operator key, made known to this machine.**
///
/// Minted into their sealed store if they have none, and proved to `kdeviced`, which keeps it
/// as theirs and grants it nothing: `kdeviced` makes a person an operator by their name, and
/// the key that then stands is the one kept here. Off the unlock's path: a machine with no
/// `kdeviced` running costs a line in the log, never the unlock.
///
/// **Only a daemon that was told its supervisor does this.** One `kdeviced` spawned (a
/// principal) or one handed a `kdeviced` socket knows there is a machine to speak to; a daemon
/// told neither would be reaching for the machine's default socket on its own, and on a machine
/// whose `kdeviced` runs with nobody enrolled its key would become the first operator.
fn make_their_operator_key_known(ctx: &AgentContext, user_id: &str) {
    let config = ctx.runtime.config();
    if config.principal.is_none() && config.kdeviced.is_none() {
        return;
    }
    let did = device_users::load(&ctx.base).ok().and_then(|users| users.get(user_id).map(|r| r.did.clone()));
    let at = device_operator::endpoint(config.kdeviced.as_ref());
    if let (Some(store), Some(did), Ok(at)) = (ctx.users.get(user_id), did, at) {
        tokio::spawn(async move {
            if let Err(e) = device_operator::keep(&at, &store, &did).await {
                tracing::debug!(error = %e, "this person's own operator key is not yet known to kdeviced");
            }
        });
    }
}

/// Make one set of recovery words for the person let in, on their own session.
async fn make_words(ctx: &AgentContext, seat: &Seat) -> Result<SecretText, String> {
    let session = super::dispatch::SessionUser::live_on(&ctx.sessions, &seat.token)
        .ok_or("the session the person was let in on has ended")?;
    let asking = Asking::of(Some(&session), &ctx.sessions);
    handlers::user::add_recovery_phrase(&ctx.runtime, &ctx.gates, &asking, &ctx.db, seat.user_id.clone())
        .await
        .map_err(|e| e.to_string())
        .and_then(words_made)
}

#[cfg(test)]
mod an_answer_not_asked_for {
    use super::*;

    #[test]
    fn every_reader_names_an_answer_not_asked_for_and_says_an_error_as_written() {
        type Reader = fn(UserResponse) -> Result<SecretText, String>;
        let readers: [(Reader, &str); 2] = [
            (|r| session_made(r).map_err(|(_, why)| why), "making an identity answered"),
            (words_made, "making them answered"),
        ];
        for (read, words) in readers {
            let said = |answer| read(answer).expect_err("an answer that is not the one asked for was taken");
            let unasked = UserResponse::VaultKeepsAlready { user_id: "FIELD-91c4".into() };
            assert_eq!(said(unasked), format!("{words} `VaultKeepsAlready`"));
            assert_eq!(said(UserResponse::Error { message: "the disk is full".into() }), "the disk is full");
        }
    }
}
