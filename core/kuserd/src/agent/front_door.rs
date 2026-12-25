// SPDX-License-Identifier: AGPL-3.0-or-later
//! The front door: what a person meets in Kotton's window before their desk.
//!
//! The daemon asks, on the compositor's prompt layer
//! ([`SurfaceProxy::ask`](crate::surface_proxy::SurfaceProxy::ask)), and no app is part of
//! it: until a person is unlocked the daemon starts no runner. On a device that holds nobody
//! it asks who they are, makes the one identity they answer with, and offers the words that
//! recover it. On a device that holds somebody it asks for their passphrase. Then it starts
//! the desk.
//!
//! The front door is walked each time a compositor attaches. A person let in stays let in
//! while their session lasts, so a compositor that starts again is drawn the desk again and
//! asks nothing. A question whose compositor went before it was answered is asked again of
//! the next one.
//!
//! The passphrase and the words cross between the daemon and the compositor and go nowhere
//! else. Neither is logged or written, and each is a
//! [`SecretText`](kotton_wire::ipc::SecretText), zeroed when it is dropped.

use std::sync::Arc;
use std::time::Duration;

use kotton_session::lock_policy::{self, PinAttempt};
use kotton_session::service::tokens;
use kotton_wire::ipc::{unasked, SecretText, UserResponse};
use kotton_wire::{PlatformPrompt, PromptAnswer, UnlockRefusal, WelcomeRefusal};

use super::custody_window::Asking;
use super::{device_operator, handlers, AgentContext, DeviceDaemon};
use crate::device_users;

/// How long after a question is declined it is asked again, so that a compositor that
/// declines every question is not asked without pause.
const ASKED_AGAIN_AFTER: Duration = Duration::from_millis(500);

/// The person the window let in.
struct Seat {
    user_id: String,
    /// The session they were let in on. Once it ends, the window asks again.
    token: String,
    /// Whether the words are still to be offered: their identity was made here, and the
    /// offer has not been answered.
    offer_words: bool,
}

/// The compositor that was being asked has gone, and the next one is asked instead.
struct WindowGone;

impl DeviceDaemon {
    /// Walk the front door at every attach of a compositor, for the daemon's life.
    ///
    /// Waits for as long as none attaches, which on a headless device is always.
    pub(super) fn start_front_door(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut attachments = this.surface_proxy.attachments();
            let mut seat = None;
            let mut walked = 0;
            loop {
                match attachments.wait_for(|attached| *attached > walked).await {
                    Ok(attached) => walked = *attached,
                    Err(_) => return,
                }
                if this.walk_the_front_door(&mut seat).await.is_err() {
                    tracing::info!("kuserd: the window went before the front door was done; the next one is asked");
                }
            }
        });
    }

    /// Unlock `user_id` as the window does, for a suite whose daemon has no window.
    #[cfg(feature = "test-support")]
    pub async fn unlock_at_the_window(&self, user_id: &str, passphrase: &str) -> Result<String, String> {
        unlock(&self.agent_context(), user_id, passphrase).await.map_err(|(_, why)| why)
    }

    async fn walk_the_front_door(&self, seat: &mut Option<Seat>) -> Result<(), WindowGone> {
        let ctx = self.agent_context();
        if !seat.as_ref().is_some_and(|s| is_open(&ctx, s)) {
            *seat = Some(self.let_somebody_in(&ctx).await?);
        }
        let Some(seat) = seat else { return Ok(()) };
        if seat.offer_words {
            self.offer_the_words(&ctx, seat).await?;
            seat.offer_words = false;
        }
        self.start_the_desk(&seat.user_id).await
    }

    async fn ask(&self, prompt: PlatformPrompt) -> Result<Option<PromptAnswer>, WindowGone> {
        self.surface_proxy.ask(prompt, None).await.map_err(|_| WindowGone)
    }

    /// Ask until somebody is in. Who is on the device is read before every question and
    /// again before anyone is made, so an identity made at another door is asked for its
    /// passphrase and a second is not made beside it.
    async fn let_somebody_in(&self, ctx: &AgentContext) -> Result<Seat, WindowGone> {
        let mut unwelcome = None;
        let mut shut = None;
        loop {
            let who = match who_is_here(ctx) {
                Ok(who) => who,
                // Not read as nobody: a welcome here would make a second person on a
                // device that holds one.
                Err(e) => {
                    tracing::error!(error = %e, "kuserd: who is on this device cannot be read, so the window asks nothing");
                    return Err(WindowGone);
                }
            };
            let let_in = match who {
                None => match self.ask(PlatformPrompt::Welcome { refused: unwelcome.take() }).await? {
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
                    _ => None,
                },
                Some((user_id, name)) => {
                    match self.ask(PlatformPrompt::Unlock { name, refused: shut.take() }).await? {
                        Some(PromptAnswer::Typed(passphrase)) => {
                            match unlock(ctx, &user_id, passphrase.expose()).await {
                                Ok(token) => Some(Seat { user_id, token, offer_words: false }),
                                Err((refusal, why)) => {
                                    tracing::warn!(%user_id, "kuserd: the window's unlock was refused: {why}");
                                    shut = Some(refusal);
                                    continue;
                                }
                            }
                        }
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
    async fn offer_the_words(&self, ctx: &AgentContext, seat: &Seat) -> Result<(), WindowGone> {
        if self.ask(PlatformPrompt::RecoveryOffer).await? != Some(PromptAnswer::Now) {
            return Ok(());
        }
        match make_words(ctx, seat).await {
            Ok(words) => self.ask(PlatformPrompt::RecoveryWords { words }).await.map(drop),
            Err(why) => {
                tracing::error!(
                    user_id = %seat.user_id,
                    "kuserd: no recovery words were made, and the desk starts without them: {why}"
                );
                Ok(())
            }
        }
    }

    /// Start the desk from beside the daemon, or say in the window that there is none.
    async fn start_the_desk(&self, user_id: &str) -> Result<(), WindowGone> {
        let (host, occupant) = (self.app_host(), self.occupant_host());
        let started = kotton_app::daemon::apps::launch_desk(
            &host,
            &self.base,
            &self.desk_body,
            Arc::clone(&self.live_instances),
            user_id,
            &occupant,
        )
        .await;
        match started {
            Ok(()) => {
                tracing::info!(%user_id, "kuserd: started the desk");
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::error!(error = %e, "kuserd: there is no desk beside this daemon, and the window says so")
            }
            Err(e) => tracing::error!(error = %e, "kuserd: the desk did not start, and the window says there is none"),
        }
        self.ask(PlatformPrompt::NoDesk).await.map(drop)
    }
}

/// Whether the person is still in: their session lives and their store holds their keys.
fn is_open(ctx: &AgentContext, seat: &Seat) -> bool {
    tokens::live_user(&ctx.sessions, &seat.token).as_deref() == Some(seat.user_id.as_str())
        && ctx.users.get(&seat.user_id).is_some_and(|store| store.sealing_keys().is_some())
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

/// Make the identity a person asked for at the window, and let them in.
///
/// The id is minted and the name is stored beside it: it is drawn at random, from neither
/// the name nor the DID. Everything that can be refused is refused before anything is made.
async fn welcome(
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
        &ctx.base,
        handlers::user::NewIdentity { user_id: user_id.clone(), passphrase, display_name },
        &ctx.sessions,
        &ctx.stands,
    )
    .await
    .map_err(|e| failed(e.to_string()))?;
    match created {
        UserResponse::UserCreated { session_token, .. } => {
            Ok(Seat { user_id, token: session_token.expose().to_owned(), offer_words: true })
        }
        UserResponse::WeakCredential { message } => Err((WelcomeRefusal::WeakPassphrase, message)),
        UserResponse::Error { message } => Err(failed(message)),
        other => Err(failed(format!("making an identity answered {}", unasked(&other)))),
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
    let token = match lock_policy::try_unlock_with_pin(&ctx.base, user_id, passphrase, &ctx.sessions) {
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
    match handlers::user::add_recovery_phrase(&ctx.runtime, &ctx.gates, &asking, &ctx.db, seat.user_id.clone()).await {
        Ok(UserResponse::RecoveryPhraseAdded { recovery_key, .. }) => Ok(recovery_key),
        Ok(UserResponse::Error { message }) => Err(message),
        Ok(other) => Err(format!("making them answered {}", unasked(&other))),
        Err(e) => Err(e.to_string()),
    }
}
