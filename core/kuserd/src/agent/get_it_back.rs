// SPDX-License-Identifier: AGPL-3.0-or-later
//! Get it back: a person's identity on this device again, asked in Kotton's window.
//!
//! The [front door](super::front_door) leads here from the welcome, for a person who has an
//! identity and a device that holds nobody, and from the unlock, for one who cannot give their
//! passphrase. It asks for the words, the line of the host that keeps their copy, and a new
//! passphrase, each checked here before the next is asked, and dials nobody until it has all
//! three. Then it is the one recovery every door runs
//! ([`handlers::user::recover`]). From the unlock it is of the person the unlock asks for, by
//! their name here, and words that are not theirs get nobody back: refused before any dial
//! where this device keeps that person's recovery copy, and once the host typed has answered
//! where it keeps none. From the welcome it has no
//! name: the words say whose it is, and the host the name it keeps them under. The person is let
//! in under the passphrase they chose, and once their things are asked for they are told what
//! came back, and go on to the desk.
//!
//! What a recovery answers a terminal is a sentence, and the window is told its kind
//! ([`RecoverStop`]) and never the sentence, which is for the log. The words and the passphrase
//! are held here for as long as the questions take, each a [`SecretText`], and are in no line
//! of the log.
//!
//! A recovery and a first sync take a while, so the window is told that the daemon is working
//! before either starts. A recovery once started runs to its end, whatever becomes of the
//! window: the walk goes on when it has.

use std::future::Future;
use std::time::Duration;

use kotton_sync::engine::AwaitResult;
use kotton_sys::secret::AttemptLimiting;
use kotton_wire::ipc::{unasked, OperatedService, SecretText, UserResponse};
use kotton_wire::line::{Code, InstanceLine};
use kotton_wire::{
    Doing, LineRefusal, PassphraseRefusal, PlatformPrompt, PromptAnswer, RecoverStop, UnlockRefusal, WhyPassphrase, WordsRefusal,
};

use crate::surface_proxy::SurfaceProxy;
use super::front_door::{closes_of, unlock, Seat, Stopped, ASKED_AGAIN_AFTER};
use super::{handlers, AgentContext, DeviceDaemon};
use crate::device_users;

/// How long the window says that things are being brought back before it says that they are
/// still coming. The sync goes on past it.
const THINGS_WITHIN: Duration = Duration::from_secs(60);

/// Where a walk of these questions ended.
pub(super) enum Walked {
    /// The person is in.
    In(Seat),
    /// Nobody is, and whoever is on the device now is asked for: the person went back,
    /// somebody came by another door, or they are here and could not be let in, for this.
    Out(Option<UnlockRefusal>),
}

/// The question a walk is at, with what was wrong with the answer to it before.
#[derive(Clone, Copy)]
enum At {
    Words(Option<WordsRefusal>),
    Line(Option<LineRefusal>),
    Passphrase(Option<PassphraseRefusal>),
    /// All three are in hand.
    Recovering,
    Stopped(RecoverStop),
}

/// Why a recovery let nobody in.
enum NotIn {
    Stopped(RecoverStop),
    /// It is done, and the unlock after it was refused.
    Shut(UnlockRefusal),
}

impl DeviceDaemon {
    /// Ask for the words, the host's line and a passphrase, and recover with them.
    ///
    /// `whose` is the person the unlock it began at asks for, and whose recovery it is. With
    /// `None` the device held nobody when it began: then each question is up only while that is
    /// so, as the welcome is.
    pub(super) async fn get_it_back(&self, ctx: &AgentContext, whose: Option<&str>) -> Result<Walked, Stopped> {
        let nobody = whose.is_none();
        let (mut words, mut line, mut passphrase) = (SecretText::new(""), String::new(), SecretText::new(""));
        let mut at = At::Words(None);
        loop {
            let prompt = match at {
                At::Words(refused) => PlatformPrompt::RecoverWords { words: words.clone(), refused },
                At::Line(refused) => PlatformPrompt::HostLine { refused },
                At::Passphrase(refused) => PlatformPrompt::NewPassphrase { why_asked: WhyPassphrase::GetItBack, refused },
                At::Stopped(why) => PlatformPrompt::RecoverStopped { why },
                At::Recovering => {
                    let (theirs, given) = (self.agent_context(), (words.clone(), line.clone(), passphrase.clone()));
                    let named = whose.map(str::to_owned);
                    let recovering = async move { recover(&theirs, named, given).await };
                    match working(&self.surface_proxy, Doing::AskingYourHost, || true, recovering).await? {
                        Some(Ok(seat)) => return Ok(Walked::In(seat)),
                        Some(Err(NotIn::Shut(refusal))) => return Ok(Walked::Out(Some(refusal))),
                        Some(Err(NotIn::Stopped(why))) => at = At::Stopped(why),
                        None => at = At::Stopped(RecoverStop::Failed),
                    }
                    continue;
                }
            };
            let answer = match nobody {
                true => self.ask_while_nobody_is_here(ctx, prompt).await?,
                false => self.ask(prompt).await?,
            };
            if nobody && ctx.users.count() > 0 {
                return Ok(Walked::Out(None));
            }
            let Some(answer) = answer else {
                // Declined and not refused: the words are not sent again for that.
                if matches!(at, At::Words(_)) {
                    (words, at) = (SecretText::new(""), At::Words(None));
                }
                tokio::time::sleep(ASKED_AGAIN_AFTER).await;
                continue;
            };
            at = match (at, answer) {
                (At::Words(_), PromptAnswer::Back) => return Ok(Walked::Out(None)),
                (At::Words(_), PromptAnswer::Words(typed)) => {
                    words = typed;
                    wrong_with_the_words(words.expose()).map_or(At::Line(None), |why| At::Words(Some(why)))
                }
                (At::Line(_), PromptAnswer::Line(typed)) => {
                    line = typed;
                    wrong_with_the_line(&line).map_or(At::Passphrase(None), |why| At::Line(Some(why)))
                }
                (At::Passphrase(_), PromptAnswer::Typed(typed)) => {
                    passphrase = typed;
                    let weak = is_weak(passphrase.expose()).then_some(PassphraseRefusal::Weak);
                    weak.map_or(At::Recovering, |why| At::Passphrase(Some(why)))
                }
                (At::Line(_), PromptAnswer::Back) => At::Words(None),
                (At::Passphrase(_) | At::Stopped(_), PromptAnswer::Back) => At::Line(None),
                (At::Stopped(RecoverStop::NothingForTheseWords), PromptAnswer::Again) => At::Words(None),
                (At::Stopped(_), PromptAnswer::Again) => At::Recovering,
                // No other is of a kind its question takes, so none is handed on.
                (at, _) => at,
            };
        }
    }

    /// Ask for the person's things, and tell them that they are back and what came:
    /// `words_retired` is how many other sets of their words stopped working.
    pub(super) async fn bring_things_back(&self, ctx: &AgentContext, seat: &Seat, words_retired: u32) -> Result<(), Stopped> {
        let (engine, user_id) = (std::sync::Arc::clone(&ctx.sync_engine), seat.user_id.clone());
        let syncing = async move {
            let begun = engine.is_syncing(&user_id);
            let (job, _) = engine.enqueue(&user_id).await;
            let ended = engine.await_job(&job, THINGS_WITHIN).await;
            what_came(&user_id, ended, begun || engine.is_syncing(&user_id))
        };
        let pulled = working(&self.surface_proxy, Doing::BringingThingsBack, || true, syncing).await?.flatten();
        let listed = device_users::load(&ctx.base).ok().and_then(|mut listed| listed.remove(&seat.user_id));
        let name = listed.and_then(|record| record.display_name).unwrap_or_default();
        let recovered =
            PlatformPrompt::Recovered { name, things: pulled.unwrap_or_default(), words_retired, still_coming: pulled.is_none() };
        self.ask_them(ctx, seat, recovered).await.map(drop)
    }
}

/// Do `work`, the window saying that the daemon is `doing` it: it starts once that is up,
/// and runs to its end. `None` where it ended with no answer. Where the window went with it
/// going, this waits for its end too, so nothing is asked of the next one beside it. It is said for
/// as long as `is_said`: once that is no, the window is left to what took its place.
pub(super) async fn working<T: Send + 'static>(
    window: &SurfaceProxy,
    doing: Doing,
    is_said: impl Fn() -> bool,
    work: impl Future<Output = T> + Send + 'static,
) -> Result<Option<T>, Stopped> {
    let (mut work, mut running) = (Some(work), None);
    loop {
        let mut done = None;
        let asked = window.ask_until(PlatformPrompt::Working { doing }, async {
            if let Some(work) = work.take() {
                running = Some(tokio::spawn(work));
            }
            if let Some(running) = &mut running {
                done = Some(running.await);
            }
        });
        let asked = asked.await;
        if let Some(done) = done {
            return Ok(done.ok());
        }
        if asked.is_err() || !is_said() {
            let done = match running {
                Some(running) => running.await.ok(),
                None => None,
            };
            return asked.map(|_| done).map_err(|_| Stopped::CannotAsk);
        }
        // Taken down by the window with the work still going: it is put up again.
        tokio::time::sleep(ASKED_AGAIN_AFTER).await;
    }
}

/// How many of `user_id`'s things a sync that `ended` brought back; `None` where that is not
/// known, or not all of them. Where `another` ran for them when it began or ended, that one is
/// what brings them, and the count of this one leaves them out.
pub(super) fn what_came(user_id: &str, ended: AwaitResult, another: bool) -> Option<u32> {
    match ended {
        AwaitResult::Complete(outcome) => (!another).then_some(outcome.pulled),
        AwaitResult::Failed(why) => {
            tracing::warn!(%user_id, "kuserd: the first sync after a recovery did not finish: {why}");
            None
        }
        AwaitResult::NotFound | AwaitResult::Timeout => None,
    }
}

/// What is wrong with `words` as one set of recovery words; `None` where nothing is.
fn wrong_with_the_words(words: &str) -> Option<WordsRefusal> {
    if let Some(number) = kotton_crypto::first_not_a_recovery_word(words) {
        return Some(WordsRefusal::NotAWord { number: number as u32 });
    }
    let whole = words.split_whitespace().count() == 24 && kotton_crypto::try_mnemonic_to_seed32(words).is_ok();
    (!whole).then_some(WordsRefusal::DoNotFit)
}

/// What is wrong with `line` as the line of a host, read whole, by the reading a recovery
/// makes of it ([`InstanceLine::vault`]) and of its key; `None` where nothing is.
fn wrong_with_the_line(line: &str) -> Option<LineRefusal> {
    match (InstanceLine::vault(line), Code::parse(line)) {
        (Ok((key, _)), _) => {
            kotton_crypto::ed25519::VerifyingKey::from_bytes(&key).is_err().then_some(LineRefusal::NotWhole)
        }
        (Err(_), Ok(Code::Line(read))) if read.kind == OperatedService::Vault => Some(LineRefusal::NoAddress),
        (Err(_), Ok(_)) => Some(LineRefusal::AnotherKind),
        (Err(_), Err(_)) => Some(LineRefusal::NotWhole),
    }
}

/// Whether `passphrase` is below the highest bar a recovery holds one to: that of one that names
/// nobody.
fn is_weak(passphrase: &str) -> bool {
    use kotton_crypto::daily_credential::{assess, required_entropy_bits_for};
    assess(passphrase, required_entropy_bits_for(AttemptLimiting::None)).is_err()
}

/// Recover the person `named`, or with nobody named the one the words are of, and let them in
/// under the passphrase they chose.
async fn recover(
    ctx: &AgentContext,
    named: Option<String>,
    (words, line, passphrase): (SecretText, String, SecretText),
) -> Result<Seat, NotIn> {
    let holders = handlers::user::Holders {
        runtime: &ctx.runtime,
        users: &ctx.users,
        record_stores: &ctx.record_stores,
        user_dbs: &ctx.user_dbs,
        event_log_tasks: &ctx.event_log_tasks,
        sessions: &ctx.sessions,
        db: &ctx.db,
        gates: &ctx.gates,
        home_hosts: &ctx.home_hosts,
    };
    let recovered = handlers::user::recover(
        &ctx.runtime,
        &ctx.users,
        &ctx.gates,
        &ctx.db,
        &ctx.stands,
        &ctx.sessions,
        &holders,
        named,
        &words,
        &passphrase,
        line.trim().to_owned(),
    )
    .await;
    let (user_id, words_retired) = match recovered {
        Ok(UserResponse::Recovered { user_id: Some(user_id), words_retired, .. }) => (user_id, words_retired),
        Ok(other) => {
            tracing::error!("kuserd: a recovery asked for at the window answered {}", unasked(&other));
            return Err(NotIn::Stopped(RecoverStop::Failed));
        }
        Err(refused) => {
            tracing::warn!("kuserd: the window's recovery got nobody back: {}", refused.said);
            return Err(NotIn::Stopped(refused.why));
        }
    };
    let closes = closes_of(ctx, &user_id);
    match unlock(ctx, &user_id, passphrase.expose()).await {
        Ok(token) => Ok(Seat { user_id, token, closes, offer_words: false, came_back: Some(words_retired) }),
        Err((refusal, why)) => {
            tracing::error!(%user_id, "kuserd: they were recovered at the window and could not be let in: {why}");
            Err(NotIn::Shut(refusal))
        }
    }
}
