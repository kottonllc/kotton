// SPDX-License-Identifier: AGPL-3.0-or-later
//! Get it back: a person's identity on this device again, asked in Kotton's window.
//!
//! The [front door](super::front_door) leads here from the welcome, for a person who has an
//! identity and a device that holds nobody, and from the unlock, for one who cannot give their
//! passphrase. It asks for the words, which host keeps their copy, and a new passphrase, each
//! checked here before the next is asked. Then it is the one recovery every door runs
//! ([`handlers::user::recover`]). From the unlock it is of the person the unlock asks for, by their
//! name here, and words that are not theirs get nobody back: where this device keeps that person's
//! recovery copy they are refused before the person is asked where they are, and before any ask or
//! dial, and where it keeps none, once the host has answered. From the welcome it has no name: the
//! words say whose it is, and the host the name it keeps them under. The person is let in under the
//! passphrase they chose, and once their things are asked for they are told what came back, and go
//! on to the desk.
//!
//! **Which host** is what the person says of where they are. At home, the network this computer is
//! on is asked for the hosts that keep a copy their words open
//! ([`find`](kotton_device::users::find_at_home::find)): one is the host, and of more the person is
//! asked which, as they are of one where the ask reached its bound. That ask is made on that answer
//! alone, and it and the claims it leads to are the only things sent before all three are in hand.
//! Anywhere else, and where the ask found none, the person gives the host's line. Once a line was
//! given before any ask, where they are is not asked again, and a window that cannot show that
//! question is asked for the line, so in neither is an ask ever made.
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

use kotton_device::users::find_at_home::{find, Found, HostAtHome};
use kotton_device::users::recover::is_refused_here;
use kotton_sync::engine::AwaitResult;
use kotton_sys::secret::AttemptLimiting;
use kotton_wire::ipc::{unasked, OperatedService, SecretText, UserResponse};
use kotton_wire::line::{Code, InstanceLine};
use kotton_wire::{
    Doing, FoundHost, LineRefusal, Looked, PassphraseRefusal, PlatformPrompt, PromptAnswer, RecoverStop, UnlockRefusal, WhyPassphrase, WordsRefusal,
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
    Where,
    /// The network is being asked for the host.
    Looking,
    Line(Option<LineRefusal>, Option<Looked>),
    /// More than one was found, or one by an ask that reached its bound.
    Which,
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
    /// Ask for the words, which host it is and a passphrase, and recover with them.
    ///
    /// `whose` is the person the unlock it began at asks for, and whose recovery it is. With
    /// `None` the device held nobody when it began: then each question is up only while that is
    /// so, as the welcome is.
    pub(super) async fn get_it_back(&self, ctx: &AgentContext, whose: Option<&str>) -> Result<Walked, Stopped> {
        let nobody = whose.is_none();
        let (mut words, mut line, mut passphrase) = (SecretText::new(""), String::new(), SecretText::new(""));
        // Whether where they are is still to be asked, whether the network was, what it found, and
        // whether the person is asked which of that it is.
        let (mut asks_where, mut asked_the_network, mut found, mut asks_which) = (true, false, Vec::new(), false);
        let mut at = At::Words(None);
        loop {
            let window = *self.surface_proxy.attachments().borrow();
            let prompt = match at {
                At::Words(refused) => PlatformPrompt::RecoverWords { words: words.clone(), refused },
                At::Where if whose.is_some_and(|whose| is_refused_here(&ctx.runtime, whose, words.expose())) => {
                    at = At::Stopped(RecoverStop::NothingForTheseWords);
                    continue;
                }
                At::Where => PlatformPrompt::HostWhere,
                At::Looking => {
                    let looked = working(&self.surface_proxy, Doing::LookingForYourHost, || true, look(self.agent_context(), words.clone()));
                    let looked = looked.await?.unwrap_or(Found::Nothing(Looked::CannotAsk));
                    asked_the_network |= looked != Found::Nothing(Looked::CannotAsk);
                    at = match looked {
                        Found::Hosts { hosts, at_the_bound } => {
                            (found, asks_which) = (hosts, at_the_bound);
                            asks_which |= found.len() > 1;
                            one_of(&found, 1).filter(|_| !asks_which).map_or(At::Which, |its| {
                                line = its;
                                At::Passphrase(None)
                            })
                        }
                        Found::Nothing(why) => At::Line(None, Some(why)),
                    };
                    continue;
                }
                At::Line(refused, looked) => PlatformPrompt::HostLine { refused, looked },
                At::Which => PlatformPrompt::WhichHost { hosts: as_asked(&found) },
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
                true => self.ask_while_nobody_is_here(ctx, prompt).await,
                false => self.ask(prompt).await,
            };
            let answer = match answer {
                // The window is there still, and cannot show it.
                Err(Stopped::CannotAsk) if matches!(at, At::Where | At::Which) && self.still_has(window).await => {
                    (asks_where, at) = (false, At::Line(None, None));
                    continue;
                }
                answer => answer?,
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
                    (words, found) = (typed, Vec::new());
                    let next = if asks_where { At::Where } else { At::Line(None, None) };
                    wrong_with_the_words(words.expose()).map_or(next, |why| At::Words(Some(why)))
                }
                (At::Where, PromptAnswer::AtHome) => At::Looking,
                (At::Where, PromptAnswer::Elsewhere) => At::Line(None, None),
                (At::Where, PromptAnswer::Back) => At::Words(None),
                (At::Which, PromptAnswer::Host(number)) => one_of(&found, number).map_or(At::Which, |its| {
                    line = its;
                    At::Passphrase(None)
                }),
                (At::Which, PromptAnswer::Back) => At::Where,
                (At::Line(..), PromptAnswer::Line(typed)) => match wrong_with_the_line(&typed) {
                    Some(why) => At::Line(Some(why), None),
                    None => {
                        (line, found) = (typed, Vec::new());
                        asks_where &= asked_the_network;
                        At::Passphrase(None)
                    }
                },
                (At::Passphrase(_), PromptAnswer::Typed(typed)) => {
                    passphrase = typed;
                    let weak = is_weak(passphrase.expose()).then_some(PassphraseRefusal::Weak);
                    weak.map_or(At::Recovering, |why| At::Passphrase(Some(why)))
                }
                (At::Line(..), PromptAnswer::Back) if asks_where => At::Where,
                (At::Line(..), PromptAnswer::Back) => At::Words(None),
                // To what said which host it is.
                (At::Passphrase(_), PromptAnswer::Back) if !found.is_empty() => if asks_which { At::Which } else { At::Where },
                (At::Passphrase(_) | At::Stopped(_), PromptAnswer::Back) => At::Line(None, None),
                (At::Stopped(RecoverStop::NothingForTheseWords), PromptAnswer::Again) => At::Words(None),
                (At::Stopped(_), PromptAnswer::Again) => At::Recovering,
                // No other is of a kind its question takes, so none is handed on.
                (at, _) => at,
            };
        }
    }

    /// Whether the window that was the `nth` to come is here still.
    async fn still_has(&self, nth: u64) -> bool {
        self.surface_proxy.is_attached().await && *self.surface_proxy.attachments().borrow() == nth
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

/// Ask the network this computer is on for the hosts that keep a copy `words` open.
async fn look(ctx: AgentContext, words: SecretText) -> Found {
    let on = ctx.home_hosts.network(None).await.on;
    find(&ctx.runtime, words.expose(), on, |up_for| ctx.holding.an_ask_ends(up_for)).await
}

/// The line of the host of this number among those `found`, as it would be typed.
fn one_of(found: &[HostAtHome], number: u32) -> Option<String> {
    let HostAtHome { key, addr, .. } = found.get((number as usize).checked_sub(1)?)?;
    Some(InstanceLine::new(OperatedService::Vault, &addr.to_string(), *key).ok()?.to_text())
}

/// The hosts `found`, as the window is told them.
fn as_asked(found: &[HostAtHome]) -> Vec<FoundHost> {
    let longest = found.iter().map(|host| host.log_len).max();
    let is_alone = found.iter().filter(|host| Some(host.log_len) == longest).count() == 1;
    (1..)
        .zip(found)
        .map(|(number, host)| FoundHost {
            number,
            address: host.addr.to_string(),
            newest: is_alone && Some(host.log_len) == longest,
        })
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    /// **The newest is the host whose copy of the log is longest, where one is**, and a host is
    /// told the window by its number and its address: the line of the one picked holds its key.
    #[test]
    fn the_newest_is_the_one_host_whose_log_is_longest() {
        let key = |n: u8| ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        let host = |n: u8, log_len| HostAtHome { key: key(n), addr: ([192, 168, 4, n], 7710).into(), log_len };
        let newest = |lens: &[usize]| {
            let found: Vec<_> = (1..).zip(lens).map(|(n, len)| host(n, *len)).collect();
            as_asked(&found).into_iter().map(|host| (host.number, host.newest)).collect::<Vec<_>>()
        };
        assert_eq!(newest(&[2, 3, 1]), [(1, false), (2, true), (3, false)]);
        assert_eq!(newest(&[3, 3, 1]), [(1, false), (2, false), (3, false)]);

        let found = [host(1, 2), host(2, 2)];
        assert_eq!(as_asked(&found)[1].address, "192.168.4.2:7710");
        assert_eq!(InstanceLine::vault(&one_of(&found, 2).unwrap()).unwrap(), (key(2), found[1].addr));
        assert_eq!((one_of(&found, 0), one_of(&found, 3)), (None, None));
    }
}
