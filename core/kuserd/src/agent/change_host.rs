// SPDX-License-Identifier: AGPL-3.0-or-later
//! Another host for a drive: what the person is asked in Kotton's window, and the order it is done
//! in.
//!
//! It is raised from the drive's own card ([`Keeper::change_host`](super::home_host::Keeper)), for
//! a drive by its id, and it names a host by its key. Nothing here copies, admits or signs: each
//! step is the act that exists for it, and what is here is their order.
//!
//! **The host the drive is on lets go last.** What gets the person back in is handed to the other
//! host and read back before anything else ([`drive_verbs::hand_on_what_gets_back_in`]); the host
//! the drive is on is then given one pass, so that a computer which synchronizes with it meanwhile
//! learns of the other host; and the move checks the same again before it copies, and retires the
//! tree it leaves at its end ([`drive_verbs::move_to`]).
//!
//! **What was given decides what is dialled.** The line of a host this computer has is dialled once
//! the person has seen the address in it and said so. The invite of a host is taken by the ceremony
//! an invite has, with its six digits, and only where the identity's newest key is. Anything else
//! is refused on the card, and nothing is dialled for it.
//!
//! **Nothing resumes by itself.** A move that was cut off is on the record
//! ([`drives::move_begun`]), and the next press finishes it before it asks anything. What is said
//! of a failure is its kind ([`HostChangeStop`]), read from a type or from what is on the record;
//! the sentence is for the log. What a host gave is in no line of it.

use std::sync::Arc;
use std::time::Duration;

use kotton_device::users::drive_verbs::{self, NotCarried};
use kotton_device::users::{host_open, pairing};
use kotton_peer::daemon::drives::{self, Drive, MoveBegun};
use kotton_peer::daemon::{db, nodes};
use kotton_schemas::membership::Posture;
use kotton_schemas::FIRST_DRIVE_ID;
use kotton_sync::engine::AwaitResult;
use kotton_wire::host_file::host_at;
use kotton_wire::ipc::{HostOpened, SecretText, UserResponse};
use kotton_wire::line::InviteCode;
use kotton_wire::{Doing, GivenRefusal, HostChangeStop, LineRefusal, PairedNode, PlatformPrompt, PromptAnswer};
use tokio::sync::mpsc;

use super::{custody_window::Asking, dispatch, drives_told, get_it_back, AgentContext};

/// How long the person has to compare the digits, as at a terminal.
const TO_COMPARE: u64 = 120;

/// How long a pass is waited for at a time, and then again until it has ended.
const PASS_LOOK: Duration = Duration::from_secs(60);

/// One person's drive, by its id, that is to have another host.
#[derive(Clone)]
pub(super) struct Change {
    ctx: AgentContext,
    person: String,
    drive: String,
}

/// Where a change is.
enum At {
    /// What the other host gave is asked for.
    Asks(Option<GivenRefusal>),
    /// A host's line, whose address the person is to see first.
    Shows(String),
    /// A host's line, whose address the person said yes to.
    Reaches(String),
    /// A host's invite.
    Takes(SecretText),
    /// To the host under this key, which this computer has.
    Moves([u8; 32]),
    Changed { to: [u8; 32], moved: bool },
    Stopped { why: Stop, again: Box<At> },
}

/// Why a change stopped, and the host that is about, by this computer's name for it.
type Stop = (HostChangeStop, Option<String>);

impl At {
    /// A stop that leads nowhere but to the question.
    fn stopped(why: HostChangeStop, host: Option<String>) -> Self {
        Self::Stopped { why: (why, host), again: Box::new(Self::Asks(None)) }
    }
}

impl Change {
    pub(super) fn of(ctx: &AgentContext, person: &str, drive: &str) -> Self {
        Self { ctx: ctx.clone(), person: person.to_owned(), drive: drive.to_owned() }
    }

    /// Ask, and do what is answered, until another host keeps the drive or the person is told why
    /// not. Nothing is asked or said once they have locked.
    pub(super) async fn walk(self) {
        let mut at = self.begun().await.map_or(At::Asks(None), |begun| At::Moves(begun.to.0));
        while let Some(next) = self.step(at).await {
            at = next;
        }
    }

    async fn step(&self, at: At) -> Option<At> {
        if !self.is_in() {
            return None;
        }
        Some(match at {
            At::Asks(refused) => {
                let kept_by = match self.keeps().await {
                    Some(drive) => self.called(&drive.node).await,
                    None => None,
                };
                match self.asks(PlatformPrompt::ChangeHost { kept_by, refused }).await? {
                    PromptAnswer::HostGiven(given) => self.read(given).await,
                    _ => return None,
                }
            }
            At::Shows(line) => {
                let (key, address) = host_at(&line).ok()?;
                let host = self.called(&self.host(&key).await?).await;
                match self.asks(PlatformPrompt::HostAt { host, address: address.to_string() }).await? {
                    PromptAnswer::Yes => At::Reaches(line),
                    _ => At::Asks(None),
                }
            }
            At::Reaches(line) => {
                let (change, given) = (self.clone(), line.clone());
                match self.working(Doing::ReachingYourHost, async move { change.reach(&given).await }).await? {
                    Ok(key) => At::Moves(key),
                    Err(why) => At::Stopped { why, again: Box::new(At::Reaches(line)) },
                }
            }
            At::Takes(invite) => match self.take(invite).await? {
                Ok(key) => At::Moves(key),
                Err(why) => At::stopped(why, None),
            },
            At::Moves(to) => {
                let begun = self.begun().await;
                if self.is_done(&to).await {
                    return Some(At::Changed { to, moved: false });
                }
                let change = self.clone();
                match self.working(Doing::MovingYourDrive, async move { change.move_to(to).await }).await? {
                    Ok(moved) => At::Changed { to, moved },
                    // One that was cut off and cannot go on does not stand in the way of another
                    // host.
                    Err(why) if begun.is_some_and(|begun| begun.to.0 == to) && why.0 != HostChangeStop::BothHold => At::stopped(why.0, why.1),
                    Err(why) => At::Stopped { why, again: Box::new(At::Moves(to)) },
                }
            }
            At::Changed { to, moved } => {
                let line = match host_open::line_at(&self.ctx.db, &self.person, Some(&hex::encode(to))).await {
                    Ok(UserResponse::HostLine { line, .. }) => line,
                    _ => None,
                };
                let kept_by = self.called(&self.host(&to).await?).await;
                let _ = self.asks(PlatformPrompt::HostChanged { kept_by, line, moved }).await;
                return None;
            }
            At::Stopped { why: (why, host), again } => {
                tracing::warn!("the host of a drive was not changed: {why:?}");
                match self.asks(PlatformPrompt::HostChangeStopped { why, host }).await? {
                    PromptAnswer::Again => *again,
                    _ => return None,
                }
            }
        })
    }

    /// What the person gave, read. Nothing is dialled for it.
    async fn read(&self, given: SecretText) -> At {
        let text = given.expose().trim();
        let holds_identity = pairing::newest_identity_key(&self.ctx.runtime, &self.person).is_ok();
        match host_at(text) {
            Ok((key, _)) if self.host(&key).await.is_some() => At::Shows(text.to_owned()),
            Ok(_) if holds_identity => At::Asks(Some(GivenRefusal::OnlySaysWhere)),
            Ok(_) => At::stopped(HostChangeStop::NotHeld, None),
            Err(LineRefusal::AnotherKind) if matches!(InviteCode::parse(text), Ok(InviteCode::Vault { .. })) => match holds_identity {
                true => At::Takes(given),
                false => At::stopped(HostChangeStop::RunItElsewhere, None),
            },
            Err(_) => At::Asks(Some(GivenRefusal::NotRead)),
        }
    }

    /// Reach the host `line` is of at the address in it, and read again what each host keeps: its
    /// key.
    async fn reach(&self, line: &str) -> Result<[u8; 32], Stop> {
        // Let go of at the end, when the apps are told.
        let _ended = drives_told::at_the_end_of_a_ceremony(&self.ctx, &self.person).await;
        let (key, _) = host_at(line).map_err(|_| (HostChangeStop::Failed, None))?;
        let ctx = &self.ctx;
        let why = match dispatch::host_opened(&ctx.runtime, &ctx.db, &ctx.sync_engine, &self.person, line).await {
            Ok(UserResponse::HostOpened { came: HostOpened::Reached | HostOpened::AsBefore, .. }) => {
                let (store, records) = self.store()?;
                return match drive_verbs::list(&ctx.runtime, &store, &records, &ctx.db, &self.person).await {
                    Ok(_) => Ok(key),
                    Err(e) => Err(self.failed(&e)),
                };
            }
            Ok(UserResponse::HostOpened { came, .. }) => match came {
                HostOpened::NoAnswer => HostChangeStop::NoAnswer,
                HostOpened::NotAdmitted => HostChangeStop::NotAdmitted,
                HostOpened::NotHeld => HostChangeStop::NotHeld,
                HostOpened::AnotherHostThere | HostOpened::NotAHost => HostChangeStop::NotThatHost,
                HostOpened::Reached | HostOpened::AsBefore | HostOpened::NotALine(_) => HostChangeStop::Failed,
            },
            Ok(refused) => return Err(self.failed(&kotton_wire::ipc::own_daemon_said(&refused))),
            Err(e) => return Err(self.failed(&e)),
        };
        let host = match self.host(&key).await {
            Some(host) => self.called(&host).await,
            None => None,
        };
        Err((why, host))
    }

    /// Take the host whose `invite` this is by the ceremony an invite has, the person comparing its
    /// digits: its key. `None` where they locked or the window went, and then the host is not
    /// taken.
    async fn take(&self, invite: SecretText) -> Option<Result<[u8; 32], HostChangeStop>> {
        let change = self.clone();
        let begins = async move { Ok::<_, std::io::Error>(tells(change.admit(invite).await?).await) };
        let not_taken = |why: &dyn std::fmt::Display| {
            tracing::warn!("a host was not taken by its invite: {why}");
            Some(Err(HostChangeStop::NotTaken))
        };
        let (mut said, mut frames) = match self.working(Doing::ReachingYourHost, begins).await? {
            Ok(begun) => begun,
            Err(e) => return not_taken(&e),
        };
        if let Some(UserResponse::PairShowCode { token, sas, .. }) = said {
            let mut ended = None;
            let asks = PlatformPrompt::HostDigits { digits: format!("{sas:06}") };
            let over = async { ended = Some(frames.recv().await) };
            let answer = self.ctx.surface_proxy.ask_until(asks, over).await;
            let same = matches!(answer, Ok(Some(PromptAnswer::Yes))) && self.is_in();
            let _ = nodes::confirm_code(&self.ctx.pending_confirms, token.expose().to_owned(), same).await;
            if answer.is_err() || !self.is_in() {
                return None;
            }
            if !same {
                return if ended.is_some() { not_taken(&"it ended before the digits were compared") } else { Some(Err(HostChangeStop::DigitsDiffer)) };
            }
            (said, _) = self.working(Doing::ReachingYourHost, tells(frames)).await?;
        }
        match said {
            Some(UserResponse::PairingComplete { node, .. }) => Some(Ok(node.public_key)),
            Some(UserResponse::PairFailed { reason }) => not_taken(&reason),
            _ => not_taken(&"it ended with no answer"),
        }
    }

    async fn admit(&self, invite: SecretText) -> std::io::Result<mpsc::Receiver<UserResponse>> {
        let ctx = &self.ctx;
        let ended = drives_told::at_the_end_of_a_ceremony(ctx, &self.person).await;
        let installs = crate::residency::Installs::new(&ctx.users, &ctx.gates, &ctx.db, &ctx.base, Asking::NoSession);
        pairing::handle_device_admit(
            Arc::clone(&ctx.runtime),
            Arc::new(installs),
            Arc::clone(&ctx.db),
            Arc::clone(&ctx.device_db),
            ctx.runtime.set_for(&self.person).unwrap_or_default(),
            Arc::clone(&ctx.pending_confirms),
            self.person.clone(),
            invite.expose().to_owned(),
            TO_COMPARE,
            Posture::BlindStorage,
            None,
            ended,
        )
        .await
    }

    /// Move the drive to the host under `to`, or finish the move there that was cut off: whether it
    /// was this that moved it. A move begun to another host is no part of this one: [`drive_verbs`]
    /// ends its record where every host answers and one alone keeps the drive, and where two do it
    /// refuses this move until that one is finished.
    async fn move_to(&self, to: [u8; 32]) -> Result<bool, Stop> {
        // Let go of at the end, when the apps are told.
        let _ended = drives_told::at_the_end_of_a_ceremony(&self.ctx, &self.person).await;
        let drive = self.keeps().await.ok_or_else(|| self.failed(&"where the drive is was not read"))?;
        let new = self.host(&to).await.ok_or((HostChangeStop::NotHeld, None))?;
        if self.begun().await.is_none_or(|begun| begun.to.0 != to) {
            self.hand_on(&drive.node, &new).await?;
            self.pass().await?;
            // Another computer had moved it there, and the host it left says so now.
            if self.is_done(&to).await {
                return Ok(false);
            }
        }
        let (ctx, (store, records)) = (&self.ctx, self.store()?);
        let to_hex = hex::encode(to);
        let moved = drive_verbs::move_to(&ctx.runtime, &store, &records, &ctx.db, &self.person, &drive.name, &to_hex, None).await;
        match moved {
            Ok(UserResponse::DriveMoved { .. }) => return Ok(true),
            Ok(refused) => tracing::warn!("{}", kotton_wire::ipc::own_daemon_said(&refused)),
            Err(e) => tracing::warn!("a move did not finish: {e}"),
        }
        // A move begun to another host was over, and the drive is where the person wants it.
        if self.is_done(&to).await {
            return Ok(false);
        }
        // Once the copy is named this computer synchronizes with the new host, and the move stays
        // on the record until the old one has let go.
        let begun = self.begun().await.filter(|begun| begun.to.0 == to);
        if let (Some(begun), Some(Drive { vault_key, .. })) = (begun, self.keeps().await) {
            if vault_key == to {
                let old = match self.host(&begun.from.0).await {
                    Some(old) => self.called(&old).await,
                    None => None,
                };
                return Err((HostChangeStop::BothHold, old));
            }
        }
        // A host that went silent since is told by its kind here.
        self.hand_on(&drive.node, &new).await?;
        Err((HostChangeStop::NotChanged, self.called(&drive.node).await))
    }

    /// Hand `new` what gets the person back in, and have it serve it back.
    async fn hand_on(&self, old: &PairedNode, new: &PairedNode) -> Result<(), Stop> {
        let Err(why) = drive_verbs::hand_on_what_gets_back_in(&self.ctx.runtime, &self.person, old, new).await else {
            return Ok(());
        };
        tracing::warn!("what gets a person back in was not handed on: {why}");
        Err(match why {
            NotCarried::FromUnanswered(_) => (HostChangeStop::OldHostSilent, self.called(old).await),
            NotCarried::ToUnanswered(_) => (HostChangeStop::NoAnswer, self.called(new).await),
            NotCarried::NotKept(_) => (HostChangeStop::CopyNotKept, self.called(new).await),
            NotCarried::OnlyUnchecked => (HostChangeStop::RunItElsewhere, None),
            NotCarried::FromUnread(_) | NotCarried::AnotherHistory | NotCarried::DoesNotRead(_) => {
                (HostChangeStop::NotChanged, self.called(old).await)
            }
        })
    }

    /// One whole pass, which leaves the host the drive is on with the person's records as they are
    /// now, the new host among them.
    async fn pass(&self) -> Result<(), Stop> {
        let (job, _) = self.ctx.sync_engine.enqueue(&self.person).await;
        loop {
            let why = match self.ctx.sync_engine.await_job(&job, PASS_LOOK).await {
                AwaitResult::Complete(_) => return Ok(()),
                AwaitResult::Timeout => continue,
                AwaitResult::Failed(why) => why,
                AwaitResult::NotFound => "it is not known".to_owned(),
            };
            tracing::warn!("the pass before a move did not finish: {why}");
            let old = match self.keeps().await {
                Some(drive) => self.called(&drive.node).await,
                None => None,
            };
            return Err((HostChangeStop::NotChanged, old));
        }
    }

    /// Ask the window `prompt`. `None` where it was declined, or could not be asked.
    async fn asks(&self, prompt: PlatformPrompt) -> Option<PromptAnswer> {
        self.ctx.surface_proxy.ask(prompt, None).await.ok().flatten()
    }

    /// Do `work`, the window saying so. `None` where the window went, once the work has ended.
    async fn working<T: Send + 'static>(
        &self,
        doing: Doing,
        work: impl std::future::Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        get_it_back::working(&self.ctx.surface_proxy, doing, || self.is_in(), work).await.ok().flatten()
    }

    fn is_in(&self) -> bool {
        self.ctx.users.get(&self.person).is_some_and(|store| store.sealing_keys().is_some())
    }

    #[allow(clippy::type_complexity)]
    fn store(&self) -> Result<(Arc<kotton_store::runtime::user::UserStore>, Arc<kotton_record::SqliteRecordStore>), Stop> {
        let ctx = &self.ctx;
        dispatch::resident_with_records(&ctx.runtime, &ctx.users, &ctx.record_stores, &self.person).map_err(|why| self.failed(&why))
    }

    fn failed(&self, why: &dyn std::fmt::Display) -> Stop {
        tracing::warn!("a change of a drive's host failed: {why}");
        (HostChangeStop::Failed, None)
    }

    /// The host this computer has under `key`.
    async fn host(&self, key: &[u8; 32]) -> Option<PairedNode> {
        db::reached_through(&db::list_paired_nodes(&self.ctx.db, &self.person).await.ok()?, key).cloned()
    }

    /// What this computer calls `host`.
    async fn called(&self, host: &PairedNode) -> Option<String> {
        let store = self.ctx.users.get(&self.person)?;
        self.ctx.app_host().host_is_called(&self.person, &store, host).await.ok()?.1
    }

    /// The drive as this computer synchronizes with it, and the host it is on.
    async fn keeps(&self) -> Option<Drive> {
        if self.drive == FIRST_DRIVE_ID {
            return drives::first(&self.ctx.db, &self.person).await.ok()?;
        }
        drives::kept(&self.ctx.db, &self.person).await.ok()?.into_iter().find(|kept| kept.id.as_ref() == Some(&self.drive))
    }

    /// Whether this computer synchronizes the drive with the host under `key`, and no move of it is
    /// on the record. One begun to another host is the move's to end, once it has asked each host.
    async fn is_done(&self, key: &[u8; 32]) -> bool {
        self.begun().await.is_none() && self.keeps().await.is_some_and(|drive| drive.vault_key == *key)
    }

    /// The move of this drive that began here and has not ended. The first drive's is the one kept.
    async fn begun(&self) -> Option<MoveBegun> {
        if self.drive != FIRST_DRIVE_ID {
            return None;
        }
        drives::move_begun(&self.ctx.db, &self.person).await.ok()?
    }
}

/// The next of a ceremony's `frames` that is to be acted on, and those after it.
async fn tells(mut frames: mpsc::Receiver<UserResponse>) -> (Option<UserResponse>, mpsc::Receiver<UserResponse>) {
    use UserResponse::{PairAwaitingPeer, PairConnected, PairConnecting, PairTransferring};
    loop {
        let frame = frames.recv().await;
        if !matches!(frame, Some(PairConnecting | PairConnected | PairAwaitingPeer | PairTransferring)) {
            return (frame, frames);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::front_door_tests::{Log, Window};
    use crate::agent::store_lock_tests::created_then_booted;
    use crate::agent::DeviceDaemon;
    use kotton_wire::ipc::{OperatedService, UserRequest};
    use kotton_wire::line::InstanceLine;
    use serde_json::{json, Value};
    use std::net::UdpSocket;

    const HELD: &str = "127.0.0.1:9";

    fn key(n: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
    }

    fn line(service: OperatedService, n: u8, at: &str) -> String {
        InstanceLine::new(service, at, key(n)).unwrap().to_text()
    }

    /// Ana's daemon, where she is in, with the host `study` under key 9 at [`HELD`]; her window on
    /// it, and a place a host could be, which hears what is sent there.
    struct Anas {
        daemon: DeviceDaemon,
        window: Window,
        there: UdpSocket,
        _dir: tempfile::TempDir,
    }

    impl Anas {
        async fn sits_down() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let daemon = created_then_booted(dir.path(), &["ana"]).await;
            let passphrase = SecretText::new("canyon-orbit-velvet-fish-hospital");
            let unlock = UserRequest::UnlockWithPin { user_id: "ana".into(), pin: passphrase, repair: false };
            let ctx = daemon.agent_context();
            let said = dispatch::handle_request(&ctx, unlock, kotton_ipc::Caller::anonymous(), Default::default()).await;
            assert!(matches!(said, Ok(UserResponse::UnlockOk { .. })), "{said:?}");
            let study = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key(9)).unwrap();
            db::insert_paired_node(&ctx.db, "study", "ana", &study, &format!("[\"{HELD}\"]"), 0, Some("blind-storage")).await.unwrap();
            let there = UdpSocket::bind("127.0.0.1:0").unwrap();
            there.set_nonblocking(true).unwrap();
            let window = Window::attached_to(&daemon).await;
            Self { daemon, window, there, _dir: dir }
        }

        /// A change of her first drive's host, on a task of its own.
        fn begins(&self) -> tokio::task::JoinHandle<()> {
            tokio::spawn(Change::of(&self.daemon.agent_context(), "ana", FIRST_DRIVE_ID).walk())
        }

        fn at(&self) -> String {
            self.there.local_addr().unwrap().to_string()
        }

        /// She is asked `question`, and says `answer`.
        async fn says(&mut self, question: Value, answer: PromptAnswer) {
            let (id, asked) = self.window.asked().await;
            assert_eq!(asked, question);
            self.window.answer(id, answer).await;
        }

        async fn gives(&mut self, refused: Value, given: &str) {
            let asks = json!({ "ChangeHost": { "kept_by": null, "refused": refused } });
            self.says(asks, PromptAnswer::HostGiven(SecretText::new(given))).await;
        }

        async fn rows(&self) -> String {
            format!("{:?}", db::list_paired_nodes(&self.daemon.agent_context().db, "ana").await.unwrap())
        }

        fn is_dialled(&self) -> bool {
            self.there.recv_from(&mut [0; 2048]).is_ok()
        }

        /// As on a computer that joined, which is never handed the identity's key.
        fn lacks_the_identity(&self) {
            let ctx = self.daemon.agent_context();
            ctx.runtime.secrets().delete_secret(&kotton_common::crypto::kdf_labels::identity_signing_key("ana")).unwrap();
        }
    }

    fn stopped(why: &str, host: Option<&str>) -> Value {
        json!({ "HostChangeStopped": { "why": why, "host": host } })
    }

    /// **The line of a host this computer does not have dials nothing and adds nothing**: it is
    /// refused on the card, as what is no host's is, and on a computer without the identity's key
    /// the person is told that it does not have the host. There an invite is not taken either.
    #[tokio::test]
    async fn a_line_for_a_host_not_held_dials_nothing_and_adds_nothing() {
        let mut ana = Anas::sits_down().await;
        let before = ana.rows().await;
        let (another, relay) = (line(OperatedService::Vault, 5, &ana.at()), line(OperatedService::Relay, 9, &format!("http://{}", ana.at())));
        let walk = ana.begins();
        ana.gives(Value::Null, "what is this").await;
        ana.gives(json!("NotRead"), &relay).await;
        ana.gives(json!("NotRead"), &another).await;
        ana.gives(json!("OnlySaysWhere"), &another).await;
        ana.says(json!({ "ChangeHost": { "kept_by": null, "refused": "OnlySaysWhere" } }), PromptAnswer::Back).await;
        walk.await.unwrap();

        ana.lacks_the_identity();
        for (given, why) in [(another, "NotHeld"), (invite(&ana.at()), "RunItElsewhere")] {
            let walk = ana.begins();
            ana.gives(Value::Null, &given).await;
            ana.says(stopped(why, None), PromptAnswer::Seen).await;
            walk.await.unwrap();
        }
        assert!(!ana.is_dialled());
        assert_eq!(ana.rows().await, before);
    }

    /// The invite of a host under key 5, met at a relay at `at`.
    fn invite(at: &str) -> String {
        let relay_addresses = kotton_wire::address::AddressList::of_relay_url(&format!("http://{at}")).unwrap();
        InviteCode::Vault { key: key(5), words: "brave-copper-lantern".into(), relay_key: key(6), relay_addresses }.to_text()
    }

    /// **The address in a line is shown before it is dialled, and a no dials nothing.** After a yes
    /// it is dialled, and where nothing answers there the row is as it was.
    #[tokio::test]
    async fn an_address_is_shown_before_it_is_dialled_and_a_no_dials_nothing() {
        let mut ana = Anas::sits_down().await;
        let before = ana.rows().await;
        let given = line(OperatedService::Vault, 9, &ana.at());
        let shown = json!({ "HostAt": { "host": "study", "address": ana.at() } });
        let walk = ana.begins();
        ana.gives(Value::Null, &format!("\n{given}\n")).await;
        ana.says(shown.clone(), PromptAnswer::No).await;
        ana.gives(Value::Null, &given).await;
        assert!(!ana.is_dialled(), "it was dialled before a yes");
        ana.says(shown, PromptAnswer::Yes).await;
        ana.says(json!({ "Working": { "doing": "ReachingYourHost" } }), PromptAnswer::Seen).await;
        loop {
            let (id, asked) = ana.window.asked().await;
            if asked.get("Working").is_none() {
                assert_eq!(asked, stopped("NoAnswer", Some("study")));
                ana.window.answer(id, PromptAnswer::Seen).await;
                break;
            }
        }
        walk.await.unwrap();
        assert!(ana.is_dialled(), "the premise: what is sent there is heard");
        assert_eq!(ana.rows().await, before);
    }

    /// **Nothing is asked once the person locked**, whatever they answer after.
    #[tokio::test]
    async fn nothing_is_asked_once_the_person_locked() {
        let mut ana = Anas::sits_down().await;
        let walk = ana.begins();
        let (id, asked) = ana.window.asked().await;
        assert!(asked.get("ChangeHost").is_some(), "{asked}");
        assert!(ana.daemon.lock_custody("ana").await, "the premise: she was in");
        let given = line(OperatedService::Vault, 9, &ana.at());
        ana.window.answer(id, PromptAnswer::HostGiven(SecretText::new(given))).await;
        // It ends without an answer to a question nobody gave one to.
        tokio::time::timeout(Duration::from_secs(60), walk).await.expect("it ends").unwrap();
        assert!(!ana.is_dialled());
    }

    /// **What a host gave is in no line of the log**: an invite whose relay is not there ends in a
    /// stop that says so by its kind, and the log says why without it.
    #[tokio::test]
    async fn no_line_of_the_log_holds_what_a_host_gave() {
        let log = Log::default();
        let _logging = log.subscribe();
        let mut ana = Anas::sits_down().await;
        let given = invite("127.0.0.1:9");
        let walk = ana.begins();
        ana.gives(Value::Null, &given).await;
        loop {
            let (id, asked) = ana.window.asked().await;
            if asked.get("Working").is_none() {
                assert_eq!(asked, stopped("NotTaken", None));
                ana.window.answer(id, PromptAnswer::Seen).await;
                break;
            }
        }
        walk.await.unwrap();
        let said = log.read();
        assert!(said.contains("a host was not taken by its invite"), "the log was not read: {said}");
        for secret in [given.as_str(), "brave-copper-lantern"] {
            assert!(!said.contains(secret), "a line of the log holds {secret}");
        }
    }
}
