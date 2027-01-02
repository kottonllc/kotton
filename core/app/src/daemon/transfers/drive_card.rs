// SPDX-License-Identifier: AGPL-3.0-or-later
//! Kotton's own card about a drive, which an app asks for and gives nothing to.
//!
//! An ask comes with the answer to an input ([`accept`]), as one for a transfer does. It says which
//! card, and for a drive's own the number this start of the app knows the drive by. One that is not
//! taken shows nothing, and the app is told nothing either way.
//!
//! What the person does on the card is what acts ([`Ask::run`]): a name they give makes a drive, on
//! this device alone or on the host on this computer as they say on the card, or renames the one
//! that was resolved when the ask was taken, for the person the app was started for. A drive a host
//! keeps is added from its card and from no other, and is ejected from its card. That another host
//! is to keep it is said there too, and is the daemon's own to go on with: the app is not told, and
//! its window may close. The card that adds one is raised by Kotton itself after a recovery
//! ([`Ask::after_a_recovery`]). The compositor is told which drive by its name and the size of its
//! files, and is never told its id. What came of it the app learns as every app that holds the
//! drive does, by its drives having changed.
//!
//! A name goes to the drive's own record, and to no line of the log.

use super::{AppHost, LiveInstances, OccupantHost, PersonalReach, Started};
use crate::daemon::apps::{drives_now, tell_drives_changed, Drives, WaitingDrive};
use kotton_schemas::CapabilityKind;
use kotton_wire::ipc::SecretText;
use kotton_wire::runner::{RunnerDriveCardAsk, RunnerKeeperKind};
use kotton_wire::{DriveCard, DriveCardAnswer, DriveKeeper, DriveNameRefusal, SurfaceHandle};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

/// A card that was raised.
pub struct Up {
    /// What the compositor knows it by.
    pub id: u64,
    /// What the person does on it, in order. It ends where the compositor does.
    pub answers: mpsc::UnboundedReceiver<DriveCardAnswer>,
}

/// What a card is about, a drive by its id.
#[derive(Clone)]
enum About {
    /// One that is to be made.
    New,
    /// One that is here.
    Drive(String),
    /// One that waits to be added.
    Waits(String),
}

/// An ask that was taken.
pub struct Ask {
    started: Arc<Started>,
    person: String,
    /// The window the input was on, which the card is over.
    surface: SurfaceHandle,
    about: About,
    /// Changes when the app's last window closes.
    closed: watch::Receiver<()>,
}

/// Have a card that takes a name say why the last one was refused.
fn refuse(says: &mut DriveCard, why: DriveNameRefusal) {
    if let DriveCard::New { refused, .. } | DriveCard::OneComputer { refused, .. } = says {
        *refused = Some(why);
    }
}

/// Take an app's ask for a card, or do nothing.
///
/// `may_ask` is whether the input this process sent was one the app may ask in. What the runner sent
/// is measured here whatever the sandbox refused before it.
pub(crate) fn accept(
    host: &dyn AppHost,
    started: &Arc<Started>,
    reach: Option<&PersonalReach>,
    surface: SurfaceHandle,
    may_ask: bool,
    ask: RunnerDriveCardAsk,
) -> Option<Ask> {
    let taken = reach.filter(|reach| may_ask && host.keys_loaded(reach.person())).and_then(|reach| {
        let about = match ask {
            RunnerDriveCardAsk::NewDrive => reach.writes_every_drive().then_some(About::New),
            RunnerDriveCardAsk::Settings { drive } => {
                reach.drive(drive).filter(|drive| reach.allows(&CapabilityKind::Write, drive, "/")).map(About::Drive)
            }
            RunnerDriveCardAsk::Add { drive } => reach.drive(drive).filter(|_| reach.writes_every_drive()).map(About::Waits),
        }?;
        Some((reach.person().to_owned(), about))
    });
    let Some((person, about)) = taken else {
        tracing::warn!(app_id = %started.app_id(), "an ask for a card about a drive was not taken");
        return None;
    };
    Some(Ask { started: Arc::clone(started), person, surface, about, closed: started.closed.subscribe() })
}

impl Ask {
    /// The card that adds `drive`, over the first window of the desk that is `started` for `person`:
    /// Kotton's own ask, which no app made. `None` where the desk has no window.
    pub async fn after_a_recovery(started: &Arc<Started>, person: &str, drive: String) -> Option<Self> {
        let surface = *started.held().await.ok()?.first()?;
        let closed = started.closed.subscribe();
        Some(Self { started: Arc::clone(started), person: person.to_owned(), surface, about: About::Waits(drive), closed })
    }

    /// Show the card and do what the person says on it, for as long as they take.
    ///
    /// It ends with the app's last window, its runner and a lock. The apps are told of a change beside
    /// the card and never before it, so that one slow to answer holds up nothing on the glass.
    pub async fn run(self, host: &dyn AppHost, live: &LiveInstances, occupant: Option<&dyn OccupantHost>) {
        let person = self.person.clone();
        let (changed, mut changes) = mpsc::unbounded_channel();
        let telling = async {
            while let Some(before) = changes.recv().await {
                tell_drives_changed(host, live, &person, &before, occupant).await;
            }
        };
        tokio::join!(self.work(host, changed), telling);
    }

    /// `changed` is given the person's drives as they were before each act that changed one.
    async fn work(mut self, host: &dyn AppHost, changed: mpsc::UnboundedSender<Drives>) {
        let Some(mut says) = self.says(host).await else {
            tracing::warn!(app_id = %self.started.app_id(), "a card was asked for about a drive that is not here to be shown, or not waiting to be added; not shown");
            return;
        };
        let Some(mut card) = host.surface_raise_drive_card(self.surface, says.clone()).await else { return };
        let (person, drive) = (self.person.clone(), match &self.about {
            About::New => None,
            About::Drive(drive) | About::Waits(drive) => Some(drive.clone()),
        });
        if let (DriveCard::Shared { .. } | DriveCard::Add { .. }, Some(drive)) = (&says, &drive) {
            return self.hosted(host, &says, drive, card, changed).await;
        }
        let mut measuring = std::pin::pin!(async {
            match &drive {
                Some(drive) => host.drive_space(&person, drive).await,
                None => None,
            }
        });
        let mut is_measured = false;
        loop {
            let answer = tokio::select! {
                biased;
                () = self.ended() => break,
                bytes = &mut measuring, if !is_measured => {
                    is_measured = true;
                    if let (DriveCard::OneComputer { space_used, .. }, Some(_)) = (&mut says, bytes) {
                        *space_used = bytes;
                        host.surface_drive_card_now(card.id, says.clone()).await;
                    }
                    continue;
                }
                answer = card.answers.recv() => answer,
            };
            let (name, keeper) = match answer {
                Some(DriveCardAnswer::Named(name)) => (name, None),
                Some(DriveCardAnswer::NamedFor { name, keeper }) => (name, Some(keeper)),
                // Anything else and the card is down already.
                _ => return,
            };
            if !self.is_there(host).await {
                break;
            }
            if let Some(keeper) = keeper {
                // Who can keep it is asked again: it may be another's to keep since the card was raised.
                let is_offered = drive.is_none() && host.keepers(&person).await.contains(&keeper);
                let checked = match keeper {
                    _ if !is_offered => {
                        tracing::warn!(app_id = %self.started.app_id(), "a card about a drive was answered with a keeper that cannot keep it; nothing was made");
                        Err(DriveNameRefusal::Failed)
                    }
                    DriveKeeper::OnlyThisComputer => Ok(None),
                    DriveKeeper::ThisComputer => host.check_drive_name(&person, name.expose()).await.map(Some),
                };
                match checked {
                    Ok(None) => {}
                    Ok(Some(name)) => {
                        host.surface_withdraw_drive_card(card.id).await;
                        return host.keep_at_this_computer(&person, &name).await;
                    }
                    Err(why) => {
                        refuse(&mut says, why);
                        host.surface_drive_card_now(card.id, says.clone()).await;
                        continue;
                    }
                }
            }
            let before = drives_now(host, &person).await;
            let done = match &drive {
                None => host.make_drive(&person, name.expose()).await.map(|()| None),
                Some(drive) => host.rename_drive(&person, drive, name.expose()).await.map(Some),
            };
            if done.is_ok() {
                // Whoever would be told has ended where it does not take it.
                let _ = changed.send(before);
            }
            match (done, &mut says) {
                (Ok(Some(new)), DriveCard::OneComputer { name, refused, .. }) => (*name, *refused) = (SecretText::new(new), None),
                (Ok(_), _) => break,
                (Err(why), says) => refuse(says, why),
            }
            host.surface_drive_card_now(card.id, says.clone()).await;
        }
        host.surface_withdraw_drive_card(card.id).await;
    }

    /// What the card says as it is raised, or `None` where the drive is not one it can be of.
    async fn says(&self, host: &dyn AppHost) -> Option<DriveCard> {
        match &self.about {
            About::New => Some(DriveCard::New { refused: None, keepers: host.keepers(&self.person).await }),
            About::Drive(drive) => match host.drive_facts(&self.person, drive).await? {
                facts if facts.kept_by == RunnerKeeperKind::ThisDevice => {
                    Some(DriveCard::OneComputer { name: SecretText::new(facts.name), space_used: None, refused: None })
                }
                _ => host.shared_drive_card(&self.person, drive).await,
            },
            About::Waits(drive) => {
                let waits = host.waiting_drives(&self.person).await.into_iter().find(|waits| waits.id == *drive)?;
                let WaitingDrive { name, keeper, keeps_unsent, after_recovery, .. } = waits;
                Some(DriveCard::Add { name: SecretText::new(name), kept_by: keeper, keeps_unsent, after_recovery })
            }
        }
    }

    /// Do the one thing the person says on a card that `says` it is of a drive a host keeps: add it
    /// from the card that adds one, and eject it or change its host from the drive's own.
    async fn hosted(mut self, host: &dyn AppHost, says: &DriveCard, drive: &str, mut card: Up, changed: mpsc::UnboundedSender<Drives>) {
        let answer = tokio::select! {
            biased;
            () = self.ended() => return host.surface_withdraw_drive_card(card.id).await,
            answer = card.answers.recv() => answer,
        };
        let holds = match (says, answer) {
            (DriveCard::Add { .. }, Some(DriveCardAnswer::Add(holds))) => Some(holds),
            (DriveCard::Shared { .. }, Some(DriveCardAnswer::Eject)) => None,
            (DriveCard::Shared { .. }, Some(DriveCardAnswer::ChangeHost)) => {
                if self.is_there(host).await {
                    host.change_host(&self.person, drive).await;
                }
                return;
            }
            // The card is down already.
            (_, Some(DriveCardAnswer::Closed | DriveCardAnswer::NotShown) | None) => return,
            _ => {
                tracing::warn!(app_id = %self.started.app_id(), "a card about a drive was answered with what it does not ask; nothing was done");
                return host.surface_withdraw_drive_card(card.id).await;
            }
        };
        if !self.is_there(host).await {
            return;
        }
        let before = drives_now(host, &self.person).await;
        let done = match holds {
            Some(holds) => host.add_drive(&self.person, drive, holds).await,
            None => host.eject_drive(&self.person, drive).await,
        };
        if done {
            let _ = changed.send(before);
        }
    }

    /// Wait until what asked has ended.
    async fn ended(&mut self) {
        tokio::select! {
            _ = self.closed.changed() => {}
            () = self.started.until_over() => {}
            () = self.started.gone() => {}
        }
    }

    /// Whether the window the card is over is still the app's, and its person's keys are here.
    async fn is_there(&self, host: &dyn AppHost) -> bool {
        let holds = self.started.held().await.is_ok_and(|held| held.contains(&self.surface));
        holds && !self.started.is_gone() && host.keys_loaded(&self.person)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{Desk, Open, OWN};
    use super::*;
    use kotton_schemas::{CapabilityGrant, GrantDrive, NamedDrive, FIRST_DRIVE_ID};
    use kotton_wire::runner::RunnerDriveFacts;
    use kotton_wire::DriveHolds;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// What the compositor was asked for and what was done to the drives.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) enum Did {
        Raised(SurfaceHandle, DriveCard),
        Says(DriveCard),
        TookDown,
        Made(String),
        Renamed(String, String),
        KeptHere(String),
        Added(String, DriveHolds),
        Ejected(String),
        ChangesHost(String),
    }

    /// A person's drives, and a compositor whose card is answered by [`Hand::person`].
    #[derive(Default)]
    pub(crate) struct Hand {
        /// Whether the compositor can show no card.
        shows_none: bool,
        /// Who can keep a new drive.
        pub(crate) keepers: std::sync::Mutex<Vec<DriveKeeper>>,
        pub(crate) drives: std::sync::Mutex<Vec<(String, RunnerDriveFacts)>>,
        /// The drives that wait to be added.
        pub(crate) waiting: std::sync::Mutex<Vec<WaitingDrive>>,
        did: std::sync::Mutex<Vec<Did>>,
        does: tokio::sync::Notify,
        person: std::sync::Mutex<Option<mpsc::UnboundedSender<DriveCardAnswer>>>,
        /// Let go of what measures a drive.
        measure: tokio::sync::Notify,
        pub(crate) locked: AtomicBool,
    }

    impl Hand {
        fn note(&self, did: Did) {
            self.did.lock().unwrap().push(did);
            self.does.notify_one();
        }

        pub(crate) fn raise(&self, over: SurfaceHandle, card: DriveCard) -> Option<Up> {
            self.note(Did::Raised(over, card));
            let (person, answers) = mpsc::unbounded_channel();
            *self.person.lock().unwrap() = Some(person);
            (!self.shows_none).then_some(Up { id: 7, answers })
        }

        pub(crate) fn says(&self, id: u64, card: DriveCard) {
            assert_eq!(id, 7);
            self.note(Did::Says(card));
        }

        pub(crate) fn take_down(&self, id: u64) {
            assert_eq!(id, 7);
            self.note(Did::TookDown);
        }

        pub(crate) fn takes(&self, name: &str) -> Result<(), DriveNameRefusal> {
            let taken = self.drives.lock().unwrap().iter().any(|(_, facts)| facts.name == name);
            if taken { Err(DriveNameRefusal::Taken) } else { Ok(()) }
        }

        pub(crate) fn keep_here(&self, name: &str) {
            self.note(Did::KeptHere(name.into()));
        }

        pub(crate) fn make(&self, name: &str) -> Result<(), DriveNameRefusal> {
            self.takes(name)?;
            self.note(Did::Made(name.into()));
            Ok(())
        }

        pub(crate) fn rename(&self, drive: &str, name: &str) -> Result<String, DriveNameRefusal> {
            self.takes(name)?;
            self.note(Did::Renamed(drive.into(), name.into()));
            Ok(name.into())
        }

        /// Whether `drive` waited, and now does not.
        pub(crate) fn add(&self, drive: &str, holds: DriveHolds) -> bool {
            self.note(Did::Added(drive.into(), holds));
            let mut waiting = self.waiting.lock().unwrap();
            let before = waiting.len();
            waiting.retain(|waits| waits.id != drive);
            waiting.len() < before
        }

        pub(crate) fn eject(&self, drive: &str) -> bool {
            self.note(Did::Ejected(drive.into()));
            true
        }

        pub(crate) fn change_host(&self, drive: &str) {
            self.note(Did::ChangesHost(drive.into()));
        }

        /// The card of `drive`, as one a host keeps.
        pub(crate) fn shared(&self, drive: &str) -> Option<DriveCard> {
            self.facts(drive).map(|facts| DriveCard::Shared {
                name: SecretText::new(facts.name), kept_by: facts.keeper, on_now: true, hold_off: false, holds: DriveHolds::All, copies: facts.copies, can_eject: true, unsent: false,
            })
        }

        pub(crate) async fn space(&self) -> Option<u64> {
            self.measure.notified().await;
            Some(4096)
        }

        fn did(&self) -> Vec<Did> {
            self.did.lock().unwrap().clone()
        }

        /// What was done, once it is `count` things.
        async fn until(&self, count: usize) -> Vec<Did> {
            let within = tokio::time::timeout(Duration::from_secs(10), async {
                while self.did().len() < count {
                    self.does.notified().await;
                }
            });
            within.await.unwrap_or_else(|_| panic!("it does {count} things: {:?}", self.did()));
            self.did()
        }

        fn answers(&self, answer: DriveCardAnswer) {
            self.person.lock().unwrap().as_ref().expect("a card is up").send(answer).expect("it is waited on");
        }

        fn types(&self, name: &str) {
            self.answers(DriveCardAnswer::Named(SecretText::new(name)));
        }
    }

    fn facts(name: &str, kept_by: RunnerKeeperKind) -> RunnerDriveFacts {
        RunnerDriveFacts { name: name.into(), kept_by, keeper: None, copies: 1, kept_back: Default::default() }
    }

    /// Ana's two drives: one a host keeps, and one this device does.
    fn at_her_desk(hand: Hand) -> Desk {
        let drives = [(FIRST_DRIVE_ID, facts("personal", RunnerKeeperKind::Host)), (OWN, facts("Letters", RunnerKeeperKind::ThisDevice))];
        *hand.drives.lock().unwrap() = drives.map(|(id, facts)| (id.to_owned(), facts)).to_vec();
        Desk { hand, ..Default::default() }
    }

    /// **No app is told that what a pass kept back changed**, since none is told what it is: the drives
    /// a verb is compared by do not say it.
    #[tokio::test]
    async fn what_a_pass_kept_back_is_no_change_an_app_is_told_of() {
        let desk = at_her_desk(Hand::default());
        let before = drives_now(&desk, "ana").await;
        desk.hand.drives.lock().unwrap()[0].1.kept_back.not_shown = 2;
        assert_eq!(desk.hand.facts(FIRST_DRIVE_ID).unwrap().kept_back.not_shown, 2);
        assert_eq!(drives_now(&desk, "ana").await, before);
        desk.hand.drives.lock().unwrap()[0].1.copies = 2;
        assert_ne!(drives_now(&desk, "ana").await, before, "the premise: what an app is told is compared");
    }

    fn holds(kind: CapabilityKind, drive: GrantDrive, path: &str) -> CapabilityGrant {
        CapabilityGrant::vfs(kind, drive, path)
    }

    /// The first drive told as 0, and the device's own as 1.
    fn granted(grants: Vec<CapabilityGrant>) -> PersonalReach {
        let reach = PersonalReach::granting("ana", grants);
        assert_eq!(reach.number_of(OWN), 1);
        reach
    }

    fn every_drive() -> PersonalReach {
        granted(vec![holds(CapabilityKind::Write, GrantDrive::All, "/")])
    }

    const NEW: RunnerDriveCardAsk = RunnerDriveCardAsk::NewDrive;
    const SETTINGS: RunnerDriveCardAsk = RunnerDriveCardAsk::Settings { drive: 1 };

    fn asks(desk: &Desk, open: &Open, reach: &PersonalReach, ask: RunnerDriveCardAsk) -> Option<Ask> {
        accept(desk, &open.started, Some(reach), open.window, true, ask)
    }

    fn letters(space_used: Option<u64>, refused: Option<DriveNameRefusal>) -> DriveCard {
        DriveCard::OneComputer { name: SecretText::new("Letters"), space_used, refused }
    }

    /// **Only an app that writes every drive may ask for a new one**: a grant on each drive there is
    /// does not, nor one that reads every drive or writes a folder in each. Neither does an app started
    /// for nobody, nor one whose person's keys are closed.
    #[tokio::test]
    async fn an_app_that_holds_one_drive_cannot_ask_for_a_new_one() {
        let desk = at_her_desk(Hand::default());
        let open = Open::on(&desk).await;
        let write = CapabilityKind::Write;
        let own = || GrantDrive::One(OWN.into());
        for grants in [
            vec![holds(write.clone(), own(), "/")],
            vec![holds(write.clone(), own(), "/"), holds(write.clone(), GrantDrive::first(), "/")],
            vec![holds(CapabilityKind::Read, GrantDrive::All, "/")],
            vec![holds(write.clone(), GrantDrive::All, "/notes")],
            vec![],
        ] {
            assert!(asks(&desk, &open, &granted(grants.clone()), NEW).is_none(), "{grants:?}");
        }
        assert!(accept(&desk, &open.started, None, open.window, true, NEW).is_none(), "for nobody");
        assert!(asks(&desk, &open, &every_drive(), NEW).is_some());
        desk.hand.locked.store(true, Ordering::Relaxed);
        assert!(asks(&desk, &open, &every_drive(), NEW).is_none(), "her keys are closed");
        assert_eq!(desk.hand.did(), []);
    }

    /// **The settings of a drive are asked for with a grant that writes the whole of it**, whatever a
    /// runner says: one on a folder, one that reads, and a number the app was not told draw nothing.
    #[tokio::test]
    async fn a_settings_ask_from_a_folder_handle_draws_nothing() {
        let desk = at_her_desk(Hand::default());
        let open = Open::on(&desk).await;
        let own = || GrantDrive::One(OWN.into());
        for grant in [
            holds(CapabilityKind::Write, own(), "/notes"),
            holds(CapabilityKind::Read, own(), "/"),
            holds(CapabilityKind::Write, GrantDrive::first(), "/"),
        ] {
            assert!(asks(&desk, &open, &granted(vec![grant.clone()]), SETTINGS).is_none(), "{grant:?}");
        }
        assert!(asks(&desk, &open, &every_drive(), RunnerDriveCardAsk::Settings { drive: 2 }).is_none());
        assert!(asks(&desk, &open, &granted(vec![holds(CapabilityKind::Write, own(), "/")]), SETTINGS).is_some());
    }

    /// A drive that is no longer hers has no card.
    #[tokio::test]
    async fn a_settings_ask_for_a_drive_that_went_draws_nothing() {
        let desk = at_her_desk(Hand::default());
        let open = Open::on(&desk).await;
        for ask in [SETTINGS, OF_THE_HOSTS] {
            let gone = asks(&desk, &open, &every_drive(), ask).unwrap();
            let drives = std::mem::take(&mut *desk.hand.drives.lock().unwrap());
            gone.run(&desk, &open.live, None).await;
            *desk.hand.drives.lock().unwrap() = drives;
        }
        assert_eq!(desk.hand.did(), []);
    }

    const OF_THE_HOSTS: RunnerDriveCardAsk = RunnerDriveCardAsk::Settings { drive: 0 };
    const ADD: RunnerDriveCardAsk = RunnerDriveCardAsk::Add { drive: 1 };

    /// Ana's desk where the drive of [`OWN`]'s id is one a host keeps and she has not added.
    fn one_waits() -> Desk {
        let desk = at_her_desk(Hand::default());
        desk.hand.drives.lock().unwrap().remove(1);
        let waits = WaitingDrive {
            id: OWN.into(), name: "Letters".into(), kept_by: RunnerKeeperKind::Host, keeper: Some("Study".into()), keeps_unsent: true, after_recovery: true,
        };
        desk.hand.waiting.lock().unwrap().push(waits);
        desk
    }

    /// Run `ask`, give its card `answer`, and say what was done after the card was raised.
    async fn answered(desk: &Desk, ask: RunnerDriveCardAsk, answer: DriveCardAnswer) -> Vec<Did> {
        let open = Open::on(desk).await;
        let from = desk.hand.did().len();
        let ask = asks(desk, &open, &every_drive(), ask).unwrap();
        let running = async { tokio::join!(ask.run(desk, &open.live, None), async {
            desk.hand.until(from + 1).await;
            desk.hand.answers(answer);
        }) };
        tokio::time::timeout(Duration::from_secs(10), running).await.expect("the card is over once it is answered");
        desk.hand.did().split_off(from + 1)
    }

    /// **The card that adds a drive is raised for one that waits and for no other**, by an app that
    /// writes every drive, and says what this device keeps of it still. What it adds is held as the
    /// person said.
    #[tokio::test]
    async fn an_add_card_is_raised_only_for_a_drive_that_waits() {
        let desk = one_waits();
        let open = Open::on(&desk).await;
        let write = CapabilityKind::Write;
        for grants in [
            vec![holds(write.clone(), GrantDrive::One(OWN.into()), "/"), holds(write.clone(), GrantDrive::first(), "/")],
            vec![holds(CapabilityKind::Read, GrantDrive::All, "/")],
        ] {
            assert!(asks(&desk, &open, &granted(grants.clone()), ADD).is_none(), "{grants:?}");
        }
        assert!(accept(&desk, &open.started, Some(&every_drive()), open.window, false, ADD).is_none(), "in answer to nothing");
        // One that is here already, and one never told.
        asks(&desk, &open, &every_drive(), RunnerDriveCardAsk::Add { drive: 0 }).unwrap().run(&desk, &open.live, None).await;
        assert!(asks(&desk, &open, &every_drive(), RunnerDriveCardAsk::Add { drive: 9 }).is_none());
        assert_eq!(desk.hand.did(), []);

        for how in [DriveHolds::All, DriveHolds::WhenNeeded] {
            let desk = one_waits();
            assert_eq!(answered(&desk, ADD, DriveCardAnswer::Add(how)).await, [Did::Added(OWN.into(), how)]);
            let card = DriveCard::Add { name: SecretText::new("Letters"), kept_by: Some("Study".into()), keeps_unsent: true, after_recovery: true };
            assert!(matches!(&desk.hand.did()[0], Did::Raised(_, raised) if *raised == card), "{:?}", desk.hand.did());
        }
    }

    /// **A drive is ejected from its own card and added from the one that adds it**: each answer to
    /// the other, or a name to either, does nothing and leaves no card up. Closing one does nothing.
    #[tokio::test]
    async fn eject_is_taken_only_from_the_shared_card() {
        let desk = one_waits();
        assert_eq!(answered(&desk, OF_THE_HOSTS, DriveCardAnswer::Eject).await, [Did::Ejected(FIRST_DRIVE_ID.into())]);
        for (ask, not_asked) in [(ADD, DriveCardAnswer::Eject), (OF_THE_HOSTS, DriveCardAnswer::Add(DriveHolds::All))] {
            let named = DriveCardAnswer::Named(SecretText::new("Work"));
            for answer in [not_asked, named, named_for("Work", DriveKeeper::OnlyThisComputer)] {
                assert_eq!(answered(&desk, ask, answer.clone()).await, [Did::TookDown], "{answer:?}");
            }
            assert_eq!(answered(&desk, ask, DriveCardAnswer::Closed).await, []);
        }
    }

    /// **The card of a drive a host keeps takes Change host, and the app is told nothing**: the
    /// daemon is handed the drive by its id, and the card is not touched again. No other card takes
    /// it.
    #[tokio::test]
    async fn a_hosted_drives_card_takes_change_host_and_the_app_is_told_nothing() {
        let desk = one_waits();
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), OF_THE_HOSTS).unwrap();
        let card = desk.hand.shared(FIRST_DRIVE_ID).unwrap();
        let (changed, mut changes) = mpsc::unbounded_channel();
        tokio::join!(ask.work(&desk, changed), async {
            assert_eq!(desk.hand.until(1).await, [Did::Raised(open.window, card)]);
            desk.hand.answers(DriveCardAnswer::ChangeHost);
        });
        assert_eq!(desk.hand.did()[1..], [Did::ChangesHost(FIRST_DRIVE_ID.into())]);
        assert!(changes.recv().await.is_none(), "the apps are told of a change");

        assert_eq!(answered(&desk, ADD, DriveCardAnswer::ChangeHost).await, [Did::TookDown]);
        for ask in [NEW, SETTINGS] {
            assert_eq!(answered(&at_her_desk(Hand::default()), ask, DriveCardAnswer::ChangeHost).await, []);
        }
    }

    /// **Neither is taken from the card of a drive this device keeps alone**, nor from the one that
    /// makes a drive.
    #[tokio::test]
    async fn add_and_eject_do_nothing_on_the_other_cards() {
        let desk = at_her_desk(Hand::default());
        for ask in [NEW, SETTINGS] {
            for answer in [DriveCardAnswer::Eject, DriveCardAnswer::Add(DriveHolds::All)] {
                assert_eq!(answered(&desk, ask, answer).await, []);
            }
        }
    }

    /// **After a recovery Kotton raises the card over the desk itself**, and what the person says there
    /// is what is done.
    #[tokio::test]
    async fn after_a_recovery_the_card_is_raised_with_no_ask() {
        let desk = one_waits();
        let open = Open::on(&desk).await;
        let ask = Ask::after_a_recovery(&open.started, "ana", OWN.into()).await.expect("the desk has a window");
        tokio::join!(ask.run(&desk, &open.live, None), async {
            let raised = desk.hand.until(1).await;
            assert!(matches!(&raised[0], Did::Raised(over, DriveCard::Add { after_recovery: true, .. }) if *over == open.window), "{raised:?}");
            desk.hand.answers(DriveCardAnswer::Add(DriveHolds::All));
        });
        assert_eq!(desk.hand.did()[1..], [Did::Added(OWN.into(), DriveHolds::All)]);
    }

    /// **The settings card is up before its drive is measured**, and is told the number after. A name
    /// typed meanwhile acts, on the drive the ask was for, and what the card says is kept up.
    #[tokio::test]
    async fn the_card_is_raised_before_its_space_is_measured() {
        let desk = at_her_desk(Hand::default());
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), SETTINGS).unwrap();
        tokio::join!(ask.run(&desk, &open.live, None), async {
            assert_eq!(desk.hand.until(1).await, [Did::Raised(open.window, letters(None, None))]);
            desk.hand.types("personal");
            assert_eq!(desk.hand.until(2).await[1], Did::Says(letters(None, Some(DriveNameRefusal::Taken))));
            desk.hand.measure.notify_one();
            assert_eq!(desk.hand.until(3).await[2], Did::Says(letters(Some(4096), Some(DriveNameRefusal::Taken))));
            desk.hand.types("Study");
            let renamed = DriveCard::OneComputer { name: SecretText::new("Study"), space_used: Some(4096), refused: None };
            assert_eq!(desk.hand.until(5).await[3..], [Did::Renamed(OWN.into(), "Study".into()), Did::Says(renamed)]);
            desk.hand.answers(DriveCardAnswer::Closed);
        });
        assert_eq!(desk.hand.did().len(), 5, "a card the person closed was told more");
    }

    /// **A name the person has is said on the card, which stays, and nothing is made.** One that is
    /// free makes a drive, and the card is taken down.
    #[tokio::test]
    async fn a_name_the_person_has_is_said_on_the_card_and_nothing_is_made() {
        let desk = at_her_desk(Hand::default());
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), NEW).unwrap();
        tokio::join!(ask.run(&desk, &open.live, None), async {
            desk.hand.until(1).await;
            desk.hand.types("Letters");
            let taken = DriveCard::New { refused: Some(DriveNameRefusal::Taken), keepers: Vec::new() };
            let raised = Did::Raised(open.window, DriveCard::New { refused: None, keepers: Vec::new() });
            assert_eq!(desk.hand.until(2).await, [raised, Did::Says(taken)]);
            desk.hand.types("Work");
        });
        assert_eq!(desk.hand.did()[2..], [Did::Made("Work".into()), Did::TookDown]);
    }

    /// **A name for a keeper the card did not list makes nothing**, and the card says it failed.
    #[tokio::test]
    async fn a_name_for_a_keeper_never_offered_makes_nothing() {
        let desk = at_her_desk(Hand::default());
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), NEW).unwrap();
        tokio::join!(ask.run(&desk, &open.live, None), async {
            desk.hand.until(1).await;
            let keeper = kotton_wire::DriveKeeper::ThisComputer;
            desk.hand.answers(DriveCardAnswer::NamedFor { name: SecretText::new("Work"), keeper });
            let failed = DriveCard::New { refused: Some(DriveNameRefusal::Failed), keepers: Vec::new() };
            assert_eq!(desk.hand.until(2).await[1], Did::Says(failed));
            desk.hand.answers(DriveCardAnswer::Closed);
        });
        assert_eq!(desk.hand.did().len(), 2, "a drive was made, or the card was told more");
    }

    /// The New drive card, with this computer and only this computer listed.
    fn new_for_either(refused: Option<DriveNameRefusal>) -> DriveCard {
        DriveCard::New { refused, keepers: vec![DriveKeeper::ThisComputer, DriveKeeper::OnlyThisComputer] }
    }

    fn either_can_keep() -> Hand {
        Hand { keepers: vec![DriveKeeper::ThisComputer, DriveKeeper::OnlyThisComputer].into(), ..Default::default() }
    }

    fn named_for(name: &str, keeper: DriveKeeper) -> DriveCardAnswer {
        DriveCardAnswer::NamedFor { name: SecretText::new(name), keeper }
    }

    /// **The New drive card lists who can keep one, as the daemon says it**, and a drive for only this
    /// computer is made as one is with nobody listed.
    #[tokio::test]
    async fn the_new_card_lists_the_keepers_it_is_given() {
        let desk = at_her_desk(either_can_keep());
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), NEW).unwrap();
        tokio::join!(ask.run(&desk, &open.live, None), async {
            desk.hand.until(1).await;
            desk.hand.answers(named_for("Work", DriveKeeper::OnlyThisComputer));
        });
        assert_eq!(desk.hand.did(), [Did::Raised(open.window, new_for_either(None)), Did::Made("Work".into()), Did::TookDown]);
    }

    /// **A name for this computer takes the card down before anything else is done**, and makes no
    /// drive of this device's own.
    #[tokio::test]
    async fn a_name_for_this_computer_takes_the_card_down_and_sets_up_the_host() {
        let desk = at_her_desk(either_can_keep());
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), NEW).unwrap();
        tokio::join!(ask.run(&desk, &open.live, None), async {
            desk.hand.until(1).await;
            desk.hand.answers(named_for("Work", DriveKeeper::ThisComputer));
        });
        assert_eq!(desk.hand.did()[1..], [Did::TookDown, Did::KeptHere("Work".into())]);
    }

    /// **A name that cannot be used is said on the card, which stays with whom it listed**, and no
    /// host is set up. So is a name for a keeper that can no longer keep one.
    #[tokio::test]
    async fn a_refused_name_stays_on_the_card_with_its_keepers() {
        let desk = at_her_desk(either_can_keep());
        let open = Open::on(&desk).await;
        let ask = asks(&desk, &open, &every_drive(), NEW).unwrap();
        tokio::join!(ask.run(&desk, &open.live, None), async {
            desk.hand.until(1).await;
            desk.hand.answers(named_for("Letters", DriveKeeper::ThisComputer));
            assert_eq!(desk.hand.until(2).await[1], Did::Says(new_for_either(Some(DriveNameRefusal::Taken))));
            desk.hand.keepers.lock().unwrap().remove(0);
            desk.hand.answers(named_for("Work", DriveKeeper::ThisComputer));
            assert_eq!(desk.hand.until(3).await[2], Did::Says(new_for_either(Some(DriveNameRefusal::Failed))));
            desk.hand.answers(DriveCardAnswer::Closed);
        });
        assert_eq!(desk.hand.did().len(), 3);
    }

    /// **A name that comes once the person's keys are closed makes nothing and renames nothing**, nor
    /// one that comes once the app has ended or the card's window has closed while another is open. The
    /// card is taken down.
    #[tokio::test]
    async fn an_answer_after_a_lock_makes_nothing() {
        for ask in [NEW, SETTINGS] {
            for way in ["locked", "ended", "its window closed"] {
                let desk = at_her_desk(Hand::default());
                let open = Open::on(&desk).await;
                open.started.held().await.unwrap().push(SurfaceHandle::mint());
                let asked = asks(&desk, &open, &every_drive(), ask).unwrap();
                let running = asked.run(&desk, &open.live, None);
                let ends = async {
                    desk.hand.until(1).await;
                    desk.hand.types("Work");
                    match way {
                        "locked" => desk.hand.locked.store(true, Ordering::Relaxed),
                        "ended" => open.started.end(&desk).await,
                        _ => assert!(open.live.forget(open.window).await.is_none(), "another is open"),
                    }
                };
                tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(running, ends) }).await.expect(way);
                assert_eq!(desk.hand.did()[1..], [Did::TookDown], "{way}");
            }
        }
    }

    /// **A card that is not shown is not waited on**, nor one that went with its window or with the
    /// compositor.
    #[tokio::test]
    async fn a_compositor_that_cannot_raise_the_card_is_not_waited_on() {
        for way in ["it could not", "not shown", "it went"] {
            let desk = at_her_desk(Hand { shows_none: way == "it could not", ..Default::default() });
            let open = Open::on(&desk).await;
            let running = asks(&desk, &open, &every_drive(), NEW).unwrap().run(&desk, &open.live, None);
            let goes = async {
                desk.hand.until(1).await;
                match way {
                    "not shown" => desk.hand.answers(DriveCardAnswer::NotShown),
                    "it went" => drop(desk.hand.person.lock().unwrap().take()),
                    _ => {}
                }
            };
            tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(running, goes) }).await.expect(way);
            assert_eq!(desk.hand.did().len(), 1, "{way}");
        }
    }

    impl Hand {
        pub(crate) fn named(&self) -> Vec<NamedDrive> {
            self.drives.lock().unwrap().iter().map(|(id, facts)| NamedDrive { id: id.clone(), name: facts.name.clone() }).collect()
        }

        pub(crate) fn facts(&self, drive: &str) -> Option<RunnerDriveFacts> {
            self.drives.lock().unwrap().iter().find(|(id, _)| id == drive).map(|(_, facts)| facts.clone())
        }
    }
}
